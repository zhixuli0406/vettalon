//! Offline MCP protocol assessments and local scope checks.

mod endpoint;
mod protocol;
mod runner;

pub use crate::audit::retest_package::mcp_receipt::Transport as McpTransport;
pub use endpoint::local_docker_endpoint_policy;
pub use runner::{AssessmentRun, Coverage, Report, RunOptions, run};

use std::{
    io::{Seek as _, Write as _},
    path::Path,
    time::Duration,
};

use chrono::{DateTime, Utc};
use serde::Serialize;

use crate::{
    audit::{
        SubprocessLimits, SubprocessOutcome, intake::prepare_readonly_git,
        run_bounded_subprocess_bytes, schema::sha256_hex,
    },
    remediation::read_canonical_regular_capped,
};

#[derive(Debug, Serialize)]
pub struct ScopeSnapshot {
    pub schema: &'static str,
    pub notice: &'static str,
    pub policy_path: &'static str,
    pub captured_at: DateTime<Utc>,
    pub policy_sha256: String,
    pub scope_snapshot_sha256: String,
    pub scratch_isolation: &'static str,
}

pub async fn check_scope(
    target: &Path,
    scratch: &Path,
    now: DateTime<Utc>,
) -> Result<ScopeSnapshot, &'static str> {
    let root = target
        .canonicalize()
        .map_err(|_| "local target directory is unavailable")?;
    let scratch = scratch
        .canonicalize()
        .map_err(|_| "local scratch directory is unavailable")?;
    if !root.is_dir() || !scratch.is_dir() || root.starts_with(&scratch) {
        return Err("target and scratch directories must be distinct");
    }
    let (policy_path, policy) = ["SECURITY.md", ".github/SECURITY.md"]
        .into_iter()
        .find_map(|name| {
            let path = root.join(name);
            let policy =
                read_canonical_regular_capped(&path, 256 * 1024, "disclosure policy").ok()?;
            (!policy.trim().is_empty()).then_some((name, policy))
        })
        .ok_or("no readable local disclosure policy was found")?;
    let scratch_isolation = if let Ok(relative) = scratch.strip_prefix(&root) {
        let relative = relative.to_str().ok_or("scratch path must be UTF-8")?;
        let (git, git_dir) = prepare_readonly_git(&root)
            .await
            .map_err(|_| "could not validate local Git metadata")?;
        let git_dir = git_dir.to_str().ok_or("Git path must be UTF-8")?;
        let limits = SubprocessLimits {
            timeout: Duration::from_secs(5),
            max_output_bytes: 16 * 1024,
        };
        let prefix = ["--no-pager", "--literal-pathspecs", "--git-dir", git_dir];
        let index = run_bounded_subprocess_bytes(
            &git,
            &[&prefix[..], &["ls-files", "-z", "--", relative]].concat(),
            &root,
            &limits,
            None,
        )
        .await;
        let directory = format!("./{relative}/");
        let mut input = tempfile::tempfile().map_err(|_| "could not stage Git path")?;
        input
            .write_all(directory.as_bytes())
            .and_then(|()| input.write_all(b"\0"))
            .and_then(|()| input.rewind())
            .map_err(|_| "could not stage Git path")?;
        let ignored = run_bounded_subprocess_bytes(
            &git,
            &[
                "--no-pager",
                "--git-dir",
                git_dir,
                "check-ignore",
                "--verbose",
                "-z",
                "--stdin",
            ],
            &root,
            &limits,
            Some(input),
        )
        .await;
        let success = |out: &SubprocessOutcome| {
            out.exit_code == Some(0)
                && !out.stdout_truncated
                && !out.timed_out
                && out.spawn_error.is_none()
                && out.cleanup_error.is_none()
        };
        let index = index.into_text();
        let ignored = ignored.into_text();
        let fields: Vec<_> = ignored.stdout.split('\0').collect();
        if !success(&index)
            || !index.stdout.is_empty()
            || !success(&ignored)
            || !matches!(
                fields.as_slice(), [path, _, pattern, checked, ""]
                    if *checked == directory && !pattern.starts_with('!')
                        && Path::new(path).file_name().is_some_and(|name| name == ".gitignore")
            )
        {
            return Err("scratch directory must be outside the target or ignored by .gitignore");
        }
        "gitignored"
    } else {
        "outside_target"
    };
    let policy_sha256 = sha256_hex(policy.as_bytes());
    let snapshot = format!(
        "vettalon.mcp-scope/1\n{}\n{policy_path}\n{policy_sha256}\n{scratch_isolation}\n",
        now.to_rfc3339()
    );
    Ok(ScopeSnapshot {
        schema: "vettalon.mcp-scope/1",
        notice: crate::audit::retest_package::mcp_receipt::CONFIDENTIAL_NOTICE,
        policy_path,
        captured_at: now,
        policy_sha256,
        scope_snapshot_sha256: sha256_hex(snapshot.as_bytes()),
        scratch_isolation,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn scope_requires_gitignore_for_in_tree_scratch() {
        use crate::audit::git_test_command;

        let target = tempfile::tempdir().unwrap();
        let root = target.path();
        let scratch = root.join("scratch");
        let now = "2026-12-24T00:00:00Z".parse().unwrap();
        let run = |args: &[&str]| {
            git_test_command("git")
                .current_dir(root)
                .args(args)
                .output()
                .unwrap()
        };
        assert!(run(&["init", "-q"]).status.success());
        std::fs::write(
            root.join("SECURITY.md"),
            "Contact the project security team.",
        )
        .unwrap();
        std::fs::create_dir(&scratch).unwrap();
        std::fs::write(scratch.join("record"), "test record").unwrap();
        assert!(check_scope(root, &scratch, now).await.is_err());
        std::fs::write(root.join(".gitignore"), "/scratch/\n").unwrap();
        assert_eq!(
            check_scope(root, &scratch, now)
                .await
                .unwrap()
                .scratch_isolation,
            "gitignored"
        );
        assert!(run(&["add", "-f", "scratch/record"]).status.success());
        assert!(check_scope(root, &scratch, now).await.is_err());
    }

    #[tokio::test]
    async fn scope_requires_policy_and_records_external_scratch() {
        let target = tempfile::tempdir().unwrap();
        let scratch = tempfile::tempdir().unwrap();
        let now = "2026-12-24T00:00:00Z".parse().unwrap();
        assert!(
            check_scope(target.path(), scratch.path(), now)
                .await
                .is_err()
        );
        std::fs::write(
            target.path().join("SECURITY.md"),
            "Contact the project security team.",
        )
        .unwrap();
        let first = check_scope(target.path(), scratch.path(), now)
            .await
            .unwrap();
        let again = check_scope(target.path(), scratch.path(), now)
            .await
            .unwrap();
        assert_eq!(first.scope_snapshot_sha256, again.scope_snapshot_sha256);
        assert_eq!(first.scratch_isolation, "outside_target");
        std::fs::write(
            target.path().join("SECURITY.md"),
            "Contact the repository maintainers.",
        )
        .unwrap();
        assert_ne!(
            first.scope_snapshot_sha256,
            check_scope(target.path(), scratch.path(), now)
                .await
                .unwrap()
                .scope_snapshot_sha256
        );
    }
}
