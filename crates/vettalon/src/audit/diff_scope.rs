//! PR scope resolved through intake's restricted Git metadata and runner.
use std::collections::BTreeSet;
use std::path::Path;

use super::ai_audit::ModuleTarget;
#[cfg(test)]
use super::scanners::run_bounded_subprocess;
use super::scanners::{SubprocessLimits, run_bounded_subprocess_bytes};
use super::schema::{DiffScope, DiffScopeMode, EvidenceItem, EvidenceKind, Finding, FindingKind};

/// Conservative revision syntax. Validate before even checking Git metadata.
pub fn validate_ref(value: &str) -> Result<String, String> {
    if value.is_empty()
        || value.len() > 200
        || value.starts_with('-')
        || value.contains("..")
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._/@~^-".contains(&b))
    {
        return Err("expected a nonempty Git ref of at most 200 ASCII characters (letters, digits, ._/@~^-); no leading '-', whitespace, controls or '..' ranges".into());
    }
    Ok(value.to_owned())
}

#[derive(Debug)]
pub(super) struct DiffSelection {
    pub scope: DiffScope,
    pub changed: BTreeSet<String>,
    pub tracked_dependencies: BTreeSet<String>,
    /// Gitlinks (nested repositories), also listed in `changed`. Their
    /// contents are never inspected, so each covers every path beneath it.
    pub gitlinks: BTreeSet<String>,
}

/// `path` is the gitlink itself or lies beneath it.
fn under_gitlink(path: &str, gitlink: &str) -> bool {
    path.strip_prefix(gitlink)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

impl DiffSelection {
    /// Whether a repo-relative path is in scope: an exact match for normal
    /// files, or any path at or beneath a gitlink.
    pub fn path_changed(&self, path: &str) -> bool {
        self.changed.contains(path)
            || self
                .gitlinks
                .iter()
                .any(|gitlink| under_gitlink(path, gitlink))
    }

    /// Preserve both snapshots' scope; module selection still describes the start.
    pub fn reconcile(&mut self, final_selection: Self) -> Result<(), String> {
        if self.scope.head != final_selection.scope.head {
            return Err("diff scope changed during the scan (HEAD moved); rerun".into());
        }
        if self.scope.base_oid != final_selection.scope.base_oid {
            return Err("diff scope changed during the scan (base moved); rerun".into());
        }
        if self.scope.merge_base != final_selection.scope.merge_base {
            return Err("diff scope changed during the scan (merge-base changed); rerun".into());
        }
        self.scope.changed_during_scan = final_selection.changed.difference(&self.changed).count();
        self.changed.extend(final_selection.changed);
        self.gitlinks.extend(final_selection.gitlinks);
        self.scope.changed_files = self.changed.len();
        self.scope.worktree_changes = final_selection.scope.worktree_changes;
        self.scope.untracked = final_selection.scope.untracked;
        // A dependency untracked in either snapshot must remain in scope.
        self.tracked_dependencies
            .retain(|path| final_selection.tracked_dependencies.contains(path));
        Ok(())
    }

    pub fn contains_module(&self, module: &ModuleTarget) -> bool {
        module.files.iter().any(|file| self.path_changed(file))
    }

    pub fn annotate_findings(&self, findings: &mut [Finding]) {
        for finding in findings {
            // Scope evidence is derived from this selection, never inherited.
            finding.evidence.retain(|e| {
                !(e.kind == EvidenceKind::ScopeNote
                    && e.source == "diff_scope"
                    && e.detail == "outside_diff_scope")
            });
            if !self.contains_finding(finding) {
                finding.evidence.push(EvidenceItem {
                    kind: EvidenceKind::ScopeNote,
                    source: "diff_scope".into(),
                    detail: "outside_diff_scope".into(),
                    recorded_at: chrono::Utc::now().to_rfc3339(),
                });
            }
        }
    }

    fn contains_finding(&self, finding: &Finding) -> bool {
        if !is_scanner(finding) {
            return true;
        }
        // Workspace manifests can affect a lockfile elsewhere in the tree.
        // Conservatively include all dependency advisories on such changes.
        if (finding.kind == FindingKind::DependencyVulnerability
            || finding.source_engine == "cargo-audit")
            && (self.changed.iter().any(|path| is_dependency_file(path))
                || scope_path(finding).is_none_or(|path| !self.tracked_dependencies.contains(path)))
        {
            return true;
        }
        scope_path(finding).is_none_or(|path| self.path_changed(path))
    }
}

fn is_scanner(finding: &Finding) -> bool {
    matches!(
        finding.source_engine.as_str(),
        "semgrep" | "gitleaks" | "cargo-audit" | "osv-scanner"
    )
}

fn is_dependency_file(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    matches!(
        name,
        "Cargo.toml"
            | "Cargo.lock"
            | "package.json"
            | "package-lock.json"
            | "npm-shrinkwrap.json"
            | "yarn.lock"
            | "pnpm-lock.yaml"
            | "bun.lock"
            | "bun.lockb"
            | "go.mod"
            | "go.sum"
            | "Pipfile"
            | "Pipfile.lock"
            | "pyproject.toml"
            | "poetry.lock"
            | "uv.lock"
            | "Gemfile"
            | "Gemfile.lock"
            | "composer.json"
            | "composer.lock"
            | "pom.xml"
            | "build.gradle"
            | "build.gradle.kts"
            | "gradle.lockfile"
            | "packages.lock.json"
            | "packages.config"
    ) || (name.starts_with("requirements") && name.ends_with(".txt"))
}

/// Preserve finding identity: this path is used only to decide scope.
/// Semgrep and gitleaks already supply paths. Cargo-audit adds a package /
/// version suffix. OSV is disabled today; only plain known manifests are
/// interpretable for imported OSV findings. Unknown shapes stay in scope.
pub(super) fn scope_path(finding: &Finding) -> Option<&str> {
    let mut path = finding.file.as_str();
    while let Some(relative) = path.strip_prefix("./") {
        path = relative;
    }
    if finding.source_engine == "cargo-audit" {
        if let Some((file, package)) = path.rsplit_once(" (") {
            let package = package.strip_suffix(')')?;
            let (name, version) = package.split_once(' ')?;
            if name.is_empty()
                || version.is_empty()
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
                || !version
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".+-".contains(&b))
            {
                return None;
            }
            path = file;
        }
        if path.rsplit('/').next() != Some("Cargo.lock") {
            return None;
        }
    } else if finding.kind == FindingKind::DependencyVulnerability && !is_dependency_file(path) {
        return None;
    }
    (!path.contains('\u{fffd}') && vettalon_contract::safe_path::SafeRepoPath::parse(path).is_ok())
        .then_some(path)
}

/// Shared by severity buckets and policy gates, including saved-report review.
pub(super) fn outside_diff_scope(finding: &Finding) -> bool {
    is_scanner(finding)
        && finding.evidence.iter().any(|e| {
            e.kind == EvidenceKind::ScopeNote
                && e.source == "diff_scope"
                && e.detail == "outside_diff_scope"
        })
}

/// The runner captures UTF-8 lossily; reject replacement characters so
/// undecodable names cannot alias a different source path. Changed paths
/// are later read and hashed, so they must also be portable repo paths.
fn is_safe_changed_path(path: &str) -> bool {
    !path.contains('\u{fffd}') && vettalon_contract::safe_path::SafeRepoPath::parse(path).is_ok()
}

/// Index entries are only listed and compared here, never opened, so a
/// name merely reserved on Windows (`aux.c`, `con.h`) is fine. Git never
/// stores an absolute path or an empty, `.` or `..` component, so any such
/// entry (or a NUL-bearing one) means malformed output. Undecodable (U+FFFD)
/// and newline-bearing names are legal on Linux and are deliberately kept:
/// `compute_with` counts them as invalid changed paths, and the tracked set
/// is only compared against, never opened or hashed.
fn is_index_path(path: &str) -> bool {
    !path.is_empty()
        && !path.contains('\0')
        && path
            .split('/')
            .all(|component| !component.is_empty() && component != "." && component != "..")
}

fn parse_paths(output: &str) -> (BTreeSet<String>, usize) {
    let mut paths = BTreeSet::new();
    let mut invalid = 0;
    for path in output.split_terminator('\0') {
        if is_safe_changed_path(path) {
            paths.insert(path.to_owned());
        } else {
            invalid += 1;
        }
    }
    (paths, invalid)
}

pub(super) async fn git_read(
    git: &str,
    git_dir: &Path,
    root: &Path,
    args: &[&str],
) -> Result<String, String> {
    git_read_capped(git, git_dir, root, args, 4 * 1024 * 1024).await
}

async fn git_read_capped(
    git: &str,
    git_dir: &Path,
    root: &Path,
    args: &[&str],
    max_output_bytes: usize,
) -> Result<String, String> {
    git_read_with(
        git,
        git_dir,
        root,
        args,
        &SubprocessLimits {
            timeout: std::time::Duration::from_secs(30),
            max_output_bytes,
        },
    )
    .await
}

/// [`git_read`] with caller-chosen limits.
pub(super) async fn git_read_with(
    git: &str,
    git_dir: &Path,
    root: &Path,
    args: &[&str],
    limits: &SubprocessLimits,
) -> Result<String, String> {
    let out = git_read_bytes_with(git, git_dir, root, args, limits, None).await?;
    Ok(String::from_utf8_lossy(&out).into_owned())
}

/// [`git_read_with`] returning stdout as raw bytes (binary-safe). `stdin`,
/// when given, is a written and rewound file read by Git as its stdin.
pub(super) async fn git_read_bytes_with(
    git: &str,
    git_dir: &Path,
    root: &Path,
    args: &[&str],
    limits: &SubprocessLimits,
    stdin: Option<std::fs::File>,
) -> Result<Vec<u8>, String> {
    let dir = format!("--git-dir={}", git_dir.display());
    let mut command = vec!["--no-pager", "--no-replace-objects", dir.as_str()];
    command.extend_from_slice(args);
    let out = run_bounded_subprocess_bytes(git, &command, root, limits, stdin).await;
    if out.exit_code != Some(0)
        || out.timed_out
        || out.stdout_truncated
        || out.spawn_error.is_some()
        || out.cleanup_error.is_some()
    {
        // Avoid echoing arbitrary Git stderr, ref names or filenames to a terminal.
        return Err(
            "Git read failed, timed out, exceeded its output cap or could not be cleaned up".into(),
        );
    }
    Ok(out.stdout)
}

fn parse_changed_paths(output: &str) -> Result<BTreeSet<String>, String> {
    if !output.is_empty() && !output.ends_with('\0') {
        return Err("Git returned an unterminated changed-file list".into());
    }
    let (paths, invalid) = parse_paths(output);
    if invalid != 0 {
        return Err(format!(
            "diff scope refused: {invalid} invalid repo-relative changed paths"
        ));
    }
    Ok(paths)
}

/// Even an empty file or dangling symlink must not silently alter ancestry.
pub(super) fn refuse_grafts(git_dir: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(git_dir.join("info/grafts")) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        _ => Err("Git info/grafts exists or cannot be inspected".into()),
    }
}

/// Name-only diff flags shared by every scope read. `dirty` still reports a
/// changed submodule commit but never starts a Git child inside a nested
/// repository, whose own config (`core.fsmonitor`, filters) is not validated.
/// Renames stay off so both the deleted and added paths stay in scope.
const DIFF_ARGS: &[&str] = &[
    "diff",
    "--no-ext-diff",
    "--no-textconv",
    "--ignore-submodules=dirty",
    "--name-only",
    "-z",
    "--no-renames",
];

/// The stage listing carries ~50 bytes of mode/OID per path; keep its cap
/// well above the plain path listings so large repositories still fit.
const INDEX_LISTING_CAP: usize = 16 * 1024 * 1024;

/// Split `ls-files --stage -z` into every tracked path and the gitlinks
/// (mode 160000, nested repositories) among them. Git does not look inside
/// a gitlink for these reads, so its contents are unknown, not unchanged.
/// Paths are checked with [`is_index_path`]; anything malformed fails closed.
fn parse_index(output: &str) -> Result<(BTreeSet<String>, BTreeSet<String>), String> {
    if !output.is_empty() && !output.ends_with('\0') {
        return Err("Git returned an unterminated index listing".into());
    }
    let mut tracked = BTreeSet::new();
    let mut gitlinks = BTreeSet::new();
    for entry in output.split_terminator('\0') {
        let (meta, path) = entry
            .split_once('\t')
            .ok_or("Git returned a malformed index entry")?;
        if !is_index_path(path) {
            return Err("Git returned a malformed index path".into());
        }
        if meta.starts_with("160000 ") {
            gitlinks.insert(path.to_owned());
        }
        tracked.insert(path.to_owned());
    }
    Ok((tracked, gitlinks))
}

async fn read_index(
    git: &str,
    git_dir: &Path,
    root: &Path,
) -> Result<(BTreeSet<String>, BTreeSet<String>), String> {
    let args = ["ls-files", "--stage", "-z", "--"];
    parse_index(&git_read_capped(git, git_dir, root, &args, INDEX_LISTING_CAP).await?)
}

pub(super) fn parse_oid(output: &str) -> Result<String, String> {
    let oid = output.trim();
    if ![40, 64].contains(&oid.len()) || !oid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("Git returned an invalid commit OID".into());
    }
    Ok(oid.into())
}

/// Bound ignored-file enumeration before applying intake's shared path predicate.
/// Errors and count overflow are conservative presence, never an empty list.
pub(super) async fn ignored_intake_count(root: &Path) -> Result<usize, String> {
    const MAX_IGNORED_FILES: usize = 10_000;
    let (git, git_dir) = super::intake::prepare_readonly_git(root).await?;
    let output = git_read(
        &git,
        &git_dir,
        root,
        &[
            "ls-files",
            "--others",
            "--ignored",
            "--exclude-standard",
            "-z",
            "--",
        ],
    )
    .await?;
    if output
        .split_terminator('\0')
        .take(MAX_IGNORED_FILES + 1)
        .count()
        > MAX_IGNORED_FILES
    {
        return Ok(MAX_IGNORED_FILES + 1);
    }
    let paths = parse_changed_paths(&output)?;
    let intake = super::intake::RootIgnoredDirs::load(root);
    Ok(paths
        .iter()
        .filter(|path| intake.reads_file(root, path))
        .count())
}

#[derive(PartialEq, Eq)]
pub(super) struct RepositorySnapshot {
    pub id: String,
    pub commit: String,
}

pub(super) async fn repository_snapshot(root: &Path) -> Option<RepositorySnapshot> {
    let (git, git_dir) = super::intake::prepare_readonly_git(root).await.ok()?;
    let state = repo_state_with(&git, &git_dir, root).await.ok()?;
    if state.clean != Some(true) {
        return None;
    }
    let origin = git_read_capped(
        &git,
        &git_dir,
        root,
        &[
            "config",
            "--local",
            "--no-includes",
            "--get-all",
            "remote.origin.url",
        ],
        4096,
    )
    .await
    .ok()?;
    let origin = origin.strip_suffix('\n')?;
    if origin.contains(['\n', '\r']) {
        return None;
    }
    let path = if let Some(path) = origin.strip_prefix("git@github.com:") {
        path.to_owned()
    } else {
        let url = reqwest::Url::parse(origin).ok()?;
        if !matches!(url.scheme(), "https" | "ssh")
            || url.host_str() != Some("github.com")
            || url
                .port()
                .is_some_and(|port| port != if url.scheme() == "https" { 443 } else { 22 })
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
            || (url.scheme() == "https" && !url.username().is_empty())
            || (url.scheme() == "ssh" && url.username() != "git")
        {
            return None;
        }
        url.path().strip_prefix('/')?.to_owned()
    };
    let id = path.strip_suffix(".git").unwrap_or(&path);
    vettalon_contract::verification::valid_repository_id(id).then(|| RepositorySnapshot {
        id: id.into(),
        commit: state.commit,
    })
}

pub(super) struct RepoState {
    pub commit: String,
    /// Unknown when index flags can hide edits; never eligible for skipping.
    pub clean: Option<bool>,
    /// The index tracks a gitlink (submodule); `clean` is then `None`.
    /// Only diagnostic: false also when index flags returned early.
    pub submodules: bool,
}

/// Read metadata without interpreting filenames or enabling Git write paths.
pub(super) async fn repo_state(root: &Path) -> Result<RepoState, String> {
    let (git, git_dir) = super::intake::prepare_readonly_git(root).await?;
    repo_state_with(&git, &git_dir, root).await
}

/// [`repo_state`] after metadata validation; tests call it directly to prove
/// the reads stay safe even when validation is bypassed.
pub(super) async fn repo_state_with(
    git: &str,
    git_dir: &Path,
    root: &Path,
) -> Result<RepoState, String> {
    let (git, git_dir) = (git.to_owned(), git_dir.to_owned());
    let commit = parse_oid(
        &git_read(
            &git,
            &git_dir,
            root,
            &["rev-parse", "--verify", "--end-of-options", "HEAD^{commit}"],
        )
        .await?,
    )?;
    let flags = git_read(&git, &git_dir, root, &["ls-files", "-v", "-z", "--"]).await?;
    if flags.split_terminator('\0').any(|entry| {
        entry
            .as_bytes()
            .first()
            .is_none_or(|flag| flag.is_ascii_lowercase() || *flag == b'S')
    }) {
        return Ok(RepoState {
            commit,
            clean: None,
            submodules: false,
        });
    }
    // Nested repository contents are never inspected, so cleanliness is unknown.
    let (tracked, gitlinks) = read_index(&git, &git_dir, root).await?;
    // Fail closed: a non-UTF-8 or newline-bearing tracked name cannot be
    // represented faithfully, so cleanliness is unknown (clean = None).
    if tracked.iter().any(|p| p.contains(['\u{fffd}', '\n'])) {
        return Ok(RepoState {
            commit,
            clean: None,
            submodules: !gitlinks.is_empty(),
        });
    }
    if !gitlinks.is_empty() {
        return Ok(RepoState {
            commit,
            clean: None,
            submodules: true,
        });
    }
    let mut staged_args = DIFF_ARGS.to_vec();
    staged_args.extend(["--cached", "--end-of-options", &commit, "--"]);
    let mut unstaged_args = DIFF_ARGS.to_vec();
    unstaged_args.push("--");
    let staged = git_read(&git, &git_dir, root, &staged_args).await?;
    let unstaged = git_read(&git, &git_dir, root, &unstaged_args).await?;
    let untracked = git_read(
        &git,
        &git_dir,
        root,
        &["ls-files", "--others", "--exclude-standard", "-z", "--"],
    )
    .await?;
    Ok(RepoState {
        commit,
        clean: Some(staged.is_empty() && unstaged.is_empty() && untracked.is_empty()),
        submodules: false,
    })
}

pub(super) async fn compute(root: &Path, base: &str) -> Result<DiffSelection, String> {
    validate_ref(base)?;
    let (git, git_dir) = super::intake::prepare_readonly_git(root).await?;
    compute_with(&git, &git_dir, root, base).await
}

/// [`compute`] after metadata validation; tests call it directly to prove
/// the reads stay safe even when validation is bypassed.
pub(super) async fn compute_with(
    git: &str,
    git_dir: &Path,
    root: &Path,
    base: &str,
) -> Result<DiffSelection, String> {
    validate_ref(base)?;
    let (git, git_dir) = (git.to_owned(), git_dir.to_owned());
    refuse_grafts(&git_dir).map_err(|reason| format!("diff scope refused: {reason}"))?;
    let head = parse_oid(
        &git_read(
            &git,
            &git_dir,
            root,
            &["rev-parse", "--verify", "--end-of-options", "HEAD^{commit}"],
        )
        .await?,
    )?;
    let base_commit = format!("{base}^{{commit}}");
    let base_oid = parse_oid(
        &git_read(
            &git,
            &git_dir,
            root,
            &["rev-parse", "--verify", "--end-of-options", &base_commit],
        )
        .await
        .map_err(|reason| {
            format!("cannot resolve base ref: {reason}; fetch the base ref and use fetch-depth: 0")
        })?,
    )?;
    let merge_base = parse_oid(&git_read(&git, &git_dir, root,
        &["merge-base", "--end-of-options", &base_oid, &head]).await
        .map_err(|reason| format!("cannot find merge-base (shallow or unrelated history): {reason}; fetch the base ref and use fetch-depth: 0"))?)?;
    // Read index and worktree separately: their changes can cancel.
    let mut committed_args = DIFF_ARGS.to_vec();
    committed_args.extend(["--end-of-options", &merge_base, &head, "--"]);
    let mut staged_args = DIFF_ARGS.to_vec();
    staged_args.extend(["--cached", "--end-of-options", &head, "--"]);
    let mut unstaged_args = DIFF_ARGS.to_vec();
    unstaged_args.push("--");
    let committed = git_read(&git, &git_dir, root, &committed_args).await?;
    let staged = git_read(&git, &git_dir, root, &staged_args).await?;
    let unstaged = git_read(&git, &git_dir, root, &unstaged_args).await?;
    let untracked = git_read(
        &git,
        &git_dir,
        root,
        &["ls-files", "--others", "--exclude-standard", "-z", "--"],
    )
    .await?;
    let (tracked, gitlinks) = read_index(&git, &git_dir, root).await?;
    let tracked_dependencies = tracked
        .into_iter()
        .filter(|path| is_dependency_file(path))
        .collect();
    // Validate the entire input before accepting any subset; never print names.
    for output in [&committed, &staged, &unstaged, &untracked] {
        if !output.is_empty() && !output.ends_with('\0') {
            return Err("Git returned an unterminated changed-file list".into());
        }
    }
    let mut changed = parse_changed_paths(&format!("{committed}{staged}{unstaged}{untracked}"))?;
    let worktree = parse_changed_paths(&format!("{staged}{unstaged}"))?;
    let untracked = parse_changed_paths(&untracked)?;
    // Keep a union explicitly; counts are distinct paths per category, so a
    // path may be counted in both committed changes and worktree changes.
    changed.extend(worktree.iter().cloned());
    changed.extend(untracked.iter().cloned());
    // Nested repository contents are never inspected; assume they changed,
    // including every path beneath them. The index listing accepts names
    // reserved on Windows, but `changed` paths may be read, so a gitlink
    // must pass the same check as any other changed path.
    let invalid_gitlinks = gitlinks
        .iter()
        .filter(|path| !is_safe_changed_path(path))
        .count();
    if invalid_gitlinks != 0 {
        return Err(format!(
            "diff scope refused: {invalid_gitlinks} invalid repo-relative changed paths"
        ));
    }
    changed.extend(gitlinks.iter().cloned());
    Ok(DiffSelection {
        scope: DiffScope {
            mode: DiffScopeMode::Diff,
            base: base.into(),
            merge_base,
            head,
            base_oid,
            worktree_changes: worktree.len(),
            untracked: untracked.len(),
            changed_files: changed.len(),
            invalid_paths: 0,
            changed_during_scan: 0,
        },
        changed,
        tracked_dependencies,
        gitlinks,
    })
}

/// Regular-file entries (modes 100644 and 100755) of an index listing that
/// [`parse_index`] accepts. Symlinks (120000) and gitlinks (160000) are left
/// out: a tracked symlink can point at an ignored file or at `.git`.
fn regular_index_files(output: &str) -> Result<std::collections::HashSet<String>, String> {
    parse_index(output)?;
    Ok(output
        .split_terminator('\0')
        .filter_map(|entry| entry.split_once('\t'))
        .filter(|(meta, _)| meta.starts_with("100644 ") || meta.starts_with("100755 "))
        .map(|(_, path)| path.to_owned())
        .collect())
}

/// Every regular file tracked in the index (`ls-files --stage -z`), read
/// once through the same validated read-only Git runner as diff scope.
/// Gitlinks and symlinks are left out (see [`regular_index_files`]).
/// Any Git or metadata failure is an error; callers fail closed.
pub(crate) async fn tracked_files(
    root: &Path,
) -> Result<std::collections::HashSet<String>, String> {
    let (git, git_dir) = super::intake::prepare_readonly_git(root).await?;
    let args = ["ls-files", "--stage", "-z", "--"];
    regular_index_files(&git_read_capped(&git, &git_dir, root, &args, INDEX_LISTING_CAP).await?)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Fixture setup also uses the bounded, sanitized subprocess runner.
    pub async fn git(root: &Path, args: &[&str]) -> String {
        let binary = crate::util::which_cli_for_scan("git", root).unwrap();
        let mut command = vec![
            "-c",
            "user.name=Scope Test",
            "-c",
            "user.email=scope@example.invalid",
            "-c",
            "commit.gpgsign=false",
        ];
        command.extend_from_slice(args);
        let out = run_bounded_subprocess(
            &binary,
            &command,
            root,
            &SubprocessLimits {
                timeout: std::time::Duration::from_secs(10),
                max_output_bytes: 1024 * 1024,
            },
        )
        .await;
        assert_eq!(out.exit_code, Some(0), "{args:?}: {out:?}");
        assert!(!out.timed_out && !out.stdout_truncated && out.cleanup_error.is_none());
        out.stdout
    }

    pub async fn commit(root: &Path) {
        git(root, &["add", "--all"]).await;
        git(root, &["commit", "-qm", "fixture"]).await;
    }

    #[test]
    fn ref_validation_is_strict() {
        for bad in [
            "",
            "-x",
            "a b",
            "HEAD..main",
            "HEAD...main",
            "a\nb",
            "a\0b",
            "a\tb",
            "é",
            "HEAD^{commit}",
            "$(x)",
            "a:b",
        ] {
            assert!(validate_ref(bad).is_err(), "{bad:?}");
        }
        assert!(validate_ref(&"a".repeat(201)).is_err());
        for good in [
            "HEAD",
            "main~1",
            "HEAD^",
            "refs/remotes/origin/main",
            "release-1.2",
            "foo@bar",
        ] {
            assert_eq!(validate_ref(good).unwrap(), good);
        }
    }

    #[test]
    fn paths_are_nul_delimited_and_validated() {
        let (paths, invalid) = parse_paths(
            "src/hello world.rs\0src/測試.rs\0../bad\0/a\0src/control\n.rs\0src/\u{fffd}.rs\0",
        );
        assert_eq!(
            paths,
            BTreeSet::from(["src/hello world.rs".into(), "src/測試.rs".into()])
        );
        assert_eq!(invalid, 4);
    }

    #[tokio::test]
    async fn merge_base_rename_unicode_and_spaces() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        git(root, &["init", "-q"]).await;
        std::fs::write(root.join("old.rs"), "fn a() {}\n").unwrap();
        commit(root).await;
        let base = git(root, &["rev-parse", "HEAD"]).await.trim().to_owned();
        git(root, &["mv", "old.rs", "new name 測試.rs"]).await;
        commit(root).await;
        let selection = compute(root, &base).await.unwrap();
        assert_eq!(selection.scope.merge_base, base);
        assert_eq!(selection.scope.changed_files, 2);
        assert_eq!(selection.scope.invalid_paths, 0);
        assert_eq!(
            selection.changed,
            BTreeSet::from(["old.rs".into(), "new name 測試.rs".into()])
        );
        let error = compute(root, "unknown-ref").await.unwrap_err();
        assert!(error.contains("fetch-depth: 0"), "{error}");
    }

    #[tokio::test]
    async fn refuses_external_metadata_and_config_helpers() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        std::fs::write(root.join(".git"), "gitdir: /tmp/external\n").unwrap();
        assert!(compute(root, "HEAD").await.is_err());
        std::fs::remove_file(root.join(".git")).unwrap();
        git(root, &["init", "-q"]).await;
        for key in [
            "include.path",
            "gpg.program",
            "diff.external",
            "core.fsmonitor",
            "core.excludesFile",
            "core.attributesFile",
            "diff.orderFile",
            "mailmap.file",
        ] {
            git(root, &["config", key, "/tmp/must-not-run"]).await;
            assert!(
                compute(root, "HEAD")
                    .await
                    .unwrap_err()
                    .contains("unsafe Git config")
            );
            git(root, &["config", "--unset", key]).await;
        }
    }

    #[test]
    fn index_listing_separates_gitlinks_and_fails_closed() {
        let oid = "0".repeat(40);
        let listing = format!(
            "100644 {oid} 0\tsrc/a b.rs\0160000 {oid} 0\tvendor/nested\0120000 {oid} 0\tlink\0"
        );
        let (tracked, gitlinks) = parse_index(&listing).unwrap();
        assert_eq!(
            tracked,
            BTreeSet::from(["src/a b.rs".into(), "vendor/nested".into(), "link".into()])
        );
        assert_eq!(gitlinks, BTreeSet::from(["vendor/nested".into()]));
        assert_eq!(parse_index("").unwrap(), (BTreeSet::new(), BTreeSet::new()));
        assert!(parse_index(&format!("100644 {oid} 0\ta.rs")).is_err());
        assert!(parse_index("no-tab\0").is_err());
        assert!(parse_index(&format!("160000 {oid} 0\t../escape\0")).is_err());
        for bad in ["", "/abs", "a/../b", "a//b", "./a", "a/", "a\0b"] {
            assert!(
                parse_index(&format!("100644 {oid} 0\t{bad}\0")).is_err(),
                "{bad:?}"
            );
        }
        // Non-UTF-8 (lossy U+FFFD) and newline names are kept, not parse
        // errors, so compute_with can count them as invalid changed paths.
        let (tracked, _) = parse_index(&format!(
            "100644 {oid} 0\ta/\u{fffd}.c\0100644 {oid} 0\tx\ny\0"
        ))
        .unwrap();
        assert_eq!(
            tracked,
            BTreeSet::from(["a/\u{fffd}.c".into(), "x\ny".into()])
        );
    }

    #[test]
    fn tracked_files_keep_only_regular_file_modes() {
        let oid = "0".repeat(40);
        let listing = format!(
            "100644 {oid} 0\ta.rs\0100755 {oid} 0\trun.sh\0120000 {oid} 0\tlink\0160000 {oid} 0\tvendor/nested\0"
        );
        assert_eq!(
            regular_index_files(&listing).unwrap(),
            std::collections::HashSet::from(["a.rs".to_string(), "run.sh".to_string()])
        );
        assert!(regular_index_files(&format!("100644 {oid} 0\t../x\0")).is_err());
    }

    /// Names reserved on Windows are legal tracked files elsewhere; listing
    /// them must not make the index unreadable.
    #[test]
    fn index_listing_accepts_windows_reserved_names() {
        let oid = "0".repeat(40);
        let listing = format!(
            "100644 {oid} 0\taux.c\0100644 {oid} 0\tsrc/con.h\0100644 {oid} 0\tnul.txt\0160000 {oid} 0\tlpt1\0"
        );
        let (tracked, gitlinks) = parse_index(&listing).unwrap();
        assert_eq!(
            tracked,
            BTreeSet::from([
                "aux.c".into(),
                "src/con.h".into(),
                "nul.txt".into(),
                "lpt1".into()
            ])
        );
        assert_eq!(gitlinks, BTreeSet::from(["lpt1".into()]));
    }

    /// Windows itself cannot create these files, so the fixture is Unix-only.
    #[cfg(unix)]
    #[tokio::test]
    async fn tracked_windows_reserved_names_keep_repo_state_clean() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        if crate::audit::scanners::git_for_security_test(root).is_none() {
            return;
        }
        git(root, &["init", "-q"]).await;
        for name in ["aux.c", "con.h", "nul.txt", "main.rs"] {
            std::fs::write(root.join(name), "int x;\n").unwrap();
        }
        commit(root).await;
        let state = repo_state(root).await.unwrap();
        assert_eq!(state.clean, Some(true));
        assert!(!state.submodules);
        let selection = compute(root, "HEAD").await.unwrap();
        assert!(selection.changed.is_empty(), "{:?}", selection.changed);
        assert!(selection.gitlinks.is_empty());

        std::fs::write(root.join("main.rs"), "int y;\n").unwrap();
        assert_eq!(repo_state(root).await.unwrap().clean, Some(false));
    }

    #[test]
    fn gitlink_covers_every_path_beneath_it() {
        let mut scope = selection(&["src/a.rs", "vendor/nested"]);
        scope.gitlinks = BTreeSet::from(["vendor/nested".into()]);
        for path in [
            "vendor/nested",
            "vendor/nested/a.py",
            "vendor/nested/deep/b.py",
            "src/a.rs",
        ] {
            assert!(scope.path_changed(path), "{path}");
        }
        for path in [
            "vendor/nestedX/a.py",
            "vendor/nested.py",
            "vendor/other.py",
            "vendor",
            "src/a.rs/x",
            "src/b.rs",
        ] {
            assert!(!scope.path_changed(path), "{path}");
        }
        let inside = finding("semgrep", FindingKind::StaticAnalysis, "vendor/nested/a.py");
        let sibling = finding(
            "semgrep",
            FindingKind::StaticAnalysis,
            "vendor/nestedX/a.py",
        );
        let other = finding("semgrep", FindingKind::StaticAnalysis, "vendor/other.py");
        assert!(scope.contains_finding(&inside));
        assert!(!scope.contains_finding(&sibling));
        assert!(!scope.contains_finding(&other));
        let mut findings = vec![inside, sibling, other];
        scope.annotate_findings(&mut findings);
        assert!(!outside_diff_scope(&findings[0]));
        assert!(outside_diff_scope(&findings[1]));
        assert!(outside_diff_scope(&findings[2]));

        // A plain changed file never covers paths beneath its name.
        let plain = selection(&["vendor/nested"]);
        assert!(!plain.path_changed("vendor/nested/a.py"));

        // Gitlinks survive reconciliation with a later snapshot.
        let mut initial = selection(&[]);
        initial.reconcile(scope).unwrap();
        assert!(initial.path_changed("vendor/nested/a.py"));
    }

    #[cfg(unix)]
    fn fsmonitor_hook(marker: &Path) -> String {
        // The hook runs through a shell; `#` drops the arguments Git appends.
        format!("touch '{}' #", marker.display())
    }

    /// A nested repository's own config is never validated, so no scope read
    /// may start a Git child inside it (`diff --ignore-submodules=none` runs
    /// `status` there), and its unknown contents never count as clean.
    #[cfg(unix)]
    #[tokio::test]
    async fn nested_repository_config_never_runs_and_gitlinks_are_not_clean() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("repo");
        let nested = root.join("s");
        std::fs::create_dir_all(&nested).unwrap();
        let Some(binary) = crate::audit::scanners::git_for_security_test(&root) else {
            return;
        };
        git(&root, &["init", "-q"]).await;
        git(&nested, &["init", "-q"]).await;
        std::fs::write(nested.join("lib.rs"), "fn nested() {}\n").unwrap();
        commit(&nested).await;
        std::fs::write(root.join("main.rs"), "fn main() {}\n").unwrap();
        commit(&root).await;
        let marker = temp.path().join("marker");
        git(
            &nested,
            &["config", "core.fsmonitor", &fsmonitor_hook(&marker)],
        )
        .await;
        // Give a recursing read real work inside the nested worktree.
        std::fs::write(nested.join("lib.rs"), "fn changed() {}\n").unwrap();

        let state = repo_state(&root).await.unwrap();
        assert_eq!(state.clean, None, "a gitlink must not be reported clean");
        let selection = compute(&root, "HEAD").await.unwrap();
        assert!(selection.changed.contains("s"), "{:?}", selection.changed);
        assert!(!marker.exists(), "nested repository config ran on the host");

        // Control: a recursing diff without the hardening runs the hook, so
        // the assertions above are not vacuous for this Git and fixture.
        let control = crate::audit::scanners::git_test_command_bare(&binary)
            .args(["diff", "--ignore-submodules=none", "--name-only"])
            .current_dir(&root)
            .envs([
                ("GIT_CONFIG_NOSYSTEM", "1"),
                ("GIT_CONFIG_GLOBAL", "/dev/null"),
            ])
            .output()
            .unwrap();
        assert!(control.status.success(), "{control:?}");
        assert!(marker.exists(), "fixture did not reproduce the nested hook");
    }

    /// A nested repository's own filter driver (`clean`, `smudge` or a
    /// long-running `process`) selected by its `.gitattributes` never runs:
    /// no scope read starts a Git child inside the gitlink.
    #[cfg(unix)]
    #[tokio::test]
    async fn nested_repository_filter_driver_never_runs() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("repo");
        let nested = root.join("s");
        std::fs::create_dir_all(&nested).unwrap();
        let Some(binary) = crate::audit::scanners::git_for_security_test(&root) else {
            return;
        };
        git(&root, &["init", "-q"]).await;
        git(&nested, &["init", "-q"]).await;
        // Committed before the driver exists, so fixture setup cannot run it.
        std::fs::write(nested.join(".gitattributes"), "* filter=mark\n").unwrap();
        std::fs::write(nested.join("lib.rs"), "fn nested() {}\n").unwrap();
        commit(&nested).await;
        std::fs::write(root.join("main.rs"), "fn main() {}\n").unwrap();
        commit(&root).await;
        let marker = temp.path().join("marker");
        let driver = fsmonitor_hook(&marker);
        for var in ["clean", "smudge", "process"] {
            let key = format!("filter.mark.{var}");
            git(&nested, &["config", &key, &driver]).await;
        }
        // Same size, new content: a status inside the nested repository must
        // hash the file through the driver to tell it changed.
        std::fs::write(nested.join("lib.rs"), "fn nestex() {}\n").unwrap();

        let state = repo_state(&root).await.unwrap();
        assert_eq!(state.clean, None, "a gitlink must not be reported clean");
        assert!(state.submodules);
        let selection = compute(&root, "HEAD").await.unwrap();
        assert!(
            selection.path_changed("s/lib.rs"),
            "{:?}",
            selection.changed
        );
        // The same reads with root validation bypassed.
        let git_dir = root.join(".git");
        let _ = repo_state_with(&binary, &git_dir, &root).await;
        let _ = compute_with(&binary, &git_dir, &root, "HEAD").await;
        assert!(
            !marker.exists(),
            "nested repository filter driver ran on the host"
        );

        // Control: a plain status inside the nested repository runs the
        // driver, so the assertion above is not vacuous for this Git. A
        // failed process-filter handshake may fail the status; only the
        // marker matters.
        let control = crate::audit::scanners::git_test_command_bare(&binary)
            .args(["status", "--porcelain"])
            .current_dir(&nested)
            .envs([
                ("GIT_CONFIG_NOSYSTEM", "1"),
                ("GIT_CONFIG_GLOBAL", "/dev/null"),
            ])
            .output()
            .unwrap();
        assert!(
            marker.exists(),
            "fixture did not reproduce the nested filter driver: {control:?}"
        );
    }

    /// Even with config validation bypassed, the runner's command-scoped
    /// `core.fsmonitor=false` keeps a repository hook from running on plain
    /// `diff`/`status` and on the production scope reads.
    #[cfg(unix)]
    #[tokio::test]
    async fn repository_fsmonitor_never_runs_through_the_runner() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("repo");
        std::fs::create_dir(&root).unwrap();
        let Some(binary) = crate::audit::scanners::git_for_security_test(&root) else {
            return;
        };
        if crate::audit::scanners::git_version(&binary).is_none_or(|v| v < (2, 31)) {
            return; // GIT_CONFIG_COUNT needs Git 2.31+.
        }
        git(&root, &["init", "-q"]).await;
        std::fs::write(root.join("main.rs"), "fn main() {}\n").unwrap();
        commit(&root).await;
        std::fs::write(root.join("main.rs"), "fn changed() {}\n").unwrap();
        let marker = temp.path().join("marker");
        git(
            &root,
            &["config", "core.fsmonitor", &fsmonitor_hook(&marker)],
        )
        .await;
        let git_dir = root.join(".git");

        for args in [&["diff", "--name-only"][..], &["status", "--porcelain"][..]] {
            git(&root, args).await;
        }
        let _ = repo_state_with(&binary, &git_dir, &root).await;
        let _ = compute_with(&binary, &git_dir, &root, "HEAD").await;
        assert!(
            !marker.exists(),
            "repository core.fsmonitor ran through the runner"
        );

        let control = crate::audit::scanners::git_test_command_bare(&binary)
            .args(["status", "--porcelain"])
            .current_dir(&root)
            .envs([
                ("GIT_CONFIG_NOSYSTEM", "1"),
                ("GIT_CONFIG_GLOBAL", "/dev/null"),
            ])
            .output()
            .unwrap();
        assert!(control.status.success(), "{control:?}");
        assert!(
            marker.exists(),
            "fixture did not reproduce the fsmonitor hook"
        );
    }

    /// Path-valued keys Git opens during plain reads (`log`, `diff`,
    /// `ls-files`); each is refused by validation and overridden.
    pub const READ_TIME_PATH_KEYS: [&str; 4] = [
        "mailmap.file",
        "diff.orderFile",
        "core.excludesFile",
        "core.attributesFile",
    ];

    /// How long a read with a FIFO-valued key may take before it counts as
    /// blocked.
    #[cfg(unix)]
    pub const FIFO_READ_BOUND: std::time::Duration = std::time::Duration::from_secs(5);

    /// A committed repository at `<temp>/repo` with a modified, an
    /// untracked and an ignored file, whose `.git/config` sets `key` to a
    /// FIFO at `<temp>/fifo` (written with `git config`, which never opens
    /// the value). Returns the temp dir guard, the root and Git; `None`
    /// without Git, or with Git older than 2.31, which ignores the
    /// command-scoped overrides.
    #[cfg(unix)]
    pub async fn repo_with_fifo_config(
        key: &str,
    ) -> Option<(tempfile::TempDir, std::path::PathBuf, String)> {
        use std::os::unix::ffi::OsStrExt;
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("repo");
        std::fs::create_dir(&root).unwrap();
        let binary = crate::audit::scanners::git_for_security_test(&root)?;
        if crate::audit::scanners::git_version(&binary).is_none_or(|v| v < (2, 31)) {
            return None; // GIT_CONFIG_COUNT needs Git 2.31+.
        }
        git(&root, &["init", "-q"]).await;
        std::fs::write(root.join("a.txt"), "a\n").unwrap();
        std::fs::write(root.join("b.txt"), "b\n").unwrap();
        commit(&root).await;
        std::fs::write(root.join("a.txt"), "changed\n").unwrap();
        std::fs::write(root.join("new.txt"), "new\n").unwrap();
        std::fs::write(root.join(".gitignore"), "ignored.txt\n").unwrap();
        std::fs::write(root.join("ignored.txt"), "ignored\n").unwrap();
        let fifo = temp.path().join("fifo");
        let fifo_c = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        // SAFETY: a valid NUL-terminated path; mkfifo only creates a node.
        assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) }, 0);
        git(&root, &["config", key, fifo.to_str().unwrap()]).await;
        Some((temp, root, binary))
    }

    /// Even with config validation bypassed, no scope read opens a FIFO
    /// named by `core.excludesFile` (`ls-files --exclude-standard`),
    /// `core.attributesFile` or `diff.orderFile` (`diff`), or
    /// `mailmap.file`: the runner's command-scoped overrides point them at
    /// the null device. Cancelling a read kills its process group, so a
    /// regression fails after 5 s instead of hanging.
    #[cfg(unix)]
    #[tokio::test]
    async fn scope_reads_never_open_fifo_path_keys_when_validation_is_bypassed() {
        for key in READ_TIME_PATH_KEYS {
            let Some((_temp, root, binary)) = repo_with_fifo_config(key).await else {
                return;
            };
            let git_dir = root.join(".git");
            let refused = super::super::intake::prepare_readonly_git(&root).await;
            assert!(refused.is_err(), "{key} must be refused by validation");

            let state = repo_state_with(&binary, &git_dir, &root);
            let state = tokio::time::timeout(FIFO_READ_BOUND, state)
                .await
                .unwrap_or_else(|_| panic!("{key}: repo_state blocked on a FIFO"))
                .unwrap_or_else(|error| panic!("{key}: {error}"));
            assert_eq!(state.clean, Some(false), "{key}");

            let selection = compute_with(&binary, &git_dir, &root, "HEAD");
            let selection = tokio::time::timeout(FIFO_READ_BOUND, selection)
                .await
                .unwrap_or_else(|_| panic!("{key}: diff scope blocked on a FIFO"))
                .unwrap_or_else(|error| panic!("{key}: {error}"));
            assert_eq!(
                selection.changed,
                BTreeSet::from(["a.txt".into(), "new.txt".into(), ".gitignore".into()]),
                "{key}"
            );

            let args = [
                "ls-files",
                "--others",
                "--ignored",
                "--exclude-standard",
                "-z",
                "--",
            ];
            let ignored = git_read(&binary, &git_dir, &root, &args);
            let ignored = tokio::time::timeout(FIFO_READ_BOUND, ignored)
                .await
                .unwrap_or_else(|_| panic!("{key}: ls-files blocked on a FIFO"))
                .unwrap_or_else(|error| panic!("{key}: {error}"));
            assert_eq!(ignored, "ignored.txt\0", "{key}");
        }
    }

    fn selection(paths: &[&str]) -> DiffSelection {
        DiffSelection {
            scope: DiffScope {
                mode: DiffScopeMode::Diff,
                base: "main".into(),
                merge_base: "a".repeat(40),
                head: "b".repeat(40),
                base_oid: "a".repeat(40),
                changed_files: paths.len(),
                worktree_changes: 0,
                untracked: 0,
                invalid_paths: 0,
                changed_during_scan: 0,
            },
            changed: paths.iter().map(|p| (*p).into()).collect(),
            tracked_dependencies: BTreeSet::from(["Cargo.lock".into()]),
            gitlinks: BTreeSet::new(),
        }
    }

    fn finding(engine: &str, kind: FindingKind, file: &str) -> Finding {
        Finding::candidate(
            engine,
            kind,
            super::super::schema::Severity::High,
            "fixture",
            file,
            None,
            "fixture",
            "rule",
            vec![],
        )
    }

    #[test]
    fn reconcile_unions_changes_and_reapplies_scope_idempotently() {
        let mut initial = selection(&["initial.rs", "both.rs"]);
        let mut final_selection = selection(&["late.rs", "both.rs"]);
        final_selection.scope.worktree_changes = 1;
        final_selection.scope.untracked = 1;
        let mut findings = vec![finding("semgrep", FindingKind::StaticAnalysis, "late.rs")];
        initial.annotate_findings(&mut findings);
        assert!(outside_diff_scope(&findings[0]));
        initial.reconcile(final_selection).unwrap();
        assert_eq!(
            initial.changed,
            BTreeSet::from(["initial.rs".into(), "both.rs".into(), "late.rs".into()])
        );
        assert_eq!(initial.scope.changed_during_scan, 1);
        assert_eq!(initial.scope.changed_files, 3);
        assert_eq!(initial.scope.worktree_changes, 1);
        assert_eq!(initial.scope.untracked, 1);
        initial.annotate_findings(&mut findings);
        initial.annotate_findings(&mut findings);
        assert!(!outside_diff_scope(&findings[0]));
        assert!(findings[0].evidence.is_empty());
        assert_eq!(
            serde_json::to_value(&initial.scope).unwrap()["changed_during_scan"],
            1
        );
        let old_json = serde_json::to_value(selection(&[]).scope).unwrap();
        assert!(old_json.get("changed_during_scan").is_none());
        assert_eq!(
            serde_json::from_value::<DiffScope>(old_json)
                .unwrap()
                .changed_during_scan,
            0
        );
    }

    #[test]
    fn reconcile_refuses_moved_revisions_without_mutating_scope() {
        for field in ["HEAD", "base", "merge-base"] {
            let mut initial = selection(&["initial.rs"]);
            let original_scope = initial.scope.clone();
            let mut final_selection = selection(&["late.rs"]);
            match field {
                "HEAD" => final_selection.scope.head = "c".repeat(40),
                "base" => final_selection.scope.base_oid = "c".repeat(40),
                _ => final_selection.scope.merge_base = "c".repeat(40),
            }
            let error = initial.reconcile(final_selection).unwrap_err();
            assert!(error.contains(field));
            assert!(!error.contains(".rs"));
            assert_eq!(initial.scope, original_scope);
            assert_eq!(initial.changed, BTreeSet::from(["initial.rs".into()]));
        }
    }

    #[test]
    fn reconcile_keeps_dependencies_untracked_in_either_snapshot_in_scope() {
        let advisory = finding(
            "cargo-audit",
            FindingKind::StaticAnalysis,
            "Cargo.lock (vulnerable 1.2.3)",
        );
        for initially_tracked in [false, true] {
            let mut initial = selection(&[]);
            let mut final_selection = selection(&[]);
            if initially_tracked {
                final_selection.tracked_dependencies.clear();
            } else {
                initial.tracked_dependencies.clear();
            }
            initial.reconcile(final_selection).unwrap();
            assert!(initial.contains_finding(&advisory));
        }
    }

    #[tokio::test]
    async fn ignored_lockfile_is_in_scope_but_tracked_unchanged_lockfile_is_not() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        git(root, &["init", "-q"]).await;
        std::fs::write(root.join("Cargo.toml"), "[workspace]\n").unwrap();
        std::fs::write(root.join(".gitignore"), "Cargo.lock\n").unwrap();
        std::fs::write(root.join("lib.rs"), "fn old() {}\n").unwrap();
        commit(root).await;
        std::fs::write(root.join("Cargo.lock"), "# generated lockfile\n").unwrap();
        std::fs::write(root.join("lib.rs"), "fn changed() {}\n").unwrap();
        let ignored = compute(root, "HEAD").await.unwrap();
        assert_eq!(ignored.changed, BTreeSet::from(["lib.rs".into()]));
        assert_eq!(
            ignored.tracked_dependencies,
            BTreeSet::from(["Cargo.toml".into()])
        );
        for (engine, kind, path) in [
            (
                "cargo-audit",
                FindingKind::DependencyVulnerability,
                "Cargo.lock (vulnerable 1.2.3)",
            ),
            (
                "cargo-audit",
                FindingKind::StaticAnalysis,
                "Cargo.lock (vulnerable 1.2.3)",
            ),
            (
                "osv-scanner",
                FindingKind::DependencyVulnerability,
                "Cargo.lock",
            ),
        ] {
            assert!(ignored.contains_finding(&finding(engine, kind, path)));
        }
        git(root, &["add", "-f", "Cargo.lock"]).await;
        commit(root).await;
        std::fs::write(root.join("lib.rs"), "fn changed_again() {}\n").unwrap();
        let tracked = compute(root, "HEAD").await.unwrap();
        assert_eq!(tracked.changed, BTreeSet::from(["lib.rs".into()]));
        assert!(tracked.tracked_dependencies.contains("Cargo.lock"));
        assert!(!tracked.contains_finding(&finding(
            "cargo-audit",
            FindingKind::DependencyVulnerability,
            "Cargo.lock (vulnerable 1.2.3)"
        )));
    }

    #[test]
    fn cargo_advisories_gate_on_lockfile_and_manifest_changes_without_changing_identity() {
        let original = finding(
            "cargo-audit",
            FindingKind::DependencyVulnerability,
            "Cargo.lock (vulnerable 1.2.3)",
        );
        assert_eq!(scope_path(&original), Some("Cargo.lock"));
        for path in ["Cargo.lock", "Cargo.toml", "workspace/member/Cargo.toml"] {
            let mut findings = vec![original.clone()];
            // A previous annotation must not survive a newly in-scope selection.
            selection(&["unrelated.rs"]).annotate_findings(&mut findings);
            assert!(outside_diff_scope(&findings[0]));
            selection(&[path]).annotate_findings(&mut findings);
            let f = &findings[0];
            assert!(!outside_diff_scope(f));
            assert_eq!(f.file, original.file);
            assert_eq!(f.id, original.id);
            assert_eq!(f.root_fingerprint, original.root_fingerprint);
            let gate: super::super::gate::GateCondition = "severity>=high count>0".parse().unwrap();
            assert!(gate.evaluate(&findings).failed);
            let summary = super::super::schema::Summary::from_findings(
                &findings,
                1,
                0,
                super::super::schema::GatePolicy::default(),
                &[],
            );
            assert_eq!(summary.gate_counts().high, 1);
        }
    }

    #[test]
    fn scanner_scope_paths_and_unknown_shapes_are_conservative() {
        for (engine, kind) in [
            ("semgrep", FindingKind::StaticAnalysis),
            ("gitleaks", FindingKind::Secret),
        ] {
            for path in ["src/a.rs", "./src/a.rs", "src/my file.rs"] {
                let f = finding(engine, kind, path);
                let canonical = path.trim_start_matches("./");
                assert_eq!(scope_path(&f), Some(canonical));
                assert!(selection(&[canonical]).contains_finding(&f));
                assert!(!selection(&["unrelated.rs"]).contains_finding(&f));
            }
            for path in [
                "",
                "/repo/src/a.rs",
                "../a.rs",
                "src/\u{fffd}.rs",
                "C:\\a.rs",
            ] {
                assert!(selection(&[]).contains_finding(&finding(engine, kind, path)));
            }
        }
        for path in ["package-lock.json", "sub/poetry.lock"] {
            let f = finding("osv-scanner", FindingKind::DependencyVulnerability, path);
            assert_eq!(scope_path(&f), Some(path));
            assert!(selection(&[path]).contains_finding(&f));
        }
        for engine in ["cargo-audit", "osv-scanner"] {
            for path in [
                "unknown package",
                "Cargo.lock (broken",
                "Cargo.lock (bad)",
                "Cargo.lock (name version extra)",
                "pkg@1.2.3",
                "../Cargo.lock",
            ] {
                let f = finding(engine, FindingKind::DependencyVulnerability, path);
                assert!(scope_path(&f).is_none());
                assert!(selection(&[]).contains_finding(&f));
            }
        }
    }

    #[tokio::test]
    async fn ignored_intake_count_uses_shared_filter_and_fails_closed() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        assert!(ignored_intake_count(root).await.is_err());
        git(root, &["init", "-q"]).await;
        std::fs::write(root.join(".gitignore"), "*.rs\ntarget/\nexcluded/\n*.bin\n").unwrap();
        for path in ["target", "excluded", "src"] {
            std::fs::create_dir(root.join(path)).unwrap();
        }
        for file in ["target/a.rs", "excluded/a.rs", "src/a.rs", "a.bin"] {
            std::fs::write(root.join(file), "source").unwrap();
        }
        assert_eq!(ignored_intake_count(root).await.unwrap(), 2);
        // Count overflow is presence even when every path would be filtered.
        for i in 0..10_001 {
            std::fs::write(root.join(format!("target/{i}.rs")), "").unwrap();
        }
        assert_eq!(ignored_intake_count(root).await.unwrap(), 10_001);
    }

    #[tokio::test]
    async fn includes_staged_unstaged_cancelled_and_untracked_but_not_ignored() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        git(root, &["init", "-q"]).await;
        for file in ["staged.rs", "unstaged.rs", "cancelled.rs", "clean.rs"] {
            std::fs::write(root.join(file), "old\n").unwrap();
        }
        std::fs::write(root.join(".gitignore"), "ignored.rs\n").unwrap();
        commit(root).await;
        let head = git(root, &["rev-parse", "HEAD"]).await.trim().to_owned();
        for file in ["staged.rs", "cancelled.rs"] {
            std::fs::write(root.join(file), "new\n").unwrap();
        }
        git(root, &["add", "staged.rs", "cancelled.rs"]).await;
        std::fs::write(root.join("cancelled.rs"), "old\n").unwrap();
        std::fs::write(root.join("unstaged.rs"), "new\n").unwrap();
        std::fs::write(root.join("untracked 測試.rs"), "new\n").unwrap();
        std::fs::write(root.join("ignored.rs"), "new\n").unwrap();
        let result = compute(root, &head).await.unwrap();
        assert_eq!(result.scope.head, head);
        assert_eq!(result.scope.base_oid, head);
        assert_eq!(result.scope.worktree_changes, 3);
        assert_eq!(result.scope.untracked, 1);
        assert_eq!(
            result.changed,
            BTreeSet::from([
                "staged.rs".into(),
                "unstaged.rs".into(),
                "cancelled.rs".into(),
                "untracked 測試.rs".into(),
            ])
        );
        let json = serde_json::to_value(&result.scope).unwrap();
        assert_eq!(json["head"], head);
        assert_eq!(json["worktree_changes"], 3);
        assert_eq!(json["untracked"], 1);
    }

    #[tokio::test]
    async fn ignores_replace_objects_and_refuses_grafts() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        git(root, &["init", "-q"]).await;
        std::fs::write(root.join("a.rs"), "old\n").unwrap();
        commit(root).await;
        let base = git(root, &["rev-parse", "HEAD"]).await.trim().to_owned();
        std::fs::write(root.join("Cargo.lock"), "vulnerable\n").unwrap();
        commit(root).await;
        let expected = compute(root, &base).await.unwrap();
        git(root, &["replace", "HEAD", &base]).await;
        let actual = compute(root, &base).await.unwrap();
        assert_eq!(actual.changed, expected.changed);
        assert!(actual.changed.contains("Cargo.lock"));
        assert_eq!(actual.scope.head, expected.scope.head);
        assert_eq!(actual.scope.merge_base, expected.scope.merge_base);
        std::fs::write(root.join(".git/info/grafts"), "").unwrap();
        assert!(
            compute(root, &base)
                .await
                .unwrap_err()
                .contains("info/grafts")
        );
    }

    #[test]
    fn invalid_path_error_only_reports_count() {
        let error =
            parse_changed_paths("../private\0src/control\n.rs\0src/\u{fffd}.rs\0").unwrap_err();
        assert_eq!(
            error,
            "diff scope refused: 3 invalid repo-relative changed paths"
        );
        assert!(parse_changed_paths("unterminated").is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn refuses_unsafe_and_non_utf8_names_in_every_change_source() {
        use std::os::unix::ffi::OsStrExt;
        let mut names = vec![std::ffi::OsStr::new("private\nname.rs")];
        let non_utf8_name = std::ffi::OsStr::from_bytes(b"secret-\xff.rs");
        let probe = tempfile::tempdir().unwrap();
        std::fs::write(probe.path().join(names[0]), "probe\n").unwrap();
        // APFS and some sandboxes reject non-UTF-8 names, even in a writable directory.
        match std::fs::write(probe.path().join(non_utf8_name), "probe\n") {
            Ok(()) => names.push(non_utf8_name),
            Err(error)
                if error.kind() == std::io::ErrorKind::InvalidInput
                    || matches!(error.raw_os_error(), Some(libc::EILSEQ | libc::EPERM)) => {}
            Err(error) => panic!("unexpected non-UTF-8 filename probe error: {error}"),
        }
        for source in ["committed", "staged", "unstaged", "untracked"] {
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path();
            git(root, &["init", "-q"]).await;
            std::fs::write(root.join("ok.rs"), "ok\n").unwrap();
            if source == "unstaged" {
                for name in &names {
                    std::fs::write(root.join(name), "old\n").unwrap();
                }
            }
            commit(root).await;
            let base = git(root, &["rev-parse", "HEAD"]).await.trim().to_owned();
            for name in &names {
                std::fs::write(root.join(name), "new\n").unwrap();
            }
            if source == "committed" {
                commit(root).await;
            }
            if source == "staged" {
                git(root, &["add", "--all"]).await;
            }
            let error = compute(root, &base).await.unwrap_err();
            assert_eq!(
                error,
                format!(
                    "diff scope refused: {} invalid repo-relative changed paths",
                    names.len()
                ),
                "{source}"
            );
        }
    }
}
