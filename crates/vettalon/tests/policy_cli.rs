use serde_json::{Value, json};
use std::{
    fs,
    path::Path,
    process::{Command, Output},
};
use vettalon::audit::schema::{GatePolicy, Summary};

fn run(root: &Path, args: &[&str]) -> Output {
    let home = tempfile::tempdir().unwrap();
    let home_path = home.path().canonicalize().unwrap();
    let index = home_path.join("mal-index");
    fs::create_dir(&index).unwrap();
    let index_bytes = json!({
        "schema": 1, "ecosystem": "npm", "source_url": "https://example.invalid/index",
        "archive_sha256": "000000000000", "archive_bytes": 0, "sha256_pinned": false,
        "fetched_at": "2026-12-01T00:00:00Z", "licence": "test",
        "entries": [{"id":"MAL-2026-0001","name":"waiver-fixture","versions":["1.2.3"],"all_versions":false}]
    }).to_string();
    fs::write(index.join("npm.json"), &index_bytes).unwrap();
    fs::write(
        index.join("npm.json.sha256"),
        vettalon::audit::schema::sha256_hex(index_bytes.as_bytes()),
    )
    .unwrap();
    Command::new(env!("CARGO_BIN_EXE_vettalon"))
        .args(args)
        .current_dir(root)
        .env("VETTALON_HOME", &home_path)
        .env("VETTALON_TOOLCHAIN_HOME", &home_path)
        .output()
        .unwrap()
}

fn status(output: &Output, expected: i32) {
    assert_eq!(
        output.status.code(),
        Some(expected),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn json_stdout(output: Output, expected: i32) -> Value {
    status(&output, expected);
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn policy_cli_projects_audits_and_ignores_automatic_policy_on_request() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let policy = root.join("vettalon.policy.toml");
    fs::write(&policy, "schema_version = 1\n[allowlist]\npackages = []").unwrap();
    fs::write(
        root.join("package.json"),
        r#"{"dependencies":{"fixture-module":"1.2.3"}}"#,
    )
    .unwrap();
    let deps = json_stdout(run(&root, &["deps-check", "--format", "json"]), 1);
    assert_eq!(deps["policy_source"], "repository");
    assert!(
        deps["decisions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["outcome"] == "blocked")
    );
    let disabled = json_stdout(
        run(&root, &["deps-check", "--no-policy", "--format", "json"]),
        0,
    );
    assert!(disabled.get("policy_source").is_none());

    let fixture = json!({
        "schema_version":3,"repo":root,"started_at":"2026-12-24T00:00:00Z","profile":{"mode":"quick"},
        "engines_run":[],"engines_missing":[],"findings":[],
        "summary":Summary::from_findings(&[], 0, 0, GatePolicy::default(), &[])
    });
    fs::write(root.join("report.json"), fixture.to_string()).unwrap();
    fs::write(
        &policy,
        "schema_version = 1\n[verification_gate]\nrequire_signed = true",
    )
    .unwrap();
    status(
        &run(&root, &["verification", "gate", "--report", "report.json"]),
        2,
    );
    let sarif = json_stdout(
        run(
            &root,
            &[
                "verification",
                "gate",
                "--report",
                "report.json",
                "--require-signed=false",
                "--format",
                "sarif",
            ],
        ),
        0,
    );
    assert!(sarif["runs"][0]["properties"]["policy_digest"].is_string());

    fs::write(&policy, "schema_version = 9").unwrap();
    status(&run(&root, &["scan", "."]), 2);
    status(
        &run(&root, &["toolchain", "audit", "--scope", "project"]),
        2,
    );
}

#[cfg(unix)]
#[test]
fn policy_cli_checks_actual_mcp_identity() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    fs::create_dir(root.join("bin")).unwrap();
    let launcher = b"local launcher fixture";
    use std::os::unix::fs::PermissionsExt;
    fs::write(root.join("bin/npx"), launcher).unwrap();
    fs::set_permissions(root.join("bin/npx"), fs::Permissions::from_mode(0o700)).unwrap();
    let mcp = root.join(".mcp.json");
    fs::write(
        &mcp,
        r#"{"mcpServers":{"tool":{"command":"./bin/npx","args":["fixture-module@1.2.3"]}}}"#,
    )
    .unwrap();
    let argv = ["fixture-module@1.2.3"];
    let args_hash = vettalon::policy::canonical_digest(&argv).unwrap();
    let executable_hash = vettalon::audit::schema::sha256_hex(launcher);
    fs::write(
        root.join("vettalon.policy.toml"),
        format!(
            r#"
schema_version = 1
[[allowlist.mcp]]
name = "tool"
executable = "bin/npx"
executable_sha256 = "{executable_hash}"
args_sha256 = "{args_hash}"
[allowlist.mcp.package]
ecosystem = "npm"
name = "fixture-module"
version = "1.2.3"
"#
        ),
    )
    .unwrap();
    let args = [
        "toolchain",
        "audit",
        "--scope",
        "project",
        "--fail-on",
        "none",
        "--format",
        "json",
    ];
    let allowed = json_stdout(run(&root, &args), 0);
    assert!(
        allowed["decisions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["outcome"] == "allowed")
    );
    fs::write(
        &mcp,
        r#"{"mcpServers":{"tool":{"command":"./bin/npx","args":["other-module@1.2.3"]}}}"#,
    )
    .unwrap();
    let blocked = json_stdout(run(&root, &args), 1);
    assert!(
        blocked["decisions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["outcome"] == "blocked")
    );
    fs::write(
        &mcp,
        r#"{"mcpServers":{"tool":{"command":"./bin/npx","args":["fixture-module"]}}}"#,
    )
    .unwrap();
    status(&run(&root, &args), 2);
}

#[test]
fn dependency_decisions_have_stable_subjects_and_consistent_formats() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    fs::write(
        root.join("package.json"),
        r#"{"dependencies":{"fixture-module":"1.2.3","second-module":"2.3.4"}}"#,
    )
    .unwrap();
    fs::write(
        root.join("vettalon.policy.toml"),
        r#"schema_version = 1
[[denylist.packages]]
ecosystem = "npm"
name = "fixture-module"
version = "1.2.3"
"#,
    )
    .unwrap();
    let json = json_stdout(run(&root, &["deps-check", "--format", "json"]), 1);
    let sarif = json_stdout(run(&root, &["deps-check", "--format", "sarif"]), 1);
    let properties = &sarif["runs"][0]["properties"];
    assert_eq!(json["policy_result"], properties["policy_result"]);
    assert_eq!(json["policy_result"]["exit_code"], 1);
    assert_eq!(json["decisions"], properties["decisions"]);
    for (package, outcome) in [
        ("npm:fixture-module", "blocked"),
        ("npm:second-module", "not_denied"),
    ] {
        assert!(
            json["decisions"]
                .as_array()
                .unwrap()
                .iter()
                .any(|value| value["subject"] == package && value["outcome"] == outcome)
        );
    }
    let text = run(&root, &["deps-check"]);
    status(&text, 1);
    assert!(String::from_utf8_lossy(&text.stdout).contains("Policy verdict: blocked (exit 1)"));
}

#[test]
fn scan_projects_one_effective_result_to_json_sarif_and_saved_copy() {
    let temp = tempfile::tempdir().unwrap();
    let project = temp.path().join("repo");
    let home = temp.path().join("state");
    fs::create_dir(&project).unwrap();
    fs::create_dir(&home).unwrap();
    fs::write(
        project.join("vettalon.policy.toml"),
        "schema_version = 1\n[verification_gate]\nmin_severity = 'medium'",
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_vettalon"))
        .current_dir(temp.path())
        .env("VETTALON_HOME", &home)
        .args([
            "scan",
            "repo",
            "--gate",
            "verified-only",
            "--save",
            "--report",
            "audit.json",
            "--sarif",
            "audit.sarif",
        ])
        .output()
        .unwrap();
    status(&output, 0);
    assert!(String::from_utf8_lossy(&output.stdout).contains("Policy verdict: passed (exit 0)"));
    let audit: Value =
        serde_json::from_slice(&fs::read(temp.path().join("audit.json")).unwrap()).unwrap();
    let sarif: Value =
        serde_json::from_slice(&fs::read(temp.path().join("audit.sarif")).unwrap()).unwrap();
    let saved_path = fs::read_dir(home.join("reports"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let saved: Value = serde_json::from_slice(&fs::read(saved_path).unwrap()).unwrap();
    let result = &audit["policy_result"];
    assert_eq!(result["exit_code"], 0);
    assert_eq!(result["thresholds"]["min_severity"], "medium");
    assert_eq!(result["thresholds"]["fail_on"], "none");
    assert_eq!(result["evidence_gate"], "pass");
    assert_eq!(result, &saved["policy_result"]);
    assert_eq!(result, &sarif["runs"][0]["properties"]["policy_result"]);
    fs::write(
        project.join("vettalon.policy.toml"),
        "schema_version = 1\n[verification_gate]\nrequire_signed = true",
    )
    .unwrap();
    let output = run(temp.path(), &["scan", "repo", "--gate", "verified-only"]);
    status(&output, 2);
    assert!(String::from_utf8_lossy(&output.stderr).contains("--gate-pubkey"));
}

#[cfg(unix)]
struct AuditFixture {
    temp: tempfile::TempDir,
}

#[cfg(unix)]
impl AuditFixture {
    fn new(policy: &str) -> Self {
        use std::os::unix::fs::PermissionsExt;

        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        fs::create_dir_all(root.join("repo/src")).unwrap();
        fs::create_dir(root.join("bin")).unwrap();
        fs::create_dir(root.join("state")).unwrap();
        fs::write(root.join("repo/src/main.rs"), "fn main() {}\n").unwrap();
        fs::write(root.join("state/config.toml"), "model = []\n").unwrap();
        fs::write(root.join("repo/vettalon.policy.toml"), policy).unwrap();
        let scanner = root.join("bin/gitleaks");
        fs::write(
            &scanner,
            r#"#!/bin/sh
while [ "$#" -gt 0 ]; do
    if [ "$1" = '--report-path' ]; then
        shift
        printf '%s' '[{"File":"src/main.rs","StartLine":1,"RuleID":"fixture","Description":"Synthetic finding"}]' > "$1"
        exit 0
    fi
    shift
done
exit 1
"#,
        )
        .unwrap();
        fs::set_permissions(scanner, fs::Permissions::from_mode(0o700)).unwrap();
        Self { temp }
    }

    fn scan(&self, extra: &[&str]) -> Output {
        let root = self.temp.path();
        Command::new(env!("CARGO_BIN_EXE_vettalon"))
            .current_dir(root)
            .env("PATH", root.join("bin"))
            .env("VETTALON_HOME", root.join("state"))
            .args(["--lang", "en", "scan", "repo", "--report", "audit.json"])
            .args(extra)
            .output()
            .unwrap()
    }

    fn read(&self, name: &str) -> Value {
        serde_json::from_slice(&fs::read(self.temp.path().join(name)).unwrap()).unwrap()
    }
}

#[cfg(unix)]
#[test]
fn audit_policy_gate_reports_raw_and_effective_counts() {
    let waiver = r#"schema_version = 1
[[waivers]]
id = "approved"
rule_id = "fixture"
reason = "Test fixture waiver"
expires_at = "2099-01-01T00:00:00Z""#;
    let escalation = "schema_version = 1\n[scan.rules.fixture]\nseverity = 'critical'";
    for (policy, expression, raw_count, effective_count, code) in [
        (waiver, "severity>=high count>0", 1, 0, 0),
        (escalation, "severity>=critical count>0", 0, 1, 1),
    ] {
        for verified in [false, true] {
            let fixture = AuditFixture::new(policy);
            let mut args = vec!["--gate", expression, "--save", "--sarif", "audit.sarif"];
            if verified {
                args.extend(["--gate", "verified-only"]);
            }
            let output = fixture.scan(&args);
            status(&output, code);
            let stdout = String::from_utf8_lossy(&output.stdout);
            let primary = fixture.read("audit.json");
            let sarif = fixture.read("audit.sarif");
            let saved_path = fs::read_dir(fixture.temp.path().join("state/reports"))
                .unwrap()
                .next()
                .unwrap()
                .unwrap()
                .path();
            let saved: Value = serde_json::from_slice(&fs::read(saved_path).unwrap()).unwrap();
            let properties = &sarif["runs"][0]["properties"];
            let result = &primary["policy_result"];
            let condition = &result["gate_conditions"][0];
            let raw = &primary["summary"]["policy"][0];
            assert_eq!(raw["count"], raw_count);
            assert_eq!(raw["failed"], raw_count > 0);
            assert_eq!(condition["count"], effective_count);
            assert_eq!(condition["failed"], code == 1);
            assert_eq!(condition["condition"], raw["condition"]);
            assert_eq!(result["exit_code"], code);
            let label = if code == 1 { "fail" } else { "pass" };
            let expression = condition["expr"].as_str().unwrap();
            assert!(stdout.contains(&format!(
                "[{label}] {expression} — {effective_count} matched"
            )));
            assert_eq!(result, &saved["policy_result"]);
            assert_eq!(result, &properties["policy_result"]);
            assert_eq!(primary["findings"], saved["findings"]);
            assert_eq!(primary["findings"].as_array().unwrap().len(), 1);
            assert_eq!(primary["findings"][0]["severity"], "high");
            assert_eq!(primary["findings"][0]["rule_id"], "fixture");
            for report in [primary, saved] {
                let report = serde_json::from_value(report).unwrap();
                let errors = vettalon::audit::validation_errors(&report);
                assert!(errors.is_empty(), "{errors:?}");
            }
            if verified {
                let gate = &properties["vettalon"]["verification_gate"];
                assert_eq!(gate["total_active_findings"], 1);
                assert_eq!(
                    gate["total_active_findings"].as_u64().unwrap(),
                    gate["verified_backed_count"].as_u64().unwrap()
                        + gate["unverified_denominator"].as_u64().unwrap()
                );
            }
        }
    }
}

#[cfg(unix)]
#[test]
fn audit_deep_unavailable_reports_one_diagnostic_with_the_final_exit() {
    let fixture = AuditFixture::new("schema_version = 1");
    for (verified, allow, threshold, code) in [
        (false, false, "high", 4),
        (true, false, "high", 2),
        (false, true, "high", 1),
        (true, true, "high", 1),
        (false, true, "critical", 0),
        (true, true, "critical", 0),
    ] {
        let mut args = vec!["--profile", "deep", "--fail-on", threshold];
        if verified {
            args.extend(["--gate", "verified-only"]);
        }
        if allow {
            args.push("--allow-incomplete");
        }
        let output = fixture.scan(&args);
        status(&output, code);
        let stderr = String::from_utf8_lossy(&output.stderr);
        let messages: Vec<_> = stderr
            .lines()
            .filter(|line| line.to_ascii_lowercase().contains("no ai engine could run"))
            .collect();
        assert_eq!(messages.len(), 1, "{stderr}");
        assert!(messages[0].contains(&format!("exit {code}")), "{stderr}");
        let report = fixture.read("audit.json");
        assert_eq!(report["run_status"], "incomplete");
        assert_eq!(report["incomplete_reason"], "engine_unavailable");
        assert_eq!(report["policy_result"]["exit_code"], code);
        if verified {
            assert_eq!(
                report["policy_result"]["evidence_gate"],
                if allow { "pass" } else { "incomplete" }
            );
        }
    }
}

#[cfg(unix)]
#[test]
fn package_wrapper_symlink_classes_must_agree() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    fs::create_dir(root.join("bin")).unwrap();
    for name in ["node", "uvx"] {
        let path = root.join("bin").join(name);
        fs::write(&path, b"fixture").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    }
    symlink("node", root.join("bin/npx")).unwrap();
    symlink("uvx", root.join("bin/alias")).unwrap();
    fs::write(
        root.join("vettalon.policy.toml"),
        "schema_version = 1\n[allowlist]\nmcp = []",
    )
    .unwrap();
    for command in ["./bin/npx", "./bin/alias"] {
        fs::write(
            root.join(".mcp.json"),
            json!({"mcpServers":{"fixture":{
                "command":command,"args":["fixture-module@1.2.3"]
            }}})
            .to_string(),
        )
        .unwrap();
        let report = json_stdout(
            run(
                &root,
                &[
                    "toolchain",
                    "audit",
                    "--scope",
                    "project",
                    "--format",
                    "json",
                ],
            ),
            2,
        );
        assert!(
            report["decisions"]
                .as_array()
                .unwrap()
                .iter()
                .any(|decision| decision["outcome"] == "indeterminate"
                    && decision["rationale"]
                        == "MCP wrapper name and resolved launcher class differ")
        );
    }
}

#[cfg(unix)]
#[test]
fn toolchain_package_waiver_preserves_raw_findings_and_agrees_across_formats() {
    use std::os::unix::fs::PermissionsExt;
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let launcher = root.join("npx");
    fs::write(&launcher, b"fixture").unwrap();
    fs::set_permissions(&launcher, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(
        root.join(".mcp.json"),
        r#"{"mcpServers":{"fixture":{"command":"./npx","args":["waiver-fixture@1.2.3"]}}}"#,
    )
    .unwrap();
    let file = root.join("vettalon.policy.toml");
    fs::write(
        &file,
        r#"schema_version = 1
[toolchain.rules.MC002]
severity = "critical"
[[waivers]]
id = "approved-fixture"
rule_id = "MC002"
reason = "Synthetic policy CLI fixture"
expires_at = "2099-01-01T00:00:00Z"
package = "waiver-fixture"
"#,
    )
    .unwrap();
    let json = json_stdout(
        run(
            &root,
            &[
                "toolchain",
                "audit",
                "--scope",
                "project",
                "--format",
                "json",
            ],
        ),
        0,
    );
    let sarif = json_stdout(
        run(
            &root,
            &[
                "toolchain",
                "audit",
                "--scope",
                "project",
                "--format",
                "sarif",
            ],
        ),
        0,
    );
    assert_eq!(json["applied_waivers"], json!(["approved-fixture"]));
    assert_eq!(
        json["policy_result"],
        sarif["runs"][0]["properties"]["policy_result"]
    );
    assert!(
        json["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|finding| finding["rule"] == "MC002")
    );
    let text = run(&root, &["toolchain", "audit", "--scope", "project"]);
    status(&text, 0);
    assert!(String::from_utf8_lossy(&text.stdout).contains("Policy verdict: passed (exit 0)"));
    fs::write(
        file,
        "schema_version = 1\n[toolchain.rules.MC002]\nseverity = 'critical'",
    )
    .unwrap();
    let blocked = json_stdout(
        run(
            &root,
            &[
                "toolchain",
                "audit",
                "--scope",
                "project",
                "--fail-on",
                "critical",
                "--format",
                "json",
            ],
        ),
        1,
    );
    assert_eq!(blocked["policy_result"]["verdict"], "blocked");
}
