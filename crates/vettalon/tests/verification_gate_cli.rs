use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::{Value, json};
use vettalon::audit::{
    schema::{EvidenceItem, EvidenceKind, Finding, FindingKind, GatePolicy, Severity, Summary},
    verification::{CompileInput, HostObservations, VerificationEvent, compile_ir},
};
use vettalon_contract::verification::{BackendKind, CleanupState, ReplayGrade, TamperSignal};

struct Fixture {
    dir: tempfile::TempDir,
    finding: Finding,
}

impl Fixture {
    fn new() -> Self {
        let mut finding = Finding::candidate(
            "semgrep",
            FindingKind::StaticAnalysis,
            Severity::High,
            "Synthetic observation",
            "src/main.py",
            Some(1),
            "",
            "synthetic-rule",
            Vec::new(),
        );
        finding.cwe = Some("CWE-22".into());
        finding.file_hash = Some("b".repeat(64));
        Self {
            dir: tempfile::tempdir().unwrap(),
            finding,
        }
    }

    fn write(&self, path: &str, value: &Value) -> PathBuf {
        let path = self.dir.path().canonicalize().unwrap().join(path);
        std::fs::write(&path, value.to_string()).unwrap();
        path
    }

    fn report(&self) -> Value {
        json!({
            "schema_version": 3, "repo": self.dir.path(),
            "started_at": "2026-12-24T00:00:00Z", "profile": {"mode": "quick"},
            "engines_run": [], "engines_missing": [],
            "summary": Summary::from_findings(std::slice::from_ref(&self.finding), 0, 0, GatePolicy::default(), &[]),
            "findings": [self.finding]
        })
    }

    fn event(&self, edit: impl FnOnce(&mut CompileInput, &mut HostObservations)) -> Value {
        let mut input = CompileInput {
            finding_id: self.finding.id.clone(),
            file: self.finding.file.clone(),
            line: self.finding.line,
            symbol: "fixture".into(),
            cwe: "CWE-22".into(),
            runtime: None,
            source_sha256: "a".repeat(64),
            target_file_sha256: "b".repeat(64),
            target_plan_sha256: "c".repeat(64),
            harness_sha256: "d".repeat(64),
        };
        let mut observations = HostObservations {
            sandbox_limits: None,
            backend_kind: BackendKind::Docker,
            backend_identity: format!("sha256:{}", "a".repeat(64)),
            platform: "linux/container".into(),
            challenge_commitment: "e".repeat(64),
            capture_complete: true,
            cleanup: CleanupState::Confirmed,
            tampering: Vec::new(),
            effect_observed: Some(true),
            benign_control: Some(true),
            fresh_challenge_control: Some(true),
            exit_code: Some(0),
            transcript_sha256: Some("f".repeat(64)),
            replay_grade: ReplayGrade::Semantic,
        };
        edit(&mut input, &mut observations);
        serde_json::to_value(
            VerificationEvent::from_host_observations(compile_ir(&input).unwrap(), observations)
                .unwrap(),
        )
        .unwrap()
    }
}

fn run(report: &Path, receipts: &[&Path], args: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_vettalon"));
    command
        .args(["verification", "gate", "--report"])
        .arg(report);
    if !args.contains(&"--format") {
        command.args(["--format", "json"]);
    }
    for receipt in receipts {
        command.arg("--receipts").arg(receipt);
    }
    command.args(args).output().unwrap()
}

fn result(output: Output, expected: i32) -> Value {
    assert_eq!(
        output.status.code(),
        Some(expected),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn legacy_quick_report_retains_incomplete_markers_and_explicit_reasons() {
    let fixture = Fixture::new();
    let regular: Value =
        serde_json::from_str(include_str!("fixtures/legacy-quick-report.json")).unwrap();
    let mut unrecorded = regular.clone();
    unrecorded["incomplete"] = json!(true);
    let mut explicit = unrecorded.clone();
    explicit["incomplete_reason"] = json!("units_failed");
    for (report, code, verdict, reasons) in [
        (regular, 0, "pass", json!([])),
        (
            unrecorded,
            2,
            "incomplete",
            json!(["report:legacy_incomplete_reason_unrecorded"]),
        ),
        (explicit, 2, "incomplete", json!(["report:units_failed"])),
    ] {
        let path = fixture.write("legacy-quick.json", &report);
        let gate = result(run(&path, &[], &[]), code);
        assert_eq!(gate["gate_verdict"], verdict);
        assert_eq!(gate["incomplete_reasons"], reasons);
        assert_eq!(gate["total_active_findings"], 1);
        assert_eq!(gate["verified_backed_count"], 0);
        assert_eq!(gate["unverified_denominator"], 1);
    }
}

#[test]
fn schema_v3_verified_event_blocks_and_respects_thresholds() {
    let fixture = Fixture::new();
    let report = fixture.write("report.json", &fixture.report());
    let receipt = fixture.write("receipt.json", &fixture.event(|_, _| {}));
    let gate = result(run(&report, &[&receipt], &[]), 1);
    assert_eq!(gate["schema"], "vettalon.gate/1");
    assert_eq!(gate["rules_version"], "vg-rules-1");
    assert_eq!(gate["verified_backed_count"], 1);
    assert_eq!(gate["unverified_denominator"], 0);
    assert_eq!(gate["findings"][0]["trust_tier"], "differential_verified");
    assert_eq!(
        result(
            run(&report, &[&receipt], &["--min-severity", "critical"]),
            0
        )["verified_backed_count"],
        1
    );
}

#[test]
fn adversarial_receipts_produce_specific_rejections() {
    let fixture = Fixture::new();
    let report = fixture.write("report.json", &fixture.report());
    let cases = [
        (
            "missing_fresh_nonce_rerun",
            fixture.event(|_, o| o.fresh_challenge_control = None),
        ),
        (
            "missing_negative_control",
            fixture.event(|_, o| o.benign_control = None),
        ),
        (
            "incomplete_capture",
            fixture.event(|_, o| o.capture_complete = false),
        ),
        (
            "tamper_signals",
            fixture.event(|_, o| o.tampering.push(TamperSignal::VerdictChannelForgery)),
        ),
        (
            "source_hash_mismatch",
            fixture.event(|i, _| i.target_file_sha256 = "d".repeat(64)),
        ),
        (
            "finding_binding_mismatch",
            fixture.event(|i, _| i.file = "src/other.py".into()),
        ),
        (
            "pattern_demo",
            json!({"finding_id": fixture.finding.id, "level": "pattern_demo"}),
        ),
        (
            "unsupported_receipt",
            json!({"finding_id": fixture.finding.id, "origin":"operator_supplied","exit_code":0}),
        ),
    ];
    for (reason, value) in cases {
        let receipt = fixture.write("receipt.json", &value);
        let gate = result(run(&report, &[&receipt], &[]), 0);
        assert_eq!(gate["verified_backed_count"], 0);
        assert_eq!(gate["unverified_denominator"], 1);
        assert!(
            gate["rejected_receipts"][0]["reasons"]
                .as_array()
                .unwrap()
                .contains(&json!(reason)),
            "{gate}"
        );
    }
}

#[test]
fn report_only_evidence_and_historical_schema() {
    let mut fixture = Fixture::new();
    for (kind, detail, trust) in [
        (EvidenceKind::StaticHit, "static", "static_only"),
        (
            EvidenceKind::AdversarialReview,
            "plausible: fixture",
            "refuter_reviewed",
        ),
        (EvidenceKind::PocTranscript, "effect=true", "pattern_demo"),
        (
            EvidenceKind::PocOracle,
            "poc_oracle: effect=true control=none rerun=true nonce_bound=true rejected=none",
            "static_only",
        ),
    ] {
        fixture.finding.evidence = vec![EvidenceItem {
            kind,
            detail: detail.into(),
            source: "fixture".into(),
            recorded_at: "2026-12-24T00:00:00Z".into(),
        }];
        let mut report = fixture.report();
        report.as_object_mut().unwrap().remove("schema_version");
        let report = fixture.write("legacy.json", &report);
        let gate = result(run(&report, &[], &[]), 0);
        assert_eq!(gate["findings"][0]["trust_tier"], trust);
        assert_eq!(gate["unverified_denominator"], 1);
    }
}

#[test]
fn incomplete_reasons_and_sarif_preserve_the_report() {
    let fixture = Fixture::new();
    let mut report = fixture.report();
    report["run_status"] = json!("incomplete");
    report["incomplete_reason"] = json!("units_failed");
    let report = fixture.write("report.json", &report);
    let receipt = fixture.write("proof.json", &fixture.event(|_, _| {}));
    let gate = result(run(&report, &[&receipt], &[]), 2);
    assert_eq!(gate["incomplete_reasons"], json!(["report:units_failed"]));
    let sarif = result(
        run(
            &report,
            &[&receipt],
            &["--allow-incomplete", "--format", "sarif"],
        ),
        1,
    );
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(
        sarif["runs"][0]["properties"]["vettalon"]["verification_gate"]["verified_backed_count"],
        1
    );
    let finding = &sarif["runs"][0]["results"][0];
    assert_eq!(
        finding["properties"]["vettalon"]["trust_tier"],
        "differential_verified"
    );
    assert_eq!(finding["ruleId"], "synthetic-rule");
    let complete = fixture.write("complete.json", &fixture.report());
    let receipt = fixture.write("partial.json", &json!({"incomplete": true}));
    assert_eq!(
        result(run(&complete, &[&receipt], &[]), 2)["gate_verdict"],
        "incomplete"
    );
    assert_eq!(
        result(run(&complete, &[&receipt], &["--allow-incomplete"]), 0)["gate_verdict"],
        "pass"
    );
}

#[cfg(unix)]
#[test]
fn strips_controls_and_rejects_symlinks_and_existing_output() {
    let fixture = Fixture::new();
    let report = fixture.write("report.json", &fixture.report());
    let receipt = fixture.write("bad\u{1b}\u{202e}.json", &json!({}));
    let gate = result(run(&report, &[&receipt], &[]), 0);
    let path = gate["rejected_receipts"][0]["receipt_path"]
        .as_str()
        .unwrap();
    assert!(!path.contains(['\u{1b}', '\u{202e}']), "{path}");
    let link = fixture.dir.path().join("link.json");
    std::os::unix::fs::symlink(&receipt, &link).unwrap();
    assert_eq!(run(&report, &[&link], &[]).status.code(), Some(2));
    let output = fixture.dir.path().join("gate.json");
    let args = ["--out", output.to_str().unwrap()];
    assert_eq!(run(&report, &[], &args).status.code(), Some(0));
    assert!(output.is_file());
    assert_eq!(run(&report, &[], &args).status.code(), Some(2));
}

#[test]
fn scan_verified_only_uses_local_policy_and_preserves_explicit_fail_on() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    let tools = dir.path().join("empty-path");
    std::fs::create_dir(&repo).unwrap();
    std::fs::create_dir(&tools).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_vettalon"))
        .arg("scan")
        .arg(&repo)
        .args([
            "--profile",
            "quick",
            "--gate",
            "verified-only:high",
            "--fail-on",
            "critical",
        ])
        .env("PATH", &tools)
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("Verification gate: Pass"));
}

#[test]
fn signing_does_not_upgrade_target_execution() {
    let Some(cosign) = vettalon::util::which_cli("cosign") else {
        eprintln!("Skipping live signature checks: cosign is unavailable");
        return;
    };
    let Ok(version) = Command::new(&cosign).arg("version").output() else {
        return;
    };
    if vettalon::attest::cosign::require_supported_version(&String::from_utf8_lossy(
        &version.stdout,
    ))
    .is_err()
    {
        eprintln!("Skipping live signature checks: cosign is unsupported");
        return;
    }
    let fixture = Fixture::new();
    for prefix in ["first", "second"] {
        let output = Command::new(&cosign)
            .args(["generate-key-pair", "--output-key-prefix", prefix])
            .current_dir(fixture.dir.path())
            .env("COSIGN_PASSWORD", "")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let report = fixture.write("report.json", &fixture.report());
    let good_key = fixture.dir.path().join("first.pub");
    let wrong_key = fixture.dir.path().join("second.pub");
    fn signed(key: &Path) -> [&str; 3] {
        ["--require-signed", "--pubkey", key.to_str().unwrap()]
    }
    let receipt = fixture.write("receipt.json", &fixture.event(|_, _| {}));
    let gate = result(run(&report, &[&receipt], &signed(&good_key)), 0);
    assert_eq!(
        gate["rejected_receipts"][0]["reasons"],
        json!(["signature_missing"])
    );
    let sign = |receipt: &Path| {
        let output = Command::new(env!("CARGO_BIN_EXE_vettalon"))
            .args(["receipt", "sign"])
            .arg(receipt)
            .arg("--key")
            .arg(fixture.dir.path().join("first.key"))
            .env("COSIGN_PASSWORD", "")
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    };
    sign(&receipt);
    assert_eq!(
        result(run(&report, &[&receipt], &signed(&good_key)), 1)["verified_backed_count"],
        1
    );
    let gate = result(run(&report, &[&receipt], &signed(&wrong_key)), 0);
    assert_eq!(
        gate["rejected_receipts"][0]["reasons"],
        json!(["signature_invalid"])
    );
    let receipt = fixture.write(
        "no-control.json",
        &fixture.event(|_, o| o.benign_control = None),
    );
    sign(&receipt);
    let gate = result(run(&report, &[&receipt], &signed(&good_key)), 0);
    assert_eq!(
        gate["rejected_receipts"][0]["reasons"],
        json!(["missing_negative_control"])
    );
}

fn rejected_for(output: Output, reason: &str, rejected: usize) {
    let gate = result(output, 0);
    assert_eq!(gate["verified_backed_count"], 0);
    let ledger = gate["rejected_receipts"].as_array().unwrap();
    assert_eq!(ledger.len(), rejected);
    assert!(
        ledger.iter().all(|entry| entry["reasons"]
            .as_array()
            .unwrap()
            .contains(&json!(reason))),
        "{gate}"
    );
}

#[test]
fn missing_finding_source_identity_refuses_verification() {
    let mut fixture = Fixture::new();
    fixture.finding.file_hash = None;
    let report = fixture.write("report.json", &fixture.report());
    let receipt = fixture.write("receipt.json", &fixture.event(|_, _| {}));
    rejected_for(
        run(&report, &[&receipt], &[]),
        "missing_finding_source_identity",
        1,
    );
}

#[test]
fn batches_reject_mixed_source_images_and_cross_finding_replays() {
    let first = Fixture::new();
    let mut second = Fixture::new();
    second.finding.id = "second-finding".into();
    second.finding.file = "src/second.py".into();
    let mut body = first.report();
    body["findings"]
        .as_array_mut()
        .unwrap()
        .push(json!(second.finding));
    let report = first.write("report.json", &body);
    let receipt = first.write("first.json", &first.event(|_, _| {}));
    let secondary = |source: bool, image: bool, challenge: bool, transcript: bool| {
        second.event(|i, o| {
            if source {
                i.source_sha256 = "3".repeat(64);
            }
            if image {
                o.backend_identity = format!("sha256:{}", "4".repeat(64));
            }
            if !challenge {
                o.challenge_commitment = "1".repeat(64);
            }
            if !transcript {
                o.transcript_sha256 = Some("2".repeat(64));
            }
        })
    };
    for (event, reason) in [
        (
            secondary(true, false, false, false),
            "cross_batch_source_mismatch",
        ),
        (
            secondary(false, true, false, false),
            "cross_batch_image_mismatch",
        ),
        (
            secondary(false, false, true, false),
            "duplicate_challenge_replay",
        ),
        (
            secondary(false, false, false, true),
            "duplicate_challenge_replay",
        ),
    ] {
        let second_receipt = second.write("second.json", &event);
        rejected_for(run(&report, &[&second_receipt, &receipt], &[]), reason, 2);
        rejected_for(run(&report, &[&receipt, &second_receipt], &[]), reason, 2);
    }
    let clean = second.write("independent.json", &secondary(false, false, false, false));
    assert_eq!(
        result(run(&report, &[&receipt, &clean], &[]), 1)["verified_backed_count"],
        2
    );
}

#[test]
fn conflicting_receipts_revoke_same_finding_credit() {
    let fixture = Fixture::new();
    let report = fixture.write("report.json", &fixture.report());
    let valid = fixture.write("valid.json", &fixture.event(|_, _| {}));
    for negative in [
        fixture.event(|_, o| o.tampering.push(TamperSignal::VerdictChannelForgery)),
        fixture.event(|_, o| o.effect_observed = Some(false)),
    ] {
        let conflicting = fixture.write("conflicting.json", &negative);
        rejected_for(
            run(&report, &[&valid, &conflicting], &[]),
            "conflicting_receipts",
            2,
        );
    }
}

#[test]
fn confirmed_policy_needs_explicit_opt_in_and_target_credit_has_no_static_rejection() {
    let fixture = Fixture::new();
    let report = fixture.write("report.json", &fixture.report());
    let invalid = run(&report, &[], &["--min-evidence", "confirmed"]);
    assert_eq!(invalid.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&invalid.stderr).contains("--allow-maintainer-confirmed"));
    let receipt = fixture.write(
        "target.json",
        &fixture.event(|_, o| o.benign_control = None),
    );
    let gate = result(run(&report, &[&receipt], &["--min-evidence", "target"]), 1);
    assert_eq!(gate["findings"][0]["verified_backed"], true);
    assert!(gate["findings"][0].get("evidence_rejection").is_none());
    assert_eq!(gate["rejected_receipt_count"], 0);
    assert_eq!(
        gate["findings"][0]["differential_limitations"],
        json!(["missing_negative_control"])
    );
}

#[cfg(unix)]
#[test]
fn symlink_followed_by_parent_component_is_rejected() {
    let fixture = Fixture::new();
    let report = fixture.write("report.json", &fixture.report());
    let real = tempfile::tempdir().unwrap();
    let link = fixture.dir.path().join("link");
    std::os::unix::fs::symlink(real.path(), &link).unwrap();
    assert_eq!(
        run(&report, &[&link.join("..")], &[]).status.code(),
        Some(2)
    );
}

#[test]
fn receipt_commit_binding_must_match_the_report() {
    let fixture = Fixture::new();
    let mut report = fixture.report();
    report["repo_commit"] = json!("a".repeat(40));
    let report_path = fixture.write("report.json", &report);
    let mut event: VerificationEvent = serde_json::from_value(fixture.event(|_, _| {})).unwrap();
    event.ir.binding.repo_commit = Some("b".repeat(40));
    event.envelope.verification_ir_sha256 = event.ir.identity_sha256().unwrap();
    let receipt = fixture.write("receipt.json", &serde_json::to_value(&event).unwrap());
    rejected_for(
        run(&report_path, &[&receipt], &[]),
        "source_commit_mismatch",
        1,
    );
    report["repo_commit"] = json!("b".repeat(40));
    let report_path = fixture.write("report.json", &report);
    let gate = result(run(&report_path, &[&receipt], &[]), 1);
    assert_eq!(gate["verified_backed_count"], 1);
}

#[test]
fn non_docker_sandbox_limits_still_require_isolation() {
    let fixture = Fixture::new();
    let report = fixture.write("report.json", &fixture.report());
    let receipt = fixture.write(
        "receipt.json",
        &fixture.event(|_, observed| {
            observed.backend_kind = BackendKind::Gvisor;
            observed.sandbox_limits = Some(vettalon_contract::verification::SandboxLimits {
                network_mode: "bridge".into(),
                read_only_root: false,
                pids_limit: 32,
                memory_bytes: 1024 * 1024,
                cpus: 1,
                timeout_secs: 5,
                cleanup_verified: true,
            });
        }),
    );
    rejected_for(run(&report, &[&receipt], &[]), "sandbox_policy_mismatch", 1);
}

#[test]
fn text_reports_zero_credit_and_an_empty_denominator() {
    let fixture = Fixture::new();
    let mut report = fixture.report();
    for (findings, expected) in [
        (
            report["findings"].clone(),
            "Verified ratio: verified 0/1 (1 unverified",
        ),
        (json!([]), "Verified ratio: N/A (no active findings)"),
    ] {
        report["findings"] = findings;
        let path = fixture.write("report.json", &report);
        let output = run(&path, &[], &["--format", "text"]);
        assert_eq!(output.status.code(), Some(0));
        assert!(String::from_utf8(output.stdout).unwrap().contains(expected));
    }
}

#[test]
fn malformed_public_key_is_a_usage_error_before_cosign_runs() {
    let fixture = Fixture::new();
    let report = fixture.write("report.json", &fixture.report());
    let key = fixture.dir.path().join("invalid.pub");
    std::fs::write(
        &key,
        "-----BEGIN PUBLIC KEY-----\nMAMCAQE=\n-----END PUBLIC KEY-----\n",
    )
    .unwrap();
    let output = run(
        &report,
        &[],
        &["--require-signed", "--pubkey", key.to_str().unwrap()],
    );
    assert_eq!(output.status.code(), Some(2));
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(error.contains("invalid public key: malformed SubjectPublicKeyInfo"));
}
