use serde_json::{Value, json};
use vettalon_contract::verification::{BackendKind, CleanupState, ReplayGrade};

use super::proof;
use crate::audit::{
    poc_oracle::OracleClass,
    schema::{Finding, FindingKind, Severity, sha256_hex},
    target_poc::{
        NodeRuntime, PHASE_NAMES, TargetPocReceipt, node_harness_sha256, target_harness_sha256,
    },
    verification::{CompileInput, HostObservations, VerificationEvent, compile_ir},
};

#[test]
fn python_v2_and_node_v3_require_bound_three_phase_records() {
    for node in [false, true] {
        let file = if node { "sample.mjs" } else { "sample.py" };
        let mut finding = Finding::candidate(
            "semgrep",
            FindingKind::StaticAnalysis,
            Severity::High,
            "Fixture",
            file,
            Some(1),
            "",
            "example",
            Vec::new(),
        );
        finding.cwe = Some("CWE-22".into());
        let file_hash = sha256_hex(b"source");
        finding.file_hash = Some(file_hash.clone());
        let runtime = node.then(|| NodeRuntime {
            language: "javascript".into(),
            module_kind: "esm".into(),
            export_kind: "named".into(),
            node_version: "v26.0.0".into(),
            lockfile_sha256: Some("a".repeat(64)),
            lockfile_summary_sha256: Some("b".repeat(64)),
            deps_sha256: None,
            fixture_sha256: None,
            driver: None,
            hook_bundle_sha256: "c".repeat(64),
        });
        let adapter = "d".repeat(64);
        let harness = if node {
            node_harness_sha256(OracleClass::PathTraversal, &adapter)
        } else {
            target_harness_sha256(OracleClass::PathTraversal, &adapter)
        };
        let phases: Vec<Value> = PHASE_NAMES.iter().enumerate().map(|(index, name)| {
            json!({
                "name": name, "nonce_commitment": sha256_hex(&[index as u8]),
                "effect": index != 1, "functional": index == 1,
                "reached": node.then_some(true), "reach_source": node.then_some("in_process_hook"),
                "executable": node.then_some(true), "exit_code": 0,
                "transcript_sha256": sha256_hex(&[10 + index as u8]), "elapsed_ms": 1,
                "reason": null,
            })
        }).collect();
        let hash = |field: &str| {
            let values: Vec<_> = phases
                .iter()
                .map(|phase| phase[field].as_str().unwrap())
                .collect();
            sha256_hex(&serde_json::to_vec(&values).unwrap())
        };
        let image = format!("sha256:{}", "e".repeat(64));
        let ir = compile_ir(&CompileInput {
            runtime: runtime.as_ref().map(NodeRuntime::identity),
            finding_id: finding.id.clone(),
            file: file.into(),
            line: finding.line,
            symbol: "read".into(),
            cwe: "CWE-22".into(),
            source_sha256: "a".repeat(64),
            target_file_sha256: file_hash.clone(),
            target_plan_sha256: "b".repeat(64),
            harness_sha256: harness.clone(),
        })
        .unwrap();
        let event = VerificationEvent::from_host_observations(
            ir,
            HostObservations {
                sandbox_limits: None,
                backend_kind: BackendKind::Docker,
                backend_identity: image.clone(),
                platform: "linux/container".into(),
                challenge_commitment: hash("nonce_commitment"),
                capture_complete: true,
                cleanup: CleanupState::Confirmed,
                tampering: Vec::new(),
                effect_observed: Some(true),
                benign_control: Some(true),
                fresh_challenge_control: Some(true),
                exit_code: Some(0),
                transcript_sha256: Some(hash("transcript_sha256")),
                replay_grade: ReplayGrade::Semantic,
            },
        )
        .unwrap();
        let data = json!({
            "version": if node { 3 } else { 2 }, "outcome": "effect_observed", "phases": phases,
            "target_file": file, "target_function": "read", "runtime": runtime, "harness_sha256": node.then_some(harness),
            "target_plan_sha256": "b".repeat(64), "target_file_sha256": file_hash, "source_sha256": "a".repeat(64),
            "adapter_sha256": adapter, "image_id": image, "verification_event": event,
            "replays": {"requested":1,"completed":1,"observed":1,"absent":0,"inconclusive":0,
                "runs":[{"index":0,"outcome":"effect_observed","reason":null,"phases":phases}]}
        });
        let mut receipt: TargetPocReceipt = serde_json::from_value(data).unwrap();
        let mut reasons = Vec::new();
        assert_eq!(
            proof::target(&receipt, &finding, &mut reasons),
            Some(super::TrustTier::DifferentialVerified),
            "{reasons:?}"
        );
        let duplicate = receipt.phases[0].nonce_commitment.clone();
        receipt.phases[2].nonce_commitment = duplicate.clone();
        receipt.replays.as_mut().unwrap().runs[0].phases[2].nonce_commitment = duplicate;
        assert_eq!(proof::target(&receipt, &finding, &mut reasons), None);
        assert!(reasons.contains(&"missing_fresh_nonce_rerun"));
    }
}
