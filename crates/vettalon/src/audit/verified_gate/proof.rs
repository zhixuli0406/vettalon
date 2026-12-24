use std::collections::HashSet;

use vettalon_contract::verification::{CleanupState, ControlRelation, DerivedVerdict, EffectKind};

use super::TrustTier;
use crate::audit::{
    poc_oracle::{OracleClass, classify_target},
    schema::{Finding, sha256_hex},
    target_poc::{PHASE_NAMES, Runtime, TargetPocOutcome, TargetPocReceipt},
    verification::{CompileInput, VerificationEvent, compile_ir},
};

pub(super) fn digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn event_class(kind: EffectKind) -> Option<OracleClass> {
    match kind {
        EffectKind::CommandExecution => Some(OracleClass::CommandInjection),
        EffectKind::FileReadOutsideRoot => Some(OracleClass::PathTraversal),
        EffectKind::SqlStateChange => Some(OracleClass::Sqli),
        EffectKind::NetworkEgress => Some(OracleClass::Ssrf),
        _ => None,
    }
}

fn binding(
    event: &VerificationEvent,
    finding: &Finding,
    file: &str,
    file_hash: Option<&str>,
    reasons: &mut Vec<&'static str>,
) {
    let ir = &event.ir;
    if file != finding.file
        || ir.subject.file != finding.file
        || ir.subject.line != finding.line
        || ir.binding.finding_id != finding.id
        || Runtime::for_file(file)
            .ok()
            .and_then(|runtime| classify_target(finding, runtime))
            .is_none_or(|class| Some(class) != event_class(ir.effect.kind))
    {
        reasons.push("finding_binding_mismatch");
    }
    match finding.file_hash.as_deref() {
        None => reasons.push("missing_finding_source_identity"),
        Some(expected)
            if file != finding.file
                || ir.subject.file != finding.file
                || file_hash != Some(expected)
                || ir.binding.target_file_sha256 != expected =>
        {
            reasons.push("source_hash_mismatch")
        }
        Some(_) => {}
    }
}

fn event_checks(event: &VerificationEvent, reasons: &mut Vec<&'static str>) {
    let envelope = &event.envelope;
    if event.validate().is_err() {
        reasons.push("invalid_verification_binding");
    }
    if !envelope.capture_complete || envelope.transcript_sha256.is_none() {
        reasons.push("incomplete_capture");
    }
    if envelope.cleanup != CleanupState::Confirmed {
        reasons.push("cleanup_unconfirmed");
    }
    if let Some(limits) = &envelope.sandbox_limits
        && (limits.network_mode != "none" || !limits.read_only_root)
    {
        reasons.push("sandbox_policy_mismatch");
    }
    if !envelope.tampering.is_empty() {
        reasons.push("tamper_signals");
    }
    if envelope.effect_observed != Some(true) || envelope.exit_code != Some(0) {
        reasons.push("effect_not_observed");
    }
    let passes = |relation| {
        event.ir.controls.iter().any(|control| {
            control.required
                && control.relation == relation
                && envelope.controls.iter().any(|observation| {
                    observation.id == control.id && observation.passed == Some(true)
                })
        })
    };
    if !passes(ControlRelation::BenignMustSucceed) {
        reasons.push("missing_negative_control");
    }
    if !event.ir.effect.nonce_required || !passes(ControlRelation::FreshChallengeMustMatch) {
        reasons.push("missing_fresh_nonce_rerun");
    }
    if event.decision.verdict != DerivedVerdict::EffectObserved && reasons.is_empty() {
        reasons.push("inconclusive_execution");
    }
}

fn canonical_event(event: &VerificationEvent) -> bool {
    let ir = &event.ir;
    let (Some(symbol), Some(class)) = (ir.subject.symbol.as_ref(), event_class(ir.effect.kind))
    else {
        return false;
    };
    let cwe = match class {
        OracleClass::CommandInjection => "CWE-78",
        OracleClass::PathTraversal => "CWE-22",
        OracleClass::Sqli => "CWE-89",
        OracleClass::Ssrf => "CWE-918",
    };
    compile_ir(&CompileInput {
        runtime: ir.binding.runtime.clone(),
        finding_id: ir.binding.finding_id.clone(),
        file: ir.subject.file.clone(),
        line: ir.subject.line,
        symbol: symbol.clone(),
        cwe: cwe.into(),
        source_sha256: ir.binding.source_sha256.clone(),
        target_file_sha256: ir.binding.target_file_sha256.clone(),
        target_plan_sha256: ir.binding.target_plan_sha256.clone(),
        harness_sha256: ir.binding.harness_sha256.clone(),
    })
    .is_ok_and(|mut compiled| {
        compiled.binding.repo_commit = ir.binding.repo_commit.clone();
        compiled.binding.repo_id = ir.binding.repo_id.clone();
        compiled == *ir
    })
}

pub(super) fn event(
    event: &VerificationEvent,
    finding: &Finding,
    reasons: &mut Vec<&'static str>,
) -> Option<TrustTier> {
    binding(
        event,
        finding,
        &event.ir.subject.file,
        Some(&event.ir.binding.target_file_sha256),
        reasons,
    );
    event_checks(event, reasons);
    if !canonical_event(event) {
        reasons.push("invalid_verification_binding");
    }
    if reasons.is_empty() {
        Some(TrustTier::DifferentialVerified)
    } else if reasons.iter().all(|reason| {
        matches!(
            *reason,
            "missing_negative_control" | "missing_fresh_nonce_rerun"
        )
    }) && event.ir.effect.nonce_required
        && event.decision.failures.iter().all(|failure| {
            matches!(
                failure,
                vettalon_contract::verification::FailureClass::ControlMissing
                    | vettalon_contract::verification::FailureClass::ControlFailed
            )
        })
    {
        Some(TrustTier::TargetExecutionNoControl)
    } else {
        None
    }
}

pub(super) fn target(
    receipt: &TargetPocReceipt,
    finding: &Finding,
    reasons: &mut Vec<&'static str>,
) -> Option<TrustTier> {
    let Some(event) = &receipt.verification_event else {
        reasons.push("missing_verification_binding");
        return None;
    };
    binding(
        event,
        finding,
        &receipt.target_file,
        receipt.target_file_sha256.as_deref(),
        reasons,
    );
    event_checks(event, reasons);
    let expected = Runtime::for_file(&receipt.target_file)
        .ok()
        .and_then(|runtime| classify_target(finding, runtime));
    if !matches!(receipt.version, 2 | 3)
        || expected.is_none()
        || receipt
            .validate_stored_with_finding(expected, Some(finding))
            .is_err()
    {
        reasons.push("invalid_receipt_manifest");
    }
    if receipt.outcome != TargetPocOutcome::EffectObserved {
        reasons.push("effect_not_observed");
    }
    let mut challenges = HashSet::new();
    let replay = receipt.replay_summary();
    for phases in replay.runs.iter().map(|run| run.phases.as_slice()) {
        if phases
            .get(1)
            .is_none_or(|phase| phase.name != PHASE_NAMES[1] || phase.effect != Some(false))
        {
            reasons.push("missing_negative_control");
        }
        if phases
            .get(2)
            .is_none_or(|phase| phase.name != PHASE_NAMES[2] || phase.effect != Some(true))
            || phases.iter().any(|phase| {
                !digest(&phase.nonce_commitment) || !challenges.insert(&phase.nonce_commitment)
            })
        {
            reasons.push("missing_fresh_nonce_rerun");
        }
        if phases.iter().any(|phase| {
            !phase.transcript_sha256.as_deref().is_some_and(digest)
                || phase.exit_code != Some(0)
                || phase.reason.is_some()
        }) {
            reasons.push("incomplete_capture");
        }
    }
    if replay.runs.is_empty() {
        reasons.extend(["missing_negative_control", "missing_fresh_nonce_rerun"]);
    }
    let commitment = hash_values(
        receipt
            .phases
            .iter()
            .map(|phase| phase.nonce_commitment.as_str()),
    );
    let transcript = hash_values(
        receipt
            .phases
            .iter()
            .filter_map(|phase| phase.transcript_sha256.as_deref()),
    );
    if event.envelope.challenge_commitment != commitment
        || event.envelope.transcript_sha256.as_deref() != Some(transcript.as_str())
        || receipt.image_id.as_deref() != Some(event.envelope.backend.immutable_identity.as_str())
        || receipt.sandbox_limits != event.envelope.sandbox_limits
    {
        reasons.push("invalid_verification_binding");
    }
    reasons
        .is_empty()
        .then_some(TrustTier::DifferentialVerified)
}

fn hash_values<'a>(values: impl Iterator<Item = &'a str>) -> String {
    let values: Vec<_> = values.collect();
    sha256_hex(&serde_json::to_vec(&values).expect("string slices serialize"))
}
