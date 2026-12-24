//! Report validator.
//!
//! The semantic invariants of an [`AuditReport`] are checked by this code,
//! not trusted to the pipeline that produced the report. `write_json_report`
//! (and therefore `--save`) runs it before writing anything: a report with a
//! violation is never written, the violations are printed and the command
//! exits 2. `vettalon validate <report.json>` runs it on a file.
//!
//! Interpretations where the design is silent:
//! - Status provenance. An operator decision (dashboard) is recorded by the
//!   gateway as an `operator_review` evidence item plus
//!   `severity_basis = operator` (contract on `EvidenceKind::OperatorReview`).
//!   `Confirmed` is valid only with that operator provenance (either
//!   marker). `Refuted` and `Suppressed` are valid with operator provenance
//!   OR an `adversarial_review` evidence item (verifier verdict, pre-check,
//!   or `carried_from_prior:`). For a CWE the per-CWE trust policy caps
//!   (`trust_policy::RULES`), `Refuted` additionally needs an operator
//!   decision, a failed pre-check or the carried-refutation line
//!   `trust_policy: carried_refutation <cwe>`: a `refuted:` model line alone
//!   is a violation. A report saved before the policy existed is not read
//!   with a tolerant check: every load path first runs
//!   `trust_policy::migrate_capped_refutations` (the finding is reopened at
//!   `NeedsHuman`), then this strict validator.
//! - Summary after a dashboard edit: the gateway recomputes
//!   `by_severity` / `needs_human_by_severity` (rule:
//!   `schema::severity_buckets`) and `ai_audit_refuted` /
//!   `ai_audit_needs_human`, so every summary field is compared strictly,
//!   operator-edited or not. Blockers left on a
//!   former `NeedsHuman` finding the operator settled are allowed.
//! - `NeedsHuman` needs a `plausible:` verdict, or the per-CWE trust-policy
//!   line `trust_policy: llm_refute_capped <the finding's own capped CWE>`
//!   (a model refutation that may not close the finding on its own).
//! - `verifier.independence = not_run` means no finding carries evidence
//!   from the verifier (`source == "adversarial"`).
//! - A finding the pre-check refuted keeps the model's claim verbatim (it
//!   is the record of why it was refuted), so the file / line / trace
//!   location rules are not applied to it.
//! - Coverage status shape: `candidate` ⇔ non-empty `candidate_ids`;
//!   `covered` has none; `deferred` has no reviewed paths except when a
//!   provider usage limit interrupts work after a successful finder reply.

use std::collections::HashSet;
use std::fmt;

use vettalon_contract::coverage::RunStatus;
use vettalon_contract::fingerprint::Fingerprint;
use vettalon_contract::safe_path::SafeRepoPath;

use super::precheck::trace_shape_violations;
use super::schema::{
    AI_AUDIT_ENGINE_NAME, AuditReport, CURRENT_SCHEMA_VERSION, EvidenceKind, Finding,
    FindingStatus, GatePolicy, MIN_SUPPORTED_SCHEMA_VERSION, ModuleCoverage, ModuleCoverageStatus,
    PLAUSIBLE_PREFIX, SeverityBasis, Summary, VERIFIER_CORRECTED_PREFIX, VerifierIndependence,
    VoteVerdict, has_operator_review, is_supported_schema_version,
};

/// Closed set of report violations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReportViolation {
    SchemaVersion {
        found: u32,
    },
    DuplicateFindingId {
        id: String,
    },
    UnsafeFindingPath {
        id: String,
        detail: String,
    },
    LineZero {
        id: String,
    },
    InvalidRootFingerprint {
        id: String,
    },
    ProofShape {
        id: String,
        detail: String,
    },
    TraceShape {
        id: String,
        detail: String,
    },
    RefutedWithoutReviewEvidence {
        id: String,
    },
    /// Per-CWE trust policy: a `Refuted` finding of a capped CWE has no
    /// operator decision, failed pre-check or carried non-model refutation
    /// (`trust_policy: carried_refutation <cwe>`); a model `refuted:` line
    /// alone may not close it.
    RefutedCappedCweByModelOnly {
        id: String,
        cwe: &'static str,
    },
    NeedsHumanWithoutPlausible {
        id: String,
    },
    NeedsHumanWithoutBlockers {
        id: String,
    },
    NeedsHumanWithoutValidationPlan {
        id: String,
    },
    BlockersOnNonNeedsHuman {
        id: String,
    },
    StatusWithoutProvenance {
        id: String,
        status: FindingStatus,
    },
    SeverityBasisMismatch {
        id: String,
        engine: String,
        basis: SeverityBasis,
    },
    SummaryMismatch {
        field: &'static str,
    },
    DuplicateCoverageModule {
        module_path: String,
    },
    CoverageCandidateMissing {
        module_path: String,
        id: String,
    },
    CoverageStatusShape {
        module_path: String,
        detail: String,
    },
    IncompleteWithoutReason,
    CompleteWithReason,
    VerifierInconsistent {
        detail: String,
    },
    /// A finding carrying a `verifier_corrected:` evidence item must have
    /// `precheck.passed == true`.
    CorrectedWithoutPassedPrecheck {
        id: String,
    },
}

impl fmt::Display for ReportViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use ReportViolation::*;
        match self {
            SchemaVersion { found } => {
                write!(
                    f,
                    "schema_version is {found}, supported range is {MIN_SUPPORTED_SCHEMA_VERSION}..={CURRENT_SCHEMA_VERSION}"
                )
            }
            DuplicateFindingId { id } => write!(f, "finding id {id} appears more than once"),
            UnsafeFindingPath { id, detail } => {
                write!(
                    f,
                    "finding {id}: file is not a safe repo-relative path ({detail})"
                )
            }
            LineZero { id } => write!(f, "finding {id}: line must be >= 1"),
            InvalidRootFingerprint { id } => {
                write!(f, "finding {id}: root_fingerprint is missing or malformed")
            }
            ProofShape { id, detail } => write!(f, "finding {id}: proof shape: {detail}"),
            TraceShape { id, detail } => write!(f, "finding {id}: trace shape: {detail}"),
            RefutedWithoutReviewEvidence { id } => write!(
                f,
                "finding {id}: refuted without adversarial_review evidence (verifier, precheck or carried) or an operator decision"
            ),
            RefutedCappedCweByModelOnly { id, cwe } => write!(
                f,
                "finding {id}: refuted {cwe} without an operator decision, a failed pre-check or a carried non-model refutation (a model refutation alone cannot close {cwe})"
            ),
            NeedsHumanWithoutPlausible { id } => {
                write!(
                    f,
                    "finding {id}: needs_human without a plausible verdict in evidence"
                )
            }
            NeedsHumanWithoutBlockers { id } => {
                write!(f, "finding {id}: needs_human with empty blockers")
            }
            NeedsHumanWithoutValidationPlan { id } => {
                write!(f, "finding {id}: needs_human without a validation plan")
            }
            BlockersOnNonNeedsHuman { id } => {
                write!(
                    f,
                    "finding {id}: blockers set on a finding that is not needs_human"
                )
            }
            StatusWithoutProvenance { id, status } => write!(
                f,
                "finding {id}: status {status:?} must come from an operator decision (or, for suppressed, review/carried evidence)"
            ),
            SeverityBasisMismatch { id, engine, basis } => write!(
                f,
                "finding {id}: severity_basis {basis:?} does not match engine {engine}"
            ),
            SummaryMismatch { field } => {
                write!(f, "summary.{field} does not match the findings/coverage")
            }
            DuplicateCoverageModule { module_path } => {
                write!(f, "coverage lists module {module_path} more than once")
            }
            CoverageCandidateMissing { module_path, id } => write!(
                f,
                "coverage module {module_path} references finding {id} which is not in findings"
            ),
            CoverageStatusShape {
                module_path,
                detail,
            } => write!(f, "coverage module {module_path}: {detail}"),
            IncompleteWithoutReason => {
                write!(f, "run_status is incomplete but incomplete_reason is null")
            }
            CompleteWithReason => {
                write!(f, "run_status is complete but incomplete_reason is set")
            }
            VerifierInconsistent { detail } => write!(f, "verifier: {detail}"),
            CorrectedWithoutPassedPrecheck { id } => write!(
                f,
                "finding {id}: carries a verifier_corrected record but precheck.passed is not true"
            ),
        }
    }
}

impl std::error::Error for ReportViolation {}

fn check_finding(f: &Finding, out: &mut Vec<ReportViolation>) {
    for detail in super::poc::proof_violations(f) {
        out.push(ReportViolation::ProofShape {
            id: f.id.clone(),
            detail,
        });
    }
    let id = || f.id.clone();
    // Failed pre-checks keep an invalid claim verbatim for manual review,
    // not as a usable location. Legacy reports may have marked the same
    // failure Refuted; keep reading them without rewriting their history.
    // Neither exception grants a NeedsHuman/Confirmed finding a safe path.
    let recorded_precheck_failure = f.precheck_failed()
        && matches!(f.status, FindingStatus::Candidate | FindingStatus::Refuted);
    if !recorded_precheck_failure {
        if let Err(e) = SafeRepoPath::parse(&f.file) {
            out.push(ReportViolation::UnsafeFindingPath {
                id: id(),
                detail: e.to_string(),
            });
        }
        if f.line == Some(0) {
            out.push(ReportViolation::LineZero { id: id() });
        }
    }
    if Fingerprint::parse(&f.root_fingerprint).is_err() {
        out.push(ReportViolation::InvalidRootFingerprint { id: id() });
    }
    if !recorded_precheck_failure {
        for (i, step) in f.trace.iter().enumerate() {
            if step.line == 0 {
                out.push(ReportViolation::TraceShape {
                    id: id(),
                    detail: format!("trace[{i}].line must be >= 1"),
                });
            }
            if let Err(e) = SafeRepoPath::parse(&step.file) {
                out.push(ReportViolation::TraceShape {
                    id: id(),
                    detail: format!("trace[{i}].file unsafe ({e})"),
                });
            }
        }
        for v in trace_shape_violations(&f.trace) {
            out.push(ReportViolation::TraceShape {
                id: id(),
                detail: v,
            });
        }
    }

    let has_review = f
        .evidence
        .iter()
        .any(|e| e.kind == EvidenceKind::AdversarialReview);
    let by_operator = has_operator_review(f) || f.severity_basis == SeverityBasis::Operator;
    match f.status {
        FindingStatus::Refuted if !(has_review || by_operator) => {
            out.push(ReportViolation::RefutedWithoutReviewEvidence { id: id() })
        }
        FindingStatus::Refuted => {
            // Per-CWE trust policy: a capped CWE is closed only by an
            // operator, a failed pre-check or a carried refutation of that
            // kind, never by a `refuted:` model line alone.
            if let Some(rule) = super::trust_policy::llm_refute_cap(f.cwe.as_deref())
                && !super::trust_policy::is_deterministic_refutation(f, Some(rule))
            {
                out.push(ReportViolation::RefutedCappedCweByModelOnly {
                    id: id(),
                    cwe: rule.id,
                });
            }
        }
        FindingStatus::NeedsHuman => {
            let plausible = f.evidence.iter().any(|e| {
                e.kind == EvidenceKind::AdversarialReview && e.detail.starts_with(PLAUSIBLE_PREFIX)
            });
            // Per-CWE trust policy: a model refutation of a capped CWE is
            // parked here instead of closing the finding.
            let capped = super::trust_policy::capped_rule(f).is_some();
            if !plausible && !capped {
                out.push(ReportViolation::NeedsHumanWithoutPlausible { id: id() });
            }
            if f.blockers.is_empty() {
                out.push(ReportViolation::NeedsHumanWithoutBlockers { id: id() });
            }
            if f.validation_plan.as_ref().is_none_or(|p| p.is_empty()) {
                out.push(ReportViolation::NeedsHumanWithoutValidationPlan { id: id() });
            }
        }
        FindingStatus::Suppressed if !(has_review || by_operator) => {
            out.push(ReportViolation::StatusWithoutProvenance {
                id: id(),
                status: f.status,
            })
        }
        FindingStatus::Confirmed if !by_operator => {
            out.push(ReportViolation::StatusWithoutProvenance {
                id: id(),
                status: f.status,
            })
        }
        _ => {}
    }
    // An operator decision on a former NeedsHuman finding keeps the
    // verifier's blockers as history (the gateway only changes status).
    if f.status != FindingStatus::NeedsHuman && !f.blockers.is_empty() && !by_operator {
        out.push(ReportViolation::BlockersOnNonNeedsHuman { id: id() });
    }

    // A verifier correction is only ever applied to a finding that passed
    // the pre-check (and the corrected values re-passed it).
    let corrected = f
        .evidence
        .iter()
        .any(|e| e.detail.starts_with(VERIFIER_CORRECTED_PREFIX));
    if corrected && !f.precheck.as_ref().is_some_and(|p| p.passed) {
        out.push(ReportViolation::CorrectedWithoutPassedPrecheck { id: id() });
    }

    let is_ai = f.source_engine == AI_AUDIT_ENGINE_NAME;
    let basis_ok = match f.severity_basis {
        SeverityBasis::Operator => true,
        SeverityBasis::ModelSelfReported | SeverityBasis::ModelDecomposed => is_ai,
        SeverityBasis::ScannerRule => !is_ai,
    };
    if !basis_ok {
        out.push(ReportViolation::SeverityBasisMismatch {
            id: id(),
            engine: f.source_engine.clone(),
            basis: f.severity_basis,
        });
    }
}

fn check_summary(r: &AuditReport, out: &mut Vec<ReportViolation>) {
    let expect = Summary::from_findings(
        &r.findings,
        r.engines_run.len(),
        r.engines_missing.len(),
        GatePolicy {
            include_needs_human: r.summary.gate_includes_needs_human,
        },
        &r.coverage,
    );
    let got = &r.summary;
    // Each stored condition must be one the `--gate` parser could produce
    // (rejects e.g. `count>=0`, empty or closed statuses written by hand),
    // and its outcome must match the findings. This proves consistency, not
    // provenance: a report edited to drop a condition still validates — the
    // CI exit code at scan time is the authoritative gate.
    let policy_same = got.policy.iter().all(|g| {
        g.condition
            .to_string()
            .parse::<crate::audit::gate::GateCondition>()
            .is_ok_and(|c| c == g.condition)
    }) && got.policy == crate::audit::gate::reevaluate(&got.policy, &r.findings);
    let mut field = |name: &'static str, same: bool| {
        if !same {
            out.push(ReportViolation::SummaryMismatch { field: name });
        }
    };
    field(
        "total_findings",
        got.total_findings == expect.total_findings,
    );
    field("by_severity", got.by_severity == expect.by_severity);
    field("policy", policy_same);
    field(
        "engines_run_count",
        got.engines_run_count == expect.engines_run_count,
    );
    field(
        "engines_missing_count",
        got.engines_missing_count == expect.engines_missing_count,
    );
    field(
        "ai_audit_candidates",
        got.ai_audit_candidates == expect.ai_audit_candidates,
    );
    field(
        "ai_audit_refuted",
        got.ai_audit_refuted == expect.ai_audit_refuted,
    );
    field(
        "ai_audit_needs_human",
        got.ai_audit_needs_human == expect.ai_audit_needs_human,
    );
    field("poc_ran", got.poc_ran == expect.poc_ran);
    field(
        "needs_human_by_severity",
        got.needs_human_by_severity == expect.needs_human_by_severity,
    );
    field("coverage", got.coverage == expect.coverage);
    field(
        "precheck_refuted",
        got.precheck_refuted == expect.precheck_refuted,
    );
    field(
        "carried_from_prior",
        got.carried_from_prior == expect.carried_from_prior,
    );
}

fn check_coverage(r: &AuditReport, ids: &HashSet<&str>, out: &mut Vec<ReportViolation>) {
    let modern = r.coverage.iter().any(ModuleCoverage::has_ledger);
    if modern
        && super::schema::CoverageSummary::from_coverage(&r.coverage).partial
        && matches!(
            r.run_status,
            RunStatus::Complete | RunStatus::PartialByDesign
        )
    {
        out.push(ReportViolation::CoverageStatusShape {
            module_path: "(run)".into(),
            detail: "new coverage evidence is partial but run_status is complete".into(),
        });
    }
    let mut seen: HashSet<&str> = HashSet::new();
    for m in &r.coverage {
        if !seen.insert(m.module_path.as_str()) {
            out.push(ReportViolation::DuplicateCoverageModule {
                module_path: m.module_path.clone(),
            });
        }
        for cid in &m.candidate_ids {
            if !ids.contains(cid.as_str()) {
                out.push(ReportViolation::CoverageCandidateMissing {
                    module_path: m.module_path.clone(),
                    id: cid.clone(),
                });
            }
        }
        let shape = |detail: &str| ReportViolation::CoverageStatusShape {
            module_path: m.module_path.clone(),
            detail: detail.to_string(),
        };
        if modern {
            use super::schema::FileReadStatus;
            let partial =
                super::schema::CoverageSummary::from_coverage(std::slice::from_ref(m)).partial;
            if partial && r.run_status == RunStatus::Complete {
                out.push(shape(
                    "new coverage evidence is partial but run_status is complete",
                ));
            }
            if m.status == ModuleCoverageStatus::Covered && partial {
                out.push(shape(
                    "covered status with incomplete source or finder evidence",
                ));
            }
            if !m.selected && !m.attempts.is_empty() {
                out.push(shape("finder attempts exist on an unselected module"));
            }
            if m.scope_paths
                .iter()
                .any(|p| SafeRepoPath::parse(p).is_err())
            {
                out.push(shape("scope contains an unsafe repository path"));
            }
            let scope: HashSet<&str> = m.scope_paths.iter().map(String::as_str).collect();
            if scope.len() != m.scope_paths.len() {
                out.push(shape(
                    "duplicate scope paths cannot define a source denominator",
                ));
            }
            if m.status.has_valid_reply() && !m.has_effective_review() {
                out.push(shape("reviewed status requires selected, nonempty source scope and a valid attempt with effective content"));
            }
            if m.status == ModuleCoverageStatus::Covered && !m.has_full_review() {
                out.push(shape(
                    "covered status requires every finder to review its full nonempty source scope",
                ));
            }

            let mut reviewed = HashSet::new();
            for attempt in &m.attempts {
                use super::schema::{SourceCallKind, SourceCallResponse};
                let valid_reply = matches!(
                    attempt.status,
                    ModuleCoverageStatus::Covered
                        | ModuleCoverageStatus::ReviewedNoChecks
                        | ModuleCoverageStatus::Candidate
                        | ModuleCoverageStatus::PartiallyReviewed
                );
                let digest_ok = |v: &str| {
                    v.len() == 64
                        && v.bytes()
                            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                };
                if let Some(receipt) = &attempt.source_receipt {
                    if receipt.calls.is_empty()
                        || receipt.calls[0].kind != SourceCallKind::Primary
                        || receipt.calls[1..]
                            .iter()
                            .any(|call| call.kind != SourceCallKind::Reflector)
                    {
                        out.push(shape(
                            "source receipt has no primary call or invalid call order",
                        ));
                    }
                    let valid_calls = receipt.calls.iter().filter(|c| c.valid_reply).count();
                    if valid_calls != usize::from(valid_reply) {
                        out.push(shape(
                            "source receipt valid reply does not match attempt status",
                        ));
                    }
                    for call in &receipt.calls {
                        if call.prompt_bytes == 0 || !digest_ok(&call.prompt_sha256) {
                            out.push(shape(
                                "source receipt has invalid prompt hash or byte count",
                            ));
                        }
                        if call.valid_reply && call.response != SourceCallResponse::Returned {
                            out.push(shape(
                                "source receipt claims valid reply without observed response",
                            ));
                        }
                    }
                }
                if valid_reply {
                    if !attempt.files.iter().any(|file| {
                        file.read_status == FileReadStatus::Included && file.submitted_bytes > 0
                    }) {
                        out.push(shape("valid reply attempt has no effective content"));
                    }
                    let accounted: HashSet<&str> =
                        attempt.files.iter().map(|f| f.path.as_str()).collect();
                    if accounted != scope || attempt.files.len() != scope.len() {
                        out.push(shape(
                            "reviewed attempt does not account for every scope path exactly once",
                        ));
                    }
                }
                for file in &attempt.files {
                    if let Some(hash) = &file.source_sha256
                        && (!digest_ok(hash) || file.source_bytes.is_none())
                    {
                        out.push(shape(
                            "source snapshot hash is invalid or has no source bytes",
                        ));
                    }
                    if let Some(hash) = &file.submitted_sha256
                        && (!digest_ok(hash) || file.submitted_bytes == 0)
                    {
                        out.push(shape(
                            "submitted source hash is invalid or has no submitted bytes",
                        ));
                    }
                    if file.submitted_sha256.is_some() && attempt.source_receipt.is_none() {
                        out.push(shape("submitted source hash has no call receipt"));
                    }
                    if attempt.source_receipt.is_some()
                        && file.source_bytes.is_some()
                        && file.source_sha256.is_none()
                    {
                        out.push(shape("source receipt is missing source snapshot hash"));
                    }
                    if attempt.source_receipt.is_some()
                        && file.submitted_bytes > 0
                        && file.submitted_sha256.is_none()
                    {
                        out.push(shape("source receipt is missing submitted source hash"));
                    }
                    if !file.truncated
                        && file.submitted_bytes > 0
                        && file.source_sha256 != file.submitted_sha256
                    {
                        out.push(shape(
                            "full submitted source hash differs from source snapshot",
                        ));
                    }
                    if !scope.contains(file.path.as_str()) {
                        out.push(shape("attempt file is outside scope_paths"));
                    }
                    let included = file.read_status == FileReadStatus::Included;
                    if included && file.submitted_bytes == 0 {
                        out.push(shape("included file has no submitted content"));
                    }
                    if !included
                        && (file.submitted_bytes > 0
                            || file.start_line.is_some()
                            || file.end_line.is_some())
                    {
                        out.push(shape("excluded file claims submitted content"));
                    }
                    if file.submitted_bytes > 0
                        && (file.start_line != Some(1) || file.end_line.is_none_or(|n| n == 0))
                    {
                        out.push(shape("submitted file has no valid line range"));
                    }
                    if file.source_bytes.is_some_and(|n| file.submitted_bytes > n) {
                        out.push(shape("submitted bytes exceed source bytes"));
                    }
                    if included {
                        match (file.source_bytes, file.source_lines, file.end_line) {
                            (Some(bytes), Some(lines), Some(end)) if bytes > 0 && lines > 0 => {
                                if file.truncated != (file.submitted_bytes < bytes) {
                                    out.push(shape(
                                        "truncation does not match submitted/source byte counts",
                                    ));
                                }
                                if end > lines || (!file.truncated && end != lines) {
                                    out.push(shape(
                                        "submitted line range exceeds or contradicts source lines",
                                    ));
                                }
                            }
                            _ => out.push(shape("included file is missing valid source metadata")),
                        }
                    }
                    if valid_reply && included {
                        reviewed.insert(file.path.as_str());
                    }
                }
            }
            let truncated: HashSet<&str> = m
                .attempts
                .iter()
                .flat_map(|a| a.files.iter())
                .filter(|f| f.truncated)
                .map(|f| f.path.as_str())
                .collect();
            let reported_truncated: HashSet<&str> =
                m.truncated_paths.iter().map(String::as_str).collect();
            if truncated != reported_truncated {
                out.push(shape("truncated_paths do not match finder file evidence"));
            }
            let aggregate: HashSet<&str> = m.reviewed_paths.iter().map(String::as_str).collect();
            if reviewed != aggregate {
                out.push(shape("reviewed_paths do not match valid finder replies"));
            }
        }
        if m.status == ModuleCoverageStatus::Covered && m.missing_class_check_reason().is_some() {
            out.push(shape(
                "covered status requires a check for every selected attack class",
            ));
        }
        if let Some(classes) = &m.attack_classes
            && m.checks.iter().any(|check| {
                check
                    .attack_class
                    .as_ref()
                    .is_some_and(|class| !classes.selected.contains(class))
            })
        {
            out.push(shape("check attack_class is not selected for this module"));
        }
        match m.status {
            ModuleCoverageStatus::OutOfScope if r.scope.is_none() || !m.is_diff_excluded() => {
                out.push(shape("out_of_scope requires diff scope, diff_scope reason and no selection or review evidence"));
            }
            ModuleCoverageStatus::ReviewedNoChecks => {
                let missing = m.missing_class_check_reason();
                if !m.candidate_ids.is_empty() || (missing.is_none() && !m.checks.is_empty()) {
                    out.push(shape(
                        "reviewed_no_checks status with candidates or complete checks",
                    ));
                }
                let expected = missing.as_deref().unwrap_or("shallow_no_checks");
                if m.reason.as_deref() != Some(expected) {
                    out.push(shape(
                        "reviewed_no_checks requires the matching shallow check reason",
                    ));
                }
            }
            ModuleCoverageStatus::Candidate if m.candidate_ids.is_empty() => {
                out.push(shape("candidate status with no candidate_ids"))
            }
            ModuleCoverageStatus::Covered if !m.candidate_ids.is_empty() => {
                out.push(shape("covered status with candidate_ids"))
            }
            ModuleCoverageStatus::Deferred
                if !m.reviewed_paths.is_empty()
                    && m.reason.as_deref() != Some(super::coverage::DEFER_PROVIDER_USAGE_LIMIT) =>
            {
                out.push(shape("deferred status with reviewed_paths"))
            }
            ModuleCoverageStatus::Deferred if m.reason.is_none() => {
                out.push(shape("deferred status without a reason"))
            }
            s if s.is_failed() && m.reason.is_none() => {
                out.push(shape("failed status without a reason"))
            }
            _ => {}
        }
    }
}

fn check_verifier(r: &AuditReport, out: &mut Vec<ReportViolation>) {
    let v = &r.verifier;
    let mut bad = |detail: &str| {
        out.push(ReportViolation::VerifierInconsistent {
            detail: detail.to_string(),
        })
    };
    let vettalon_report = !r.ensemble.models.is_empty();
    match v.independence {
        // Legacy single-agent states; a vettalon run never emits them.
        VerifierIndependence::SameAgent | VerifierIndependence::DifferentAgent
            if vettalon_report =>
        {
            bad("legacy same_agent/different_agent independence in a multi-model report")
        }
        VerifierIndependence::SameAgent if v.audit_agent != v.verifier_agent => {
            bad("independence same_agent but audit_agent differs from verifier_agent")
        }
        VerifierIndependence::DifferentAgent if v.audit_agent == v.verifier_agent => {
            bad("independence different_agent but audit_agent equals verifier_agent")
        }
        // Legacy reports: not_run means no verifier evidence at all. A
        // vettalon report may carry zero-LLM settlements and failed calls
        // under not_run; `check_ensemble` checks it against the votes.
        VerifierIndependence::NotRun if !vettalon_report => {
            let any = r
                .findings
                .iter()
                .flat_map(|f| f.evidence.iter())
                .any(|e| e.source == "adversarial");
            if any {
                bad("independence not_run but findings carry verifier evidence");
            }
        }
        _ => {}
    }
    check_ensemble(r, out);
}

/// vettalon ensemble rules: votes name roster models, `cross_family` is
/// what the roster says it is, and `independence` matches the votes.
fn check_ensemble(r: &AuditReport, out: &mut Vec<ReportViolation>) {
    let mut bad = |detail: String| out.push(ReportViolation::VerifierInconsistent { detail });
    let family_of = |id: &str| {
        r.ensemble
            .models
            .iter()
            .find(|m| m.id == id)
            .map(|m| m.family.as_str())
    };
    let roster = !r.ensemble.models.is_empty();
    let (mut cross, mut same) = (0usize, 0usize);
    for f in &r.findings {
        if roster {
            for m in &f.found_by {
                if family_of(m).is_none() {
                    bad(format!("finding {} found_by unknown model {m}", f.id));
                }
            }
        }
        for v in &f.verification {
            if roster {
                match family_of(&v.model) {
                    None => bad(format!(
                        "finding {} voted on by unknown model {}",
                        f.id, v.model
                    )),
                    Some(fam) if fam != v.family => bad(format!(
                        "finding {} vote family {} != roster {fam}",
                        f.id, v.family
                    )),
                    Some(fam) => {
                        // A carried claim without finder provenance cannot establish
                        // cross-family independence from its historical discovery.
                        let expect = (!super::prior_run::is_carried(f) || !f.found_by.is_empty())
                            && !f.found_by.iter().any(|m| family_of(m) == Some(fam));
                        if expect != v.cross_family {
                            bad(format!(
                                "finding {} vote by {} has wrong cross_family",
                                f.id, v.model
                            ));
                        }
                    }
                }
            }
            if v.same_model && (v.cross_family || !f.found_by.contains(&v.model)) {
                bad(format!(
                    "finding {} vote by {} marked same_model inconsistently",
                    f.id, v.model
                ));
            }
            // Only a settled vote is a review; a failed call is not.
            if v.verdict == VoteVerdict::NoVerdict {
                continue;
            }
            if v.cross_family {
                cross += 1;
            } else {
                same += 1;
            }
        }
    }
    let ok = match r.verifier.independence {
        VerifierIndependence::CrossFamily => cross > 0 && same == 0,
        VerifierIndependence::MixedFamily => cross > 0 && same > 0,
        VerifierIndependence::SameFamily => cross == 0 && same > 0,
        VerifierIndependence::NotRun => cross + same == 0,
        _ => true,
    };
    if !ok {
        bad(format!(
            "independence {:?} does not match settled votes ({cross} cross-family, {same} same-family)",
            r.verifier.independence
        ));
    }
}

/// Check every rule in the module doc. Empty ⇒ valid.
pub fn validate_report(r: &AuditReport) -> Vec<ReportViolation> {
    let mut out = Vec::new();
    if !is_supported_schema_version(r.schema_version) {
        out.push(ReportViolation::SchemaVersion {
            found: r.schema_version,
        });
    }
    let mut ids: HashSet<&str> = HashSet::new();
    for f in &r.findings {
        if !ids.insert(f.id.as_str()) {
            out.push(ReportViolation::DuplicateFindingId { id: f.id.clone() });
        }
        check_finding(f, &mut out);
    }
    if let Some(scope) = &r.scope {
        if r.profile.mode != super::schema::ProfileMode::Deep
            || r.run_status == RunStatus::Complete
            || super::diff_scope::validate_ref(&scope.base).is_err()
            || ![40, 64].contains(&scope.merge_base.len())
            || !scope.merge_base.bytes().all(|b| b.is_ascii_hexdigit())
            || scope.changed_during_scan > scope.changed_files
        {
            out.push(ReportViolation::CoverageStatusShape {
                module_path: "(scope)".into(),
                detail: "invalid diff scope metadata or run status".into(),
            });
        }
    } else if r.run_status == RunStatus::PartialByDesign {
        out.push(ReportViolation::CoverageStatusShape {
            module_path: "(scope)".into(),
            detail: "partial_by_design requires diff scope".into(),
        });
    }
    for finding in &r.findings {
        if finding
            .evidence
            .iter()
            .any(|e| e.kind == super::schema::EvidenceKind::ScopeNote)
            && (r.scope.is_none() || !super::diff_scope::outside_diff_scope(finding))
        {
            out.push(ReportViolation::ProofShape {
                id: finding.id.clone(),
                detail: "scope note requires a scanner finding and diff scope".into(),
            });
        }
    }
    check_summary(r, &mut out);
    check_coverage(r, &ids, &mut out);
    match (r.run_status, r.incomplete_reason) {
        (RunStatus::Incomplete, None) => out.push(ReportViolation::IncompleteWithoutReason),
        (RunStatus::Complete | RunStatus::PartialByDesign, Some(_)) => {
            out.push(ReportViolation::CompleteWithReason)
        }
        _ => {}
    }
    check_verifier(r, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::schema::{
        CARRIED_FROM_PRIOR_PREFIX, EvidenceItem, FindingKind, ModuleCoverage, ProfileMode,
        ScanProfile, Severity, TraceKind, TraceStep, ValidationPlan, VerifierInfo,
    };
    use vettalon_contract::coverage::IncompleteReason;

    fn ev(source: &str, detail: &str) -> EvidenceItem {
        EvidenceItem {
            kind: EvidenceKind::AdversarialReview,
            source: source.into(),
            detail: detail.into(),
            recorded_at: "t".into(),
        }
    }

    fn scanner(file: &str) -> Finding {
        Finding::candidate(
            "semgrep",
            FindingKind::StaticAnalysis,
            Severity::High,
            "t",
            file,
            Some(1),
            "s",
            "r",
            vec![],
        )
    }

    fn ai(file: &str) -> Finding {
        let mut f = Finding::candidate(
            AI_AUDIT_ENGINE_NAME,
            FindingKind::Other,
            Severity::High,
            "t",
            file,
            Some(1),
            "s",
            "ai-audit/x",
            vec![],
        );
        f.trace = vec![TraceStep {
            kind: TraceKind::Sink,
            file: file.into(),
            line: 1,
            scope: "f".into(),
            description: "d".into(),
        }];
        f
    }

    fn needs_human(file: &str) -> Finding {
        let mut f = ai(file);
        f.status = FindingStatus::NeedsHuman;
        f.blockers = vec!["b".into()];
        f.validation_plan = Some(ValidationPlan {
            local: Some("x".into()),
            deployment: None,
        });
        f.evidence.push(ev("adversarial", "plausible: r"));
        f
    }

    /// A report whose summary is recomputed from its findings (so only the
    /// rule under test can fail).
    fn report(findings: Vec<Finding>, coverage: Vec<ModuleCoverage>) -> AuditReport {
        let any_adv = findings
            .iter()
            .flat_map(|f| f.evidence.iter())
            .any(|e| e.source == "adversarial");
        AuditReport {
            ast_slice: None,
            repo_commit: None,
            repo_tree_clean: None,
            since_last: None,
            attack_classes: None,
            schema_version: CURRENT_SCHEMA_VERSION,
            scope: None,
            repo: "/repo".into(),
            started_at: "t".into(),
            profile: ScanProfile {
                mode: ProfileMode::Deep,
                intake: None,
            },
            engines_run: vec![],
            engines_missing: vec![],
            summary: Summary::from_findings(&findings, 0, 0, GatePolicy::default(), &coverage),
            findings,
            run_status: RunStatus::Complete,
            incomplete_reason: None,
            coverage,
            prior_run: None,
            verifier: VerifierInfo {
                independence: if any_adv {
                    VerifierIndependence::SameAgent
                } else {
                    VerifierIndependence::NotRun
                },
                audit_agent: None,
                verifier_agent: None,
            },
            ensemble: Default::default(),
        }
    }

    fn only(r: &AuditReport) -> Vec<ReportViolation> {
        validate_report(r)
    }

    #[test]
    fn diff_scope_status_and_evidence_shapes_are_enforced() {
        let module: ModuleCoverage = serde_json::from_value(serde_json::json!({
            "module_path":"old", "status":"out_of_scope", "reason":"diff_scope"
        }))
        .unwrap();
        let mut r = report(vec![], vec![module]);
        assert!(
            !only(&r).is_empty(),
            "full scans cannot hide excluded modules"
        );
        r.scope = Some(super::super::schema::DiffScope {
            mode: super::super::schema::DiffScopeMode::Diff,
            base: "main".into(),
            merge_base: "a".repeat(40),
            head: "b".repeat(40),
            base_oid: "a".repeat(40),
            worktree_changes: 0,
            untracked: 0,
            changed_files: 1,
            invalid_paths: 0,
            changed_during_scan: 0,
        });
        r.run_status = RunStatus::PartialByDesign;
        assert!(only(&r).is_empty());
        r.scope.as_mut().unwrap().changed_during_scan = 2;
        assert!(!only(&r).is_empty());
        r.scope.as_mut().unwrap().changed_during_scan = 1;
        assert!(only(&r).is_empty());
        for field in [
            "selected",
            "reason",
            "reviewed_paths",
            "candidate_ids",
            "checks",
            "attack_classes",
        ] {
            let mut bad = r.clone();
            let m = &mut bad.coverage[0];
            match field {
                "selected" => m.selected = true,
                "reason" => m.reason = Some("max_modules".into()),
                "reviewed_paths" => m.reviewed_paths.push("old/a.rs".into()),
                "candidate_ids" => m.candidate_ids.push("id".into()),
                "checks" => m.checks.push(super::super::schema::CoverageCheck {
                    attack_class: None,
                    invariant: "input validated".into(),
                    paths: vec!["old/a.rs".into()],
                    result: "holds".into(),
                }),
                "attack_classes" => {
                    m.attack_classes = super::super::attack_classes::select(
                        super::super::attack_classes::AttackClassMode::All,
                        &[],
                    );
                }
                _ => unreachable!(),
            }
            assert!(!only(&bad).is_empty(), "{field}");
        }
        let mut missing_scope = r.clone();
        missing_scope.scope = None;
        assert!(!only(&missing_scope).is_empty());
        let mut wrong_status = r.clone();
        wrong_status.run_status = RunStatus::Complete;
        assert!(!only(&wrong_status).is_empty());
        let mut reason = r.clone();
        reason.incomplete_reason = Some(vettalon_contract::coverage::IncompleteReason::UnitsFailed);
        assert!(!only(&reason).is_empty());
        // Scope annotations cannot silence AI findings or full scans.
        let mut f = ai("src/a.rs");
        f.evidence.push(EvidenceItem {
            kind: EvidenceKind::ScopeNote,
            source: "diff_scope".into(),
            detail: "outside_diff_scope".into(),
            recorded_at: "t".into(),
        });
        let mut forged = report(vec![f], vec![]);
        forged.scope = r.scope;
        forged.run_status = RunStatus::PartialByDesign;
        assert!(
            only(&forged)
                .iter()
                .any(|v| matches!(v, ReportViolation::ProofShape { .. }))
        );
    }

    #[test]
    fn a_well_formed_report_is_valid() {
        let mut refuted = ai("src/b.rs");
        refuted.status = FindingStatus::Refuted;
        refuted.evidence.push(ev("adversarial", "refuted: no"));
        let cov = vec![ModuleCoverage {
            attack_classes: None,
            prior_status: None,
            checks: Vec::new(),
            hardening: Vec::new(),
            leads: Vec::new(),
            module_path: "src".into(),
            status: ModuleCoverageStatus::Candidate,
            reason: None,
            reviewed_paths: vec!["src/a.rs".into()],
            truncated_paths: vec![],
            candidate_ids: vec![refuted.id.clone()],
            scope_paths: vec![],
            selected: false,
            attempts: vec![],
        }];
        let r = report(
            vec![scanner("src/a.rs"), needs_human("src/c.rs"), refuted],
            cov,
        );
        assert_eq!(only(&r), vec![]);
    }

    #[test]
    fn schema_version_must_be_supported() {
        let mut r = report(vec![], vec![]);
        for version in [MIN_SUPPORTED_SCHEMA_VERSION, CURRENT_SCHEMA_VERSION] {
            r.schema_version = version;
            assert!(only(&r).is_empty(), "supported schema {version}");
        }
        for version in [MIN_SUPPORTED_SCHEMA_VERSION - 1, CURRENT_SCHEMA_VERSION + 1] {
            r.schema_version = version;
            assert_eq!(
                only(&r),
                vec![ReportViolation::SchemaVersion { found: version }]
            );
        }
    }

    #[test]
    fn schema_v2_and_v3_are_accepted_v1_and_v4_are_rejected() {
        let mut r = report(vec![], vec![]);
        for version in [2, 3] {
            r.schema_version = version;
            assert!(only(&r).is_empty());
        }
        for version in [1, 4] {
            r.schema_version = version;
            let violation = ReportViolation::SchemaVersion { found: version };
            assert_eq!(only(&r), vec![violation.clone()]);
            assert_eq!(
                violation.to_string(),
                format!("schema_version is {version}, supported range is 2..=3")
            );
        }
    }

    #[test]
    fn duplicate_ids_are_rejected() {
        let a = scanner("src/a.rs");
        let r = report(vec![a.clone(), a.clone()], vec![]);
        assert!(only(&r).contains(&ReportViolation::DuplicateFindingId { id: a.id }));
    }

    #[test]
    fn unsafe_file_line_zero_and_bad_fingerprint() {
        let mut f = scanner("../etc/passwd");
        f.line = Some(0);
        f.root_fingerprint = "!bad".into();
        let id = f.id.clone();
        let v = only(&report(vec![f], vec![]));
        assert!(
            v.iter()
                .any(|x| matches!(x, ReportViolation::UnsafeFindingPath { .. }))
        );
        assert!(v.contains(&ReportViolation::LineZero { id: id.clone() }));
        assert!(v.contains(&ReportViolation::InvalidRootFingerprint { id }));
    }

    #[test]
    fn source_unavailable_trace_shape_is_retained_as_failed_precheck() {
        let mut f = ai("src/a.rs");
        f.trace[0].kind = TraceKind::Propagation;
        assert!(
            only(&report(vec![f.clone()], vec![]))
                .iter()
                .any(|x| matches!(x, ReportViolation::TraceShape { .. }))
        );
        crate::audit::precheck::apply_precheck(&mut f, vec!["trace[0].kind".into()]);
        assert_eq!(f.status, FindingStatus::Candidate);
        assert_eq!(only(&report(vec![f], vec![])), vec![]);
    }

    #[test]
    fn source_unavailable_precheck_retains_hostile_path_without_asserting_a_refutation() {
        let mut f = ai("/etc/passwd");
        f.line = Some(0);
        crate::audit::precheck::apply_precheck(&mut f, vec!["file: unsafe path".into()]);
        assert_eq!(f.status, FindingStatus::Candidate);
        assert_eq!(only(&report(vec![f], vec![])), vec![]);
    }

    #[test]
    fn source_unavailable_legacy_precheck_refuted_report_remains_readable() {
        let mut f = ai("/etc/passwd");
        f.line = Some(0);
        crate::audit::precheck::apply_precheck(&mut f, vec!["file: unsafe path".into()]);
        // Frozen reports from older binaries retain their original status.
        f.status = FindingStatus::Refuted;
        assert_eq!(only(&report(vec![f], vec![])), vec![]);
    }

    #[test]
    fn source_unavailable_precheck_does_not_validate_a_confirmed_unsafe_location() {
        let mut f = ai("/etc/passwd");
        f.line = Some(0);
        crate::audit::precheck::apply_precheck(&mut f, vec!["file: unsafe path".into()]);
        f.status = FindingStatus::Confirmed;
        let violations = only(&report(vec![f], vec![]));
        assert!(
            violations
                .iter()
                .any(|v| matches!(v, ReportViolation::UnsafeFindingPath { .. }))
        );
        assert!(
            violations
                .iter()
                .any(|v| matches!(v, ReportViolation::LineZero { .. }))
        );
    }

    #[test]
    fn refuted_needs_review_evidence() {
        let mut f = scanner("src/a.rs");
        f.status = FindingStatus::Refuted;
        let id = f.id.clone();
        assert_eq!(
            only(&report(vec![f], vec![])),
            vec![ReportViolation::RefutedWithoutReviewEvidence { id }]
        );
    }

    #[test]
    fn needs_human_needs_plausible_blockers_and_plan() {
        let mut f = needs_human("src/a.rs");
        f.evidence.clear();
        f.blockers.clear();
        f.validation_plan = None;
        let id = f.id.clone();
        let v = only(&report(vec![f], vec![]));
        assert!(v.contains(&ReportViolation::NeedsHumanWithoutPlausible { id: id.clone() }));
        assert!(v.contains(&ReportViolation::NeedsHumanWithoutBlockers { id: id.clone() }));
        assert!(v.contains(&ReportViolation::NeedsHumanWithoutValidationPlan { id }));
    }

    #[test]
    fn needs_human_from_a_trust_policy_cap_needs_its_own_cwe_line() {
        let mut f = needs_human("src/a.rs");
        f.evidence.clear();
        f.cwe = Some("CWE-327".into());
        f.evidence.push(ev("adversarial", "refuted: r"));
        f.evidence
            .push(ev("adversarial", "trust_policy: llm_refute_capped CWE-327"));
        assert_eq!(only(&report(vec![f.clone()], vec![])), vec![]);
        // The line must name the finding's own (capped) CWE.
        f.cwe = Some("CWE-78".into());
        let id = f.id.clone();
        assert_eq!(
            only(&report(vec![f], vec![])),
            vec![ReportViolation::NeedsHumanWithoutPlausible { id }]
        );
    }

    #[test]
    fn refuted_capped_cwe_needs_an_operator_precheck_or_carried_basis() {
        let mut f = scanner("src/a.rs");
        f.status = FindingStatus::Refuted;
        f.cwe = Some("external/cwe/cwe-614".into());
        f.evidence
            .push(ev("adversarial", "refuted: cookie is not sensitive"));
        f.evidence.push(ev(
            "prior_run",
            "carried_from_prior: 2026.json (prior status refuted, source unchanged)",
        ));
        let model_only = report(vec![f.clone()], vec![]);
        let want = ReportViolation::RefutedCappedCweByModelOnly {
            id: f.id.clone(),
            cwe: "CWE-614",
        };
        assert_eq!(only(&model_only), vec![want.clone()]);
        assert!(
            want.to_string()
                .contains("model refutation alone cannot close CWE-614")
        );
        // A carried non-model refutation for this CWE is a basis.
        let mut carried = f.clone();
        carried
            .evidence
            .push(ev("prior_run", "trust_policy: carried_refutation CWE-614"));
        assert_eq!(only(&report(vec![carried], vec![])), vec![]);
        // ...but not for another CWE.
        let mut wrong = f.clone();
        wrong
            .evidence
            .push(ev("prior_run", "trust_policy: carried_refutation CWE-327"));
        assert_eq!(only(&report(vec![wrong], vec![])), vec![want]);
        // An operator decision or a failed pre-check is a basis.
        let mut op = f.clone();
        op.evidence.push(EvidenceItem {
            kind: EvidenceKind::OperatorReview,
            source: "dashboard".into(),
            detail: "operator_decision: refuted".into(),
            recorded_at: "t".into(),
        });
        op.severity_basis = SeverityBasis::Operator;
        assert_eq!(only(&report(vec![op], vec![])), vec![]);
        let mut pre = f.clone();
        crate::audit::precheck::apply_precheck(&mut pre, vec!["line out of range".into()]);
        pre.status = FindingStatus::Refuted;
        assert_eq!(only(&report(vec![pre], vec![])), vec![]);
        // Uncapped CWEs keep the old rule.
        let mut uncapped = f.clone();
        uncapped.cwe = Some("CWE-78".into());
        assert_eq!(only(&report(vec![uncapped], vec![])), vec![]);
    }

    /// N1: a report saved before the trust policy is migrated on read, then
    /// validated strictly.
    #[test]
    fn migration_reopens_pre_policy_model_refutations_then_validates_strictly() {
        use crate::audit::trust_policy::migrate_capped_refutations;
        let refuted = |file: &str, cwe: &str| {
            let mut f = ai(file);
            f.status = FindingStatus::Refuted;
            f.cwe = Some(cwe.into());
            f.evidence.push(ev("adversarial", "refuted: constant key"));
            f
        };
        let model_only = refuted("src/a.rs", "CWE-327");
        let mut op = refuted("src/b.rs", "CWE-328");
        op.evidence.push(EvidenceItem {
            kind: EvidenceKind::OperatorReview,
            source: "dashboard".into(),
            detail: "operator_decision: refuted".into(),
            recorded_at: "t".into(),
        });
        op.severity_basis = SeverityBasis::Operator;
        let mut carried = refuted("src/c.rs", "CWE-501");
        carried
            .evidence
            .push(ev("prior_run", "trust_policy: carried_refutation CWE-501"));
        let uncapped = refuted("src/d.rs", "CWE-78");
        let mut no_review = ai("src/e.rs");
        no_review.status = FindingStatus::Refuted;
        no_review.cwe = Some("CWE-614".into());
        let mut r = report(
            vec![model_only, op, carried, uncapped, no_review.clone()],
            vec![],
        );
        let mut strict = only(&r);
        strict.retain(|v| !matches!(v, ReportViolation::RefutedWithoutReviewEvidence { .. }));
        assert_eq!(
            strict,
            vec![ReportViolation::RefutedCappedCweByModelOnly {
                id: r.findings[0].id.clone(),
                cwe: "CWE-327"
            }]
        );
        // The finding with no review evidence is not the policy's case: it
        // stays invalid (migration does not repair other violations).
        r.findings.pop();
        r.summary = Summary::from_findings(&r.findings, 0, 0, GatePolicy::default(), &[]);
        let before_refuted = r.summary.ai_audit_refuted;
        let before = r.clone();
        assert_eq!(migrate_capped_refutations(&mut r), 1);
        let f = &r.findings[0];
        assert_eq!(f.status, FindingStatus::NeedsHuman);
        assert_eq!(f.blockers.len(), 1);
        assert!(f.validation_plan.as_ref().is_some_and(|p| !p.is_empty()));
        let line = f.evidence.last().unwrap();
        assert_eq!(line.detail, "trust_policy: llm_refute_capped CWE-327");
        assert_eq!(line.recorded_at, r.started_at, "deterministic on re-read");
        assert_eq!(
            line.source,
            crate::audit::trust_policy::MIGRATION_SOURCE,
            "no verifier ran"
        );
        // Operator, carried and uncapped refutations are untouched.
        assert_eq!(
            serde_json::to_value(&r.findings[1..]).unwrap(),
            serde_json::to_value(&before.findings[1..]).unwrap()
        );
        // The summary follows the findings, and the strict check passes.
        assert_eq!(r.summary.ai_audit_refuted, before_refuted - 1);
        assert_eq!(only(&r), vec![]);
        // Idempotent.
        let once = r.clone();
        assert_eq!(migrate_capped_refutations(&mut r), 0);
        assert_eq!(
            serde_json::to_string(&r).unwrap(),
            serde_json::to_string(&once).unwrap()
        );
        // A refuted finding without review evidence is left for the
        // validator to reject.
        let mut bad = report(vec![no_review], vec![]);
        assert_eq!(migrate_capped_refutations(&mut bad), 0);
        assert!(!only(&bad).is_empty());
    }

    #[test]
    fn blockers_only_on_needs_human() {
        let mut f = scanner("src/a.rs");
        f.blockers = vec!["x".into()];
        let id = f.id.clone();
        assert_eq!(
            only(&report(vec![f], vec![])),
            vec![ReportViolation::BlockersOnNonNeedsHuman { id }]
        );
    }

    #[test]
    fn suppressed_and_confirmed_need_operator_or_carried_provenance() {
        let mut s = scanner("src/a.rs");
        s.status = FindingStatus::Suppressed;
        let mut c = scanner("src/b.rs");
        c.status = FindingStatus::Confirmed;
        let v = only(&report(vec![s.clone(), c.clone()], vec![]));
        assert_eq!(v.len(), 2, "{v:?}");
        s.evidence.push(ev(
            "prior_run",
            &format!("{CARRIED_FROM_PRIOR_PREFIX} p.json"),
        ));
        c.severity_basis = SeverityBasis::Operator;
        assert_eq!(only(&report(vec![s, c], vec![])), vec![]);
    }

    /// The gateway's dashboard write (contract on
    /// `EvidenceKind::OperatorReview`): status + operator_review evidence +
    /// severity_basis operator + by_severity / needs_human_by_severity
    /// recomputed with `severity_buckets`; nothing else in the summary.
    fn operator_edit(r: &mut AuditReport, idx: usize, status: FindingStatus) {
        let f = &mut r.findings[idx];
        f.status = status;
        f.severity_basis = SeverityBasis::Operator;
        f.evidence.push(EvidenceItem {
            kind: EvidenceKind::OperatorReview,
            source: "dashboard".into(),
            detail: format!("operator_decision: {status:?}").to_lowercase(),
            recorded_at: "2026-10-03T00:00:00Z".into(),
        });
        let (by, nh) = crate::audit::schema::severity_buckets(
            &r.findings,
            r.summary.gate_includes_needs_human,
        );
        r.summary.by_severity = by;
        r.summary.needs_human_by_severity = nh;
        r.summary.ai_audit_refuted = r
            .findings
            .iter()
            .filter(|f| {
                f.source_engine == AI_AUDIT_ENGINE_NAME && f.status == FindingStatus::Refuted
            })
            .count();
        r.summary.ai_audit_needs_human = r
            .findings
            .iter()
            .filter(|f| {
                f.source_engine == AI_AUDIT_ENGINE_NAME && f.status == FindingStatus::NeedsHuman
            })
            .count();
    }

    #[test]
    fn operator_decisions_validate_for_each_status() {
        for status in [
            FindingStatus::Confirmed,
            FindingStatus::Suppressed,
            FindingStatus::Refuted,
        ] {
            // A scanner finding and an ai_audit NeedsHuman finding.
            let mut r = report(vec![scanner("src/a.rs"), needs_human("src/c.rs")], vec![]);
            operator_edit(&mut r, 0, status);
            assert_eq!(only(&r), vec![], "scanner -> {status:?}");
            operator_edit(&mut r, 1, status);
            assert_eq!(only(&r), vec![], "needs_human -> {status:?}");
        }
    }

    #[test]
    fn operator_review_evidence_alone_or_basis_alone_is_enough() {
        let mut ev_only = scanner("src/a.rs");
        ev_only.status = FindingStatus::Confirmed;
        ev_only.evidence.push(EvidenceItem {
            kind: EvidenceKind::OperatorReview,
            source: "dashboard".into(),
            detail: "operator_decision: confirmed".into(),
            recorded_at: "t".into(),
        });
        let mut basis_only = scanner("src/b.rs");
        basis_only.status = FindingStatus::Refuted;
        basis_only.severity_basis = SeverityBasis::Operator;
        assert_eq!(only(&report(vec![ev_only, basis_only], vec![])), vec![]);
    }

    #[test]
    fn operator_edit_without_summary_recompute_is_rejected() {
        let mut r = report(vec![scanner("src/a.rs")], vec![]);
        let before = r.summary.clone();
        operator_edit(&mut r, 0, FindingStatus::Suppressed);
        r.summary = before;
        assert!(only(&r).contains(&ReportViolation::SummaryMismatch {
            field: "by_severity"
        }));
    }

    #[test]
    fn operator_edit_with_stale_ai_audit_counters_is_rejected() {
        let mut r = report(vec![needs_human("src/c.rs")], vec![]);
        let stale = r.summary.clone();
        operator_edit(&mut r, 0, FindingStatus::Refuted);
        r.summary.ai_audit_refuted = stale.ai_audit_refuted;
        r.summary.ai_audit_needs_human = stale.ai_audit_needs_human;
        let v = only(&r);
        assert!(v.contains(&ReportViolation::SummaryMismatch {
            field: "ai_audit_refuted"
        }));
        assert!(v.contains(&ReportViolation::SummaryMismatch {
            field: "ai_audit_needs_human"
        }));
    }

    #[test]
    fn confirmed_needs_operator_provenance_even_with_review_evidence() {
        let mut c = ai("src/a.rs");
        c.status = FindingStatus::Confirmed;
        c.evidence.push(ev("adversarial", "plausible: r"));
        let id = c.id.clone();
        let v = only(&report(vec![c], vec![]));
        assert!(v.contains(&ReportViolation::StatusWithoutProvenance {
            id,
            status: FindingStatus::Confirmed
        }));
    }

    #[test]
    fn severity_basis_must_match_engine() {
        let mut a = ai("src/a.rs");
        a.severity_basis = SeverityBasis::ScannerRule;
        let mut b = scanner("src/b.rs");
        b.severity_basis = SeverityBasis::ModelSelfReported;
        let v = only(&report(vec![a, b], vec![]));
        assert_eq!(
            v.iter()
                .filter(|x| matches!(x, ReportViolation::SeverityBasisMismatch { .. }))
                .count(),
            2
        );
    }

    #[test]
    fn summary_must_match_a_recomputation() {
        let mut r = report(vec![scanner("src/a.rs")], vec![]);
        r.summary.by_severity.high = 0;
        r.summary.carried_from_prior = 3;
        let v = only(&r);
        assert!(v.contains(&ReportViolation::SummaryMismatch {
            field: "by_severity"
        }));
        assert!(v.contains(&ReportViolation::SummaryMismatch {
            field: "carried_from_prior"
        }));
    }

    #[test]
    fn coverage_paths_unique_ids_present_and_shapes() {
        let m = |p: &str, status, ids: Vec<String>| ModuleCoverage {
            attack_classes: None,
            prior_status: None,
            checks: Vec::new(),
            hardening: Vec::new(),
            leads: Vec::new(),
            module_path: p.into(),
            status,
            reason: None,
            reviewed_paths: vec![],
            truncated_paths: vec![],
            candidate_ids: ids,
            scope_paths: vec![],
            selected: false,
            attempts: vec![],
        };
        let cov = vec![
            m("a", ModuleCoverageStatus::Covered, vec![]),
            m("a", ModuleCoverageStatus::Covered, vec![]),
            m("b", ModuleCoverageStatus::Candidate, vec!["ghost".into()]),
            m("c", ModuleCoverageStatus::Candidate, vec![]),
            m("d", ModuleCoverageStatus::Deferred, vec![]),
            m("e", ModuleCoverageStatus::ParseFailed, vec![]),
        ];
        let v = only(&report(vec![], cov));
        assert!(v.contains(&ReportViolation::DuplicateCoverageModule {
            module_path: "a".into()
        }));
        assert!(v.contains(&ReportViolation::CoverageCandidateMissing {
            module_path: "b".into(),
            id: "ghost".into()
        }));
        let shapes = v
            .iter()
            .filter(|x| matches!(x, ReportViolation::CoverageStatusShape { .. }))
            .count();
        assert_eq!(shapes, 3, "{v:?}");
    }

    fn complete_coverage_fixture() -> ModuleCoverage {
        serde_json::from_value(serde_json::json!({
            "module_path": "src", "status": "covered", "reason": null,
            "selected": true, "scope_paths": ["src/a.rs"],
            "reviewed_paths": ["src/a.rs"], "truncated_paths": [], "candidate_ids": [],
            "attempts": [{"model": "mock", "family": "fixture", "status": "covered", "reason": null,
                "duration_ms": 1, "timed_out": false,
                "files": [{"path": "src/a.rs", "read_status": "included", "source_bytes": 1,
                    "source_lines": 1, "submitted_bytes": 1, "start_line": 1, "end_line": 1,
                    "truncated": false, "reason": null}]}]
        }))
        .unwrap()
    }

    #[test]
    fn usage_limit_deferred_retains_successful_finder_evidence() {
        let mut module = complete_coverage_fixture();
        module.status = ModuleCoverageStatus::Deferred;
        module.reason = Some("provider_usage_limit".into());
        let mut r = report(vec![], vec![module.clone()]);
        r.run_status = RunStatus::Incomplete;
        r.incomplete_reason = Some(vettalon_contract::coverage::IncompleteReason::UnitsFailed);
        let violations = only(&r);
        assert!(violations.is_empty(), "{violations:?}");
        module.reason = Some("max_modules".into());
        assert!(!only(&report(vec![], vec![module])).is_empty());
    }

    #[test]
    fn attack_class_coverage_validates_missing_checks_and_rejects_false_covered() {
        use crate::audit::attack_classes::{AttackClassMode, select};
        let mut module = complete_coverage_fixture();
        module.attack_classes = select(
            AttackClassMode::Auto,
            &[("src/a.rs".into(), "eval( fetch(".into())],
        );
        module.checks.push(super::super::schema::CoverageCheck {
            attack_class: Some("injection".into()),
            invariant: "Input is separated from code".into(),
            paths: vec!["src/a.rs".into()],
            result: "The call passes input as data".into(),
        });
        assert!(!only(&report(vec![], vec![module.clone()])).is_empty());
        module.status = ModuleCoverageStatus::ReviewedNoChecks;
        module.reason = Some("shallow_missing_class_checks: ssrf".into());
        assert!(only(&report(vec![], vec![module.clone()])).is_empty());
        module.checks[0].attack_class = Some("path_file".into());
        assert!(!only(&report(vec![], vec![module])).is_empty());
    }

    #[test]
    fn attack_class_coverage_accepts_unclassified_checks() {
        use crate::audit::attack_classes::{AttackClassMode, select};
        for source in ["fn main() {}", "eval( fetch("] {
            let mut module = complete_coverage_fixture();
            module.attack_classes =
                select(AttackClassMode::Auto, &[("src/a.rs".into(), source.into())]);
            module.checks.push(super::super::schema::CoverageCheck {
                attack_class: None,
                invariant: "Input remains data".into(),
                paths: vec!["src/a.rs".into()],
                result: "Reviewed the call".into(),
            });
            if source.contains("eval") {
                module.status = ModuleCoverageStatus::ReviewedNoChecks;
                module.reason = Some("shallow_missing_class_checks: injection, ssrf".into());
            }
            assert!(only(&report(vec![], vec![module])).is_empty(), "{source}");
        }
    }

    #[test]
    fn modern_covered_without_content_is_partial_and_rejected() {
        let valid = complete_coverage_fixture();
        assert!(only(&report(vec![], vec![valid.clone()])).is_empty());
        for scenario in [
            "no_attempts",
            "empty_scope",
            "only_empty_files",
            "failed_attempt",
            "duplicate_scope",
            "candidate_without_attempt",
        ] {
            let mut module = valid.clone();
            match scenario {
                "no_attempts" => {
                    module.attempts.clear();
                    module.reviewed_paths.clear();
                }
                "empty_scope" => {
                    module.scope_paths.clear();
                    module.attempts[0].files.clear();
                    module.reviewed_paths.clear();
                }
                "only_empty_files" => {
                    let file = &mut module.attempts[0].files[0];
                    file.read_status = super::super::schema::FileReadStatus::Empty;
                    file.source_bytes = Some(0);
                    file.source_lines = Some(0);
                    file.submitted_bytes = 0;
                    file.start_line = None;
                    file.end_line = None;
                    module.reviewed_paths.clear();
                }
                "failed_attempt" => {
                    module.attempts[0].status = ModuleCoverageStatus::LlmFailed;
                    module.reviewed_paths.clear();
                }
                "duplicate_scope" => module.scope_paths.push("src/a.rs".into()),
                "candidate_without_attempt" => {
                    module.status = ModuleCoverageStatus::Candidate;
                    module.attempts.clear();
                    module.reviewed_paths.clear();
                }
                _ => unreachable!(),
            }
            let summary =
                super::super::schema::CoverageSummary::from_coverage(std::slice::from_ref(&module));
            assert!(
                summary.partial,
                "{scenario}: missing content must count as partial"
            );
            assert_eq!(
                summary.scanned, 0,
                "{scenario}: malformed evidence must not count as scanned"
            );
            assert!(only(&report(vec![], vec![module])).iter().any(|v| matches!(v,
                ReportViolation::CoverageStatusShape { detail, .. } if detail.contains("effective content") || detail.contains("source scope") || detail.contains("duplicate scope"))), "{scenario}");
        }
    }

    #[test]
    fn modern_ledger_cannot_mix_in_legacy_covered_as_verified() {
        let mut legacy = complete_coverage_fixture();
        legacy.module_path = "legacy".into();
        legacy.selected = false;
        legacy.scope_paths.clear();
        legacy.attempts.clear();
        let legacy_only = report(vec![], vec![legacy.clone()]);
        assert!(
            only(&legacy_only).is_empty(),
            "wholly legacy JSON remains readable and unknown"
        );
        let mixed = vec![complete_coverage_fixture(), legacy];
        let summary = super::super::schema::CoverageSummary::from_coverage(&mixed);
        assert!(summary.partial);
        assert_eq!((summary.scanned, summary.skipped), (1, 1));
        assert!(only(&report(vec![], mixed)).iter().any(|v| matches!(v,
            ReportViolation::CoverageStatusShape { detail, .. } if detail.contains("effective content"))));
    }

    #[test]
    fn new_deferred_scope_without_attempts_cannot_claim_complete() {
        let module = ModuleCoverage {
            attack_classes: None,
            prior_status: None,
            checks: Vec::new(),
            hardening: Vec::new(),
            leads: Vec::new(),
            module_path: "src".into(),
            status: ModuleCoverageStatus::Deferred,
            reason: Some("max_modules".into()),
            scope_paths: vec!["src/a.rs".into()],
            selected: false,
            reviewed_paths: vec![],
            truncated_paths: vec![],
            candidate_ids: vec![],
            attempts: vec![],
        };
        let mut report = report(vec![], vec![module]);
        assert!(only(&report).iter().any(|v| matches!(v, ReportViolation::CoverageStatusShape { detail, .. } if detail.contains("run_status is complete"))));
        report.run_status = RunStatus::Incomplete;
        report.incomplete_reason = Some(IncompleteReason::ScopeNotFullyReviewed);
        assert!(only(&report).is_empty());
    }

    #[test]
    fn new_partial_coverage_cannot_claim_complete_or_full_coverage() {
        use super::super::schema::{FileCoverage, FileReadStatus, ModuleAttempt};
        let file = FileCoverage {
            path: "src/a.rs".into(),
            read_status: FileReadStatus::Included,
            source_bytes: Some(10),
            source_lines: Some(2),
            submitted_bytes: 5,
            start_line: Some(1),
            end_line: Some(1),
            truncated: true,
            reason: None,
            source_sha256: None,
            submitted_sha256: None,
        };
        let attempt = ModuleAttempt {
            model: "mock".into(),
            family: "mock".into(),
            status: ModuleCoverageStatus::PartiallyReviewed,
            reason: None,
            files: vec![file],
            duration_ms: 1,
            timed_out: false,
            source_receipt: None,
        };
        let module = ModuleCoverage {
            attack_classes: None,
            prior_status: None,
            checks: Vec::new(),
            hardening: Vec::new(),
            leads: Vec::new(),
            module_path: "src".into(),
            status: ModuleCoverageStatus::PartiallyReviewed,
            reason: None,
            scope_paths: vec!["src/a.rs".into()],
            selected: true,
            reviewed_paths: vec!["src/a.rs".into()],
            truncated_paths: vec!["src/a.rs".into()],
            candidate_ids: vec![],
            attempts: vec![attempt],
        };
        let mut report = report(vec![], vec![module]);
        assert!(only(&report).iter().any(|v| matches!(v, ReportViolation::CoverageStatusShape { detail, .. } if detail.contains("run_status is complete"))));
        report.run_status = RunStatus::Incomplete;
        report.incomplete_reason = Some(IncompleteReason::ScopeNotFullyReviewed);
        assert!(only(&report).is_empty());
        use super::super::schema::{
            SourceCallKind, SourceCallReceipt, SourceCallResponse, SourceReceipt,
        };
        report.coverage[0].attempts[0].files[0].source_sha256 = Some("a".repeat(64));
        report.coverage[0].attempts[0].files[0].submitted_sha256 = Some("b".repeat(64));
        report.coverage[0].attempts[0].source_receipt = Some(SourceReceipt {
            calls: vec![SourceCallReceipt {
                kind: SourceCallKind::Primary,
                prompt_sha256: "c".repeat(64),
                prompt_bytes: 100,
                response: SourceCallResponse::Returned,
                valid_reply: true,
            }],
        });
        assert!(only(&report).is_empty());
        report.coverage[0].attempts[0]
            .source_receipt
            .as_mut()
            .unwrap()
            .calls[0]
            .response = SourceCallResponse::Unknown;
        assert!(only(&report).iter().any(|v| matches!(v, ReportViolation::CoverageStatusShape { detail, .. } if detail.contains("without observed response"))));
        report.coverage[0].attempts[0]
            .source_receipt
            .as_mut()
            .unwrap()
            .calls[0]
            .response = SourceCallResponse::Returned;
        report.coverage[0].attempts[0].files[0].submitted_sha256 = None;
        assert!(only(&report).iter().any(|v| matches!(v, ReportViolation::CoverageStatusShape { detail, .. } if detail.contains("missing submitted source hash"))));
        report.coverage[0].status = ModuleCoverageStatus::Covered;
        assert!(only(&report).iter().any(|v| matches!(v, ReportViolation::CoverageStatusShape { detail, .. } if detail.contains("covered status with incomplete"))));
        report.coverage[0].status = ModuleCoverageStatus::PartiallyReviewed;
        report.coverage[0].attempts[0].files[0].source_bytes = Some(1000);
        report.coverage[0].attempts[0].files[0].source_lines = Some(1000);
        report.coverage[0].attempts[0].files[0].end_line = Some(9999);
        report.coverage[0].attempts[0].files[0].truncated = false;
        let violations = only(&report);
        for detail in [
            "truncation does not match",
            "line range exceeds",
            "truncated_paths do not match",
        ] {
            assert!(violations.iter().any(|v| matches!(v, ReportViolation::CoverageStatusShape { detail: actual, .. } if actual.contains(detail))), "{detail}: {violations:?}");
        }
        report.coverage[0].scope_paths.push("src/missing.rs".into());
        assert!(only(&report).iter().any(|v| matches!(v, ReportViolation::CoverageStatusShape { detail, .. } if detail.contains("every scope path"))));
    }

    #[test]
    fn run_status_and_reason_must_agree() {
        let mut r = report(vec![], vec![]);
        r.run_status = RunStatus::Incomplete;
        assert_eq!(only(&r), vec![ReportViolation::IncompleteWithoutReason]);
        r.run_status = RunStatus::Complete;
        r.incomplete_reason = Some(IncompleteReason::EngineUnavailable);
        assert_eq!(only(&r), vec![ReportViolation::CompleteWithReason]);
        r.run_status = RunStatus::Incomplete;
        assert_eq!(only(&r), vec![]);
    }

    #[test]
    fn verifier_independence_must_match_agents_and_evidence() {
        let mut r = report(vec![], vec![]);
        r.verifier = VerifierInfo {
            independence: VerifierIndependence::DifferentAgent,
            audit_agent: Some("a".into()),
            verifier_agent: Some("a".into()),
        };
        assert_eq!(only(&r).len(), 1);
        r.verifier.independence = VerifierIndependence::SameAgent;
        r.verifier.verifier_agent = Some("b".into());
        assert_eq!(only(&r).len(), 1);
        r.verifier.verifier_agent = Some("a".into());
        assert_eq!(only(&r), vec![]);

        let mut nh = report(vec![needs_human("src/a.rs")], vec![]);
        nh.verifier.independence = VerifierIndependence::NotRun;
        assert_eq!(only(&nh).len(), 1);
    }

    #[test]
    fn verifier_correction_requires_a_passed_precheck() {
        let mut f = needs_human("src/a.rs");
        f.evidence
            .push(ev("adversarial", "verifier_corrected: line 10→14"));
        let id = f.id.clone();
        assert_eq!(
            only(&report(vec![f.clone()], vec![])),
            vec![ReportViolation::CorrectedWithoutPassedPrecheck { id: id.clone() }]
        );
        f.precheck = Some(crate::audit::schema::PrecheckResult {
            passed: false,
            violations: vec!["x".into()],
        });
        assert!(
            only(&report(vec![f.clone()], vec![]))
                .contains(&ReportViolation::CorrectedWithoutPassedPrecheck { id })
        );
        f.precheck = Some(crate::audit::schema::PrecheckResult {
            passed: true,
            violations: vec![],
        });
        assert_eq!(only(&report(vec![f], vec![])), vec![]);
    }

    #[test]
    fn violations_display_as_one_line_each() {
        let v = ReportViolation::SummaryMismatch { field: "coverage" };
        assert_eq!(
            v.to_string(),
            "summary.coverage does not match the findings/coverage"
        );
        assert!(
            !ReportViolation::IncompleteWithoutReason
                .to_string()
                .contains('\n')
        );
    }
}
