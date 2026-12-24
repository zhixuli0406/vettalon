//! Offline policy for evidence recorded by the existing verification backends.

mod batch;
mod input;
mod proof;
#[cfg(test)]
mod tests;

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use serde::Serialize;
use vettalon_contract::coverage::RunStatus;

use super::evidence_level::EvidenceLevel;
use super::schema::{AuditReport, EvidenceKind, Finding, FindingStatus, ProofLevel, Severity};

pub use input::{parse_report, read_report, write_atomic};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustTier {
    StaticOnly,
    RefuterReviewed,
    PatternDemo,
    TargetExecutionNoControl,
    DifferentialVerified,
    MaintainerConfirmed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MinimumEvidence {
    Differential,
    Target,
    Confirmed,
}

pub struct Policy {
    pub severity: Severity,
    pub evidence: MinimumEvidence,
    pub allow_maintainer_confirmed: bool,
    pub allow_incomplete: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            severity: Severity::High,
            evidence: MinimumEvidence::Differential,
            allow_maintainer_confirmed: false,
            allow_incomplete: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Pass,
    Block,
    Incomplete,
}

#[derive(Debug, Serialize)]
pub struct Rejection {
    pub finding_id: Option<String>,
    pub receipt_path: Option<String>,
    pub reasons: Vec<&'static str>,
}

#[derive(Debug, Serialize)]
pub struct FindingResult {
    pub finding_id: String,
    pub trust_tier: TrustTier,
    pub verified_backed: bool,
    pub maintainer_confirmed: bool,
    pub blocks: bool,
    pub receipt_rejections: Vec<usize>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub differential_limitations: Vec<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence_rejection: Option<&'static str>,
}

#[derive(Debug, Serialize)]
pub struct GateResult {
    pub schema: &'static str,
    pub rules_version: &'static str,
    pub total_active_findings: usize,
    pub verified_backed_count: usize,
    pub maintainer_confirmed_count: usize,
    pub unverified_denominator: usize,
    pub rejected_receipt_count: usize,
    pub gate_verdict: Verdict,
    pub incomplete_reasons: Vec<String>,
    pub rejected_receipts: Vec<Rejection>,
    pub findings: Vec<FindingResult>,
}

impl GateResult {
    pub fn render_text(&self) -> String {
        use std::fmt::Write;
        let mut output = format!(
            "Verification gate: {}\nActive findings: {}\nVerified-backed: {}\nMaintainer-confirmed (overlapping statistic): {}\nUnverified denominator: {}\nRejected receipts: {}",
            match self.gate_verdict {
                Verdict::Pass => "Pass",
                Verdict::Block => "Block",
                Verdict::Incomplete => "Incomplete",
            },
            self.total_active_findings,
            self.verified_backed_count,
            self.maintainer_confirmed_count,
            self.unverified_denominator,
            self.rejected_receipt_count,
        );
        if self.total_active_findings == 0 {
            output.push_str("\nVerified ratio: N/A (no active findings)");
        } else {
            let _ = write!(
                output,
                "\nVerified ratio: verified {}/{} ({} unverified — unverified does not imply safe)",
                self.verified_backed_count, self.total_active_findings, self.unverified_denominator
            );
        }
        for reason in &self.incomplete_reasons {
            let _ = write!(output, "\nIncomplete: {reason}");
        }
        for finding in &self.findings {
            if !finding.differential_limitations.is_empty() {
                let _ = write!(
                    output,
                    "\nDifferential evidence limits for {}: {}",
                    finding.finding_id,
                    finding.differential_limitations.join(", ")
                );
            }
        }
        for rejection in &self.rejected_receipts {
            let _ = write!(
                output,
                "\nRejected {} {}: {}",
                rejection.finding_id.as_deref().unwrap_or("-"),
                rejection.receipt_path.as_deref().unwrap_or("-"),
                rejection.reasons.join(", ")
            );
        }
        output
    }

    pub fn exit_code(&self) -> i32 {
        match self.gate_verdict {
            Verdict::Pass => 0,
            Verdict::Block => 1,
            Verdict::Incomplete => 2,
        }
    }
}

struct Candidate {
    path: PathBuf,
    finding: Option<String>,
    tier: Option<TrustTier>,
    reasons: Vec<&'static str>,
    incomplete: bool,
    binding: Option<batch::Binding>,
    conflicting_verdict: bool,
}

pub fn printable(value: &str) -> String {
    value
        .chars()
        .take(1024)
        .flat_map(char::escape_debug)
        .collect()
}

pub(super) fn active(finding: &Finding) -> bool {
    !matches!(
        finding.status,
        FindingStatus::Refuted | FindingStatus::Suppressed
    )
}

fn in_scope(report: &AuditReport, finding: &Finding) -> bool {
    report.scope.as_ref().is_none_or(|scope| {
        scope.changed_files > 0
            && !super::diff_scope::outside_diff_scope(finding)
            && super::diff_scope::scope_path(finding).is_some()
    })
}

fn report_evidence(finding: &Finding) -> (TrustTier, &'static str) {
    if finding
        .proof_evidence
        .iter()
        .any(|proof| proof.level == ProofLevel::PatternDemo)
        || finding
            .evidence
            .iter()
            .any(|item| item.kind == EvidenceKind::PocTranscript)
    {
        return (TrustTier::PatternDemo, "pattern_demo");
    }
    if !finding.proof_evidence.is_empty() {
        return (TrustTier::StaticOnly, "unbacked_operator_proof");
    }
    match finding.evidence_level() {
        EvidenceLevel::RefuterSurvived | EvidenceLevel::RefuterConsistent => {
            (TrustTier::RefuterReviewed, "refuter_review_only")
        }
        EvidenceLevel::PocEffectNoControl => (TrustTier::StaticOnly, "missing_negative_control"),
        EvidenceLevel::PocDifferential => (TrustTier::StaticOnly, "missing_target_receipt"),
        _ => (TrustTier::StaticOnly, "static_only"),
    }
}

pub fn evaluate_report(report: &AuditReport, policy: &Policy) -> GateResult {
    adjudicate_with_policy(report, policy, Vec::new(), None)
}

pub async fn evaluate(
    report: &AuditReport,
    policy: &Policy,
    receipts: &[PathBuf],
    key: Option<&Path>,
) -> Result<GateResult, String> {
    evaluate_with_policy(report, policy, receipts, key, None).await
}

pub async fn evaluate_with_policy(
    report: &AuditReport,
    policy: &Policy,
    receipts: &[PathBuf],
    key: Option<&Path>,
    repository: Option<&mut crate::policy::Effective>,
) -> Result<GateResult, String> {
    let severities = repository.map(|repository| finding_severities(report, repository));
    evaluate_with_severities(report, policy, receipts, key, severities.as_ref()).await
}

pub(super) type FindingSeverities = HashMap<String, Option<Severity>>;

pub(super) fn finding_severities(
    report: &AuditReport,
    repository: &mut crate::policy::Effective,
) -> FindingSeverities {
    report
        .findings
        .iter()
        .filter(|finding| active(finding))
        .map(|finding| {
            let severity = repository.finding(
                &finding.id,
                &finding.rule_id,
                Some(&finding.file),
                finding
                    .package
                    .as_ref()
                    .map(|package| package.name.as_str()),
                finding.severity,
            );
            (finding.id.clone(), severity)
        })
        .collect()
}

pub(super) async fn evaluate_with_severities(
    report: &AuditReport,
    policy: &Policy,
    receipts: &[PathBuf],
    key: Option<&Path>,
    severities: Option<&FindingSeverities>,
) -> Result<GateResult, String> {
    if policy.evidence == MinimumEvidence::Confirmed && !policy.allow_maintainer_confirmed {
        return Err("confirmed evidence requires maintainer confirmation to be enabled".into());
    }
    let candidates = input::load_candidates(report, receipts, key, None, None).await?;
    Ok(adjudicate_with_policy(
        report, policy, candidates, severities,
    ))
}

/// Evaluate a snapshot and return hashes of the receipt bytes used by the gate.
pub async fn evaluate_with_source_digests(
    report: &AuditReport,
    policy: &Policy,
    receipts: &[PathBuf],
    key: Option<&Path>,
    repo_id: &str,
) -> Result<(GateResult, std::collections::BTreeSet<String>), String> {
    if policy.evidence == MinimumEvidence::Confirmed && !policy.allow_maintainer_confirmed {
        return Err("confirmed evidence requires maintainer confirmation to be enabled".into());
    }
    let mut digests = std::collections::BTreeSet::new();
    let candidates =
        input::load_candidates(report, receipts, key, Some(&mut digests), Some(repo_id)).await?;
    Ok((
        adjudicate_with_policy(report, policy, candidates, None),
        digests,
    ))
}

fn adjudicate_with_policy(
    report: &AuditReport,
    policy: &Policy,
    mut candidates: Vec<Candidate>,
    severities: Option<&FindingSeverities>,
) -> GateResult {
    batch::enforce(&mut candidates);
    let mut incomplete = Vec::new();
    if report.run_status == RunStatus::Incomplete || report.incomplete_reason.is_some() {
        let reason = report
            .incomplete_reason
            .and_then(|reason| serde_json::to_value(reason).ok())
            .and_then(|value| value.as_str().map(str::to_owned))
            .unwrap_or_else(|| "unspecified".into());
        incomplete.push(format!("report:{reason}"));
    }
    let mut rejected = Vec::new();
    let mut rejected_by_id = HashMap::<String, Vec<usize>>::new();
    let mut limitations_by_id = HashMap::<String, Vec<&'static str>>::new();
    let mut differential = HashSet::new();
    let mut target = HashSet::new();
    for candidate in candidates {
        let path = printable(&candidate.path.to_string_lossy());
        if candidate.incomplete {
            incomplete.push(format!("receipt:{path}"));
        }
        if let Some(id) = &candidate.finding {
            match candidate.tier {
                Some(TrustTier::DifferentialVerified) => {
                    differential.insert(id.clone());
                }
                Some(TrustTier::TargetExecutionNoControl) => {
                    target.insert(id.clone());
                }
                _ => {}
            }
        }
        if policy.evidence == MinimumEvidence::Target
            && candidate.tier == Some(TrustTier::TargetExecutionNoControl)
            && let Some(id) = &candidate.finding
        {
            limitations_by_id
                .entry(id.clone())
                .or_default()
                .extend(candidate.reasons);
            continue;
        }
        if !candidate.reasons.is_empty() {
            if let Some(id) = &candidate.finding {
                rejected_by_id
                    .entry(id.clone())
                    .or_default()
                    .push(rejected.len());
            }
            rejected.push(Rejection {
                finding_id: candidate.finding.as_deref().map(printable),
                receipt_path: Some(path),
                reasons: candidate.reasons,
            });
        }
    }
    let rejected_receipt_count = rejected.len();
    let mut total = 0;
    let mut verified_count = 0;
    let mut confirmed_count = 0;
    let findings: Vec<_> = report
        .findings
        .iter()
        .map(|finding| {
            let (mut tier, fallback) = report_evidence(finding);
            let active = active(finding);
            let eligible = active && in_scope(report, finding);
            let confirmed =
                eligible && finding.evidence_level() == EvidenceLevel::MaintainerConfirmed;
            let differential = eligible && differential.contains(&finding.id);
            let target = eligible && target.contains(&finding.id);
            if differential {
                tier = TrustTier::DifferentialVerified;
            } else if confirmed {
                tier = TrustTier::MaintainerConfirmed;
            } else if target {
                tier = TrustTier::TargetExecutionNoControl;
            }
            let verified = differential || (policy.evidence == MinimumEvidence::Target && target);
            let human_blocks = confirmed && policy.allow_maintainer_confirmed;
            let qualifies = match policy.evidence {
                MinimumEvidence::Confirmed => human_blocks,
                _ => verified || human_blocks,
            };
            total += usize::from(active);
            verified_count += usize::from(verified);
            confirmed_count += usize::from(confirmed);
            let rejections = rejected_by_id.remove(&finding.id).unwrap_or_default();
            let mut limitations = limitations_by_id.remove(&finding.id).unwrap_or_default();
            limitations.sort_unstable();
            limitations.dedup();
            let blocking_severity = severities
                .and_then(|values| values.get(&finding.id))
                .copied()
                .unwrap_or(Some(finding.severity));
            FindingResult {
                finding_id: printable(&finding.id),
                trust_tier: tier,
                verified_backed: verified,
                maintainer_confirmed: confirmed,
                blocks: qualifies
                    && blocking_severity.is_some_and(|severity| severity >= policy.severity),
                receipt_rejections: rejections,
                differential_limitations: limitations,
                evidence_rejection: if !active {
                    Some("finding_inactive")
                } else if !eligible {
                    Some("outside_diff_scope")
                } else if !verified && !confirmed {
                    Some(fallback)
                } else {
                    None
                },
            }
        })
        .collect();
    GateResult {
        schema: "vettalon.gate/1",
        rules_version: "vg-rules-1",
        total_active_findings: total,
        verified_backed_count: verified_count,
        maintainer_confirmed_count: confirmed_count,
        unverified_denominator: total - verified_count,
        rejected_receipt_count,
        gate_verdict: if !incomplete.is_empty() && !policy.allow_incomplete {
            Verdict::Incomplete
        } else if findings.iter().any(|finding| finding.blocks) {
            Verdict::Block
        } else {
            Verdict::Pass
        },
        incomplete_reasons: incomplete,
        rejected_receipts: rejected,
        findings,
    }
}

pub fn scan_severity(expression: &str) -> Result<Option<Severity>, String> {
    let expression = expression.trim().to_ascii_lowercase();
    if expression == "verified-only" {
        return Ok(Some(Severity::High));
    }
    let Some(value) = expression.strip_prefix("verified-only:") else {
        return Ok(None);
    };
    match value {
        "low" | "medium" | "high" | "critical" => value.parse().map(Some),
        _ => Err("verified-only expects low, medium, high or critical".into()),
    }
}
