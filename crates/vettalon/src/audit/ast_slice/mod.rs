//! Bounded static evidence attached to existing findings in shadow mode.

mod flow;
mod flow_py;
mod source;

use std::collections::BTreeMap;
use std::path::Path;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use super::schema::Finding;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Mode {
    #[default]
    Off,
    Shadow,
    Strict,
}

impl Mode {
    pub fn from_flags(enabled: bool, strict: bool) -> Self {
        match (enabled, strict) {
            (_, true) => Self::Strict,
            (true, false) => Self::Shadow,
            _ => Self::Off,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct AstSliceLimits {
    pub max_file_bytes: usize,
    pub max_ast_depth: usize,
    pub max_files_per_slice: usize,
    pub max_import_hops: usize,
    pub max_slice: Duration,
    pub max_scan: Duration,
    pub max_total_bytes_per_scan: usize,
}

impl Default for AstSliceLimits {
    fn default() -> Self {
        Self {
            max_file_bytes: 512 * 1024,
            max_ast_depth: 128,
            max_files_per_slice: 32,
            max_import_hops: 4,
            max_slice: Duration::from_millis(150),
            max_scan: Duration::from_secs(15),
            max_total_bytes_per_scan: 64 * 1024 * 1024,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum IncompleteReason {
    FileTooLarge,
    ParseError,
    EncodingError,
    DepthLimitExceeded,
    HopLimitExceeded,
    FileLimitExceeded,
    SliceTimeout,
    ScanBudgetExhausted,
    SymlinkEscape,
    PathOutsideRoot,
    IoError,
    DuplicateFindingId,
    DynamicImportUnresolved,
    AmbiguousImport,
    ImportReferenceLimitExceeded,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SkipReason {
    UnsupportedExtension,
    OutOfScopeCwe,
    NoFileLocation,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialOrd, Ord, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Classification {
    /// The analyzed code leaves the sink's behavior undetermined.
    Inconclusive,
    GuardedOrBenignCandidate,
    CorroboratedSinkFlow,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct Step {
    pub path: String,
    pub line: usize,
    pub byte_start: usize,
    pub byte_end: usize,
    pub symbol: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Outcome {
    Evaluated {
        classification: Classification,
        chain: Vec<Step>,
    },
    Skipped {
        reason: SkipReason,
    },
    Incomplete {
        reason: IncompleteReason,
    },
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DetailReason {
    DynamicLoaderArg,
    PythonImportStateMutation,
    ResolverConfigUnresolved,
    ConstructorUnresolved,
    WildcardOrCycleUnresolved,
    ComputedCallUnresolved,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct DetailLocation {
    pub path: String,
    pub line: usize,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct Evidence {
    pub evidence_kind: EvidenceKind,
    #[serde(flatten)]
    pub outcome: Outcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail_reason: Option<DetailReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail_location: Option<DetailLocation>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    StaticAstEvidence,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct Summary {
    pub total_units: usize,
    pub evaluated: usize,
    pub skipped: usize,
    pub incomplete: usize,
    pub incomplete_reasons: BTreeMap<IncompleteReason, usize>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct Report {
    #[serde(flatten)]
    pub summary: Summary,
    pub by_finding: BTreeMap<String, Evidence>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Family {
    Command,
    Path,
}

#[derive(Clone, Copy)]
struct Deadline {
    slice: Instant,
    scan: Instant,
}

impl Deadline {
    fn check(self) -> Result<(), IncompleteReason> {
        #[cfg(test)]
        TEST_DEADLINE.with(|state| match state.get() {
            Some((0, reason)) => Err(reason),
            Some((left, reason)) => {
                state.set(Some((left - 1, reason)));
                Ok(())
            }
            None => Ok(()),
        })?;
        self.check_at(Instant::now())
    }

    fn check_at(self, now: Instant) -> Result<(), IncompleteReason> {
        if now >= self.scan {
            Err(IncompleteReason::ScanBudgetExhausted)
        } else if now >= self.slice {
            Err(IncompleteReason::SliceTimeout)
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
thread_local! {
    static TEST_DEADLINE: std::cell::Cell<Option<(usize, IncompleteReason)>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
fn cancel_after<T>(checks: usize, reason: IncompleteReason, action: impl FnOnce() -> T) -> T {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            TEST_DEADLINE.with(|state| state.set(None));
        }
    }
    TEST_DEADLINE.with(|state| state.set(Some((checks, reason))));
    let _reset = Reset;
    action()
}

fn inventory(finding: &Finding) -> Result<(Family, u32), SkipReason> {
    let cwe = finding.cwe.as_deref().and_then(super::cwe::normalize);
    let family = match cwe.as_deref() {
        Some("CWE-77" | "CWE-78") => Family::Command,
        Some("CWE-22") => Family::Path,
        _ => return Err(SkipReason::OutOfScopeCwe),
    };
    let line = finding
        .line
        .filter(|&line| line > 0)
        .filter(|_| !finding.file.is_empty())
        .ok_or(SkipReason::NoFileLocation)?;
    if !source::supported(Path::new(&finding.file)) {
        return Err(SkipReason::UnsupportedExtension);
    }
    Ok((family, line))
}

pub fn analyze(root: &Path, findings: &[Finding], limits: AstSliceLimits) -> Report {
    let scan = Instant::now() + limits.max_scan;
    let root = root.canonicalize();
    let mut inventory: Vec<_> = findings.iter().map(|f| (f, inventory(f))).collect();
    inventory.sort_by(|(a, _), (b, _)| (&a.file, a.line, &a.id).cmp(&(&b.file, b.line, &b.id)));
    let mut report = Report::default();
    let mut cache = source::ModuleCache::new(limits.max_total_bytes_per_scan);
    for (finding, entry) in inventory {
        if let Some(previous) = report.by_finding.get_mut(&finding.id) {
            previous.outcome = Outcome::Incomplete {
                reason: IncompleteReason::DuplicateFindingId,
            };
            previous.detail_reason = None;
            previous.detail_location = None;
            continue;
        }
        let mut detail_reason = None;
        let mut detail_location = None;
        let outcome = match entry {
            Err(reason) => Outcome::Skipped { reason },
            Ok((family, line)) => {
                let deadline = Deadline {
                    slice: Instant::now() + limits.max_slice,
                    scan,
                };
                let result = root
                    .as_ref()
                    .map_err(|_| source::SourceError::from(IncompleteReason::IoError))
                    .and_then(|root| {
                        source::load(
                            root,
                            Path::new(&finding.file),
                            line as usize,
                            limits,
                            deadline,
                            &mut cache,
                        )
                    })
                    .and_then(|slice| {
                        match slice.language {
                            source::Language::JsTs => flow::classify(
                                &slice,
                                family,
                                line as usize,
                                limits.max_import_hops,
                                deadline,
                            ),
                            source::Language::Python => flow_py::classify(
                                &slice,
                                family,
                                line as usize,
                                limits.max_import_hops,
                                deadline,
                            ),
                        }
                        .map_err(Into::into)
                    });
                match result {
                    Ok((classification, chain)) => Outcome::Evaluated {
                        classification,
                        chain,
                    },
                    Err(error) => {
                        detail_reason = error.detail_reason;
                        detail_location = error.detail_location;
                        Outcome::Incomplete {
                            reason: error.reason,
                        }
                    }
                }
            }
        };
        report.by_finding.insert(
            finding.id.clone(),
            Evidence {
                evidence_kind: EvidenceKind::StaticAstEvidence,
                outcome,
                detail_reason,
                detail_location,
            },
        );
    }
    report.summary = summarize(&report.by_finding);
    report
}

fn summarize(entries: &BTreeMap<String, Evidence>) -> Summary {
    let mut summary = Summary {
        total_units: entries.len(),
        ..Summary::default()
    };
    for evidence in entries.values() {
        match evidence.outcome {
            Outcome::Evaluated { .. } => summary.evaluated += 1,
            Outcome::Skipped { .. } => summary.skipped += 1,
            Outcome::Incomplete { reason } => {
                summary.incomplete += 1;
                *summary.incomplete_reasons.entry(reason).or_default() += 1;
            }
        }
    }
    summary
}

pub fn validate_or_reconcile_ast_slice(report: &super::schema::AuditReport) -> Result<(), String> {
    let Some(slice) = &report.ast_slice else {
        return Ok(());
    };
    if slice.by_finding.len() != report.findings.len()
        || report
            .findings
            .iter()
            .any(|finding| !slice.by_finding.contains_key(&finding.id))
        || report
            .findings
            .iter()
            .map(|f| &f.id)
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            != report.findings.len()
    {
        return Err("AST slice finding IDs do not match the report".into());
    }
    if summarize(&slice.by_finding) != slice.summary {
        return Err("AST slice summary does not match the evidence inventory".into());
    }
    Ok(())
}

pub(crate) const STRICT_INCOMPLETE_EXIT: i32 = 2;

pub fn exit_code(ordinary: i32, mode: Mode, report: Option<&Report>) -> i32 {
    let strict_gap = mode == Mode::Strict && report.is_some_and(|r| r.summary.incomplete > 0);
    ordinary.max(if strict_gap {
        STRICT_INCOMPLETE_EXIT
    } else {
        0
    })
}

#[cfg(test)]
mod tests;
