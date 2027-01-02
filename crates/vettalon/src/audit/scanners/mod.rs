//! OSS scanner detection + orchestration.
//!
//! For every scanner: detect via `which_cli` → not found ⇒ `EngineMissing`
//! with an honest reason (task discipline: "工具失效停工上報...絕不靜默跳過也
//! 絕不自動安裝"); found ⇒ run it (capped timeout + output, `exec.rs`) →
//! normalize its output into `Finding`s via that scanner's own module. A
//! scanner's raw stdout is untrusted DATA: a parse failure is recorded as
//! `EngineRun.parse_error`, never a panic.
//!
//! `osv-scanner` is a deliberate exception: this wave never invokes it at
//! all (see [`osv_scanner_missing`]) because it queries the network OSV
//! database. Baseline scanner policy avoids that lookup; deep model providers,
//! optional Jev ranking and third-party scanner behavior have separate network
//! boundaries. This module is not an OS egress firewall.
//!
//! Tool discovery is environment-dependent. Private executable-injection seams
//! exercise the same production dispatch with fixed, self-authored subprocess
//! stubs, without changing PATH or invoking installed third-party scanners.
//! JSON contracts also have pure fixture tests in each normalizer.

pub mod cargo_audit;
mod exec;
pub(crate) use exec::{AttestationEnv, TrustedExecutable, run_attestation_subprocess};
#[cfg(all(test, unix))]
pub(crate) use exec::{GIT_SAFE_ENV, git_test_command_bare, git_version};
pub use exec::{
    RunLimits as SubprocessLimits, RunOutcome as SubprocessOutcome,
    run_capped as run_bounded_subprocess, run_capped_bytes as run_bounded_subprocess_bytes,
};
/// Test fixtures that build Git repositories use the same environment.
#[cfg(test)]
pub(crate) use exec::{git_for_security_test, git_test_command};
mod github_actions;
pub mod gitleaks;
pub mod semgrep;
pub(super) mod tree_sitter_static;

use std::path::{Path, PathBuf};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};

use exec::{RunLimits, run_capped};

use crate::audit::schema::{EngineMissing, EngineRun, Finding};

/// Run every applicable OSS scanner against `repo_root` (assumed already
/// canonicalized + validated to exist by the caller). Returns everything
/// needed to build an `AuditReport`: what ran, what didn't (+why), and every
/// normalized finding.
pub async fn run_all(repo_root: &Path) -> (Vec<EngineRun>, Vec<EngineMissing>, Vec<Finding>) {
    let mut engines_run = Vec::new();
    let mut engines_missing = Vec::new();
    let mut findings = Vec::new();

    run_semgrep(
        repo_root,
        &mut engines_run,
        &mut engines_missing,
        &mut findings,
    )
    .await;
    run_gitleaks(
        repo_root,
        &mut engines_run,
        &mut engines_missing,
        &mut findings,
    )
    .await;
    run_osv_scanner(&mut engines_missing);
    run_cargo_audit(
        repo_root,
        &mut engines_run,
        &mut engines_missing,
        &mut findings,
    )
    .await;

    let cancellation = CancelOnDrop(Arc::new(AtomicBool::new(false)));
    let token = Arc::clone(&cancellation.0);
    let root = repo_root.to_path_buf();
    match tokio::task::spawn_blocking(move || tree_sitter_static::run(&root, &token)).await {
        Ok((run, candidates)) => {
            engines_run.push(run);
            findings.extend(candidates);
        }
        Err(error) => engines_run.push(EngineRun {
            unparsed_files: Vec::new(),
            engine: tree_sitter_static::ENGINE_NAME.into(),
            findings_count: 0,
            duration_ms: 0,
            parse_error: Some(format!("static worker failed: {error}")),
            timed_out: false,
        }),
    }

    let root = repo_root.to_path_buf();
    match tokio::task::spawn_blocking(move || github_actions::run(&root)).await {
        Ok((run, candidates)) => {
            engines_run.push(run);
            findings.extend(candidates);
        }
        Err(error) => engines_run.push(EngineRun {
            unparsed_files: Vec::new(),
            engine: github_actions::ENGINE_NAME.into(),
            findings_count: 0,
            duration_ms: 0,
            parse_error: Some(format!("workflow worker failed: {error}")),
            timed_out: false,
        }),
    }
    (engines_run, engines_missing, findings)
}

struct CancelOnDrop(Arc<AtomicBool>);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// Consolidate fresh scanner candidates before diff, triage and slice processing.
pub(super) fn merge_static_candidates(findings: &mut Vec<Finding>) {
    use std::collections::{HashMap, HashSet};

    use crate::audit::schema::{
        EvidenceItem, EvidenceKind, FindingKind, FindingStatus, compute_finding_id,
    };
    use tree_sitter_static::call_span;

    let key = |finding: &Finding| {
        if finding.status != FindingStatus::Candidate || finding.kind != FindingKind::StaticAnalysis
        {
            return None;
        }
        let line = finding.line.filter(|line| *line > 0)?;
        let (span, unique) = call_span(finding)?;
        let family = match finding.cwe.as_deref()? {
            "CWE-77" | "CWE-78" => "CWE-78",
            "CWE-22" => "CWE-22",
            _ => return None,
        };
        if span.api.cwe() != family {
            return None;
        }
        Some(((finding.file.clone(), line, span), unique))
    };

    let mut builtin = HashMap::new();
    for (index, finding) in findings.iter().enumerate() {
        if finding.source_engine == tree_sitter_static::ENGINE_NAME
            && let Some((key, true)) = key(finding)
        {
            builtin
                .entry(key)
                .and_modify(|slot| *slot = None)
                .or_insert(Some(index));
        }
    }

    let mut merged = HashSet::new();
    let mut semgrep_ids = HashMap::new();
    for index in 0..findings.len() {
        if findings[index].source_engine != semgrep::ENGINE_NAME {
            continue;
        }
        let target =
            key(&findings[index]).and_then(|(key, _)| builtin.get(&key).copied().flatten());
        if let Some(target) = target {
            let source = &findings[index];
            let evidence = source
                .evidence
                .iter()
                .filter(|item| item.source != tree_sitter_static::CALL_SPAN_SOURCE)
                .cloned()
                .chain(std::iter::once(EvidenceItem {
                    kind: EvidenceKind::StaticHit,
                    source: semgrep::ENGINE_NAME.into(),
                    detail: format!(
                        "Matched rule {} (original finding {})",
                        source.rule_id, source.id
                    ),
                    recorded_at: chrono::Utc::now().to_rfc3339(),
                }))
                .collect::<Vec<_>>();
            let severity = source.severity;
            findings[target].severity = findings[target].severity.max(severity);
            findings[target].evidence.extend(evidence);
            merged.insert(index);
        } else {
            // Older Semgrep IDs used full source lines. Preserve the first ID
            // and distinguish further calls when a line contains identical hits.
            let finding = &mut findings[index];
            let Some((span, _)) = call_span(finding) else {
                continue;
            };
            let signature = (span, finding.cwe.clone());
            let first = semgrep_ids
                .entry(finding.id.clone())
                .or_insert_with(|| signature.clone());
            if *first != signature {
                finding.id = compute_finding_id(
                    &finding.source_engine,
                    &finding.rule_id,
                    &finding.file,
                    finding.line,
                    &format!(
                        "{}:{}:{:?}:{:?}:{}",
                        span.start_byte, span.end_byte, span.api, finding.cwe, finding.snippet
                    ),
                );
            }
        }
    }
    let mut index = 0;
    findings.retain(|_| {
        let keep = !merged.contains(&index);
        index += 1;
        keep
    });
}

/// Executed engines with failed or partial output cannot prove a complete scan.
pub(super) fn runs_failed(runs: &[EngineRun]) -> bool {
    runs.iter()
        .any(|run| run.parse_error.is_some() || run.timed_out)
}

/// Shared tail for scanners that stream their report as JSON on stdout
/// (semgrep, cargo-audit): classify the capped-subprocess outcome into
/// either a successful `EngineRun` (+ findings) or one with `parse_error`
/// set. Extracted as a free function (not a closure inline in each caller)
/// specifically so its branching is unit-testable without spawning a real
/// process.
fn record_cleanup_error(runs: &mut [EngineRun], error: Option<String>) {
    if let (Some(run), Some(error)) = (runs.last_mut(), error) {
        run.parse_error = Some(match run.parse_error.take() {
            Some(prior) => format!("{prior}; {error}"),
            None => error,
        });
    }
}

fn record_stdout_scanner(
    engine: &str,
    outcome: exec::RunOutcome,
    parse: impl FnOnce(&str) -> Result<(Vec<Finding>, Option<String>), String>,
    engines_run: &mut Vec<EngineRun>,
    findings: &mut Vec<Finding>,
) {
    let cleanup_error = outcome.cleanup_error.clone();
    record_stdout_scanner_inner(engine, outcome, parse, engines_run, findings);
    record_cleanup_error(engines_run, cleanup_error);
}

fn record_stdout_scanner_inner(
    engine: &str,
    outcome: exec::RunOutcome,
    parse: impl FnOnce(&str) -> Result<(Vec<Finding>, Option<String>), String>,
    engines_run: &mut Vec<EngineRun>,
    findings: &mut Vec<Finding>,
) {
    if let Some(err) = outcome.spawn_error {
        engines_run.push(EngineRun {
            unparsed_files: Vec::new(),
            engine: engine.to_string(),
            findings_count: 0,
            duration_ms: outcome.duration.as_millis(),
            parse_error: Some(format!("failed to execute: {err}")),
            timed_out: false,
        });
        return;
    }
    if outcome.timed_out {
        engines_run.push(EngineRun {
            unparsed_files: Vec::new(),
            engine: engine.to_string(),
            findings_count: 0,
            duration_ms: outcome.duration.as_millis(),
            parse_error: Some(format!("timed out after {:?}", exec::DEFAULT_TIMEOUT)),
            timed_out: true,
        });
        return;
    }
    if outcome.stdout_truncated {
        // Don't attempt to parse output cut off mid-stream — truncated JSON
        // usually fails to parse anyway, but "usually" isn't good enough
        // when the failure mode would otherwise be silently-incomplete
        // findings instead of an honest, explicit report.
        engines_run.push(EngineRun {
            unparsed_files: Vec::new(),
            engine: engine.to_string(),
            findings_count: 0,
            duration_ms: outcome.duration.as_millis(),
            parse_error: Some(format!(
                "stdout truncated at the {}-byte output cap — output too large to parse reliably",
                exec::DEFAULT_MAX_OUTPUT_BYTES
            )),
            timed_out: false,
        });
        return;
    }
    match parse(&outcome.stdout) {
        Ok((parsed, diagnostic)) => {
            let count = parsed.len();
            findings.extend(parsed);
            engines_run.push(EngineRun {
                unparsed_files: Vec::new(),
                engine: engine.to_string(),
                findings_count: count,
                duration_ms: outcome.duration.as_millis(),
                parse_error: diagnostic
                    .or_else(|| {
                        let findings_exit = outcome.exit_code == Some(1)
                            && count > 0
                            && engine == cargo_audit::ENGINE_NAME;
                        (outcome.exit_code != Some(0) && !findings_exit)
                            .then(|| "scanner failed".to_string())
                    })
                    .map(|error| {
                        format!(
                            "{error} (exit_code={:?}, stderr_tail={:?})",
                            outcome.exit_code,
                            crate::util::truncate_bytes(outcome.stderr_tail.trim(), 300)
                        )
                    }),
                timed_out: false,
            });
        }
        Err(e) => {
            engines_run.push(EngineRun {
                unparsed_files: Vec::new(),
                engine: engine.to_string(),
                findings_count: 0,
                duration_ms: outcome.duration.as_millis(),
                parse_error: Some(format!(
                    "{e} (exit_code={:?}, stderr_tail={:?})",
                    outcome.exit_code,
                    crate::util::truncate_bytes(outcome.stderr_tail.trim(), 300)
                )),
                timed_out: false,
            });
        }
    }
}

async fn run_semgrep(
    repo_root: &Path,
    engines_run: &mut Vec<EngineRun>,
    engines_missing: &mut Vec<EngineMissing>,
    findings: &mut Vec<Finding>,
) {
    let bin = match crate::util::which_cli_for_scan("semgrep", repo_root) {
        Some(b) => b,
        None => {
            engines_missing.push(EngineMissing {
                engine: semgrep::ENGINE_NAME.to_string(),
                reason: "not installed (not found on PATH or common install locations)".to_string(),
            });
            return;
        }
    };
    run_semgrep_with_bin(repo_root, &bin, engines_run, engines_missing, findings).await;
}

async fn run_semgrep_with_bin(
    repo_root: &Path,
    bin: &str,
    engines_run: &mut Vec<EngineRun>,
    engines_missing: &mut Vec<EngineMissing>,
    findings: &mut Vec<Finding>,
) {
    let rules_file = match semgrep::TempRulesFile::create() {
        Ok(f) => f,
        Err(e) => {
            engines_missing.push(EngineMissing {
                engine: semgrep::ENGINE_NAME.to_string(),
                reason: format!("could not stage bundled offline ruleset: {e}"),
            });
            return;
        }
    };
    let rules_path = rules_file.0.to_string_lossy().to_string();
    // Local filesystem `--config` path — never triggers a network fetch
    // (unlike `--config auto` / `--config p/<pack>`; see semgrep.rs module doc).
    // `.as_str()` (not `&rules_path`) so every array element is a plain
    // `&str`, matching the string literals with no coercion involved.
    let args = semgrep::args(rules_path.as_str());
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let outcome = run_capped(bin, &arg_refs, repo_root, &RunLimits::default()).await;
    record_stdout_scanner(
        semgrep::ENGINE_NAME,
        outcome,
        semgrep::parse_with_diagnostics,
        engines_run,
        findings,
    );
    // `rules_file` drops here, cleaning up the temp ruleset file.
}

async fn run_gitleaks(
    repo_root: &Path,
    engines_run: &mut Vec<EngineRun>,
    engines_missing: &mut Vec<EngineMissing>,
    findings: &mut Vec<Finding>,
) {
    let bin = match crate::util::which_cli_for_scan("gitleaks", repo_root) {
        Some(b) => b,
        None => {
            engines_missing.push(EngineMissing {
                engine: gitleaks::ENGINE_NAME.to_string(),
                reason: "not installed (not found on PATH or common install locations)".to_string(),
            });
            return;
        }
    };
    run_gitleaks_with_bin(repo_root, &bin, engines_run, findings).await;
}

async fn run_gitleaks_with_bin(
    repo_root: &Path,
    bin: &str,
    engines_run: &mut Vec<EngineRun>,
    findings: &mut Vec<Finding>,
) {
    // A hostile repository must not choose Gitleaks policy or make Gitleaks
    // invoke Git against repository-controlled config. Use current-tree `dir`
    // mode plus an explicit private policy that extends the embedded defaults.
    // The empty ignore file and `--ignore-gitleaks-allow` prevent repository
    // suppressions from turning a scan into a false clean result.
    let policy_dir = match tempfile::Builder::new()
        .prefix("vettalon-gitleaks-")
        .tempdir()
    {
        Ok(dir) => dir,
        Err(error) => {
            engines_run.push(EngineRun {
                unparsed_files: Vec::new(),
                engine: gitleaks::ENGINE_NAME.to_string(),
                findings_count: 0,
                duration_ms: 0,
                parse_error: Some(format!("cannot create trusted gitleaks policy: {error}")),
                timed_out: false,
            });
            return;
        }
    };
    let config_path = policy_dir.path().join("gitleaks.toml");
    let ignore_path = policy_dir.path().join("gitleaksignore");
    if let Err(error) = std::fs::write(&config_path, "[extend]\nuseDefault = true\n")
        .and_then(|_| std::fs::write(&ignore_path, ""))
    {
        engines_run.push(EngineRun {
            unparsed_files: Vec::new(),
            engine: gitleaks::ENGINE_NAME.to_string(),
            findings_count: 0,
            duration_ms: 0,
            parse_error: Some(format!("cannot write trusted gitleaks policy: {error}")),
            timed_out: false,
        });
        return;
    }
    let report_path = policy_dir.path().join("report.json");
    let report_path_str = report_path.to_string_lossy().to_string();
    let config_path_str = config_path.to_string_lossy().to_string();
    let ignore_path_str = ignore_path.to_string_lossy().to_string();
    let args = gitleaks_args(
        ".",
        report_path_str.as_str(),
        config_path_str.as_str(),
        ignore_path_str.as_str(),
    );
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let outcome = run_capped(bin, &arg_refs, repo_root, &RunLimits::default()).await;

    let cleanup_error = outcome.cleanup_error.clone();
    record_gitleaks_outcome(outcome, &report_path, engines_run, findings);
    record_cleanup_error(engines_run, cleanup_error);
}

fn record_gitleaks_outcome(
    outcome: exec::RunOutcome,
    report_path: &Path,
    engines_run: &mut Vec<EngineRun>,
    findings: &mut Vec<Finding>,
) {
    if let Some(err) = outcome.spawn_error {
        let _ = std::fs::remove_file(report_path);
        engines_run.push(EngineRun {
            unparsed_files: Vec::new(),
            engine: gitleaks::ENGINE_NAME.to_string(),
            findings_count: 0,
            duration_ms: outcome.duration.as_millis(),
            parse_error: Some(format!("failed to execute: {err}")),
            timed_out: false,
        });
        return;
    }
    if outcome.timed_out {
        let _ = std::fs::remove_file(report_path);
        engines_run.push(EngineRun {
            unparsed_files: Vec::new(),
            engine: gitleaks::ENGINE_NAME.to_string(),
            findings_count: 0,
            duration_ms: outcome.duration.as_millis(),
            parse_error: Some(format!("timed out after {:?}", exec::DEFAULT_TIMEOUT)),
            timed_out: true,
        });
        return;
    }

    // Fail closed on engine failure (coding convention 4): a non-zero exit
    // with NO report file means the scan never ran — e.g. a pre-8.19 binary
    // that lacks the `dir` subcommand ("unknown command"), or a config
    // error. With `--exit-code 0` a *findings* exit is 0, so non-zero here
    // is never "leaks found". Reporting it as clean would be a silent
    // fail-open in a security scanner.
    if outcome.exit_code != Some(0) && !report_path.exists() {
        engines_run.push(EngineRun {
            unparsed_files: Vec::new(),
            engine: gitleaks::ENGINE_NAME.to_string(),
            findings_count: 0,
            duration_ms: outcome.duration.as_millis(),
            parse_error: Some(format!(
                "gitleaks exited with {:?} and wrote no report (stderr_tail={:?})",
                outcome.exit_code,
                crate::util::truncate_bytes(outcome.stderr_tail.trim(), 300)
            )),
            timed_out: false,
        });
        return;
    }

    // The requested report file is the completion evidence; no file is not an empty report.
    // Report-file size is capped the same as stdout for the other scanners
    // (task spec: "輸出上限 16MB") — `run_capped` only bounds the piped
    // stdout/stderr it reads itself, not a file gitleaks writes on its own,
    // so this file needs its own explicit bound before we read it in full.
    let raw = match std::fs::metadata(report_path) {
        Err(e) => Err(format!("could not stat gitleaks report file: {e}")),
        Ok(meta) if meta.len() > exec::DEFAULT_MAX_OUTPUT_BYTES as u64 => Err(format!(
            "gitleaks report file too large ({} bytes > {}-byte cap) — not read",
            meta.len(),
            exec::DEFAULT_MAX_OUTPUT_BYTES
        )),
        Ok(_) => std::fs::read_to_string(report_path)
            .map_err(|e| format!("could not read gitleaks report file: {e}")),
    };
    let _ = std::fs::remove_file(report_path);

    match raw.and_then(|r| {
        if r.trim().is_empty() {
            Err("gitleaks report file is empty (expected a JSON array)".to_string())
        } else {
            gitleaks::parse(&r)
        }
    }) {
        Ok(parsed) => {
            let count = parsed.len();
            findings.extend(parsed);
            engines_run.push(EngineRun {
                unparsed_files: Vec::new(),
                engine: gitleaks::ENGINE_NAME.to_string(),
                findings_count: count,
                duration_ms: outcome.duration.as_millis(),
                parse_error: (outcome.exit_code != Some(0)).then(|| format!(
                    "gitleaks failed despite a readable report (exit_code={:?}, stderr_tail={:?})",
                    outcome.exit_code, crate::util::truncate_bytes(outcome.stderr_tail.trim(), 300)
                )),
                timed_out: false,
            });
        }
        Err(e) => {
            engines_run.push(EngineRun {
                unparsed_files: Vec::new(),
                engine: gitleaks::ENGINE_NAME.to_string(),
                findings_count: 0,
                duration_ms: outcome.duration.as_millis(),
                parse_error: Some(format!(
                    "{e} (exit_code={:?}, stderr_tail={:?})",
                    outcome.exit_code,
                    crate::util::truncate_bytes(outcome.stderr_tail.trim(), 300)
                )),
                timed_out: false,
            });
        }
    }
}

/// Pure arg builder for the hostile-repository Gitleaks boundary. History mode
/// is intentionally unavailable because it delegates to Git and honors local
/// config capable of executing textconv commands.
fn gitleaks_args(
    source: &str,
    report_path: &str,
    config_path: &str,
    ignore_path: &str,
) -> Vec<String> {
    let mut args = vec!["dir".to_string(), source.to_string()];
    args.extend(
        [
            "--config",
            config_path,
            "--gitleaks-ignore-path",
            ignore_path,
            "--ignore-gitleaks-allow",
            "--report-format",
            "json",
            "--report-path",
            report_path,
            "--no-banner",
            "--exit-code",
            "0",
        ]
        .iter()
        .map(|s| s.to_string()),
    );
    args
}

/// osv-scanner is never actually invoked this wave — pure decision function so the reason text is unit-testable
/// without touching PATH.
fn osv_scanner_missing(installed: bool) -> EngineMissing {
    let reason = if installed {
        "installed but skipped: osv-scanner queries the network OSV vulnerability database; \
         disabled under vettalon's zero-network policy — run it manually for CVE coverage"
            .to_string()
    } else {
        "not installed, and would be skipped anyway: osv-scanner requires network access to \
         query the OSV database, disabled under vettalon's zero-network policy"
            .to_string()
    };
    EngineMissing {
        engine: "osv-scanner".to_string(),
        reason,
    }
}

fn run_osv_scanner(engines_missing: &mut Vec<EngineMissing>) {
    let installed = crate::util::which_cli("osv-scanner").is_some();
    engines_missing.push(osv_scanner_missing(installed));
}

const MAX_LOCKFILES: usize = 32;
const MAX_LOCKFILE_DEPTH: usize = 16;
const MAX_LOCKFILE_ENTRIES: usize = 80_000;
const MAX_LOCKFILE_BYTES: u64 = 16 * 1024 * 1024;
const CARGO_LOCK_TIME: Duration = Duration::from_secs(15);
const CARGO_AUDIT_TIME: Duration = Duration::from_secs(60);

struct CargoLockInventory {
    root: PathBuf,
    locks: Vec<PathBuf>,
    diagnostic: Option<String>,
}

fn cargo_lockfiles(root: &Path, deadline: Instant) -> std::io::Result<CargoLockInventory> {
    let root = root.canonicalize()?;
    let mut pending = vec![(PathBuf::new(), 0)];
    let mut locks = Vec::new();
    let mut diagnostic = None;
    let mut entries = 0;
    'walk: while let Some((dir, depth)) = pending.pop() {
        let absolute = root.join(&dir);
        if absolute.canonicalize().ok().as_deref() != Some(absolute.as_path()) {
            diagnostic.get_or_insert_with(|| format!("unreadable directory: {}", dir.display()));
            continue;
        }
        let listing = match std::fs::read_dir(absolute) {
            Ok(listing) => listing,
            Err(error) => {
                diagnostic.get_or_insert_with(|| format!("{}: {error}", dir.display()));
                continue;
            }
        };
        let mut children = Vec::new();
        for entry in listing {
            if Instant::now() >= deadline || entries >= MAX_LOCKFILE_ENTRIES {
                diagnostic = Some("Cargo.lock discovery time or entry limit reached".into());
                break 'walk;
            }
            entries += 1;
            let Ok((name, kind)) =
                entry.and_then(|entry| Ok((entry.file_name(), entry.file_type()?)))
            else {
                diagnostic.get_or_insert_with(|| format!("unreadable entry in {}", dir.display()));
                continue;
            };
            if name == "Cargo.lock" && kind.is_file() {
                if locks.len() == MAX_LOCKFILES {
                    diagnostic = Some("Cargo.lock discovery file limit reached".into());
                    break 'walk;
                }
                locks.push(dir.join(name));
            } else if kind.is_dir()
                && !name
                    .to_str()
                    .is_some_and(|name| super::intake::SKIP_DIR_NAMES.contains(&name))
            {
                if depth == MAX_LOCKFILE_DEPTH {
                    diagnostic.get_or_insert_with(|| {
                        format!(
                            "Cargo.lock discovery depth limit reached: {}",
                            dir.join(name).display()
                        )
                    });
                } else {
                    children.push((dir.join(name), depth + 1));
                }
            }
        }
        children.sort_unstable();
        pending.extend(children.into_iter().rev());
    }
    locks.sort_unstable();
    locks.dedup();
    Ok(CargoLockInventory {
        root,
        locks,
        diagnostic,
    })
}

fn cargo_audit_error(error: String, lock: Option<&Path>) -> EngineRun {
    EngineRun {
        engine: cargo_audit::ENGINE_NAME.into(),
        unparsed_files: lock.map(lockfile_location).into_iter().collect(),
        findings_count: 0,
        duration_ms: 0,
        parse_error: Some(match lock {
            Some(lock) => format!("{}: {error}", lockfile_location(lock)),
            None => error,
        }),
        timed_out: false,
    }
}

fn lockfile_location(path: &Path) -> String {
    path.components()
        .map(|part| part.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}

async fn run_cargo_audit(
    repo_root: &Path,
    engines_run: &mut Vec<EngineRun>,
    engines_missing: &mut Vec<EngineMissing>,
    findings: &mut Vec<Finding>,
) {
    let deadline = Instant::now() + CARGO_AUDIT_TIME;
    let CargoLockInventory {
        root,
        locks,
        diagnostic,
    } = match cargo_lockfiles(repo_root, deadline) {
        Ok(inventory) => inventory,
        Err(error) => {
            engines_run.push(cargo_audit_error(
                format!("unreadable repository root: {error}"),
                None,
            ));
            return;
        }
    };
    if let Some(error) = diagnostic {
        engines_run.push(cargo_audit_error(error, None));
    } else if locks.is_empty() {
        engines_missing.push(EngineMissing {
            engine: cargo_audit::ENGINE_NAME.into(),
            reason: "not applicable: no Cargo.lock found".into(),
        });
    }
    if locks.is_empty() {
        return;
    }
    let Some(bin) = crate::util::which_cli_for_scan("cargo-audit", &root) else {
        engines_missing.push(EngineMissing {
            engine: cargo_audit::ENGINE_NAME.into(),
            reason: "not installed (install via `cargo install cargo-audit`)".into(),
        });
        return;
    };
    let reader = match crate::remediation::CanonicalReadRoot::open(&root) {
        Ok(reader) => reader,
        Err(error) => {
            engines_run.push(cargo_audit_error(error, None));
            return;
        }
    };
    for lock in locks {
        let Some(timeout) = deadline.checked_duration_since(Instant::now()) else {
            engines_run.push(cargo_audit_error(
                "total audit time limit reached".into(),
                Some(&lock),
            ));
            continue;
        };
        run_cargo_audit_with_bin(
            &reader,
            &lock,
            &bin,
            timeout.min(CARGO_LOCK_TIME),
            engines_run,
            findings,
        )
        .await;
    }
}

fn stage_lockfile(
    root: &crate::remediation::CanonicalReadRoot,
    lock: &Path,
) -> Result<tempfile::TempDir, String> {
    use std::io::Read;

    root.verify()?;
    let (file, meta) = root.file(&root.path().join(lock))?;
    if meta.len() > MAX_LOCKFILE_BYTES {
        return Err("lockfile exceeds byte limit".into());
    }
    let temp = tempfile::tempdir().map_err(|error| error.to_string())?;
    let mut copy =
        std::fs::File::create(temp.path().join("Cargo.lock")).map_err(|e| e.to_string())?;
    let count = std::io::copy(&mut file.take(MAX_LOCKFILE_BYTES + 1), &mut copy)
        .map_err(|e| e.to_string())?;
    if count != meta.len() {
        return Err("lockfile size changed while reading".into());
    }
    root.verify()?;
    Ok(temp)
}

const CARGO_AUDIT_ARGS: [&str; 5] = ["audit", "--json", "--no-fetch", "--file", "Cargo.lock"];

async fn run_cargo_audit_with_bin(
    reader: &crate::remediation::CanonicalReadRoot,
    lock: &Path,
    bin: &str,
    timeout: Duration,
    engines_run: &mut Vec<EngineRun>,
    findings: &mut Vec<Finding>,
) {
    // Run from a private directory so repository-local audit settings cannot
    // suppress findings. The snapshot is opened through the pinned read root.
    let start = Instant::now();
    let snapshot = match stage_lockfile(reader, lock) {
        Ok(snapshot) => snapshot,
        Err(error) => {
            engines_run.push(cargo_audit_error(error, Some(lock)));
            return;
        }
    };
    let Some(remaining) = timeout.checked_sub(start.elapsed()) else {
        engines_run.push(cargo_audit_error(
            "lockfile staging exceeded the time limit".into(),
            Some(lock),
        ));
        return;
    };
    let limits = RunLimits {
        timeout: remaining,
        ..RunLimits::default()
    };
    let outcome = run_capped(bin, &CARGO_AUDIT_ARGS, snapshot.path(), &limits).await;
    let cleanup_error = outcome.cleanup_error.clone();
    let location = lockfile_location(lock);
    let first_run = engines_run.len();
    record_stdout_scanner(
        cargo_audit::ENGINE_NAME,
        outcome,
        |raw| cargo_audit::parse_at(raw, &location).map(|findings| (findings, None)),
        engines_run,
        findings,
    );
    record_cleanup_error(engines_run, cleanup_error);
    for run in &mut engines_run[first_run..] {
        if run.timed_out || run.parse_error.is_some() {
            run.unparsed_files.push(location.clone());
        }
        run.parse_error = run
            .parse_error
            .take()
            .map(|error| format!("{location}: {error}"))
            .or_else(|| {
                run.timed_out
                    .then(|| format!("{location}: scanner timed out"))
            });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok_outcome(stdout: &str) -> exec::RunOutcome {
        exec::RunOutcome {
            stdout: stdout.to_string(),
            stdout_truncated: false,
            stderr_tail: String::new(),
            exit_code: Some(0),
            duration: Duration::from_millis(5),
            timed_out: false,
            spawn_error: None,
            cleanup_error: None,
        }
    }

    #[test]
    fn gitleaks_args_never_enters_untrusted_git_history() {
        let args = gitleaks_args(
            "/repo",
            "/tmp/r.json",
            "/tmp/trusted-gitleaks.toml",
            "/tmp/trusted-gitleaksignore",
        );
        assert_eq!(&args[0..2], ["dir", "/repo"]);
        assert!(!args.contains(&"detect".to_string()));
        assert!(args.contains(&"--report-path".to_string()));
        assert!(args.contains(&"/tmp/r.json".to_string()));
        assert!(args.contains(&"--config".to_string()));
        assert!(args.contains(&"/tmp/trusted-gitleaks.toml".to_string()));
        assert!(args.contains(&"--gitleaks-ignore-path".to_string()));
        assert!(args.contains(&"/tmp/trusted-gitleaksignore".to_string()));
        assert!(args.contains(&"--ignore-gitleaks-allow".to_string()));
        assert_eq!(&args[args.len() - 2..], ["--exit-code", "0"]);
    }

    #[tokio::test]
    #[ignore = "requires a locally installed gitleaks binary"]
    async fn live_gitleaks_ignores_repository_policy() {
        let repo = tempfile::tempdir().unwrap();
        std::fs::write(repo.path().join("ordinary.txt"), "no secrets here\n").unwrap();
        // If the target's policy is consulted, this deliberately malformed
        // file makes Gitleaks fail before it can emit a valid report.
        std::fs::write(repo.path().join(".gitleaks.toml"), "[malformed\n").unwrap();
        let Some(bin) = crate::util::which_cli_for_scan("gitleaks", repo.path()) else {
            return;
        };
        let mut engines = Vec::new();
        let mut findings = Vec::new();
        run_gitleaks_with_bin(repo.path(), &bin, &mut engines, &mut findings).await;
        assert_eq!(engines.len(), 1);
        assert!(engines[0].parse_error.is_none(), "{:?}", engines[0]);
    }

    #[test]
    fn cargo_audit_is_invoked_directly_without_cargo_alias_resolution() {
        assert_eq!(
            CARGO_AUDIT_ARGS,
            ["audit", "--json", "--no-fetch", "--file", "Cargo.lock"]
        );
    }

    #[test]
    fn record_stdout_scanner_success_path_records_findings() {
        let mut engines_run = Vec::new();
        let mut findings = Vec::new();
        record_stdout_scanner(
            "fake-engine",
            ok_outcome("anything"),
            |_raw| {
                Ok((
                    vec![Finding::candidate(
                        "fake-engine",
                        crate::audit::schema::FindingKind::Other,
                        crate::audit::schema::Severity::Low,
                        "t",
                        "f",
                        None,
                        "s",
                        "r",
                        vec![],
                    )],
                    None,
                ))
            },
            &mut engines_run,
            &mut findings,
        );
        assert_eq!(engines_run.len(), 1);
        assert_eq!(engines_run[0].findings_count, 1);
        assert!(engines_run[0].parse_error.is_none());
        assert_eq!(findings.len(), 1);
    }

    #[test]
    fn record_stdout_scanner_parse_failure_sets_parse_error_not_panic() {
        let mut engines_run = Vec::new();
        let mut findings = Vec::new();
        record_stdout_scanner(
            "fake-engine",
            ok_outcome("garbage"),
            |_raw| Err("bad shape".to_string()),
            &mut engines_run,
            &mut findings,
        );
        assert_eq!(engines_run.len(), 1);
        assert_eq!(engines_run[0].findings_count, 0);
        assert!(
            engines_run[0]
                .parse_error
                .as_ref()
                .unwrap()
                .contains("bad shape")
        );
        assert!(findings.is_empty());
    }

    #[test]
    fn cleanup_failure_keeps_candidates_but_marks_the_run_failed() {
        let mut outcome =
            ok_outcome(r#"{"results":[{"check_id":"fixture","path":"fixture.py"}],"errors":[]}"#);
        outcome.cleanup_error = Some("owned group cleanup failed".into());
        let (mut runs, mut findings) = (vec![], vec![]);
        record_stdout_scanner(
            semgrep::ENGINE_NAME,
            outcome,
            semgrep::parse_with_diagnostics,
            &mut runs,
            &mut findings,
        );
        assert_eq!(findings.len(), 1);
        assert!(runs_failed(&runs));
        assert!(
            runs[0]
                .parse_error
                .as_ref()
                .unwrap()
                .contains("owned group cleanup failed")
        );
    }

    #[test]
    fn record_stdout_scanner_spawn_error_is_reported() {
        let mut engines_run = Vec::new();
        let mut findings = Vec::new();
        let outcome = exec::RunOutcome {
            stdout: String::new(),
            stdout_truncated: false,
            stderr_tail: String::new(),
            exit_code: None,
            duration: Duration::from_millis(1),
            timed_out: false,
            spawn_error: Some("no such file".to_string()),
            cleanup_error: None,
        };
        record_stdout_scanner(
            "fake-engine",
            outcome,
            |_| Ok((vec![], None)),
            &mut engines_run,
            &mut findings,
        );
        assert!(
            engines_run[0]
                .parse_error
                .as_ref()
                .unwrap()
                .contains("no such file")
        );
    }

    #[test]
    fn record_stdout_scanner_truncated_output_is_reported_and_not_parsed() {
        let mut engines_run = Vec::new();
        let mut findings = Vec::new();
        let mut outcome = ok_outcome("truncated-garbage");
        outcome.stdout_truncated = true;
        // The parse closure must never even be called on truncated output —
        // if it were, this would panic and fail the test.
        record_stdout_scanner(
            "fake-engine",
            outcome,
            |_raw| panic!("parse must not run on truncated stdout"),
            &mut engines_run,
            &mut findings,
        );
        assert_eq!(engines_run.len(), 1);
        assert_eq!(engines_run[0].findings_count, 0);
        assert!(
            engines_run[0]
                .parse_error
                .as_ref()
                .unwrap()
                .contains("truncated")
        );
        assert!(findings.is_empty());
    }

    #[test]
    fn record_stdout_scanner_timeout_is_reported() {
        let mut engines_run = Vec::new();
        let mut findings = Vec::new();
        let outcome = exec::RunOutcome {
            stdout: String::new(),
            stdout_truncated: false,
            stderr_tail: String::new(),
            exit_code: None,
            duration: Duration::from_secs(300),
            timed_out: true,
            spawn_error: None,
            cleanup_error: None,
        };
        record_stdout_scanner(
            "fake-engine",
            outcome,
            |_| Ok((vec![], None)),
            &mut engines_run,
            &mut findings,
        );
        assert!(engines_run[0].timed_out);
        assert!(engines_run[0].parse_error.is_some());
    }

    #[test]
    fn osv_scanner_is_always_missing_with_a_reason_either_way() {
        let installed = osv_scanner_missing(true);
        assert_eq!(installed.engine, "osv-scanner");
        assert!(installed.reason.contains("installed but skipped"));

        let absent = osv_scanner_missing(false);
        assert!(absent.reason.contains("not installed"));
        // Both reasons must explain the *actual* cause (network policy),
        // not just "missing" — an operator who has it installed shouldn't
        // wonder why it didn't run.
        assert!(installed.reason.contains("network"));
        assert!(absent.reason.contains("network"));
    }

    #[test]
    fn run_failure_summary_distinguishes_missing_success_error_and_timeout() {
        assert!(
            !runs_failed(&[]),
            "missing engines use a separate scope record"
        );
        let mut run = EngineRun {
            unparsed_files: Vec::new(),
            engine: "fixture".into(),
            findings_count: 0,
            duration_ms: 1,
            parse_error: None,
            timed_out: false,
        };
        assert!(!runs_failed(std::slice::from_ref(&run)));
        run.parse_error = Some("failed output contract".into());
        assert!(runs_failed(std::slice::from_ref(&run)));
        run.parse_error = None;
        run.timed_out = true;
        assert!(
            runs_failed(&[run]),
            "timeout remains failed without a parse diagnostic"
        );
    }

    #[test]
    fn cargo_lock_discovery_is_bounded_and_excludes_generated_paths() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let locks = || {
            let inventory =
                cargo_lockfiles(&root, Instant::now() + Duration::from_secs(5)).unwrap();
            (inventory.locks, inventory.diagnostic)
        };
        assert_eq!(locks(), (vec![], None));
        for directory in ["", "modules/tool", "target", "vendor", ".git"] {
            std::fs::create_dir_all(root.join(directory)).unwrap();
            std::fs::write(root.join(directory).join("Cargo.lock"), "").unwrap();
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(root.join("modules"), root.join("alias")).unwrap();
            std::fs::create_dir(root.join("linked")).unwrap();
            std::os::unix::fs::symlink(root.join("Cargo.lock"), root.join("linked/Cargo.lock"))
                .unwrap();
        }
        assert_eq!(
            locks(),
            (
                vec![
                    PathBuf::from("Cargo.lock"),
                    PathBuf::from("modules/tool/Cargo.lock")
                ],
                None
            )
        );
    }
    #[cfg(unix)]
    #[test]
    fn lockfile_discovery_resolves_aliased_root_without_following_internal_links() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("repo");
        let nested = root.join("nested");
        let external = temp.path().join("outside");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::create_dir(&external).unwrap();
        for directory in [&root, &nested, &external] {
            std::fs::write(directory.join("Cargo.lock"), "").unwrap();
        }
        let alias = temp.path().join("repo-alias");
        std::os::unix::fs::symlink(&root, &alias).unwrap();
        std::os::unix::fs::symlink(&external, root.join("linked-dir")).unwrap();
        let linked_file_dir = root.join("linked-file");
        std::fs::create_dir(&linked_file_dir).unwrap();
        std::os::unix::fs::symlink(
            external.join("Cargo.lock"),
            linked_file_dir.join("Cargo.lock"),
        )
        .unwrap();

        let inventory = cargo_lockfiles(&alias, Instant::now() + Duration::from_secs(5)).unwrap();
        assert_eq!(inventory.root, root.canonicalize().unwrap());
        assert!(inventory.diagnostic.is_none(), "{:?}", inventory.diagnostic);
        assert_eq!(
            inventory.locks,
            [
                PathBuf::from("Cargo.lock"),
                PathBuf::from("nested/Cargo.lock")
            ]
        );
    }
}

#[cfg(all(test, unix))]
mod subprocess_contract_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    // A self-authored fixed script is the scanner executable. No repository
    // content is evaluated, and production discovery/PATH is never mutated.
    fn stub(dir: &Path, body: &str) -> String {
        let path = dir.join("scanner-stub");
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        path.to_str().unwrap().to_owned()
    }

    fn emit(raw: &str, exit: i32) -> String {
        let quoted = raw.replace('\'', "'\"'\"'");
        format!("printf '%s' '{quoted}'; printf '%s' 'fixture diagnostic' >&2; exit {exit}")
    }

    #[tokio::test]
    async fn cargo_subprocess_failure_and_findings_exits_remain_distinct() {
        let valid = r#"{"vulnerabilities":{"found":true,"count":1,"list":[{"advisory":{"id":"RUSTSEC-fixture"},"package":{"name":"fixture","version":"1"}}]}}"#;
        let clean = r#"{"vulnerabilities":{"found":false,"count":0,"list":[]}}"#;
        for (raw, exit, count, failed) in [
            ("", 1, 0, true),
            ("{}", 0, 0, true),
            (clean, 1, 0, true),
            (clean, 0, 0, false),
            (valid, 1, 1, false),
            (valid, 2, 1, true),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let bin = stub(dir.path(), &emit(raw, exit));
            let (mut runs, mut findings) = (vec![], vec![]);
            let root = dir.path().canonicalize().unwrap();
            std::fs::create_dir(root.join("nested")).unwrap();
            std::fs::write(root.join("nested/Cargo.lock"), "").unwrap();
            let reader = crate::remediation::CanonicalReadRoot::open(&root).unwrap();
            run_cargo_audit_with_bin(
                &reader,
                Path::new("nested/Cargo.lock"),
                &bin,
                Duration::from_secs(5),
                &mut runs,
                &mut findings,
            )
            .await;
            assert_eq!(findings.len(), count, "{raw} / {exit}");
            assert_eq!(runs_failed(&runs), failed, "{raw} / {exit}: {runs:?}");
            assert_eq!(runs[0].findings_count, count);
            assert!(
                findings
                    .iter()
                    .all(|finding| finding.file == "nested/Cargo.lock")
            );
            assert_eq!(
                runs[0].unparsed_files.contains(&"nested/Cargo.lock".into()),
                failed
            );
            assert!(
                findings
                    .iter()
                    .all(|f| f.status == crate::audit::schema::FindingStatus::Candidate)
            );
            if raw.is_empty() {
                let error = runs[0].parse_error.as_deref().unwrap();
                assert!(
                    error.contains("exit_code=Some(1)") && error.contains("fixture diagnostic")
                );
            }
        }
    }

    #[tokio::test]
    async fn semgrep_subprocess_partial_errors_retain_candidates_and_fail_completion() {
        let partial = r#"{"results":[{"check_id":"fixture","path":"fixture.py"}],"errors":[{"type":"PartialParsing","level":"warn"}]}"#;
        let valid = r#"{"results":[{"check_id":"fixture","path":"fixture.py"}],"errors":[]}"#;
        for (raw, exit, count, failed) in [
            ("", 0, 0, true),
            ("{}", 0, 0, true),
            (r#"{"results":[],"errors":[]}"#, 0, 0, false),
            (partial, 0, 1, true),
            (valid, 2, 1, true),
            (valid, 1, 1, true),
            (valid, 0, 1, false),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let body = format!(
                "[ \"$4\" = '--disable-version-check' ] || exit 93; {}",
                emit(raw, exit)
            );
            let bin = stub(dir.path(), &body);
            let (mut runs, mut missing, mut findings) = (vec![], vec![], vec![]);
            run_semgrep_with_bin(dir.path(), &bin, &mut runs, &mut missing, &mut findings).await;
            assert!(missing.is_empty());
            assert_eq!(findings.len(), count, "{raw} / {exit}");
            assert_eq!(runs_failed(&runs), failed, "{raw} / {exit}: {runs:?}");
            if raw == partial {
                assert!(
                    runs[0]
                        .parse_error
                        .as_ref()
                        .unwrap()
                        .contains("PartialParsing")
                );
            }
        }
    }

    #[tokio::test]
    async fn gitleaks_requires_a_readable_json_report_and_success_exit() {
        for (report, exit, failed) in [
            (Some("[]"), 0, false),
            (Some("[]"), 2, true),
            (Some(""), 0, true),
            (None, 0, true),
            (None, 2, true),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let body = match report {
                Some(raw) => format!(
                    "while [ \"$#\" -gt 0 ]; do if [ \"$1\" = '--report-path' ]; then shift; printf '%s' '{raw}' > \"$1\"; break; fi; shift; done; exit {exit}"
                ),
                None => format!("exit {exit}"),
            };
            let bin = stub(dir.path(), &body);
            let (mut runs, mut findings) = (vec![], vec![]);
            run_gitleaks_with_bin(dir.path(), &bin, &mut runs, &mut findings).await;
            assert_eq!(runs_failed(&runs), failed, "{report:?} / {exit}: {runs:?}");
            assert!(findings.is_empty());
        }
    }
}
