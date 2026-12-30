//! Metadata-only adapters for the historical static-analysis benchmark.

use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;

use serde::Deserialize;
use serde_json::{Value, json};
use vettalon::audit::{
    self, ScanOptions,
    ast_slice::{self, AstSliceLimits, Mode, Outcome},
    schema::{AuditReport, Finding, FindingKind, Severity},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Locator {
    file: String,
    line: u32,
    cwe: String,
}

fn finding(locator: Locator) -> Result<Finding, &'static str> {
    if locator.line == 0
        || locator.file.is_empty()
        || !Path::new(&locator.file)
            .components()
            .all(|part| matches!(part, Component::Normal(_)))
        || !matches!(locator.cwe.as_str(), "CWE-22" | "CWE-77" | "CWE-78")
    {
        return Err("invalid locator");
    }
    let mut finding = Finding::candidate(
        "oracle",
        FindingKind::StaticAnalysis,
        Severity::Medium,
        "Oracle locator",
        locator.file,
        Some(locator.line),
        "",
        "oracle-locator",
        Vec::new(),
    );
    finding.cwe = Some(locator.cwe);
    Ok(finding)
}

fn outcome(outcome: &Outcome) -> Value {
    match outcome {
        Outcome::Evaluated { classification, .. } => json!({
            "status": "evaluated", "classification": classification,
        }),
        Outcome::Skipped { reason } => json!({"status": "skipped", "reason": reason}),
        Outcome::Incomplete { reason } => json!({"status": "incomplete", "reason": reason}),
    }
}

fn quick(repo_path: PathBuf, ast_slice: Mode) -> ScanOptions {
    ScanOptions {
        ast_slice,
        repo_path,
        diff_base: None,
        since_last: false,
        profile: "quick".into(),
        report: None,
        sarif: None,
        cyclonedx: None,
        fail_on: "high".into(),
        gates: Vec::new(),
        max_modules: 0,
        poc: false,
        poc_image: String::new(),
        save: false,
        cross_check_top: 0,
        dual_finder_top: 0,
        fail_on_needs_human: false,
        no_prior: true,
        rank: Default::default(),
        trace: None,
        source_receipts: false,
        attack_classes: Default::default(),
        time_budget: None,
        refuter_runs: 1,
        finder_parse_retries: 0,
        verifier_parse_retries: 0,
        refuter_policy: audit::RefuterPolicy::CURRENT,
        refuter_score: false,
        refuter_score_threshold: None,
        prescreen: None,
        role_caps: Default::default(),
        fix_test_command: None,
        finders: Vec::new(),
        verifiers: Vec::new(),
        poc_models: Vec::new(),
        roster: Vec::new(),
    }
}

fn project_report(report: &AuditReport, root: &Path, mode: Mode) -> (Value, u8) {
    let rc = audit::final_scan_exit(
        report,
        Some(Severity::High),
        false,
        None,
        mode,
        report.ast_slice.as_ref(),
    );
    let findings = report.findings.iter().map(|finding| json!({
        "file": finding.file, "line": finding.line, "cwe": finding.cwe,
        "engine": finding.source_engine,
        "semgrep_provenance": finding.evidence.iter().any(|item| item.source == "semgrep"),
        "slice": report.ast_slice.as_ref().and_then(|slice| slice.by_finding.get(&finding.id)).map(|item| outcome(&item.outcome)),
    })).collect::<Vec<_>>();
    let engines = report
        .engines_run
        .iter()
        .map(|run| {
            json!({
                "engine": run.engine, "count": run.findings_count,
                "unparsed_files": run.unparsed_files,
                "complete": run.parse_error.is_none() && !run.timed_out,
                "source_coverage": (run.engine == "tree-sitter-static").then_some(
                    if !run.unparsed_files.is_empty() {
                        "partial_syntax"
                    } else if run.parse_error.is_some() || run.timed_out {
                        "incomplete"
                    } else {
                        "complete"
                    }
                ),
                "parse_error": (run.engine == "tree-sitter-static")
                    .then(|| run.parse_error.as_deref().map(|detail| {
                        detail.replace(&root.display().to_string(), ".")
                            .chars().take(384).collect::<String>()
                    })).flatten(),
            })
        })
        .collect::<Vec<_>>();
    let missing = report
        .engines_missing
        .iter()
        .map(|engine| &engine.engine)
        .collect::<Vec<_>>();
    (
        json!({"version": env!("CARGO_PKG_VERSION"), "run_status": report.run_status,
        "engines": engines, "missing": missing, "findings": findings, "exit": rc}),
        rc as u8,
    )
}

async fn run() -> Result<u8, &'static str> {
    let mut args = std::env::args_os().skip(1);
    let root = args
        .next()
        .ok_or("usage: ast_slice_oracle ROOT [--scan MODE | --finding-json JSON]")?;
    if root == "--version" {
        if args.next().is_some() {
            return Err("unexpected argument");
        }
        println!("vettalon {}", env!("CARGO_PKG_VERSION"));
        return Ok(0);
    }
    let root = PathBuf::from(root);
    let flag = args.next();
    let value = args.next();
    if args.next().is_some() {
        return Err("unexpected argument");
    }
    let (mut result, rc) = match flag.as_deref().and_then(std::ffi::OsStr::to_str) {
        Some("--scan") => {
            let mode = match value.as_deref().and_then(std::ffi::OsStr::to_str) {
                Some("quick") => Mode::Off,
                Some("shadow") => Mode::Shadow,
                Some("strict") => Mode::Strict,
                _ => return Err("unknown scan mode"),
            };
            let home = std::env::var_os("VETTALON_HOME")
                .ok_or("scan mode requires an isolated VETTALON_HOME")?;
            let report = audit::run_scan(Path::new(&home), &quick(root.clone(), mode))
                .await
                .map_err(|_| "scan failed")?;
            project_report(&report, &root, mode)
        }
        Some(flag @ ("--report-quick" | "--report-shadow" | "--report-strict")) => {
            let mode = match flag {
                "--report-quick" => Mode::Off,
                "--report-shadow" => Mode::Shadow,
                _ => Mode::Strict,
            };
            let path = value.ok_or("report path required")?;
            let file = std::fs::File::open(path).map_err(|_| "cannot open scan report")?;
            let report = serde_json::from_reader(std::io::BufReader::new(file))
                .map_err(|_| "invalid scan report")?;
            project_report(&report, &root, mode)
        }
        None | Some("--finding-json") => {
            let mut input = String::new();
            if let Some(value) = value {
                input = value.into_string().map_err(|_| "locator must be UTF-8")?;
            } else if flag.is_some() {
                return Err("--finding-json requires a value");
            } else {
                io::stdin()
                    .take(65537)
                    .read_to_string(&mut input)
                    .map_err(|_| "cannot read locator")?;
            }
            if input.len() > 65536 {
                return Err("locator exceeds byte cap");
            }
            let locator = serde_json::from_str(&input).map_err(|_| "invalid locator JSON")?;
            let finding = finding(locator)?;
            let slice = ast_slice::analyze(
                &root,
                std::slice::from_ref(&finding),
                AstSliceLimits::default(),
            );
            (
                outcome(&slice.by_finding[&finding.id].outcome),
                ast_slice::exit_code(0, Mode::Strict, Some(&slice)) as u8,
            )
        }
        _ => return Err("unexpected argument"),
    };
    result["version"] = json!(env!("CARGO_PKG_VERSION"));
    println!("{result}");
    Ok(rc)
}

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(code) => ExitCode::from(code),
        Err(message) => {
            eprintln!("{message}");
            ExitCode::from(2)
        }
    }
}
