use super::*;
use crate::audit::schema::{AuditReport, FindingKind, Severity, Summary as AuditSummary};
use serde_json::{Value, json};

fn fixture(file: &str, line: u32, cwe: u32) -> Finding {
    let mut f = Finding::candidate(
        "synthetic",
        FindingKind::StaticAnalysis,
        Severity::High,
        "Synthetic locator",
        file,
        Some(line),
        "",
        format!("fixture/{cwe}"),
        vec![],
    );
    f.cwe = Some(format!("CWE-{cwe}"));
    f
}

fn outcome(root: &Path, file: &str, limits: AstSliceLimits) -> Outcome {
    let report = analyze(root, &[fixture(file, 1, 78)], limits);
    report.by_finding.into_values().next().unwrap().outcome
}

#[test]
fn strict_exit_code_precedence() {
    let report = Report {
        summary: Summary {
            total_units: 1,
            incomplete: 1,
            ..Default::default()
        },
        ..Default::default()
    };
    for (incoming, expected) in [(0, 2), (1, 2), (2, 2), (4, 4)] {
        assert_eq!(exit_code(incoming, Mode::Strict, Some(&report)), expected);
        assert_eq!(exit_code(incoming, Mode::Shadow, Some(&report)), incoming);
        assert_eq!(exit_code(incoming, Mode::Strict, None), incoming);
    }
}

#[test]
fn ast_slice_time_boundaries_are_inclusive() {
    let start = Instant::now();
    let limits = AstSliceLimits::default();
    let deadline = Deadline {
        slice: start + limits.max_slice,
        scan: start + limits.max_scan,
    };
    let tick = Duration::from_nanos(1);
    assert_eq!(deadline.check_at(deadline.slice - tick), Ok(()));
    assert_eq!(
        deadline.check_at(deadline.slice),
        Err(IncompleteReason::SliceTimeout)
    );
    assert_eq!(
        deadline.check_at(deadline.slice + tick),
        Err(IncompleteReason::SliceTimeout)
    );
    let deadline = Deadline {
        slice: deadline.scan + tick * 2,
        ..deadline
    };
    assert_eq!(deadline.check_at(deadline.scan - tick), Ok(()));
    assert_eq!(
        deadline.check_at(deadline.scan),
        Err(IncompleteReason::ScanBudgetExhausted)
    );
    assert_eq!(
        deadline.check_at(deadline.scan + tick),
        Err(IncompleteReason::ScanBudgetExhausted)
    );
}

#[test]
fn reasons_and_deadlines() {
    let root = tempfile::tempdir().unwrap();
    let limits = AstSliceLimits::default();
    let fixtures = corpus_root().join("boundaries");
    for (name, reason) in [
        ("invalid.ts", IncompleteReason::ParseError),
        ("dynamic.cjs", IncompleteReason::DynamicImportUnresolved),
    ] {
        std::fs::copy(fixtures.join(name), root.path().join(name)).unwrap();
        assert_eq!(
            outcome(root.path(), name, limits),
            Outcome::Incomplete { reason }
        );
    }
    std::fs::write(root.path().join("entry.js"), [0xff]).unwrap();
    assert_eq!(
        outcome(root.path(), "entry.js", limits),
        Outcome::Incomplete {
            reason: IncompleteReason::EncodingError
        }
    );
    std::fs::write(root.path().join("entry.js"), "require('./b');").unwrap();
    std::fs::write(root.path().join("b.js"), "0;").unwrap();
    std::fs::write(root.path().join("b.ts"), "0;").unwrap();
    assert_eq!(
        outcome(root.path(), "entry.js", limits),
        Outcome::Incomplete {
            reason: IncompleteReason::AmbiguousImport,
        }
    );
    std::fs::write(root.path().join("entry.js"), "require('../outside.js');").unwrap();
    assert_eq!(
        outcome(root.path(), "entry.js", limits),
        Outcome::Incomplete {
            reason: IncompleteReason::PathOutsideRoot,
        }
    );
    for (limits, reason) in [
        (
            AstSliceLimits {
                max_slice: Duration::ZERO,
                ..limits
            },
            IncompleteReason::SliceTimeout,
        ),
        (
            AstSliceLimits {
                max_scan: Duration::ZERO,
                ..limits
            },
            IncompleteReason::ScanBudgetExhausted,
        ),
    ] {
        assert_eq!(
            outcome(root.path(), "entry.js", limits),
            Outcome::Incomplete { reason }
        );
    }
}

#[cfg(unix)]
#[test]
fn rejects_symlink_escape() {
    let root = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let external = outside.path().join("outside.js");
    std::fs::write(&external, "0;").unwrap();
    std::os::unix::fs::symlink(&external, root.path().join("entry.js")).unwrap();
    assert_eq!(
        outcome(root.path(), "entry.js", AstSliceLimits::default()),
        Outcome::Incomplete {
            reason: IncompleteReason::SymlinkEscape,
        }
    );
}

#[test]
fn inventory_is_conserved() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("entry.js"), "0;").unwrap();
    let fs = [
        fixture("entry.js", 1, 22),
        fixture("absent.js", 1, 78),
        fixture("entry.py", 1, 77),
        fixture("entry.js", 0, 77),
        fixture("entry.js", 1, 999),
    ];
    let report = analyze(root.path(), &fs, AstSliceLimits::default());
    assert_eq!(
        (
            report.summary.total_units,
            report.summary.evaluated,
            report.summary.skipped,
            report.summary.incomplete
        ),
        (5, 1, 3, 1)
    );
}

#[test]
fn tracks_exact_resource_boundaries() {
    let root = tempfile::tempdir().unwrap();
    let limits = AstSliceLimits::default();
    let file = root.path().join("entry.js");
    for n in [
        limits.max_file_bytes - 1,
        limits.max_file_bytes,
        limits.max_file_bytes + 1,
    ] {
        std::fs::write(&file, " ".repeat(n)).unwrap();
        let result = outcome(root.path(), "entry.js", limits);
        assert_eq!(
            matches!(result, Outcome::Evaluated { .. }),
            n <= limits.max_file_bytes,
            "{result:?}"
        );
        if n > limits.max_file_bytes {
            assert_eq!(
                result,
                Outcome::Incomplete {
                    reason: IncompleteReason::FileTooLarge
                }
            );
        }
    }
    for depth in [
        limits.max_ast_depth - 1,
        limits.max_ast_depth,
        limits.max_ast_depth + 1,
    ] {
        // program -> expression_statement -> N parentheses -> number.
        let parens = depth - 2;
        std::fs::write(
            &file,
            format!("{}0{};", "(".repeat(parens), ")".repeat(parens)),
        )
        .unwrap();
        let result = outcome(root.path(), "entry.js", limits);
        if depth > limits.max_ast_depth {
            assert_eq!(
                result,
                Outcome::Incomplete {
                    reason: IncompleteReason::DepthLimitExceeded
                }
            );
        } else {
            assert!(matches!(result, Outcome::Evaluated { .. }), "{result:?}");
        }
    }
    for files in [31, 32, 33] {
        let mut entry = String::new();
        for n in 1..files {
            let target = format!("file-{n}.js");
            std::fs::write(root.path().join(&target), "0;").unwrap();
            entry.push_str(&format!("import './{target}';\n"));
        }
        std::fs::write(&file, entry).unwrap();
        let result = outcome(root.path(), "entry.js", limits);
        if files > limits.max_files_per_slice {
            assert_eq!(
                result,
                Outcome::Incomplete {
                    reason: IncompleteReason::FileLimitExceeded
                }
            );
        } else {
            assert!(matches!(result, Outcome::Evaluated { .. }), "{result:?}");
        }
    }
    for hops in [3, 4, 5] {
        std::fs::write(&file, "import './hop-1.js';").unwrap();
        for n in 1..=hops {
            let body = if n == hops {
                "0;".into()
            } else {
                format!("import './hop-{}.js';", n + 1)
            };
            std::fs::write(root.path().join(format!("hop-{n}.js")), body).unwrap();
        }
        let result = outcome(root.path(), "entry.js", limits);
        if hops > limits.max_import_hops {
            assert_eq!(
                result,
                Outcome::Incomplete {
                    reason: IncompleteReason::HopLimitExceeded
                }
            );
        } else {
            assert!(matches!(result, Outcome::Evaluated { .. }), "{result:?}");
        }
    }
    std::fs::write(file, "0;").unwrap();
    for cap in [1, 2, 3] {
        let result = outcome(
            root.path(),
            "entry.js",
            AstSliceLimits {
                max_total_bytes_per_scan: cap,
                ..limits
            },
        );
        if cap < 2 {
            assert_eq!(
                result,
                Outcome::Incomplete {
                    reason: IncompleteReason::ScanBudgetExhausted
                }
            );
        } else {
            assert!(matches!(result, Outcome::Evaluated { .. }), "{result:?}");
        }
    }
}

fn corpus_root() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../benchmarks/tsjs-ast-slice")
}

#[derive(Deserialize)]
struct Case {
    case: String,
    entry: String,
    line: u32,
    cwe: u32,
    positive: bool,
    cross_file: Option<bool>,
}

fn fixture_report(findings: Vec<Finding>) -> AuditReport {
    serde_json::from_value(json!({
        "schema_version": 3,
        "repo": "synthetic",
        "started_at": "2026-12-24T00:00:00Z",
        "profile": {"mode":"quick"},
        "engines_run": [],
        "engines_missing": [],
        "summary": AuditSummary::from_findings(&findings, 0, 0, Default::default(), &[]),
        "findings": findings,
    }))
    .unwrap()
}

#[derive(PartialEq)]
struct Snapshot {
    json: BTreeMap<String, (String, String)>,
    sarif: BTreeMap<String, (String, String)>,
}

fn snapshot(report: &AuditReport) -> Snapshot {
    let json: Value = serde_json::from_slice(&serde_json::to_vec(report).unwrap()).unwrap();
    let sarif: Value = serde_json::from_slice(
        &serde_json::to_vec(&crate::audit::sarif::to_sarif(report)).unwrap(),
    )
    .unwrap();
    Snapshot {
        json: json["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|item| {
                Some((
                    item["id"].as_str()?.to_owned(),
                    (
                        item["severity"].as_str()?.to_owned(),
                        item["status"].as_str()?.to_owned(),
                    ),
                ))
            })
            .collect(),
        sarif: sarif["runs"][0]["results"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|item| {
                Some((
                    item["fingerprints"]["vettalonFindingId/v1"]
                        .as_str()?
                        .to_owned(),
                    (
                        item["properties"]["vettalon.severity"].as_str()?.to_owned(),
                        item["properties"]["vettalon.status"].as_str()?.to_owned(),
                    ),
                ))
            })
            .collect(),
    }
}

fn retained(before: &Snapshot, after: &Snapshot, id: &str) -> bool {
    before
        .json
        .get(id)
        .is_some_and(|entry| after.json.get(id) == Some(entry))
        && before
            .sarif
            .get(id)
            .is_some_and(|entry| after.sarif.get(id) == Some(entry))
}

fn classify_case(positive: bool, outcome: Option<&Outcome>) -> (usize, usize, usize, usize) {
    let predicted = match outcome {
        Some(Outcome::Evaluated { classification, .. }) => *classification,
        _ => Class::Inconclusive,
    };
    match (positive, predicted) {
        (true, Class::CorroboratedSinkFlow) => (1, 0, 0, 0),
        (true, _) => (0, 0, 1, 0),
        (false, Class::CorroboratedSinkFlow) => (0, 1, 0, 0),
        (false, Class::GuardedOrBenignCandidate) => (0, 0, 0, 1),
        (false, Class::Inconclusive) => (0, 0, 0, 0),
    }
}

fn recursive_files(root: &Path) -> Vec<std::path::PathBuf> {
    let mut paths = Vec::new();
    let mut dirs = vec![root.to_owned()];
    while let Some(dir) = dirs.pop() {
        for item in std::fs::read_dir(dir).unwrap() {
            let item = item.unwrap();
            if item.file_type().unwrap().is_dir() {
                dirs.push(item.path());
            } else {
                paths.push(item.path());
            }
        }
    }
    paths.sort();
    paths
}

#[test]
fn clean_room_freeze_and_cross_set_independence() {
    use crate::audit::schema::sha256_hex;
    let root = corpus_root();
    let holdout = root.join("holdout");
    let tuning_hashes: std::collections::BTreeSet<_> = recursive_files(&root.join("tuning"))
        .iter()
        .map(|path| sha256_hex(&std::fs::read(path).unwrap()))
        .collect();
    let mut inventory: Vec<_> = recursive_files(&holdout)
        .iter()
        .map(|path| {
            let sha = sha256_hex(&std::fs::read(path).unwrap());
            assert!(
                !tuning_hashes.contains(&sha),
                "duplicate across sets: {}",
                path.display()
            );
            let relative = path
                .strip_prefix(&holdout)
                .unwrap()
                .components()
                .map(|part| {
                    part.as_os_str()
                        .to_str()
                        .expect("fixture path must be UTF-8")
                })
                .collect::<Vec<_>>()
                .join("/");
            (relative, sha)
        })
        .collect();
    inventory.sort_unstable();
    let manifest: String = inventory
        .iter()
        .map(|(relative, sha)| format!("{sha}  {relative}\n"))
        .collect();
    let readme = std::fs::read_to_string(root.join("README.md")).unwrap();
    for sha in [
        sha256_hex(manifest.as_bytes()),
        sha256_hex(&std::fs::read(holdout.join("ground-truth.json")).unwrap()),
    ] {
        assert!(readme.contains(&sha), "holdout freeze digest has changed");
    }
}

#[test]
fn clean_room_retention_distinguishes_output_integrity_from_classification() {
    let finding = fixture("entry.js", 1, 77);
    let id = finding.id.clone();
    let mut base = fixture_report(vec![finding]);
    let before = snapshot(&base);
    let root = tempfile::tempdir().unwrap();
    base.ast_slice = Some(analyze(
        root.path(),
        &base.findings,
        AstSliceLimits::default(),
    ));
    let misclassified = Outcome::Evaluated {
        classification: Class::GuardedOrBenignCandidate,
        chain: vec![],
    };
    let skipped = Outcome::Skipped {
        reason: SkipReason::UnsupportedExtension,
    };
    let incomplete = Outcome::Incomplete {
        reason: IncompleteReason::ParseError,
    };
    for result in [
        None,
        Some(&misclassified),
        Some(&skipped),
        Some(&incomplete),
    ] {
        assert_eq!(classify_case(true, result), (0, 0, 1, 0));
        assert!(retained(&before, &snapshot(&base), &id));
    }
    base.findings[0].severity = Severity::Low;
    assert!(!retained(&before, &snapshot(&base), &id));
    base.findings[0].severity = Severity::High;
    base.findings[0].status = crate::audit::schema::FindingStatus::Confirmed;
    assert!(!retained(&before, &snapshot(&base), &id));
    base.findings.clear();
    assert!(!retained(&before, &snapshot(&base), &id));
}

#[test]
fn clean_room() {
    let root = corpus_root();
    for group in ["tuning", "holdout"] {
        let dir = root.join(group);
        let data = std::fs::read(dir.join("ground-truth.json")).unwrap();
        let cases: Vec<Case> = serde_json::from_slice(&data).unwrap();
        let (
            mut tp,
            mut fp,
            mut fn_,
            mut tn,
            mut inconclusive,
            mut preserved,
            mut positives,
            mut missing,
        ) = (0, 0, 0, 0, 0, 0, 0, 0);
        let mut incomplete = BTreeMap::new();
        let mut mismatches = Vec::new();
        let mut labels = BTreeMap::new();
        let mut cwes = std::collections::BTreeSet::new();
        for case in cases {
            let cross_file = case
                .cross_file
                .unwrap_or_else(|| case.case.contains("-reference-"));
            cwes.insert(case.cwe);
            *labels
                .entry((case.cwe == 22, cross_file, case.positive))
                .or_insert(0) += 1;
            let finding = fixture(&case.entry, case.line, case.cwe);
            let id = finding.id.clone();
            let mut report = fixture_report(vec![finding]);
            let baseline = snapshot(&report);
            report.ast_slice = Some(analyze(
                &dir.join(&case.case),
                &report.findings,
                AstSliceLimits::default(),
            ));
            if case.positive {
                positives += 1;
                preserved += usize::from(retained(&baseline, &snapshot(&report), &id));
            }
            let result = report
                .ast_slice
                .as_ref()
                .and_then(|slice| slice.by_finding.get(&id))
                .map(|item| &item.outcome);
            let score = classify_case(case.positive, result);
            tp += score.0;
            fp += score.1;
            fn_ += score.2;
            tn += score.3;
            match result {
                Some(Outcome::Evaluated {
                    classification: Class::Inconclusive,
                    ..
                }) => inconclusive += 1,
                Some(Outcome::Incomplete { reason }) => {
                    *incomplete.entry(*reason).or_insert(0) += 1
                }
                None => missing += 1,
                _ => {}
            }
            if score.0 + score.3 != 1 {
                mismatches.push(format!("{}: {result:?}", case.case));
            }
        }
        let percent = |num: usize, den: usize| {
            if den == 0 {
                "N/A".into()
            } else {
                format!("{:.2}%", 100.0 * num as f64 / den as f64)
            }
        };
        println!(
            "{group}: TP={tp} FP={fp} FN={fn_} TN={tn} precision={} classification_recall={} inconclusive={inconclusive} incomplete={incomplete:?} missing={missing} existing_tp_retention_rate={}",
            percent(tp, tp + fp),
            percent(tp, tp + fn_),
            percent(preserved, positives)
        );
        assert_eq!(labels.len(), 8);
        assert!(labels.values().all(|&n| n == 3));
        if group == "holdout" {
            assert_eq!(cwes.into_iter().collect::<Vec<_>>(), [22, 77, 78]);
        }
        assert_eq!(
            (tp, fp, fn_, tn, preserved, positives, missing),
            (12, 0, 0, 12, 12, 12, 0),
            "{group}: {mismatches:?}"
        );
    }
}

use super::Classification as Class;

fn source_case(files: &[(&str, &str)], entry_line: u32, cwe: u32) -> Outcome {
    let dir = tempfile::tempdir().unwrap();
    for (name, source) in files {
        std::fs::write(dir.path().join(name), source).unwrap();
    }
    analyze(
        dir.path(),
        &[fixture(files[0].0, entry_line, cwe)],
        AstSliceLimits::default(),
    )
    .by_finding
    .into_values()
    .next()
    .unwrap()
    .outcome
}

#[test]
fn actual_reexport_and_wrapper_routes_obey_hop_budget_with_shortcuts_and_cycles() {
    for wrapper in [false, true] {
        for hops in [3, 4, 5] {
            let mut files = vec![(
                "entry.js".to_owned(),
                format!(
                    "import {{act}} from './step1.js';\nimport './step{hops}.js';\nact(input);\n"
                ),
            )];
            for index in 1..hops {
                let next = index + 1;
                let source = if wrapper {
                    format!(
                        "import {{act as next}} from './step{next}.js';\nexport function act(value) {{ return next(value); }}\n"
                    )
                } else {
                    format!("export {{act}} from './step{next}.js';\n")
                };
                files.push((format!("step{index}.js"), source));
            }
            files.push((format!("step{hops}.js"), "import './entry.js';\nimport {exec} from 'node:child_process';\nexport function act(value) { return exec(value); }\n".into()));
            let refs: Vec<_> = files
                .iter()
                .map(|(name, body)| (name.as_str(), body.as_str()))
                .collect();
            let result = source_case(&refs, 3, 78);
            if hops > 4 {
                assert_eq!(
                    result,
                    Outcome::Incomplete {
                        reason: IncompleteReason::HopLimitExceeded
                    }
                );
            } else {
                assert!(
                    matches!(
                        result,
                        Outcome::Evaluated {
                            classification: Class::CorroboratedSinkFlow,
                            ..
                        }
                    ),
                    "{result:?}"
                );
            }
        }
    }
}

#[test]
fn multiline_path_guard_preserves_cross_file_resolution_errors() {
    for (hops, reason) in [
        (3, None),
        (4, None),
        (5, Some(IncompleteReason::HopLimitExceeded)),
        (2, Some(IncompleteReason::AmbiguousImport)),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let write = |name: &str, source: &str| {
            std::fs::write(dir.path().join(name), source).unwrap();
        };
        let entry = format!(
            "import {{ basePath }} from './step1.js';\n\
             import './step{hops}.js';\n\
             import path from 'node:path';\n\
             import {{ readFileSync }} from 'node:fs';\n\
             function inspect(name) {{\n\
                 const base =\n\
                     basePath('inventory');\n\
                 const file = path.resolve(base, name);\n\
                 if (!file.startsWith(base + path.sep)) return;\n\
                 return readFileSync(file);\n\
             }}"
        );
        write("entry.js", &entry);
        if reason == Some(IncompleteReason::AmbiguousImport) {
            write(
                "step1.js",
                "export * from './step2.js'; export * from './other.js';",
            );
            write("other.js", "export { join as basePath } from 'node:path';");
        } else {
            for index in 1..hops {
                write(
                    &format!("step{index}.js"),
                    &format!("export {{ basePath }} from './step{}.js';", index + 1),
                );
            }
        }
        write(
            &format!("step{hops}.js"),
            "export { resolve as basePath } from 'node:path';",
        );

        let mut report = fixture_report(vec![fixture("entry.js", 10, 22)]);
        let id = &report.findings[0].id;
        report.ast_slice = Some(analyze(
            dir.path(),
            &report.findings,
            AstSliceLimits::default(),
        ));
        let slice = report.ast_slice.as_ref().unwrap();
        if let Some(reason) = reason {
            assert_eq!(slice.by_finding[id].outcome, Outcome::Incomplete { reason });
            let expected = serde_json::to_value(reason).unwrap();
            let json = serde_json::to_value(&report).unwrap();
            let sarif = crate::audit::sarif::to_sarif(&report);
            let run = &sarif["runs"][0];
            for evidence in [
                &json["ast_slice"]["by_finding"][id],
                &run["results"][0]["properties"]["vettalon_ast_slice"],
            ] {
                assert_eq!(evidence["status"], "incomplete");
                assert_eq!(evidence["reason"], expected);
            }
            let reason = expected.as_str().unwrap();
            for summary in [
                &json["ast_slice"],
                &run["properties"]["vettalon"]["ast_slice"],
            ] {
                assert_eq!(summary["incomplete"], 1);
                assert_eq!(summary["incomplete_reasons"][reason], 1);
            }
        } else {
            assert!(
                matches!(
                    slice.by_finding[id].outcome,
                    Outcome::Evaluated {
                        classification: Class::GuardedOrBenignCandidate,
                        ..
                    }
                ),
                "{hops} hops: {:?}",
                slice.by_finding[id]
            );
        }
        assert_eq!(
            super::super::final_scan_exit(&report, None, true, None, Mode::Strict, Some(slice)),
            if reason.is_some() { 2 } else { 0 }
        );
    }
}

#[test]
fn forwarded_literals_require_stable_parameters_and_positional_arguments() {
    for (extension, signature, arguments, expected) in [
        (
            "js",
            "name, unused = (name = supplied)",
            "'inventory.txt'",
            Class::CorroboratedSinkFlow,
        ),
        (
            "ts",
            "name: string, unused = (name = supplied)",
            "'inventory.txt'",
            Class::CorroboratedSinkFlow,
        ),
        (
            "js",
            "name, unused = name",
            "'inventory.txt'",
            Class::GuardedOrBenignCandidate,
        ),
        (
            "js",
            "prefix, marker, name",
            "prefix, ...values, 'inventory.txt'",
            Class::CorroboratedSinkFlow,
        ),
        (
            "js",
            "prefix, marker, name",
            "prefix, marker, 'inventory.txt'",
            Class::GuardedOrBenignCandidate,
        ),
        (
            "js",
            "name, suffix",
            "'inventory.txt', ...values",
            Class::GuardedOrBenignCandidate,
        ),
    ] {
        let filename = format!("reader.{extension}");
        let entry = format!("import {{inspect}} from './{filename}';\ninspect({arguments});");
        let reader = format!(
            "import {{readFileSync}} from 'node:fs';\n\
             export function inspect({signature}) {{ return readFileSync(name); }}"
        );
        let outcome = source_case(&[("entry.js", &entry), (&filename, &reader)], 2, 22);
        assert!(
            matches!(outcome, Outcome::Evaluated { classification, .. } if classification == expected),
            "{extension} inspect({signature}) with ({arguments}): {outcome:?}"
        );
    }
}

#[test]
fn forwarded_literals_and_path_guards_require_stable_lexical_bindings() {
    let entry = "import {inspect} from './reader.js';\ninspect('inventory.txt');";
    for body in [
        "name = supplied; return readFileSync(name);",
        "let observed; { const name = supplied; observed = readFileSync(name); } return observed;",
    ] {
        let reader = format!(
            "import {{readFileSync}} from 'node:fs';\nexport function inspect(name) {{ {body} }}"
        );
        assert!(matches!(
            source_case(&[("entry.js", entry), ("reader.js", &reader)], 2, 22),
            Outcome::Evaluated {
                classification: Class::CorroboratedSinkFlow,
                ..
            }
        ));
    }
    for (body, expected) in [
        (
            "const base = path.resolve('notes'); const file = path.resolve(base, name); if (file.startsWith(base + path.sep, 0)) return readFileSync(file);",
            Class::GuardedOrBenignCandidate,
        ),
        (
            "const base = path.resolve('notes'); const file = path.resolve(base, name); if (file.startsWith(base + path.sep, 1)) return readFileSync(file);",
            Class::CorroboratedSinkFlow,
        ),
        (
            "const base = path.resolve('notes'); const file = path.resolve(base, name); { const base = path.resolve('other'); if (file.startsWith(base + path.sep)) return readFileSync(file); }",
            Class::CorroboratedSinkFlow,
        ),
    ] {
        let reader = format!(
            "import path from 'node:path';\nimport {{readFileSync}} from 'node:fs';\nfunction inspect(name) {{ {body} }}\n"
        );
        assert!(matches!(source_case(&[("entry.mjs", &reader)], 3, 22),
            Outcome::Evaluated { classification, .. } if classification == expected));
    }
}

#[test]
fn symbol_resolution_handles_explicit_exports_conflicts_and_final_cjs_binding() {
    let entry = "import {show} from './hub.js';\nshow(input);";
    let safe = "import { spawn as run } from 'node:child_process'; export const show = (value) => run('preview', [], {shell: false});";
    let dynamic = "import { exec as run } from 'node:child_process'; export const show = (value) => run(value);";
    let cases = [
        ("export * from './a.js'; export * from './b.js';", None),
        (
            "export * from './a.js'; export * from './b.js'; export {show} from './a.js';",
            Some(Class::GuardedOrBenignCandidate),
        ),
        (
            "export * from './a.js'; export {show} from './b.js';",
            Some(Class::CorroboratedSinkFlow),
        ),
    ];
    for (hub, expected) in cases {
        let outcome = source_case(
            &[
                ("entry.js", entry),
                ("hub.js", hub),
                ("a.js", safe),
                ("b.js", dynamic),
            ],
            2,
            78,
        );
        if let Some(expected) = expected {
            assert!(
                matches!(outcome, Outcome::Evaluated { classification, .. } if classification == expected),
                "{outcome:?}"
            );
        } else {
            assert_eq!(
                outcome,
                Outcome::Incomplete {
                    reason: IncompleteReason::AmbiguousImport
                }
            );
        }
    }
    let entry = "const {show} = require('./hub.cjs');\nshow(input);";
    let hub = "const {exec, spawn} = require('node:child_process');
               exports.show = value => exec(value);
               module.exports = {show: value => spawn('preview', [])};
               exports.show = value => exec(value);";
    assert!(matches!(
        source_case(&[("entry.cjs", entry), ("hub.cjs", hub)], 2, 78),
        Outcome::Evaluated {
            classification: Class::GuardedOrBenignCandidate,
            ..
        }
    ));
    let hub = format!("{hub}\nmodule.exports.show = value => exec(value);");
    assert!(matches!(
        source_case(&[("entry.cjs", entry), ("hub.cjs", &hub)], 2, 78),
        Outcome::Evaluated {
            classification: Class::CorroboratedSinkFlow,
            ..
        }
    ));
    let duplicate = "import {show} from './a.js';\nimport {show} from './b.js';\nshow(input);";
    assert_eq!(
        source_case(
            &[("entry.js", duplicate), ("a.js", safe), ("b.js", dynamic)],
            3,
            78
        ),
        Outcome::Incomplete {
            reason: IncompleteReason::AmbiguousImport
        }
    );
}

#[test]
fn cross_file_exports_follow_only_proven_final_bindings() {
    let entry = "import {show} from './hub.js';\nshow(input);";
    let hub = "import {exec, spawn} from 'node:child_process';
               export let show = value => spawn('preview', []);
               show = value => exec(value);";
    assert!(matches!(
        source_case(&[("entry.js", entry), ("hub.js", hub)], 2, 78),
        Outcome::Evaluated {
            classification: Class::Inconclusive,
            ..
        }
    ));

    let entry = "const {show} = require('./hub.cjs');\nshow(input);";
    let hub = "const {exec, spawn} = require('node:child_process');
               exports.show = value => spawn('preview', []);
               module.exports = {show: value => spawn('inventory', [])};
               exports.show = value => exec(value);
               module.exports = exports;";
    for (final_write, expected) in [
        ("", Class::CorroboratedSinkFlow),
        (
            "exports.show = value => spawn('preview', []);",
            Class::GuardedOrBenignCandidate,
        ),
        (
            "module.exports.show = value => spawn('preview', []);",
            Class::GuardedOrBenignCandidate,
        ),
        ("exports[key] = replacement;", Class::Inconclusive),
        (
            "exports = unknownObject; module.exports = exports;",
            Class::Inconclusive,
        ),
        (
            "if (preview) exports.show = value => spawn('preview', []);",
            Class::Inconclusive,
        ),
        (
            "const alias = exports; alias.show = value => spawn('preview', []);",
            Class::Inconclusive,
        ),
    ] {
        let source = format!("{hub}\n{final_write}");
        let outcome = source_case(&[("entry.cjs", entry), ("hub.cjs", &source)], 2, 78);
        assert!(
            matches!(outcome, Outcome::Evaluated { classification, .. } if classification == expected),
            "{final_write:?}: {outcome:?}"
        );
    }
}

#[test]
fn switch_mapping_rejects_later_mutation_and_unmapped_arms() {
    for (mapping, expected) in [
        (
            "case 'list': cmd = 'list-notes'; break; default: throw Error();",
            Class::GuardedOrBenignCandidate,
        ),
        (
            "case 'list': cmd = input; break; default: throw Error();",
            Class::CorroboratedSinkFlow,
        ),
        (
            "case 'list': cmd = 'list-notes'; break;",
            Class::CorroboratedSinkFlow,
        ),
        (
            "case 'list': cmd = 'list-notes'; break; default: throw Error(); } cmd = input; switch(input) { default: break;",
            Class::CorroboratedSinkFlow,
        ),
    ] {
        let code = format!(
            "import {{exec}} from 'node:child_process';\nfunction show(input) {{ let cmd; switch(input) {{ {mapping} }} return exec(cmd); }}"
        );
        let result = source_case(&[("entry.js", &code)], 2, 77);
        assert!(
            matches!(result, Outcome::Evaluated { classification, .. } if classification == expected),
            "{result:?}"
        );
    }
}

#[test]
fn cumulative_budget_charges_rereads_and_failed_decoding_at_sixteen_mib() {
    let dir = tempfile::tempdir().unwrap();
    let limits = AstSliceLimits {
        max_slice: Duration::from_secs(10),
        max_scan: Duration::from_secs(45),
        ..Default::default()
    };
    assert_eq!(limits.max_total_bytes_per_scan, 16 * 1024 * 1024);
    let bytes = vec![b' '; limits.max_file_bytes];
    std::fs::write(dir.path().join("a.js"), &bytes).unwrap();
    let mut bad = bytes.clone();
    bad[0] = 0xff;
    std::fs::write(dir.path().join("b.js"), bad).unwrap();
    std::fs::write(dir.path().join("z.js"), " ").unwrap();
    let mut findings: Vec<_> = (1..=30).map(|n| fixture("a.js", n, 78)).collect();
    let failed = fixture("b.js", 1, 78);
    findings.push(failed.clone());
    for (last, delta) in [
        (limits.max_file_bytes - 1, -1),
        (limits.max_file_bytes, 0),
        (limits.max_file_bytes, 1),
    ] {
        std::fs::write(dir.path().join("c.js"), &bytes[..last]).unwrap();
        let mut current = findings.clone();
        current.push(fixture("c.js", 1, 78));
        if delta > 0 {
            current.push(fixture("z.js", 1, 78));
        }
        let report = analyze(dir.path(), &current, limits);
        assert_eq!(report.summary.total_units, current.len());
        assert_eq!(report.summary.evaluated, 31);
        assert_eq!(
            report.by_finding[&failed.id].outcome,
            Outcome::Incomplete {
                reason: IncompleteReason::EncodingError
            }
        );
        assert_eq!(report.summary.incomplete, if delta > 0 { 2 } else { 1 });
        if delta > 0 {
            assert_eq!(
                report.summary.incomplete_reasons[&IncompleteReason::ScanBudgetExhausted],
                1
            );
        }
    }
}

#[test]
fn duplicate_ids_and_saved_summary_mismatches_are_reconciled_independently() {
    let dir = tempfile::tempdir().unwrap();
    let finding = fixture("missing.js", 1, 78);
    let duplicates = analyze(
        dir.path(),
        &[finding.clone(), finding.clone()],
        AstSliceLimits::default(),
    );
    assert_eq!(duplicates.by_finding.len(), 1);
    assert_eq!(duplicates.summary.total_units, 1);
    assert_eq!(
        duplicates.summary.incomplete_reasons[&IncompleteReason::DuplicateFindingId],
        1
    );
    let mut report = fixture_report(vec![finding]);
    assert!(validate_or_reconcile_ast_slice(&report).is_ok());
    report.ast_slice = Some(analyze(
        dir.path(),
        &report.findings,
        AstSliceLimits::default(),
    ));
    assert!(validate_or_reconcile_ast_slice(&report).is_ok());
    for mismatch in 0..3 {
        let mut broken = report.clone();
        let slice = broken.ast_slice.as_mut().unwrap();
        match mismatch {
            0 => slice.summary.incomplete = 0,
            1 => slice.summary.incomplete_reasons.clear(),
            _ => slice.by_finding.clear(),
        }
        assert!(validate_or_reconcile_ast_slice(&broken).is_err());
        let bytes = serde_json::to_vec(&broken).unwrap();
        assert!(crate::audit::verified_gate::parse_report(&bytes).is_err());
    }
}

#[test]
fn ast_slice_scan_exit_matrix_covers_gate_severity_and_deep_availability() {
    use crate::audit::{final_scan_exit, schema::ProfileMode};
    use vettalon_contract::coverage::{IncompleteReason as RunReason, RunStatus};
    let dir = tempfile::tempdir().unwrap();
    let finding = fixture("missing.js", 1, 78);
    let gap = analyze(
        dir.path(),
        std::slice::from_ref(&finding),
        AstSliceLimits::default(),
    );
    for mode in [Mode::Off, Mode::Shadow, Mode::Strict] {
        for allow in [false, true] {
            for gate in [None, Some(0), Some(1), Some(2)] {
                for severity_blocks in [false, true] {
                    for unavailable in [false, true] {
                        for slice_gap in [false, true] {
                            let mut report = fixture_report(vec![finding.clone()]);
                            report.profile.mode = ProfileMode::Deep;
                            if unavailable {
                                report.run_status = RunStatus::Incomplete;
                                report.incomplete_reason = Some(RunReason::EngineUnavailable);
                            }
                            let actual = final_scan_exit(
                                &report,
                                severity_blocks.then_some(Severity::High),
                                allow,
                                gate,
                                mode,
                                slice_gap.then_some(&gap),
                            );
                            let expected =
                                if unavailable && !allow && (mode != Mode::Off || gate.is_none()) {
                                    4
                                } else if gate == Some(2) || (mode == Mode::Strict && slice_gap) {
                                    2
                                } else {
                                    i32::from(severity_blocks || gate == Some(1))
                                };
                            assert_eq!(
                                actual, expected,
                                "{mode:?} {allow} {gate:?} {severity_blocks} {unavailable} {slice_gap}"
                            );
                        }
                    }
                }
            }
        }
    }
}
