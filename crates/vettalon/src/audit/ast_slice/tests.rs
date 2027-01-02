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

fn test_limits() -> AstSliceLimits {
    AstSliceLimits {
        max_slice: Duration::from_secs(3),
        ..AstSliceLimits::default()
    }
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
        outcome(root.path(), "entry.js", test_limits()),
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
        fixture("entry.pyi", 1, 77),
        fixture("entry.js", 0, 77),
        fixture("entry.js", 1, 999),
    ];
    let report = analyze(root.path(), &fs, test_limits());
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
    assert_eq!(
        AstSliceLimits::default().max_slice,
        Duration::from_millis(150)
    );
    let root = tempfile::tempdir().unwrap();
    let limits = test_limits();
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
    let root = corpus_root();
    assert_corpus_freeze(&root, "holdout", None);
}

fn assert_corpus_freeze(root: &Path, split: &str, expected: Option<[&str; 2]>) {
    use crate::audit::schema::sha256_hex;
    let holdout = root.join(split);
    let tuning_hashes: std::collections::BTreeSet<_> =
        recursive_files(&root.join(if split == "holdout" {
            "tuning"
        } else {
            "holdout"
        }))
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
    let actual = [
        sha256_hex(&std::fs::read(holdout.join("ground-truth.json")).unwrap()),
        sha256_hex(manifest.as_bytes()),
    ];
    if let Some(expected) = expected {
        assert_eq!(actual, expected, "{split} freeze digest changed");
    }
    for sha in actual {
        assert!(
            readme.contains(&sha),
            "{split} freeze digest missing from README"
        );
    }
}

#[test]
fn clean_room_retention_distinguishes_output_integrity_from_classification() {
    let finding = fixture("entry.js", 1, 77);
    let id = finding.id.clone();
    let mut base = fixture_report(vec![finding]);
    let before = snapshot(&base);
    let root = tempfile::tempdir().unwrap();
    base.ast_slice = Some(analyze(root.path(), &base.findings, test_limits()));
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
    assert_clean_room(&corpus_root());
}

fn assert_clean_room(root: &Path) {
    let mut contract_failures = Vec::new();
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
                test_limits(),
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
        if inconclusive != 0
            || !incomplete.is_empty()
            || (tp, fp, fn_, tn, preserved, positives, missing) != (12, 0, 0, 12, 12, 12, 0)
        {
            contract_failures.push(format!("{group}: {mismatches:?}"));
        }
    }
    assert!(contract_failures.is_empty(), "{contract_failures:?}");
}

use super::Classification as Class;

fn source_case(files: &[(&str, &str)], entry_line: u32, cwe: u32) -> Outcome {
    let dir = tempfile::tempdir().unwrap();
    for (name, source) in files {
        let path = dir.path().join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, source).unwrap();
    }
    analyze(
        dir.path(),
        &[fixture(files[0].0, entry_line, cwe)],
        test_limits(),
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
        report.ast_slice = Some(analyze(dir.path(), &report.findings, test_limits()));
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
    let safe = "import { spawn as run } from 'node:child_process'; export const show = (value) => run('git', [], {shell: false});";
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
               module.exports = {show: value => spawn('git', [])};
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
               export let show = value => spawn('git', []);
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
               exports.show = value => spawn('git', []);
               module.exports = {show: value => spawn('git', [])};
               exports.show = value => exec(value);
               module.exports = exports;";
    for (final_write, expected) in [
        ("", Class::CorroboratedSinkFlow),
        (
            "exports.show = value => spawn('git', []);",
            Class::GuardedOrBenignCandidate,
        ),
        (
            "module.exports.show = value => spawn('git', []);",
            Class::GuardedOrBenignCandidate,
        ),
        ("exports[key] = replacement;", Class::Inconclusive),
        (
            "exports = unknownObject; module.exports = exports;",
            Class::Inconclusive,
        ),
        (
            "if (preview) exports.show = value => spawn('git', []);",
            Class::Inconclusive,
        ),
        (
            "const alias = exports; alias.show = value => spawn('git', []);",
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
fn only_a_total_switch_assignment_produces_a_constant_command() {
    for (mapping, expected) in [
        (
            "case 'list': cmd = 'list-notes'; break; default: throw Error();",
            Class::GuardedOrBenignCandidate,
        ),
        (
            "case 'list': cmd += 'list-notes'; break; default: throw Error();",
            Class::CorroboratedSinkFlow,
        ),
        (
            "case 'list': cmd = 'list-notes'; break; default: break;",
            Class::CorroboratedSinkFlow,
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
        (
            "case 'list': cmd = 'ok;id'; break; default: throw Error();",
            Class::CorroboratedSinkFlow,
        ),
        (
            "case 'list': cmd = 'ok\\nid'; break; default: throw Error();",
            Class::CorroboratedSinkFlow,
        ),
        (
            "case 'list': cmd = 'ok\x07id'; break; default: throw Error();",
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
fn cumulative_budget_charges_unique_paths_and_failed_decoding() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(
        AstSliceLimits::default().max_total_bytes_per_scan,
        64 * 1024 * 1024
    );
    let source = "import {exec, execFile} from 'node:child_process';\nexec(user);\nexecFile('git', ['status', '--', user]);\n";
    let invalid = [0xff, b'\n'];
    let limits = AstSliceLimits {
        max_total_bytes_per_scan: source.len() + invalid.len(),
        ..test_limits()
    };
    std::fs::write(dir.path().join("a.js"), source).unwrap();
    std::fs::write(dir.path().join("b.js"), invalid).unwrap();
    std::fs::write(dir.path().join("z.js"), " ").unwrap();
    let entries = [
        (
            fixture("a.js", 2, 78),
            Outcome::Evaluated {
                classification: Class::CorroboratedSinkFlow,
                chain: Vec::new(),
            },
        ),
        (
            fixture("./a.js", 3, 78),
            Outcome::Evaluated {
                classification: Class::GuardedOrBenignCandidate,
                chain: Vec::new(),
            },
        ),
        (
            fixture("b.js", 1, 78),
            Outcome::Incomplete {
                reason: IncompleteReason::EncodingError,
            },
        ),
        (
            fixture("b.js", 2, 78),
            Outcome::Incomplete {
                reason: IncompleteReason::EncodingError,
            },
        ),
        (
            fixture("z.js", 1, 78),
            Outcome::Incomplete {
                reason: IncompleteReason::ScanBudgetExhausted,
            },
        ),
    ];
    let findings = entries
        .iter()
        .map(|(finding, _)| finding.clone())
        .collect::<Vec<_>>();
    let report = analyze(dir.path(), &findings, limits);
    assert_eq!(report.summary.total_units, 5);
    assert_eq!(report.summary.evaluated, 2);
    for (finding, expected) in entries {
        let result = &report.by_finding[&finding.id].outcome;
        match (result, expected) {
            (
                Outcome::Evaluated { classification, .. },
                Outcome::Evaluated {
                    classification: expected,
                    ..
                },
            ) => assert_eq!(*classification, expected),
            (_, expected) => assert_eq!(*result, expected),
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
        test_limits(),
    );
    assert_eq!(duplicates.by_finding.len(), 1);
    assert_eq!(duplicates.summary.total_units, 1);
    assert_eq!(
        duplicates.summary.incomplete_reasons[&IncompleteReason::DuplicateFindingId],
        1
    );
    let mut report = fixture_report(vec![finding]);
    assert!(validate_or_reconcile_ast_slice(&report).is_ok());
    report.ast_slice = Some(analyze(dir.path(), &report.findings, test_limits()));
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
    let gap = analyze(dir.path(), std::slice::from_ref(&finding), test_limits());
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

fn python_corpus() -> std::path::PathBuf {
    corpus_root().with_file_name("py-ast-slice")
}

#[test]
fn python_clean_room() {
    let root = python_corpus();
    assert_corpus_freeze(
        &root,
        "tuning",
        Some([
            "e9bfd73916bce3f588645b3ef96a21d26f1f7ad727690207203700a4b125e2f3",
            "93cfb6d03d4bb14ba3c543e7675c092b0c8eb63474950bbf1fc2d85af4c4077f",
        ]),
    );
    assert_corpus_freeze(
        &root,
        "holdout",
        Some([
            "1b26ee50946635a7aa48d338db3127551104681aa4a935fa81904a0016282c63",
            "03f703e82ccb5db97338ebdc6b79aacaf0281acf6312262e1a8c6c5775f6aeb9",
        ]),
    );
    assert_python_structural_independence(&root);
    assert_clean_room(&root);
}

fn assert_python_structural_independence(root: &Path) {
    fn skeleton(node: tree_sitter::Node<'_>, output: &mut Vec<u16>) {
        if node.kind() == "comment" {
            return;
        }
        output.push(node.kind_id());
        if !matches!(node.kind(), "identifier" | "string" | "integer" | "float") {
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                skeleton(child, output);
            }
        }
        output.push(u16::MAX);
    }

    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter_python::LANGUAGE.into())
        .unwrap();
    let mut tuning = BTreeMap::new();
    for split in ["tuning", "holdout"] {
        for path in recursive_files(&root.join(split))
            .into_iter()
            .filter(|p| p.extension().is_some_and(|ext| ext == "py"))
        {
            let text = std::fs::read(path.as_path()).unwrap();
            let tree = parser.parse(text, None).unwrap();
            assert!(!tree.root_node().has_error(), "{}", path.display());
            let mut shape = Vec::new();
            skeleton(tree.root_node(), &mut shape);
            if split == "tuning" {
                tuning.insert(shape, path);
            } else {
                assert!(
                    !tuning.contains_key(&shape),
                    "{} structurally duplicates {}",
                    path.display(),
                    tuning
                        .get(&shape)
                        .map_or_else(String::new, |other| other.display().to_string())
                );
            }
        }
    }
}

#[test]
fn python_inventory_and_import_boundaries() {
    let root = python_corpus().join("boundaries");
    for (directory, file, expected) in [
        ("", "invalid.py", IncompleteReason::ParseError),
        ("ambiguous", "entry.py", IncompleteReason::AmbiguousImport),
        ("hops", "entry.py", IncompleteReason::HopLimitExceeded),
    ] {
        let finding = fixture(file, 1, 78);
        let report = analyze(
            &root.join(directory),
            std::slice::from_ref(&finding),
            test_limits(),
        );
        assert_eq!(
            report.by_finding[&finding.id].outcome,
            Outcome::Incomplete { reason: expected }
        );
        assert_eq!(exit_code(0, Mode::Strict, Some(&report)), 2);
    }
    let typed = fixture("typing.pyi", 1, 78);
    let report = analyze(&root, std::slice::from_ref(&typed), test_limits());
    assert_eq!(
        report.by_finding[&typed.id].outcome,
        Outcome::Skipped {
            reason: SkipReason::UnsupportedExtension
        }
    );
    assert_eq!(exit_code(0, Mode::Strict, Some(&report)), 0);
    assert!(matches!(
        source_case(
            &[
                ("entry.py", "from helper import inspect\ninspect()\n"),
                ("helper.ts", "not valid TypeScript {"),
                ("helper.pyi", "not valid Python {")
            ],
            2,
            78
        ),
        Outcome::Evaluated {
            classification: Class::Inconclusive,
            ..
        }
    ));
    assert!(matches!(
        source_case(
            &[
                (
                    "entry.js",
                    "import { inspect } from './helper';\ninspect();\n"
                ),
                ("helper.js", "export function inspect() {}"),
                ("helper.py", "not valid Python {")
            ],
            2,
            78
        ),
        Outcome::Evaluated {
            classification: Class::Inconclusive,
            ..
        }
    ));
}

#[test]
fn python_guards_and_wrapper_bindings() {
    let safe = |files: &[(&str, &str)], line, cwe| {
        let outcome = source_case(files, line, cwe);
        assert!(
            matches!(
                outcome,
                Outcome::Evaluated {
                    classification: Class::GuardedOrBenignCandidate,
                    ..
                }
            ),
            "{outcome:?}"
        );
    };
    safe(
        &[(
            "entry.py",
            "from pathlib import Path\nBASE = '/tmp/cards'\ndef read(name):\n    path = Path(name).resolve()\n    if not path.is_relative_to(BASE):\n        return\n    return path.read_text()\n",
        )],
        7,
        22,
    );
    safe(
        &[(
            "entry.py",
            "import os\nfrom pathlib import Path\nBASE = '/tmp/cards'\ndef read(name):\n    path = Path(name).resolve()\n    if os.path.commonpath([BASE, path]) != BASE:\n        return\n    return open(path)\n",
        )],
        8,
        22,
    );
    safe(
        &[(
            "entry.py",
            "import shlex\nimport subprocess\ndef display(label):\n    subprocess.run(['/bin/sh', '-c', 'echo ' + shlex.quote(label)], shell=False)\n",
        )],
        4,
        78,
    );
    for (command, expected) in [
        (
            "subprocess.run(['/bin/sh', '-c', 'echo ' + shlex.quote(label)], shell=True)",
            Class::Inconclusive,
        ),
        (
            "subprocess.run(['/bin/sh', '-c', 'echo ' + label], shell=False)",
            Class::CorroboratedSinkFlow,
        ),
        (
            "subprocess.run(['/bin/sh', '-c', 'echo ' + shlex.quote(label)], shell=False, env={'PATH': label})",
            Class::Inconclusive,
        ),
        (
            "subprocess.run(['/bin/sh', '-c', 'echo ' + shlex.quote(label)], shell=False, cwd=label)",
            Class::Inconclusive,
        ),
        (
            "subprocess.run(['/bin/sh', '-c', 'echo ' + shlex.quote(label)], shell=False, input=label)",
            Class::Inconclusive,
        ),
        (
            "subprocess.run(['/bin/sh', '-c', 'echo ' + shlex.quote(label)], shell=False, unsupported=True)",
            Class::Inconclusive,
        ),
    ] {
        let code = format!("import shlex\nimport subprocess\ndef display(label):\n    {command}\n");
        let outcome = source_case(&[("entry.py", &code)], 4, 78);
        assert!(
            matches!(
                outcome,
                Outcome::Evaluated { classification, .. } if classification == expected
            ),
            "{code}: {outcome:?}"
        );
    }
    let helper = "import subprocess\ndef display(label='card'):\n    return subprocess.run(label, shell=True)\n";
    safe(
        &[
            ("pkg/entry.py", "from .helper import display\ndisplay()\n"),
            ("pkg/__init__.py", ""),
            ("pkg/helper.py", helper),
        ],
        2,
        78,
    );
    safe(
        &[
            (
                "entry.py",
                "import pkg.helper\npkg.helper.display(label='card')\n",
            ),
            ("pkg/__init__.py", ""),
            ("pkg/helper.py", helper),
        ],
        2,
        78,
    );
    assert!(matches!(
        source_case(
            &[
                (
                    "entry.py",
                    "from helper import display\ndef demo(label):\n    display(label=label)\n"
                ),
                ("helper.py", helper)
            ],
            3,
            78
        ),
        Outcome::Evaluated {
            classification: Class::CorroboratedSinkFlow,
            ..
        }
    ));
    for source in [
        "import os\ndef demo(label):\n    os = object()\n    os.system(label)\n",
        "import subprocess\ndef demo(label):\n    args = [label]\n    subprocess.run(*args)\n",
        "from pathlib import Path\ndef demo(label):\n    value = label\n    Path(value)\n",
    ] {
        assert!(matches!(
            source_case(&[("entry.py", source)], 4, 78),
            Outcome::Evaluated {
                classification: Class::Inconclusive,
                ..
            }
        ));
    }
    assert!(matches!(
        source_case(
            &[
                (
                    "entry.py",
                    "import os\ndef demo(label):\n    os.system(label)\n"
                ),
                ("os.py", "def system(label):\n    return label\n")
            ],
            3,
            78
        ),
        Outcome::Evaluated {
            classification: Class::Inconclusive,
            ..
        }
    ));
}

#[test]
fn python_indeterminate_calls_prevent_benign_classification() {
    let check = |files: &[(&str, &str)], line, cwe, expected| {
        let outcome = source_case(files, line, cwe);
        assert!(
            matches!(outcome, Outcome::Evaluated { classification, .. } if classification == expected),
            "{outcome:?}"
        );
    };
    for row in [
        "open('card.txt'); open(*name)",
        "open('card.txt'); preview(name)",
    ] {
        let entry = format!("def preview_card(name):\n    {row}\n");
        check(&[("entry.py", &entry)], 2, 22, Class::Inconclusive);
    }
    check(
        &[(
            "entry.py",
            "def preview(name):\n    open('card.txt'); open(name)\n",
        )],
        2,
        22,
        Class::CorroboratedSinkFlow,
    );
    for row in [
        "open('card.txt'); open(name + '.txt')",
        "open(name + '.txt'); open('card.txt')",
    ] {
        let entry = format!("def preview_card(name):\n    {row}\n");
        check(&[("entry.py", &entry)], 2, 22, Class::CorroboratedSinkFlow);
    }
    let entry = "from catalog import preview\npreview()\n";
    for body in [
        "open('card.txt'); open(make_name())",
        "open('card.txt'); preview()",
    ] {
        let helper = format!("def preview():\n    {body}\n");
        check(
            &[("entry.py", entry), ("catalog.py", &helper)],
            2,
            22,
            Class::Inconclusive,
        );
    }
    let unicode = char::from_u32(0x03b1).unwrap();
    let entry = format!(
        "import shlex\nimport subprocess\ndef preview({unicode}, label):\n    subprocess.run(['/bin/sh', '-c', 'echo ' + {unicode} + shlex.quote(label)], shell=False)\n"
    );
    check(&[("entry.py", &entry)], 4, 78, Class::Inconclusive);
}

#[test]
fn python_open_models_callback_and_argument_slots() {
    for (call, expected) in [
        ("open('card.txt', opener=custom)", Class::Inconclusive),
        (
            "open('card.txt', 'r', -1, None, None, None, True, custom)",
            Class::Inconclusive,
        ),
        (
            "open('card.txt', opener=None)",
            Class::GuardedOrBenignCandidate,
        ),
        (
            "open('card.txt', 'r', -1, None, None, None, True, None)",
            Class::GuardedOrBenignCandidate,
        ),
        ("open('card.txt', *options)", Class::Inconclusive),
        ("open('card.txt', **options)", Class::Inconclusive),
        (
            "open('card.txt', 'r', -1, None, None, None, True, None, None)",
            Class::Inconclusive,
        ),
    ] {
        let outcome = source_case(&[("entry.py", call)], 1, 22);
        assert!(
            matches!(outcome, Outcome::Evaluated { classification, .. } if classification == expected),
            "{call}: {outcome:?}"
        );
    }
}

#[test]
fn python_intermediate_packages_share_parse_and_strict_gates() {
    for (entry, source) in [
        ("entry.py", "import catalog.cards\n"),
        ("catalog/entry.py", "from .cards import lookup\n"),
        ("catalog/sub/entry.py", "from ..cards import lookup\n"),
    ] {
        for expected in [
            IncompleteReason::ParseError,
            IncompleteReason::AmbiguousImport,
        ] {
            let dir = tempfile::tempdir().unwrap();
            std::fs::create_dir_all(dir.path().join("catalog/sub")).unwrap();
            let package = if expected == IncompleteReason::ParseError {
                "def missing(:\n"
            } else {
                ""
            };
            let mut files = vec![
                (entry, source),
                ("catalog/__init__.py", package),
                ("catalog/sub/__init__.py", ""),
                ("catalog/cards.py", "def lookup():\n    return 'card'\n"),
            ];
            if expected == IncompleteReason::AmbiguousImport {
                files.push(("catalog.py", "NAME = 'cards'\n"));
            }
            for (name, body) in files {
                std::fs::write(dir.path().join(name), body).unwrap();
            }
            let finding = fixture(entry, 1, 22);
            let id = finding.id.clone();
            let report = analyze(dir.path(), &[finding], test_limits());
            assert_eq!(
                report.by_finding[&id].outcome,
                Outcome::Incomplete { reason: expected }
            );
            assert_eq!(exit_code(0, Mode::Strict, Some(&report)), 2);
        }
    }
}

#[test]
fn python_import_fanout_has_a_deterministic_expansion_budget() {
    let module = format!("{}pkg", "a.".repeat(1024));
    let members = (0..300)
        .map(|index| format!("item_{index}"))
        .collect::<Vec<_>>()
        .join(", ");
    let source = format!("from {module} import {members}\n");
    let outcome = source_case(&[("entry.py", &source)], 1, 22);
    assert_eq!(
        outcome,
        Outcome::Incomplete {
            reason: IncompleteReason::ImportReferenceLimitExceeded
        }
    );
}

#[test]
fn python_global_mutations_invalidate_module_bindings() {
    let check = |source: &str, line: u32, cwe: u32, expected: Class| {
        let outcome = source_case(&[("entry.py", source)], line, cwe);
        assert!(
            matches!(outcome, Outcome::Evaluated { classification, .. } if classification == expected),
            "{outcome:?}"
        );
    };
    check(
        "import os\nCMD = 'echo ok'\ndef configure(user_cmd):\n    global CMD\n    CMD = user_cmd\ndef run():\n    os.system(CMD)\n",
        7,
        78,
        Class::Inconclusive,
    );
    check(
        "import os\nCMD = 'echo ok'\nclass Holder:\n    def configure(self, user_cmd):\n        global CMD\n        CMD = user_cmd\ndef run():\n    os.system(CMD)\n",
        8,
        78,
        Class::Inconclusive,
    );
    check(
        "FILE = 'notes.txt'\ndef other(user_file):\n    FILE = user_file\n    return FILE\ndef run():\n    open(FILE)\n",
        6,
        22,
        Class::GuardedOrBenignCandidate,
    );
    check(
        "from pathlib import Path\nBASE = '/var/tmp/safe'\ndef set_base(user_root):\n    global BASE\n    BASE = user_root\ndef read(name):\n    path = Path(name).resolve()\n    if not path.is_relative_to(BASE):\n        return None\n    return open(path)\n",
        10,
        22,
        Class::CorroboratedSinkFlow,
    );
    check(
        "import os\nfrom pathlib import Path\nBASE = '/var/tmp/safe'\ndef set_base(user_root):\n    global BASE\n    BASE = user_root\ndef read(name):\n    path = Path(name).resolve()\n    if os.path.commonpath([BASE, path]) != BASE:\n        return None\n    return open(path)\n",
        11,
        22,
        Class::CorroboratedSinkFlow,
    );
    check(
        "from pathlib import Path\nBASE = '/var/tmp/safe'\ndef set_base(user_root):\n    global BASE\n    BASE = user_root\ndef read(name):\n    path = Path(name).resolve()\n    if not path.is_relative_to(BASE):\n        return None\n    return path.read_text()\n",
        10,
        22,
        Class::CorroboratedSinkFlow,
    );
    check(
        "def hijack(custom_open):\n    global open\n    open = custom_open\ndef read():\n    return open('card.txt')\n",
        5,
        22,
        Class::Inconclusive,
    );
}

#[test]
fn python_is_relative_to_guard_requires_same_scope_path_binding() {
    let source = "\
class FakePath:
    def __init__(self, raw):
        self.raw = raw
    def resolve(self):
        return self
    def is_relative_to(self, base):
        return True
    def __fspath__(self):
        return self.raw

Path = FakePath
p = Path(user_input).resolve()

def read():
    from pathlib import Path
    if not p.is_relative_to('/var/tmp/safe'):
        return None
    return open(p)
";
    let outcome = source_case(&[("entry.py", source)], 18, 22);
    assert!(
        matches!(
            outcome,
            Outcome::Evaluated {
                classification: Class::Inconclusive,
                ..
            }
        ),
        "{outcome:?}"
    );
}

#[test]
fn python_step_clips_oversized_identifiers() {
    let long_name = "a".repeat(super::super::src_io::MAX_LABEL_CHARS + 48);
    let source = format!(
        "import os\ndef {long_name}(cmd):\n    return os.system(cmd)\ndef run(user_cmd):\n    return {long_name}(user_cmd)\n"
    );
    let outcome = source_case(&[("entry.py", &source)], 5, 78);
    let Outcome::Evaluated {
        classification,
        chain,
    } = outcome
    else {
        panic!("expected evaluated outcome, got {outcome:?}");
    };
    assert_eq!(classification, Class::CorroboratedSinkFlow);
    let expected = super::super::src_io::clip_label(long_name);
    assert_eq!(
        expected.chars().count(),
        super::super::src_io::MAX_LABEL_CHARS + 1
    );
    assert!(expected.ends_with('…'));
    assert!(
        chain.iter().any(|step| step.symbol == expected),
        "expected clipped symbol in chain: {chain:?}"
    );
    assert!(chain.iter().all(|step| !step.path.contains('\\')));
}

#[test]
fn python_decorators_and_lexical_captures() {
    for decorator in ["@dec", "@registry.register()"] {
        let code = format!(
            "import os\n{decorator}\nasync def outer(path):\n    root = '/root/' + path\n    def inner():\n        os.system(root)\n    return inner\n"
        );
        assert!(matches!(
            source_case(&[("entry.py", &code)], 6, 78),
            Outcome::Evaluated {
                classification: Class::CorroboratedSinkFlow,
                ..
            }
        ));
    }
    for (code, line, cwe, expected) in [
        (
            "def outer(path):\n    def inner(path):\n        open(path)\n    inner('notes.txt')\n",
            4,
            22,
            Class::GuardedOrBenignCandidate,
        ),
        (
            "import os\ndef outer(command):\n    def inner():\n        os.system(command)\n    return 'marker'\nouter('status')\n",
            6,
            78,
            Class::Inconclusive,
        ),
        (
            "import os\ndef outer(command):\n    def inner():\n        os.system(unknown)\n    return inner\n",
            4,
            78,
            Class::Inconclusive,
        ),
    ] {
        assert!(matches!(source_case(&[("entry.py", code)], line, cwe),
            Outcome::Evaluated { classification, .. } if classification == expected));
    }
}

#[test]
fn python_containers_distinguish_shell_input_from_data_arguments() {
    for (call, expected) in [
        (
            "sp.run(['git', value], shell=True)",
            Class::CorroboratedSinkFlow,
        ),
        (
            "sp.run(['git', 'status', '--', value], stdin=None, stdout=None)",
            Class::GuardedOrBenignCandidate,
        ),
        ("sp.run((value, 'status'))", Class::CorroboratedSinkFlow),
        (
            "sp.run(['git', 'status'], text=True, encoding='utf8')",
            Class::GuardedOrBenignCandidate,
        ),
        (
            "sp.run(f'print {value}', shell=True)",
            Class::CorroboratedSinkFlow,
        ),
        (
            "sp.run('print ' + value, shell=True)",
            Class::CorroboratedSinkFlow,
        ),
        (
            "sp.run({'input': value}['input'], shell=True)",
            Class::CorroboratedSinkFlow,
        ),
        ("sp.run(['git', *value], shell=True)", Class::Inconclusive),
    ] {
        let source = format!("import subprocess as sp\ndef f(value):\n    {call}\n");
        assert!(
            matches!(source_case(&[("entry.py", &source)], 3, 78),
            Outcome::Evaluated { classification, .. } if classification == expected),
            "{call}"
        );
    }
}

#[test]
fn python_path_apis_resolve_receivers_and_secondary_paths() {
    for (source, line) in [
        (
            "from git import Repo as Repository\ndef save(path):\n    Repository.init(path)\n",
            3,
        ),
        (
            "import git\ndef save(path):\n    repo = git.Repo('.')\n    repo.index.add([path])\n",
            4,
        ),
        (
            "from shutil import copy\ndef save(path):\n    copy('source', path)\n",
            3,
        ),
        (
            "import os\ndef save(path):\n    open(os.path.join('/root', path))\n",
            3,
        ),
        (
            "from zipfile import ZipFile\ndef inspect(path):\n    ZipFile(path)\n",
            3,
        ),
    ] {
        assert!(
            matches!(
                source_case(&[("entry.py", source)], line, 22),
                Outcome::Evaluated {
                    classification: Class::CorroboratedSinkFlow,
                    ..
                }
            ),
            "{source}"
        );
    }
}

#[test]
fn js_data_import_is_opaque_and_does_not_require_valid_data_contents() {
    for (asset, expected) in [
        ("./config.json", None),
        ("./missing.json", Some(IncompleteReason::IoError)),
        ("../config.json", Some(IncompleteReason::PathOutsideRoot)),
        ("./config.wasm", Some(IncompleteReason::IoError)),
    ] {
        let entry = format!(
            "import cfg from '{asset}';\nimport fs from 'node:fs';\nfs.readFile(cfg.name);\n"
        );
        let result = source_case(
            &[
                ("entry.js", &entry),
                ("config.json", "{\n"),
                ("config.wasm", "binary"),
            ],
            3,
            22,
        );
        match expected {
            Some(reason) => assert_eq!(result, Outcome::Incomplete { reason }),
            None => assert!(matches!(
                result,
                Outcome::Evaluated {
                    classification: Class::Inconclusive,
                    ..
                }
            )),
        }
    }
}

#[test]
fn imported_guards_use_the_exact_normalized_path_and_boundary() {
    let js = "import { check } from './guards.js';\nimport path from 'node:path';\nimport fs from 'node:fs';\nfunction run(input) {\n  const base = path.resolve('/data');\n  const file = path.resolve(base, input);\n  if (!check(file, base)) throw Error();\n  fs.readFile(file);\n}\n";
    for (predicate, guarded) in [
        ("file === base || file.startsWith(base + sep)", true),
        ("file.startsWith(base)", false),
        ("base.startsWith(file + sep)", false),
    ] {
        let helper = format!(
            "import {{ sep }} from 'node:path';\nexport function check(file, base) {{ return {predicate}; }}"
        );
        let result = source_case(&[("entry.js", js), ("guards.js", &helper)], 8, 22);
        assert_eq!(
            matches!(
                result,
                Outcome::Evaluated {
                    classification: Class::GuardedOrBenignCandidate,
                    ..
                }
            ),
            guarded,
            "{result:?}"
        );
    }

    let py = "from guards import check\nfrom pathlib import Path\ndef run(name):\n    base = Path('/data').resolve()\n    file = Path(name).resolve()\n    if not check(file, base):\n        raise ValueError()\n    open(file)\n";
    for (predicate, guarded) in [
        ("file.is_relative_to(base)", true),
        ("base.is_relative_to(file)", false),
    ] {
        let helper = format!("def check(file, base):\n    return {predicate}\n");
        let result = source_case(&[("entry.py", py), ("guards.py", &helper)], 8, 22);
        assert_eq!(
            matches!(
                result,
                Outcome::Evaluated {
                    classification: Class::GuardedOrBenignCandidate,
                    ..
                }
            ),
            guarded,
            "{result:?}"
        );
    }
}

#[test]
fn python_barrel_checks_relevant_reexports_without_expanding_unrelated_members() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir(root.join("catalog")).unwrap();
    std::fs::write(
        root.join("entry.py"),
        "from catalog import lookup\ndef run(name):\n    lookup(name)\n",
    )
    .unwrap();
    let mut init = "from .selected import lookup\n".to_owned();
    for number in 0..40 {
        init.push_str(&format!(
            "from .module_{number} import unrelated_{number}\n"
        ));
        std::fs::write(
            root.join(format!("catalog/module_{number}.py")),
            "not valid Python {",
        )
        .unwrap();
    }
    std::fs::write(root.join("catalog/__init__.py"), &init).unwrap();
    std::fs::write(
        root.join("catalog/selected.py"),
        "def lookup(name):\n    open(name)\n",
    )
    .unwrap();
    let read = || {
        let f = fixture("entry.py", 3, 22);
        analyze(root, std::slice::from_ref(&f), test_limits()).by_finding[&f.id]
            .outcome
            .clone()
    };
    assert!(matches!(
        read(),
        Outcome::Evaluated {
            classification: Class::CorroboratedSinkFlow,
            ..
        }
    ));
    std::fs::write(
        root.join("catalog/__init__.py"),
        format!("{init}\ndef __getattr__(name):\n    return lookup\n"),
    )
    .unwrap();
    assert!(matches!(
        read(),
        Outcome::Evaluated {
            classification: Class::CorroboratedSinkFlow,
            ..
        }
    ));
    std::fs::write(
        root.join("entry.py"),
        "from catalog import lazy\ndef run(name):\n    lazy(name)\n",
    )
    .unwrap();
    assert_eq!(
        read(),
        Outcome::Incomplete {
            reason: IncompleteReason::DynamicImportUnresolved
        }
    );
}

#[test]
fn imported_guards_accept_immutable_collections_and_relative_boundaries() {
    let js = "import { check } from './guards.js';\nimport path from 'node:path';\nimport fs from 'node:fs';\nfunction run(input) {\n  const base = path.resolve('/data');\n  const file = path.resolve(input);\n  if (!check(file, [base])) throw Error();\n  fs.readFile(file);\n}\n";
    let array = "import {sep} from 'node:path';\nexport function check(file, roots) { return roots.some(base => file === base || file.startsWith(base + sep)); }";
    let result = source_case(&[("entry.js", js), ("guards.js", array)], 8, 22);
    assert!(
        matches!(
            result,
            Outcome::Evaluated {
                classification: Class::GuardedOrBenignCandidate,
                ..
            }
        ),
        "{result:?}"
    );
    let relative_js = js.replace("[base]", "base");
    let relative = "import path from 'node:path';\nexport function check(file, base) { const part = path.relative(base, file); return part !== '..' && !part.startsWith('..' + path.sep) && !path.isAbsolute(part); }";
    let result = source_case(
        &[("entry.js", &relative_js), ("guards.js", relative)],
        8,
        22,
    );
    assert!(
        matches!(
            result,
            Outcome::Evaluated {
                classification: Class::GuardedOrBenignCandidate,
                ..
            }
        ),
        "{result:?}"
    );

    let py = "from guards import check\nfrom pathlib import Path\ndef run(name):\n    base = Path('/data').resolve()\n    file = Path(name).resolve()\n    if not check(file, (base,)):\n        raise ValueError()\n    open(file)\n";
    let helper =
        "def check(file, roots):\n    return any(file.is_relative_to(base) for base in roots)\n";
    let result = source_case(&[("entry.py", py), ("guards.py", helper)], 8, 22);
    assert!(
        matches!(
            result,
            Outcome::Evaluated {
                classification: Class::GuardedOrBenignCandidate,
                ..
            }
        ),
        "{result:?}"
    );
}

#[test]
fn python_two_hop_guard_forwarding_requires_stable_callable_bindings() {
    let caller = "from guards import check\nfrom pathlib import Path\ndef run(name):\n    root = Path('/data').resolve()\n    file = Path(name).resolve()\n    if not check(file, root):\n        raise ValueError()\n    open(file)\n";
    let predicate = "def contains(root, file):\n    return file.is_relative_to(root)\n";
    for (helpers, guarded) in [
        (
            format!("{predicate}def check(file, root):\n    return contains(root, file)\n"),
            true,
        ),
        (
            "from predicate import contains\ndef check(file, root):\n    return contains(file=file, root=root)\n".to_owned(),
            true,
        ),
        (
            format!("{predicate}contains = unknown\ndef check(file, root):\n    return contains(root, file)\n"),
            false,
        ),
        (
            format!("{predicate}def relay(file, root):\n    return contains(root, file)\ndef check(file, root):\n    return relay(file, root)\n"),
            false,
        ),
        (
            "def check(file, root):\n    return unknown(root, file)\n".to_owned(),
            false,
        ),
    ] {
        let outcome = source_case(
            &[("entry.py", caller), ("guards.py", &helpers), ("predicate.py", predicate)],
            8,
            22,
        );
        assert_eq!(
            matches!(outcome, Outcome::Evaluated {
                classification: Class::GuardedOrBenignCandidate,
                ..
            }),
            guarded,
            "{helpers}: {outcome:?}"
        );
    }
}

#[test]
fn python_control_flow_tracks_only_writes_and_dominating_assignments() {
    for (source, line, classification) in [
        (
            "import subprocess as sp\ndef run(name):\n    try:\n        command = str(name)\n        with timer():\n            sp.run(command, shell=True)\n    except Fault:\n        pass\n",
            6,
            Class::CorroboratedSinkFlow,
        ),
        (
            "import subprocess as sp\ndef run(name):\n    for sp in providers:\n        sp.run(name, shell=True)\n",
            4,
            Class::Inconclusive,
        ),
        (
            "import subprocess as sp\ndef run(name):\n    try:\n        pass\n    except Fault as sp:\n        sp.run(name, shell=True)\n",
            6,
            Class::Inconclusive,
        ),
        (
            "import subprocess as sp\ndef run(name):\n    match name:\n        case {'slot': sp}:\n            sp.run(name, shell=True)\n",
            5,
            Class::Inconclusive,
        ),
        (
            "import subprocess as sp\ndef run(name):\n    if flag:\n        command = name\n    else:\n        sp.run(command, shell=True)\n",
            6,
            Class::Inconclusive,
        ),
    ] {
        let result = source_case(&[("entry.py", source)], line, 78);
        assert!(
            matches!(result, Outcome::Evaluated { classification: actual, .. } if actual == classification),
            "{result:?}"
        );
    }
}

#[test]
fn python_annotated_repositories_and_path_projections() {
    for (imports, body, expected) in [
        (
            "import git",
            "repo.index.add(paths)",
            Class::CorroboratedSinkFlow,
        ),
        ("import git", "repo.git.status(paths)", Class::Inconclusive),
        ("pass", "repo.index.add(paths)", Class::Inconclusive),
    ] {
        let source = format!("{imports}\ndef run(repo: git.Repo, paths):\n    {body}\n");
        let result = source_case(&[("entry.py", &source)], 3, 22);
        assert!(
            matches!(result, Outcome::Evaluated { classification, .. } if classification == expected),
            "{result:?}"
        );
    }
    for expression in [
        "data['name']",
        "data.get('name')",
        "data.name",
        "str(data)",
        "Path('/var/data') / data",
    ] {
        let source = format!("from pathlib import Path\ndef run(data):\n    open({expression})\n");
        let result = source_case(&[("entry.py", &source)], 3, 22);
        assert!(
            matches!(
                result,
                Outcome::Evaluated {
                    classification: Class::CorroboratedSinkFlow,
                    ..
                }
            ),
            "{expression}: {result:?}"
        );
    }
    let mutable = "def run(data):\n    names = {'name': data}\n    names['name'] = replace()\n    open(names['name'])\n";
    assert!(matches!(
        source_case(&[("entry.py", mutable)], 4, 22),
        Outcome::Evaluated {
            classification: Class::Inconclusive,
            ..
        }
    ));
}

#[test]
fn python_entry_demands_only_reachable_imports_and_checks_initializer_effects() {
    let entry =
        "from unused import load\nfrom package.leaf import send\ndef run(name):\n    send(name)\n";
    let unused = "from importlib import import_module\ndef load(name):\n    import_module(name)\n";
    let initializer = "def __getattr__(name):\n    return load_lazy(name)\nclass Auxiliary:\n    field = configure()\n@decorator\ndef helper():\n    return 1\nmetadata = configure()\n";
    let leaf = "def send(name):\n    open(name)\n";
    let fixture = [
        ("entry.py", entry),
        ("unused.py", unused),
        ("package/__init__.py", initializer),
        ("package/leaf.py", leaf),
    ];
    assert!(matches!(
        source_case(&fixture, 4, 22),
        Outcome::Evaluated {
            classification: Class::CorroboratedSinkFlow,
            ..
        }
    ));

    for entry in [
        "from importlib import import_module as load\ndef run(name):\n    load(name)\n",
        "import importlib as loader\ndef run(name):\n    loader.import_module(name)\n",
        "from package import lazy\ndef run(name):\n    lazy(name)\n",
    ] {
        assert_eq!(
            source_case(
                &[("entry.py", entry), ("package/__init__.py", initializer)],
                3,
                22
            ),
            Outcome::Incomplete {
                reason: IncompleteReason::DynamicImportUnresolved
            }
        );
    }
    let tamper = "import sys as runtime\nruntime.modules['package.leaf'] = replacement\n";
    assert_eq!(
        source_case(
            &[
                ("entry.py", entry),
                ("package/__init__.py", tamper),
                ("package/leaf.py", leaf)
            ],
            4,
            22
        ),
        Outcome::Incomplete {
            reason: IncompleteReason::DynamicImportUnresolved
        }
    );
}

#[test]
fn js_sanitizer_return_proves_the_returned_binding_and_rejects_bypasses() {
    let entry = "import fs from 'node:fs';\nimport { validate } from './guard.js';\nasync function use(input) {\n  const safe = await validate(input);\n  fs.readFile(safe);\n}\n";
    let helper = |roots: &str, check: &str, return_name: &str| {
        format!(
            "import path from 'node:path';\nconst roots = {roots};\nexport async function validate(input) {{\n const safe = path.isAbsolute(input) ? path.resolve(input) : path.resolve('/tmp/app', input);\n const ok = roots.some(base => {{ return {check}; }});\n if (!ok) throw Error();\n return {return_name};\n}}\n"
        )
    };
    for (module, expected) in [
        (
            helper(
                "Object.freeze(['/tmp/app'])",
                "safe === base || safe.startsWith(base + path.sep)",
                "safe",
            ),
            Class::GuardedOrBenignCandidate,
        ),
        (
            helper("['/tmp/app']", "safe.startsWith(base)", "safe"),
            Class::CorroboratedSinkFlow,
        ),
        (
            helper("['/tmp/app']", "input.startsWith(base + path.sep)", "safe"),
            Class::CorroboratedSinkFlow,
        ),
        (
            helper(
                "['/tmp/app']",
                "safe === base || safe.startsWith(base + path.sep)",
                "input",
            ),
            Class::CorroboratedSinkFlow,
        ),
        (
            helper(
                "['/tmp/app']",
                "safe === base || safe.startsWith(base + path.sep)",
                "safe",
            )
            .replace("export async", "roots.push(userRoot);\nexport async"),
            Class::CorroboratedSinkFlow,
        ),
        (
            "export async function validate(input) { return input; }".into(),
            Class::CorroboratedSinkFlow,
        ),
    ] {
        let result = source_case(&[("entry.js", entry), ("guard.js", &module)], 5, 22);
        assert!(
            matches!(result, Outcome::Evaluated { classification, .. } if classification == expected),
            "{result:?}"
        );
    }
}

#[test]
fn js_and_python_sanitizers_follow_two_local_or_imported_hops() {
    let js = "import fs from 'node:fs';\nimport path from 'node:path';\nfunction checked(input) {\n const file = path.resolve(input);\n for (const base of new Set(['/tmp/app'])) {\n  if (file === base || file.startsWith(base + path.sep)) return file;\n }\n throw Error();\n}\nfunction wrap(input) { return checked(input); }\nfunction use(input) { const safe = wrap(input); fs.readFile(safe); }\n";
    let result = source_case(&[("entry.js", js)], 11, 22);
    assert!(
        matches!(
            result,
            Outcome::Evaluated {
                classification: Class::GuardedOrBenignCandidate,
                ..
            }
        ),
        "{result:?}"
    );
    let py = "from guard import validate\nasync def use(input_path):\n    safe = await validate(input_path)\n    open(safe)\n";
    let helper = "from pathlib import Path\nROOTS = ('/tmp/app', '/tmp/other')\ndef check(value):\n    path = Path(value).resolve()\n    for base in ROOTS:\n        if path.is_relative_to(base):\n            return path\n    raise ValueError()\nasync def validate(value):\n    return check(value)\n";
    let result = source_case(&[("entry.py", py), ("guard.py", helper)], 4, 22);
    assert!(
        matches!(
            result,
            Outcome::Evaluated {
                classification: Class::GuardedOrBenignCandidate,
                ..
            }
        ),
        "{result:?}"
    );
    let bad = helper.replace("return path", "return value");
    let result = source_case(&[("entry.py", py), ("guard.py", &bad)], 4, 22);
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

#[test]
fn multiline_boolean_guards_bind_aliases_and_immutable_roots() {
    let js = "import { check } from './guard.js';\nimport path from 'node:path';\nimport fs from 'node:fs';\nfunction run(name) {\n const file = path.resolve(name);\n const ok = check(file);\n if (!ok) throw Error();\n fs.readFile(file);\n}\n";
    let helper = "import path from 'node:path';\nconst roots = ['/tmp/app'];\nexport function check(pathname) {\n for (const root of roots) { if (pathname === root || pathname.startsWith(root + path.sep)) return true; }\n return false;\n}\n";
    let result = source_case(&[("entry.js", js), ("guard.js", helper)], 8, 22);
    assert!(
        matches!(
            result,
            Outcome::Evaluated {
                classification: Class::GuardedOrBenignCandidate,
                ..
            }
        ),
        "{result:?}"
    );
    let py = "from guard import check\nfrom pathlib import Path\ndef run(name):\n    file = Path(name).resolve()\n    ok = check(file)\n    if not ok:\n        raise ValueError()\n    open(file)\n";
    let helper = "ROOTS = ('/tmp/app',)\ndef check(file):\n    for base in ROOTS:\n        if file.is_relative_to(base):\n            return True\n    return False\n";
    let result = source_case(&[("entry.py", py), ("guard.py", helper)], 8, 22);
    assert!(
        matches!(
            result,
            Outcome::Evaluated {
                classification: Class::GuardedOrBenignCandidate,
                ..
            }
        ),
        "{result:?}"
    );
}

#[test]
fn exported_mutable_path_roots_are_not_trusted() {
    let entry = "import { check } from './guard.js';\nimport path from 'node:path';\nimport fs from 'node:fs';\nfunction run(name) {\n const file = path.resolve(name);\n const ok = check(file);\n if (!ok) throw Error();\n fs.readFile(file);\n}\n";
    for roots in ["['/tmp/app']", "new Set(['/tmp/app'])"] {
        for (prefix, expected) in [
            ("", Class::GuardedOrBenignCandidate),
            ("export ", Class::CorroboratedSinkFlow),
        ] {
            let helper = format!(
                "import path from 'node:path';\n{prefix}const roots = {roots};\nexport function check(file) {{\n for (const root of roots) {{ if (file === root || file.startsWith(root + path.sep)) return true; }}\n return false;\n}}\n"
            );
            let outcome = source_case(&[("entry.js", entry), ("guard.js", &helper)], 8, 22);
            assert!(
                matches!(outcome, Outcome::Evaluated { classification, .. } if classification == expected),
                "{prefix}{roots}: {outcome:?}"
            );
        }
    }
}

#[test]
fn python_bare_calls_do_not_activate_same_named_methods() {
    let source = "def scan(path):\n    open(path)\n\nclass Unrelated:\n    def scan(self, path):\n        __import__(path)\n\ndef start(path):\n    scan(path)\n";
    let result = source_case(&[("entry.py", source)], 9, 22);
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

    let local = "def shadow(path):\n    __import__(path)\n\ndef run(path):\n    def shadow(path):\n        open(path)\n    shadow(path)\n";
    let result = source_case(&[("entry.py", local)], 7, 22);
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

#[test]
fn python_matching_method_receiver_activates_dependency_checks() {
    for (source, line) in [
        (
            "class Handler:\n    def check(receiver, path):\n        receiver.load(path)\n    def load(receiver, path):\n        __import__(path)\n",
            3,
        ),
        (
            "class Handler:\n    def load(self, path):\n        __import__(path)\n\ndef run(path):\n    handler = Handler()\n    handler.load(path)\n",
            7,
        ),
    ] {
        assert_eq!(
            source_case(&[("entry.py", source)], line, 22),
            Outcome::Incomplete {
                reason: IncompleteReason::DynamicImportUnresolved,
            }
        );
    }
}

#[test]
fn zero_python_file_budget_precedes_reading_or_decoding_the_entry() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("entry.py"), [0xff_u8]).unwrap();
    assert_eq!(
        outcome(
            dir.path(),
            "entry.py",
            AstSliceLimits {
                max_files_per_slice: 0,
                ..test_limits()
            }
        ),
        Outcome::Incomplete {
            reason: IncompleteReason::FileLimitExceeded
        }
    );
}

#[test]
fn zero_js_file_budget_precedes_reading_or_decoding_the_entry() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("entry.js"), [0xff_u8]).unwrap();
    assert_eq!(
        outcome(
            dir.path(),
            "entry.js",
            AstSliceLimits {
                max_files_per_slice: 0,
                ..test_limits()
            }
        ),
        Outcome::Incomplete {
            reason: IncompleteReason::FileLimitExceeded
        }
    );
}

#[test]
fn js_non_shell_apis_keep_interpreters_dynamic_binaries_and_unsafe_options_unproven() {
    for (statement, expected) in [
        (
            "const args = ['status', '--']; args.push(value); spawn('git', args)",
            Class::GuardedOrBenignCandidate,
        ),
        (
            "execFile('git', ['status', '--', value])",
            Class::GuardedOrBenignCandidate,
        ),
        ("execFile('git', [value])", Class::CorroboratedSinkFlow),
        (
            "execFileSync('/usr/bin/git', [value])",
            Class::CorroboratedSinkFlow,
        ),
        (
            "spawn('git', [value], {shell: false})",
            Class::CorroboratedSinkFlow,
        ),
        (
            "const args = [value]; spawnSync('git', args)",
            Class::CorroboratedSinkFlow,
        ),
        (
            "execFile('bash', ['-c', value])",
            Class::CorroboratedSinkFlow,
        ),
        (
            "execFile('node', ['-e', value])",
            Class::CorroboratedSinkFlow,
        ),
        (
            "execFile('C:/Tools/NODE.EXE', [value])",
            Class::CorroboratedSinkFlow,
        ),
        ("execFile(value, [])", Class::CorroboratedSinkFlow),
        (
            "const args = ['status']; args.push(value); spawn('git', args)",
            Class::CorroboratedSinkFlow,
        ),
        ("spawn('nohup', [value])", Class::CorroboratedSinkFlow),
        ("spawn('npx', [value])", Class::CorroboratedSinkFlow),
        ("spawn('osascript', [value])", Class::CorroboratedSinkFlow),
        (
            "spawn('git', [value], {shell: true})",
            Class::CorroboratedSinkFlow,
        ),
        (
            "spawn('git', [value], {windowsVerbatimArguments: true})",
            Class::Inconclusive,
        ),
        ("spawn('git', [value], {...options})", Class::Inconclusive),
        ("spawn('git', value)", Class::CorroboratedSinkFlow),
        ("spawn('git')", Class::Inconclusive),
    ] {
        let code = format!(
            "import {{execFile, execFileSync, spawn, spawnSync}} from 'node:child_process';\nfunction run(value, options) {{ {statement}; }}"
        );
        let result = source_case(&[("entry.ts", &code)], 2, 78);
        assert!(
            matches!(result, Outcome::Evaluated { classification, .. } if classification == expected),
            "{statement}: {result:?}"
        );
    }
}

#[test]
fn python_non_shell_sequence_tracking_rejects_interpreters_and_tainted_context() {
    for (body, line, expected) in [
        (
            "subprocess.run(['git', 'status', '--', user])",
            3,
            Class::GuardedOrBenignCandidate,
        ),
        (
            "subprocess.run(['git', user])",
            3,
            Class::CorroboratedSinkFlow,
        ),
        (
            "subprocess.Popen(('git', user), shell=False, cwd='/tmp', env={'LANG': 'C'})",
            3,
            Class::CorroboratedSinkFlow,
        ),
        (
            "subprocess.run(['sh', '-c', user])",
            3,
            Class::CorroboratedSinkFlow,
        ),
        (
            "subprocess.run(['/usr/bin/PYTHON3.12', '-c', user])",
            3,
            Class::CorroboratedSinkFlow,
        ),
        (
            "subprocess.run(user, shell=True)",
            3,
            Class::CorroboratedSinkFlow,
        ),
        (
            "subprocess.run(['git', user], cwd=user)",
            3,
            Class::Inconclusive,
        ),
        (
            "subprocess.run(['git', user], env={'PATH': user})",
            3,
            Class::Inconclusive,
        ),
        (
            "args = ['git']\n    args.append(user)\n    subprocess.run(args, shell=True)",
            5,
            Class::CorroboratedSinkFlow,
        ),
        (
            "args = []\n    args.extend(['git', user])\n    subprocess.run(args)",
            5,
            Class::CorroboratedSinkFlow,
        ),
        (
            "args = ['git']\n    args.extend(user)\n    subprocess.run(args, shell=True)",
            5,
            Class::CorroboratedSinkFlow,
        ),
        (
            "args = ['git']\n    if flag: args[0] = user\n    subprocess.run(args)",
            5,
            Class::Inconclusive,
        ),
    ] {
        let code = format!("import subprocess\ndef run(user, flag):\n    {body}\n");
        let result = source_case(&[("entry.py", &code)], line, 78);
        assert!(
            matches!(result, Outcome::Evaluated { classification, .. } if classification == expected),
            "{body}: {result:?}"
        );
    }
}

#[test]
fn js_launcher_requires_dominating_protocol_allowlist_of_the_same_input() {
    for (body, expected) in [
        (
            "const p = new URL(input); if (!(p.protocol === 'http:' || p.protocol === 'https:')) throw Error(); open(input);",
            Class::CorroboratedSinkFlow,
        ),
        (
            "const p = new URL(input); if (p.protocol !== 'https:' && p.protocol !== 'http:') return; open(input);",
            Class::CorroboratedSinkFlow,
        ),
        (
            "const p = new URL(input); if (['http:', 'https:'].includes(p.protocol)) { open(input); }",
            Class::CorroboratedSinkFlow,
        ),
        (
            "const p = new URL(input); const safe = new Set(['http:', 'https:']); if (!safe.has(p.protocol)) throw Error(); open(input);",
            Class::CorroboratedSinkFlow,
        ),
        (
            "const p = new URL(input); const safe = new Set(['https:']); safe.add(other); if (!safe.has(p.protocol)) return; open(input);",
            Class::CorroboratedSinkFlow,
        ),
        ("open(input);", Class::CorroboratedSinkFlow),
        (
            "const p = new URL(other); if (p.protocol !== 'https:') return; open(input);",
            Class::CorroboratedSinkFlow,
        ),
        (
            "const p = new URL(input); if (p.protocol !== 'https:') return; input = other; open(input);",
            Class::CorroboratedSinkFlow,
        ),
        (
            "const p = new URL(input); if (p.protocol !== 'https:') log(p); open(input);",
            Class::CorroboratedSinkFlow,
        ),
        (
            "const p = new URL(input); if (p.protocol !== 'https:' && p.protocol !== 'file:') return; open(input);",
            Class::CorroboratedSinkFlow,
        ),
    ] {
        let code = format!("import open from 'open';\nfunction run(input, other) {{ {body} }}");
        let result = source_case(&[("entry.js", &code)], 2, 78);
        assert!(
            matches!(result, Outcome::Evaluated { classification, .. } if classification == expected),
            "{body}: {result:?}"
        );
    }
}

#[test]
fn js_dynamic_import_inventory_follows_reachable_functions_and_module_initialization() {
    for (prefix, invoke, expected) in [
        ("function unused(name) { import(name); }", "", None),
        ("const unused = name => require(name);", "", None),
        (
            "function used(name) { require(name); }",
            "used(input);",
            Some(IncompleteReason::DynamicImportUnresolved),
        ),
        (
            "function second(name) { import(name); }\nconst first = name => second(name);",
            "first(input);",
            Some(IncompleteReason::DynamicImportUnresolved),
        ),
        (
            "import(dynamicName);",
            "",
            Some(IncompleteReason::DynamicImportUnresolved),
        ),
    ] {
        let code = format!(
            "import {{exec}} from 'node:child_process';\n{prefix}\nfunction entry(input) {{ {invoke} exec(input); }}"
        );
        let result = source_case(&[("entry.ts", &code)], code.lines().count() as u32, 78);
        match expected {
            Some(reason) => assert_eq!(result, Outcome::Incomplete { reason }),
            None => assert!(
                matches!(
                    result,
                    Outcome::Evaluated {
                        classification: Class::CorroboratedSinkFlow,
                        ..
                    }
                ),
                "{prefix}: {result:?}"
            ),
        }
    }
}

#[test]
fn js_promisify_aliases_use_builtin_provenance_across_modules() {
    for helper in [
        "import {exec} from 'node:child_process'; import {promisify as wrap} from 'util'; export const launch = wrap(exec);",
        "import * as cp from 'node:child_process'; import * as util from 'node:util'; export const launch = util.promisify(cp.exec);",
    ] {
        let result = source_case(
            &[
                (
                    "entry.ts",
                    "import {launch} from './helper.js';\nlaunch(input);",
                ),
                ("helper.ts", helper),
            ],
            2,
            78,
        );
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
    let code = "import {exec} from 'node:child_process';\nfunction f(promisify, value) { const launch = promisify(exec); launch(value); }";
    assert!(matches!(
        source_case(&[("entry.js", code)], 2, 78),
        Outcome::Evaluated {
            classification: Class::Inconclusive,
            ..
        }
    ));
}

#[test]
fn js_private_readonly_roots_require_normalization_and_no_mutation() {
    for (modifier, mutation, separator, expected) in [
        (
            "private readonly",
            "",
            "path.sep",
            Class::GuardedOrBenignCandidate,
        ),
        ("private", "", "path.sep", Class::CorroboratedSinkFlow),
        (
            "private readonly",
            "this.roots.push('/other');",
            "path.sep",
            Class::CorroboratedSinkFlow,
        ),
        ("private readonly", "", "''", Class::CorroboratedSinkFlow),
    ] {
        let code = format!(
            "import path from 'node:path';\nimport fs from 'node:fs';\nclass Service {{\n{modifier} roots = ['/trusted'];\nprivate normalize(input: string) {{\nconst resolved = path.resolve(input);\nif (!this.roots.some(base => resolved === base || resolved.startsWith(base + {separator}))) throw Error();\nreturn resolved;\n}}\nmutate() {{ {mutation} }}\nserve(input: string) {{ fs.readFile(this.normalize(input)); }}\n}}"
        );
        let result = source_case(&[("entry.ts", &code)], 11, 22);
        assert!(
            matches!(result, Outcome::Evaluated { classification, .. } if classification == expected),
            "{code}: {result:?}"
        );
    }
}

#[test]
fn js_private_module_roots_guard_realpath_with_no_list_mutation() {
    for (declaration, mutation, expected) in [
        ("const SAFE", "", Class::GuardedOrBenignCandidate),
        ("export const SAFE", "", Class::CorroboratedSinkFlow),
        (
            "const SAFE",
            "SAFE.push('/foreign');",
            Class::CorroboratedSinkFlow,
        ),
    ] {
        let code = format!(
            "import path from 'node:path';\nimport fs from 'node:fs';\n{declaration} = ['/trusted'];\n{mutation}\nfunction run(input) {{\nconst resolved = fs.realpathSync(input);\nif (!SAFE.some(base => resolved === base || resolved.startsWith(base + path.sep))) throw Error();\nfs.readFileSync(resolved);\n}}"
        );
        let result = source_case(&[("entry.ts", &code)], 8, 22);
        assert!(
            matches!(result, Outcome::Evaluated { classification, .. } if classification == expected),
            "{code}: {result:?}"
        );
    }
}

#[test]
fn js_method_evidence_stays_inconclusive_on_dispatch_ambiguity() {
    for (callee, override_code) in [
        (
            "this.send",
            "class Other extends Local { send(value) { return replacement(value); } }",
        ),
        (
            "this.send",
            "const target = new Local(); target.send = replacement;",
        ),
        ("this[name]", ""),
    ] {
        let code = format!(
            "import {{execFile}} from 'node:child_process';\nclass Local {{\nsend(input) {{ return execFile('git', [input]); }}\nforward(input, name) {{ return {callee}(input); }}\n}}\n{override_code}"
        );
        let result = source_case(&[("entry.js", &code)], 4, 78);
        if callee == "this[name]" {
            assert_eq!(
                result,
                Outcome::Incomplete {
                    reason: IncompleteReason::DynamicImportUnresolved
                }
            );
        } else {
            assert!(
                matches!(
                    result,
                    Outcome::Evaluated {
                        classification: Class::Inconclusive,
                        ..
                    }
                ),
                "{code}: {result:?}"
            );
        }
    }
}

#[test]
fn js_root_list_relative_predicate_requires_parent_and_absolute_rejection() {
    for (absolute_check, expected) in [
        (" && !path.isAbsolute(rel)", Class::GuardedOrBenignCandidate),
        ("", Class::CorroboratedSinkFlow),
    ] {
        let code = format!(
            "import path from 'node:path';\nimport fs from 'node:fs';\nconst roots = ['/trusted'];\nfunction run(input) {{\nconst resolved = path.resolve(input);\nif (!roots.some(base => {{ const rel = path.relative(base, resolved); return rel !== '..' && !rel.startsWith('..' + path.sep){absolute_check}; }})) throw Error();\nfs.readFileSync(resolved);\n}}"
        );
        let result = source_case(&[("entry.ts", &code)], 7, 22);
        assert!(
            matches!(result, Outcome::Evaluated { classification, .. } if classification == expected),
            "{code}: {result:?}"
        );
    }
}

#[test]
fn python_method_receivers_and_raising_path_guards() {
    for (setup, body, expected) in [
        (
            "",
            "        return self.relay(name)",
            Class::CorroboratedSinkFlow,
        ),
        (
            "ROOT = Path('/srv/data').resolve()\n",
            "        self.check(name)\n        try:\n            with open(name) as stream:\n                return stream.read()\n        except OSError:\n            return None",
            Class::GuardedOrBenignCandidate,
        ),
        (
            "ROOT = Path('/srv/data').resolve()\n",
            "        self.check(name)\n        name = replacement\n        return open(name)",
            Class::Inconclusive,
        ),
    ] {
        let code = format!(
            "from pathlib import Path\n{setup}class Reader:\n    def check(self, name):\n        Path(name).resolve().relative_to(ROOT)\n    def relay(self, name):\n        return self.read(name)\n    def read(self, name):\n        return open(name)\n    def public(self, name, replacement):\n{body}\n"
        );
        let line = code
            .lines()
            .enumerate()
            .find(|(_, line)| {
                line.contains("return self.relay")
                    || line.contains("with open(name)")
                    || line.starts_with("        return open(name)")
                        && code.contains("name = replacement")
            })
            .map(|(line, _)| line as u32 + 1)
            .unwrap();
        let line = if body.contains("name = replacement") {
            code.lines().count() as u32
        } else {
            line
        };
        let result = source_case(&[("entry.py", &code)], line, 22);
        assert!(
            matches!(result, Outcome::Evaluated { classification, .. } if classification == expected),
            "{body}: {result:?}"
        );
    }
}

#[test]
fn python_path_prefix_guard_requires_a_separator_and_stable_inputs() {
    for (suffix, intervening, expected) in [
        (
            " + os.sep",
            "    log = 'validated'\n",
            Class::GuardedOrBenignCandidate,
        ),
        ("", "", Class::CorroboratedSinkFlow),
        (" + os.sep", "    checked = other\n", Class::Inconclusive),
    ] {
        let code = format!(
            "import os\nROOT = '/srv/data'\ndef read(name, other):\n    checked = os.path.realpath(name)\n    if not (checked == ROOT or checked.startswith(ROOT{suffix})):\n        raise ValueError()\n{intervening}    return open(checked)\n"
        );
        let result = source_case(&[("entry.py", &code)], code.lines().count() as u32, 22);
        assert!(
            matches!(result, Outcome::Evaluated { classification, .. } if classification == expected),
            "{code}: {result:?}"
        );
    }
    let conditional = "import os\nROOT = '/srv/data'\ndef read(name, enabled):\n    checked = os.path.realpath(name)\n    if not checked.startswith(ROOT + os.sep) and enabled:\n        raise ValueError()\n    return open(checked)\n";
    assert!(matches!(
        source_case(&[("entry.py", conditional)], 7, 22),
        Outcome::Evaluated {
            classification: Class::CorroboratedSinkFlow,
            ..
        }
    ));
}

#[test]
fn python_private_constructor_root_and_mutation() {
    for (value, update, expected) in [
        (
            "Path('/srv/data').resolve()",
            "",
            Class::GuardedOrBenignCandidate,
        ),
        ("Path(root).resolve()", "", Class::CorroboratedSinkFlow),
        (
            "Path('/srv/data').resolve()",
            "    def reset(self, root):\n        self.root = root\n",
            Class::CorroboratedSinkFlow,
        ),
    ] {
        let code = format!(
            "from pathlib import Path\nclass Reader:\n    def __init__(self, root):\n        self.root = {value}\n{update}    def read(self, name):\n        checked = Path(name).resolve()\n        checked.relative_to(self.root)\n        return open(checked)\n"
        );
        let result = source_case(&[("entry.py", &code)], code.lines().count() as u32, 22);
        assert!(
            matches!(result, Outcome::Evaluated { classification, .. } if classification == expected),
            "{code}: {result:?}"
        );
    }
}

#[test]
fn python_validated_iterables_and_decorated_dispatch() {
    for (body, expected) in [
        (
            "    for item in files:\n        check(item)\n    for item in files:\n        open(item)",
            Class::GuardedOrBenignCandidate,
        ),
        (
            "    for item in [normalize(name) for name in files]:\n        open(item)",
            Class::GuardedOrBenignCandidate,
        ),
        (
            "    for item in other:\n        check(item)\n    for item in files:\n        open(item)",
            Class::CorroboratedSinkFlow,
        ),
    ] {
        let code = format!(
            "from pathlib import Path\nROOT = Path('/srv/data').resolve()\ndef check(path):\n    Path(path).resolve().relative_to(ROOT)\ndef normalize(path):\n    checked = Path(path).resolve()\n    if not checked.is_relative_to(ROOT):\n        raise ValueError()\n    return checked\ndef read(files, other):\n{body}\n"
        );
        let result = source_case(&[("entry.py", &code)], code.lines().count() as u32, 22);
        assert!(
            matches!(result, Outcome::Evaluated { classification, .. } if classification == expected),
            "{body}: {result:?}"
        );
    }
    let code = "class Reader:\n    @classmethod\n    def relay(cls, name):\n        return cls.read(name)\n    @classmethod\n    def read(cls, name):\n        return open(name)\n";
    assert!(matches!(
        source_case(&[("entry.py", code)], 4, 22),
        Outcome::Evaluated {
            classification: Class::CorroboratedSinkFlow,
            ..
        }
    ));
    let dynamic = "class Reader:\n    @registered()\n    def relay(self, name):\n        self.read(name)\n    def read(self, name):\n        import importlib\n        return importlib.import_module(name)\n";
    assert_eq!(
        source_case(&[("entry.py", dynamic)], 4, 22),
        Outcome::Incomplete {
            reason: IncompleteReason::DynamicImportUnresolved
        }
    );
}

#[test]
fn python_one_base_is_resolved_without_dynamic_override() {
    for (base, member, expected) in [
        ("Parent", "", Class::CorroboratedSinkFlow),
        ("Parent, Other", "", Class::Inconclusive),
        (
            "Parent",
            "    def read(self, name): return name\n",
            Class::Inconclusive,
        ),
    ] {
        let code = format!(
            "class Parent:\n    def read(self, name): return open(name)\nclass Other: pass\nclass Child({base}):\n{member}    def relay(self, name):\n        return self.read(name)\n"
        );
        let result = source_case(&[("entry.py", &code)], code.lines().count() as u32, 22);
        assert!(
            matches!(result, Outcome::Evaluated { classification, .. } if classification == expected),
            "{code}: {result:?}"
        );
    }
}

#[test]
fn python_inline_relative_to_validates_the_same_path_and_resolved_root() {
    for (selected, expected) in [
        ("name", Class::GuardedOrBenignCandidate),
        ("other", Class::CorroboratedSinkFlow),
    ] {
        let code = format!(
            "from pathlib import Path\nROOT = Path('/srv/data')\ndef read(name, other):\n    Path({selected}).resolve().relative_to(ROOT.resolve())\n    return open(name)\n"
        );
        let result = source_case(&[("entry.py", &code)], 5, 22);
        assert!(
            matches!(result, Outcome::Evaluated { classification, .. } if classification == expected),
            "{code}: {result:?}"
        );
    }
}

#[test]
fn runtime_imports_check_initialization_even_with_unused_bindings() {
    let entry = "import type Tag from './missing';\nimport {type A, type B} from './missing';\nimport {unused} from './helper';\nimport {exec} from 'node:child_process';\nfunction run(input) { exec(input); }";
    let unused = "export function unused(name) { require(name); }";
    assert!(matches!(
        source_case(&[("entry.ts", entry), ("helper.ts", unused)], 5, 78),
        Outcome::Evaluated {
            classification: Class::CorroboratedSinkFlow,
            ..
        }
    ));
    let initializer = format!("require(process.env.MODULE);\n{unused}");
    assert_eq!(
        source_case(&[("entry.ts", entry), ("helper.ts", &initializer)], 5, 78),
        Outcome::Incomplete {
            reason: IncompleteReason::DynamicImportUnresolved
        }
    );
}

#[test]
fn imported_named_callables_defer_unreachable_siblings() {
    let entry = "import {run as launch} from './helper';\nfunction start(value) { launch(value); }";
    let helper = "import {exec} from 'node:child_process';\nexport function run(value) { exec(value); }\nexport function unused(value) { require(value); }";
    assert!(matches!(
        source_case(&[("entry.js", entry), ("helper.js", helper)], 2, 78),
        Outcome::Evaluated {
            classification: Class::CorroboratedSinkFlow,
            ..
        }
    ));
    let used = helper.replace("exec(value);", "unused(value); exec(value);");
    assert_eq!(
        source_case(&[("entry.js", entry), ("helper.js", &used)], 2, 78),
        Outcome::Incomplete {
            reason: IncompleteReason::DynamicImportUnresolved
        }
    );
}

#[test]
fn js_typescript_path_mapping_stays_under_root() {
    let entry = "import {run} from '@helpers/process';
function start(input) { run(input); }";
    let helper = "import {exec} from 'node:child_process';
export function run(input) { exec(input); }";
    for (mapping, expected) in [("helpers/*", true), ("../helpers/*", false)] {
        let config =
            format!(r#"{{"compilerOptions": {{"paths": {{"@helpers/*": ["{mapping}"]}}}}}}"#);
        let result = source_case(
            &[
                ("entry.ts", entry),
                ("tsconfig.json", &config),
                ("helpers/process.ts", helper),
            ],
            2,
            78,
        );
        assert_eq!(
            matches!(
                result,
                Outcome::Evaluated {
                    classification: Class::CorroboratedSinkFlow,
                    ..
                }
            ),
            expected,
            "{result:?}"
        );
    }
}

#[test]
fn js_launcher_sanitizer_rejects_protocol_and_metacharacters() {
    let entry = "import open from 'open';
import {sanitize} from './policy.js';
function run(input) { open(sanitize(input)); }";
    for (reject, scheme, validate, expected) in [
        ("throw Error()", "http:", true, true),
        ("abort()", "http:", true, true),
        ("return raw", "http:", true, false),
        ("throw Error()", "file:", true, false),
        ("throw Error()", "http:", false, false),
    ] {
        let safe = if validate {
            r#"if (!/^[A-Za-z0-9:/._?=#-]+$/.test(url.href)) throw Error();"#
        } else {
            ""
        };
        let helper = format!(
            "export function sanitize(raw) {{ const abort = () => {{ throw Error(); }}; let url; try {{ url = new URL(raw); }} catch {{ {reject}; }} if (url.protocol !== 'https:' && url.protocol !== '{scheme}') throw Error(); {safe} return url.href; }}"
        );
        let result = source_case(&[("entry.js", entry), ("policy.js", &helper)], 3, 77);
        assert_eq!(
            matches!(
                result,
                Outcome::Evaluated {
                    classification: Class::GuardedOrBenignCandidate,
                    ..
                }
            ),
            expected,
            "{helper}: {result:?}"
        );
    }
}

#[test]
fn python_git_add_requires_leading_option_terminator() {
    for (args, expected) in [
        ("path", Class::CorroboratedSinkFlow),
        ("*paths", Class::CorroboratedSinkFlow),
        ("'--', *paths", Class::GuardedOrBenignCandidate),
        ("path, '--'", Class::CorroboratedSinkFlow),
    ] {
        let code = format!(
            "from git import Repo
def run(path, paths):
    repo = Repo('/tmp/worktree')
    repo.git.add({args})
"
        );
        let result = source_case(&[("entry.py", &code)], 4, 22);
        assert!(
            matches!(result, Outcome::Evaluated { classification, .. } if classification == expected),
            "{args}: {result:?}"
        );
    }
}

#[test]
fn python_argv_evaluation_across_conditional_updates_and_try() {
    for (update, expected) in [
        ("argv.append(value)", Class::GuardedOrBenignCandidate),
        ("argv.extend([value])", Class::GuardedOrBenignCandidate),
        ("argv.clear()", Class::Inconclusive),
        ("mutate(argv)", Class::Inconclusive),
    ] {
        let code = format!(
            "import subprocess
def run(value):
    argv = ['git', 'status', '--']
    if value:
        {update}
    try:
        subprocess.run(argv)
    except OSError:
        raise
"
        );
        let result = source_case(&[("entry.py", &code)], 7, 78);
        assert!(
            matches!(result, Outcome::Evaluated { classification, .. } if classification == expected),
            "{update}: {result:?}"
        );
    }
}

#[test]
fn python_normalizers_keep_incoming_taint_and_reject_optional_bypass() {
    let prefix = "import os
from pathlib import Path
";
    let case = format!(
        "{prefix}def run(p):
    if not os.path.isabs(p):
        p = os.path.abspath(p)
    open(p)
"
    );
    let result = source_case(&[("entry.py", &case)], 6, 22);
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
    for (default, expected) in [("base = os.getcwd()", true), ("return path", false)] {
        let case = format!(
            "{prefix}def checked(path, base=None):
    if base is None:
        {default}
    root = Path(base).resolve(strict=False)
    result = Path(path).resolve(strict=True)
    if not result.is_relative_to(root):
        raise ValueError()
    return result
def run(path):
    path = str(checked(path))
    open(path)
"
        );
        let result = source_case(&[("entry.py", &case)], 13, 22);
        assert_eq!(
            matches!(
                result,
                Outcome::Evaluated {
                    classification: Class::GuardedOrBenignCandidate,
                    ..
                }
            ),
            expected,
            "{case}: {result:?}"
        );
    }
}

#[test]
fn js_ternary_realpath_and_trusted_startup_roots_require_confinement() {
    for (visibility, change, startup, expected) in [
        (
            "",
            "",
            "process.argv.slice(2).map(value => path.resolve(value))",
            true,
        ),
        (
            "",
            "",
            "await Promise.all(process.argv.slice(2).map(async value => path.resolve(value)))",
            true,
        ),
        (
            "export ",
            "",
            "process.argv.slice(2).map(value => path.resolve(value))",
            false,
        ),
        (
            "",
            "roots.push(input);",
            "process.argv.slice(2).map(value => path.resolve(value))",
            false,
        ),
    ] {
        let code = format!("import path from 'node:path';
import {{readFileSync}} from 'node:fs';
{visibility}const roots = {startup};
function run(input) {{
  const resolved = path.isAbsolute(input) ? path.resolve(input) : path.resolve('/work', path.normalize(input));
  {change}
  if (!roots.some(root => resolved === root || resolved.startsWith(root + path.sep))) throw Error();
  readFileSync(resolved);
}}");
        let result = source_case(&[("entry.js", &code)], 8, 22);
        assert_eq!(
            matches!(
                result,
                Outcome::Evaluated {
                    classification: Class::GuardedOrBenignCandidate,
                    ..
                }
            ),
            expected,
            "{result:?}"
        );
    }
}

#[test]
fn js_path_sanitizer_requires_every_catch_to_preserve_confinement() {
    for (catch, expected) in [("throw Error()", true), ("return input", false)] {
        let code = format!(
            "import path from 'node:path';
import {{realpath}} from 'node:fs/promises';
import {{readFileSync}} from 'node:fs';
async function checked(input) {{
  try {{
    const result = await realpath(input);
    const root = '/work';
    if (!(result === root || result.startsWith(root + path.sep))) throw Error();
    return result;
  }} catch {{ {catch}; }}
}}
async function run(input) {{\n  const validated = await checked(input);\n  readFileSync(validated);\n}}"
        );
        let result = source_case(&[("entry.js", &code)], 14, 22);
        assert_eq!(
            matches!(
                result,
                Outcome::Evaluated {
                    classification: Class::GuardedOrBenignCandidate,
                    ..
                }
            ),
            expected,
            "{result:?}"
        );
    }
}

#[test]
fn js_boolean_validator_normalizes_only_a_proven_path_and_rejects_catch() {
    let entry = "import path from 'node:path';
import {readFileSync} from 'node:fs';
import {allowed} from './policy.js';
function run(input) {
  const resolved = path.resolve(input);
  if (!allowed(resolved)) throw Error();
  readFileSync(resolved);
}";
    for (catch, expected) in [("false", true), ("true", false)] {
        let helper = format!(
            "import path from 'node:path';
const roots = ['/work'];
export function allowed(input) {{
  if (!path.isAbsolute(input)) return false;
  let normalized;
  try {{ normalized = path.resolve(path.normalize(input)); }} catch {{ return {catch}; }}
  return roots.some(root => normalized === root || normalized.startsWith(root + path.sep));
}}"
        );
        let result = source_case(&[("entry.js", entry), ("policy.js", &helper)], 7, 22);
        assert_eq!(
            matches!(
                result,
                Outcome::Evaluated {
                    classification: Class::GuardedOrBenignCandidate,
                    ..
                }
            ),
            expected,
            "{result:?}"
        );
    }
}

#[test]
fn python_private_path_sink_checks_every_local_caller() {
    for (extra, expected) in [
        ("", true),
        (
            "        self._read(raw)
",
            false,
        ),
        (
            "        callback = self._read
",
            false,
        ),
    ] {
        let code = format!(
            "from pathlib import Path
def validate(raw):
    path = Path(raw).resolve(strict=False)
    root = Path('/work').resolve()
    if not path.is_relative_to(root):
        raise ValueError()
    return path
class Reader:
    def _read(self, path):
        open(path)
    def read(self, raw):
        self._read(validate(raw))
{extra}"
        );
        let result = source_case(&[("entry.py", &code)], 10, 22);
        assert_eq!(
            matches!(
                result,
                Outcome::Evaluated {
                    classification: Class::GuardedOrBenignCandidate,
                    ..
                }
            ),
            expected,
            "{result:?}"
        );
    }
}

#[test]
fn strict_node_process_options_require_literal_context_and_known_keys() {
    for (options, expected) in [
        (
            "{env: {LANG: 'C'}, cwd: '/tmp', shell: false}",
            Class::GuardedOrBenignCandidate,
        ),
        ("{env: value}", Class::Inconclusive),
        ("{env: {PATH: value}}", Class::Inconclusive),
        ("{env: {LANG: 1}}", Class::Inconclusive),
        ("{cwd: value}", Class::Inconclusive),
        ("{unknown: false}", Class::Inconclusive),
    ] {
        for (import, launch) in [
            (
                "import {spawn as launch} from 'node:child_process';",
                "launch",
            ),
            ("import launch from 'cross-spawn';", "launch"),
        ] {
            let code = format!(
                "{import}\nfunction run(value) {{ {launch}('git', ['status', '--', value], {options}); }}"
            );
            let result = source_case(&[("entry.ts", &code)], 2, 78);
            assert!(
                matches!(
                    result,
                    Outcome::Evaluated { classification, .. } if classification == expected
                ),
                "{code}: {result:?}"
            );
        }
    }
}

#[test]
fn process_apis_never_guard_runtime_shell_commands_or_interpreter_argv() {
    for (js, expected) in [
        (
            "import {spawn} from 'node:child_process';\nfunction run(input) { switch (input) { case 'status': return spawn(input, [], {shell: true}); default: throw Error(); } }",
            Class::CorroboratedSinkFlow,
        ),
        (
            "import {spawn} from 'node:child_process';\nfunction run(cmd, arg) { switch (cmd) { case 'status': break; default: throw Error(); } return spawn(cmd, [arg], {shell: true}); }",
            Class::CorroboratedSinkFlow,
        ),
        (
            "import {execFileSync} from 'node:child_process';\nfunction run(cmd, arg) { switch (cmd) { case 'status': break; default: throw Error(); } return execFileSync(cmd, ['--flag'], {shell: true, cwd: arg}); }",
            Class::Inconclusive,
        ),
        (
            "import {execFileSync} from 'node:child_process';\nfunction run(cmd, arg) { switch (cmd) { case 'status': break; default: throw Error(); } return execFileSync(cmd, ['--flag'], {shell: true, env: {PATH: arg}}); }",
            Class::Inconclusive,
        ),
        (
            "import {execFileSync} from 'node:child_process';\nfunction run(cmd) { switch (cmd) { case 'status; id': break; default: throw Error(); } return execFileSync(cmd, ['--flag'], {shell: true}); }",
            Class::CorroboratedSinkFlow,
        ),
    ] {
        let result = source_case(&[("entry.ts", js)], 2, 78);
        assert!(
            matches!(
                result,
                Outcome::Evaluated { classification, .. } if classification == expected
            ),
            "{js}: {result:?}"
        );
    }
    for (command, expected) in [
        ("value, shell=True", Class::CorroboratedSinkFlow),
        ("value", Class::CorroboratedSinkFlow),
        ("['sh', '-c', value]", Class::CorroboratedSinkFlow),
        ("['git', value], shell=True", Class::CorroboratedSinkFlow),
        (
            "'git status', shell=True, env={'PATH': value}",
            Class::Inconclusive,
        ),
        ("'git status', shell=True, cwd=value", Class::Inconclusive),
        ("'git status', shell=True, input=value", Class::Inconclusive),
    ] {
        let code = format!("import subprocess\ndef run(value):\n    subprocess.run({command})\n");
        let result = source_case(&[("entry.py", &code)], 3, 78);
        assert!(
            matches!(
                result,
                Outcome::Evaluated { classification, .. } if classification == expected
            ),
            "{code}: {result:?}"
        );
    }
}

#[test]
fn executable_allowlist_accepts_only_bare_known_names() {
    use super::super::sink_catalog::non_shell_binary;
    for name in [
        "nodejs",
        "pythonw",
        "pythonw3.12",
        "pypy3",
        "mawk",
        "nawk",
        "rbash",
        "mksh",
        "pdksh",
        "doas",
        "pkexec",
        "bunx",
        "pnpx",
        "foo.vbs",
        "foo.cjs",
        "foo.com",
        "missing-binary",
        "/usr/bin/git",
        "bin\\git",
        "xcrun",
        "swift",
    ] {
        assert!(!non_shell_binary(name), "{name}");
    }
    for name in ["git", "GIT.EXE", "go", "adb", "kubectl", "helm"] {
        assert!(non_shell_binary(name), "{name}");
    }
    let swift_js = "import {execFile} from 'node:child_process';\nfunction run(value) { execFile('swift', [value]); }";
    let result = source_case(&[("entry.ts", swift_js)], 2, 78);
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

#[test]
fn launchers_validate_literal_urls_and_execa_checks_argv_and_options() {
    for (import, call, expected) in [
        (
            "import launch from 'open';",
            "launch('https://example.com/path')",
            Class::GuardedOrBenignCandidate,
        ),
        (
            "import launch from 'open';",
            "launch('file:///tmp/example')",
            Class::CorroboratedSinkFlow,
        ),
        (
            "import launch from 'open';",
            "launch('https://example.com/?foo=a&bar=b')",
            Class::CorroboratedSinkFlow,
        ),
        (
            "import {openApp as launch} from 'open';",
            "launch('javascript:void(0)')",
            Class::CorroboratedSinkFlow,
        ),
        (
            "import {execa as launch} from 'execa';",
            "launch('git', ['status', '--', value], {shell: false})",
            Class::GuardedOrBenignCandidate,
        ),
        (
            "import {execa as launch} from 'execa';",
            "launch('git', [value], {shell: true})",
            Class::CorroboratedSinkFlow,
        ),
        (
            "import {execa as launch} from 'execa';",
            "launch('git', value)",
            Class::CorroboratedSinkFlow,
        ),
        (
            "import {execa as launch} from 'execa';",
            "launch('git', ['status', '--', value], {cwd: value})",
            Class::Inconclusive,
        ),
        (
            "import {execaCommand as launch} from 'execa';",
            "launch(value)",
            Class::CorroboratedSinkFlow,
        ),
        (
            "import {execaCommand as launch} from 'execa';",
            "launch('git status')",
            Class::GuardedOrBenignCandidate,
        ),
    ] {
        let code = format!("{import}\nfunction run(value) {{ {call}; }}");
        let result = source_case(&[("entry.ts", &code)], 2, 78);
        assert!(
            matches!(
                result,
                Outcome::Evaluated { classification, .. } if classification == expected
            ),
            "{code}: {result:?}"
        );
    }
}

#[test]
fn js_constructors_and_computed_calls_cannot_hide_dynamic_imports() {
    for (class, invoke, incomplete) in [
        (
            "class Service { constructor(name) { require(name); } }",
            "new Service(input);",
            true,
        ),
        (
            "class Service { ['constructor'](name) { import(name); } }",
            "new Service(input);",
            false,
        ),
        (
            "class Service { ['constructor'](name) { import(name); } }",
            "const obj = new Service(); obj[\"constructor\"]();",
            true,
        ),
        (
            "class Service { static constructor(name) { import(name); } }",
            "new Service(input);",
            false,
        ),
        (
            "class Service { static constructor(name) { import(name); } }",
            "Service.constructor(input);",
            true,
        ),
        (
            "class Service { run(name) { import(name); } }",
            "const obj = new Service(); (obj[\"run\"])();",
            true,
        ),
        (
            "class Service { run(name) { import(name); } }",
            "const obj = new Service(); (((obj[\"run\"])))();",
            true,
        ),
        (
            "class Service { run(name) { require(name); } }",
            "new Service()['run'](input);",
            true,
        ),
        (
            "class Service { ['run'](name) { import(name); } }",
            "new Service()['run'](input);",
            true,
        ),
        (
            "class Service { ['run'](name) { import(name); } }",
            "new Service().run(input);",
            true,
        ),
        (
            "const KEY = 'run'; class Service { [KEY](name) { import(name); } safe() {} }",
            "new Service().safe();",
            true,
        ),
        (
            "class Service { run(name) { require(name); } }",
            "new Service()[input]();",
            true,
        ),
        (
            "class Service { run(name) { require(name); } safe() {} }",
            "new Service()['safe']();",
            false,
        ),
        (
            "class Unused { constructor(name) { import(name); } } class Safe { constructor() {} }",
            "new Safe();",
            false,
        ),
        (
            "class Unused { constructor(name) { import(name); } } class Safe { constructor() {} }",
            "new Unused(input);",
            true,
        ),
        (
            "class Base { constructor(name) { import(name); } } class Child extends Base {}",
            "new Child(input);",
            true,
        ),
        (
            "class Unused { constructor(name) { import(name); } }",
            "new Error('ok');",
            false,
        ),
    ] {
        let code = format!(
            "import {{exec}} from 'node:child_process';\n{class}\nfunction run(input) {{ {invoke} exec(input); }}"
        );
        let result = source_case(&[("entry.js", &code)], 3, 78);
        if incomplete {
            assert_eq!(
                result,
                Outcome::Incomplete {
                    reason: IncompleteReason::DynamicImportUnresolved
                },
                "{code}: {result:?}"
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
                "{code}: {result:?}"
            );
        }
    }
    let dynamic_new = "import {exec} from 'node:child_process';\nclass Unused { constructor(name) { import(name); } }\nfunction run(Ctor, input) { new Ctor(input); exec(input); }";
    assert_eq!(
        source_case(&[("entry.js", dynamic_new)], 3, 78),
        Outcome::Incomplete {
            reason: IncompleteReason::DynamicImportUnresolved
        }
    );
}

#[test]
fn js_new_resolves_constructor_bindings_in_lexical_scope() {
    for (declarations, params, body, incomplete) in [
        ("class SafeClass {}", "SafeClass", "new SafeClass();", true),
        (
            "class SafeClass {}",
            "factory",
            "{ const [SafeClass] = [factory]; new SafeClass(); }",
            true,
        ),
        ("", "factory", "new factory();", true),
        ("", "input", "new factory();", true),
        ("", "obj", "new obj.Factory();", true),
        ("", "obj", "new obj['Factory']();", true),
        (
            "",
            "input",
            "new TypeError('invalid'); new WeakMap();",
            false,
        ),
        ("", "TypeError", "new TypeError();", true),
        ("", "input", "new Function();", true),
        ("", "input", "new AsyncFunction();", true),
        ("", "input", "new Proxy();", true),
        ("", "URL", "new URL('https://example.com');", true),
        ("", "input", "new URL('https://example.com');", false),
        ("class SafeClass {}", "input", "new SafeClass();", false),
        (
            "class SafeClass {}",
            "input",
            "{ const SafeClass = input; } new SafeClass();",
            false,
        ),
        (
            "class Base { constructor(name) { import(name); } } const Root = Base;",
            "input",
            "class Child extends Root {} new Child(input);",
            true,
        ),
        (
            "class SafeClass {}",
            "input",
            "const Alias = SafeClass; { const SafeClass = input; new Alias(); }",
            false,
        ),
        (
            "class SafeClass {}",
            "input",
            "let Alias = SafeClass; Alias = input; new Alias();",
            true,
        ),
        (
            "class SafeClass {}",
            "SafeClass",
            "class Inner extends SafeClass {} new Inner();",
            true,
        ),
        (
            "",
            "factory",
            "new factory(); var factory = class {};",
            true,
        ),
        (
            "import { SafeClass as Imported } from './class.js';",
            "input",
            "new Imported();",
            false,
        ),
    ] {
        let code = format!("{declarations}\nfunction run({params}) {{ {body} }}");
        let result = source_case(
            &[
                ("entry.js", &code),
                ("class.js", "export class SafeClass {}"),
            ],
            2,
            78,
        );
        if incomplete {
            assert_eq!(
                result,
                Outcome::Incomplete {
                    reason: IncompleteReason::DynamicImportUnresolved
                },
                "{code}: {result:?}"
            );
        } else {
            assert!(
                matches!(result, Outcome::Evaluated { .. }),
                "{code}: {result:?}"
            );
        }
    }
}

#[test]
fn js_new_requires_a_static_imported_constructor() {
    for (import, barrel, definition, incomplete) in [
        (
            "import { Dyn as Ctor } from './class.js';",
            "",
            "export const Dyn = makeClass();",
            true,
        ),
        (
            "import Ctor from './class.js';",
            "",
            "export default makeClass();",
            true,
        ),
        (
            "import Ctor from './class.js';",
            "",
            "export default class {};",
            false,
        ),
        (
            "import { Public as Ctor } from './barrel.js';",
            "export { Alias as Public } from './class.js';",
            "class Base {} const Local = Base; export { Local as Alias };",
            false,
        ),
        (
            "import { Public as Ctor } from './barrel.js';",
            "import { Alias } from './class.js'; export { Alias as Public };",
            "export const Alias = class {};",
            false,
        ),
        (
            "import { Public as Ctor } from './barrel.js';",
            "export * from './class.js';",
            "export class Public {}",
            false,
        ),
        (
            "import { Public as Ctor } from './barrel.js';",
            "export { Public } from './class.js';",
            "export { Public } from './barrel.js';",
            true,
        ),
        (
            "import { Public as Ctor } from './barrel.js';",
            "export { Public } from './class.js';",
            "export class Public { constructor(name) { import(name); } }",
            true,
        ),
        (
            "import { Ctor } from './class.js';",
            "",
            "export class Ctor {} Ctor = makeClass();",
            true,
        ),
        (
            "import { Ctor } from './class.js';",
            "",
            "export class Other {}",
            true,
        ),
        ("import Ctor from './missing.js';", "", "", true),
        ("import Ctor from 'unknown-package';", "", "", false),
        ("import { URL as Ctor } from 'node:url';", "", "", false),
        (
            "import { URLSearchParams as Ctor } from 'url';",
            "",
            "",
            false,
        ),
        (
            "import { Buffer as Ctor } from 'node:buffer';",
            "",
            "",
            false,
        ),
        ("import { TextDecoder as Ctor } from 'util';", "", "", false),
        (
            "import { EventEmitter as Ctor } from 'events';",
            "",
            "",
            false,
        ),
        ("import Ctor from 'node:events';", "", "", false),
        ("import { parse as Ctor } from 'node:url';", "", "", true),
    ] {
        let code = format!("{import}\nfunction run() {{ new Ctor(); }}");
        let result = source_case(
            &[
                ("entry.js", &code),
                ("barrel.js", barrel),
                ("class.js", definition),
            ],
            2,
            78,
        );
        if incomplete {
            assert_eq!(
                result,
                Outcome::Incomplete {
                    reason: IncompleteReason::DynamicImportUnresolved
                },
                "{import} {barrel} {definition}: {result:?}"
            );
        } else {
            assert!(
                matches!(result, Outcome::Evaluated { .. }),
                "{import} {barrel} {definition}: {result:?}"
            );
        }
    }
}

#[test]
fn js_opaque_constructor_preserves_independent_and_nested_sink_evidence() {
    for (import, alias, expression) in [
        (
            "import { Widget } from 'external-kit';",
            "",
            "new Widget('fixed'); exec(input);",
        ),
        (
            "import Widget from 'external-kit';",
            "",
            "new Widget(exec(input));",
        ),
        (
            "import { Widget } from 'external-kit';",
            "const Ctor = Widget;",
            "new Ctor(); exec(input);",
        ),
        (
            "import Widget from 'external-kit';",
            "",
            "const unused = new Widget(); exec(input);",
        ),
    ] {
        let code = format!(
            "import {{exec}} from 'node:child_process';\n{import}\n{alias}\nfunction run(input) {{ {expression} }}"
        );
        assert!(
            matches!(
                source_case(&[("entry.ts", &code)], 4, 78),
                Outcome::Evaluated {
                    classification: Class::CorroboratedSinkFlow,
                    ..
                }
            ),
            "{code}"
        );
    }
}

#[test]
fn static_external_member_constructors_preserve_handler_sink_evidence() {
    for imports in [
        "import * as Kit from 'external-kit'; const server = new Kit.transports.Widget();",
        "import Kit from 'external-kit'; const server = new Kit.transports.Widget();",
        "const Kit = require('external-kit'); const Widget = Kit.Widget; const server = new Widget();",
    ] {
        let code = format!(
            "import {{exec}} from 'node:child_process';\n{imports}\nserver.handle(input => exec(input));"
        );
        assert!(
            matches!(
                source_case(&[("entry.ts", &code)], 3, 78),
                Outcome::Evaluated {
                    classification: Class::CorroboratedSinkFlow,
                    ..
                }
            ),
            "{code}"
        );
    }
    for construction in [
        "Kit.transports = alternate; new Kit.transports.Widget();",
        "Object.defineProperty(Kit, 'Widget', descriptor); new Kit.Widget();",
        "Reflect.set(Kit.transports, 'Widget', replacement); new Kit.transports.Widget();",
        "new Kit['Widget']();",
        "new Kit.Proxy();",
        r"new Kit.\u0050roxy();",
    ] {
        let code = format!("import Kit from 'external-kit';\n{construction}");
        assert_eq!(
            source_case(&[("entry.ts", &code)], 2, 78),
            Outcome::Incomplete {
                reason: IncompleteReason::DynamicImportUnresolved
            },
            "{code}"
        );
    }
}

#[test]
fn local_class_static_field_writes_preserve_the_constructor_binding() {
    for (write, complete) in [
        ("Service.instance = new Service();", true),
        ("Service = other; new Service();", false),
        ("Service.__proto__ = other; new Service();", false),
        ("Service[key] = other; new Service();", false),
        (
            "Object.setPrototypeOf(Service, other); new Service();",
            false,
        ),
    ] {
        let entry = format!(
            "import {{exec}} from 'node:child_process';\nimport Kit from 'external-kit';\nclass Service {{ constructor() {{ new Kit.transports.Widget(); }} }}\n{write}\nexec(input);"
        );
        let outcome = source_case(&[("entry.ts", &entry)], 5, 78);
        if complete {
            assert!(
                matches!(
                    outcome,
                    Outcome::Evaluated {
                        classification: Class::CorroboratedSinkFlow,
                        ..
                    }
                ),
                "{outcome:?}"
            );
        } else {
            assert_eq!(
                outcome,
                Outcome::Incomplete {
                    reason: IncompleteReason::DynamicImportUnresolved,
                }
            );
        }
    }
}

#[test]
fn subpackage_metadata_cannot_supply_a_guard_or_escape_the_scan_root() {
    for (argument, expected) in [
        ("input", Class::CorroboratedSinkFlow),
        ("'fixed-command'", Class::Inconclusive),
    ] {
        let entry = format!(
            "import {{exec}} from 'node:child_process';\nconst pkg = require('../package.json');\nfunction run(input) {{ observe(pkg); return exec({argument}); }}"
        );
        let outcome = source_case(&[("entry.js", &entry)], 3, 78);
        assert!(
            matches!(outcome, Outcome::Evaluated { classification, .. } if classification == expected),
            "{outcome:?}"
        );
    }
    let entry = "import Client from 'external-kit';\nnew Client();";
    assert_eq!(
        source_case(
            &[
                ("entry.ts", entry),
                ("tsconfig.json", r#"{"extends":"../tsconfig.json"}"#),
            ],
            2,
            78
        ),
        Outcome::Incomplete {
            reason: IncompleteReason::DynamicImportUnresolved,
        }
    );
}

#[test]
fn wrapper_argument_proofs_preserve_argv_and_options_through_two_calls() {
    let entry = "import {execFile} from 'node:child_process';\nfunction run(program, argv, options) { return execFile(program, argv, options); }\nfunction relay(program, argv, options) { return run(program, argv, options); }\nfunction handler(input) { relay('git', ['status', '--', input], {shell: false}); }";
    assert!(matches!(
        source_case(&[("entry.js", entry)], 4, 78),
        Outcome::Evaluated {
            classification: Class::GuardedOrBenignCandidate,
            ..
        }
    ));
    let unsafe_arguments = entry.replace("['status', '--', input]", "[input]");
    assert!(matches!(
        source_case(&[("entry.js", &unsafe_arguments)], 4, 78),
        Outcome::Evaluated {
            classification: Class::CorroboratedSinkFlow,
            ..
        }
    ));
    for (arguments, expected) in [
        (
            "['git', 'status', '--'] + [value]",
            Class::GuardedOrBenignCandidate,
        ),
        ("['git', value]", Class::CorroboratedSinkFlow),
    ] {
        let entry = format!(
            "import subprocess\ndef run(argv):\n    return subprocess.run(argv, shell=False)\ndef relay(argv):\n    return run(argv)\ndef handler(value):\n    return relay({arguments})\n"
        );
        let outcome = source_case(&[("entry.py", &entry)], 7, 78);
        assert!(
            matches!(outcome, Outcome::Evaluated { classification, .. } if classification == expected),
            "{outcome:?}"
        );
    }
}

#[test]
fn python_relative_wildcard_targets_must_have_static_local_exports() {
    let entry = "from package import read\ndef run(path):\n    return read(path)\n";
    let files = [
        ("entry.py", entry),
        ("package/__init__.py", "from .values import *\n"),
        (
            "package/values.py",
            "def read(path):\n    return open(path)\n",
        ),
    ];
    assert!(matches!(
        source_case(&files, 3, 22),
        Outcome::Evaluated {
            classification: Class::CorroboratedSinkFlow,
            ..
        }
    ));
    for module in [
        "tag = True\n__all__ = list(names)\n",
        "import importlib as loader\ntag = loader.import_module(name)\n",
        "from external_package import *\n",
        "import sys\nsys.path.append(location)\ntag = True\n",
    ] {
        let files = [files[0], files[1], ("package/values.py", module)];
        assert_eq!(
            source_case(&files, 3, 22),
            Outcome::Incomplete {
                reason: IncompleteReason::DynamicImportUnresolved
            },
            "{module}"
        );
    }
}

#[test]
fn js_opaque_constructor_blocks_data_control_and_side_effect_proofs() {
    for body in [
        "const value = new Widget(); if (value.ready) exec('fixed');",
        "const settings = {cwd: '/srv'}; new Widget(settings); execFile('git', ['status'], settings);",
        "new Widget(); execFile('git', ['status']);",
        "const value = new Widget(); use(value); execFile('git', ['status']);",
    ] {
        let code = format!(
            "import {{exec, execFile}} from 'node:child_process';\nimport Widget from 'external-kit';\nfunction run() {{ {body} }}"
        );
        let result = source_case(&[("entry.ts", &code)], 3, 78);
        assert!(
            matches!(
                result,
                Outcome::Evaluated {
                    classification: Class::Inconclusive,
                    ..
                }
            ),
            "{code}: {result:?}"
        );
    }
}

#[test]
fn js_opaque_constructor_requires_proven_external_provenance() {
    let entry = "import {Widget} from 'external-kit';\nfunction run() { new Widget(); }";
    let dynamic = "export const Widget = factory();";
    let unresolved = Outcome::Incomplete {
        reason: IncompleteReason::DynamicImportUnresolved,
    };
    for files in [
        vec![("tsconfig.json", "{ broken")],
        vec![("tsconfig.json", r#"{"extends":["settings"]}"#)],
        vec![("package.json", "{ broken")],
        vec![
            (
                "tsconfig.json",
                r#"{"compilerOptions":{"paths":{"external-kit":["local.ts"]}}}"#,
            ),
            ("local.ts", dynamic),
        ],
        vec![
            ("tsconfig.json", r#"{"compilerOptions":{"baseUrl":"src"}}"#),
            ("src/external-kit.ts", dynamic),
        ],
        vec![
            ("package.json", r#"{"workspaces":["packages/*"]}"#),
            (
                "packages/kit/package.json",
                r#"{"name":"external-kit","exports":"./index.ts"}"#,
            ),
            ("packages/kit/index.ts", dynamic),
        ],
        vec![
            (
                "package.json",
                r#"{"name":"external-kit","exports":"./index.ts"}"#,
            ),
            ("index.ts", dynamic),
        ],
        vec![("node_modules/external-kit/index.ts", dynamic)],
        vec![
            (
                "package.json",
                r#"{"dependencies":{"external-kit":"file:./kit"}}"#,
            ),
            ("kit/index.ts", dynamic),
        ],
    ] {
        let mut fixture = vec![("entry.ts", entry)];
        fixture.extend(files);
        assert_eq!(source_case(&fixture, 2, 78), unresolved, "{fixture:?}");
    }
    let package = r#"{"workspaces":["packages/*"]}"#;
    let member = r#"{"name":"external-kit","exports":"./index.ts"}"#;
    assert!(matches!(
        source_case(
            &[
                ("entry.ts", entry),
                ("package.json", package),
                ("packages/kit/package.json", member),
                ("packages/kit/index.ts", "export class Widget {}"),
            ],
            2,
            78
        ),
        Outcome::Evaluated { .. }
    ));
    let import = "import {Widget} from '#kit';\nfunction run() { new Widget(); }";
    assert_eq!(
        source_case(
            &[
                ("entry.ts", import),
                ("package.json", r##"{"imports":{"#kit":"./index.ts"}}"##),
                ("index.ts", dynamic),
            ],
            2,
            78
        ),
        unresolved
    );
}

#[test]
fn js_constructor_and_regular_demand_share_an_import_without_losing_dependencies() {
    let entry = "import {Widget, helper} from './local';\nfunction run(input) { new Widget(); helper(input); }";
    let module = "export class Widget {}\nexport function helper(name) { import(name); }";
    assert_eq!(
        source_case(&[("entry.ts", entry), ("local.ts", module)], 2, 78),
        Outcome::Incomplete {
            reason: IncompleteReason::DynamicImportUnresolved
        }
    );
}

#[test]
fn js_constructor_and_reexport_demands_check_initializers_and_reachable_methods() {
    let entry = "import {Local} from './barrel'; import {exec} from 'node:child_process';\nfunction run(input) { new Local(); exec(input); }";
    let barrel = "export {Local} from './local';";
    for (body, incomplete) in [
        (
            "constructor() {} unused() { new namespace.Factory(); }",
            false,
        ),
        (
            "constructor() { this.helper(); } helper() { new namespace.Factory(); }",
            true,
        ),
    ] {
        let class = format!("export class Local {{ {body} }}");
        let result = source_case(
            &[
                ("entry.ts", entry),
                ("barrel.ts", barrel),
                ("local.ts", &class),
            ],
            2,
            78,
        );
        if incomplete {
            assert_eq!(
                result,
                Outcome::Incomplete {
                    reason: IncompleteReason::DynamicImportUnresolved
                }
            );
        } else {
            assert!(matches!(
                result,
                Outcome::Evaluated {
                    classification: Class::CorroboratedSinkFlow,
                    ..
                }
            ));
        }
    }
    let unused = "import {Local} from './barrel'; import {exec} from 'node:child_process';\nfunction run(input: Local) { exec(input); }";
    let class = "export class Local { constructor() { new namespace.Factory(); } }";
    assert!(matches!(
        source_case(
            &[
                ("entry.ts", unused),
                ("barrel.ts", barrel),
                ("local.ts", class)
            ],
            2,
            78
        ),
        Outcome::Evaluated {
            classification: Class::CorroboratedSinkFlow,
            ..
        }
    ));
    let initializer = format!("new namespace.Factory(); {class}");
    assert_eq!(
        source_case(
            &[
                ("entry.ts", unused),
                ("barrel.ts", barrel),
                ("local.ts", &initializer)
            ],
            2,
            78
        ),
        Outcome::Incomplete {
            reason: IncompleteReason::DynamicImportUnresolved
        }
    );
}

#[cfg(unix)]
#[test]
fn js_opaque_constructor_cannot_bypass_symlinked_package_code() {
    let root = tempfile::tempdir().unwrap();
    let entry = "import Widget from 'external-kit'; new Widget();";
    std::fs::write(root.path().join("entry.ts"), entry).unwrap();
    std::fs::create_dir(root.path().join("node_modules")).unwrap();
    std::fs::create_dir(root.path().join("local")).unwrap();
    std::fs::write(
        root.path().join("local/index.ts"),
        "export default factory();",
    )
    .unwrap();
    std::os::unix::fs::symlink("../local", root.path().join("node_modules/external-kit")).unwrap();
    assert_eq!(
        outcome(root.path(), "entry.ts", test_limits()),
        Outcome::Incomplete {
            reason: IncompleteReason::DynamicImportUnresolved
        }
    );
}

#[test]
fn python_package_child_reexport_preserves_static_and_dynamic_resolution() {
    let entry =
        "from package import child\ndef run(path):\n    return open(path) if child else None\n";
    let child = "tag = 'local module'\n";
    for (initializer, incomplete) in [
        ("from . import child as child\n", false),
        ("from . import child\n", false),
        ("if enabled:\n    from . import child\n", true),
        ("from .other import child\n", true),
        ("from . import child\nchild = other\n", true),
        (
            "def __getattr__(name): return other\nfrom . import child\n",
            true,
        ),
        ("from . import child\nfrom .other import *\n", true),
        (
            "from . import child\nimport sys\nsys.path.append('/somewhere')\n",
            true,
        ),
        (
            "from . import child\nimport importlib\nimportlib.import_module(name)\n",
            true,
        ),
    ] {
        let result = source_case(
            &[
                ("entry.py", entry),
                ("package/__init__.py", initializer),
                ("package/child.py", child),
            ],
            3,
            22,
        );
        if incomplete {
            assert_eq!(
                result,
                Outcome::Incomplete {
                    reason: IncompleteReason::DynamicImportUnresolved
                },
                "{initializer}"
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
                "{initializer}: {result:?}"
            );
        }
    }
    let dynamic_child = "import importlib\nimportlib.import_module(name)\n";
    assert_eq!(
        source_case(
            &[
                ("entry.py", entry),
                ("package/__init__.py", "from . import child\n"),
                ("package/child.py", dynamic_child),
            ],
            3,
            22
        ),
        Outcome::Incomplete {
            reason: IncompleteReason::DynamicImportUnresolved
        }
    );
    let modifies_imports = "import sys as runtime\ndef run(path):\n    runtime.modules['child'] = replacement\n    return open(path)\n";
    assert_eq!(
        source_case(&[("entry.py", modifies_imports)], 4, 22),
        Outcome::Incomplete {
            reason: IncompleteReason::DynamicImportUnresolved
        }
    );
}

#[test]
fn git_add_requires_option_termination_even_for_a_checked_path() {
    let prefix = "from pathlib import Path\nfrom git import Repo\ndef run(value):\n    repo = Repo('/tmp/project')\n    path = Path(value).resolve()\n    if not path.is_relative_to(Path('/tmp/project').resolve()):\n        raise ValueError()\n";
    for (args, expected) in [
        ("path", Class::CorroboratedSinkFlow),
        ("'--', *value", Class::GuardedOrBenignCandidate),
    ] {
        let code = format!("{prefix}    repo.git.add({args})\n");
        let result = source_case(&[("entry.py", &code)], 8, 22);
        assert!(
            matches!(
                result,
                Outcome::Evaluated { classification, .. } if classification == expected
            ),
            "{result:?}"
        );
    }
}

#[test]
fn python_constructor_root_is_invalidated_by_module_and_loop_writes() {
    for (mutation, expected) in [
        ("", Class::GuardedOrBenignCandidate),
        (
            "item = Reader()\nitem.root = Path('/untrusted')\n",
            Class::CorroboratedSinkFlow,
        ),
        (
            "item = Reader()\nbuiltins.setattr(item, 'root', Path('/untrusted'))\n",
            Class::CorroboratedSinkFlow,
        ),
        (
            "    def mutate(self, values):\n        for self.root in values:\n            pass\n",
            Class::CorroboratedSinkFlow,
        ),
    ] {
        let code = format!(
            "import builtins\nfrom pathlib import Path\nclass Reader:\n    def __init__(self):\n        self.root = Path('/work')\n    def read(self, value):\n        path = Path(value).resolve()\n        if not path.is_relative_to(self.root.resolve()):\n            raise ValueError()\n        open(path)\n{mutation}"
        );
        let result = source_case(&[("entry.py", &code)], 10, 22);
        assert!(
            matches!(
                result,
                Outcome::Evaluated { classification, .. } if classification == expected
            ),
            "{code}: {result:?}"
        );
    }
}

#[test]
fn process_constant_arguments_do_not_override_option_checks() {
    for (command, expected) in [
        ("exec('git status')", Class::GuardedOrBenignCandidate),
        (
            "exec('git status', {cwd: '/tmp'})",
            Class::GuardedOrBenignCandidate,
        ),
        ("exec('git status', {cwd: input})", Class::Inconclusive),
        (
            "exec('git status', {unsupported: true})",
            Class::Inconclusive,
        ),
        (
            "exec('git status', {env: {PATH: input}})",
            Class::Inconclusive,
        ),
        (
            "execFile('local-report', ['status'], {shell: false})",
            Class::GuardedOrBenignCandidate,
        ),
        (
            "execFile('local-report', [input], {shell: false})",
            Class::CorroboratedSinkFlow,
        ),
        (
            "execFile('local-report', ['status'], {cwd: input})",
            Class::Inconclusive,
        ),
        (
            "execFile('local-report', ['status'], {unsupported: true})",
            Class::Inconclusive,
        ),
        (
            "const args = ['status']; args.push(input); execFile('local-report', args)",
            Class::CorroboratedSinkFlow,
        ),
        (
            "const program = 'local-report'; execFile(program, ['status'])",
            Class::GuardedOrBenignCandidate,
        ),
    ] {
        let code = format!(
            "import {{exec, execFile}} from 'node:child_process';\nfunction run(input) {{ {command}; }}"
        );
        let outcome = source_case(&[("entry.js", &code)], 2, 78);
        assert!(
            matches!(
                outcome,
                Outcome::Evaluated { classification, .. } if classification == expected
            ),
            "{code}: {outcome:?}"
        );
    }

    for (command, expected) in [
        (
            "subprocess.run('git status', shell=True)",
            Class::GuardedOrBenignCandidate,
        ),
        (
            "subprocess.run(['local-report', 'status'], env={'LANG': 'C'}, cwd='/tmp')",
            Class::GuardedOrBenignCandidate,
        ),
        (
            "subprocess.run(['local-report', value], cwd='/tmp')",
            Class::CorroboratedSinkFlow,
        ),
        (
            "subprocess.run(['git', 'status'], input=value)",
            Class::Inconclusive,
        ),
        (
            "subprocess.run(['git', 'status', '--', value], input=value)",
            Class::Inconclusive,
        ),
        (
            "subprocess.run(['git', 'status', '--', value], env=value)",
            Class::Inconclusive,
        ),
        (
            "subprocess.run(['git', 'status', '--', value], cwd=value)",
            Class::Inconclusive,
        ),
        (
            "subprocess.run('git status', shell=True, cwd=value)",
            Class::Inconclusive,
        ),
        (
            "subprocess.run('git status', shell=True, env={'PATH': value})",
            Class::Inconclusive,
        ),
        (
            "subprocess.run('git status', shell=True, unsupported=True)",
            Class::Inconclusive,
        ),
        ("os.system('git status')", Class::GuardedOrBenignCandidate),
        ("os.system(value)", Class::CorroboratedSinkFlow),
    ] {
        let code = format!("import os\nimport subprocess\ndef run(value):\n    {command}\n");
        let outcome = source_case(&[("entry.py", &code)], 4, 78);
        assert!(
            matches!(
                outcome,
                Outcome::Evaluated { classification, .. } if classification == expected
            ),
            "{code}: {outcome:?}"
        );
    }
}

#[test]
fn commands_validated_at_runtime_still_do_not_have_constant_operands() {
    for (source, expected) in [
        (
            "import {exec} from 'node:child_process';\nfunction run(input) { if (!['status'].includes(input)) return; exec(input); }",
            Class::GuardedOrBenignCandidate,
        ),
        (
            "import {exec} from 'node:child_process';\nfunction run(input) { if (!['status; id'].includes(input)) return; exec(input); }",
            Class::CorroboratedSinkFlow,
        ),
        (
            "import {exec} from 'node:child_process';\nfunction run(input, arg) { if (!['status'].includes(input)) return; exec(input, {cwd: arg}); }",
            Class::Inconclusive,
        ),
        (
            "import {exec} from 'node:child_process';\nfunction run(input, arg) { if (!['status'].includes(input)) return; exec(input, {env: {PATH: arg}}); }",
            Class::Inconclusive,
        ),
        (
            "import {exec} from 'node:child_process';\nfunction run(input) { if (!['status'].includes(input)) return; exec(input, {unknown: true}); }",
            Class::Inconclusive,
        ),
        (
            "import {execFile} from 'node:child_process';\nfunction run(cmd, arg) { if (!['status'].includes(cmd)) return; execFile(cmd, [arg], {shell: true}); }",
            Class::CorroboratedSinkFlow,
        ),
    ] {
        let outcome = source_case(&[("entry.js", source)], 2, 78);
        assert!(
            matches!(
                outcome,
                Outcome::Evaluated { classification, .. } if classification == expected
            ),
            "{source}: {outcome:?}"
        );
    }
}

#[test]
fn dynamic_import_details_identify_the_triggering_module_and_line() {
    let root = tempfile::tempdir().unwrap();
    for (path, line, source, detail, detail_path, detail_line) in [
        (
            "loader.js",
            3,
            "// fixture\nrequire(value);\nlaunch(value);",
            DetailReason::DynamicLoaderArg,
            "loader.js",
            2,
        ),
        (
            "module.py",
            3,
            "import sys\nsys.path.append(folder)\nlaunch(value)\n",
            DetailReason::PythonImportStateMutation,
            "module.py",
            2,
        ),
        (
            "aliased.py",
            2,
            "from importlib import import_module as load\nload(name)\nlaunch(value)\n",
            DetailReason::DynamicLoaderArg,
            "aliased.py",
            2,
        ),
        (
            "entry.js",
            2,
            "require('./helper.js');\nlaunch(value);",
            DetailReason::DynamicLoaderArg,
            "helper.js",
            2,
        ),
        (
            "construct.js",
            3,
            "// fixture\nnew (factory())();\nlaunch(value);",
            DetailReason::ConstructorUnresolved,
            "construct.js",
            2,
        ),
        (
            "wildcard.py",
            3,
            "# fixture\nfrom fixtures import *\nlaunch(value)\n",
            DetailReason::WildcardOrCycleUnresolved,
            "wildcard.py",
            2,
        ),
        (
            "configured.ts",
            3,
            "// fixture\nimport 'fixture-mapped';\nlaunch(value);",
            DetailReason::ResolverConfigUnresolved,
            "configured.ts",
            2,
        ),
    ] {
        std::fs::write(root.path().join(path), source).unwrap();
        std::fs::write(
            root.path().join("helper.js"),
            "// fixture\nrequire(value);\n",
        )
        .unwrap();
        if path == "configured.ts" {
            std::fs::write(root.path().join("tsconfig.json"), "{").unwrap();
        }
        let report = analyze(root.path(), &[fixture(path, line, 78)], test_limits());
        let evidence = report.by_finding.values().next().unwrap();
        assert_eq!(
            evidence.outcome,
            Outcome::Incomplete {
                reason: IncompleteReason::DynamicImportUnresolved
            },
            "{path}"
        );
        assert_eq!(evidence.detail_reason, Some(detail), "{path}");
        assert_eq!(
            evidence.detail_location,
            Some(DetailLocation {
                path: detail_path.into(),
                line: detail_line
            }),
            "{path}"
        );
    }
}
