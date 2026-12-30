//! Bounded, offline candidate discovery using the bundled Tree-sitter grammars.

use std::collections::HashMap;
use std::io::Read;
use std::ops::ControlFlow;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tree_sitter::{Node, Parser, Tree};

use crate::audit::intake::{RootIgnoredDirs, is_os_metadata_file};
use crate::audit::schema::{
    EngineRun, EvidenceItem, EvidenceKind, Finding, FindingKind, Severity, compute_finding_id,
};
use crate::audit::sink_catalog::{self, Api, Bindings};

pub(in crate::audit) const ENGINE_NAME: &str = "tree-sitter-static";
pub(super) const CALL_SPAN_SOURCE: &str = "scanner-call-span";

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub(super) struct CallSpan {
    pub api: Api,
    pub start_byte: usize,
    pub end_byte: usize,
}

#[derive(Debug, Deserialize, Serialize)]
struct SpanEvidence {
    span: CallSpan,
    #[serde(default)]
    unique_call_on_line: bool,
}

pub(super) fn record_span(finding: &mut Finding, span: CallSpan, unique_call_on_line: bool) {
    finding.evidence.push(EvidenceItem {
        kind: EvidenceKind::StaticHit,
        source: CALL_SPAN_SOURCE.into(),
        detail: serde_json::to_string(&SpanEvidence {
            span,
            unique_call_on_line,
        })
        .expect("call span is serializable"),
        recorded_at: chrono::Utc::now().to_rfc3339(),
    });
}

pub(super) fn call_span(finding: &Finding) -> Option<(CallSpan, bool)> {
    let item = finding
        .evidence
        .iter()
        .find(|item| item.source == CALL_SPAN_SOURCE)?;
    let parsed: SpanEvidence = serde_json::from_str(&item.detail).ok()?;
    Some((parsed.span, parsed.unique_call_on_line))
}

#[derive(Clone, Copy)]
struct Limits {
    files: usize,
    entries: usize,
    depth: usize,
    file_bytes: usize,
    total_bytes: usize,
    candidates: usize,
    time: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            files: 50_000,
            entries: 400_000,
            depth: 24,
            file_bytes: 4 * 1024 * 1024,
            total_bytes: 192 * 1024 * 1024,
            candidates: 25_000,
            time: Duration::from_secs(45),
        }
    }
}

#[derive(Debug)]
enum Failure {
    Budget(&'static str, Option<String>),
    Cancelled,
    File(String),
    Syntax(String),
}

impl Failure {
    fn detail(&self) -> String {
        match self {
            Self::Budget(limit, path) => {
                let location = path.as_deref().unwrap_or_default();
                format!("static scan exceeded {limit}{location}")
            }
            Self::Cancelled => "static scan cancelled".into(),
            Self::File(message) | Self::Syntax(message) => message.clone(),
        }
    }
}

struct Scan<'a> {
    root: &'a Path,
    read_root: Result<crate::remediation::CanonicalReadRoot, String>,
    cancelled: &'a AtomicBool,
    deadline: Instant,
    limits: Limits,
    ignored: RootIgnoredDirs,
    files: usize,
    unparsed_files: Vec<String>,
    entries: usize,
    bytes: usize,
    findings: Vec<Finding>,
    parsers: HashMap<tree_sitter::Language, Parser>,
    candidates: usize,
}

pub(super) fn run(root: &Path, cancelled: &AtomicBool) -> (EngineRun, Vec<Finding>) {
    run_with_limits(root, cancelled, Limits::default())
}

fn run_with_limits(
    root: &Path,
    cancelled: &AtomicBool,
    limits: Limits,
) -> (EngineRun, Vec<Finding>) {
    let start = Instant::now();
    let mut scan = Scan {
        root,
        read_root: crate::remediation::CanonicalReadRoot::open(root),
        cancelled,
        deadline: start + limits.time,
        limits,
        ignored: RootIgnoredDirs::load(root),
        files: 0,
        unparsed_files: Vec::new(),
        entries: 0,
        bytes: 0,
        findings: Vec::new(),
        parsers: HashMap::new(),
        candidates: 0,
    };
    let error = scan
        .directory(root, 0)
        .and_then(|()| {
            scan.read_root
                .as_ref()
                .map_err(|err| file_error(root, err))?
                .verify()
                .map_err(|err| file_error(root, err))
        })
        .and_then(|()| scan.check())
        .err()
        .or_else(|| {
            if scan.files == scan.unparsed_files.len() {
                scan.unparsed_files
                    .first()
                    .map(|path| Failure::Syntax(format!("{path:?}: Tree-sitter parse failed")))
            } else {
                None
            }
        });
    if error.is_some() {
        scan.findings.clear();
    }
    let run = EngineRun {
        unparsed_files: scan.unparsed_files,
        engine: ENGINE_NAME.into(),
        findings_count: scan.findings.len(),
        duration_ms: start.elapsed().as_millis(),
        timed_out: matches!(error, Some(Failure::Budget("wall-clock budget", _))),
        parse_error: error.as_ref().map(|failure| {
            format!(
                "{} [files={}, entries={}, bytes={}, candidates={}]",
                failure.detail(),
                scan.files,
                scan.entries,
                scan.bytes,
                scan.candidates
            )
        }),
    };
    (run, scan.findings)
}

fn file_error(path: &Path, error: impl std::fmt::Display) -> Failure {
    Failure::File(format!("{path:?}: {error}"))
}

impl Scan<'_> {
    fn check(&self) -> Result<(), Failure> {
        if self.cancelled.load(Ordering::Relaxed) {
            return Err(Failure::Cancelled);
        }
        if Instant::now() >= self.deadline {
            return Err(Failure::Budget("wall-clock budget", None));
        }
        Ok(())
    }

    fn directory(&mut self, dir: &Path, depth: usize) -> Result<(), Failure> {
        self.check()?;
        if depth > self.limits.depth {
            return Err(Failure::Budget("directory depth cap", None));
        }
        if dir.canonicalize().ok().as_deref() != Some(dir) || !dir.starts_with(self.root) {
            return Err(file_error(dir, "directory changed or escaped repository"));
        }
        let mut entries = Vec::new();
        for entry in std::fs::read_dir(dir).map_err(|err| file_error(dir, err))? {
            self.check()?;
            self.entries += 1;
            if self.entries > self.limits.entries {
                return Err(Failure::Budget("directory entry cap", None));
            }
            let entry = entry.map_err(|err| file_error(dir, err))?;
            entries.push((entry.file_name(), entry));
        }
        entries.sort_unstable_by(|left, right| left.0.cmp(&right.0));
        for (name, entry) in entries {
            self.check()?;
            let path = entry.path();
            let kind = entry.file_type().map_err(|err| file_error(&path, err))?;
            let language = kind
                .is_file()
                .then(|| sink_catalog::grammar(&path))
                .flatten();
            if !kind.is_dir() && language.is_none() {
                continue;
            }
            let rel = path
                .strip_prefix(self.root)
                .ok()
                .and_then(|rel| rel.to_str())
                .ok_or_else(|| {
                    file_error(&path, "path is not representable within the repository")
                })?;
            #[cfg(windows)]
            let normalized = rel.replace('\\', "/");
            #[cfg(windows)]
            let rel = normalized.as_str();
            if kind.is_dir() {
                if self.ignored.reads_dir(self.root, rel) {
                    self.directory(&path, depth + 1)?;
                }
            } else if let Some(language) = language
                && !is_os_metadata_file(name.to_str().unwrap_or_default())
            {
                self.file(&path, rel, language)?;
            }
        }
        Ok(())
    }

    fn file(
        &mut self,
        path: &Path,
        rel: &str,
        language: tree_sitter::Language,
    ) -> Result<(), Failure> {
        self.files += 1;
        if self.files > self.limits.files {
            return Err(Failure::Budget("source file count cap", None));
        }
        let source = self.read_source(path)?;
        let tree = match self.parse(path, &source, language) {
            Ok(tree) => tree,
            Err(Failure::Syntax(_)) => {
                if self.unparsed_files.len() == 128 {
                    return Err(Failure::Budget("unparsed file count cap", None));
                }
                self.unparsed_files.push(rel.to_owned());
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        let bindings = Bindings::collect(&tree, &source, || self.check())?;
        let mut candidates = Vec::new();
        let mut calls_per_line: HashMap<_, usize> = HashMap::new();
        sink_catalog::walk(&tree, |node| {
            self.check()?;
            if matches!(node.kind(), "call" | "call_expression" | "new_expression") {
                let line = node.start_position().row;
                *calls_per_line.entry(line).or_default() += 1;
                if let Some(api) = bindings.classify(node) {
                    if self.candidates >= self.limits.candidates {
                        return Err(Failure::Budget("candidate count cap", None));
                    }
                    self.candidates += 1;
                    candidates.push((api, node));
                }
            }
            Ok(())
        })?;

        for (api, node) in candidates {
            self.check()?;
            let point = node.start_position();
            self.findings.push(candidate(
                rel,
                &source,
                node,
                api,
                calls_per_line[&point.row] == 1,
            ));
        }
        Ok(())
    }

    fn read_source(&mut self, path: &Path) -> Result<String, Failure> {
        let (file, metadata) = self
            .read_root
            .as_ref()
            .map_err(|err| file_error(self.root, err))?
            .file(path)
            .map_err(|err| file_error(path, err))?;
        let len = metadata.len();
        let available = self.limits.total_bytes - self.bytes;
        if len > self.limits.file_bytes as u64 {
            return Err(Failure::Budget(
                "per-file source byte cap",
                Some(format!(" at {path:?}")),
            ));
        }
        if len > available as u64 {
            return Err(Failure::Budget("total source byte cap", None));
        }
        let mut reader = (&file).take(len + 1);
        let mut source = Vec::with_capacity(len as usize);
        let mut buf = [0; 8192];
        loop {
            self.check()?;
            let read = reader.read(&mut buf).map_err(|err| file_error(path, err))?;
            if read == 0 {
                break;
            }
            source.extend_from_slice(&buf[..read]);
        }
        if source.len() as u64 != len
            || file.metadata().map_err(|err| file_error(path, err))?.len() != len
        {
            return Err(file_error(path, "source changed while reading"));
        }
        self.bytes += source.len();
        String::from_utf8(source).map_err(|err| file_error(path, err.utf8_error()))
    }

    fn parse(
        &mut self,
        path: &Path,
        source: &str,
        language: tree_sitter::Language,
    ) -> Result<Tree, Failure> {
        let parser = match self.parsers.entry(language) {
            std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::hash_map::Entry::Vacant(entry) => {
                let mut parser = Parser::new();
                parser
                    .set_language(entry.key())
                    .map_err(|err| file_error(path, err))?;
                entry.insert(parser)
            }
        };
        let progress = |_: &tree_sitter::ParseState| {
            if self.cancelled.load(Ordering::Relaxed) || Instant::now() >= self.deadline {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        };
        let tree = sink_catalog::parse_source(
            path,
            source,
            parser,
            || !self.cancelled.load(Ordering::Relaxed) && Instant::now() < self.deadline,
            progress,
        );
        self.check()?;
        tree.ok_or_else(|| Failure::Syntax(format!("{path:?}: Tree-sitter parse failed")))
    }
}

fn candidate(rel: &str, source: &str, node: Node<'_>, api: Api, unique: bool) -> Finding {
    let point = node.start_position();
    let line = Some(point.row as u32 + 1);
    let title = if api.cwe() == "CWE-78" {
        "Process launch with dynamic input or shell execution"
    } else {
        "Path-sensitive operation with a dynamic argument"
    };
    let mut finding = Finding::candidate(
        ENGINE_NAME,
        FindingKind::StaticAnalysis,
        Severity::Medium,
        title,
        rel,
        line,
        &source[node.byte_range()],
        api.rule(),
        vec![EvidenceItem {
            kind: EvidenceKind::StaticHit,
            source: ENGINE_NAME.into(),
            detail: api.rule().into(),
            recorded_at: chrono::Utc::now().to_rfc3339(),
        }],
    );
    finding.id = compute_finding_id(
        ENGINE_NAME,
        api.rule(),
        rel,
        line,
        &format!("{}:{}", point.column, finding.snippet),
    );
    finding.cwe = Some(api.cwe().into());
    record_span(
        &mut finding,
        CallSpan {
            api,
            start_byte: node.start_byte(),
            end_byte: node.end_byte(),
        },
        unique,
    );
    finding
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::scanners::{merge_static_candidates, runs_failed, semgrep};

    #[test]
    fn typed_git_receiver_requires_an_import_and_only_index_add_is_path_io() {
        let dir = fixture(&[(
            "sample.py",
            "import git as lib\nfrom git import Repo as Project\ndef paths(a: lib.Repo, b: Project, c: Repo, paths):\n    a.index.add(paths)\n    b.index.add(paths)\n    c.index.add(paths)\n    a.git.status(paths)\n    try:\n        local = lib.Repo('.')\n        local.index.add(paths)\n    except Exception:\n        pass\n",
        )]);
        let (run, hits) = scan(&dir);
        assert!(run.parse_error.is_none());
        assert_eq!(
            hits.iter().map(|hit| hit.line).collect::<Vec<_>>(),
            [Some(4), Some(5), Some(10)]
        );
    }

    fn fixture(cases: &[(&str, &str)]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        for (name, text) in cases {
            let file = dir.path().join(name);
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(file, text).unwrap();
        }
        dir
    }

    fn scan(dir: &tempfile::TempDir) -> (EngineRun, Vec<Finding>) {
        run(&dir.path().canonicalize().unwrap(), &AtomicBool::new(false))
    }

    #[test]
    #[cfg(unix)]
    fn ast_slice_static_read_root_rejects_links_and_replaced_roots() {
        let directory = tempfile::tempdir().unwrap();
        let base = directory.path().canonicalize().unwrap();
        let root = base.join("repo");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(base.join("outside.py"), "open(value)\n").unwrap();
        std::os::unix::fs::symlink(base.join("outside.py"), root.join("link.py")).unwrap();
        let reader = crate::remediation::CanonicalReadRoot::open(&root).unwrap();
        assert!(reader.file(&root.join("link.py")).is_err());
        assert!(reader.file(&base.join("outside.py")).is_err());
        std::fs::rename(&root, base.join("old-repo")).unwrap();
        std::fs::create_dir(&root).unwrap();
        assert!(reader.verify().is_err());
    }

    #[test]
    fn ast_slice_syntax_errors_retain_candidates_in_other_files() {
        let directory = fixture(&[
            ("a-broken.py", "def missing(\n"),
            ("b-valid.py", "def read(path):\n    return open(path)\n"),
        ]);
        let (scan, findings) = run(
            &directory.path().canonicalize().unwrap(),
            &AtomicBool::new(false),
        );
        assert!(scan.parse_error.is_none());
        assert_eq!(scan.unparsed_files, ["a-broken.py"]);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].file, "b-valid.py");
    }

    #[test]
    fn keeps_yarn_plugins_and_skips_yarn_build_artifacts() {
        let source = "import {exec} from 'node:child_process'; exec(input);";
        let directory = fixture(&[
            (".yarn/plugins/custom.js", source),
            (".yarn/cache/pkg.js", source),
            (".yarn/unplugged/pkg.js", source),
            (".yarn/releases/pkg.js", source),
        ]);
        let (run, findings) = scan(&directory);
        assert!(run.parse_error.is_none());
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].file, ".yarn/plugins/custom.js");
    }

    #[test]
    fn typescript_declarations_and_lexical_nuls_have_no_runtime_parse_errors() {
        let directory = fixture(&[
            ("types.d.ts", "unclosed ("),
            (
                "entry.ts",
                "import {exec} from 'node:child_process';\n// comment \0\nconst name = `${label}\0${key}`;\nexec(input);",
            ),
        ]);
        let (run, hits) = scan(&directory);
        assert!(run.parse_error.is_none(), "{:?}", run.parse_error);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].line, Some(4));

        for code in [
            "let \0input = 'sample';",
            "let input = (",
            "const value = '\0';",
        ] {
            let directory = fixture(&[("invalid.ts", code)]);
            let (run, hits) = scan(&directory);
            assert!(run.parse_error.is_some(), "{code:?}");
            assert!(hits.is_empty());
        }
    }

    #[test]
    fn typescript_inline_import_array_types_preserve_runtime_spans() {
        let declaration = "export interface Options { value?: import('./types').Shape[]; }";
        let runtime = "import {exec} from 'node:child_process';\nexec(input);";
        let code = format!("{declaration}\n{runtime}");
        let (run, hits) = scan(&fixture(&[("entry.ts", &code)]));
        assert!(run.parse_error.is_none(), "{:?}", run.parse_error);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].line, Some(3));
        let result = crate::audit::ast_slice::analyze(
            fixture(&[("entry.ts", &code)]).path(),
            &hits,
            Default::default(),
        );
        assert!(matches!(
            result.by_finding[&hits[0].id].outcome,
            crate::audit::ast_slice::Outcome::Evaluated { .. }
        ));
        let invalid = format!("{declaration}\nconst x = ;");
        let (run, hits) = scan(&fixture(&[("invalid.ts", &invalid)]));
        assert!(run.parse_error.is_some());
        assert!(hits.is_empty());
    }

    #[test]
    fn typescript_contextual_method_names_and_generic_import_types_parse() {
        let code = "class Shape { abstract(): string { return 'example'; } }\nconst shape: import('./types').Shape<string> = new Shape();\ninterface Request { run: () => Promise<import('./types').Shape<string>>; }";
        let (run, _) = scan(&fixture(&[("entry.ts", code)]));
        assert!(run.parse_error.is_none(), "{:?}", run.parse_error);
        let broken = "class Shape { abstract(): string { return ( ; } }";
        let (run, hits) = scan(&fixture(&[("entry.ts", broken)]));
        assert!(run.parse_error.is_some());
        assert!(hits.is_empty());
    }

    #[test]
    fn ast_slice_discovers_process_wrappers_with_non_forwarding_statements_and_try() {
        let directory = fixture(&[(
            "entry.ts",
            "import {exec} from 'node:child_process';\nasync function launch(value) { console.log('launch'); try { const {stdout} = await exec(value); return stdout; } catch { throw Error(); } }\nlaunch(input);",
        )]);
        let (run, hits) = scan(&directory);
        assert!(run.parse_error.is_none());
        assert_eq!(
            hits.iter().map(|hit| hit.line).collect::<Vec<_>>(),
            [Some(2), Some(3)]
        );
    }

    #[test]
    fn discovers_file_receivers_and_imported_path_operations() {
        let cases = [
            (
                "entry.py",
                "import os\nimport tarfile\nfrom zipfile import ZipFile\nfrom openpyxl import load_workbook\nfrom PIL import Image\nimport aiofiles\nimport codecs\nimport sqlite3\nfrom pathlib import Path\ndef inspect(path):\n    os.remove(path)\n    archive = tarfile.open('/tmp/bundle.tar')\n    archive.extractall(path=path)\n    with ZipFile('/tmp/bundle.zip') as bundle:\n        bundle.extract('note', path=path)\n    book = load_workbook(path)\n    book.save(path)\n    Image.open(path).save(path)\n    aiofiles.open(path)\n    codecs.open(path)\n    sqlite3.connect(path)\n    Path(path).touch()\n",
                &[11_u32, 13, 15, 16, 17, 18, 19, 20, 21, 22][..],
            ),
            (
                "entry.ts",
                "import fs from 'node:fs';\nimport extra from 'fs-extra';\nimport spawn from 'cross-spawn';\nfs.cp('/tmp/a', path);\nextra.outputFile(path, text);\nspawn(command, []);\n",
                &[4_u32, 5, 6][..],
            ),
            (
                "shadow.py",
                "def inspect(book, image, path):\n    book.save(path)\n    image.open(path)\n",
                &[][..],
            ),
        ];
        for (filename, code, lines) in cases {
            let dir = fixture(&[(filename, code)]);
            let (run, hits) = scan(&dir);
            assert!(!runs_failed(&[run]));
            let mut found: Vec<_> = hits.iter().filter_map(|hit| hit.line).collect();
            found.sort_unstable();
            found.dedup();
            assert_eq!(found, lines, "{filename}");
            let report = crate::audit::ast_slice::analyze(dir.path(), &hits, Default::default());
            for hit in &hits {
                let outcome = &report.by_finding[&hit.id].outcome;
                if hit.line != Some(18) || filename != "entry.py" {
                    assert!(
                        matches!(
                            outcome,
                            crate::audit::ast_slice::Outcome::Evaluated {
                                classification:
                                    crate::audit::ast_slice::Classification::CorroboratedSinkFlow,
                                ..
                            }
                        ),
                        "{filename}: {:?}: {outcome:?}",
                        hit.line
                    );
                }
            }
        }
    }

    #[test]
    fn finds_imported_javascript_and_typescript_sinks() {
        let dir = fixture(&[
            (
                "z.js",
                "const cp = require('child_process');\nconst { spawn: launch } = cp;\nlaunch(executable, []);\nrequire('node:fs').readFile(path);\n",
            ),
            (
                "a.ts",
                "import { exec as execute } from 'node:child_process';\nimport * as f from 'node:fs/promises';\nimport launch from 'open';\nimport {execa as process} from 'execa';\nexecute(command);\nf.rename('base', path);\nlaunch(target);\nprocess(program, argumentsForProgram);\n",
            ),
        ]);
        let (run, hits) = scan(&dir);
        assert!(!runs_failed(&[run]));
        let actual: Vec<_> = hits
            .iter()
            .map(|f| (f.file.as_str(), f.line.unwrap(), f.cwe.as_deref().unwrap()))
            .collect();
        assert_eq!(
            actual,
            [
                ("a.ts", 5, "CWE-78"),
                ("a.ts", 6, "CWE-22"),
                ("a.ts", 7, "CWE-78"),
                ("a.ts", 8, "CWE-78"),
                ("z.js", 3, "CWE-78"),
                ("z.js", 4, "CWE-22"),
            ]
        );
        assert_eq!(
            hits.iter().map(|f| &f.id).collect::<Vec<_>>(),
            scan(&dir).1.iter().map(|f| &f.id).collect::<Vec<_>>()
        );
    }

    #[test]
    fn discovers_promisified_and_local_wrapped_sinks_at_exact_callers() {
        let dir = fixture(&[(
            "entry.ts",
            "\
import {exec} from 'node:child_process';\n\
import {promisify} from 'node:util';\n\
import fs from 'node:fs';\n\
const launch = promisify(exec);\n\
function inner(cmd: string) { return launch(cmd); }\n\
const outer = (cmd: string) => inner(cmd);\n\
outer(input);\n\
outer('status');\n\
function alpha(value: string) { return beta(value); }\n\
function beta(value: string) { return alpha(value); }\n\
alpha(input);\n\
class Local {\n\
  private read(path: string) { return fs.readFile(path); }\n\
  lookup(path: string) { return this.read(path); }\n\
}\n\
function checked(cmd: string) { if (allowed(cmd)) return launch(cmd); }\n\
checked(input);\n",
        )]);
        let (run, hits) = scan(&dir);
        assert!(run.parse_error.is_none(), "{run:?}");
        assert_eq!(
            hits.iter().map(|hit| hit.line.unwrap()).collect::<Vec<_>>(),
            [5, 6, 7, 13, 14, 16]
        );
        let outer = hits.iter().find(|hit| hit.line == Some(7)).unwrap();
        let span = call_span(outer).unwrap().0;
        let source = std::fs::read_to_string(dir.path().join("entry.ts")).unwrap();
        assert_eq!(&source[span.start_byte..span.end_byte], "outer(input)");
        let report = crate::audit::ast_slice::analyze(dir.path(), &hits, Default::default());
        for hit in hits
            .iter()
            .filter(|hit| matches!(hit.line, Some(5 | 7 | 14)))
        {
            let result = &report.by_finding[&hit.id].outcome;
            assert!(
                matches!(
                    result,
                    crate::audit::ast_slice::Outcome::Evaluated {
                        classification:
                            crate::audit::ast_slice::Classification::CorroboratedSinkFlow,
                        ..
                    }
                ),
                "{hit:?}: {result:?}"
            );
        }
    }

    #[test]
    fn finds_python_execution_filesystem_and_git_sinks() {
        let dir = fixture(&[(
            "app.py",
            r#"import subprocess as sp
import os
from asyncio import create_subprocess_shell as launch
from pathlib import Path as LocalPath
from git import Repo as R
import git
import shutil as copies
import tarfile
from zipfile import ZipFile
sp.run(["git", "status"], shell=True)
sp.run(args=["git", name])
sp.run(["git", "status"], shell=use_shell)
os.system(command)
os.spawnv(mode, executable, ["task"])
launch(command)
open(file=path)
p = LocalPath(path)
p.read_text()
(LocalPath("base") / path).read_bytes()
git.Repo(path)
R.init(path)
r = R(".")
r.index.add([path])
r.git.add(path)
R.clone_from(url, path)
copies.copy("source", path)
tarfile.open(path)
ZipFile(path)
r.git.add("--", *paths)
r.git.add("--", "docs")
"#,
        )]);
        let (run, hits) = scan(&dir);
        assert!(!runs_failed(&[run]));
        let lines: Vec<_> = hits.iter().map(|f| f.line.unwrap()).collect();
        assert_eq!(
            lines,
            [
                10, 11, 12, 13, 14, 15, 16, 18, 19, 20, 21, 23, 24, 25, 26, 27, 28, 29
            ]
        );
        assert!(
            hits.iter()
                .take(6)
                .all(|f| f.cwe.as_deref() == Some("CWE-78"))
        );
        assert!(
            hits.iter()
                .skip(6)
                .all(|f| f.cwe.as_deref() == Some("CWE-22"))
        );
    }

    #[test]
    fn skips_literals_unbound_names_and_shadowed_imports() {
        let dir = fixture(&[
            (
                "app.ts",
                r#"import * as cp from "node:child_process";
import * as fs from "node:fs";
import path from "node:path";
cp.exec("pwd", options);
cp.spawn("git", ["status"]);
fs.readFileSync("package.json");
fs.rename("source", "dest");
path.join(base, key);
exec(command);
readFile(path);
open(path);
function example(cp: Handler, fs: Handler) { cp.exec(command); fs.readFile(path); }
{ const fs = local; fs.readFile(path); }
function custom(require: Handler) { require('fs').readFile(path); }
"#,
            ),
            (
                "app.py",
                r#"import os
import subprocess
import shutil
from pathlib import Path
from git import Repo as Project
subprocess.run(["git", "status"])
subprocess.run(["git", "status"], shell=False)
open("README.md")
Path("base").read_text()
Path(path)
os.path.join(base, key)
shutil.which(command)
Repo(path)
exec(command)
run(command)
def example(open, Project, subprocess):
    open(path)
    Project(path)
    subprocess.run(command)
def other():
    subprocess.run(command)
    subprocess = local
"#,
            ),
        ]);
        let (run, hits) = scan(&dir);
        assert!(!runs_failed(&[run]));
        assert!(hits.is_empty(), "{hits:?}");
    }

    #[test]
    fn skips_stubs_vendors_nested_repositories_and_symlinks() {
        let dir = fixture(&[
            ("vendor/sink.py", "open(path)"),
            ("node_modules/sink.js", "require('fs').open(path)"),
            ("types.pyi", "open(path)"),
            ("nested/.git/HEAD", "ref: refs/heads/main"),
            ("nested/sink.py", "open(path)"),
            ("included/sink.py", "open(path)"),
        ]);
        #[cfg(unix)]
        let _outside = {
            let outside = fixture(&[("external.py", "open(path)")]);
            std::os::unix::fs::symlink(
                outside.path().join("external.py"),
                dir.path().join("link.py"),
            )
            .unwrap();
            std::os::unix::fs::symlink(outside.path(), dir.path().join("escape")).unwrap();
            outside
        };
        let (run, hits) = scan(&dir);
        assert!(!runs_failed(&[run]));
        assert_eq!(
            hits.iter().map(|f| f.file.as_str()).collect::<Vec<_>>(),
            ["included/sink.py"]
        );
    }

    #[test]
    fn resource_limits_and_invalid_files_are_failed_runs() {
        let dir = fixture(&[("a.py", "open(path)\n"), ("sub/b.py", "open(path)\n")]);
        let root = dir.path().canonicalize().unwrap();
        let defaults = Limits::default();
        for (limits, expected) in [
            (
                Limits {
                    files: 1,
                    ..defaults
                },
                "source file count",
            ),
            (
                Limits {
                    entries: 1,
                    ..defaults
                },
                "directory entry",
            ),
            (
                Limits {
                    depth: 0,
                    ..defaults
                },
                "directory depth",
            ),
            (
                Limits {
                    file_bytes: 8,
                    ..defaults
                },
                "per-file source byte",
            ),
            (
                Limits {
                    total_bytes: 12,
                    ..defaults
                },
                "total source byte",
            ),
            (
                Limits {
                    candidates: 1,
                    ..defaults
                },
                "candidate count",
            ),
            (
                Limits {
                    time: Duration::ZERO,
                    ..defaults
                },
                "wall-clock",
            ),
        ] {
            let (run, hits) = run_with_limits(&root, &AtomicBool::new(false), limits);
            assert_eq!(run.findings_count, 0);
            assert!(
                run.parse_error.as_ref().unwrap().contains(expected),
                "{run:?}"
            );
            assert!(runs_failed(&[run]));
            assert!(hits.is_empty());
        }
        let (run, _) = run(&root, &AtomicBool::new(true));
        assert!(run.parse_error.as_ref().unwrap().contains("cancelled"));
        std::fs::write(root.join("bad.py"), "open(").unwrap();
        let (run, hits) = scan(&dir);
        assert!(run.parse_error.is_none());
        assert_eq!(run.unparsed_files, ["bad.py"]);
        assert_eq!(run.findings_count, 2);
        assert_eq!(
            hits.iter().map(|hit| hit.file.as_str()).collect::<Vec<_>>(),
            ["a.py", "sub/b.py"]
        );
        std::fs::write(root.join("bad.py"), [0xff]).unwrap();
        let (run, _) = scan(&dir);
        assert!(run.parse_error.as_ref().unwrap().contains("utf-8"));
    }

    #[test]
    fn all_syntax_errors_fail_the_run_without_findings() {
        let dir = fixture(&[("a.py", "open("), ("b.py", "def read(\n")]);
        let (run, hits) = scan(&dir);
        assert!(
            run.parse_error
                .as_deref()
                .is_some_and(|error| error.contains("parse failed"))
        );
        assert_eq!(run.unparsed_files, ["a.py", "b.py"]);
        assert_eq!(run.findings_count, 0);
        assert!(hits.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_source_is_not_a_clean_run() {
        use std::os::unix::fs::PermissionsExt;
        let dir = fixture(&[("private.py", "open(path)\n")]);
        let path = dir.path().join("private.py");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::File::open(&path).is_ok() {
            return;
        }
        let (run, hits) = scan(&dir);
        assert_eq!(run.findings_count, 0);
        assert!(run.parse_error.as_ref().unwrap().contains("private.py"));
        assert!(runs_failed(&[run]));
        assert!(hits.is_empty());
    }

    fn external(finding: &Finding, cwe: &str, api: &str) -> Finding {
        let (span, _) = call_span(finding).unwrap();
        let response = serde_json::json!({
            "errors": [],
            "results": [{
                "check_id": "python-open-path", "path": finding.file,
                "start": { "line": finding.line, "offset": span.start_byte },
                "end": { "offset": span.end_byte },
                "extra": {
                    "severity": "WARNING", "lines": "open(path); open(path)",
                    "metadata": { "cwe": [cwe], "vettalon_sink_api": api }
                }
            }]
        });
        semgrep::parse(&response.to_string()).unwrap().remove(0)
    }

    #[test]
    fn exact_span_and_api_merge_into_the_stable_builtin_id() {
        let dir = fixture(&[("app.py", "# path handling\nopen(path)\n")]);
        let (run, mut hits) = scan(&dir);
        let id = hits[0].id.clone();
        let same = external(&hits[0], "CWE-22", "builtin-open");
        let wrong_api = external(&hits[0], "CWE-22", "pathlib");
        let other_family = external(&hits[0], "CWE-78", "builtin-open");
        let semgrep_id = same.id.clone();
        hits.extend([same, wrong_api, other_family]);
        merge_static_candidates(&mut hits);
        assert_eq!(hits.len(), 3);
        assert_eq!(hits[0].id, id);
        assert_eq!(run.findings_count, 1);
        assert!(
            hits[0]
                .evidence
                .iter()
                .any(|e| e.source == "semgrep" && e.detail.contains(&semgrep_id))
        );
        assert!(
            hits[0]
                .evidence
                .iter()
                .any(|e| e.detail.contains("python-open-path"))
        );
    }

    #[test]
    fn distinct_calls_on_one_line_keep_both_engines_and_distinct_ids() {
        let dir = fixture(&[("app.py", "open(path); open(path)\n")]);
        let (_, mut hits) = scan(&dir);
        let semgrep = hits
            .iter()
            .map(|f| external(f, "CWE-22", "builtin-open"))
            .collect::<Vec<_>>();
        hits.extend(semgrep);
        merge_static_candidates(&mut hits);
        assert_eq!(hits.len(), 4);
        assert_eq!(
            hits.iter()
                .map(|f| &f.id)
                .collect::<std::collections::HashSet<_>>()
                .len(),
            4
        );
    }
}
