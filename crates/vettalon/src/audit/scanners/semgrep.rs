//! semgrep JSON normalizer + bundled offline ruleset.
//!
//! **Known limitation (documented per task instruction, not silently
//! worked around)**: semgrep's usual `--config auto` / `--config p/<pack>`
//! shortcuts fetch rules from the semgrep registry over the network (or
//! require `semgrep login`). This adapter uses a bundled rule file and
//! disables Semgrep metrics and version checks; other scan engines and configured models have
//! their own network boundaries. Instead of registry shortcuts,
//! this module writes a small **bundled, local** rule file
//! ([`BUNDLED_RULES_YAML`]) to a temp path and invokes
//! `semgrep scan --json --metrics=off --disable-version-check --no-git-ignore
//! --disable-nosem --x-ignore-semgrepignore-files --config <local-path>`.
//! The local config avoids registry rule downloads. These flags are not an OS
//! network firewall or live proof of all third-party network behavior. We omit
//! `--error`, so every nonzero exit is a failed invocation even if candidates
//! are present; those candidates are retained. The bundled ruleset is intentionally
//! self-authored under Apache-2.0.
//! Local acceptance on 2026-10-16 used Semgrep 1.181.0 under an OS deny-egress
//! policy: self-authored Python/JavaScript/TypeScript positive fixtures hit all
//! six rule IDs (eight results), while selected safe fixtures produced zero
//! results; both had no Semgrep errors. This validates only those rules,
//! fixtures, version and environment, not arbitrary source or all scanners.
//! The raw evidence is kept in private acceptance records, not in this repo.
//! Deeper coverage requires a separately selected and validated ruleset.

use std::path::PathBuf;

use serde::Deserialize;

use super::tree_sitter_static::{CallSpan, record_span};
use crate::audit::schema::{EvidenceItem, EvidenceKind, Finding, FindingKind, Severity};

pub const ENGINE_NAME: &str = "semgrep";

/// Use bundled local rules and disable telemetry and server version checks.
pub fn args(rules_path: &str) -> Vec<String> {
    [
        "scan",
        "--json",
        "--metrics=off",
        "--disable-version-check",
        // A scanned repository is hostile input. It must not suppress its own
        // targets or findings through VCS ignores, .semgrepignore, or nosem.
        "--no-git-ignore",
        "--disable-nosem",
        "--x-ignore-semgrepignore-files",
        "--config",
        rules_path,
    ]
    .into_iter()
    .map(str::to_string)
    .collect()
}

/// Minimal offline ruleset. Kept intentionally small —
/// generic cross-language `eval`/shell-injection/unsafe-deserialization
/// patterns that don't require semgrep's typed dataflow engine to catch.
pub const BUNDLED_RULES_YAML: &str = r#"rules:
  - id: python-eval-exec-usage
    metadata: { cwe: ["CWE-95"] }
    languages: [python]
    message: "Use of eval()/exec() on dynamic input can lead to arbitrary code execution."
    severity: ERROR
    patterns:
      - pattern-either:
          - pattern: eval(...)
          - pattern: exec(...)

  - id: python-subprocess-shell-true
    metadata: { cwe: ["CWE-78"], vettalon_sink_api: subprocess }
    languages: [python]
    message: "subprocess call with shell=True can lead to command injection if input is not sanitized."
    severity: ERROR
    patterns:
      - pattern: subprocess.$METHOD(..., shell=$SHELL, ...)
      - metavariable-regex:
          metavariable: $SHELL
          regex: '^(?!\s*(?:False|None|0)\s*$)[\s\S]+'
      - metavariable-regex:
          metavariable: $METHOD
          regex: '^(run|Popen|call|check_call|check_output)$'

  - id: python-yaml-load-unsafe
    metadata: { cwe: ["CWE-502"] }
    languages: [python]
    message: "yaml.load without a safe Loader can execute arbitrary code from untrusted YAML."
    severity: ERROR
    pattern: yaml.load($DATA)

  - id: javascript-eval-usage
    metadata: { cwe: ["CWE-95"] }
    languages: [javascript, typescript]
    message: "Use of eval() can lead to arbitrary code execution."
    severity: ERROR
    pattern: eval(...)

  - id: javascript-child-process-exec
    metadata: { cwe: ["CWE-78"], vettalon_sink_api: child-process }
    languages: [javascript, typescript]
    message: "child_process.exec with dynamic input can lead to command injection; prefer execFile with an argument array."
    severity: WARNING
    patterns:
      - pattern-either:
          - pattern: require('child_process').$METHOD($COMMAND, ...)
          - pattern: require('node:child_process').$METHOD($COMMAND, ...)
      - metavariable-regex:
          metavariable: $METHOD
          regex: '^(exec|execSync|execFile|execFileSync|spawn|spawnSync|fork)$'
      - metavariable-regex:
          metavariable: $COMMAND
          regex: >-
            ^(?!\s*(?:[rRuUbB]*(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')|`(?:[^$`\\]|\\.)*`)\s*$)[\s\S]+

  - id: generic-hardcoded-private-key
    metadata: { cwe: ["CWE-321"] }
    languages: [generic]
    message: "Hardcoded private key material found in source."
    severity: ERROR
    pattern-regex: '-----BEGIN (RSA |EC |OPENSSH |DSA |)PRIVATE KEY-----'
  - id: javascript-imported-process-command
    languages: [javascript, typescript]
    message: "Review the dynamic executable or command passed to Node's process API."
    severity: WARNING
    metadata: { cwe: ["CWE-78"], vettalon_sink_api: child-process }
    patterns:
      - pattern-either:
          - patterns:
              - pattern-either:
                  - pattern-inside: |
                      import * as $CP from 'child_process';
                      ...
                  - pattern-inside: |
                      import * as $CP from 'node:child_process';
                      ...
                  - pattern-inside: |
                      import $CP from 'child_process';
                      ...
                  - pattern-inside: |
                      import $CP from 'node:child_process';
                      ...
              - pattern: $CP.$METHOD($COMMAND, ...)
          - patterns:
              - pattern-either:
                  - pattern-inside: |
                      import { $METHOD } from 'child_process';
                      ...
                  - pattern-inside: |
                      import { $METHOD } from 'node:child_process';
                      ...
              - pattern: $METHOD($COMMAND, ...)
          - patterns:
              - pattern-either:
                  - pattern-inside: |
                      import { $METHOD as $LOCAL } from 'child_process';
                      ...
                  - pattern-inside: |
                      import { $METHOD as $LOCAL } from 'node:child_process';
                      ...
              - pattern: $LOCAL($COMMAND, ...)
      - metavariable-regex:
          metavariable: $METHOD
          regex: '^(exec|execSync|execFile|execFileSync|spawn|spawnSync|fork)$'
      - metavariable-regex:
          metavariable: $COMMAND
          regex: >-
            ^(?!\s*(?:[rRuUbB]*(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')|`(?:[^$`\\]|\\.)*`)\s*$)[\s\S]+

  - id: python-subprocess-dynamic-command
    languages: [python]
    message: "Review the executable or arguments passed to subprocess."
    severity: WARNING
    metadata: { cwe: ["CWE-78"], vettalon_sink_api: subprocess }
    patterns:
      - pattern-either:
          - pattern: subprocess.$METHOD($COMMAND, ...)
          - pattern: subprocess.$METHOD(..., args=$COMMAND, ...)
          - pattern: subprocess.$METHOD(..., cmd=$COMMAND, ...)
      - metavariable-regex:
          metavariable: $METHOD
          regex: '^(run|Popen|call|check_call|check_output|getoutput|getstatusoutput)$'
      - metavariable-regex:
          metavariable: $COMMAND
          regex: >-
            ^(?!\s*(?:[rRuUbB]*(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')|[\[(]\s*(?:[rRuUbB]*(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')\s*,?\s*)*[\])])\s*$)[\s\S]+

  - id: python-os-command
    languages: [python]
    message: "Review the dynamic command passed to the operating-system shell."
    severity: WARNING
    metadata: { cwe: ["CWE-78"], vettalon_sink_api: os-process }
    patterns:
      - pattern-either:
          - pattern: os.system($COMMAND)
          - pattern: os.popen($COMMAND, ...)
      - metavariable-regex:
          metavariable: $COMMAND
          regex: >-
            ^(?!\s*(?:[rRuUbB]*(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')|`(?:[^$`\\]|\\.)*`)\s*$)[\s\S]+

  - id: javascript-filesystem-path
    languages: [javascript, typescript]
    message: "Check how the path passed to the Node filesystem API is constrained."
    severity: WARNING
    metadata: { cwe: ["CWE-22"], vettalon_sink_api: node-fs }
    patterns:
      - pattern-either:
          - pattern: fs.$METHOD($PATH, ...)
          - pattern: fs.promises.$METHOD($PATH, ...)
          - patterns:
              - pattern-either:
                  - pattern-inside: |
                      import * as $FS from 'fs';
                      ...
                  - pattern-inside: |
                      import * as $FS from 'node:fs';
                      ...
                  - pattern-inside: |
                      import * as $FS from 'fs/promises';
                      ...
                  - pattern-inside: |
                      import * as $FS from 'node:fs/promises';
                      ...
              - pattern: $FS.$METHOD($PATH, ...)
          - patterns:
              - pattern-either:
                  - pattern-inside: |
                      import $FS from 'fs';
                      ...
                  - pattern-inside: |
                      import $FS from 'node:fs';
                      ...
                  - pattern-inside: |
                      import $FS from 'fs/promises';
                      ...
                  - pattern-inside: |
                      import $FS from 'node:fs/promises';
                      ...
              - pattern: $FS.$METHOD($PATH, ...)
          - patterns:
              - pattern-either:
                  - pattern-inside: |
                      import { $METHOD } from 'fs';
                      ...
                  - pattern-inside: |
                      import { $METHOD } from 'node:fs';
                      ...
                  - pattern-inside: |
                      import { $METHOD } from 'fs/promises';
                      ...
                  - pattern-inside: |
                      import { $METHOD } from 'node:fs/promises';
                      ...
              - pattern: $METHOD($PATH, ...)
          - patterns:
              - pattern-either:
                  - pattern-inside: |
                      import { $METHOD as $LOCAL } from 'fs';
                      ...
                  - pattern-inside: |
                      import { $METHOD as $LOCAL } from 'node:fs';
                      ...
                  - pattern-inside: |
                      import { $METHOD as $LOCAL } from 'fs/promises';
                      ...
                  - pattern-inside: |
                      import { $METHOD as $LOCAL } from 'node:fs/promises';
                      ...
              - pattern: $LOCAL($PATH, ...)
          - pattern: require('fs').$METHOD($PATH, ...)
          - pattern: require('node:fs').$METHOD($PATH, ...)
          - pattern: require('fs/promises').$METHOD($PATH, ...)
          - pattern: require('node:fs/promises').$METHOD($PATH, ...)
      - metavariable-regex:
          metavariable: $METHOD
          regex: '^(readFile(Sync)?|writeFile(Sync)?|appendFile(Sync)?|open|readdir(Sync)?|rm(Sync)?|unlink(Sync)?|mkdir(Sync)?|rename(Sync)?|copyFile(Sync)?|stat|lstat|realpath(Sync)?|createReadStream|createWriteStream)$'
      - metavariable-regex:
          metavariable: $PATH
          regex: >-
            ^(?!\s*(?:[rRuUbB]*(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')|`(?:[^$`\\]|\\.)*`)\s*$)[\s\S]+

  - id: python-open-path
    languages: [python]
    message: "Check how the filename passed to open is constrained."
    severity: WARNING
    metadata: { cwe: ["CWE-22"], vettalon_sink_api: builtin-open }
    patterns:
      - pattern-either:
          - pattern: open($PATH, ...)
          - pattern: open(..., file=$PATH, ...)
      - pattern-not-inside: |
          def open(...):
              ...
          ...
      - metavariable-regex:
          metavariable: $PATH
          regex: >-
            ^(?!\s*(?:[rRuUbB]*(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')|`(?:[^$`\\]|\\.)*`)\s*$)[\s\S]+

  - id: python-pathlib-io
    languages: [python]
    message: "Check how the path used for this pathlib operation is constrained."
    severity: WARNING
    metadata: { cwe: ["CWE-22"], vettalon_sink_api: pathlib }
    patterns:
      - pattern-either:
          - pattern: pathlib.Path($PATH, ...).$METHOD(...)
          - patterns:
              - pattern-inside: |
                  $P = pathlib.Path($PATH, ...)
                  ...
              - pattern: $P.$METHOD(...)
      - metavariable-regex:
          metavariable: $METHOD
          regex: '^(open|read_text|read_bytes|write_text|write_bytes|unlink|rmdir|mkdir|rename|replace)$'
      - metavariable-regex:
          metavariable: $PATH
          regex: >-
            ^(?!\s*(?:[rRuUbB]*(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')|`(?:[^$`\\]|\\.)*`)\s*$)[\s\S]+

  - id: python-shutil-path
    languages: [python]
    message: "Check how the path supplied to shutil is constrained."
    severity: WARNING
    metadata: { cwe: ["CWE-22"], vettalon_sink_api: shutil }
    patterns:
      - pattern: shutil.$METHOD($PATH, ...)
      - metavariable-regex:
          metavariable: $METHOD
          regex: '^(copy|copy2|copyfile|copytree|move|rmtree|unpack_archive)$'
      - metavariable-regex:
          metavariable: $PATH
          regex: >-
            ^(?!\s*(?:[rRuUbB]*(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')|`(?:[^$`\\]|\\.)*`)\s*$)[\s\S]+

  - id: python-git-repo-path
    languages: [python]
    message: "Check how the local Git repository or checkout path is constrained."
    severity: WARNING
    metadata: { cwe: ["CWE-22"], vettalon_sink_api: git-python }
    patterns:
      - pattern-either:
          - pattern: git.Repo($PATH, ...)
          - pattern: git.Repo.init($PATH, ...)
          - pattern: git.Repo.clone_from($URL, $PATH, ...)
      - metavariable-regex:
          metavariable: $PATH
          regex: >-
            ^(?!\s*(?:[rRuUbB]*(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')|`(?:[^$`\\]|\\.)*`)\s*$)[\s\S]+

"#;

/// Temp-file guard for the bundled ruleset (mirrors `eval::runner::TempPromptFile`'s
/// convention: `std::env::temp_dir()` + a uuid-suffixed filename + best-effort
/// cleanup on drop). Not a secret, but shouldn't accumulate in tmp.
pub struct TempRulesFile(pub PathBuf);

impl TempRulesFile {
    pub fn create() -> Result<Self, String> {
        let path = std::env::temp_dir().join(format!(
            "vettalon-semgrep-rules-{}.yml",
            uuid::Uuid::new_v4()
        ));
        std::fs::write(&path, BUNDLED_RULES_YAML)
            .map_err(|e| format!("cannot write bundled semgrep rules to temp file: {e}"))?;
        Ok(TempRulesFile(path))
    }
}

impl Drop for TempRulesFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// IDs of the bundled rules (the `- id:` lines of [`BUNDLED_RULES_YAML`]).
fn bundled_rule_ids() -> impl Iterator<Item = &'static str> {
    BUNDLED_RULES_YAML
        .lines()
        .filter_map(|l| l.trim_start().strip_prefix("- id:"))
        .map(str::trim)
}

/// semgrep prefixes the rule id with the config file's directory, dot-joined
/// (`var.folders.….T.python-eval-exec-usage` on macOS, `tmp.…` on Linux). The
/// temp directory changes every run, which would make SARIF consumers such as
/// GitHub code scanning treat each run's alerts as new rules. Map such ids
/// back to the bundled id; leave any other id as semgrep reported it.
fn normalize_check_id(raw: &str) -> String {
    bundled_rule_ids()
        .find(|id| raw == *id || raw.strip_suffix(id).is_some_and(|p| p.ends_with('.')))
        .map(str::to_string)
        .unwrap_or_else(|| raw.to_string())
}

/// semgrep `--json` top-level shape (subset — only what we use).
#[derive(Debug, Deserialize)]
struct SemgrepReport {
    results: Vec<SemgrepResult>,
    errors: Vec<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct SemgrepResult {
    #[serde(default)]
    check_id: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    start: Option<SemgrepPos>,
    #[serde(default)]
    end: Option<SemgrepPos>,
    #[serde(default)]
    extra: Option<SemgrepExtra>,
}

#[derive(Debug, Deserialize)]
struct SemgrepPos {
    #[serde(default)]
    line: Option<u32>,
    #[serde(default)]
    offset: Option<usize>,
}

#[derive(Debug, Deserialize)]
struct SemgrepExtra {
    #[serde(default)]
    message: String,
    #[serde(default)]
    severity: String,
    #[serde(default)]
    lines: String,
    /// CWE and bundled-rule API metadata.
    #[serde(default)]
    metadata: Option<serde_json::Value>,
}

/// semgrep's `extra.severity` is one of `ERROR`/`WARNING`/`INFO` (not the
/// CRITICAL/HIGH/MEDIUM/LOW/INFO scale some registry rule metadata uses).
/// Mapped conservatively: ERROR→High, WARNING→Medium, INFO→Low, anything
/// else (unrecognized/absent) → Info, fail-open toward under- rather than
/// over-alarming for an unrecognized value.
fn map_severity(raw: &str) -> Severity {
    match raw.to_ascii_uppercase().as_str() {
        "ERROR" => Severity::High,
        "WARNING" => Severity::Medium,
        "INFO" => Severity::Low,
        _ => Severity::Info,
    }
}

/// Parse `semgrep scan --json` output. Malformed top-level JSON is an
/// `Err`; missing results/errors or reported scanner errors cannot be clean.
#[cfg(test)]
pub fn parse(raw: &str) -> Result<Vec<Finding>, String> {
    let (findings, diagnostic) = parse_with_diagnostics(raw)?;
    match diagnostic {
        Some(error) => Err(error),
        None => Ok(findings),
    }
}

/// Keep usable candidates from a partial scan while recording every scanner error.
pub(super) fn parse_with_diagnostics(raw: &str) -> Result<(Vec<Finding>, Option<String>), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("semgrep returned empty stdout".to_string());
    }
    let report: SemgrepReport =
        serde_json::from_str(trimmed).map_err(|e| format!("semgrep JSON parse failed: {e}"))?;

    if report
        .results
        .iter()
        .any(|r| r.check_id.trim().is_empty() || r.path.trim().is_empty())
    {
        return Err("semgrep result lacks rule/path identity".to_string());
    }
    let diagnostic = (!report.errors.is_empty()).then(|| {
        format!(
            "semgrep reported {} scanner error(s): {}",
            report.errors.len(),
            crate::util::truncate_bytes(
                &serde_json::to_string(&report.errors).unwrap_or_default(),
                300
            )
        )
    });
    let findings = report
        .results
        .into_iter()
        .map(|r| {
            let check_id = normalize_check_id(&r.check_id);
            let extra = r.extra.unwrap_or(SemgrepExtra {
                message: String::new(),
                severity: String::new(),
                lines: String::new(),
                metadata: None,
            });
            let cwe = extra
                .metadata
                .as_ref()
                .and_then(crate::audit::cwe::from_semgrep_metadata);
            let severity = map_severity(&extra.severity);
            let line = r.start.as_ref().and_then(|s| s.line);
            let span = extra
                .metadata
                .as_ref()
                .and_then(|meta| meta.get("vettalon_sink_api"))
                .and_then(|api| serde_json::from_value(api.clone()).ok())
                .and_then(|api| {
                    let start_byte = r.start?.offset?;
                    let end_byte = r.end?.offset?;
                    (start_byte < end_byte).then_some(CallSpan {
                        api,
                        start_byte,
                        end_byte,
                    })
                });
            let title = if extra.message.is_empty() {
                format!("semgrep rule {check_id}")
            } else {
                extra.message.clone()
            };
            let evidence = vec![EvidenceItem {
                kind: EvidenceKind::StaticHit,
                source: ENGINE_NAME.to_string(),
                detail: crate::util::truncate_bytes(
                    &extra.message,
                    crate::audit::schema::SNIPPET_MAX_BYTES,
                )
                .to_string(),
                recorded_at: chrono::Utc::now().to_rfc3339(),
            }];
            let mut f = Finding::candidate(
                ENGINE_NAME,
                FindingKind::StaticAnalysis,
                severity,
                title,
                r.path,
                line,
                &extra.lines,
                check_id,
                evidence,
            );
            f.cwe = cwe;
            if let Some(span) = span {
                record_span(&mut f, span, false);
            }
            f
        })
        .collect();
    Ok((findings, diagnostic))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argv_disables_metrics_and_keeps_a_local_rules_path() {
        let args = args("/tmp/vettalon-local.yml");
        assert_eq!(
            args,
            [
                "scan",
                "--json",
                "--metrics=off",
                "--disable-version-check",
                "--no-git-ignore",
                "--disable-nosem",
                "--x-ignore-semgrepignore-files",
                "--config",
                "/tmp/vettalon-local.yml"
            ]
        );
    }

    #[test]
    fn bundled_rule_ids_lose_the_temp_dir_prefix_semgrep_adds() {
        // semgrep prefixes a local config's directory, dot-joined; on macOS
        // that directory changes every run, so code scanning would see a new
        // rule each time.
        assert_eq!(
            normalize_check_id("var.folders.n5.abc123.T.python-eval-exec-usage"),
            "python-eval-exec-usage"
        );
        assert_eq!(
            normalize_check_id("tmp.python-yaml-load-unsafe"),
            "python-yaml-load-unsafe"
        );
        assert_eq!(
            normalize_check_id("python-eval-exec-usage"),
            "python-eval-exec-usage"
        );
        // Anything that is not a bundled rule is left untouched.
        assert_eq!(
            normalize_check_id("custom.rules.my-check"),
            "custom.rules.my-check"
        );
        assert_eq!(
            normalize_check_id("xpython-eval-exec-usage"),
            "xpython-eval-exec-usage"
        );
    }

    const FIXTURE: &str = r#"{
      "results": [
        {
          "check_id": "python-eval-exec-usage",
          "path": "app.py",
          "start": {"line": 10, "col": 1, "offset": 100},
          "end": {"line": 10, "col": 20, "offset": 120},
          "extra": {
            "message": "Use of eval()/exec() on dynamic input can lead to arbitrary code execution.",
            "severity": "ERROR",
            "lines": "eval(user_input)",
            "metadata": {"cwe": ["CWE-95"]}
          }
        },
        {
          "check_id": "javascript-child-process-exec",
          "path": "server.js",
          "start": {"line": 42},
          "extra": {
            "message": "child_process.exec with dynamic input.",
            "severity": "WARNING",
            "lines": "exec(cmd)"
          }
        }
      ],
      "errors": [],
      "paths": {"scanned": ["app.py", "server.js"], "skipped": []}
    }"#;

    #[test]
    fn parses_realistic_fixture_into_findings() {
        let findings = parse(FIXTURE).unwrap();
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].file, "app.py");
        assert_eq!(findings[0].line, Some(10));
        assert_eq!(findings[0].severity, Severity::High);
        assert_eq!(findings[0].rule_id, "python-eval-exec-usage");
        assert_eq!(
            findings[0].cwe.as_deref(),
            Some("CWE-95"),
            "CWE read from rule metadata"
        );
        assert_eq!(findings[1].severity, Severity::Medium);
    }

    #[test]
    fn severity_mapping_covers_all_three_levels_and_unknown() {
        assert_eq!(map_severity("ERROR"), Severity::High);
        assert_eq!(map_severity("error"), Severity::High);
        assert_eq!(map_severity("WARNING"), Severity::Medium);
        assert_eq!(map_severity("INFO"), Severity::Low);
        assert_eq!(map_severity("SOMETHING_NEW"), Severity::Info);
        assert_eq!(map_severity(""), Severity::Info);
    }

    #[test]
    fn empty_results_is_zero_findings() {
        let findings = parse(r#"{"results": [], "errors": []}"#).unwrap();
        assert!(findings.is_empty());
    }

    #[test]
    fn empty_stdout_is_an_error() {
        assert!(parse("").is_err());
    }

    #[test]
    fn malformed_json_is_an_error_not_a_panic() {
        assert!(parse("{not json").is_err());
    }

    #[test]
    fn missing_extra_block_degrades_gracefully() {
        let raw = r#"{"results": [{"check_id": "x", "path": "a.py"}], "errors": []}"#;
        let findings = parse(raw).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Info);
        assert!(findings[0].line.is_none());
        assert!(findings[0].title.contains('x'));
    }

    #[test]
    fn bundled_ruleset_is_syntactically_valid_yaml() {
        // Sanity check only — this does NOT confirm semgrep accepts the
        // rule schema (that needs a live semgrep run, out of scope here).
        let docs = yaml_rust2::YamlLoader::load_from_str(BUNDLED_RULES_YAML)
            .expect("bundled semgrep ruleset must be valid YAML");
        assert_eq!(docs.len(), 1, "bundled ruleset must be a single document");
        let rules = &docs[0]["rules"];
        assert!(!rules.is_badvalue(), "must have a top-level `rules` key");
        let rules = rules.as_vec().unwrap();
        assert_eq!(rules.len(), 14);
        for rule in rules {
            let id = rule["id"].as_str().unwrap();
            let cwe = rule["metadata"]["cwe"][0].as_str().unwrap();
            let expected = match id {
                "python-eval-exec-usage" | "javascript-eval-usage" => "CWE-95",
                "python-yaml-load-unsafe" => "CWE-502",
                "generic-hardcoded-private-key" => "CWE-321",
                _ if id.contains("path") || id == "python-pathlib-io" => "CWE-22",
                _ => "CWE-78",
            };
            assert_eq!(cwe, expected, "{id}");
            let raw = serde_json::json!({
                "results": [{
                    "check_id": format!("tmp.{id}"),
                    "path": "source.py",
                    "extra": { "metadata": { "cwe": [cwe] } }
                }],
                "errors": []
            });
            let finding = parse(&raw.to_string()).unwrap().remove(0);
            assert_eq!(finding.rule_id, id);
            assert_eq!(finding.cwe.as_deref(), Some(expected));
        }
    }

    #[test]
    fn temp_rules_file_writes_and_cleans_up() {
        let guard = TempRulesFile::create().unwrap();
        let path = guard.0.clone();
        assert!(path.exists());
        let contents = std::fs::read_to_string(&path).unwrap();
        assert_eq!(contents, BUNDLED_RULES_YAML);
        drop(guard);
        assert!(!path.exists());
    }
}

#[cfg(test)]
mod contract_tests {
    use super::*;
    #[test]
    fn missing_results_or_errors_is_not_clean() {
        for raw in [
            "{}",
            r#"{"results":[]}"#,
            r#"{"errors":[]}"#,
            r#"{"results":[],"errors":null}"#,
            r#"{"results":[{}],"errors":[]}"#,
        ] {
            assert!(parse(raw).is_err(), "{raw}");
        }
    }
}
