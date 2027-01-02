//! Bounded static checks for the workflow syntax relevant to these rules.

use std::path::Path;
use std::sync::LazyLock;
use std::time::Instant;

use regex::Regex;

use crate::audit::schema::{EngineRun, Finding, FindingKind, Severity};
use crate::remediation::CanonicalReadRoot;

pub(super) const ENGINE_NAME: &str = "github-actions-static";
const CHECKOUT_ACTION: &str = "actions/checkout";
const WORKFLOWS: &str = ".github/workflows";
const MAX_BYTES: u64 = 512 * 1024;
const MAX_FILES: usize = 200;
const MAX_ENTRIES: usize = 4_000;
const MAX_FINDINGS: usize = 20_000;

static ACTION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_./-]+)?)@([^\s]+)$")
        .expect("valid action pattern")
});
static EXPRESSION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?s)\$\{\{(.*?)\}\}").expect("valid expression pattern"));
static CHECKOUT_REF: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\bgithub\.(?:head_ref\b|event\.pull_request\.head(?:\.|\b))")
        .expect("valid checkout pattern")
});
static SCRIPT_INPUT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\bgithub\.(?:head_ref|event\.(?:pull_request\.(?:title|body|head\.ref)|comment\.body|issue\.(?:title|body)))\b")
        .expect("valid input pattern")
});
static EXPR_STRING: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"'(?:[^']|'')*'").expect("valid expression string pattern"));

#[derive(Clone, Copy)]
struct Row<'a> {
    indent: usize,
    line: u32,
    text: &'a str,
}

impl<'a> Row<'a> {
    fn field(self) -> Option<(&'a str, &'a str)> {
        let (key, value) = self.text.split_once(':')?;
        if !value.is_empty() && !value.starts_with(char::is_whitespace) {
            return None;
        }
        Some((unquote(key.trim()), strip_comment(value.trim())))
    }
}

fn unquote(text: &str) -> &str {
    for quote in ['\'', '"'] {
        if let Some(text) = text
            .strip_prefix(quote)
            .and_then(|text| text.strip_suffix(quote))
        {
            return text;
        }
    }
    text
}

fn strip_comment(text: &str) -> &str {
    let mut quote = None;
    let mut escaped = false;
    let mut whitespace = true;
    for (index, ch) in text.char_indices() {
        if escaped {
            escaped = false;
        } else if let Some(open) = quote {
            if open == '"' && ch == '\\' {
                escaped = true;
            } else if ch == open {
                quote = None;
            }
        } else if matches!(ch, '\'' | '"') && index == 0 {
            quote = Some(ch);
        } else if ch == '#' && whitespace {
            return text[..index].trim_end();
        }
        whitespace = ch.is_whitespace();
    }
    text
}

fn children<'a>(rows: &'a [Row<'a>], indent: usize) -> impl Iterator<Item = (usize, Row<'a>)> {
    rows.iter()
        .copied()
        .enumerate()
        .filter(move |&(_, row)| row.indent == indent)
}

fn block_end(rows: &[Row<'_>], start: usize, indent: usize) -> usize {
    start
        + rows[start..]
            .iter()
            .take_while(|row| row.indent > indent)
            .count()
}

fn interpolates(text: &str, pattern: &Regex) -> bool {
    EXPRESSION
        .captures_iter(text)
        .any(|expression| pattern.is_match(&EXPR_STRING.replace_all(&expression[1], " ")))
}

fn emit(findings: &mut Vec<Finding>, file: &str, line: u32, rule: Rule) {
    if findings.len() == MAX_FINDINGS {
        return;
    }
    let (id, severity, cwe, title) = match rule {
        Rule::Unpinned => (
            "vettalon.gha.unpinned-action",
            Severity::Medium,
            "CWE-829",
            "Pin external action to a full commit SHA",
        ),
        Rule::Permissions => (
            "vettalon.gha.missing-permissions",
            Severity::Low,
            "CWE-250",
            "Set explicit workflow or job token permissions",
        ),
        Rule::UnsafeTarget => (
            "vettalon.gha.pull-request-target-unsafe",
            Severity::High,
            "CWE-94",
            "Privileged pull request workflow uses untrusted input",
        ),
    };
    let mut finding = Finding::candidate(
        ENGINE_NAME,
        FindingKind::StaticAnalysis,
        severity,
        title,
        file,
        Some(line),
        title,
        id,
        vec![],
    );
    finding.cwe = Some(cwe.into());
    findings.push(finding);
}

enum Rule {
    Unpinned,
    Permissions,
    UnsafeTarget,
}

fn check_uses(row: Row<'_>, value: &str, file: &str, findings: &mut Vec<Finding>) -> bool {
    let value = unquote(value);
    if value.starts_with("./") || value.starts_with("docker://") {
        return false;
    }
    let Some(action) = ACTION.captures(value) else {
        return false;
    };
    let reference = &action[2];
    if reference.len() != 40 || !reference.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        emit(findings, file, row.line, Rule::Unpinned);
    }
    action[1].eq_ignore_ascii_case(CHECKOUT_ACTION)
}

fn anchor_or_alias(value: &str) -> bool {
    value.starts_with(['&', '*'])
}

fn check_step(
    step: &[Row<'_>],
    file: &str,
    privileged: bool,
    findings: &mut Vec<Finding>,
    unsupported: &mut Option<u32>,
) {
    let first = step[0];
    let tail = first
        .text
        .strip_prefix('-')
        .expect("step starts with a dash");
    let text = tail.trim_start();
    if text.starts_with(['{', '[']) || anchor_or_alias(text) {
        unsupported.get_or_insert(first.line);
        return;
    }
    let indent = if text.is_empty() {
        let Some(next) = step.get(1) else { return };
        next.indent
    } else {
        first.indent + first.text.len() - text.len()
    };
    let leading = Row {
        indent,
        text,
        ..first
    };
    let fields = || {
        std::iter::once((0, leading))
            .chain(children(&step[1..], indent).map(|(i, row)| (i + 1, row)))
    };
    let mut checkout = false;
    for (_, row) in fields() {
        if row.text.starts_with(['{', '[']) || anchor_or_alias(row.text) {
            unsupported.get_or_insert(row.line);
        }
        if let Some((key, value)) = row.field() {
            if key == "<<" || anchor_or_alias(value) {
                unsupported.get_or_insert(row.line);
            } else if key == "uses" {
                checkout |= check_uses(row, value, file, findings);
            }
        }
    }
    if !privileged {
        return;
    }
    for (i, row) in fields() {
        match row.field() {
            Some(("run", value)) => {
                let lines = &step[i + 1..block_end(step, i + 1, indent)];
                let mut script = String::from(value);
                let mut offsets = vec![(0, row.line)];
                for line in lines {
                    script.push('\n');
                    offsets.push((script.len(), line.line));
                    script.push_str(line.text);
                }
                if let Some(expression) = EXPRESSION.captures_iter(&script).find(|expression| {
                    SCRIPT_INPUT.is_match(&EXPR_STRING.replace_all(&expression[1], " "))
                }) {
                    let start = expression.get(0).expect("full match").start();
                    let index = offsets.partition_point(|&(offset, _)| offset <= start) - 1;
                    emit(findings, file, offsets[index].1, Rule::UnsafeTarget);
                }
            }
            Some(("with", "")) if checkout => {
                let inputs = &step[i + 1..block_end(step, i + 1, indent)];
                if let Some(first) = inputs.first() {
                    for (_, input) in children(inputs, first.indent) {
                        if let Some((key, value)) = input.field() {
                            if key == "<<" || anchor_or_alias(value) {
                                unsupported.get_or_insert(input.line);
                            } else if key == "ref" && interpolates(value, &CHECKOUT_REF) {
                                emit(findings, file, input.line, Rule::UnsafeTarget);
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

fn step_entry(text: &str) -> bool {
    text == "-" || text.starts_with("- ")
}

fn check_jobs(
    jobs: &[Row<'_>],
    file: &str,
    privileged: bool,
    findings: &mut Vec<Finding>,
    unsupported: &mut Option<u32>,
) -> Option<u32> {
    let first = jobs.first()?;
    if first.text.starts_with(['{', '[']) {
        unsupported.get_or_insert(first.line);
        return None;
    }
    let job_indent = first.indent;
    let mut missing = None;
    'jobs: for (i, job) in children(jobs, job_indent) {
        if !matches!(job.field(), Some((key, "")) if key != "<<") {
            unsupported.get_or_insert(job.line);
            continue;
        }
        let body = &jobs[i + 1..block_end(jobs, i + 1, job_indent)];
        let Some(first) = body.first() else { continue };
        if first.text.starts_with(['{', '[']) {
            unsupported.get_or_insert(first.line);
            continue;
        }
        let indent = first.indent;
        let mut permissions = false;
        for (j, row) in children(body, indent).filter(|(_, row)| !step_entry(row.text)) {
            let field = row.field();
            if field.is_some_and(|(key, value)| key == "<<" || anchor_or_alias(value)) {
                unsupported.get_or_insert(row.line);
            }
            match field {
                Some(("permissions", _)) => permissions = true,
                Some(("steps", value)) if !matches!(value, "" | "[]") => {
                    unsupported.get_or_insert(row.line);
                    continue 'jobs;
                }
                Some(("uses", value)) => {
                    check_uses(row, value, file, findings);
                }
                Some(("steps", "")) => {
                    let tail = &body[j + 1..];
                    let Some(first) = tail.first() else { continue };
                    if first.indent > indent && first.text.starts_with(['{', '[']) {
                        unsupported.get_or_insert(first.line);
                        continue 'jobs;
                    }
                    if !step_entry(first.text) {
                        if first.indent > indent {
                            unsupported.get_or_insert(first.line);
                        }
                        continue;
                    }
                    let end = tail
                        .iter()
                        .position(|row| {
                            row.indent < first.indent
                                || (row.indent == first.indent && !step_entry(row.text))
                        })
                        .unwrap_or(tail.len());
                    let mut steps = children(&tail[..end], first.indent)
                        .map(|(i, _)| i)
                        .peekable();
                    while let Some(start) = steps.next() {
                        check_step(
                            &tail[start..steps.peek().copied().unwrap_or(end)],
                            file,
                            privileged,
                            findings,
                            unsupported,
                        );
                    }
                }
                _ => {}
            }
        }
        if !permissions {
            missing.get_or_insert(job.line);
        }
    }
    missing
}

fn flow_has_privileged_event(value: &str) -> bool {
    let (entries, map) = match value.as_bytes().first() {
        Some(b'[') => (
            value.strip_prefix('[').and_then(|v| v.strip_suffix(']')),
            false,
        ),
        Some(b'{') => (
            value.strip_prefix('{').and_then(|v| v.strip_suffix('}')),
            true,
        ),
        _ => return unquote(value) == "pull_request_target",
    };
    let Some(entries) = entries else { return false };
    let matches = |entry: &str| {
        let key = if map {
            entry.split_once(':').map_or("", |(key, _)| key)
        } else {
            entry
        };
        unquote(key.trim()) == "pull_request_target"
    };
    let mut start = 0;
    let mut depth = 0usize;
    let mut quote = None;
    let mut escape = false;
    for (index, ch) in entries.char_indices() {
        if escape {
            escape = false;
        } else if let Some(open) = quote {
            if ch == '\\' && open == '"' {
                escape = true;
            } else if ch == open {
                quote = None;
            }
        } else {
            match ch {
                '\'' | '"' => quote = Some(ch),
                '[' | '{' => depth += 1,
                ']' | '}' => depth = depth.saturating_sub(1),
                ',' if depth == 0 => {
                    if matches(&entries[start..index]) {
                        return true;
                    }
                    start = index + 1;
                }
                _ => {}
            }
        }
    }
    matches(&entries[start..])
}

fn check_workflow(text: &str, file: &str, findings: &mut Vec<Finding>) -> Result<(), u32> {
    let rows: Vec<_> = text
        .trim_start_matches('\u{feff}')
        .lines()
        .enumerate()
        .filter_map(|(i, line)| {
            let text = line.trim_start_matches(' ');
            (!text.is_empty() && !text.starts_with('#')).then_some(Row {
                indent: line.len() - text.len(),
                line: i as u32 + 1,
                text: text.trim_end(),
            })
        })
        .collect();
    let Some(top_indent) = rows
        .iter()
        .filter(|row| !matches!(row.text, "---" | "..."))
        .map(|row| row.indent)
        .min()
    else {
        return Ok(());
    };
    let mut unsupported = None;
    let mut permissions = false;
    let mut privileged = false;
    let mut jobs = None;
    for (index, row) in children(&rows, top_indent) {
        let field = row.field();
        if row.text.starts_with(['{', '[', '&', '*'])
            || field.is_some_and(|(key, value)| key == "<<" || anchor_or_alias(value))
        {
            unsupported.get_or_insert(row.line);
        }
        match field {
            Some(("permissions", _)) => permissions = true,
            Some(("on", value)) => {
                let start = index + 1;
                let end = rows[start..]
                    .iter()
                    .position(|candidate| {
                        candidate.indent < top_indent
                            || (candidate.indent == top_indent && !step_entry(candidate.text))
                    })
                    .map_or(rows.len(), |end| start + end);
                let triggers = &rows[start..end];
                privileged |= flow_has_privileged_event(value)
                    || (value.is_empty()
                        && triggers.first().is_some_and(|first| {
                            children(triggers, first.indent).any(|(_, trigger)| {
                                trigger
                                    .field()
                                    .is_some_and(|(key, _)| key == "pull_request_target")
                                    || trigger.text.strip_prefix("- ").is_some_and(|value| {
                                        unquote(strip_comment(value.trim()))
                                            == "pull_request_target"
                                    })
                            })
                        }));
            }
            Some(("jobs", "")) => {
                jobs = Some(&rows[index + 1..block_end(&rows, index + 1, top_indent)])
            }
            Some(("jobs", value)) if value != "{}" => {
                unsupported.get_or_insert(row.line);
            }
            _ => {}
        }
    }
    if let Some(jobs) = jobs
        && let Some(line) = check_jobs(jobs, file, privileged, findings, &mut unsupported)
        && !permissions
    {
        emit(findings, file, line, Rule::Permissions);
    }
    unsupported.map_or(Ok(()), Err)
}

fn scan(root: &Path, findings: &mut Vec<Finding>, skipped: &mut Vec<String>) -> Result<(), String> {
    use std::io::{ErrorKind, Read};

    let root = root.canonicalize().map_err(|e| e.to_string())?;
    let reader = CanonicalReadRoot::open(&root)?;
    let mut directory = root;
    for part in [".github", "workflows"] {
        directory.push(part);
        match directory.symlink_metadata() {
            Ok(metadata) if metadata.is_dir() => {}
            Ok(_) => return Ok(()),
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error.to_string()),
        }
    }
    if directory.canonicalize().ok().as_deref() != Some(&directory) {
        return Err("workflow directory changed before discovery".into());
    }
    let mut files = Vec::new();
    for (index, entry) in directory.read_dir().map_err(|e| e.to_string())?.enumerate() {
        if index == MAX_ENTRIES {
            return Err("workflow directory entry limit reached".into());
        }
        let entry = entry.map_err(|e| e.to_string())?;
        let path = entry.path();
        if matches!(
            path.extension().and_then(|ext| ext.to_str()),
            Some("yml" | "yaml")
        ) && entry.file_type().map_err(|e| e.to_string())?.is_file()
        {
            files.push(path);
        }
    }
    files.sort_unstable();
    let exceeded = files.len() > MAX_FILES;
    let mut unsupported = None;
    for path in files.into_iter().take(MAX_FILES) {
        let file = format!(
            "{WORKFLOWS}/{}",
            path.file_name().unwrap().to_string_lossy()
        );
        let read = (|| {
            let (input, metadata) = reader.file(&path).ok()?;
            if metadata.len() > MAX_BYTES {
                return None;
            }
            let mut text = String::new();
            let length = input.take(MAX_BYTES + 1).read_to_string(&mut text).ok()?;
            (length as u64 == metadata.len()).then_some(text)
        })();
        if let Some(text) = read {
            if let Err(line) = check_workflow(&text, &file, findings) {
                unsupported
                    .get_or_insert_with(|| format!("unsupported workflow syntax at {file}:{line}"));
                skipped.push(file);
            }
            if findings.len() == MAX_FINDINGS {
                return Err("workflow finding limit reached".into());
            }
        } else {
            skipped.push(file);
        }
    }
    reader.verify()?;
    if exceeded {
        Err("workflow file limit reached".into())
    } else if !skipped.is_empty() {
        Err(unsupported.unwrap_or_else(|| "unreadable, changed or oversized workflows".into()))
    } else {
        Ok(())
    }
}

pub(super) fn run(root: &Path) -> (EngineRun, Vec<Finding>) {
    let start = Instant::now();
    let mut findings = Vec::new();
    let mut skipped = Vec::new();
    let diagnostic = scan(root, &mut findings, &mut skipped).err();
    (
        EngineRun {
            engine: ENGINE_NAME.into(),
            unparsed_files: skipped,
            findings_count: findings.len(),
            duration_ms: start.elapsed().as_millis(),
            parse_error: diagnostic,
            timed_out: false,
        },
        findings,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn findings(text: &str) -> Vec<(String, u32)> {
        let mut findings = Vec::new();
        check_workflow(text, ".github/workflows/check.yaml", &mut findings).unwrap();
        findings
            .into_iter()
            .map(|finding| (finding.rule_id, finding.line.unwrap()))
            .collect()
    }

    #[test]
    fn privileged_workflow_with_pinned_actions_and_separate_data_is_clean() {
        let text = r#"'on': {pull_request_target: {types: [opened]}}
permissions: {}
jobs:
  signoff:
    permissions:
      pull-requests: write
    steps:
      # uses: fake-owner/fake-action@unstable
      - uses: fixture-owner/fixture-action@0123456789abcdef0123456789abcdef01234567
      - run: printf '%s\n' "$REQUEST_TITLE"
        env:
          REQUEST_TITLE: ${{ github.event.pull_request.title }}
"#;
        assert!(findings(text).is_empty());
    }

    #[test]
    fn findings_are_scoped_to_jobs_steps_and_privileged_events() {
        let text = r#"on:
  - pull_request_target
jobs:
  review:
    steps:
    - name: Select input
      uses: CHECKOUT@v1
      with:
        ref: ${{ github.event.pull_request.head.sha }} # fixture
    - run: |
        printf '%s\n' "$INPUT"
        printf '%s\n' "${{ github.event.issue.body }}"
    - uses: ./local
    - uses: docker://fixture/image:latest
  second:
    permissions: {}
    steps:
      - run: echo ${{ 'github.event.issue.body' }}
"#
        .replace("CHECKOUT", CHECKOUT_ACTION);
        assert_eq!(
            findings(&text),
            [
                ("vettalon.gha.unpinned-action".into(), 7),
                ("vettalon.gha.pull-request-target-unsafe".into(), 9),
                ("vettalon.gha.pull-request-target-unsafe".into(), 12),
                ("vettalon.gha.missing-permissions".into(), 4),
            ]
        );
        assert_eq!(
            findings(&text.replace("pull_request_target", "pull_request")).len(),
            2
        );
    }

    #[test]
    fn flow_trigger_matches_event_keys_only() {
        assert!(flow_has_privileged_event("[push, 'pull_request_target']"));
        assert!(flow_has_privileged_event(
            "{push: {}, pull_request_target: {types: [opened]}}"
        ));
        assert!(!flow_has_privileged_event(
            "{push: {branches: [pull_request_target]}}"
        ));
        assert!(!flow_has_privileged_event("pull_request_target_extra"));
    }

    #[test]
    fn checks_braces_in_expressions_and_head_ref_only_for_privileged_events() {
        let text = r#"on: pull_request_target
permissions: {}
jobs:
  review:
    steps:
      - run: echo "${{ format('{0}', github.event.pull_request.title) }}"
      - run: echo "${{ github.head_ref }}"
"#;
        assert_eq!(
            findings(text),
            [
                ("vettalon.gha.pull-request-target-unsafe".into(), 6),
                ("vettalon.gha.pull-request-target-unsafe".into(), 7),
            ]
        );
        assert!(findings(&text.replace("pull_request_target", "pull_request")).is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn resolves_aliased_repository_root_without_following_workflow_links() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("repo");
        let dir = root.join(WORKFLOWS);
        std::fs::create_dir_all(&dir).unwrap();
        let workflow = "jobs:\n  review:\n    steps: []\n";
        std::fs::write(dir.join("check.yml"), workflow).unwrap();
        let external = temp.path().join("outside.yml");
        std::fs::write(&external, workflow).unwrap();
        std::os::unix::fs::symlink(&external, dir.join("alias.yml")).unwrap();
        let alias = temp.path().join("repo-alias");
        std::os::unix::fs::symlink(&root, &alias).unwrap();

        let (result, findings) = run(&alias);
        assert!(result.parse_error.is_none(), "{result:?}");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].file, ".github/workflows/check.yml");

        std::fs::rename(&dir, temp.path().join("outside-workflows")).unwrap();
        std::os::unix::fs::symlink(temp.path().join("outside-workflows"), &dir).unwrap();
        let (result, findings) = run(&alias);
        assert!(result.parse_error.is_none(), "{result:?}");
        assert!(findings.is_empty());
    }

    #[test]
    fn reports_unsupported_workflow_structures_without_losing_supported_findings() {
        let fixtures = [
            ("alias.yml", "jobs: *shared\n"),
            ("anchored.yml", "jobs:\n  example: &job\n    steps: []\n"),
            ("empty.yml", ""),
            ("flow-job.yml", "jobs:\n  build: {steps: []}\n"),
            ("flow-jobs.yml", "jobs: {build: {steps: []}}\n"),
            (
                "flow-steps.yml",
                "jobs:\n  build:\n    steps: [{uses: fixture/other@branch}]\n",
            ),
            (
                "mixed.yml",
                "jobs:\n  known:\n    steps:\n      - uses: fixture/tool@branch\n  unknown: *shared\n",
            ),
            (
                "utf8.yml",
                "# Café 🛠\nname: Déploiement # café\njobs:\n  example:\n    steps:\n      - run: echo café\n",
            ),
        ];
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join(WORKFLOWS);
        std::fs::create_dir_all(&dir).unwrap();
        for (file, text) in fixtures {
            std::fs::write(dir.join(file), text).unwrap();
        }
        let (run, findings) = run(temp.path());
        let skipped: Vec<_> = run
            .unparsed_files
            .iter()
            .map(|file| file.rsplit('/').next().unwrap())
            .collect();
        assert_eq!(
            skipped,
            [
                "alias.yml",
                "anchored.yml",
                "flow-job.yml",
                "flow-jobs.yml",
                "flow-steps.yml",
                "mixed.yml"
            ]
        );
        assert!(
            run.parse_error
                .as_deref()
                .unwrap()
                .contains("unsupported workflow syntax")
        );
        assert!(
            findings
                .iter()
                .any(|finding| finding.file.ends_with("/mixed.yml")
                    && finding.rule_id == "vettalon.gha.unpinned-action")
        );
        assert!(
            findings
                .iter()
                .any(|finding| finding.file.ends_with("/utf8.yml")
                    && finding.rule_id == "vettalon.gha.missing-permissions")
        );
    }

    #[test]
    fn flow_collections_leave_permissions_undetermined() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join(WORKFLOWS);
        std::fs::create_dir_all(&dir).unwrap();
        let inputs = [
            (
                "block.yml",
                "jobs:\n  build:\n    permissions: {}\n    steps:\n      - run: echo ok\n",
                None,
            ),
            (
                "inline.yml",
                "jobs:\n  build: {permissions: {}, steps: [{run: echo ok}]}\n",
                Some(2),
            ),
            (
                "job.yml",
                "jobs:\n  build:\n    {permissions: {}, steps: [{run: echo ok}]}\n",
                Some(3),
            ),
            (
                "jobs.yml",
                "jobs:\n  {build: {permissions: {}, steps: [{run: echo ok}]}}\n",
                Some(2),
            ),
            (
                "inline-steps.yml",
                "jobs:\n  build:\n    steps: [{run: echo ok}]\n",
                Some(3),
            ),
            (
                "steps.yml",
                "jobs:\n  build:\n    steps:\n      [{run: echo ok}]\n",
                Some(4),
            ),
        ];
        for (file, text, line) in inputs {
            let path = dir.join(file);
            std::fs::write(&path, text).unwrap();
            let (result, findings) = run(temp.path());
            match line {
                Some(line) => {
                    let relative = format!("{WORKFLOWS}/{file}");
                    assert_eq!(result.unparsed_files, [relative.as_str()]);
                    assert_eq!(
                        result.parse_error.as_deref(),
                        Some(format!("unsupported workflow syntax at {relative}:{line}").as_str())
                    );
                }
                None => {
                    assert!(result.unparsed_files.is_empty());
                    assert!(result.parse_error.is_none());
                }
            }
            assert!(findings.is_empty(), "{file}: {findings:?}");
            std::fs::remove_file(path).unwrap();
        }
    }

    #[test]
    fn scans_only_regular_direct_workflows() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let dir = root.join(WORKFLOWS);
        std::fs::create_dir_all(dir.join("nested")).unwrap();
        let text = "jobs:\n  review:\n    steps: []\n";
        for file in [
            ".github/workflows/check.yml",
            ".github/workflows/nested/ignored.yml",
            ".github/workflows/ignored.txt",
            "unrelated-lock.yaml",
        ] {
            std::fs::write(root.join(file), text).unwrap();
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink(root.join("unrelated-lock.yaml"), dir.join("link.yaml"))
            .unwrap();
        std::fs::write(dir.join("large.yml"), vec![b'a'; MAX_BYTES as usize + 1]).unwrap();
        let (run, findings) = run(&root);
        assert_eq!(run.unparsed_files, [".github/workflows/large.yml"]);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].file, ".github/workflows/check.yml");
    }
}
