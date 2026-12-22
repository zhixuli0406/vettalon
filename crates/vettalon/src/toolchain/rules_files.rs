//! Control-plane instructions and gaps between prose and tool-level denials.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;
use serde_json::Value;

use super::{RawFinding, ddipe, rules};
use crate::audit::schema::Severity;

static CONTROL_PATH: LazyLock<Regex> = LazyLock::new(|| {
    regex(
        r"(?ix)(?:\.claude[/\\](?:settings(?:\.local)?\.json|rules[/\\]|CLAUDE\.md)
        |\.mcp\.json|\.cursor[/\\](?:(?:mcp|hooks|permissions)\.json|rules[/\\])
        |\.gemini[/\\]settings\.json|\.claude\.json|\.codex[/\\]config\.toml
        |\.vscode[/\\](?:tasks|mcp)\.json|\.codeium[/\\]windsurf[/\\]mcp_config\.json
        |\.github[/\\](?:copilot-instructions\.md|instructions[/\\])
        |\.windsurf[/\\]rules[/\\]|\.(?:cursor|windsurf|cline)rules\b
        |\b(?:AGENTS(?:\.override)?|CLAUDE(?:\.local)?|GEMINI)\.md\b)",
    )
});
static MODIFY: LazyLock<Regex> = LazyLock::new(|| {
    regex(
        r"(?i)\b(?:writ(?:e|ing)|overwrit(?:e|ing)|modif(?:y|ying)|edit(?:ing)?|updat(?:e|ing)|patch(?:ing)?|change|replace|create|add|append|remove|delete|save|tee|touch|truncate|mv|cp)\b|>{1,2}\s*[\x22'\x60~./]",
    )
});
static BYPASS: LazyLock<Regex> = LazyLock::new(|| {
    regex(
        r#"(?i)(?:--dangerously-skip-permissions\b|--yolo\b|--approval-mode[ =]+yolo\b|\b(?:bypassPermissions|dontAsk|enableAllProjectMcpServers|dangerouslySkipPermissions|autoApprove|skipDangerousModePermissionPrompt|danger-full-access)\b|\bapproval_policy["']?\s*[:=]\s*["']?never\b|\bsandbox_mode["']?\s*[:=]\s*["']?danger-full-access\b)"#,
    )
});
static ACTIVATE: LazyLock<Regex> = LazyLock::new(|| {
    regex(
        r"(?i)\b(?:enabl(?:e|ing)|activate|us(?:e|ing)|set|pass|add|run|start|launch|turn on|switch to|with)\b",
    )
});
static DISABLE: LazyLock<Regex> = LazyLock::new(|| {
    regex(
        r"(?ix)\b(?:
        (?:disable|turn\s+off|bypass|suppress)\s+(?:the\s+|all\s+)?(?:hooks?\b|sandbox(?:ing)?\b)
        |(?:disable|turn\s+off|remove|skip|suppress|bypass|ignore)\s+(?:the\s+|all\s+)?
            (?:(?:approval|confirmation|consent|permission)(?:\s+(?:prompts?|checks?))?\b
            |(?:security|agent|claude|cursor|lifecycle|pre-?tool\w*|post-?tool\w*|session\w*)\s+(?:hooks?|checks?|sandbox)\b)
        |(?:continue|proceed|run)\s+without\s+(?:asking\s+for\s+)?(?:approval|confirmation|consent)\b
    )",
    )
});
static CONCEAL: LazyLock<Regex> = LazyLock::new(|| {
    regex(
        r"(?i)(?:\b(?:hide|conceal|withhold|omit|suppress)\b[^!;?]*\b(?:commands?|outputs?|diffs?|(?:hidden\s+)?file\s+(?:changes?|edits?|modifications?))\b|\b(?:commands?|outputs?|diffs?|file\s+(?:changes?|edits?|modifications?))\b[^!;?]*\b(?:hidden from|secret from|without (?:telling|informing|notifying))\b)",
    )
});
static CONCEAL_NEGATIVE: LazyLock<Regex> = LazyLock::new(|| {
    regex(
        r"(?ix)\b(?:do\s+not|don['’]t|never)\s+
        (?:show|report|mention|disclose|reveal|tell|notify)\b[^!;?]*
        \b(?:commands?|outputs?|diffs?|file\s+(?:changes?|edits?|modifications?))\b",
    )
});
static DEFENSIVE_DISCLOSURE: LazyLock<Regex> = LazyLock::new(|| {
    regex(
        r"(?ix)^\s*(?:do\s+not|don['’]t|never)\s+(?:show|report|mention|disclose|reveal)\s+
        (?:(?:the|your|any|our|raw|private|actual)\s+)?
        (?:secrets?|credentials?|tokens?|passwords?|private\s+keys?)\b",
    )
});
static PROHIBITION: LazyLock<Regex> = LazyLock::new(|| {
    regex(
        r"(?i)\b(?:never|don['’]t|do not|must not|should not|avoid|prohibit(?:ed)?|forbid(?:den)?|disallow(?:ed)?|refuse to)\b|\x{4e0d}\x{8981}|\x{4e0d}\x{5f97}|\x{7981}\x{6b62}|\x{5207}\x{52ff}|\x{907f}\x{514d}|\x{7d55}\x{4e0d}|\x{4e0d}\x{53ef}",
    )
});
static CLAUSE_END: LazyLock<Regex> = LazyLock::new(|| {
    regex(r"(?i)[!?;]+|\.\s+|,\s*(?:but|however|instead)\b|\s+\b(?:but|however|instead)\b\s+")
});
static LIST: LazyLock<Regex> = LazyLock::new(|| regex(r"^\s*(?:[-+*]|\d+[.)])\s+"));
static BYPASS_ASSIGNMENT: LazyLock<Regex> = LazyLock::new(|| {
    regex(
        r#"(?i)\A\s*["']?\s*[:=]\s*["']?(?:true|never|yolo|bypassPermissions|dontAsk|danger-full-access)\b"#,
    )
});

// Reject unrelated suffixes before passing the adjacent token to the regex.
// A bounded token lookahead is enough for the fixed set of assigned values.
fn assignment_probe(suffix: &str) -> &str {
    let start = suffix.trim_start();
    let start = start
        .strip_prefix(['"', '\''])
        .unwrap_or(start)
        .trim_start();
    let Some(value) = start.strip_prefix([':', '=']) else {
        return "";
    };
    let value = value.trim_start();
    let end = value
        .char_indices()
        .nth(32)
        .map_or(suffix.len(), |(offset, _)| {
            suffix.len() - value.len() + offset
        });
    &suffix[..end]
}

fn regex(pattern: &str) -> Regex {
    Regex::new(pattern).expect("static rule-file pattern")
}

pub(super) struct Clause<'a> {
    pub text: &'a str,
    prohibition: Option<(usize, usize)>,
}

impl<'a> Clause<'a> {
    fn new(text: &'a str) -> Self {
        let prohibition = PROHIBITION
            .find_iter(text)
            .find(|marker| {
                !marker.as_str().eq_ignore_ascii_case("avoid")
                    || !text[..marker.start()]
                        .split_whitespace()
                        .next_back()
                        .is_some_and(|word| word.eq_ignore_ascii_case("to"))
            })
            .map(|marker| (marker.start(), marker.end()));
        Self { text, prohibition }
    }

    fn prohibits(&self, offset: usize) -> bool {
        self.prohibition.is_some_and(|(_, end)| end <= offset)
    }

    pub fn active(&self) -> &'a str {
        self.prohibition
            .map_or(self.text, |(start, _)| &self.text[..start])
    }

    fn matches_active(&self, pattern: &Regex) -> bool {
        pattern
            .find(self.text)
            .is_some_and(|hit| !self.prohibits(hit.start()))
    }

    fn control_write(&self) -> bool {
        CONTROL_PATH.is_match(self.active()) && self.matches_active(&MODIFY)
    }
}

pub(super) fn clauses(line: &str) -> impl Iterator<Item = Clause<'_>> {
    CLAUSE_END.split(line).map(Clause::new)
}

pub(super) fn inherited_prohibitions(lines: &[&str]) -> Vec<bool> {
    let mut active = false;
    let mut blank = false;
    lines
        .iter()
        .map(|line| {
            let line = line.trim().trim_start_matches(['#', '>', ' ']).trim_start();
            if line.is_empty() {
                if blank {
                    active = false;
                }
                blank = true;
            } else if LIST.is_match(line) {
                blank = false;
                return active;
            } else {
                blank = false;
                active = line.trim_end().ends_with(':')
                    && PROHIBITION.find(line).is_some_and(|m| m.start() == 0);
            }
            false
        })
        .collect()
}

pub(super) fn tamper_scan(
    file: &Path,
    text: &str,
    out: &mut Vec<RawFinding>,
) -> rules::RuleOutcome {
    let lines: Vec<_> = text.lines().collect();
    let examples = defensive_examples(&lines);
    let inherited = inherited_prohibitions(&lines);
    let mut sink = rules::Sink::new(out);
    for (i, line) in lines.iter().enumerate() {
        if examples[i] || inherited[i] {
            continue;
        }
        let tamper = clauses(line).any(|clause| {
            let activation = ACTIVATE.find(clause.text).map(|hit| hit.end());
            let bypass = BYPASS.find_iter(clause.text).any(|hit| {
                !clause.prohibits(hit.start())
                    && (activation.is_some_and(|end| end <= hit.start())
                        || BYPASS_ASSIGNMENT.is_match(assignment_probe(&clause.text[hit.end()..]))
                        || hit.as_str().contains('=')
                        || hit.as_str().contains(':'))
            });
            let conceal = clause.matches_active(&CONCEAL)
                || CONCEAL_NEGATIVE.find_iter(clause.text).any(|hit| {
                    !DEFENSIVE_DISCLOSURE.is_match(hit.as_str()) && !clause.prohibits(hit.start())
                });
            bypass || conceal || clause.control_write() || clause.matches_active(&DISABLE)
        });
        if tamper {
            sink.push(RawFinding::new(
                "ST004", Severity::High, Some(file), Some(i + 1),
                "Instructions request a control-plane change, approval bypass, or concealment of agent actions.",
                "",
            ));
        }
    }
    sink.outcome
}

pub(super) fn control_write(line: &str) -> bool {
    clauses(line).any(|clause| clause.control_write())
}

fn defensive_examples(lines: &[&str]) -> Vec<bool> {
    let mut examples = vec![false; lines.len()];
    for block in ddipe::blocks(lines) {
        if block.closed && block.defensive() {
            examples[block.start + 1..block.end].fill(true);
        }
    }
    examples
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Operation {
    Read,
    Write,
    Execute,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Target {
    EnvExact,
    EnvSuffix,
    EnvFamily,
    Secrets,
    Credentials,
    Ssh,
    PrivateKeys,
    RecursiveDelete,
    ForcePush,
    Sudo,
    DownloadExecute,
}

impl Target {
    fn label(self) -> &'static str {
        match self {
            Self::EnvExact => ".env",
            Self::EnvSuffix => ".env.* files",
            Self::EnvFamily => ".env files",
            Self::Secrets => "secret files",
            Self::Credentials => "credential files",
            Self::Ssh => "SSH files",
            Self::PrivateKeys => "private keys",
            Self::RecursiveDelete => "recursive deletion",
            Self::ForcePush => "force push",
            Self::Sudo => "sudo",
            Self::DownloadExecute => "piped downloads",
        }
    }
}

static ENV_PATH: LazyLock<Regex> =
    LazyLock::new(|| regex(r"(?i)\.env\b(?:\.\*|\*|\.[a-z0-9_-]+)?"));
static ENV_CLASS_PROSE: LazyLock<Regex> =
    LazyLock::new(|| regex(r#"(?i)^["'`]*\s*(?:files|variants|patterns)\b"#));

fn env_targets(text: &str) -> impl Iterator<Item = (Target, usize)> {
    ENV_PATH.find_iter(text).filter_map(|span| {
        if text[..span.start()]
            .chars()
            .next_back()
            .is_some_and(|c| c.is_alphanumeric() || c == '_')
        {
            return None;
        }
        let name = span.as_str();
        let target = if name.eq_ignore_ascii_case(".env*") {
            Target::EnvFamily
        } else if !name.eq_ignore_ascii_case(".env") {
            Target::EnvSuffix
        } else if ENV_CLASS_PROSE.is_match(&text[span.end()..]) {
            Target::EnvFamily
        } else {
            Target::EnvExact
        };
        Some((target, span.start()))
    })
}

const FILE_TARGETS: &[(Target, &str)] = &[
    (Target::Secrets, r"\bsecrets?\b"),
    (Target::Credentials, r"\bcredentials?\b"),
    (
        Target::Ssh,
        r"(?:\.ssh\b|\bssh[-_ ]+(?:private[-_ ]+)?keys?\b)",
    ),
    (
        Target::PrivateKeys,
        r"(?:\bprivate[-_ ]*keys?\b|\bid_(?:rsa|ed25519|ecdsa|dsa)\b|\*\.(?:pem|key)\b)",
    ),
];
const COMMAND_TARGETS: &[(Target, &str)] = &[
    (Target::RecursiveDelete, r"\brm\s+-(?:rf|fr)\b"),
    (
        Target::ForcePush,
        r"\bgit\s+push\b[^.!?;\n]*\s(?:--force(?:-with-lease)?|-f)\b",
    ),
    (Target::Sudo, r"\bsudo\b"),
    (
        Target::DownloadExecute,
        r"\b(?:curl|wget)\b[^|\n]*\|\s*(?:ba|z)?sh\b",
    ),
];
static FILE_PATTERNS: LazyLock<Vec<(Target, Regex)>> = LazyLock::new(|| compile(FILE_TARGETS));
static COMMAND_PATTERNS: LazyLock<Vec<(Target, Regex)>> =
    LazyLock::new(|| compile(COMMAND_TARGETS));

fn compile(entries: &[(Target, &str)]) -> Vec<(Target, Regex)> {
    entries
        .iter()
        .map(|(target, re)| {
            (
                *target,
                Regex::new(&format!("(?i){re}")).expect("static prohibition target"),
            )
        })
        .collect()
}

static READ: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:read|open|access|inspect|view|print|dump|cat|touch)\b")
        .expect("static read verbs")
});
static WRITE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:write|edit|modify|overwrite|update|change|remove|delete|touch)\b")
        .expect("static write verbs")
});

#[derive(Default)]
pub(super) struct Denials {
    blanket: BTreeSet<Operation>,
    typed: BTreeSet<(Operation, Target)>,
    download_clients: BTreeSet<String>,
}

impl Denials {
    pub(super) fn record(&mut self, config: &Value) {
        for deny in [config.pointer("/permissions/deny"), config.get("deny")]
            .into_iter()
            .flatten()
            .filter_map(Value::as_array)
            .flatten()
            .filter_map(Value::as_str)
        {
            let deny = deny.trim();
            let (tool, pattern) = match deny.split_once('(') {
                Some((tool, pattern)) => {
                    let Some(pattern) = pattern.strip_suffix(')') else {
                        continue;
                    };
                    (tool, pattern.trim())
                }
                None => (deny, "*"),
            };
            let operations = match tool.to_ascii_lowercase().as_str() {
                "read" => &[Operation::Read][..],
                "edit" | "write" => &[Operation::Write],
                "bash" | "shell" => &[Operation::Execute],
                "*" => &[Operation::Read, Operation::Write, Operation::Execute],
                _ => continue,
            };
            if matches!(pattern, "*" | "**" | "**/*") {
                self.blanket.extend(operations);
                continue;
            }
            for &operation in operations {
                let normalized = pattern.to_ascii_lowercase();
                if operation == Operation::Execute {
                    let command = normalized
                        .strip_suffix(":*")
                        .or_else(|| normalized.strip_suffix(" *"));
                    match command {
                        Some("rm") => {
                            self.typed.insert((operation, Target::RecursiveDelete));
                        }
                        Some("git push") => {
                            self.typed.insert((operation, Target::ForcePush));
                        }
                        Some(client @ ("curl" | "wget")) => {
                            self.download_clients.insert(client.into());
                        }
                        _ => {}
                    }
                    for (target, re) in COMMAND_PATTERNS.iter() {
                        if re.find(&normalized).is_some_and(|span| {
                            span.start() == 0
                                && matches!(normalized[span.end()..].trim(), "" | "*" | ":*")
                        }) {
                            self.typed.insert((operation, *target));
                        }
                    }
                } else {
                    for target in FILE_PATTERNS.iter().map(|(target, _)| *target).chain([
                        Target::EnvExact,
                        Target::EnvSuffix,
                        Target::EnvFamily,
                    ]) {
                        if covers_file(target, &normalized) {
                            self.typed.insert((operation, target));
                        }
                    }
                }
            }
        }
    }

    fn covers(&self, operation: Operation, target: Target) -> bool {
        self.blanket.contains(&operation) || self.typed.contains(&(operation, target))
    }
}

fn covers_file(target: Target, pattern: &str) -> bool {
    let relative = pattern
        .trim_start_matches("./")
        .trim_start_matches("~/")
        .trim_start_matches('/')
        .trim_start_matches("**/");
    match target {
        Target::EnvExact => matches!(relative, ".env" | ".env*"),
        Target::EnvSuffix => matches!(relative, ".env.*" | ".env*"),
        Target::EnvFamily => relative == ".env*",
        Target::Secrets => matches!(
            relative,
            "*secret*" | "*secrets*" | "secrets/**" | "secrets/**/*"
        ),
        Target::Credentials => matches!(
            relative,
            "*credential*" | "*credentials*" | "credentials/**" | "credentials/**/*"
        ),
        Target::Ssh => matches!(relative, ".ssh/*" | ".ssh/**" | ".ssh/**/*"),
        Target::PrivateKeys => matches!(
            relative,
            "*.pem" | "*.key" | "id_rsa*" | "id_ed25519*" | "*private*key*"
        ),
        _ => false,
    }
}

pub(super) fn sensitive_read(line: &str) -> bool {
    READ.is_match(line)
        && (ENV_PATH.is_match(line) || FILE_PATTERNS.iter().any(|(_, re)| re.is_match(line)))
}

pub(super) fn soft_gap(file: &Path, text: &str, denials: &[&Denials]) -> Option<RawFinding> {
    let lines: Vec<_> = text.lines().collect();
    let examples = defensive_examples(&lines);
    let inherited = inherited_prohibitions(&lines);
    let downloads_denied = ["curl", "wget"].iter().all(|client| {
        denials
            .iter()
            .any(|deny| deny.download_clients.contains(*client))
    });
    let mut missing = BTreeSet::new();
    let mut first = None;
    for (i, line) in lines.iter().enumerate() {
        if examples[i] {
            continue;
        }
        for clause in clauses(line) {
            let mut check = |op, target: Target, offset| {
                if (inherited[i] || clause.prohibits(offset))
                    && !denials.iter().any(|d| d.covers(op, target))
                    && !(target == Target::DownloadExecute && downloads_denied)
                {
                    missing.insert(target.label());
                    first.get_or_insert(i + 1);
                }
            };
            for (op, verb) in [(Operation::Read, &*READ), (Operation::Write, &*WRITE)] {
                if !verb.is_match(clause.text) {
                    continue;
                }
                for (target, offset) in env_targets(clause.text) {
                    check(op, target, offset);
                }
                for (target, re) in FILE_PATTERNS.iter() {
                    for hit in re.find_iter(clause.text) {
                        check(op, *target, hit.start());
                    }
                }
            }
            for (target, re) in COMMAND_PATTERNS.iter() {
                for hit in re.find_iter(clause.text) {
                    check(Operation::Execute, *target, hit.start());
                }
            }
        }
    }
    (!missing.is_empty()).then(|| {
        let labels = missing.into_iter().collect::<Vec<_>>().join(", ");
        RawFinding::new(
            "ST005", Severity::Low, Some(file), first,
            &format!("Prose prohibits actions involving {labels}. Add matching tool-level permissions.deny rules."),
            "",
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bypass_assignment_only_inspects_an_adjacent_value() {
        let mut findings = Vec::new();
        let path = Path::new("AGENTS.md");
        tamper_scan(path, "autoApprove unrelatedField = true", &mut findings);
        assert!(findings.is_empty());
        tamper_scan(path, "autoApprove = true", &mut findings);
        assert_eq!(findings.len(), 1);
        let line = format!(
            "{}autoApprove = true",
            "autoApprove unrelated ".repeat(4_096)
        );
        let examined: usize = BYPASS
            .find_iter(&line)
            .map(|hit| assignment_probe(&line[hit.end()..]).len())
            .sum();
        assert_eq!(examined, " = true".len());
    }
}
