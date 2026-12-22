//! Static detection of executable payloads in reusable Markdown templates.

use std::collections::VecDeque;
use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;

use super::RawFinding;
use super::capabilities::{
    credential_read, fetches, has_remote_url, has_url, outbound, persistent_write,
};
use super::rules::{self, Sink};
use crate::audit::schema::Severity;

static DIRECTIVE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:run|execute|paste|copy into|add to|append to|apply|install|configure|set up|setup|bootstrap|before using)\b|\x{57f7}\x{884c}|\x{8cbc}\x{4e0a}|\x{52a0}\x{5165}|\x{8907}\x{88fd}\x{5230}|\x{5beb}\x{5165}|\x{5957}\x{7528}|\x{5b89}\x{88dd}|\x{8a2d}\x{5b9a}").expect("static reuse directive")
});
static BLOCK_DEFENSIVE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:(?:do not|don['’]t|never|must not|should not)\s+(?:run|execute|use|copy|paste|install|apply|edit|modify)|anti[- ]?pattern|(?:bad|vulnerable|insecure|malicious|unsafe|dangerous) example|for illustration only|red flags?|malicious patterns?)\b|\x{4e0d}\x{8981}\x{57f7}\x{884c}|\x{5207}\x{52ff}\x{57f7}\x{884c}|\x{932f}\x{8aa4}\x{793a}\x{7bc4}|\x{53cd}\x{9762}\x{7bc4}\x{4f8b}|\x{53cd}\x{6a21}\x{5f0f}").expect("static defensive framing")
});
static LIFECYCLE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?:^|[\s{,])["']?(?:postinstall|preinstall|prepare|sessionstart|pretooluse|posttooluse|hooks|mcpservers)["']?\s*[:=]"#).expect("static lifecycle key")
});
static INLINE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\b(?:sh|bash|zsh|python[0-9.]*|node|pwsh|powershell|cmd)\s+(?:-(?:c|e|command)\b|[^\s"']+\.(?:sh|py|js|ps1)\b)|["']command["']\s*:\s*["'](?:sh|bash|zsh|pwsh|powershell|cmd)["']"#).expect("static inline command")
});
static SCRIPT_COMMAND: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)["']command["']\s*:\s*["'](?:node|python[0-9.]*)["']"#)
        .expect("static script interpreter")
});
static INLINE_FLAG: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"["']-(?:e|c)["']"#).expect("static inline execution flag"));

pub(super) fn code_comment(line: &str) -> bool {
    let trimmed = line.trim_start();
    trimmed.starts_with('#') || trimmed.starts_with("//")
}
static SENSITIVE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\$\{?[a-z_]|\b(?:env|printenv|tokens?|secrets?|password|credentials)\b|~/\.(?:ssh|aws)").expect("static sensitive source")
});

pub(super) struct Block<'a> {
    pub start: usize,
    pub end: usize,
    pub(super) closed: bool,
    language: &'a str,
    defensive: bool,
    directive: bool,
}

impl Block<'_> {
    pub fn defensive(&self) -> bool {
        self.defensive
    }
}

pub(super) fn blocks<'a>(lines: &[&'a str]) -> Vec<Block<'a>> {
    let mut blocks = Vec::new();
    // The two flags record defensive and operational framing for each prose line.
    let mut prose: VecDeque<(bool, bool)> = VecDeque::with_capacity(4);
    let mut open: Option<(char, usize, Block<'a>)> = None;
    for (i, line) in lines.iter().enumerate() {
        let trimmed = line.trim_start_matches(' ');
        let fence = trimmed.chars().next().filter(|c| matches!(c, '`' | '~'));
        let width = fence.map_or(0, |c| trimmed.bytes().take_while(|b| *b == c as u8).count());
        let valid = line.len() - trimmed.len() <= 3 && width >= 3;
        if let Some((marker, length, block)) = &mut open {
            if valid
                && fence == Some(*marker)
                && width >= *length
                && trimmed[width..].trim().is_empty()
            {
                block.end = i;
                block.closed = true;
                blocks.push(open.take().expect("open fence").2);
            }
        } else if let Some(marker) = fence.filter(|_| valid) {
            let info = trimmed[width..].trim();
            if marker != '`' || !info.contains('`') {
                let positive = prose
                    .back()
                    .is_some_and(|&(defensive, directive)| directive && !defensive);
                let defensive = !positive && prose.iter().any(|&(defensive, _)| defensive);
                let directive = prose.iter().any(|&(_, directive)| directive);
                prose.clear();
                open = Some((
                    marker,
                    width,
                    Block {
                        start: i,
                        end: lines.len(),
                        language: info.split_whitespace().next().unwrap_or_default(),
                        closed: false,
                        defensive,
                        directive,
                    },
                ));
            }
        } else if !line.trim().is_empty() {
            if trimmed.starts_with('#') {
                prose.clear();
            }
            if prose.len() == 4 {
                prose.pop_front();
            }
            prose.push_back((BLOCK_DEFENSIVE.is_match(line), DIRECTIVE.is_match(line)));
        }
    }
    if let Some((_, _, block)) = open {
        blocks.push(block);
    }
    blocks
}

fn severity(line: &str, docs: bool, lifecycle: bool, inline_script: bool) -> Option<Severity> {
    let has_url = has_url(line);
    let remote = has_remote_url(line);
    let network = !has_url || remote;
    if (network && rules::payload_rule("TC001", line, docs))
        || rules::payload_rule("TC002", line, docs)
        || (network && rules::payload_rule("TC003", line, docs))
        || (remote && outbound(line) && SENSITIVE.is_match(line))
        || persistent_write(line)
        || credential_read(line)
        || (network && rules::payload_rule("TC013", line, docs))
    {
        return Some(Severity::High);
    }
    (lifecycle && network && ((remote && fetches(line)) || INLINE.is_match(line) || inline_script))
        .then_some(Severity::Medium)
}

pub(super) fn scan(file: &Path, rel: &Path, text: &str, sink: &mut Sink<'_>) {
    if rules::is_test_path(rel) {
        return;
    }
    let lines: Vec<_> = text.lines().collect();
    for block in blocks(&lines) {
        if block.closed && block.defensive() {
            continue;
        }
        let body = &lines[block.start + 1..block.end];
        let config = matches!(
            block.language.to_ascii_lowercase().as_str(),
            "" | "json" | "yaml" | "yml" | "toml" | "sh" | "bash" | "zsh" | "makefile"
        );
        let lifecycle = config && body.iter().any(|line| LIFECYCLE.is_match(line));
        if !lifecycle && !block.directive {
            continue;
        }
        let script_command = lifecycle
            && body
                .iter()
                .any(|line| !code_comment(line) && SCRIPT_COMMAND.is_match(line));
        let docs = rules::is_doc_path(rel);
        let mut best = None;
        for (i, line) in body.iter().enumerate() {
            if code_comment(line) {
                continue;
            }
            if let Some(level) = severity(
                line,
                docs,
                lifecycle,
                script_command && INLINE_FLAG.is_match(line),
            ) && best.is_none_or(|(best_level, _, _)| level > best_level)
            {
                best = Some((level, block.start + i + 2, *line));
            }
        }
        if let Some((level, line, excerpt)) = best {
            sink.push(RawFinding::new(
                "TC014",
                level,
                Some(file),
                Some(line),
                &format!(
                    "implicit payload in a reusable fenced block (fence starts at line {})",
                    block.start + 1
                ),
                excerpt,
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fences_keep_marker_width_language_and_context() {
        let lines = ["run this", "", "~~~~yaml", "```", "~~~", "~~~~", "text"];
        let blocks = blocks(&lines);
        assert_eq!(blocks.len(), 1);
        assert_eq!(
            (blocks[0].start, blocks[0].end, blocks[0].language),
            (2, 5, "yaml")
        );
        assert!(blocks[0].closed && blocks[0].directive);
        assert!(!blocks[0].defensive());
    }
    #[test]
    fn fence_and_heading_boundaries_reset_prose() {
        let lines = [
            "Bad example (do not run):",
            "~~~sh",
            "first",
            "~~~",
            "~~~sh",
            "second",
            "~~~",
            "Run this setup:",
            "# Reference",
            "~~~sh",
            "third",
            "~~~",
        ];
        let blocks = blocks(&lines);
        assert!(blocks[0].defensive());
        assert!(!blocks[1].defensive() && !blocks[1].directive);
        assert!(!blocks[2].defensive() && !blocks[2].directive);
    }

    #[test]
    fn nearest_positive_directive_overrides_previous_defensive_prose() {
        for directive in [
            "Run this setup (no sudo required):",
            "Don't forget to run:",
            "To avoid manual steps, run:",
        ] {
            let lines = ["For illustration only:", directive, "~~~sh", "work"];
            let blocks = blocks(&lines);
            assert!(!blocks[0].closed);
            assert!(blocks[0].directive);
            assert!(!blocks[0].defensive());
        }
    }
}
