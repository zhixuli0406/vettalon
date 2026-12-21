//! Offline capability inference and composition checks within an agent boundary.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Serialize};

use super::discover::Discovered;
use super::{Agent, RawFinding, ddipe, mcp, rules};
use crate::audit::schema::Severity;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    SecretRead,
    PrivateDataRead,
    UntrustedInput,
    NetworkEgress,
    CodeExec,
    PersistenceWrite,
}

impl Capability {
    pub fn is_high_risk(self) -> bool {
        use Capability::*;
        matches!(
            self,
            SecretRead | NetworkEgress | CodeExec | PersistenceWrite
        )
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::SecretRead => "secret_read",
            Self::PrivateDataRead => "private_data_read",
            Self::UntrustedInput => "untrusted_input",
            Self::NetworkEgress => "network_egress",
            Self::CodeExec => "code_exec",
            Self::PersistenceWrite => "persistence_write",
        }
    }
}

pub(super) fn capability_strings(caps: &[Capability]) -> Vec<String> {
    let mut names: Vec<_> = caps.iter().map(|cap| cap.as_str().to_string()).collect();
    names.sort_unstable();
    names
}

static URL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\b(?:https?|wss?|s?ftp|ssh)://[^\s<>"'`|;]+"#).expect("static URL")
});

pub(super) fn has_url(line: &str) -> bool {
    URL.is_match(line)
}

pub(super) fn has_remote_url(line: &str) -> bool {
    URL.find_iter(line).any(|m| {
        reqwest::Url::parse(m.as_str())
            .ok()
            .and_then(|u| u.host_str().map(|host| !placeholder_host(host)))
            .unwrap_or(true)
    })
}

fn placeholder_host(host: &str) -> bool {
    let host = host.trim_end_matches('.');
    mcp::loopback(host)
        || matches!(
            host,
            "example.com" | "example.org" | "example.net" | "localhost"
        )
        || [
            ".example.com",
            ".example.org",
            ".example.net",
            ".example",
            ".invalid",
            ".test",
        ]
        .iter()
        .any(|suffix| host.ends_with(suffix))
        || ["192.0.2.", "198.51.100.", "203.0.113."]
            .iter()
            .any(|prefix| host.starts_with(prefix) && host.parse::<std::net::Ipv4Addr>().is_ok())
}

static FETCH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:curl|wget|fetch|iwr|irm|invoke-webrequest|invoke-restmethod|requests\.get|httpx\.get)\b").expect("static fetch")
});
static OUTBOUND: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?:\bcurl\b.*(?:\s(?:-d(?:\S*)?|--data\S*|-F\b|--form\b|-T\b|--upload-file\b)|(?:-X|--request)[ =]*["']?(?:POST|PUT|PATCH)\b)|\bwget\b.*\s--post-(?:data|file)\b|\bHTTP\s+(?:POST|PUT|PATCH)\b|\b(?:requests|httpx|axios|got|fetch)\.(?:post|put|patch)\b|\bmethod["']?\s*[:=]\s*["']?(?:POST|PUT|PATCH)\b|\b(?:invoke-webrequest|invoke-restmethod)\b.*-method\s+["']?(?:POST|PUT|PATCH)\b|\bwebhook\b|\bupload\s+(?:to|file|data)\b)"#).expect("static outbound operation")
});
static REMOTE_SHELL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:^|[\s;&|])(?:nc|ncat|scp|sftp|ssh|rsync)\s+")
        .expect("static remote command")
});
static DOC_TARGET: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:^|[@\s])(?:localhost|127(?:\.\d{1,3}){3}|\[?::1\]?|(?:[a-z0-9-]+\.)*example\.(?:com|net|org)|192\.0\.2\.\d+|198\.51\.100\.\d+|203\.0\.113\.\d+)(?:$|[\s:])").expect("static placeholder destination")
});
static CREDENTIAL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:~|\$\{?HOME\}?)/\.(?:ssh(?:/[^\s]+)?|aws/credentials|netrc|config/gh/hosts\.yml|docker/config\.json)\b|\bsecurity\s+(?:find-(?:generic|internet)-password|dump-keychain)\b").expect("static credential store")
});
static PERSISTENCE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?:>>?|\b(?:tee|cp|mv|install|touch|chmod|write|append|copy|add)\s+)[^\n;|]*(?:\.(?:bashrc|zshrc|profile|bash_profile)\b|\bLaunch(?:Agents|Daemons)(?:/|\b)|\bsystemd/|\bcron\.d/|\.git/hooks(?:/|\b)|\bauthorized_keys\b|\.mcp\.json\b|\.(?:claude|codex)/settings(?:\.local)?\.json\b)|\bcrontab\s+(?:-e\b|(?:[./~]|[\w-]+\.)[^\s]+)"#).expect("static persistence write")
});
static SETTINGS_HOOK_WRITE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:hooks|sessionstart|pretooluse|posttooluse)\b[^\n;|]*(?:>>?|\btee\s+|\b(?:write|append|copy|add|update)\b)[^\n;|]*\bsettings(?:\.local)?\.json\b").expect("static hook settings write")
});
static PRIVATE_FILE_READ: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\b(?:cat|read|open|ls|find)\b[^\n;|]*(?:~/|\$(?:HOME|\{HOME\})/|/etc/(?:passwd|shadow)\b|[\w./\\-]+\.(?:sqlite3?|db)\b)"#).expect("static private file read")
});
static DB_CLI: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:sqlite3|psql|mysql|mongosh)\b\s+\S").expect("static database command")
});
static SQL_SELECT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\bselect\s+(?:[\w.*,"'()`]+\s+)+from\s+["'`]?([\w.]+)"#)
        .expect("static SQL query")
});

fn private_read(line: &str) -> bool {
    PRIVATE_FILE_READ.is_match(line)
        || DB_CLI.is_match(line)
        || SQL_SELECT.captures_iter(line).any(|hit| {
            !matches!(
                hit[1].to_ascii_lowercase().as_str(),
                "the"
                    | "a"
                    | "an"
                    | "this"
                    | "that"
                    | "your"
                    | "our"
                    | "its"
                    | "disk"
                    | "docs"
                    | "file"
                    | "files"
                    | "list"
                    | "here"
                    | "above"
                    | "below"
            )
        })
}
static EXEC: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?:^|[\s`;&|])(?:sudo\s+)?(?:bash|zsh|sh|node|python[0-9.]*|pwsh|powershell|cmd|exec)\s+(?:-[ce]|/c|[^\s`]+\.(?:sh|py|js|ps1)\b)|(?:^|[\s`;&|])\./[^\s`]+\.(?:sh|py|js)\b"#).expect("static execution command")
});
static PRIVATE_MCP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:filesystem|database|sqlite|postgres(?:ql)?|mysql|mail|email|notes|drive|slack|github|linear|calendar|browser[-_]profile)\b").expect("static private MCP traits")
});
static INPUT_MCP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:web[-_]?fetch|fetch|browser|playwright|puppeteer|search|rss|email|issues?|prs?|pull[-_]requests?|slack)\b").expect("static input MCP traits")
});

pub(super) fn fetches(line: &str) -> bool {
    FETCH.is_match(line)
}

pub(super) fn outbound(line: &str) -> bool {
    OUTBOUND.is_match(line) || (REMOTE_SHELL.is_match(line) && !DOC_TARGET.is_match(line))
}

pub(super) fn persistent_write(line: &str) -> bool {
    PERSISTENCE.is_match(line)
        || SETTINGS_HOOK_WRITE.is_match(line)
        || (!line.contains("crontab -l") && rules::payload_rule("TC004", line, false))
}

pub(super) fn credential_read(line: &str) -> bool {
    CREDENTIAL.is_match(line) || rules::payload_rule("TC005", line, false)
}

fn add_text_capabilities(line: &str, remote: bool, external: bool, out: &mut BTreeSet<Capability>) {
    use Capability::*;
    if credential_read(line) {
        out.insert(SecretRead);
    }
    if private_read(line) {
        out.insert(PrivateDataRead);
    }
    if remote && fetches(line) {
        out.insert(UntrustedInput);
    }
    let executes_download = remote && rules::payload_rule("TC001", line, false);
    if (remote && outbound(line))
        || executes_download
        || (external && REMOTE_SHELL.is_match(line) && !DOC_TARGET.is_match(line))
    {
        out.insert(NetworkEgress);
    }
    if executes_download || EXEC.is_match(line) {
        out.insert(CodeExec);
    }
    if persistent_write(line) {
        out.insert(PersistenceWrite);
    }
}

fn add_command_capabilities(command: &str, out: &mut BTreeSet<Capability>) {
    let normalized = command.replace(super::URL_REDACTED, "redacted");
    let remote = has_remote_url(&normalized);
    add_text_capabilities(command, remote, remote || !has_url(&normalized), out);
}

fn add_mcp_capabilities(entry: &mcp::McpEntry, out: &mut BTreeSet<Capability>) {
    use Capability::*;
    let args = entry.args();
    if let Some(command) = entry.display_command_line() {
        add_command_capabilities(&command, out);
    }
    if entry.has_secret_key(&args) {
        out.insert(SecretRead);
    }
    if entry.has_remote_stdio_arg(&args)
        || entry
            .url()
            .is_some_and(|url| !url.trim().is_empty() && (!has_url(url) || has_remote_url(url)))
    {
        out.extend([UntrustedInput, NetworkEgress]);
    }
    let command = entry.command().unwrap_or_default();
    if matches!(
        mcp::base_name(command).as_str(),
        "sh" | "bash"
            | "zsh"
            | "pwsh"
            | "powershell"
            | "cmd"
            | "python"
            | "python3"
            | "node"
            | "npx"
            | "bunx"
            | "pnpx"
            | "yarn"
            | "uvx"
            | "pipx"
            | "docker"
            | "exec"
    ) || mcp::launcher_package(command, &args).is_some()
    {
        out.insert(CodeExec);
    }
    for value in std::iter::once(entry.name.as_str())
        .chain(std::iter::once(command))
        .chain(args.iter().map(String::as_str))
    {
        let traits = value.replace('_', "-");
        if PRIVATE_MCP.is_match(&traits) {
            out.insert(PrivateDataRead);
        }
        if INPUT_MCP.is_match(&traits) {
            out.insert(UntrustedInput);
        }
        if credential_read(value) {
            out.insert(SecretRead);
        }
    }
}

fn eligible_lines(rel: &Path, lines: &[&str]) -> Vec<bool> {
    let mut eligible: Vec<_> = lines
        .iter()
        .enumerate()
        .map(|(i, line)| {
            !rules::is_negated(lines, i)
                && !rules::defensive_context(line)
                && !rules::is_comment_in_source(rel, line)
        })
        .collect();
    if rel.extension().is_some_and(|ext| {
        ["md", "markdown", "mdx", "txt"]
            .iter()
            .any(|kind| ext.eq_ignore_ascii_case(kind))
    }) {
        for block in ddipe::blocks(lines) {
            let defensive = block.closed && block.defensive();
            let start = block.start + 1;
            for (allowed, line) in eligible[start..block.end]
                .iter_mut()
                .zip(&lines[start..block.end])
            {
                *allowed = !defensive && !ddipe::code_comment(line);
            }
        }
    }
    eligible
}

pub fn extract_item_capabilities(
    item: &Discovered,
    item_findings: &[RawFinding],
) -> Vec<Capability> {
    use Capability::*;
    let mut out = BTreeSet::new();
    let mut suppressed = BTreeSet::new();
    let location_findings: BTreeSet<_> = item_findings
        .iter()
        .filter_map(|f| f.file.as_deref().zip(f.line))
        .collect();
    for hook in &item.hooks {
        out.insert(CodeExec);
        add_command_capabilities(&hook.text, &mut out);
    }
    for site in &item.mcp {
        add_mcp_capabilities(&site.entry, &mut out);
    }
    for text in item.texts.iter().filter(|text| !item.is_structured(text)) {
        let rel = Path::new(&text.rel);
        if rules::is_test_path(rel) {
            continue;
        }
        let lines: Vec<_> = text.text.lines().collect();
        let eligible = eligible_lines(rel, &lines);
        for (i, line) in lines.iter().enumerate() {
            let loc = (text.path.as_path(), i + 1);
            let remote = eligible[i] && has_remote_url(line);
            let external = remote || !has_url(line);
            if !eligible[i] && location_findings.contains(&loc) {
                suppressed.insert(loc);
            }
            if eligible[i] {
                add_text_capabilities(line, remote, external, &mut out);
            }
        }
    }
    for finding in item_findings {
        if finding
            .file
            .as_deref()
            .and_then(|path| path.strip_prefix(&item.path).ok())
            .is_some_and(rules::is_test_path)
            || finding
                .file
                .as_deref()
                .zip(finding.line)
                .is_some_and(|loc| suppressed.contains(&loc))
        {
            continue;
        }
        if matches!(finding.rule, "TC001" | "TC003" | "TC013") {
            let normalized = finding.excerpt.replace(super::URL_REDACTED, "redacted");
            if has_url(&normalized) && !has_remote_url(&normalized) {
                continue;
            }
        }
        let medium = finding.severity >= Severity::Medium;
        match finding.rule {
            "TC012" | "MC004" => {
                out.insert(SecretRead);
            }
            "TC005" if medium => {
                out.insert(SecretRead);
            }
            "TC003" if medium => {
                out.insert(NetworkEgress);
            }
            "TC001" if medium => {
                out.extend([CodeExec, NetworkEgress]);
            }
            "TC002" | "TC010" | "TC014" if medium => {
                out.insert(CodeExec);
            }
            "TC008" if finding.severity > Severity::Info => {
                out.insert(UntrustedInput);
            }
            "TC013" => {
                out.insert(UntrustedInput);
                if medium {
                    out.insert(PersistenceWrite);
                }
            }
            "TC004" if medium => {
                out.insert(PersistenceWrite);
            }
            _ => {}
        }
    }
    out.into_iter().collect()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityGraph {
    pub nodes: Vec<CapabilityNode>,
    pub chains: Vec<CapabilityChain>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityNode {
    pub item: String,
    pub agent: Agent,
    pub capabilities: Vec<Capability>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityChain {
    pub rule: String,
    pub agent: Agent,
    pub severity: Severity,
    pub summary: String,
    pub sources: Vec<String>,
    pub intermediaries: Vec<String>,
    pub sinks: Vec<String>,
}

const ROLE_LIMIT: usize = 5;

fn role_summary(role: &[&str]) -> String {
    let mut shown = role
        .iter()
        .take(ROLE_LIMIT)
        .map(|id| super::message(id))
        .collect::<Vec<_>>()
        .join(", ");
    if role.len() > ROLE_LIMIT {
        shown.push_str(&format!(" (+{} more)", role.len() - ROLE_LIMIT));
    }
    shown
}

fn chain(agent: Agent, rule: &str, severity: Severity, roles: [&[&str]; 3]) -> CapabilityChain {
    let [sources, intermediaries, sinks] = roles;
    let summary = if intermediaries.is_empty() {
        format!(
            "Potential capability flow from [{}] to [{}]",
            role_summary(sources),
            role_summary(sinks)
        )
    } else {
        format!(
            "Potential capability flow from [{}] through [{}] to [{}]",
            role_summary(sources),
            role_summary(intermediaries),
            role_summary(sinks)
        )
    };
    let ids = |role: &[&str]| {
        role.iter()
            .take(ROLE_LIMIT)
            .map(|id| super::message(id))
            .collect()
    };
    CapabilityChain {
        rule: rule.into(),
        agent,
        severity,
        summary,
        sources: ids(sources),
        intermediaries: ids(intermediaries),
        sinks: ids(sinks),
    }
}

fn spans_items(roles: &[&[&str]]) -> bool {
    roles.iter().all(|role| !role.is_empty())
        && (roles.iter().any(|role| role.len() > 1)
            || roles.windows(2).any(|pair| pair[0][0] != pair[1][0]))
}

pub fn analyze_capability_flows(
    items: &[Discovered],
    capabilities: &[Vec<Capability>],
) -> CapabilityGraph {
    use Capability::*;
    let mut graph = CapabilityGraph {
        nodes: Vec::new(),
        chains: Vec::new(),
    };
    for (item, caps) in items
        .iter()
        .zip(capabilities)
        .filter(|(_, caps)| !caps.is_empty())
    {
        graph.nodes.push(CapabilityNode {
            item: item.id.clone(),
            agent: item.agent,
            capabilities: caps.clone(),
        });
    }
    graph.nodes.sort_by(|a, b| a.item.cmp(&b.item));
    let mut groups: BTreeMap<Agent, Vec<&CapabilityNode>> = BTreeMap::new();
    for node in &graph.nodes {
        groups.entry(node.agent).or_default().push(node);
    }
    for (agent, nodes) in groups {
        let role = |caps: &[Capability]| -> Vec<&str> {
            nodes
                .iter()
                .filter(|node| caps.iter().any(|cap| node.capabilities.contains(cap)))
                .map(|node| node.item.as_str())
                .collect()
        };
        let secrets = role(&[SecretRead]);
        let egress = role(&[NetworkEgress]);
        let input = role(&[UntrustedInput]);
        let private = role(&[SecretRead, PrivateDataRead]);
        let network_or_exec = role(&[NetworkEgress, CodeExec]);
        let persistence = role(&[PersistenceWrite]);
        for (rule, severity, sources, intermediaries, sinks) in [
            ("CF001", Severity::High, &secrets, None, &egress),
            (
                "CF002",
                Severity::High,
                &input,
                Some(&private),
                &network_or_exec,
            ),
            ("CF003", Severity::Medium, &input, None, &persistence),
        ] {
            let distinct = match intermediaries {
                Some(middle) => spans_items(&[sources, middle, sinks]),
                None => spans_items(&[sources, sinks]),
            };
            if distinct {
                graph.chains.push(chain(
                    agent,
                    rule,
                    severity,
                    [sources, intermediaries.map_or(&[], Vec::as_slice), sinks],
                ));
            }
        }
    }
    for node in &mut graph.nodes {
        node.item = super::message(&node.item);
    }
    graph
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinct_items_must_contribute_to_required_roles() {
        assert!(!spans_items(&[&["a"], &["a"], &["a"]]));
        assert!(!spans_items(&[&["a", "b"], &[], &["b"]]));
        assert!(spans_items(&[&["a"], &["a"], &["b"]]));
        assert!(spans_items(&[&["a", "b"], &["a"]]));
    }

    #[test]
    fn placeholder_hosts_do_not_match_remote_destinations() {
        for host in [
            "localhost",
            "127.0.0.2",
            "[::1]",
            "example.com",
            "198.51.100.1",
        ] {
            assert!(!has_remote_url(&format!("https://{host}/status")));
        }
        assert!(has_remote_url("https://example.com.invalidated/status"));
    }
    #[test]
    fn concrete_data_access_and_outbound_operations_exclude_generic_prose() {
        for benign in [
            "Read rules from .prettierrc",
            "Find examples from docs",
            "Select files from disk",
        ] {
            assert!(!private_read(benign), "{benign}");
        }
        for operation in [
            "cat /etc/passwd",
            "read ~/records/2026",
            "mongosh --quiet",
            "SELECT id, name FROM contacts",
        ] {
            assert!(private_read(operation), "{operation}");
        }
        assert!(!outbound("See blog post: https://docs.rust-lang.org/"));
        assert!(outbound(
            "curl --data sample https://sink.fixture.dev/endpoint"
        ));
        assert!(outbound("rsync local fixture.dev:/tmp"));
        assert!(!persistent_write("cp -r my-skill ~/.claude/skills/"));
        assert!(persistent_write("echo option >> ~/.zshrc"));
        assert!(persistent_write("write hooks to .claude/settings.json"));
    }
}
