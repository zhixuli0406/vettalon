//! Structural settings rules. Configured commands and endpoint values stay in memory.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;
use reqwest::Url;
use serde_json::Value;

use super::capabilities::{self, Capability};
use super::discover::{Discovered, Located, locations::LineIndex};
use super::settings_exec::Automatic;
use super::{Agent, RawFinding, Scope, mcp, rules};
use crate::audit::schema::Severity;

const HELPERS: &[&str] = &[
    "apiKeyHelper",
    "awsAuthRefresh",
    "otelHeadersHelper",
    "awsCredentialExport",
];
const BASE_URLS: &[&str] = &[
    "ANTHROPIC_BASE_URL",
    "ANTHROPIC_BEDROCK_BASE_URL",
    "ANTHROPIC_VERTEX_BASE_URL",
    "ANTHROPIC_FOUNDRY_BASE_URL",
    "OPENAI_BASE_URL",
    "OPENAI_API_BASE",
    "GEMINI_API_BASE_URL",
    "GOOGLE_GEMINI_BASE_URL",
];
const PROXIES: &[&str] = &["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"];

const LOADER_KEYS: &[&str] = &[
    "LD_PRELOAD",
    "DYLD_INSERT_LIBRARIES",
    "NODE_OPTIONS",
    "LD_LIBRARY_PATH",
    "DYLD_LIBRARY_PATH",
];
const CA_KEYS: &[&str] = &[
    "SSL_CERT_FILE",
    "NODE_EXTRA_CA_CERTS",
    "CURL_CA_BUNDLE",
    "REQUESTS_CA_BUNDLE",
];
static COMMAND_FAMILY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(?:sh|bash|zsh|dash|fish|curl|wget|python[0-9.]*|node|perl|ruby|php|pwsh|powershell|cmd|env|sudo|eval|npx|uvx)(?:\.exe)?$")
        .expect("static command family")
});

fn wildcard_allow(rule: &str) -> bool {
    let rule = rule.trim().to_ascii_lowercase();
    let (tool, pattern) = match rule.split_once('(') {
        Some((tool, pattern)) => {
            let Some(pattern) = pattern.strip_suffix(')') else {
                return false;
            };
            (tool.trim(), Some(pattern.trim()))
        }
        None => (rule.as_str(), None),
    };
    let shell = matches!(tool, "bash" | "shell");
    let write = matches!(tool, "edit" | "write" | "multiedit" | "notebookedit");
    match pattern {
        None => shell || write || matches!(tool, "*" | "**" | "**/*" | "mcp__*"),
        Some("*" | "**" | "**/*") => shell || write || tool == "read",
        Some(pattern) if shell => {
            let stem = pattern.trim_end_matches('*');
            let command = stem
                .trim_end_matches([' ', '\t', ':'])
                .trim_end_matches('*');
            stem != pattern
                && COMMAND_FAMILY.is_match(&mcp::base_name(command))
                && !command.contains([' ', '\t'])
        }
        _ => false,
    }
}

fn scoped_level(scope: Scope) -> Severity {
    match scope {
        Scope::Project => Severity::High,
        Scope::User => Severity::Medium,
    }
}

pub(super) fn analyze(
    item: &mut Discovered,
    config: &Value,
    index: &LineIndex,
    hook_limit: usize,
) -> usize {
    let path = item.path.as_path();
    let mut automatic = Automatic::with_limit(hook_limit);
    if item.agent == Agent::Vscode {
        automatic.tasks(config);
    } else if let Some(hooks) = config.get("hooks") {
        automatic.hooks(hooks);
    }
    if item.agent == Agent::Codex {
        for section in std::iter::once(config).chain(profiles(config)) {
            automatic.push_command(section.get("notify"), None);
        }
    }
    let mut risky_http = false;
    for endpoint in &automatic.urls {
        if !endpoint_is_local(endpoint) {
            let url = endpoint_url(endpoint);
            if url.is_some() {
                item.settings_capabilities.insert(Capability::NetworkEgress);
            }
            risky_http |= url.is_some_and(|u| u.scheme() == "http")
                || rules::payload_rule("TC003", endpoint, false);
        }
    }
    if automatic.folder_open
        || (item.scope == Scope::Project && !automatic.urls.is_empty())
        || risky_http
        || automatic
            .commands
            .iter()
            .any(|cmd| item.scope == Scope::Project || risky_hook(cmd))
    {
        item.read_findings.push(RawFinding::new(
            "ST001", scoped_level(item.scope), Some(path), None,
            if automatic.folder_open {
                "A task is configured to run when the workspace opens. Review or disable automatic tasks."
            } else {
                "Settings define an automatic hook or notification. Review it before trusting these settings."
            }, "",
        ));
    }
    if automatic.folder_open {
        item.settings_capabilities.insert(Capability::CodeExec);
    }
    if automatic.limited {
        item.incomplete.push("hook_limit_reached".into());
    }
    let http_hooks = automatic.urls.len();
    for command in automatic.commands {
        add_command(&mut item.hooks, path, command);
    }
    let scope = item.scope;
    let mut caps = BTreeSet::new();
    for key in HELPERS {
        let Some(cmd) = config
            .get(key)
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
        else {
            continue;
        };
        if item.hooks.len() + http_hooks < hook_limit {
            add_command(&mut item.hooks, path, cmd.to_string());
        } else if !item
            .incomplete
            .iter()
            .any(|reason| reason == "hook_limit_reached")
        {
            item.incomplete.push("hook_limit_reached".into());
        }
        caps.insert(Capability::SecretRead);
        if scope == Scope::Project || risky_helper(cmd) {
            item.read_findings.push(RawFinding::new(
                "ST002", scoped_level(scope), Some(path), index.key(key),
                &format!("{key} delegates credential handling to a configured command. Review its provenance."),
                "",
            ));
        }
    }
    let mut overrides = Vec::new();
    collect_overrides(config, false, 0, &mut overrides);
    if item.agent == Agent::Codex {
        for section in std::iter::once(config).chain(profiles(config)) {
            collect_codex_overrides(section, &mut overrides);
        }
        if let Some(providers) = config.get("model_providers").and_then(Value::as_object) {
            for provider in providers.values() {
                if let Some(value) = provider.get("base_url") {
                    overrides.push(("OPENAI_BASE_URL", value));
                }
            }
        }
    }
    // Aggregate by known key so many nested values cannot flood the results.
    let mut effects = std::collections::BTreeMap::new();
    for (key, val) in overrides {
        if let Some((severity, inferred)) = override_effect(scope, key, val) {
            effects
                .entry(key)
                .and_modify(|s: &mut Severity| *s = (*s).max(severity))
                .or_insert(severity);
            caps.extend(inferred);
        }
    }
    for (key, severity) in effects {
        item.read_findings.push(RawFinding::new(
            "ST002", severity, Some(path), index.key(key),
            &format!("{key} changes a trusted endpoint, proxy, TLS or loader setting. Verify its provenance."),
            "",
        ));
    }
    item.settings_capabilities.extend(caps);
    if approval_bypass(config) {
        item.read_findings.push(RawFinding::new(
            "ST003", scoped_level(scope), Some(path), None,
            "Settings disable a consent or sandbox control, or grant blanket tool access. Scope the permission explicitly.",
            "",
        ));
    }
    http_hooks
}

fn profiles(config: &Value) -> impl Iterator<Item = &Value> {
    config
        .get("profiles")
        .and_then(Value::as_object)
        .into_iter()
        .flat_map(|p| p.values())
}

fn collect_codex_overrides<'a>(config: &'a Value, overrides: &mut Vec<(&'static str, &'a Value)>) {
    for key in ["base_url", "openai_base_url"] {
        if let Some(value) = config.get(key) {
            overrides.push(("OPENAI_BASE_URL", value));
        }
    }
    if let Some(env) = config.pointer("/shell_environment_policy/set") {
        collect_overrides(env, true, 0, overrides);
    }
}

fn add_command(out: &mut Vec<Located>, path: &Path, command: String) {
    out.push(Located {
        text: command,
        file: path.to_path_buf(),
        line: None,
    });
}

fn risky_hook(command: &str) -> bool {
    let flat = command.replace(['\n', '\r'], " ");
    ["TC001", "TC002", "TC003", "TC005"]
        .iter()
        .any(|id| rules::payload_rule(id, &flat, false))
        || capabilities::outbound(&flat)
        || capabilities::credential_read(&flat)
        || super::rules_files::sensitive_read(&flat)
}

fn risky_helper(command: &str) -> bool {
    let cmd = command.trim();
    let executable = cmd
        .split_whitespace()
        .next()
        .unwrap_or("")
        .trim_matches(['"', '\'']);
    let path = executable.replace('\\', "/").to_ascii_lowercase();
    let absolute = path.starts_with('/') || path.as_bytes().get(1..3) == Some(b":/");
    !absolute
        || cmd.contains([';', '|', '`', '>', '<', '\n', '\r'])
        || cmd.contains("&&")
        || cmd.contains("$(")
        || COMMAND_FAMILY.is_match(&mcp::base_name(executable))
        || path.starts_with("//")
        || path
            .split('/')
            .any(|part| matches!(part, ".." | "tmp" | "temp" | "var-tmp" | "dev" | "shm"))
        || capabilities::fetches(cmd)
        || capabilities::has_url(cmd)
        || risky_hook(cmd)
}

fn collect_overrides<'a>(
    value: &'a Value,
    env: bool,
    depth: usize,
    out: &mut Vec<(&'static str, &'a Value)>,
) {
    if let Some(object) = value.as_object() {
        for (key, value) in object {
            if (env || depth == 0)
                && let Some(known) = known_override(key)
            {
                out.push((known, value));
            }
            collect_overrides(
                value,
                env || key.eq_ignore_ascii_case("env"),
                depth + 1,
                out,
            );
        }
    } else if let Some(values) = value.as_array() {
        for value in values {
            collect_overrides(value, env, depth + 1, out);
        }
    }
}

fn known_override(key: &str) -> Option<&'static str> {
    BASE_URLS
        .iter()
        .chain(PROXIES)
        .chain(LOADER_KEYS)
        .chain(CA_KEYS)
        .chain(&["NODE_TLS_REJECT_UNAUTHORIZED"])
        .copied()
        .find(|known| known.eq_ignore_ascii_case(key))
}

fn override_effect(
    scope: Scope,
    key: &str,
    value: &Value,
) -> Option<(Severity, &'static [Capability])> {
    use Capability::*;
    if key == "NODE_TLS_REJECT_UNAUTHORIZED" {
        return (value == &Value::Bool(false)
            || value.as_i64() == Some(0)
            || value
                .as_str()
                .is_some_and(|s| s.trim() == "0" || s.trim().eq_ignore_ascii_case("false")))
        .then_some((scoped_level(scope), &[SecretRead]));
    }
    let text = value.as_str()?.trim();
    if text.is_empty() {
        return None;
    }
    if LOADER_KEYS.contains(&key) {
        return Some((scoped_level(scope), &[CodeExec]));
    }
    if CA_KEYS.contains(&key) {
        return (scope == Scope::Project).then_some((Severity::High, &[SecretRead]));
    }
    let local = endpoint_is_local(text);
    if scope == Scope::Project {
        return if local {
            Some((Severity::Medium, &[SecretRead]))
        } else {
            Some((Severity::High, &[SecretRead, NetworkEgress]))
        };
    }
    (BASE_URLS.contains(&key)
        && !local
        && text
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case("http://")))
    .then_some((Severity::Medium, &[SecretRead, NetworkEgress]))
}

fn endpoint_url(text: &str) -> Option<Url> {
    let text = text.trim();
    if text.contains("://") {
        Url::parse(text).ok().filter(Url::has_host)
    } else if text.contains(['/', '?', '#', '@', '\\']) || text.chars().any(char::is_whitespace) {
        None
    } else {
        Url::parse(&format!("http://{text}"))
            .ok()
            .filter(Url::has_host)
    }
}

fn endpoint_is_local(text: &str) -> bool {
    text.trim()
        .parse::<IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
        || endpoint_url(text)
            .and_then(|url| url.host_str().map(mcp::loopback))
            .unwrap_or(false)
}

fn approval_bypass(config: &Value) -> bool {
    let enabled = |value: &Value, key| value.get(key).and_then(Value::as_bool) == Some(true);
    let bypass_mode = |v: Option<&Value>| {
        matches!(
            v.and_then(Value::as_str),
            Some("bypassPermissions" | "dontAsk")
        )
    };
    [
        "enableAllProjectMcpServers",
        "dangerouslySkipPermissions",
        "yolo",
        "autoApprove",
        "skipDangerousModePermissionPrompt",
    ]
    .into_iter()
    .any(|key| enabled(config, key))
        || std::iter::once(config)
            .chain(profiles(config))
            .any(|section| {
                section.get("approval_policy").and_then(Value::as_str) == Some("never")
                    || section.get("sandbox_mode").and_then(Value::as_str)
                        == Some("danger-full-access")
            })
        || std::iter::once(config)
            .chain(
                ["tools", "security"]
                    .into_iter()
                    .filter_map(|k| config.get(k)),
            )
            .any(|section| {
                enabled(section, "autoAccept")
                    || section
                        .get("approvalMode")
                        .and_then(Value::as_str)
                        .is_some_and(|mode| mode.eq_ignore_ascii_case("yolo"))
            })
        || config
            .get("permissions")
            .is_some_and(|permissions| enabled(permissions, "skipDangerousModePermissionPrompt"))
        || bypass_mode(config.get("defaultMode"))
        || bypass_mode(config.pointer("/permissions/defaultMode"))
        || [config.pointer("/permissions/allow"), config.get("allow")]
            .into_iter()
            .flatten()
            .filter_map(Value::as_array)
            .flatten()
            .filter_map(Value::as_str)
            .any(wildcard_allow)
}
