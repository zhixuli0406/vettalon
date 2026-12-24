//! MCP server entries: redaction, canonical hash and rules MC001, MC003,
//! MC004, MC005 and MC007. MC002 and MC008 live in [`super::package_rules`].
//! Shared static argument parsing lives in [`super::launchers`].
//!
//! An entry holds raw config values, secrets included, so it has no
//! `Debug`/`Serialize`: everything that leaves this module is redacted.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;
use serde_json::Value;

use super::content::FileRecord;
use super::discover::{Discovered, McpSite};
use super::{
    Agent, Kind, RawFinding, Scope, URL_REDACTED, clean_text, is_secret_name, is_secret_shaped,
    keyed_hex, redact_url_with, redact_urls_in_text, redacted, rules, sha256_hex,
};
use crate::audit::schema::Severity;

/// Keys whose every value is a secret.
const SECRET_CONTAINERS: &[&str] = &["env", "headers", "http_headers"];

fn sensitive_identifier(name: &str) -> bool {
    is_secret_shaped(name) || redact_urls_in_text(name) != name
}

pub(super) fn safe_identifier(name: &str) -> String {
    if sensitive_identifier(name) {
        let digest = keyed_hex(name.as_bytes());
        format!("redacted-key-{}", &digest[..16])
    } else {
        clean_text(name)
    }
}

fn has_sensitive_keys(value: &Value) -> bool {
    match value {
        Value::Object(map) => map
            .iter()
            .any(|(key, child)| sensitive_identifier(key) || has_sensitive_keys(child)),
        Value::Array(values) => values.iter().any(has_sensitive_keys),
        _ => false,
    }
}

/// One configured MCP server.
#[derive(Clone)]
pub struct McpEntry {
    pub name: String,
    comparison_key: String,
    pub(super) name_capabilities: Vec<super::capabilities::Capability>,
    raw: Value,
}

/// How a secret value is replaced.
#[derive(Clone, Copy)]
enum Redact {
    /// `hmac:<hex>` under the local key (hash input only, never stored or
    /// shown, so a low-entropy secret cannot be guessed offline from a hash).
    Hash,
    /// `<redacted:8hex>` of the keyed HMAC (display).
    Display,
}

impl Redact {
    fn apply(self, value: &str) -> String {
        match self {
            Redact::Hash => format!("hmac:{}", keyed_hex(value.as_bytes())),
            Redact::Display => redacted(value),
        }
    }

    /// Replacement for URL userinfo / query / fragment values.
    fn url_value(self, value: &str) -> String {
        match self {
            Redact::Hash => self.apply(value),
            Redact::Display => URL_REDACTED.to_string(),
        }
    }
}

impl McpEntry {
    pub fn new(name: &str, raw: Value) -> Self {
        McpEntry {
            name: safe_identifier(name),
            comparison_key: keyed_hex(name.trim().to_ascii_lowercase().as_bytes()),
            name_capabilities: super::capabilities::mcp_name_capabilities(name),
            raw,
        }
    }

    pub fn command(&self) -> Option<&str> {
        self.raw.get("command").and_then(Value::as_str)
    }

    pub fn args(&self) -> Vec<String> {
        self.raw
            .get("args")
            .and_then(Value::as_array)
            .map(|a| a.iter().map(value_text).collect())
            .unwrap_or_default()
    }

    pub(super) fn has_private_registry(&self, ecosystem: crate::hunt::Ecosystem) -> bool {
        self.raw
            .get("env")
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
            .any(|(key, value)| {
                super::package_commands::private_registry_env(
                    key,
                    value.as_str().unwrap_or_default(),
                )
                .is_some_and(|(eco, private)| eco == ecosystem && private)
            })
    }

    pub fn url(&self) -> Option<&str> {
        self.raw.get("url").and_then(Value::as_str)
    }

    /// Inspect raw arguments for endpoints without exposing them in findings.
    pub(super) fn has_remote_stdio_arg(&self, args: &[String]) -> bool {
        self.command().is_some()
            && args
                .iter()
                .any(|arg| super::capabilities::has_remote_url(arg))
    }

    pub(super) fn has_secret_key(&self, args: &[String]) -> bool {
        let secret_key = |key: &str| {
            let key = key
                .trim()
                .trim_start_matches('-')
                .replace('-', "_")
                .to_ascii_uppercase();
            matches!(
                key.as_str(),
                "TOKEN"
                    | "SECRET"
                    | "API_KEY"
                    | "PASSWORD"
                    | "CREDENTIAL"
                    | "AWS_ACCESS_KEY"
                    | "AWS_ACCESS_KEY_ID"
            ) || ["_TOKEN", "_SECRET", "_API_KEY", "_PASSWORD", "_CREDENTIAL"]
                .iter()
                .any(|suffix| key.ends_with(suffix))
        };
        self.raw
            .get("env")
            .and_then(Value::as_object)
            .is_some_and(|env| env.keys().any(|key| secret_key(key)))
            || args.iter().any(|arg| {
                let key = arg.split('=').next().unwrap_or_default();
                secret_key(
                    key.trim_start_matches(['$', '{'])
                        .trim_start_matches("env:")
                        .trim_end_matches('}'),
                )
            })
    }

    fn redacted_value(&self, mode: Redact) -> Value {
        redact_value(&self.raw, false, mode)
    }

    /// Canonical redacted JSON, keyed as a whole when it contains sensitive keys.
    pub fn hash(&self) -> String {
        let content = canonical(&self.redacted_value(Redact::Hash));
        if has_sensitive_keys(&self.raw) {
            format!("hmac:{}", keyed_hex(content.as_bytes()))
        } else {
            format!("sha256:{}", sha256_hex(content.as_bytes()))
        }
    }

    /// Per-field hashes (field name, hash of the redacted field) so a
    /// changed pin can name the fields that changed.
    pub fn field_records(&self) -> Vec<FileRecord> {
        let red = self.redacted_value(Redact::Hash);
        let mut out: Vec<FileRecord> = red
            .as_object()
            .map(|m| {
                m.iter()
                    .map(|(k, v)| {
                        let rel = safe_identifier(k);
                        let bytes = canonical(v);
                        let sha256 = if sensitive_identifier(k) || has_sensitive_keys(v) {
                            format!("hmac:{}", keyed_hex(bytes.as_bytes()))
                        } else {
                            sha256_hex(bytes.as_bytes())
                        };
                        FileRecord { rel, sha256 }
                    })
                    .collect()
            })
            .unwrap_or_default();
        out.sort();
        out
    }

    /// Redacted args for display.
    pub fn display_args(&self) -> Vec<String> {
        redact_args(&self.args(), Redact::Display)
    }

    /// `command arg…` with secret-shaped arguments redacted.
    pub fn display_command_line(&self) -> Option<String> {
        let cmd = self.command()?;
        let mut parts = vec![cmd.to_string()];
        parts.extend(self.display_args());
        Some(parts.join(" "))
    }

    pub fn display_url(&self) -> Option<String> {
        self.url().map(|u| redact_url(u, Redact::Display))
    }
}

fn value_text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

fn secret_arg(prev: Option<&str>, arg: &str) -> bool {
    is_secret_shaped(arg)
        || prev.is_some_and(|p| p.starts_with('-') && !p.contains('=') && is_secret_name(p))
}

fn redact_args(args: &[String], mode: Redact) -> Vec<String> {
    args.iter()
        .enumerate()
        .map(|(i, a)| {
            let prev = i.checked_sub(1).map(|j| args[j].as_str());
            if secret_arg(prev, a) {
                mode.apply(a)
            } else if a.contains("://") {
                redact_url(a, mode)
            } else {
                a.clone()
            }
        })
        .collect()
}

/// Userinfo and every query / fragment value are replaced whatever their
/// key name (`?code=<redacted>&sig=<redacted>`).
fn redact_url(u: &str, mode: Redact) -> String {
    if !u.contains("://") {
        return if is_secret_shaped(u) {
            mode.apply(u)
        } else {
            u.to_string()
        };
    }
    redact_url_with(u, &|v| mode.url_value(v))
}

/// A launcher package spec as shown in messages (secret-shaped → redacted).
pub(super) fn display_spec(spec: &str) -> String {
    redact_args(&[spec.to_string()], Redact::Display)
        .pop()
        .unwrap_or_default()
}

fn redact_value(v: &Value, secret: bool, mode: Redact) -> Value {
    if secret {
        return Value::String(mode.apply(&match v {
            Value::String(s) => s.clone(),
            other => canonical(other),
        }));
    }
    match v {
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, val)| {
                    let red = if SECRET_CONTAINERS.contains(&k.as_str()) && val.is_object() {
                        redact_container(val, mode)
                    } else if is_secret_name(k) {
                        redact_value(val, true, mode)
                    } else if k == "args" && val.is_array() {
                        let args: Vec<String> = val
                            .as_array()
                            .map(|a| a.iter().map(value_text).collect())
                            .unwrap_or_default();
                        Value::Array(
                            redact_args(&args, mode)
                                .into_iter()
                                .map(Value::String)
                                .collect(),
                        )
                    } else if k == "url" && val.is_string() {
                        Value::String(redact_url(val.as_str().unwrap_or_default(), mode))
                    } else {
                        redact_value(val, false, mode)
                    };
                    (k.clone(), red)
                })
                .collect(),
        ),
        Value::Array(a) => Value::Array(a.iter().map(|x| redact_value(x, false, mode)).collect()),
        Value::String(s) if is_secret_shaped(s) => Value::String(mode.apply(s)),
        other => other.clone(),
    }
}

/// `env` / `headers`: keys stay, every value is replaced.
fn redact_container(v: &Value, mode: Redact) -> Value {
    match v {
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, val)| (k.clone(), redact_value(val, true, mode)))
                .collect(),
        ),
        other => redact_value(other, true, mode),
    }
}

/// Canonical JSON: sorted keys, no whitespace.
pub fn canonical(v: &Value) -> String {
    let mut out = String::new();
    write_canonical(v, &mut out);
    out
}

fn write_canonical(v: &Value, out: &mut String) {
    match v {
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&Value::String((*k).clone()).to_string());
                out.push(':');
                write_canonical(&m[k.as_str()], out);
            }
            out.push('}');
        }
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(x, out);
            }
            out.push(']');
        }
        other => out.push_str(&other.to_string()),
    }
}

// The launchers module parses arguments for MC001, MC002 and MC008.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Registry {
    Npm,
    PyPi,
}

/// A package a launcher fetches and runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Launch {
    pub launcher: &'static str,
    pub registry: Registry,
    pub spec: String,
}

pub(super) use super::launchers::base_name;
pub use super::launchers::launcher_package;

static SEMVER_EXACT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$").expect("static semver")
});
static PEP440_EXACT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^v?\d+(?:\.\d+)*(?:(?:a|b|rc|\.post|\.dev)\d+)*(?:\+[a-z0-9.]+)?$")
        .expect("static pep440")
});
static GIT_PINNED_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)[#@][0-9a-f]{7,40}$").expect("static git pin"));

fn is_local(spec: &str) -> bool {
    spec.starts_with(['.', '/', '~']) || spec.starts_with("file:") || spec.contains('\\')
}

fn is_remote(spec: &str) -> bool {
    spec.contains("://") || spec.starts_with("git+") || spec.starts_with("github:")
}

/// npm `name[@version]` (scoped names keep their leading `@`).
pub fn split_npm_spec(spec: &str) -> (String, Option<String>) {
    let at = if let Some(rest) = spec.strip_prefix('@') {
        rest.find('@').map(|i| i + 1)
    } else {
        spec.find('@')
    };
    match at {
        Some(i) => (spec[..i].to_string(), Some(spec[i + 1..].to_string())),
        None => (spec.to_string(), None),
    }
}

/// `Some(true)` exact, `Some(false)` unpinned, `None` not a registry
/// package (local path).
pub fn spec_is_exact(launch: &Launch) -> Option<bool> {
    let spec = launch.spec.as_str();
    if is_local(spec) {
        return None;
    }
    if is_remote(spec) {
        return Some(GIT_PINNED_RE.is_match(spec));
    }
    Some(match launch.registry {
        Registry::Npm => split_npm_spec(spec)
            .1
            .is_some_and(|v| SEMVER_EXACT_RE.is_match(&v)),
        Registry::PyPi => {
            if let Some((_, v)) = spec.split_once("===").or_else(|| spec.split_once("==")) {
                !v.contains([',', '*']) && PEP440_EXACT_RE.is_match(v.trim())
            } else if let Some((_, v)) = spec.split_once('@') {
                PEP440_EXACT_RE.is_match(v.trim())
            } else {
                false
            }
        }
    })
}

// ── rules ────────────────────────────────────────────────────────────────

static ENV_REF_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\$\{?(?:env:)?[A-Za-z_][A-Za-z0-9_]*\}?|\{env:[A-Za-z_][A-Za-z0-9_]*\}")
        .expect("static env reference")
});

/// A literal (not `${VAR}`-style) value that looks like a credential.
fn literal_secret(key: &str, value: &str) -> bool {
    let v = value.trim();
    if v.is_empty() || ENV_REF_RE.is_match(v) {
        return false;
    }
    is_secret_shaped(v) || (is_secret_name(key) && v.chars().count() >= 8)
}

/// Fixed-size MCP findings for one entry. MC004 is streamed separately.
pub fn entry_rules(
    entry: &McpEntry,
    file: &Path,
    line: Option<usize>,
    out: &mut Vec<RawFinding>,
) -> rules::RuleOutcome {
    let mut outcome = rules::RuleOutcome::default();
    if let Some(cl) = entry.display_command_line() {
        outcome.merge(rules::scan_command(Some(file), line, &cl, out));
    }
    if let Some(u) = entry.display_url() {
        outcome.merge(rules::scan_command(Some(file), line, &u, out));
    }
    mc001(entry, file, line, out);
    mc003(entry, file, line, out);
    mc005(entry, file, line, out);
    outcome
}

fn mc001(entry: &McpEntry, file: &Path, line: Option<usize>, out: &mut Vec<RawFinding>) {
    let Some(cmd) = entry.command() else { return };
    if let Some((launch, _)) = super::launchers::packages(cmd, &entry.args())
        .0
        .into_iter()
        .find(|(launch, _)| spec_is_exact(launch) == Some(false))
    {
        let mut finding = RawFinding::new(
            "MC001",
            Severity::Medium,
            Some(file),
            line,
            &format!(
                "`{}` runs {} without an exact version (missing, latest or a range); every start may fetch different code",
                launch.launcher,
                redact_args(std::slice::from_ref(&launch.spec), Redact::Display)[0]
            ),
            &entry.display_command_line().unwrap_or_default(),
        );
        finding.package = super::package_commands::launch_package(&launch)
            .map(|package| crate::hunt::popular::normalize(package.ecosystem, &package.name));
        out.push(finding);
    }
}

pub(super) fn loopback(host: &str) -> bool {
    let h = host.trim_start_matches('[').trim_end_matches(']');
    h.eq_ignore_ascii_case("localhost")
        || h.to_ascii_lowercase().ends_with(".localhost")
        || h.parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

fn mc003(entry: &McpEntry, file: &Path, line: Option<usize>, out: &mut Vec<RawFinding>) {
    let Some(u) = entry.url() else { return };
    let Ok(url) = reqwest::Url::parse(u) else {
        return;
    };
    if url.scheme() == "http" && !url.host_str().is_some_and(loopback) {
        out.push(RawFinding::new(
            "MC003",
            Severity::High,
            Some(file),
            line,
            "MCP server reached over plain http:// to a non-loopback host (traffic and tokens are readable and modifiable on the network)",
            &entry.display_url().unwrap_or_default(),
        ));
    }
}

pub(super) fn inline_secrets(
    entry: &McpEntry,
    file: &Path,
    line: Option<usize>,
    mut emit: impl FnMut(&dyn Fn() -> RawFinding),
) -> bool {
    let mut found = false;
    let finding = |excerpt: &str| {
        RawFinding::new(
            "MC004",
            Severity::Medium,
            Some(file),
            line,
            "literal secret in the MCP entry (value redacted); prefer an environment reference",
            excerpt,
        )
    };
    for container in SECRET_CONTAINERS {
        if let Some(map) = entry.raw.get(container).and_then(Value::as_object) {
            for (key, value) in map {
                let value = scalar_text(value);
                if literal_secret(key, &value) {
                    found = true;
                    emit(&|| {
                        finding(&format!(
                            "{container} {} {}",
                            safe_identifier(key),
                            redacted(&value)
                        ))
                    });
                }
            }
        }
    }
    let mut prev: Option<std::borrow::Cow<str>> = None;
    for (i, value) in entry
        .raw
        .get("args")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .enumerate()
    {
        let arg = scalar_text(value);
        if secret_arg(prev.as_deref(), &arg) && !ENV_REF_RE.is_match(&arg) {
            found = true;
            emit(&|| finding(&format!("args[{i}] {}", redacted(&arg))));
        }
        prev = Some(arg);
    }
    found
}

fn scalar_text(value: &Value) -> std::borrow::Cow<'_, str> {
    match value {
        Value::String(value) => std::borrow::Cow::Borrowed(value),
        other => std::borrow::Cow::Owned(value_text(other)),
    }
}

const TEMP_DIRS: &[&str] = &[
    "/tmp/",
    "/var/tmp/",
    "/private/tmp/",
    "/private/var/tmp/",
    "/dev/shm/",
];

fn risky_command(cmd: &str) -> Option<&'static str> {
    if !cmd.contains(['/', '\\']) || cmd.starts_with('$') || cmd.starts_with("~/") {
        return None;
    }
    let windows_abs = cmd.len() > 2 && cmd.as_bytes()[1] == b':';
    if !cmd.starts_with('/') && !windows_abs {
        return Some(
            "relative command path (resolved against whatever directory the agent starts in)",
        );
    }
    if TEMP_DIRS.iter().any(|t| cmd.starts_with(t)) {
        return Some("command under a temporary directory");
    }
    if world_writable_parent(Path::new(cmd)) {
        return Some("command in a world-writable directory");
    }
    None
}

fn world_writable_parent(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        path.parent()
            .and_then(|p| std::fs::metadata(p).ok())
            .is_some_and(|m| m.permissions().mode() & 0o002 != 0)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        false
    }
}

fn mc005(entry: &McpEntry, file: &Path, line: Option<usize>, out: &mut Vec<RawFinding>) {
    let Some(cmd) = entry.command() else { return };
    if let Some(why) = risky_command(cmd) {
        out.push(RawFinding::new(
            "MC005",
            Severity::Medium,
            Some(file),
            line,
            why,
            &entry.display_command_line().unwrap_or_default(),
        ));
    }
}

/// Compare effective names per agent and only expose item IDs in diagnostics.
pub(super) fn shadowing(items: &[Discovered]) -> Vec<(usize, RawFinding)> {
    struct Definition<'a> {
        index: usize,
        item: &'a Discovered,
        site: &'a McpSite,
        hash: String,
    }
    let mut groups: BTreeMap<(Agent, String), Vec<Definition<'_>>> = BTreeMap::new();
    for (index, item) in items.iter().enumerate() {
        for site in &item.mcp {
            let name = site.entry.comparison_key.clone();
            groups
                .entry((item.agent, name))
                .or_default()
                .push(Definition {
                    index,
                    item,
                    site,
                    hash: site.entry.hash(),
                });
        }
    }
    let mut out = Vec::new();
    for definitions in groups.values_mut().filter(|group| group.len() > 1) {
        definitions.sort_by(|a, b| {
            a.item
                .id
                .cmp(&b.item.id)
                .then(a.site.file.cmp(&b.site.file))
                .then(a.site.line.cmp(&b.site.line))
                .then(a.hash.cmp(&b.hash))
        });
        let users = definitions
            .iter()
            .filter(|def| def.item.scope == Scope::User);
        let standalone = users.clone().filter(|def| def.item.kind != Kind::Plugin);
        let user_base = users.clone().next();
        let user_conflict =
            user_base.and_then(|first| users.clone().find(|def| def.hash != first.hash));
        let standalone_base = standalone.clone().next();
        let standalone_conflict =
            standalone_base.and_then(|first| standalone.clone().find(|def| def.hash != first.hash));
        let mut first_by_scope = BTreeMap::new();
        for def in definitions.iter() {
            let first = first_by_scope.entry(def.item.scope).or_insert(def);
            let (base, conflict) = if def.item.scope == Scope::Project {
                (user_base, user_conflict)
            } else if def.item.kind == Kind::Plugin {
                (standalone_base, standalone_conflict)
            } else {
                (None, None)
            };
            let shadow = base.map(|base| {
                if base.hash == def.hash {
                    conflict.unwrap_or(base)
                } else {
                    base
                }
            });
            let (other, severity, action) = if let Some(other) = shadow {
                let level = if other.hash == def.hash {
                    Severity::Medium
                } else {
                    Severity::High
                };
                (other, level, "shadows")
            } else if first.hash != def.hash {
                (*first, Severity::Medium, "conflicts with")
            } else {
                continue;
            };
            out.push((
                def.index,
                RawFinding::new(
                    "MC007",
                    severity,
                    Some(&def.site.file),
                    def.site.line,
                    &format!(
                        "MCP definition {action} {} ({} scope)",
                        other.item.id,
                        other.item.scope.as_str()
                    ),
                    "",
                ),
            ));
        }
    }
    out
}

impl McpEntry {
    /// Resolve execution identity without launching repository code.
    pub(super) fn check_policy(
        &self,
        root: &std::path::Path,
        subject: &str,
        policy: &mut crate::policy::Effective,
    ) -> i32 {
        if policy.repo.allowlist.mcp.is_none()
            && policy.repo.allowlist.packages.is_none()
            && policy.repo.denylist.mcp.is_none()
            && policy.repo.denylist.packages.is_none()
            && policy.repo.registries.allowed_registries.is_none()
        {
            return 0;
        }
        let identity = match self.policy_identity(root) {
            Ok(identity) => identity,
            Err(reason) => {
                policy.record(subject, "indeterminate", reason);
                return 2;
            }
        };
        if policy
            .repo
            .denylist
            .mcp
            .as_ref()
            .is_some_and(|list| list.contains(&identity))
        {
            policy.record(
                subject,
                "blocked",
                "resolved MCP execution identity is denied",
            );
            return 1;
        }
        if let Some(list) = &policy.repo.allowlist.mcp
            && !list.contains(&identity)
        {
            policy.record(
                subject,
                "blocked",
                "resolved MCP launcher and target are absent from the allowlist",
            );
            return 1;
        }
        if let Some(package) = identity.package {
            let origin = if package.ecosystem == "npm" {
                "https://registry.npmjs.org"
            } else {
                "https://pypi.org"
            };
            if !policy.permits_registry(origin) {
                policy.record(
                    subject,
                    "blocked",
                    "launcher registry is absent from the allowlist",
                );
                return 1;
            }
            let exit = policy.package(&package.ecosystem, &package.name, Some(&package.version));
            if exit != 0 {
                return exit;
            }
        }
        policy.record(
            subject,
            "allowed",
            "resolved MCP execution identity meets repository policy",
        );
        0
    }

    fn policy_identity(
        &self,
        root: &std::path::Path,
    ) -> Result<crate::policy::McpIdentity, &'static str> {
        use crate::{
            hunt::registry::names::valid_name,
            policy::{McpIdentity, PackageIdentity},
        };
        use std::path::Path;
        let object = self.raw.as_object().ok_or("invalid MCP entry")?;
        if object
            .keys()
            .any(|key| !matches!(key.as_str(), "command" | "args" | "env" | "type"))
            || object
                .get("env")
                .is_some_and(|env| !env.as_object().is_some_and(serde_json::Map::is_empty))
            || object.get("type").is_some_and(|kind| kind != "stdio")
        {
            return Err("MCP runtime configuration is not a resolved local stdio identity");
        }
        let command = self.command().ok_or("MCP executable is unspecified")?;
        let args: &[Value] = match object.get("args") {
            Some(value) => value
                .as_array()
                .filter(|args| args.iter().all(Value::is_string))
                .ok_or("MCP argument vector is not a list of strings")?,
            None => &[],
        };
        let argv: Vec<String> = args
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect();
        let root = root
            .canonicalize()
            .map_err(|_| "cannot resolve MCP working root")?;
        let command_path = Path::new(command);
        let path_command = command_path.is_absolute() || command.contains(['/', '\\']);
        let executable = if path_command {
            crate::policy::contained(&root, &root.join(command_path))
                .map_err(|_| "MCP executable is unresolved or escapes the working root")?
        } else {
            let operator_path = std::env::var_os("PATH").ok_or("operator PATH is missing")?;
            let dirs: Vec<_> = std::env::split_paths(&operator_path).collect();
            if dirs.iter().any(|dir| !dir.is_absolute()) {
                return Err("relative operator PATH entries make MCP execution identity ambiguous");
            }
            let resolved = std::path::PathBuf::from(
                crate::util::which_cli_in_dirs(command, &dirs)
                    .ok_or("MCP executable cannot be resolved on the operator PATH")?,
            );
            if resolved.starts_with(&root) {
                return Err("bare MCP executable resolves inside the working root");
            }
            resolved
        };
        let name = executable
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or("MCP executable name is invalid")?;
        let launcher = base_name(command);
        let mut identity = McpIdentity {
            name: self.name.clone(),
            executable: if path_command {
                executable
                    .strip_prefix(&root)
                    .map_err(|_| "MCP executable escapes the working root")?
                    .to_str()
                    .ok_or("MCP executable path is not UTF-8")?
                    .replace('\\', "/")
            } else {
                command.to_string()
            },
            executable_sha256: policy_file_sha256(&executable, true)?,
            args_sha256: (!argv.is_empty())
                .then(|| crate::policy::canonical_digest(&argv).expect("string list")),
            target: None,
            target_sha256: None,
            package: None,
        };
        let is_wrapper = |value: &str| {
            matches!(
                value,
                "sh" | "bash"
                    | "dash"
                    | "zsh"
                    | "fish"
                    | "cmd"
                    | "powershell"
                    | "pwsh"
                    | "env"
                    | "sudo"
                    | "docker"
                    | "podman"
                    | "npm"
                    | "pnpm"
                    | "pnpx"
                    | "bun"
                    | "bunx"
                    | "yarn"
                    | "uv"
                    | "deno"
                    | "pipx"
                    | "xargs"
                    | "busybox"
                    | "wsl"
            )
        };
        let resolved_base = base_name(name);
        if (matches!(launcher.as_str(), "npx" | "uvx")
            || matches!(resolved_base.as_str(), "npx" | "uvx" | "npx-cli.js"))
            && !(launcher == resolved_base || (launcher == "npx" && resolved_base == "npx-cli.js"))
        {
            return Err("MCP wrapper name and resolved launcher class differ");
        }
        if is_wrapper(&launcher) || is_wrapper(&resolved_base) {
            return Err("wrapper target cannot be resolved unambiguously");
        }
        match launcher.as_str() {
            "npx" | "uvx" => {
                let args = if launcher.starts_with("npx") {
                    argv.strip_prefix(&["--yes".into()])
                        .or_else(|| argv.strip_prefix(&["-y".into()]))
                        .unwrap_or(&argv)
                } else {
                    &argv
                };
                let spec = match args {
                    [spec] => spec,
                    _ => return Err("package wrapper requires one exact registry target"),
                };
                let (name, version) = split_npm_spec(spec);
                let registry = if launcher.starts_with("npx") {
                    Registry::Npm
                } else {
                    Registry::PyPi
                };
                let (name, version) = if registry == Registry::PyPi {
                    let (name, version) = spec
                        .split_once("==")
                        .ok_or("uvx target must have an exact version")?;
                    (name.to_owned(), Some(version.to_owned()))
                } else {
                    (name, version)
                };
                let ecosystem = if registry == Registry::Npm {
                    crate::hunt::Ecosystem::Npm
                } else {
                    crate::hunt::Ecosystem::PyPi
                };
                if spec_is_exact(&Launch {
                    launcher: "policy",
                    registry,
                    spec: spec.clone(),
                }) != Some(true)
                    || !valid_name(ecosystem, &name)
                {
                    return Err("wrapper target is not an exact registry package");
                }
                identity.package = Some(PackageIdentity {
                    ecosystem: ecosystem.as_str().into(),
                    name: crate::hunt::popular::normalize(ecosystem, &name),
                    version: version.ok_or("wrapper package version is unspecified")?,
                });
            }
            _ if matches!(launcher.as_str(), "node" | "python" | "python3")
                || resolved_base.starts_with("python")
                || resolved_base == "node" =>
            {
                let target = argv
                    .first()
                    .filter(|arg| !arg.starts_with('-'))
                    .ok_or("interpreter requires a local script argument")?;
                let script = crate::policy::contained(&root, &root.join(target))
                    .map_err(|_| "script is unresolved or escapes the working root")?;
                identity.target = Some(
                    script
                        .strip_prefix(&root)
                        .map_err(|_| "script escapes the working root")?
                        .to_str()
                        .ok_or("script path is not UTF-8")?
                        .replace('\\', "/"),
                );
                identity.target_sha256 = Some(policy_file_sha256(&script, false)?);
            }
            _ if !argv.is_empty() => {
                return Err("arguments of this launcher cannot be resolved to a target");
            }
            _ => {}
        }
        identity
            .validate()
            .map_err(|_| "invalid MCP execution identity")?;
        Ok(identity)
    }
}

fn policy_file_sha256(path: &std::path::Path, executable: bool) -> Result<String, &'static str> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    const CAP: u64 = 256 * 1024 * 1024;
    let file = crate::remediation::open_canonical_regular(path)
        .map_err(|_| "cannot open MCP execution input")?;
    let metadata = file
        .metadata()
        .map_err(|_| "cannot inspect MCP execution input")?;
    if !metadata.is_file() || metadata.len() > CAP {
        return Err("MCP execution input is not a bounded regular file");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if executable && metadata.permissions().mode() & 0o111 == 0 {
            return Err("MCP executable lacks launch permissions");
        }
    }
    #[cfg(not(unix))]
    let _ = executable;
    let mut digest = Sha256::new();
    struct Writer<'a>(&'a mut Sha256);
    impl std::io::Write for Writer<'_> {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.update(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let bytes = std::io::copy(&mut file.take(CAP + 1), &mut Writer(&mut digest))
        .map_err(|_| "cannot read MCP execution input")?;
    if bytes != metadata.len() || bytes > CAP {
        return Err("MCP execution input changed during inspection");
    }
    Ok(hex::encode(digest.finalize()))
}

#[cfg(test)]
#[path = "mcp_tests.rs"]
mod tests;
