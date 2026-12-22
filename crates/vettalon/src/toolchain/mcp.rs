//! MCP server entries: redaction, canonical hash and rules MC001, MC003,
//! MC004, MC005, MC007 (MC002 lives in [`super::npm`]).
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

// ── launchers (MC001 / MC002) ─────────────────────────────────────────────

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

const NPX_VALUE_FLAGS: &[&str] = &[
    "--registry",
    "--cache",
    "--userconfig",
    "--prefix",
    "-c",
    "--call",
    "--node-options",
    "-w",
    "--workspace",
];
const UVX_VALUE_FLAGS: &[&str] = &[
    "--with",
    "--with-editable",
    "--with-requirements",
    "--python",
    "-p",
    "--index",
    "--index-url",
    "--extra-index-url",
    "--default-index",
    "--constraint",
    "-c",
    "--override",
    "--cache-dir",
    "--directory",
    "--project",
    "--config-file",
    "--env-file",
    "--exclude-newer",
    "--index-strategy",
    "--resolution",
    "--prerelease",
    "--python-preference",
];
const PIPX_VALUE_FLAGS: &[&str] = &["--python", "--pip-args", "--index-url"];

/// Package spec: the value of a package flag, else the first positional.
fn pick_spec(args: &[String], value_flags: &[&str], package_flags: &[&str]) -> Option<String> {
    let mut first_positional = None;
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            first_positional = first_positional.or_else(|| args.get(i + 1).cloned());
            break;
        }
        if let Some((flag, value)) = a.split_once('=')
            && flag.starts_with('-')
        {
            if package_flags.contains(&flag) {
                return Some(value.to_string());
            }
        } else if package_flags.contains(&a) {
            return args.get(i + 1).cloned();
        } else if value_flags.contains(&a) {
            i += 1;
        } else if !a.starts_with('-') && first_positional.is_none() {
            first_positional = Some(a.to_string());
            break;
        }
        i += 1;
    }
    first_positional
}

/// Skip leading flags and require `word` as the first positional.
fn after_subcommand<'a>(args: &'a [String], words: &[&str]) -> Option<&'a [String]> {
    let pos = args.iter().position(|a| !a.starts_with('-'))?;
    words
        .contains(&args[pos].as_str())
        .then(|| &args[pos + 1..])
}

pub(super) fn base_name(command: &str) -> String {
    let base = command
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(command)
        .to_ascii_lowercase();
    for ext in [".cmd", ".exe", ".ps1", ".bat"] {
        if let Some(s) = base.strip_suffix(ext) {
            return s.to_string();
        }
    }
    base
}

/// The package a launcher command would fetch, if it is one.
pub fn launcher_package(command: &str, args: &[String]) -> Option<Launch> {
    let npm = |launcher: &'static str, spec: String| Launch {
        launcher,
        registry: Registry::Npm,
        spec,
    };
    let pypi = |launcher: &'static str, spec: String| Launch {
        launcher,
        registry: Registry::PyPi,
        spec,
    };
    match base_name(command).as_str() {
        "npx" => pick_spec(args, NPX_VALUE_FLAGS, &["-p", "--package"]).map(|s| npm("npx", s)),
        "bunx" => pick_spec(args, &[], &["-p", "--package"]).map(|s| npm("bunx", s)),
        "pnpx" => pick_spec(args, &[], &["--package"]).map(|s| npm("pnpm dlx", s)),
        "pnpm" => after_subcommand(args, &["dlx"])
            .and_then(|rest| pick_spec(rest, &["--registry"], &["--package"]))
            .map(|s| npm("pnpm dlx", s)),
        "yarn" => after_subcommand(args, &["dlx"])
            .and_then(|rest| pick_spec(rest, &[], &["-p", "--package"]))
            .map(|s| npm("yarn dlx", s)),
        "npm" => after_subcommand(args, &["exec", "x"])
            .and_then(|rest| pick_spec(rest, NPX_VALUE_FLAGS, &["-p", "--package"]))
            .map(|s| npm("npm exec", s)),
        "uvx" => pick_spec(args, UVX_VALUE_FLAGS, &["--from"]).map(|s| pypi("uvx", s)),
        "uv" => after_subcommand(args, &["tool"])
            .and_then(|rest| after_subcommand(rest, &["run"]))
            .and_then(|rest| pick_spec(rest, UVX_VALUE_FLAGS, &["--from"]))
            .map(|s| pypi("uv tool run", s)),
        "pipx" => after_subcommand(args, &["run"])
            .and_then(|rest| pick_spec(rest, PIPX_VALUE_FLAGS, &["--spec"]))
            .map(|s| pypi("pipx run", s)),
        _ => None,
    }
}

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
    let Some(launch) = launcher_package(cmd, &entry.args()) else {
        return;
    };
    if spec_is_exact(&launch) == Some(false) {
        out.push(RawFinding::new(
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
        ));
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

#[cfg(test)]
#[path = "mcp_tests.rs"]
mod tests;
