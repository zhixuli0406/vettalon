//! Discovery of agent toolchain items (see the table in
//! `docs/TOOLCHAIN-AUDIT.md`). Reads only; nothing found is executed.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::Value;

use super::content::{
    Budget, ConfigIdentities, DirContent, FileRecord, ReadCtx, ReadFail, Stop, TextFile, list_dir,
    read_tree, read_verified, tree_hash,
};
use super::mcp::McpEntry;
use super::{capabilities::Capability, jsonc, rules_files::Denials};

#[path = "control_discovery.rs"]
mod control_discovery;
pub(super) mod locations;
use super::{
    Agent, Kind, PathDisplay, RawFinding, SKILL_DEPTH, Scope, Selection, clean_text, os_display,
};
use locations::LineIndex;

/// Config files (`~/.claude.json`, `config.toml`, manifests) are read up to this.
const CONFIG_CAP: u64 = 32 * 1024 * 1024;
/// Parts of a plugin install that are content.
const PLUGIN_PARTS: &[&str] = &["skills", "hooks", ".claude-plugin", ".mcp.json"];
/// Plugin files that are parsed structurally instead of scanned line by line.
pub const STRUCTURED: &[&str] = &[
    "hooks/hooks.json",
    ".mcp.json",
    ".claude-plugin/plugin.json",
];

/// An MCP entry with where it was configured.
#[derive(Clone)]
pub struct McpSite {
    pub entry: McpEntry,
    pub file: PathBuf,
    pub line: Option<usize>,
}

/// A string found in a manifest (hook command, description).
#[derive(Debug, Clone)]
pub struct Located {
    pub text: String,
    pub file: PathBuf,
    pub line: Option<usize>,
}

/// One discovered item with the content the rules need.
#[derive(Clone)]
pub struct Discovered {
    pub id: String,
    pub agent: Agent,
    pub kind: Kind,
    pub scope: Scope,
    pub name: String,
    pub path: PathBuf,
    pub files: Vec<FileRecord>,
    pub hash: String,
    pub incomplete: Vec<String>,
    /// Findings produced while reading (TC006, TC010, TC011, TC012).
    pub read_findings: Vec<RawFinding>,
    pub(super) read_outcome: super::rules::RuleOutcome,
    pub texts: Vec<TextFile>,
    pub mcp: Vec<McpSite>,
    pub hooks: Vec<Located>,
    pub descriptions: Vec<Located>,
    pub(super) settings_capabilities: BTreeSet<Capability>,
}

impl Discovered {
    fn new(agent: Agent, kind: Kind, scope: Scope, name: &str, path: &Path) -> Self {
        Discovered {
            id: String::new(),
            agent,
            kind,
            scope,
            name: clean_text(name),
            path: path.to_path_buf(),
            files: Vec::new(),
            hash: tree_hash(&[]),
            incomplete: Vec::new(),
            read_findings: Vec::new(),
            read_outcome: super::rules::RuleOutcome::default(),
            texts: Vec::new(),
            mcp: Vec::new(),
            hooks: Vec::new(),
            descriptions: Vec::new(),
            settings_capabilities: BTreeSet::new(),
        }
    }

    fn with_content(mut self, content: DirContent) -> Self {
        self.hash = tree_hash(&content.files);
        self.files = content.files;
        self.texts = content.texts;
        self.read_findings = content.findings;
        self.incomplete = content.incomplete;
        self
    }

    /// Whether a text file is a structured manifest of this item.
    pub fn is_structured(&self, t: &TextFile) -> bool {
        self.kind == Kind::Plugin && STRUCTURED.contains(&t.rel.as_str())
    }
}

#[derive(Default)]
pub struct Discovery {
    pub items: Vec<Discovered>,
    /// Audit-level reasons (`symlink_not_followed:…`, `parse_error:…`, …).
    pub incomplete: Vec<String>,
    pub(super) project_denials: BTreeMap<Agent, Denials>,
    pub(super) user_denials: BTreeMap<Agent, Denials>,
}

pub fn discover(sel: &Selection, max_file_bytes: u64, display: &PathDisplay) -> Discovery {
    let mut d = Discoverer::new(sel, max_file_bytes, display, Budget::default());
    d.run();
    let mut out = d.out;
    assign_ids(&mut out.items);
    out
}

struct Discoverer<'a> {
    sel: &'a Selection,
    display: &'a PathDisplay,
    max_file_bytes: u64,
    budget: Budget,
    out: Discovery,
    /// Canonical `~/.claude`, `~/.codex`, `~/.agents` (those that exist).
    home_roots: Vec<PathBuf>,
    project_canon: Option<PathBuf>,
    home_canon: Option<PathBuf>,
    /// Canonical `~/.claude/plugins`.
    plugins_canon: Option<PathBuf>,
    identities: ConfigIdentities,
    expanded: ExpansionBudget,
    #[cfg(test)]
    inventory_lookups: usize,
}

enum ReadErr {
    Missing,
    Bad(String),
}

/// Entry and directory counters of one discovery-root walk.
#[derive(Default)]
struct RootWalk {
    entries: usize,
    dirs: usize,
    stopped: bool,
}

impl<'a> Discoverer<'a> {
    fn new(
        sel: &'a Selection,
        max_file_bytes: u64,
        display: &'a PathDisplay,
        budget: Budget,
    ) -> Self {
        let home_roots = [".claude", ".codex", ".agents"]
            .iter()
            .filter_map(|d| sel.home.join(d).canonicalize().ok())
            .collect();
        let plugins_canon = sel.home.join(".claude/plugins").canonicalize().ok();
        Discoverer {
            sel,
            display,
            max_file_bytes,
            budget,
            out: Discovery::default(),
            home_roots,
            project_canon: sel.project.canonicalize().ok(),
            home_canon: sel.home.canonicalize().ok(),
            identities: ConfigIdentities {
                plugin_root: plugins_canon.clone(),
                ..ConfigIdentities::default()
            },
            plugins_canon,
            expanded: ExpansionBudget::default(),
            #[cfg(test)]
            inventory_lookups: 0,
        }
    }
}

impl Discoverer<'_> {
    fn run(&mut self) {
        let home = self.sel.home.clone();
        let project = self.sel.project.clone();
        let same_root = same_dir(&home, &project);
        self.inventory_configs(&home, &project);
        let installs = self.plugin_installs(&home.join(".claude/plugins"));
        self.inventory_plugin_configs(&installs);
        if self.sel.wants(Agent::Claude, Scope::User) {
            self.skills(Agent::Claude, Scope::User, &home.join(".claude/skills"));
        }
        if self.sel.wants(Agent::Claude, Scope::Project)
            && !(same_root && self.sel.wants(Agent::Claude, Scope::User))
        {
            self.skills(
                Agent::Claude,
                Scope::Project,
                &project.join(".claude/skills"),
            );
        }
        if self.sel.wants_agent(Agent::Claude) {
            for install in &installs {
                if self.sel.wants(Agent::Claude, install.scope)
                    && (install.scope == Scope::User
                        || install
                            .project
                            .as_deref()
                            .is_some_and(|path| same_dir(path, &self.sel.project)))
                {
                    self.plugin_item(install);
                }
            }
            self.claude_json(&home.join(".claude.json"));
        }
        if self.sel.wants(Agent::Claude, Scope::Project) {
            let path = project.join(".mcp.json");
            if let Some(target) = self.contained(&path, Scope::Project)
                && let Some((v, text)) = self.config_json(&path, Some(&target))
            {
                self.mcp_servers_in(
                    Agent::Claude,
                    Scope::Project,
                    &path,
                    &v,
                    &LineIndex::json(&text),
                );
            }
        }
        if self.sel.wants(Agent::Codex, Scope::User) {
            self.skills(Agent::Codex, Scope::User, &home.join(".codex/skills"));
            self.skills(Agent::Codex, Scope::User, &home.join(".agents/skills"));
        }
        self.control_plane(&home, &project, same_root);
    }

    fn note(&mut self, reason: &str, path: &Path) {
        let shown = self.display.show(path);
        self.out.incomplete.push(format!("{reason}:{shown}"));
    }

    fn read(&mut self, root: &Path, top_level: Option<&[&str]>) -> DirContent {
        let mut ctx = ReadCtx {
            max_file_bytes: self.max_file_bytes,
            budget: &mut self.budget,
            display: self.display,
            identities: Some(&self.identities),
        };
        read_tree(root, top_level, &mut ctx)
    }

    // ── skills ──────────────────────────────────────────────────────────

    fn skills(&mut self, agent: Agent, scope: Scope, root: &Path) {
        let meta = match std::fs::symlink_metadata(root) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
            Err(_) => return self.note("unreadable", root),
            Ok(m) => m,
        };
        if scope == Scope::Project && meta.file_type().is_symlink() {
            // `<project>/.claude/skills` must be a real directory.
            return self.note("symlink_not_followed", root);
        }
        let Ok(root_canon) = root.canonicalize() else {
            return self.note("unreadable", root);
        };
        if scope == Scope::Project
            && !self
                .project_canon
                .as_ref()
                .is_some_and(|p| root_canon.starts_with(p))
        {
            // e.g. `<project>/.claude` itself is a symlink out of the project.
            return self.note("symlink_outside_trusted_roots", root);
        }
        let mut trusted: Vec<PathBuf> = vec![root_canon.clone()];
        trusted.extend(self.project_canon.clone());
        if scope == Scope::User {
            trusted.extend(self.home_roots.iter().cloned());
        }
        let mut found = Vec::new();
        let mut visited = HashSet::from([root_canon.clone()]);
        let mut walk = RootWalk::default();
        self.walk_skills(
            &root_canon,
            &trusted,
            1,
            &mut visited,
            &mut found,
            &mut walk,
        );
        for (name, dir) in found {
            let content = self.read(&dir, None);
            let item =
                Discovered::new(agent, Kind::Skill, scope, &name, &dir).with_content(content);
            self.out.items.push(item);
        }
    }

    fn walk_skills(
        &mut self,
        dir: &Path,
        trusted: &[PathBuf],
        depth: usize,
        visited: &mut HashSet<PathBuf>,
        found: &mut Vec<(String, PathBuf)>,
        walk: &mut RootWalk,
    ) {
        if walk.stopped {
            return;
        }
        let max = self.budget.item_max_entries;
        let listing = match list_dir(dir, &mut self.budget, &mut walk.entries, max) {
            Ok(l) => l,
            Err(_) => return self.note("unreadable", dir),
        };
        if listing.entry_errors {
            self.note("unreadable", dir);
        }
        match listing.stop {
            Some(Stop::Item) => {
                walk.stopped = true;
                return self.note("limit_reached", dir);
            }
            Some(Stop::Global) => {
                walk.stopped = true;
                return self.out.incomplete.push("global_limit_reached".into());
            }
            None => {}
        }
        for name in listing.names {
            if walk.stopped {
                return;
            }
            let path = dir.join(&name);
            let Some(target) = self.skill_dir_target(&path, trusted) else {
                continue;
            };
            if !visited.insert(target.clone()) {
                continue;
            }
            if target.join("SKILL.md").is_file() {
                found.push((os_display(&name), target));
            } else if depth < SKILL_DEPTH {
                if walk.dirs >= self.budget.item_max_dirs {
                    walk.stopped = true;
                    return self.note("limit_reached", &path);
                }
                walk.dirs += 1;
                self.walk_skills(&target, trusted, depth + 1, visited, found, walk);
            }
        }
    }

    /// The directory an entry under a skills root stands for. A symlink is
    /// followed only when its target is inside one of the `trusted` roots
    /// (the same skills root, the project, and for user roots the canonical
    /// `~/.claude`, `~/.codex`, `~/.agents`); otherwise it is not read.
    fn skill_dir_target(&mut self, path: &Path, trusted: &[PathBuf]) -> Option<PathBuf> {
        let Ok(meta) = std::fs::symlink_metadata(path) else {
            self.note("unreadable", path);
            return None;
        };
        if !meta.file_type().is_symlink() {
            return meta
                .is_dir()
                .then(|| path.canonicalize().unwrap_or_else(|_| path.to_path_buf()));
        }
        match path.canonicalize() {
            Ok(t) if t.is_dir() => {
                if trusted.iter().any(|r| t.starts_with(r)) {
                    Some(t)
                } else {
                    self.note("symlink_outside_trusted_roots", path);
                    None
                }
            }
            Ok(_) => None,
            Err(_) => {
                self.note("unreadable", path);
                None
            }
        }
    }

    // ── plugins ─────────────────────────────────────────────────────────

    fn inventory_plugin_configs(&mut self, installs: &[Install]) {
        let mut visited = HashSet::new();
        for install in installs {
            if !visited.insert(install.path.as_path()) {
                continue;
            }
            #[cfg(test)]
            {
                self.inventory_lookups += 1;
            }
            if let Ok(path) = install.path.canonicalize()
                && self
                    .plugins_canon
                    .as_ref()
                    .is_some_and(|root| path.starts_with(root) && path != *root)
            {
                for name in STRUCTURED {
                    self.identities.plugin.register(&path.join(name));
                }
            }
        }
    }

    fn plugin_installs(&mut self, dir: &Path) -> Vec<Install> {
        if !dir.is_dir() {
            return Vec::new();
        }
        let selected = self.sel.wants_agent(Agent::Claude);
        let manifest = dir.join("installed_plugins.json");
        let mut quota = InstallQuota::new(MAX_PLUGIN_INSTALLS, MAX_PLUGIN_INSTALL_BYTES);
        let installs = match self.read_config(&manifest, None) {
            Ok(text) => match serde_json::from_str::<Value>(&text) {
                Ok(v) if jsonc::within_depth(&v, 0) => {
                    self.parse_installs(&v, &manifest, &mut quota)
                }
                Ok(_) => {
                    self.mark_inventory_limit(&manifest);
                    return Vec::new();
                }
                Err(err) => {
                    if err.to_string().starts_with("recursion limit exceeded") {
                        self.mark_inventory_limit(&manifest);
                        return Vec::new();
                    }
                    if selected {
                        self.note("parse_error", &manifest);
                    }
                    None
                }
            },
            Err(ReadErr::Missing) => {
                if selected {
                    self.note("plugin_manifest_missing", &manifest);
                }
                None
            }
            Err(ReadErr::Bad(reason)) => {
                if reason.starts_with("limit_reached:") || reason == "global_limit_reached" {
                    self.mark_inventory_limit(&manifest);
                    return Vec::new();
                }
                if selected {
                    self.out.incomplete.push(reason);
                }
                None
            }
        };
        match installs {
            Some(list) => list,
            None => {
                if selected {
                    self.note("plugin_manifest_fallback", &dir.join("cache"));
                }
                self.fallback_installs(&dir.join("cache"), &mut quota, selected)
            }
        }
    }

    fn mark_inventory_limit(&mut self, path: &Path) {
        self.identities.plugin_inventory_incomplete = true;
        self.note("plugin_inventory_limit_reached", path);
    }

    fn parse_installs(
        &mut self,
        v: &Value,
        manifest: &Path,
        quota: &mut InstallQuota,
    ) -> Option<Vec<Install>> {
        let selected = self.sel.wants_agent(Agent::Claude);
        let Some(plugins) = v.get("plugins").and_then(Value::as_object) else {
            if selected {
                self.note("parse_error", manifest);
            }
            return None;
        };
        let mut out = Vec::new();
        let mut reported_parse_error = false;
        for (key, value) in plugins {
            let entries = match value {
                Value::Array(entries) => entries.as_slice(),
                _ => std::slice::from_ref(value),
            };
            let key_bytes = key.len().saturating_mul(8);
            let mut shared_key = None;
            for e in entries {
                let path = e.get("installPath").and_then(Value::as_str);
                let project = e.get("projectPath").and_then(Value::as_str);
                let version = e.get("version").and_then(Value::as_str);
                // Charge the expanded display name per record, even though the index shares it.
                let bytes = key_bytes
                    .saturating_add(path.map_or(0, str::len))
                    .saturating_add(project.map_or(0, str::len))
                    .saturating_add(version.map_or_else(
                        || path.map_or(7, |p| p.len().max(7).saturating_mul(3)),
                        |version| version.len().saturating_mul(8),
                    ));
                if !quota.admit(bytes) {
                    self.mark_inventory_limit(manifest);
                    return Some(out);
                }
                let Some(path) = path else {
                    if selected && !reported_parse_error {
                        self.note("parse_error", manifest);
                        reported_parse_error = true;
                    }
                    continue;
                };
                let path = PathBuf::from(path);
                let version = version
                    .map(str::to_string)
                    .or_else(|| path.file_name().map(os_display))
                    .unwrap_or_else(|| "unknown".into());
                let scope = if e.get("scope").and_then(Value::as_str).unwrap_or("user") == "user" {
                    Scope::User
                } else {
                    Scope::Project
                };
                let key = shared_key.get_or_insert_with(|| Arc::<str>::from(key.as_str()));
                out.push(Install {
                    key: Arc::clone(key),
                    version,
                    path,
                    scope,
                    project: project.map(PathBuf::from),
                });
            }
        }
        Some(out)
    }

    fn plugin_item(&mut self, inst: &Install) {
        let name = format!("{}/{}", inst.key, inst.version);
        let canon = inst.path.canonicalize();
        let content = match &canon {
            // `installPath` comes from a config file: only read it when it
            // resolves strictly inside `~/.claude/plugins/`.
            Ok(c)
                if !self
                    .plugins_canon
                    .as_ref()
                    .is_some_and(|root| c.starts_with(root) && c != root) =>
            {
                DirContent {
                    incomplete: vec!["install_path_outside_plugins_root".into()],
                    ..Default::default()
                }
            }
            Ok(c) if c.is_dir() => {
                let c = c.clone();
                self.read(&c, Some(PLUGIN_PARTS))
            }
            _ => DirContent {
                incomplete: vec![format!("unreadable:{}", self.display.show(&inst.path))],
                ..Default::default()
            },
        };
        let path = canon.unwrap_or_else(|_| inst.path.clone());
        let mut item = Discovered::new(Agent::Claude, Kind::Plugin, inst.scope, &name, &path)
            .with_content(content);
        let texts = item.texts.clone();
        for t in texts
            .iter()
            .filter(|t| STRUCTURED.contains(&t.rel.as_str()))
        {
            self.plugin_manifest(&mut item, t);
        }
        self.out.items.push(item);
    }

    fn plugin_manifest(&mut self, item: &mut Discovered, t: &TextFile) {
        let parsed = serde_json::from_str::<Value>(&t.text)
            .ok()
            .filter(|v| jsonc::within_depth(v, 0));
        let Some(v) = parsed else {
            let shown = self.display.show(&t.path);
            item.incomplete.push(format!("parse_error:{shown}"));
            return;
        };
        let index = LineIndex::json(&t.text);
        let reason = match t.rel.as_str() {
            "hooks/hooks.json" | ".claude-plugin/plugin.json" => {
                let hook = t.rel == "hooks/hooks.json";
                let (key, paths, total, reason) = if hook {
                    (
                        "command",
                        &mut self.expanded.hooks,
                        &mut self.expanded.hook_count,
                        "hook_limit_reached",
                    )
                } else {
                    (
                        "description",
                        &mut self.expanded.descriptions,
                        &mut self.expanded.description_count,
                        "description_limit_reached",
                    )
                };
                let mut strings = Vec::new();
                let truncated = collect_key_strings(
                    &v,
                    key,
                    &mut strings,
                    remaining_entries(paths, *total, &t.path),
                );
                let sites = if hook {
                    &mut item.hooks
                } else {
                    &mut item.descriptions
                };
                for text in strings {
                    admit_entry(paths, total, &t.path);
                    sites.push(Located {
                        line: index.string(text),
                        text: text.into(),
                        file: t.path.clone(),
                    });
                }
                truncated.then_some(reason)
            }
            ".mcp.json" => {
                let mut truncated = false;
                let servers = v.get("mcpServers").unwrap_or(&v);
                if let Some(map) = servers.as_object() {
                    for (name, entry) in map.iter().filter(|(_, e)| e.is_object()) {
                        if !admit_entry(
                            &mut self.expanded.servers,
                            &mut self.expanded.server_count,
                            &t.path,
                        ) {
                            truncated = true;
                            break;
                        }
                        item.mcp.push(McpSite {
                            entry: McpEntry::new(name, entry.clone()),
                            file: t.path.clone(),
                            line: index.key(name),
                        });
                    }
                }
                truncated.then_some("mcp_server_limit_reached")
            }
            _ => None,
        };
        if let Some(reason) = reason {
            item.incomplete
                .push(format!("{reason}:{}", self.display.show(&t.path)));
        }
    }

    // ── MCP configs ─────────────────────────────────────────────────────

    fn read_config(&mut self, path: &Path, target: Option<&Path>) -> Result<String, ReadErr> {
        let bad = |reason| ReadErr::Bad(format!("{reason}:{}", self.display.show(path)));
        let target = match target.unwrap_or(path).canonicalize() {
            Ok(canonical) if target.is_some_and(|target| canonical != target) => {
                return Err(bad("changed_during_read"));
            }
            Ok(canonical) => canonical,
            Err(e)
                if e.kind() == std::io::ErrorKind::NotFound
                    && target.is_none()
                    && std::fs::symlink_metadata(path)
                        .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) =>
            {
                return Err(ReadErr::Missing);
            }
            Err(_) => return Err(bad("unreadable")),
        };
        let meta = std::fs::symlink_metadata(&target).map_err(|_| bad("unreadable"))?;
        if !meta.is_file() {
            return Err(bad("unreadable"));
        }
        if meta.len() > CONFIG_CAP {
            return Err(bad("limit_reached"));
        }
        if !self.budget.admit_file(meta.len()) {
            return Err(ReadErr::Bad("global_limit_reached".into()));
        }
        match read_verified(&target, &meta, meta.len()) {
            Ok(bytes) => {
                self.budget.charge(bytes.len() as u64);
                String::from_utf8(bytes).map_err(|_| bad("parse_error"))
            }
            Err(ReadFail::Changed(bytes)) => {
                self.budget.charge(bytes);
                Err(bad("changed_during_read"))
            }
            Err(ReadFail::Unreadable) => Err(bad("unreadable")),
        }
    }

    fn config_text(&mut self, path: &Path, target: Option<&Path>) -> Option<String> {
        match self.read_config(path, target) {
            Ok(text) => Some(text),
            Err(ReadErr::Missing) => None,
            Err(ReadErr::Bad(reason)) => {
                self.out.incomplete.push(reason);
                None
            }
        }
    }

    fn config_json(&mut self, path: &Path, target: Option<&Path>) -> Option<(Value, String)> {
        let text = self.config_text(path, target)?;
        match serde_json::from_str(&text) {
            Ok(v) if jsonc::within_depth(&v, 0) => Some((v, text)),
            _ => {
                self.note("parse_error", path);
                None
            }
        }
    }

    fn claude_json(&mut self, path: &Path) {
        let Some((v, text)) = self.config_json(path, None) else {
            return;
        };
        let index = LineIndex::json(&text);
        if self.sel.wants(Agent::Claude, Scope::User)
            && let Some(servers) = v.get("mcpServers")
        {
            self.mcp_servers(Agent::Claude, Scope::User, path, servers, &index);
        }
        if !self.sel.wants(Agent::Claude, Scope::Project) {
            return;
        }
        let Some(projects) = v.get("projects").and_then(Value::as_object) else {
            return;
        };
        for (p, pv) in projects {
            if same_dir(Path::new(p), &self.sel.project)
                && let Some(servers) = pv.get("mcpServers")
            {
                self.mcp_servers(Agent::Claude, Scope::Project, path, servers, &index);
            }
        }
    }

    /// `{"mcpServers": {...}}` in a project `.mcp.json`.
    fn mcp_servers_in(
        &mut self,
        agent: Agent,
        scope: Scope,
        path: &Path,
        v: &Value,
        index: &LineIndex,
    ) {
        match v.get("mcpServers") {
            Some(servers) => self.mcp_servers(agent, scope, path, servers, index),
            None => self.note("parse_error", path),
        }
    }

    fn mcp_servers(
        &mut self,
        agent: Agent,
        scope: Scope,
        path: &Path,
        servers: &Value,
        index: &LineIndex,
    ) {
        let Some(map) = servers.as_object() else {
            return self.note("parse_error", path);
        };
        for (name, entry) in map {
            if !self.admit_server(path) {
                break;
            }
            if !entry.is_object() {
                self.note("parse_error", path);
                continue;
            }
            self.push_mcp(
                agent,
                scope,
                path,
                McpEntry::new(name, entry.clone()),
                index.key(name),
            );
        }
    }

    fn push_mcp(
        &mut self,
        agent: Agent,
        scope: Scope,
        path: &Path,
        entry: McpEntry,
        line: Option<usize>,
    ) {
        let mut item = Discovered::new(agent, Kind::Mcp, scope, &entry.name, path);
        item.files = entry.field_records();
        item.hash = entry.hash();
        item.mcp.push(McpSite {
            entry,
            file: path.to_path_buf(),
            line,
        });
        self.out.items.push(item);
    }
}

const MAX_PLUGIN_INSTALLS: usize = 4_096;
const MAX_PLUGIN_INSTALL_BYTES: usize = 8 * 1024 * 1024;

struct InstallQuota {
    remaining: usize,
    bytes: usize,
}

impl InstallQuota {
    fn new(remaining: usize, bytes: usize) -> Self {
        Self { remaining, bytes }
    }

    fn admit(&mut self, bytes: usize) -> bool {
        if self.remaining == 0 || bytes > self.bytes {
            return false;
        }
        self.remaining -= 1;
        self.bytes -= bytes;
        true
    }
}

struct Install {
    key: Arc<str>,
    version: String,
    path: PathBuf,
    scope: Scope,
    project: Option<PathBuf>,
}

impl Discoverer<'_> {
    /// `cache/<marketplace>/<plugin>/<version>/` when the manifest is unusable.
    fn fallback_installs(
        &mut self,
        cache: &Path,
        quota: &mut InstallQuota,
        selected: bool,
    ) -> Vec<Install> {
        let mut walk = RootWalk::default();
        let mut out = Vec::new();
        let name = |p: &Path| p.file_name().map(os_display).unwrap_or_default();
        for mkt in self.sorted_dirs(cache, &mut walk, selected) {
            for plugin in self.sorted_dirs(&mkt, &mut walk, selected) {
                let key: Arc<str> = format!("{}@{}", name(&plugin), name(&mkt)).into();
                for ver in self.sorted_dirs(&plugin, &mut walk, selected) {
                    let bytes = key
                        .len()
                        .saturating_add(ver.as_os_str().len().saturating_mul(4));
                    if !quota.admit(bytes) {
                        self.mark_inventory_limit(cache);
                        return out;
                    }
                    out.push(Install {
                        key: Arc::clone(&key),
                        version: name(&ver),
                        path: ver,
                        scope: Scope::User,
                        project: None,
                    });
                }
            }
        }
        if walk.stopped {
            self.mark_inventory_limit(cache);
        }
        out
    }

    /// Real (non-symlink) subdirectories of `dir`, sorted; the listing is
    /// streamed and counted like any other directory walk.
    fn sorted_dirs(&mut self, dir: &Path, walk: &mut RootWalk, selected: bool) -> Vec<PathBuf> {
        if walk.stopped {
            return Vec::new();
        }
        let max = self.budget.item_max_entries;
        let listing = match list_dir(dir, &mut self.budget, &mut walk.entries, max) {
            Ok(l) => l,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
            Err(_) => {
                if selected {
                    self.note("unreadable", dir);
                }
                return Vec::new();
            }
        };
        if listing.entry_errors && selected {
            self.note("unreadable", dir);
        }
        match listing.stop {
            Some(Stop::Item | Stop::Global) => {
                walk.stopped = true;
            }
            None => {}
        }
        listing
            .names
            .iter()
            .map(|n| dir.join(n))
            .filter(|p| std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir()))
            .collect()
    }
}

fn same_dir(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    match (a.canonicalize(), b.canonicalize()) {
        (Ok(x), Ok(y)) => x == y,
        _ => false,
    }
}

// The parsed manifest has already passed the depth limit.
fn collect_key_strings<'a>(
    value: &'a Value,
    key: &str,
    out: &mut Vec<&'a str>,
    limit: usize,
) -> bool {
    match value {
        Value::Object(map) => map.iter().any(|(name, value)| {
            if name == key
                && let Some(text) = value.as_str()
            {
                if out.len() >= limit {
                    return true;
                }
                out.push(text);
                return false;
            }
            collect_key_strings(value, key, out, limit)
        }),
        Value::Array(values) => values
            .iter()
            .any(|value| collect_key_strings(value, key, out, limit)),
        _ => false,
    }
}

pub(super) const MAX_CONFIG_ENTRIES: usize = 512;
const MAX_AUDIT_ENTRIES: usize = 8_192;

#[derive(Default)]
struct ExpansionBudget {
    servers: HashMap<PathBuf, usize>,
    hooks: HashMap<PathBuf, usize>,
    descriptions: HashMap<PathBuf, usize>,
    server_count: usize,
    hook_count: usize,
    description_count: usize,
}

fn remaining_entries(files: &HashMap<PathBuf, usize>, total: usize, path: &Path) -> usize {
    let local = files.get(path).copied().unwrap_or(0);
    (MAX_CONFIG_ENTRIES - local).min(MAX_AUDIT_ENTRIES - total)
}

fn admit_entry(files: &mut HashMap<PathBuf, usize>, total: &mut usize, path: &Path) -> bool {
    if *total >= MAX_AUDIT_ENTRIES {
        return false;
    }
    let local = files.entry(path.to_path_buf()).or_default();
    if *local >= MAX_CONFIG_ENTRIES {
        return false;
    }
    *local += 1;
    *total += 1;
    true
}

impl Discoverer<'_> {
    fn admit_server(&mut self, path: &Path) -> bool {
        let ok = admit_entry(
            &mut self.expanded.servers,
            &mut self.expanded.server_count,
            path,
        );
        if !ok {
            self.note("mcp_server_limit_reached", path);
        }
        ok
    }

    fn remaining_hooks(&self, path: &Path) -> usize {
        remaining_entries(&self.expanded.hooks, self.expanded.hook_count, path)
    }

    fn admit_hook(&mut self, path: &Path) -> bool {
        let ok = admit_entry(
            &mut self.expanded.hooks,
            &mut self.expanded.hook_count,
            path,
        );
        if !ok {
            self.note("hook_limit_reached", path);
        }
        ok
    }
}

fn assign_ids(items: &mut [Discovered]) {
    for item in items.iter_mut() {
        item.id = format!(
            "{}:{}:{}:{}",
            item.agent.as_str(),
            item.kind.as_str(),
            item.scope.as_str(),
            item.name
        );
    }
    let reserved: HashSet<_> = items.iter().map(|item| item.id.clone()).collect();
    let mut used = HashSet::new();
    let mut next = HashMap::new();
    for item in items {
        if used.insert(item.id.clone()) {
            continue;
        }
        let suffix = next.entry(item.id.clone()).or_insert(2);
        loop {
            let candidate = format!("{}#{}", item.id, suffix);
            *suffix += 1;
            if !reserved.contains(&candidate) && used.insert(candidate.clone()) {
                item.id = candidate;
                break;
            }
        }
    }
}

#[cfg(test)]
#[path = "discover_tests.rs"]
mod tests;
