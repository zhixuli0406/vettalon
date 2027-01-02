//! Workspace and user control-plane locations for the supported agents.

use std::path::Path;

use crate::toolchain::{Agent, Kind, Scope, encode_path, jsonc, keyed_hex, mcp, rules, settings};

use super::{
    Discovered, Discoverer, FileRecord, LineIndex, PathBuf, ReadCtx, RootWalk, Stop, list_dir,
    tree_hash,
};
use crate::toolchain::content::read_rule_file;

const RULE_DEPTH: usize = 4;
const PROJECT_RULE_DEPTH: usize = 16;
const PROJECT_RULE_NAMES: &[&str] = &["AGENTS.md", "AGENTS.override.md"];

#[derive(Clone, Copy)]
enum Config {
    Json,
    Jsonc,
    Toml,
}

impl Discoverer<'_> {
    pub(super) fn inventory_configs(&mut self, home: &Path, project: &Path) {
        for spec in CONFIGS {
            let root = if spec.scope == Scope::User {
                home
            } else {
                project
            };
            self.identities.standard.register(&root.join(spec.rel));
        }
        self.identities
            .standard
            .register(&project.join(".mcp.json"));
        self.identities
            .standard
            .register(&home.join(".claude.json"));
        self.identities
            .standard
            .register(&home.join(".claude/plugins/installed_plugins.json"));
    }

    pub(super) fn control_plane(&mut self, home: &Path, project: &Path, same_root: bool) {
        use Agent::*;
        use Scope::*;

        for (agent, scope, paths) in [
            (
                Claude,
                Project,
                &["CLAUDE.md", "CLAUDE.local.md", ".claude/CLAUDE.md"][..],
            ),
            (Claude, User, &[".claude/CLAUDE.md"]),
            (Cursor, Project, &[".cursorrules"]),
            (Windsurf, Project, &[".windsurfrules"]),
            (
                Windsurf,
                User,
                &[".codeium/windsurf/memories/global_rules.md"],
            ),
            (Vscode, Project, &[".github/copilot-instructions.md"]),
            (Gemini, Project, &["GEMINI.md"]),
            (Gemini, User, &[".gemini/GEMINI.md"]),
            (Shared, Project, PROJECT_RULE_NAMES),
        ] {
            if self.sel.wants(agent, scope) {
                let root = if scope == User { home } else { project };
                for relative in paths {
                    // At home the same Claude memory file already has a user item.
                    if same_root
                        && scope == Project
                        && *relative == ".claude/CLAUDE.md"
                        && self.sel.wants(agent, User)
                    {
                        continue;
                    }
                    let path = root.join(relative);
                    if let Some(target) = self.contained(&path, scope) {
                        self.push_rule(agent, scope, root, &path, &target);
                    }
                }
            }
        }

        if self.sel.wants(Shared, Project) {
            let spec = RuleTree {
                agent: Shared,
                scope: Project,
                root: project,
                suffixes: &[],
            };
            self.walk_rules(&spec, project, 0, &mut RootWalk::default());
        }

        for (agent, scope, relative, suffixes) in [
            (Claude, Project, ".claude/rules", &[".md"][..]),
            (Claude, User, ".claude/rules", &[".md"]),
            (Cursor, Project, ".cursor/rules", &[".md", ".mdc"]),
            (Windsurf, Project, ".windsurf/rules", &[".md"]),
            (
                Vscode,
                Project,
                ".github/instructions",
                &[".instructions.md"],
            ),
            (Vscode, Project, ".clinerules", &[".md"]),
        ] {
            if self.sel.wants(agent, scope)
                && !(same_root
                    && agent == Claude
                    && scope == Project
                    && self.sel.wants(agent, User))
            {
                let root = if scope == User { home } else { project };
                let path = root.join(relative);
                if let Some(target) = self.contained(&path, scope) {
                    if target.is_file() && relative == ".clinerules" {
                        self.push_rule(agent, scope, root, &path, &target);
                    } else if target.is_dir() {
                        let spec = RuleTree {
                            agent,
                            scope,
                            root,
                            suffixes,
                        };
                        self.walk_rules(&spec, &path, 0, &mut RootWalk::default());
                    } else {
                        self.note("unreadable", &path);
                    }
                }
            }
        }

        if self.sel.wants(Codex, Project) && !(same_root && self.sel.wants(Codex, User)) {
            self.skills(Codex, Project, &project.join(".codex/skills"));
            self.skills(Codex, Project, &project.join(".agents/skills"));
        }
        for (scope, root) in [(User, home), (Project, project)] {
            if self.sel.wants(Cursor, scope)
                && !(scope == Project && same_root && self.sel.wants(Cursor, User))
            {
                let path = root.join(".cursor/skills");
                if self.contained(&path, scope).is_some() {
                    self.skills(Cursor, scope, &path);
                }
            }
        }

        for spec in CONFIGS {
            if !self.sel.wants(spec.agent, spec.scope) {
                continue;
            }
            if same_root
                && spec.scope == Project
                && self.sel.wants(spec.agent, User)
                && CONFIGS.iter().any(|other| {
                    other.scope == User && other.agent == spec.agent && other.rel == spec.rel
                })
            {
                continue;
            }
            let root = if spec.scope == User { home } else { project };
            self.control_config(spec, &root.join(spec.rel));
        }
    }

    pub(super) fn contained(&mut self, path: &Path, scope: Scope) -> Option<PathBuf> {
        match std::fs::symlink_metadata(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
            Err(_) => {
                self.note("unreadable", path);
                return None;
            }
            Ok(_) => {}
        }
        let canonical = match path.canonicalize() {
            Ok(canonical) => canonical,
            Err(_) => {
                self.note("unreadable", path);
                return None;
            }
        };
        let base = match scope {
            Scope::Project => &self.project_canon,
            Scope::User => &self.home_canon,
        };
        if !base
            .as_ref()
            .is_some_and(|base| canonical.starts_with(base))
        {
            self.note("symlink_outside_trusted_roots", path);
            return None;
        }
        Some(canonical)
    }

    fn push_rule(&mut self, agent: Agent, scope: Scope, root: &Path, path: &Path, target: &Path) {
        let name = encode_path(
            path.strip_prefix(root)
                .expect("rule path is relative to its scope"),
        );
        let Ok(meta) = std::fs::symlink_metadata(target) else {
            return self.note("unreadable", path);
        };
        let mut ctx = ReadCtx {
            max_file_bytes: self.max_file_bytes,
            budget: &mut self.budget,
            display: self.display,
            identities: Some(&self.identities),
        };
        let content = read_rule_file(path, target, &meta, &name, &mut ctx);
        if content
            .incomplete
            .iter()
            .any(|reason| reason.starts_with("settings_alias_not_scanned:"))
        {
            self.out.incomplete.extend(content.incomplete);
            return;
        }
        self.out
            .items
            .push(Discovered::new(agent, Kind::Rules, scope, &name, path).with_content(content));
    }

    fn walk_rules(&mut self, spec: &RuleTree<'_>, dir: &Path, depth: usize, walk: &mut RootWalk) {
        if walk.stopped {
            return;
        }
        let project_tree = spec.agent == Agent::Shared;
        let depth_limit = if project_tree {
            PROJECT_RULE_DEPTH
        } else {
            RULE_DEPTH
        };
        let Some(target) = self.contained(dir, spec.scope) else {
            return;
        };
        if project_tree
            && depth > 0
            && !self.project_canon.as_ref().is_some_and(|root| {
                dir.strip_prefix(spec.root)
                    .is_ok_and(|relative| root.join(relative) == target)
            })
        {
            return self.note("symlink_not_followed", dir);
        }
        let cap = self.budget.item_max_entries;
        let listing = match list_dir(&target, &mut self.budget, &mut walk.entries, cap) {
            Ok(listing) => listing,
            Err(_) => return self.note("unreadable", dir),
        };
        if listing.entry_errors {
            self.note("unreadable", dir);
        }
        if let Some(stop) = listing.stop {
            walk.stopped = true;
            match stop {
                Stop::Item => self.note("limit_reached", dir),
                Stop::Global => self.out.incomplete.push("global_limit_reached".into()),
            }
            return;
        }
        for name in listing.names {
            if walk.stopped {
                return;
            }
            let path = dir.join(&name);
            let matches = if project_tree {
                depth > 0
                    && name
                        .to_str()
                        .is_some_and(|name| PROJECT_RULE_NAMES.contains(&name))
            } else {
                rule_filename_matches(&name, spec.suffixes)
            };
            if project_tree
                && name
                    .to_str()
                    .is_some_and(|name| crate::audit::intake::SKIP_DIR_NAMES.contains(&name))
            {
                continue;
            }
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                self.note("unreadable", &path);
                continue;
            };
            if meta.file_type().is_symlink() {
                // File aliases inside the scope are okay. Directory links are
                // refused here to avoid cycles and duplicate rule inventories.
                if (!project_tree || matches)
                    && let Some(canonical) = self.contained(&path, spec.scope)
                {
                    if canonical.is_dir() {
                        self.note("symlink_not_followed", &path);
                    } else if matches {
                        self.push_rule(spec.agent, spec.scope, spec.root, &path, &canonical);
                    }
                }
                continue;
            }
            if meta.is_dir() {
                if project_tree {
                    match std::fs::symlink_metadata(path.join(".git")) {
                        Ok(_) => continue,
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                        Err(_) => {
                            self.note("unreadable", &path);
                            continue;
                        }
                    }
                    if depth >= depth_limit {
                        self.note("depth_limit_reached", &path);
                    }
                }
                if depth >= depth_limit {
                    continue;
                }
                if walk.dirs >= self.budget.item_max_dirs {
                    walk.stopped = true;
                    return self.note("limit_reached", &path);
                }
                walk.dirs += 1;
                self.walk_rules(spec, &path, depth + 1, walk);
            } else if matches && let Some(canonical) = self.contained(&path, spec.scope) {
                self.push_rule(spec.agent, spec.scope, spec.root, &path, &canonical);
            }
        }
    }

    fn control_config(&mut self, spec: &ConfigSite, path: &Path) {
        let Some(target) = self.contained(path, spec.scope) else {
            return;
        };
        let Some(text) = self.config_text(path, Some(&target)) else {
            return;
        };
        let jsonc_source = if matches!(spec.format, Config::Jsonc) {
            let Some(source) = jsonc::strip(&text) else {
                return self.note("parse_error", path);
            };
            Some(source)
        } else {
            None
        };
        let source = jsonc_source.as_deref().unwrap_or(&text);
        let parsed = match spec.format {
            Config::Json | Config::Jsonc => serde_json::from_str(source).ok(),
            Config::Toml => toml::from_str::<toml::Table>(source)
                .ok()
                .and_then(|table| serde_json::to_value(table).ok()),
        };
        let Some(mut value) = parsed.filter(|v| v.is_object() && jsonc::within_depth(v, 0)) else {
            self.note("parse_error", path);
            return;
        };
        if spec.denials {
            let denials = match spec.scope {
                Scope::User => &mut self.out.user_denials,
                Scope::Project => &mut self.out.project_denials,
            };
            denials.entry(spec.agent).or_default().record(&value);
        }
        let index = match spec.format {
            Config::Toml => LineIndex::toml(source),
            _ => LineIndex::json(source),
        };
        let mut had_servers = false;
        for key in spec.mcp_keys {
            if let Some(servers) = value.as_object_mut().and_then(|object| object.remove(*key)) {
                had_servers = true;
                self.mcp_servers(spec.agent, spec.scope, path, &servers, &index);
            }
        }
        if !spec.settings {
            if !had_servers {
                self.note("parse_error", path);
            }
            return;
        }
        let mut item = Discovered::new(spec.agent, Kind::Settings, spec.scope, spec.rel, path);
        let content = if spec.mcp_keys.is_empty() {
            text.clone()
        } else {
            mcp::canonical(&value)
        };
        // Every settings file may contain literal credentials, even under an
        // unrecognized key. Use a keyed digest and never publish excerpts.
        item.files.push(FileRecord {
            rel: spec.rel.into(),
            sha256: format!("hmac:{}", keyed_hex(content.as_bytes())),
        });
        item.hash = tree_hash(&item.files);
        item.read_outcome = rules::scan_hidden(path, &text, &mut item.read_findings);
        let http_hooks = settings::analyze(&mut item, &value, &index, self.remaining_hooks(path));
        for _ in 0..http_hooks + item.hooks.len() {
            self.admit_hook(path);
        }
        self.out.items.push(item);
    }
}

struct RuleTree<'a> {
    agent: Agent,
    scope: Scope,
    root: &'a Path,
    suffixes: &'a [&'a str],
}

struct ConfigSite {
    agent: Agent,
    scope: Scope,
    rel: &'static str,
    format: Config,
    mcp_keys: &'static [&'static str],
    settings: bool,
    denials: bool,
}

impl ConfigSite {
    const fn settings(agent: Agent, scope: Scope, rel: &'static str, denials: bool) -> Self {
        Self {
            agent,
            scope,
            rel,
            format: Config::Json,
            mcp_keys: &[],
            settings: true,
            denials,
        }
    }
}

use Agent::{Claude, Codex, Cursor, Gemini, Vscode, Windsurf};
use Scope::{Project, User};

const CONFIGS: &[ConfigSite] = &[
    ConfigSite::settings(Claude, User, ".claude/settings.json", true),
    ConfigSite::settings(Claude, Project, ".claude/settings.json", true),
    ConfigSite::settings(Claude, Project, ".claude/settings.local.json", true),
    ConfigSite {
        agent: Codex,
        scope: User,
        rel: ".codex/config.toml",
        format: Config::Toml,
        mcp_keys: &["mcp_servers"],
        settings: true,
        denials: false,
    },
    ConfigSite {
        agent: Codex,
        scope: Project,
        rel: ".codex/config.toml",
        format: Config::Toml,
        mcp_keys: &["mcp_servers"],
        settings: true,
        denials: false,
    },
    ConfigSite {
        agent: Cursor,
        scope: User,
        rel: ".cursor/mcp.json",
        format: Config::Json,
        mcp_keys: &["mcpServers"],
        settings: false,
        denials: false,
    },
    ConfigSite {
        agent: Cursor,
        scope: Project,
        rel: ".cursor/mcp.json",
        format: Config::Json,
        mcp_keys: &["mcpServers"],
        settings: false,
        denials: false,
    },
    ConfigSite::settings(Cursor, User, ".cursor/hooks.json", false),
    ConfigSite::settings(Cursor, Project, ".cursor/hooks.json", false),
    ConfigSite::settings(Cursor, User, ".cursor/permissions.json", true),
    ConfigSite {
        agent: Windsurf,
        scope: User,
        rel: ".codeium/windsurf/mcp_config.json",
        format: Config::Json,
        mcp_keys: &["mcpServers"],
        settings: false,
        denials: false,
    },
    ConfigSite {
        agent: Vscode,
        scope: Project,
        rel: ".vscode/mcp.json",
        format: Config::Jsonc,
        mcp_keys: &["servers", "mcpServers"],
        settings: false,
        denials: false,
    },
    ConfigSite {
        format: Config::Jsonc,
        ..ConfigSite::settings(Vscode, Project, ".vscode/tasks.json", false)
    },
    ConfigSite {
        format: Config::Jsonc,
        ..ConfigSite::settings(Vscode, Project, ".vscode/launch.json", false)
    },
    ConfigSite {
        mcp_keys: &["mcpServers"],
        ..ConfigSite::settings(Gemini, User, ".gemini/settings.json", false)
    },
    ConfigSite {
        mcp_keys: &["mcpServers"],
        ..ConfigSite::settings(Gemini, Project, ".gemini/settings.json", false)
    },
];

fn rule_filename_matches(name: &std::ffi::OsStr, suffixes: &[&str]) -> bool {
    suffixes
        .iter()
        .any(|suffix| name.as_encoded_bytes().ends_with(suffix.as_bytes()))
}

#[cfg(all(test, unix))]
mod tests {
    use super::rule_filename_matches;
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    #[test]
    fn matches_ascii_extension_even_with_non_utf8_prefix() {
        let name = OsStr::from_bytes(b"rule\xff%.instructions.md");
        assert!(rule_filename_matches(name, &[".instructions.md"]));
        assert!(!rule_filename_matches(name, &[".mdc"]));
    }
}
