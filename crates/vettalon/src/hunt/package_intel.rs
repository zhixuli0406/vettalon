//! Shared offline package signals and project registry exclusions.

use std::collections::{BTreeSet, HashMap};
use std::path::Path;

pub mod spec;

use super::Ecosystem;
use super::mal_index::{self, MalIndex, MalIndexInfo};
use super::malicious::{self, Signal};
use super::popular::normalize;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Package {
    pub ecosystem: Ecosystem,
    pub name: String,
    pub version: Option<String>,
}

#[derive(Default)]
pub struct OfflineSignals {
    pub mal_ids: Vec<String>,
    pub all_versions: bool,
    pub typo: Option<Signal>,
}

pub struct PackageIntel {
    indexes: Vec<MalIndex>,
    typos: HashMap<(Ecosystem, String), Result<Option<Signal>, String>>,
    pub incomplete: BTreeSet<String>,
}

impl PackageIntel {
    pub fn load(dir: &Path) -> Self {
        let (indexes, errors) = mal_index::load_dir(dir);
        let mut incomplete = BTreeSet::new();
        if !errors.is_empty() {
            incomplete.insert("mal_index_unusable".into());
        }
        Self {
            indexes,
            typos: HashMap::new(),
            incomplete,
        }
    }

    pub fn index_info(&self) -> Vec<MalIndexInfo> {
        self.indexes
            .iter()
            .map(|index| {
                let mut info = index.info();
                info.source_url = crate::toolchain::display_url(&info.source_url);
                info.archive_sha256 = crate::toolchain::message(&info.archive_sha256);
                info.fetched_at = crate::toolchain::message(&info.fetched_at);
                info
            })
            .collect()
    }

    pub fn signals(&mut self, p: &Package) -> OfflineSignals {
        let eco = p.ecosystem;
        let mut found_index = false;
        let mut result = OfflineSignals::default();
        for index in self
            .indexes
            .iter()
            .filter(|i| mal_index::ecosystem_of(&i.ecosystem) == Some(eco))
        {
            found_index = true;
            for entry in index.named(eco, &p.name).filter(|e| {
                e.all_versions || p.version.as_ref().is_none_or(|v| e.versions.contains(v))
            }) {
                result.all_versions |= entry.all_versions;
                result.mal_ids.push(entry.id.clone());
            }
        }
        result.mal_ids.sort_unstable();
        result.mal_ids.dedup();
        if !found_index {
            self.incomplete
                .insert(format!("mal_index_absent:{}", eco.as_str()));
        }
        match self
            .typos
            .entry((eco, normalize(eco, &p.name)))
            .or_insert_with(|| malicious::typosquat(eco, &p.name))
        {
            Ok(signal) => result.typo.clone_from(signal),
            Err(_) => {
                self.incomplete
                    .insert(format!("typosquat_unavailable:{}", eco.as_str()));
            }
        }
        result
    }
}

const MAX_CONFIG_BYTES: u64 = 1024 * 1024;

pub fn read_config(path: &Path) -> std::io::Result<String> {
    use crate::util::{RegularFileError, read_regular_file};
    let bytes = read_regular_file(path, MAX_CONFIG_BYTES).map_err(|error| match error {
        RegularFileError::Io(e) => e,
        RegularFileError::NotRegular => std::io::Error::other("expected a regular file"),
        RegularFileError::TooLarge => std::io::Error::other("file exceeds size limit"),
    })?;
    String::from_utf8(bytes).map_err(|_| std::io::Error::other("file is not UTF-8"))
}

#[derive(Default)]
pub struct PrivateRegistries {
    scopes: BTreeSet<String>,
    pub npm: bool,
    pub pypi: bool,
    pub uncertain: BTreeSet<String>,
}

pub fn public_registry(value: &str, host: &str) -> bool {
    reqwest::Url::parse(value.trim().trim_matches(['\'', '"'])).is_ok_and(|url| {
        url.scheme() == "https"
            && url.host_str() == Some(host)
            && url.port_or_known_default() == Some(443)
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
    })
}

impl PrivateRegistries {
    pub fn project(root: &Path, scopes: &[String]) -> Self {
        let mut config = Self {
            scopes: scopes
                .iter()
                .map(|s| s.trim_end_matches('/').to_ascii_lowercase())
                .collect(),
            ..Self::default()
        };
        for file in [".npmrc", "pip.conf", "pyproject.toml"] {
            match read_config(&root.join(file)) {
                Ok(text) => match file {
                    ".npmrc" => config.npmrc(&text),
                    "pip.conf" => config.pip_conf(&text),
                    _ => config.pyproject(&text),
                },
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => {
                    config
                        .uncertain
                        .insert(format!("registry_config_unreadable:{file}"));
                    if file == ".npmrc" {
                        config.npm = true;
                    } else {
                        config.pypi = true;
                    }
                }
            }
        }
        config
    }

    pub fn contains(&self, ecosystem: Ecosystem, name: &str) -> bool {
        match ecosystem {
            Ecosystem::Npm => {
                self.npm
                    || name
                        .split_once('/')
                        .is_some_and(|(scope, _)| self.scopes.contains(scope))
            }
            Ecosystem::PyPi => self.pypi,
            _ => false,
        }
    }

    /// Read an additional npm configuration without following a symlink.
    pub fn read_npmrc(&mut self, root: &Path, reason: &str) {
        match read_config(&root.join(".npmrc")) {
            Ok(text) => self.npmrc(&text),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => {
                self.npm = true;
                self.uncertain.insert(reason.into());
            }
        }
    }

    pub fn npmrc(&mut self, text: &str) {
        for (key, value) in text.lines().filter_map(|line| line.trim().split_once('=')) {
            if public_registry(value, "registry.npmjs.org") {
                continue;
            }
            let key = key.trim();
            if key == "registry" {
                self.npm = true;
            }
            if let Some(scope) = key.strip_suffix(":registry").filter(|s| s.starts_with('@')) {
                self.scopes.insert(scope.to_ascii_lowercase());
            }
        }
    }

    fn pip_conf(&mut self, text: &str) {
        let mut index_continuation = false;
        for line in text.lines() {
            let normalized = line.trim().to_ascii_lowercase();
            if normalized.is_empty() || normalized.starts_with(['#', ';']) {
                continue;
            }
            if let Some((key, value)) = normalized.split_once(['=', ':']).filter(|(key, _)| {
                let key = key.trim();
                !key.contains(char::is_whitespace) && !matches!(key, "http" | "https")
            }) {
                let key = key.trim();
                let value = value.trim();
                index_continuation = matches!(key, "index-url" | "extra-index-url" | "find-links");
                self.pypi |= (key == "no-index" && matches!(value, "true" | "yes" | "1"))
                    || (key == "find-links")
                    || (index_continuation
                        && value
                            .split_whitespace()
                            .any(|url| !public_registry(url, "pypi.org")));
            } else if index_continuation && line.starts_with(char::is_whitespace) {
                self.pypi |= normalized
                    .split_whitespace()
                    .any(|url| !public_registry(url, "pypi.org"));
            } else {
                index_continuation = false;
            }
        }
    }

    fn pyproject(&mut self, text: &str) {
        let Ok(table) = toml::from_str::<toml::Table>(text) else {
            self.pypi = true;
            self.uncertain
                .insert("registry_config_invalid:pyproject.toml".into());
            return;
        };
        let Some(tool) = table.get("tool") else {
            return;
        };
        for (manager, field) in [("uv", "index"), ("poetry", "source"), ("pdm", "source")] {
            let Some(config) = tool.get(manager) else {
                continue;
            };
            if config
                .get(field)
                .and_then(toml::Value::as_array)
                .into_iter()
                .flatten()
                .any(|source| {
                    source
                        .get("url")
                        .and_then(toml::Value::as_str)
                        .is_some_and(|url| !public_registry(url, "pypi.org"))
                })
            {
                self.pypi = true;
            }
            for section in std::iter::once(config)
                .chain((manager == "uv").then(|| config.get("pip")).flatten())
            {
                self.pypi |= section.get("no-index").and_then(toml::Value::as_bool) == Some(true)
                    || section.get("find-links").is_some();
                for key in ["index-url", "extra-index-url", "default-index"] {
                    if let Some(value) = section.get(key) {
                        let private = |url: &toml::Value| {
                            url.as_str().is_none_or(|s| !public_registry(s, "pypi.org"))
                        };
                        self.pypi |= value
                            .as_array()
                            .map_or_else(|| private(value), |urls| urls.iter().any(private));
                    }
                }
            }
        }
    }
}
