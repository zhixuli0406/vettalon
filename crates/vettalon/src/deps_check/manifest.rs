//! Read only explicit manifest fields and keep their source locations.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde_json::Value;
use toml::Spanned;

use super::source::{self, Kind};
use crate::hunt::package_intel::{Package, PrivateRegistries, public_registry, spec};
use crate::hunt::registry::names::valid_name;
use crate::hunt::{Ecosystem, popular};

pub(super) struct Site {
    pub package: Package,
    pub path: PathBuf,
    pub line: usize,
    pub ghost: bool,
    pub local: bool,
}

impl Site {
    pub fn new(package: Package, path: &Path, line: usize, local: bool) -> Self {
        Self {
            package,
            path: path.into(),
            line,
            ghost: false,
            local,
        }
    }
}

#[derive(Default)]
pub(super) struct NodeProject {
    pub names: HashSet<String>,
    pub imports: Vec<String>,
    pub workspaces: Vec<String>,
    pub name: Option<String>,
    pub private: PrivateRegistries,
    pub manifest_unreadable: bool,
}

pub(super) fn node(
    path: &Path,
    text: &str,
    sites: &mut Vec<Site>,
) -> Result<NodeProject, &'static str> {
    let doc: Value = serde_json::from_str(text).map_err(|_| "invalid_package_json")?;
    let doc = doc.as_object().ok_or("invalid_package_json_object")?;
    let fields = [
        "dependencies",
        "devDependencies",
        "peerDependencies",
        "optionalDependencies",
    ];
    let mut positions = BTreeMap::new();
    let (mut depth, mut field) = (0usize, None);
    let tokens = source::tokenize(text, false);
    for pair in tokens.windows(2) {
        let t = &pair[0];
        if t.kind == Kind::Symbol {
            match t.text {
                "{" | "[" => depth += 1,
                "}" | "]" => {
                    depth = depth.saturating_sub(1);
                    if depth <= 1 {
                        field = None;
                    }
                }
                _ => {}
            }
        } else if matches!(t.kind, Kind::String | Kind::Opaque)
            && pair[1].kind == Kind::Symbol
            && pair[1].text == ":"
        {
            let decoded =
                serde_json::from_str::<String>(&text[t.offset..t.offset + t.text.len() + 2]).ok();
            if depth == 1 {
                field = decoded.and_then(|key| fields.into_iter().find(|f| *f == key));
            } else if depth == 2
                && let (Some(section), Some(key)) = (field, decoded)
            {
                positions.insert((section, key), t.line);
            }
        }
    }
    let mut project = NodeProject {
        name: doc.get("name").and_then(Value::as_str).map(str::to_owned),
        imports: doc
            .get("imports")
            .and_then(Value::as_object)
            .into_iter()
            .flat_map(|m| m.keys().cloned())
            .collect(),
        workspaces: doc
            .get("workspaces")
            .and_then(|w| w.as_array().or_else(|| w.get("packages")?.as_array()))
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect(),
        ..NodeProject::default()
    };
    for field in fields {
        let Some(deps) = doc.get(field) else { continue };
        for (name, value) in deps.as_object().ok_or("invalid_package_dependency_table")? {
            let version = value.as_str().ok_or("invalid_package_dependency_spec")?;
            if !valid_name(Ecosystem::Npm, name) {
                continue;
            }
            project
                .names
                .insert(popular::normalize(Ecosystem::Npm, name));
            let local = spec::direct_reference(version) || version.contains('/');
            let package = Package {
                ecosystem: Ecosystem::Npm,
                name: name.clone(),
                version: spec::exact_version(Ecosystem::Npm, version),
            };
            let line = *positions
                .get(&(field, name.clone()))
                .ok_or("package_dependency_location_unavailable")?;
            sites.push(Site::new(package, path, line, local));
        }
    }
    Ok(project)
}

pub(super) fn alias_matches(pattern: &str, value: &str) -> bool {
    match pattern.split_once('*') {
        Some((prefix, suffix)) => {
            value.len() >= prefix.len() + suffix.len()
                && value.starts_with(prefix)
                && value.ends_with(suffix)
        }
        None => pattern == value,
    }
}

pub(super) fn workspace_matches(pattern: &str, directory: &Path) -> bool {
    let pattern = pattern.trim_start_matches("./").trim_end_matches('/');
    if pattern.len() > 1024 || pattern.starts_with('/') || pattern.contains('\\') {
        return false;
    }
    let parts: Vec<_> = pattern.split('/').collect();
    let names: Vec<_> = directory.iter().filter_map(|p| p.to_str()).collect();
    // Dynamic programming bounds the work even for repeated recursive wildcards.
    let mut matched = vec![false; names.len() + 1];
    matched[0] = true;
    for part in parts {
        if matches!(part, "." | ".." | "") {
            return false;
        }
        if part == "**" {
            for i in 1..=names.len() {
                matched[i] |= matched[i - 1];
            }
        } else {
            for i in (1..=names.len()).rev() {
                matched[i] = matched[i - 1] && alias_matches(part, names[i - 1]);
            }
            matched[0] = false;
        }
    }
    matched[names.len()]
}

#[derive(Deserialize)]
struct TsCompilerOptions {
    paths: Option<Map<Value>>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum TsExtends {
    Single(String),
    Multiple(Vec<String>),
}

#[derive(Deserialize)]
struct TsConfig {
    extends: Option<TsExtends>,
    #[serde(rename = "compilerOptions")]
    compiler_options: Option<TsCompilerOptions>,
}

#[derive(Clone)]
pub(super) struct TsPaths {
    pub parents: Vec<String>,
    pub aliases: Option<Vec<String>>,
}

pub(super) fn ts_config(text: &str) -> Result<TsPaths, &'static str> {
    let json = crate::toolchain::jsonc::strip(text).ok_or("invalid_tsconfig")?;
    let doc: TsConfig = serde_json::from_str(&json).map_err(|_| "invalid_tsconfig")?;
    Ok(TsPaths {
        parents: match doc.extends {
            Some(TsExtends::Single(path)) => vec![path],
            Some(TsExtends::Multiple(paths)) => paths,
            None => Vec::new(),
        },
        aliases: doc
            .compiler_options
            .and_then(|opts| opts.paths)
            .map(|paths| paths.into_keys().collect()),
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RequirementRefKind {
    Requirement,
    Constraint,
    Editable,
}

pub(super) struct RequirementRef {
    pub value: String,
    pub kind: RequirementRefKind,
    pub line: usize,
}

#[derive(Default)]
pub(super) struct Requirements {
    pub includes: Vec<RequirementRef>,
    pub sites: Vec<Site>,
}

pub(super) fn requirements(
    path: &Path,
    text: &str,
    private: &mut PrivateRegistries,
) -> Requirements {
    let mut parsed = Requirements::default();
    let mut line = String::new();
    let mut start = 1;
    for (i, raw) in text.lines().enumerate() {
        if line.is_empty() {
            start = i + 1;
        }
        let trimmed = raw.trim();
        let content = trimmed
            .char_indices()
            .find(|(i, c)| {
                *c == '#' && (*i == 0 || trimmed.as_bytes()[i - 1].is_ascii_whitespace())
            })
            .map_or(trimmed, |(i, _)| trimmed[..i].trim_end());
        if let Some(fragment) = content.strip_suffix('\\') {
            line.push_str(fragment);
            continue;
        }
        line.push_str(content);
        let line_text = line.trim();
        let flag_end = line_text.find([' ', '\t', '=']).unwrap_or(line_text.len());
        let (flag, tail) = line_text.split_at(flag_end);
        let value = tail.trim_start_matches(['=', ' ', '\t']).trim();
        match flag {
            "-r" | "--requirement" | "-c" | "--constraint" => {
                parsed.includes.push(RequirementRef {
                    value: value.trim_matches(['\'', '"']).to_owned(),
                    kind: if matches!(flag, "-c" | "--constraint") {
                        RequirementRefKind::Constraint
                    } else {
                        RequirementRefKind::Requirement
                    },
                    line: start,
                });
            }
            "--index-url" | "--extra-index-url" | "-i" => {
                private.pypi |= value.is_empty()
                    || value
                        .split_whitespace()
                        .any(|url| !public_registry(url, "pypi.org"));
            }
            "--no-index" | "--find-links" | "-f" => private.pypi = true,
            "-e" | "--editable" => {
                // A named direct reference already supplies its distribution name.
                if let Some((package, true)) = spec::python_requirement(value) {
                    parsed.sites.push(Site::new(package, path, start, true));
                } else {
                    parsed.includes.push(RequirementRef {
                        value: value.trim_matches(['\'', '"']).to_owned(),
                        kind: RequirementRefKind::Editable,
                        line: start,
                    });
                }
            }
            _ if !flag.starts_with('-') => {
                if let Some((package, local)) = spec::python_requirement(
                    line_text
                        .split_once(" --hash")
                        .map_or(line_text, |(spec, _)| spec),
                ) {
                    parsed.sites.push(Site::new(package, path, start, local));
                }
            }
            _ => {}
        }
        line.clear();
    }
    parsed
}

pub(super) fn editable_name(text: &str) -> Option<String> {
    let config: toml::Table = toml::from_str(text).ok()?;
    let name = config
        .get("project")
        .and_then(|project| project.get("name"))
        .or_else(|| config.get("tool")?.get("poetry")?.get("name"))?
        .as_str()?;
    valid_name(Ecosystem::PyPi, name).then(|| name.to_owned())
}

type Span<T> = Spanned<T>;
type Map<T> = BTreeMap<String, T>;
type Declarations = BTreeMap<Span<String>, toml::Value>;

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "kebab-case")]
struct PythonManifest {
    project: PythonProject,
    dependency_groups: Map<Vec<Span<toml::Value>>>,
    tool: Tools,
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "kebab-case")]
struct PythonProject {
    dependencies: Vec<Span<String>>,
    optional_dependencies: Map<Vec<Span<String>>>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Tools {
    poetry: Poetry,
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "kebab-case")]
struct Poetry {
    dependencies: Declarations,
    dev_dependencies: Declarations,
    group: Map<PoetryGroup>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct PoetryGroup {
    dependencies: Declarations,
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "kebab-case")]
struct CargoManifest {
    dependencies: Declarations,
    dev_dependencies: Declarations,
    build_dependencies: Declarations,
    workspace: CargoWorkspace,
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub(super) struct CargoWorkspace {
    pub members: Vec<String>,
    pub exclude: Vec<String>,
    dependencies: Declarations,
}

struct Lines(Vec<usize>);
impl Lines {
    fn new(text: &str) -> Self {
        Self(text.match_indices('\n').map(|(i, _)| i).collect())
    }

    fn at<T>(&self, span: &Span<T>) -> usize {
        self.0.partition_point(|i| *i < span.span().start) + 1
    }
}

pub(super) fn pyproject(path: &Path, text: &str, out: &mut Vec<Site>) -> Result<(), &'static str> {
    let doc: PythonManifest = toml::from_str(text).map_err(|_| "invalid_pyproject")?;
    let lines = Lines::new(text);
    let mut requirement = |value: &str, line: usize| {
        if let Some((package, local)) = spec::python_requirement(value) {
            out.push(Site::new(package, path, line, local));
        }
    };
    for dep in doc
        .project
        .dependencies
        .iter()
        .chain(doc.project.optional_dependencies.values().flatten())
    {
        requirement(dep.get_ref(), lines.at(dep));
    }
    for dep in doc.dependency_groups.values().flatten() {
        if let Some(s) = dep.get_ref().as_str() {
            requirement(s, lines.at(dep));
        }
    }
    let poetry = doc.tool.poetry;
    for (key, value) in poetry
        .dependencies
        .into_iter()
        .chain(poetry.dev_dependencies)
        .chain(
            poetry
                .group
                .into_values()
                .flat_map(|group| group.dependencies),
        )
    {
        let name = key.get_ref();
        if name.eq_ignore_ascii_case("python") || !valid_name(Ecosystem::PyPi, name) {
            continue;
        }
        let version = value
            .as_str()
            .or_else(|| value.get("version").and_then(toml::Value::as_str))
            .and_then(|v| spec::exact_version(Ecosystem::PyPi, v.trim_start_matches("==")));
        let local = ["path", "git", "url", "source"]
            .into_iter()
            .any(|k| value.get(k).is_some());
        out.push(Site::new(
            Package {
                ecosystem: Ecosystem::PyPi,
                name: name.clone(),
                version,
            },
            path,
            lines.at(&key),
            local,
        ));
    }
    Ok(())
}

pub(super) fn cargo(
    path: &Path,
    text: &str,
    out: &mut Vec<Site>,
) -> Result<CargoWorkspace, &'static str> {
    let doc: CargoManifest = toml::from_str(text).map_err(|_| "invalid_cargo_manifest")?;
    let lines = Lines::new(text);
    let mut workspace = doc.workspace;
    let inherited = if path == Path::new("Cargo.toml") {
        std::mem::take(&mut workspace.dependencies)
    } else {
        Declarations::default()
    };
    for (key, value) in inherited
        .into_iter()
        .chain(doc.dependencies)
        .chain(doc.dev_dependencies)
        .chain(doc.build_dependencies)
    {
        if ["path", "git", "registry", "workspace"]
            .into_iter()
            .any(|k| value.get(k).is_some())
        {
            continue;
        }
        let name = value
            .get("package")
            .and_then(toml::Value::as_str)
            .unwrap_or(key.get_ref());
        if !valid_name(Ecosystem::Cargo, name) {
            continue;
        }
        let version = value
            .as_str()
            .or_else(|| value.get("version").and_then(toml::Value::as_str))
            .and_then(|v| {
                v.strip_prefix('=')
                    .and_then(|v| spec::exact_version(Ecosystem::Cargo, v))
            });
        out.push(Site::new(
            Package {
                ecosystem: Ecosystem::Cargo,
                name: name.into(),
                version,
            },
            path,
            lines.at(&key),
            false,
        ));
    }
    Ok(workspace)
}
