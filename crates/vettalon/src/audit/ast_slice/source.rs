use std::cell::{OnceCell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::io::{ErrorKind, Read};
use std::ops::ControlFlow;
use std::path::{Component, Path, PathBuf};
use std::rc::Rc;

use tree_sitter::{Node, Parser, Tree};

use super::DetailReason::*;
use super::{AstSliceLimits, Deadline, DetailLocation, DetailReason, IncompleteReason as Reason};

#[derive(Debug)]
pub(super) struct SourceError {
    pub reason: Reason,
    pub detail_reason: Option<DetailReason>,
    pub detail_location: Option<DetailLocation>,
    line: Option<usize>,
}

impl From<Reason> for SourceError {
    fn from(reason: Reason) -> Self {
        Self {
            reason,
            detail_reason: None,
            detail_location: None,
            line: None,
        }
    }
}

impl SourceError {
    fn dynamic(detail: DetailReason, line: Option<usize>) -> Self {
        Self {
            detail_reason: Some(detail),
            line,
            ..Reason::DynamicImportUnresolved.into()
        }
    }

    fn at_node(detail: DetailReason, node: Node<'_>) -> Self {
        Self::dynamic(detail, Some(node.start_position().row + 1))
    }

    fn with_path(mut self, path: &Path) -> Self {
        if self.detail_location.is_none()
            && let Some(line) = self.line
        {
            let path = path
                .components()
                .map(|part| part.as_os_str().to_string_lossy())
                .collect::<Vec<_>>()
                .join("/");
            self.detail_location = Some(DetailLocation { path, line });
        }
        self
    }

    fn classify(reason: Reason, detail: DetailReason, line: Option<usize>) -> Self {
        if reason == Reason::DynamicImportUnresolved {
            Self::dynamic(detail, line)
        } else {
            reason.into()
        }
    }
}

const JS_EXTENSIONS: &[&str] = &["js", "mjs", "cjs", "ts", "mts", "cts", "jsx", "tsx"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Language {
    JsTs,
    Python,
}

pub(super) struct Module {
    pub language: Language,
    pub text: String,
    pub tree: Tree,
    pub python_bindings: RefCell<BTreeMap<usize, Rc<super::flow_py::BindingSites>>>,
    js_names: OnceCell<BTreeMap<String, Vec<NodeKey>>>,
    py_entry_index: OnceCell<PyEntryIndex>,
    js_index: OnceCell<JsIndex>,
}

impl Module {
    pub fn text(&self, node: Node<'_>) -> &str {
        &self.text[node.byte_range()]
    }

    pub fn node(&self, key: NodeKey) -> Option<Node<'_>> {
        let mut node = self
            .tree
            .root_node()
            .named_descendant_for_byte_range(key.start, key.end)?;
        loop {
            if node.id() == key.id {
                return Some(node);
            }
            if node.start_byte() < key.start || node.end_byte() > key.end {
                return None;
            }
            node = node.parent()?;
        }
    }

    pub fn js_names(&self, name: &str, deadline: Deadline) -> Result<&[NodeKey], Reason> {
        deadline.check()?;
        if self.js_names.get().is_none() {
            let mut names: BTreeMap<String, Vec<NodeKey>> = BTreeMap::new();
            super::super::sink_catalog::walk(&self.tree, |node| {
                deadline.check()?;
                if matches!(node.kind(), "identifier" | "shorthand_property_identifier") {
                    names
                        .entry(self.text(node).to_owned())
                        .or_default()
                        .push(node.into());
                }
                Ok(())
            })?;
            let _ = self.js_names.set(names);
        }
        Ok(self
            .js_names
            .get()
            .and_then(|names| names.get(name))
            .map_or(&[], Vec::as_slice))
    }
}

#[derive(Clone, Copy)]
pub(super) struct NodeKey {
    id: usize,
    start: usize,
    end: usize,
}

impl From<Node<'_>> for NodeKey {
    fn from(node: Node<'_>) -> Self {
        Self {
            id: node.id(),
            start: node.start_byte(),
            end: node.end_byte(),
        }
    }
}

pub(super) struct Slice {
    pub language: Language,
    pub entry: PathBuf,
    pub files: BTreeMap<PathBuf, Rc<Module>>,
    pub imports: BTreeMap<(PathBuf, String), PathBuf>,
    pub data_imports: BTreeSet<(PathBuf, String)>,
    pub opaque_metadata_import: bool,
    pub opaque_constructors: BTreeMap<PathBuf, BTreeSet<(usize, usize)>>,
    pub python_wildcard_exports: BTreeMap<PathBuf, BTreeSet<String>>,
}

pub(super) fn language_for(path: &Path) -> Option<Language> {
    if super::super::sink_catalog::js_declaration(path) {
        return None;
    }
    match path.extension().and_then(|ext| ext.to_str()) {
        Some(ext) if JS_EXTENSIONS.contains(&ext) => Some(Language::JsTs),
        Some("py") => Some(Language::Python),
        _ => None,
    }
}

pub(super) fn supported(path: &Path) -> bool {
    language_for(path).is_some()
}

// Refuse escaped literal specifiers even when their decoded value would be safe.
pub(super) fn specifier<'a>(module: &'a Module, node: Node<'_>) -> Option<&'a str> {
    if node.kind() != "string" {
        return None;
    }
    let source = module.text(node);
    let content = source.get(1..source.len().checked_sub(1)?)?;
    (!content.contains(['\\', '\0'])).then_some(content)
}

pub(super) fn children(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    let count = node.named_child_count();
    let mut small = (0..count).filter_map(move |i| node.named_child(i as u32));
    let mut wide = (count > 8).then(|| {
        let mut cursor = node.walk();
        let has_child = cursor.goto_first_child();
        (cursor, has_child)
    });
    std::iter::from_fn(move || {
        if let Some((cursor, has_child)) = &mut wide {
            while *has_child {
                let child = cursor.node();
                *has_child = cursor.goto_next_sibling();
                if child.is_named() && child.kind() != "comment" {
                    return Some(child);
                }
            }
            None
        } else {
            small.find(|child| child.kind() != "comment")
        }
    })
}

fn relative(raw: &Path) -> Result<PathBuf, Reason> {
    let mut path = PathBuf::new();
    for component in raw.components() {
        match component {
            Component::Normal(segment) => path.push(segment),
            Component::CurDir => {}
            Component::ParentDir if path.pop() => {}
            _ => return Err(Reason::PathOutsideRoot),
        }
    }
    Ok(path)
}

fn local_metadata(
    root: &Path,
    relative: &Path,
    deadline: Deadline,
) -> Result<Option<(PathBuf, std::fs::Metadata)>, Reason> {
    deadline.check()?;
    let mut path = root.to_owned();
    for component in relative.iter() {
        deadline.check()?;
        path.push(component);
        let metadata = match path.symlink_metadata() {
            Ok(metadata) => metadata,
            Err(error)
                if matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) =>
            {
                return Ok(None);
            }
            Err(_) => return Err(Reason::IoError),
        };
        if metadata.is_symlink() {
            path = path.canonicalize().map_err(|_| Reason::IoError)?;
            if !path.starts_with(root) {
                return Err(Reason::SymlinkEscape);
            }
        }
    }
    let path = path.canonicalize().map_err(|_| Reason::IoError)?;
    let relative = path.strip_prefix(root).map_err(|_| Reason::SymlinkEscape)?;
    deadline.check()?;
    let metadata = path.metadata().map_err(|_| Reason::IoError)?;
    Ok(Some((relative.to_owned(), metadata)))
}

fn canonical(root: &Path, relative: &Path, deadline: Deadline) -> Result<Option<PathBuf>, Reason> {
    let Some((relative, metadata)) = local_metadata(root, relative, deadline)? else {
        return Ok(None);
    };
    if metadata.is_dir() {
        return Ok(None);
    }
    if !metadata.is_file() || relative.to_str().is_none() {
        return Err(Reason::IoError);
    }
    Ok(Some(relative))
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum JsImport {
    Code(PathBuf),
    Data,
    OpaqueMetadata,
}

fn resolve_js(
    root: &Path,
    importer: &Path,
    spec: &str,
    deadline: Deadline,
) -> Result<JsImport, Reason> {
    let base = relative(
        &importer
            .parent()
            .unwrap_or_else(|| Path::new(""))
            .join(spec),
    );
    let base = match base {
        Err(Reason::PathOutsideRoot)
            if spec.starts_with("../")
                && Path::new(spec).parent().is_some_and(|parent| {
                    parent.components().all(|part| part == Component::ParentDir)
                })
                && Path::new(spec)
                    .file_name()
                    .is_some_and(|file| file == "package.json") =>
        {
            return Ok(JsImport::OpaqueMetadata);
        }
        result => result?,
    };
    local_js_candidate(root, &base, deadline)?.ok_or(Reason::IoError)
}

fn local_js_candidate(
    root: &Path,
    base: &Path,
    deadline: Deadline,
) -> Result<Option<JsImport>, Reason> {
    if base.extension().and_then(|ext| ext.to_str()) == Some("json") {
        return match canonical(root, base, deadline)? {
            Some(path) if path.extension().and_then(|ext| ext.to_str()) == Some("json") => {
                Ok(Some(JsImport::Data))
            }
            Some(_) => Err(Reason::IoError),
            None => Ok(None),
        };
    }
    if let Some(path) = canonical(root, base, deadline)? {
        return if language_for(base) == Some(Language::JsTs)
            && language_for(&path) == Some(Language::JsTs)
        {
            Ok(Some(JsImport::Code(path)))
        } else {
            Err(Reason::IoError)
        };
    }
    let mut variants = Vec::new();
    match base.extension().and_then(|ext| ext.to_str()) {
        Some("js") => variants.extend([base.with_extension("ts"), base.with_extension("tsx")]),
        Some(_) => {}
        None => {
            for ext in JS_EXTENSIONS {
                variants.push(base.with_extension(ext));
            }
            for ext in ["ts", "tsx", "js", "mjs", "cjs"] {
                variants.push(base.join(format!("index.{ext}")));
            }
        }
    }
    let mut found = BTreeSet::new();
    for candidate in variants {
        if let Some(path) = canonical(root, &candidate, deadline)? {
            if language_for(&path) != Some(Language::JsTs) {
                return Err(Reason::IoError);
            }
            found.insert(path);
        }
    }
    match found.len() {
        0 => Ok(None),
        1 => Ok(found.pop_first().map(JsImport::Code)),
        _ => Err(Reason::AmbiguousImport),
    }
}

type JsConfig = serde_json::Map<String, serde_json::Value>;

fn package_directory(
    root: &Path,
    path: &Path,
    deadline: Deadline,
) -> Result<Option<PathBuf>, Reason> {
    match local_metadata(root, path, deadline)? {
        Some((dir, metadata)) if metadata.is_dir() => Ok(Some(dir)),
        Some(_) => Err(Reason::DynamicImportUnresolved),
        None => Ok(None),
    }
}

fn js_config_file(root: &Path, path: &Path, deadline: Deadline) -> Result<Option<PathBuf>, Reason> {
    match local_metadata(root, path, deadline)? {
        Some((file, metadata)) if metadata.is_file() && file == path => Ok(Some(file)),
        Some(_) => Err(Reason::DynamicImportUnresolved),
        None => Ok(None),
    }
}

fn package_manifest(
    root: &Path,
    dir: &Path,
    deadline: Deadline,
) -> Result<Option<JsConfig>, Reason> {
    js_config_file(root, &dir.join("package.json"), deadline)?
        .map(|path| js_config(root, &path, false))
        .transpose()
}

fn package_target(
    root: &Path,
    dir: &Path,
    target: &str,
    deadline: Deadline,
) -> Result<JsImport, Reason> {
    let base = relative(&dir.join(target))?;
    if !base.starts_with(dir) {
        return Err(Reason::DynamicImportUnresolved);
    }
    local_js_candidate(root, &base, deadline)?.ok_or(Reason::DynamicImportUnresolved)
}

fn package_entry(
    root: &Path,
    dir: &Path,
    manifest: &JsConfig,
    subpath: &str,
    deadline: Deadline,
) -> Result<JsImport, Reason> {
    if let Some(exports) = manifest.get("exports") {
        let key = if subpath.is_empty() {
            ".".to_owned()
        } else {
            format!("./{subpath}")
        };
        let target = exports
            .get(&key)
            .or_else(|| (subpath.is_empty() && exports.is_string()).then_some(exports))
            .and_then(serde_json::Value::as_str)
            .filter(|target| target.starts_with("./"))
            .ok_or(Reason::DynamicImportUnresolved)?;
        return package_target(root, dir, target, deadline);
    }
    let target = if subpath.is_empty() {
        if manifest.contains_key("module") || manifest.contains_key("browser") {
            return Err(Reason::DynamicImportUnresolved);
        }
        manifest
            .get("main")
            .map_or(Some("index"), serde_json::Value::as_str)
            .ok_or(Reason::DynamicImportUnresolved)?
    } else {
        subpath
    };
    package_target(root, dir, target, deadline)
}

fn workspace_dirs(
    root: &Path,
    base: &Path,
    patterns: &serde_json::Value,
    deadline: Deadline,
) -> Result<BTreeSet<PathBuf>, Reason> {
    let patterns = patterns
        .as_array()
        .or_else(|| {
            patterns
                .get("packages")
                .and_then(serde_json::Value::as_array)
        })
        .ok_or(Reason::DynamicImportUnresolved)?;
    let mut dirs = BTreeSet::new();
    let mut entries = 0;
    for pattern in patterns {
        deadline.check()?;
        let pattern = pattern.as_str().ok_or(Reason::DynamicImportUnresolved)?;
        let (path, glob) = pattern
            .strip_suffix("/*")
            .map_or((pattern, false), |prefix| (prefix, true));
        if path.contains(['*', '?', '[', ']', '{', '}', '!', '\\']) {
            return Err(Reason::DynamicImportUnresolved);
        }
        let path = relative(&base.join(path))?;
        if !path.starts_with(base) {
            return Err(Reason::DynamicImportUnresolved);
        }
        let Some(path) = package_directory(root, &path, deadline)? else {
            continue;
        };
        if glob {
            for entry in std::fs::read_dir(root.join(&path)).map_err(|_| Reason::IoError)? {
                deadline.check()?;
                entries += 1;
                if entries > 256 {
                    return Err(Reason::DynamicImportUnresolved);
                }
                let entry = entry.map_err(|_| Reason::IoError)?;
                let kind = entry.file_type().map_err(|_| Reason::IoError)?;
                if (kind.is_dir() || kind.is_symlink())
                    && let Some(dir) =
                        package_directory(root, &path.join(entry.file_name()), deadline)?
                {
                    dirs.insert(dir);
                }
            }
        } else {
            dirs.insert(path);
        }
    }
    Ok(dirs)
}

enum JsConstructorResolution {
    Local(PathBuf),
    OpaqueExternal,
    Unresolved,
}

fn bare_package(spec: &str) -> Option<(&str, &str)> {
    if spec.split('/').any(|part| {
        part.is_empty()
            || matches!(part, "." | "..")
            || !part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"@._-".contains(&b))
    }) {
        return None;
    }
    let end = if spec.starts_with('@') {
        let slash = spec.find('/')? + 1;
        spec[slash..]
            .find('/')
            .map_or(spec.len(), |next| slash + next)
    } else {
        spec.find('/').unwrap_or(spec.len())
    };
    Some((&spec[..end], spec.get(end + 1..).unwrap_or("")))
}

fn package_link<'a>(manifest: &'a JsConfig, name: &str) -> Result<(Option<&'a str>, bool), Reason> {
    let mut link = None;
    let mut workspace = false;
    for key in [
        "dependencies",
        "optionalDependencies",
        "devDependencies",
        "peerDependencies",
    ] {
        let Some(dependencies) = manifest.get(key) else {
            continue;
        };
        let dependencies = dependencies
            .as_object()
            .ok_or(Reason::DynamicImportUnresolved)?;
        let Some(version) = dependencies.get(name) else {
            continue;
        };
        let version = version.as_str().ok_or(Reason::DynamicImportUnresolved)?;
        workspace |= version.starts_with("workspace:");
        if let Some(path) = version
            .strip_prefix("file:")
            .or_else(|| version.strip_prefix("link:"))
            .or_else(|| version.strip_prefix("portal:"))
        {
            if path.is_empty() || link.is_some_and(|previous| previous != path) {
                return Err(Reason::DynamicImportUnresolved);
            }
            link = Some(path);
        }
    }
    Ok((link, workspace))
}

fn bare_js_local(
    root: &Path,
    importer: &Path,
    spec: &str,
    deadline: Deadline,
    cache: &mut ModuleCache,
) -> Result<Option<JsImport>, Reason> {
    let import_key = spec.starts_with('#');
    let (name, subpath) = if import_key {
        ("", "")
    } else {
        bare_package(spec).ok_or(Reason::DynamicImportUnresolved)?
    };
    let mut local = None;
    let mut nearest = true;
    let mut requires_workspace = false;
    for dir in importer.parent().into_iter().flat_map(Path::ancestors) {
        deadline.check()?;
        if let Some(manifest) = cache.package_manifest(root, dir, deadline)? {
            if import_key {
                let target = manifest
                    .get("imports")
                    .and_then(|imports| imports.get(spec))
                    .and_then(serde_json::Value::as_str)
                    .filter(|target| target.starts_with("./"))
                    .ok_or(Reason::DynamicImportUnresolved)?;
                return package_target(root, dir, target, deadline).map(Some);
            }
            if manifest.get("name").is_some_and(|name| !name.is_string())
                || manifest.contains_key("_moduleAliases")
                || manifest.contains_key("browser")
            {
                return Err(Reason::DynamicImportUnresolved);
            }
            if nearest && manifest.get("name").and_then(serde_json::Value::as_str) == Some(name) {
                return package_entry(root, dir, &manifest, subpath, deadline).map(Some);
            }
            let (link, workspace) = package_link(&manifest, name)?;
            requires_workspace |= workspace;
            if let Some(link) = link {
                let linked = relative(&dir.join(link))?;
                let package = package_directory(root, &linked, deadline)?
                    .ok_or(Reason::DynamicImportUnresolved)?;
                let manifest = cache
                    .package_manifest(root, &package, deadline)?
                    .unwrap_or_default();
                let target = package_entry(root, &package, &manifest, subpath, deadline)?;
                if local.as_ref().is_some_and(|previous| previous != &target) {
                    return Err(Reason::AmbiguousImport);
                }
                local = Some(target);
            }
            nearest = false;
            if let Some(patterns) = manifest.get("workspaces") {
                for member in cache.workspace_dirs(root, dir, patterns, deadline)?.iter() {
                    let Some(manifest) = cache.package_manifest(root, member, deadline)? else {
                        continue;
                    };
                    let Some(package) = manifest.get("name").and_then(serde_json::Value::as_str)
                    else {
                        return Err(Reason::DynamicImportUnresolved);
                    };
                    if package == name {
                        let target = package_entry(root, member, &manifest, subpath, deadline)?;
                        if local.as_ref().is_some_and(|previous| previous != &target) {
                            return Err(Reason::AmbiguousImport);
                        }
                        local = Some(target);
                    }
                }
            }
        }
        if !import_key {
            let node_modules = dir.join("node_modules");
            if cache.may_exist(root, dir, OsStr::new("node_modules"), deadline)? {
                if let Some(package) = package_directory(root, &node_modules.join(name), deadline)?
                {
                    let manifest = cache
                        .package_manifest(root, &package, deadline)?
                        .unwrap_or_default();
                    let target = package_entry(root, &package, &manifest, subpath, deadline)?;
                    if local.as_ref().is_some_and(|previous| previous != &target) {
                        return Err(Reason::AmbiguousImport);
                    }
                    return Ok(Some(target));
                }
                if let Some(target) =
                    cache.local_js_candidate(root, &node_modules.join(spec), deadline)?
                {
                    if local.as_ref().is_some_and(|previous| previous != &target) {
                        return Err(Reason::AmbiguousImport);
                    }
                    local = Some(target);
                }
            }
            if let Some(target) = cache.local_js_candidate(root, &dir.join(spec), deadline)? {
                if local.as_ref().is_some_and(|previous| previous != &target) {
                    return Err(Reason::AmbiguousImport);
                }
                local = Some(target);
            }
        }
        for name in [
            "pnpm-workspace.yaml",
            ".pnp.cjs",
            ".pnp.js",
            "vite.config.js",
            "vite.config.ts",
            "webpack.config.js",
            "webpack.config.ts",
            "rollup.config.js",
            "rollup.config.ts",
            "babel.config.js",
        ] {
            if cache.may_exist(root, dir, OsStr::new(name), deadline)?
                && canonical(root, &dir.join(name), deadline)?.is_some()
            {
                return Err(Reason::DynamicImportUnresolved);
            }
        }
    }
    if import_key || requires_workspace && local.is_none() {
        return Err(Reason::DynamicImportUnresolved);
    }
    Ok(local)
}

struct JsPaths {
    base: PathBuf,
    base_url: bool,
    mappings: serde_json::Map<String, serde_json::Value>,
}

fn js_config(
    root: &Path,
    path: &Path,
    jsonc: bool,
) -> Result<serde_json::Map<String, serde_json::Value>, Reason> {
    const MAX_CONFIG_BYTES: usize = 64 * 1024;
    let file = crate::remediation::open_canonical_regular(&root.join(path))
        .map_err(|_| Reason::DynamicImportUnresolved)?;
    let mut text = String::new();
    file.take((MAX_CONFIG_BYTES + 1) as u64)
        .read_to_string(&mut text)
        .map_err(|_| Reason::DynamicImportUnresolved)?;
    if text.len() > MAX_CONFIG_BYTES {
        return Err(Reason::DynamicImportUnresolved);
    }
    if jsonc {
        text = crate::toolchain::jsonc::strip(&text).ok_or(Reason::DynamicImportUnresolved)?;
    }
    serde_json::from_str(&text).map_err(|_| Reason::DynamicImportUnresolved)
}

fn js_paths(
    root: &Path,
    importer: &Path,
    deadline: Deadline,
    cache: &mut ModuleCache,
) -> Result<Option<JsPaths>, Reason> {
    let mut config = None;
    for directory in importer.parent().into_iter().flat_map(Path::ancestors) {
        for name in ["tsconfig.json", "jsconfig.json"] {
            if cache.may_exist(root, directory, OsStr::new(name), deadline)?
                && let Some(path) = js_config_file(root, &directory.join(name), deadline)?
                && config.replace(path).is_some()
            {
                return Err(Reason::DynamicImportUnresolved);
            }
        }
        if config.is_some() {
            break;
        }
    }
    let Some(mut config) = config else {
        return Ok(None);
    };
    let mut base_url = None;
    let mut mappings = None;
    for _ in 0..6 {
        deadline.check()?;
        let document = js_config(root, &config, true)?;
        let dir = config.parent().unwrap_or_else(|| Path::new(""));
        if let Some(options) = document.get("compilerOptions") {
            let options = options.as_object().ok_or(Reason::DynamicImportUnresolved)?;
            if ["rootDirs", "moduleSuffixes", "customConditions", "plugins"]
                .iter()
                .any(|key| options.contains_key(*key))
                || options.get("moduleResolution").is_some_and(|value| {
                    value.as_str().is_none_or(|mode| {
                        !["node", "node10", "node16", "nodenext", "bundler"]
                            .iter()
                            .any(|supported| mode.eq_ignore_ascii_case(supported))
                    })
                })
            {
                return Err(Reason::DynamicImportUnresolved);
            }
            if let Some(base) = options.get("baseUrl") {
                let base = base.as_str().ok_or(Reason::DynamicImportUnresolved)?;
                if base_url.is_none() {
                    base_url = Some(
                        relative(&dir.join(base)).map_err(|_| Reason::DynamicImportUnresolved)?,
                    );
                }
            }
            if let Some(paths) = options.get("paths") {
                let paths = paths.as_object().ok_or(Reason::DynamicImportUnresolved)?;
                if paths.iter().any(|(name, targets)| {
                    name.matches('*').count() > 1
                        || targets.as_array().is_none_or(|targets| {
                            targets.is_empty()
                                || targets.len() > 8
                                || targets.iter().any(|target| {
                                    target
                                        .as_str()
                                        .is_none_or(|path| path.matches('*').count() > 1)
                                })
                        })
                }) {
                    return Err(Reason::DynamicImportUnresolved);
                }
                if mappings.is_none() {
                    mappings = Some((dir.to_owned(), paths.clone()));
                }
            }
        }
        let Some(parent) = document.get("extends") else {
            return Ok(match (mappings, base_url) {
                (None, None) => None,
                (mappings, base_url) => {
                    let has_base_url = base_url.is_some();
                    let (dir, mappings) = mappings.unwrap_or_default();
                    Some(JsPaths {
                        base: base_url.unwrap_or(dir),
                        base_url: has_base_url,
                        mappings,
                    })
                }
            });
        };
        let parent = parent
            .as_str()
            .filter(|path| path.starts_with("./") || path.starts_with("../"))
            .ok_or(Reason::DynamicImportUnresolved)?;
        let mut path = relative(&dir.join(parent)).map_err(|_| Reason::DynamicImportUnresolved)?;
        if path.extension().is_none() {
            path.set_extension("json");
        }
        config = js_config_file(root, &path, deadline)?.ok_or(Reason::DynamicImportUnresolved)?;
    }
    Err(Reason::DynamicImportUnresolved)
}

impl JsPaths {
    fn resolve(
        &self,
        root: &Path,
        spec: &str,
        deadline: Deadline,
    ) -> Result<Option<JsImport>, Reason> {
        let candidate = self
            .mappings
            .get_key_value(spec)
            .map(|(key, values)| (key, values, None))
            .or_else(|| {
                self.mappings
                    .iter()
                    .filter_map(|(key, values)| {
                        let (prefix, suffix) = key.split_once('*')?;
                        if suffix.contains('*') {
                            return None;
                        }
                        let part = spec.strip_prefix(prefix)?.strip_suffix(suffix)?;
                        Some((key, values, Some(part)))
                    })
                    .max_by_key(|(key, _, _)| key.split_once('*').map(|(prefix, _)| prefix.len()))
            });
        let Some((_, values, wildcard)) = candidate else {
            if self.base_url {
                return local_js_candidate(root, &self.base.join(spec), deadline);
            }
            return Ok(None);
        };
        let values = values
            .as_array()
            .filter(|values| !values.is_empty() && values.len() <= 8)
            .ok_or(Reason::AmbiguousImport)?;
        for value in values {
            deadline.check()?;
            let value = value.as_str().ok_or(Reason::AmbiguousImport)?;
            let target = if let Some(wildcard) = wildcard {
                value.replace('*', wildcard)
            } else {
                value.to_owned()
            };
            let importer = self.base.join("tsconfig.json");
            match resolve_js(root, &importer, &target, deadline) {
                Ok(resolved) => return Ok(Some(resolved)),
                Err(Reason::IoError) => {}
                Err(reason) => return Err(reason),
            }
        }
        Err(Reason::IoError)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct PyImportRef<'a> {
    module: &'a str,
    member: Option<&'a str>,
    bare_dots: bool,
    required: bool,
}

// Count expanded reference bytes before constructing any owned specifiers.
const MAX_PY_REFERENCE_BYTES: usize = 512 * 1024;

fn py_candidates(
    root: &Path,
    base: &Path,
    name: &str,
    deadline: Deadline,
    cache: &mut ModuleCache,
) -> Result<(Option<PathBuf>, Option<PathBuf>), Reason> {
    let filename = format!("{name}.py");
    let module = if cache.may_exist(root, base, OsStr::new(&filename), deadline)? {
        canonical(root, &base.join(filename), deadline)?
    } else {
        None
    };
    let package = if cache.may_exist(root, base, OsStr::new(name), deadline)? {
        let directory = base.join(name);
        if cache.may_exist(root, &directory, OsStr::new("__init__.py"), deadline)? {
            canonical(root, &directory.join("__init__.py"), deadline)?
        } else {
            None
        }
    } else {
        None
    };
    if module.is_some() && package.is_some() {
        return Err(Reason::AmbiguousImport);
    }
    if module
        .iter()
        .chain(&package)
        .any(|path| language_for(path) != Some(Language::Python))
    {
        return Err(Reason::IoError);
    }
    Ok((module, package))
}

fn resolve_py_module(
    root: &Path,
    importer: &Path,
    spec: &str,
    deadline: Deadline,
    cache: &mut ModuleCache,
    mut enqueue_package: impl FnMut(PathBuf, Option<String>) -> Result<(), Reason>,
) -> Result<Option<PathBuf>, Reason> {
    deadline.check()?;
    let dots = spec.bytes().take_while(|&b| b == b'.').count();
    let tail = &spec[dots..];
    let mut base = PathBuf::new();
    let mut base_init = None;
    if dots > 0 {
        let parent = importer.parent().unwrap_or_else(|| Path::new(""));
        let package_depth = parent.components().count();
        if dots > package_depth {
            return Err(Reason::PathOutsideRoot);
        }
        // A source-layout prefix may contain the package without being one.
        // Only the contiguous chain of initializers above the importer is used.
        for (index, package_dir) in parent.ancestors().take(package_depth).enumerate() {
            deadline.check()?;
            let name = package_dir
                .file_name()
                .and_then(|name| name.to_str())
                .ok_or(Reason::IoError)?;
            let parent_dir = package_dir.parent().ok_or(Reason::IoError)?;
            let (_, package) = cache.py_candidates(root, parent_dir, name, deadline)?;
            let Some(init) = package else {
                if index < dots {
                    return Ok(None);
                }
                break;
            };
            if index + 1 == dots {
                base_init = Some(init.clone());
            }
            let wanted = if index + 1 == dots {
                tail.split('.')
                    .next()
                    .filter(|name| !name.is_empty())
                    .map(str::to_owned)
            } else if index + 1 > dots {
                parent
                    .strip_prefix(package_dir)
                    .ok()
                    .and_then(|sub| sub.iter().next())
                    .and_then(|name| name.to_str())
                    .map(str::to_owned)
            } else {
                None
            };
            enqueue_package(init, wanted)?;
        }
        base = parent.to_path_buf();
        for _ in 1..dots {
            base.pop();
        }
    }

    if tail.is_empty() {
        return Ok(base_init);
    }

    let mut segments = tail.split('.').peekable();
    while let Some(segment) = segments.next() {
        deadline.check()?;
        if segment.is_empty() || segment.contains(['/', '\\', '\0']) {
            return Err(Reason::PathOutsideRoot);
        }
        let (module, package) = cache.py_candidates(root, &base, segment, deadline)?;
        if segments.peek().is_none() {
            return Ok(module.or(package));
        }
        let Some(init) = package else {
            return Ok(None);
        };
        enqueue_package(init, segments.peek().map(|name| (*name).to_owned()))?;
        base.push(segment);
    }
    Ok(None)
}

struct PyTarget {
    spec: String,
    path: PathBuf,
    symbol: Option<String>,
}

fn resolve_py_ref(
    root: &Path,
    importer: &Path,
    reference: PyImportRef<'_>,
    deadline: Deadline,
    cache: &mut ModuleCache,
    mut visit_package: impl FnMut(PathBuf, Option<String>) -> Result<(), Reason>,
) -> Result<Option<PyTarget>, Reason> {
    let prefix = reference.module;
    if let Some(member) = reference.member {
        let spec = if reference.bare_dots {
            format!("{prefix}{member}")
        } else {
            format!("{prefix}.{member}")
        };
        let mut checks = BTreeSet::new();
        if let Some(path) =
            resolve_py_module(root, importer, &spec, deadline, cache, |init, child| {
                checks.insert((init, child));
                Ok(())
            })?
        {
            for (init, child) in checks {
                visit_package(init, child)?;
            }
            return Ok(Some(PyTarget {
                spec,
                path,
                symbol: None,
            }));
        }
    }
    if let Some(path) =
        resolve_py_module(root, importer, prefix, deadline, cache, &mut visit_package)?
    {
        let symbol = reference.member.map(str::to_owned);
        return Ok(Some(PyTarget {
            spec: prefix.to_owned(),
            path,
            symbol,
        }));
    }
    if reference.required {
        Err(Reason::IoError)
    } else {
        Ok(None)
    }
}

pub(super) struct ModuleCache {
    remaining: usize,
    read_root: Option<crate::remediation::CanonicalReadRoot>,
    modules: BTreeMap<PathBuf, Result<Rc<Module>, Reason>>,
    py_candidates: BTreeMap<(ResolverDirectory, String), PyCandidates>,
    directory_names: BTreeMap<ResolverDirectory, Option<BTreeSet<String>>>,
    js_configs: BTreeMap<ResolverDirectory, Option<Rc<JsPaths>>>,
    js_packages: BTreeMap<ResolverDirectory, Option<Rc<JsConfig>>>,
    js_workspaces: BTreeMap<ResolverDirectory, Rc<BTreeSet<PathBuf>>>,
    js_resolved: BTreeMap<(ResolverDirectory, String, JsResolveKind), Option<JsImport>>,
    js_references: BTreeMap<(PathBuf, JsDemand, usize), Rc<JsReferences>>,
}

type ResolverDirectory = (PathBuf, PathBuf);
type PyCandidates = (Option<PathBuf>, Option<PathBuf>);

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum JsResolveKind {
    Relative,
    Mapped,
    Constructor,
}

impl ModuleCache {
    pub(super) fn new(remaining: usize) -> Self {
        Self {
            remaining,
            read_root: None,
            modules: BTreeMap::new(),
            py_candidates: BTreeMap::new(),
            directory_names: BTreeMap::new(),
            js_configs: BTreeMap::new(),
            js_packages: BTreeMap::new(),
            js_workspaces: BTreeMap::new(),
            js_resolved: BTreeMap::new(),
            js_references: BTreeMap::new(),
        }
    }

    fn may_exist(
        &mut self,
        root: &Path,
        dir: &Path,
        name: &OsStr,
        deadline: Deadline,
    ) -> Result<bool, Reason> {
        deadline.check()?;
        let Some(name) = name.to_str().filter(|name| name.is_ascii()) else {
            return Ok(true);
        };
        if cfg!(windows) {
            return Ok(true);
        }
        let name = name.to_ascii_lowercase();
        let key = (root.to_owned(), dir.to_owned());
        if let Some(names) = self.directory_names.get(&key) {
            return Ok(names.as_ref().is_none_or(|names| names.contains(&name)));
        }
        if self.directory_names.len() >= 256 {
            return Ok(true);
        }
        let names = match local_metadata(root, dir, deadline)? {
            None => Some(BTreeSet::new()),
            Some((dir, metadata)) if metadata.is_dir() => {
                let mut names = BTreeSet::new();
                match std::fs::read_dir(root.join(dir)) {
                    Ok(entries) => {
                        let mut complete = true;
                        for (count, entry) in entries.enumerate() {
                            deadline.check()?;
                            if let Ok(entry) = entry
                                && count < 256
                                && let Ok(name) = entry.file_name().into_string()
                                && name.is_ascii()
                            {
                                names.insert(name.to_ascii_lowercase());
                            } else {
                                complete = false;
                                break;
                            }
                        }
                        complete.then_some(names)
                    }
                    Err(_) => None,
                }
            }
            Some(_) => Some(BTreeSet::new()),
        };
        deadline.check()?;
        let found = names.as_ref().is_none_or(|names| names.contains(&name));
        self.directory_names.insert(key, names);
        Ok(found)
    }

    fn local_js_candidate(
        &mut self,
        root: &Path,
        base: &Path,
        deadline: Deadline,
    ) -> Result<Option<JsImport>, Reason> {
        let Some(name) = base.file_name() else {
            return local_js_candidate(root, base, deadline);
        };
        let dir = base.parent().unwrap_or_else(|| Path::new(""));
        if self.may_exist(root, dir, name, deadline)? {
            return local_js_candidate(root, base, deadline);
        }
        let extensions = match base.extension().and_then(OsStr::to_str) {
            Some("js") => &["ts", "tsx"][..],
            Some(_) => &[],
            None => JS_EXTENSIONS,
        };
        for extension in extensions {
            let variant = Path::new(name).with_extension(extension);
            if self.may_exist(root, dir, variant.as_os_str(), deadline)? {
                return local_js_candidate(root, base, deadline);
            }
        }
        Ok(None)
    }

    fn check_root(&mut self, root: &Path, deadline: Deadline) -> Result<(), Reason> {
        deadline.check()?;
        if self.read_root.is_none() {
            self.read_root = Some(
                crate::remediation::CanonicalReadRoot::open(root).map_err(|_| Reason::IoError)?,
            );
        }
        let read = self.read_root.as_ref().ok_or(Reason::IoError)?;
        if read.path() != root {
            return Err(Reason::IoError);
        }
        read.verify().map_err(|_| Reason::IoError)?;
        deadline.check()
    }

    fn py_candidates(
        &mut self,
        root: &Path,
        base: &Path,
        name: &str,
        deadline: Deadline,
    ) -> Result<PyCandidates, Reason> {
        deadline.check()?;
        let key = ((root.to_owned(), base.to_owned()), name.to_owned());
        if let Some(candidates) = self.py_candidates.get(&key) {
            return Ok(candidates.clone());
        }
        let candidates = py_candidates(root, base, name, deadline, self)?;
        if self.py_candidates.len() < 1024 {
            self.py_candidates.insert(key, candidates.clone());
        }
        Ok(candidates)
    }

    fn package_manifest(
        &mut self,
        root: &Path,
        dir: &Path,
        deadline: Deadline,
    ) -> Result<Option<Rc<JsConfig>>, Reason> {
        deadline.check()?;
        let key = (root.to_owned(), dir.to_owned());
        if let Some(manifest) = self.js_packages.get(&key) {
            return Ok(manifest.clone());
        }
        let manifest = if self.may_exist(root, dir, OsStr::new("package.json"), deadline)? {
            package_manifest(root, dir, deadline)?.map(Rc::new)
        } else {
            None
        };
        if self.js_packages.len() < 256 {
            self.js_packages.insert(key, manifest.clone());
        }
        Ok(manifest)
    }

    fn workspace_dirs(
        &mut self,
        root: &Path,
        dir: &Path,
        patterns: &serde_json::Value,
        deadline: Deadline,
    ) -> Result<Rc<BTreeSet<PathBuf>>, Reason> {
        deadline.check()?;
        let key = (root.to_owned(), dir.to_owned());
        if let Some(members) = self.js_workspaces.get(&key) {
            return Ok(Rc::clone(members));
        }
        let members = Rc::new(workspace_dirs(root, dir, patterns, deadline)?);
        if self.js_workspaces.len() < 128 {
            self.js_workspaces.insert(key, Rc::clone(&members));
        }
        Ok(members)
    }

    fn js_config(
        &mut self,
        root: &Path,
        importer: &Path,
        dir: &ResolverDirectory,
        deadline: Deadline,
    ) -> Result<Option<Rc<JsPaths>>, Reason> {
        deadline.check()?;
        if let Some(config) = self.js_configs.get(dir) {
            return Ok(config.clone());
        }
        let config = js_paths(root, importer, deadline, self)?.map(Rc::new);
        if self.js_configs.len() < 256 {
            self.js_configs.insert(dir.clone(), config.clone());
        }
        Ok(config)
    }

    fn resolve_js(
        &mut self,
        root: &Path,
        importer: &Path,
        spec: &str,
        kind: JsResolveKind,
        deadline: Deadline,
    ) -> Result<Option<JsImport>, Reason> {
        deadline.check()?;
        let dir = (
            root.to_owned(),
            importer
                .parent()
                .unwrap_or_else(|| Path::new(""))
                .to_owned(),
        );
        let key = (dir.clone(), spec.to_owned(), kind);
        if let Some(result) = self.js_resolved.get(&key) {
            return Ok(result.clone());
        }
        let result = match kind {
            JsResolveKind::Relative => Some(resolve_js(root, importer, spec, deadline)?),
            JsResolveKind::Mapped => self
                .js_config(root, importer, &dir, deadline)?
                .map(|config| config.resolve(root, spec, deadline))
                .transpose()?
                .flatten(),
            JsResolveKind::Constructor => bare_js_local(root, importer, spec, deadline, self)?,
        };
        deadline.check()?;
        if self.js_resolved.len() < 1024 {
            self.js_resolved.insert(key, result.clone());
        }
        Ok(result)
    }

    fn js_references(
        &mut self,
        path: &Path,
        module: &Module,
        line: Option<usize>,
        demand: &JsDemand,
        max_depth: usize,
        deadline: Deadline,
    ) -> Result<Rc<JsReferences>, SourceError> {
        deadline.check()?;
        let key = line
            .is_none()
            .then(|| (path.to_owned(), demand.clone(), max_depth));
        if let Some(references) = key.as_ref().and_then(|key| self.js_references.get(key)) {
            return Ok(Rc::clone(references));
        }
        let references = Rc::new(references_js(module, line, demand, max_depth, deadline)?);
        if let Some(key) = key
            && self.js_references.len() < 128
        {
            self.js_references.insert(key, Rc::clone(&references));
        }
        Ok(references)
    }

    fn load(
        &mut self,
        root: &Path,
        path: &Path,
        limits: AstSliceLimits,
        deadline: Deadline,
    ) -> Result<Rc<Module>, Reason> {
        deadline.check()?;
        if let Some(module) = self.modules.get(path) {
            return module.clone();
        }
        let mut remaining = self.remaining;
        let reader = self.read_root.as_ref().ok_or(Reason::IoError)?;
        let loaded = read(reader, &root.join(path), limits, deadline, &mut remaining)
            .and_then(|text| parse(path, text, || deadline.check(), || deadline.check()))
            .map(Rc::new);
        if !matches!(loaded, Err(Reason::SliceTimeout)) {
            self.remaining = remaining;
            self.modules.insert(path.to_owned(), loaded.clone());
        }
        loaded
    }
}

fn read(
    root: &crate::remediation::CanonicalReadRoot,
    path: &Path,
    limits: AstSliceLimits,
    deadline: Deadline,
    remaining: &mut usize,
) -> Result<String, Reason> {
    deadline.check()?;
    let (file, metadata) = root.file(path).map_err(|_| Reason::IoError)?;
    let len = metadata.len();
    if len > limits.max_file_bytes as u64 {
        return Err(Reason::FileTooLarge);
    }
    if len > *remaining as u64 {
        return Err(Reason::ScanBudgetExhausted);
    }
    let mut reader = (&file).take(limits.max_file_bytes.saturating_add(1).min(*remaining) as u64);
    let mut bytes = Vec::new();
    let mut buffer = [0; 8192];
    loop {
        deadline.check()?;
        let count = reader.read(&mut buffer).map_err(|_| Reason::IoError)?;
        *remaining -= count;
        if count == 0 {
            break;
        }
        bytes.extend_from_slice(&buffer[..count]);
    }
    if bytes.len() > limits.max_file_bytes {
        return Err(Reason::FileTooLarge);
    }
    if len != bytes.len() as u64 || file.metadata().map_err(|_| Reason::IoError)?.len() != len {
        return Err(Reason::IoError);
    }
    deadline.check()?;
    String::from_utf8(bytes).map_err(|_| Reason::EncodingError)
}

fn parse(
    path: &Path,
    text: String,
    check_input: impl Fn() -> Result<(), Reason>,
    check_progress: impl Fn() -> Result<(), Reason>,
) -> Result<Module, Reason> {
    let lang = language_for(path).ok_or(Reason::ParseError)?;
    let language = super::super::sink_catalog::grammar(path).ok_or(Reason::ParseError)?;
    let mut parser = Parser::new();
    parser
        .set_language(&language)
        .map_err(|_| Reason::ParseError)?;
    let mut cancellation = None;
    let cancel = |_: &tree_sitter::ParseState| match check_progress() {
        Ok(()) => ControlFlow::Continue(()),
        Err(reason) => {
            cancellation = Some(reason);
            ControlFlow::Break(())
        }
    };
    let mut input_error = None;
    let input = || match check_input() {
        Ok(()) => true,
        Err(reason) => {
            input_error = Some(reason);
            false
        }
    };
    let tree = super::super::sink_catalog::parse_source(path, &text, &mut parser, input, cancel);
    if let Some(reason) = cancellation.or(input_error) {
        return Err(reason);
    }
    check_input()?;
    let tree = tree.ok_or(Reason::ParseError)?;
    Ok(Module {
        language: lang,
        text,
        tree,
        python_bindings: RefCell::default(),
        js_names: OnceCell::new(),
        py_entry_index: OnceCell::new(),
        js_index: OnceCell::new(),
    })
}

fn js_callable(node: Node<'_>) -> bool {
    matches!(
        node.kind(),
        "function_declaration"
            | "function_expression"
            | "arrow_function"
            | "generator_function_declaration"
            | "generator_function"
            | "method_definition"
    )
}

pub(super) fn js_runtime_imports(statement: Node<'_>) -> Option<Vec<Node<'_>>> {
    let mut cursor = statement.walk();
    if statement
        .children(&mut cursor)
        .any(|node| node.kind() == "type")
    {
        return None;
    }
    let Some(clause) = children(statement).find(|node| node.kind() == "import_clause") else {
        return Some(Vec::new());
    };
    let mut names = Vec::new();
    let mut runtime = false;
    for binding in children(clause).filter(|node| node.kind() != "comment") {
        match binding.kind() {
            "named_imports" => {
                let mut items = children(binding)
                    .filter(|item| item.kind() == "import_specifier")
                    .peekable();
                runtime |= items.peek().is_none();
                for item in items {
                    if item.child(0).is_some_and(|token| token.kind() == "type") {
                        continue;
                    }
                    runtime = true;
                    names.extend(
                        item.child_by_field_name("alias")
                            .or_else(|| item.child_by_field_name("name")),
                    );
                }
            }
            "namespace_import" => {
                runtime = true;
                names.extend(children(binding).find(|node| node.kind() == "identifier"));
            }
            _ => {
                runtime = true;
                names.push(binding);
            }
        }
    }
    runtime.then_some(names)
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum JsDemand {
    Named(BTreeSet<String>),
    All,
    Constructor(String),
}

impl JsDemand {
    fn merge(&mut self, other: Self) {
        match (&mut *self, other) {
            (Self::Named(current), Self::Named(additional)) => current.extend(additional),
            (current, Self::All) => *current = Self::All,
            _ => {}
        }
    }
}

fn js_exported_callable<'a>(module: &'a Module, name: &str, deadline: Deadline) -> Option<&'a str> {
    for statement in children(module.tree.root_node()) {
        deadline.check().ok()?;
        if statement.kind() != "export_statement"
            || statement.child_by_field_name("source").is_some()
        {
            continue;
        }
        if let Some(declaration) = statement.child_by_field_name("declaration") {
            let mut cursor = statement.walk();
            let default = statement
                .children(&mut cursor)
                .any(|token| token.kind() == "default");
            if !default && declaration.kind() == "lexical_declaration" {
                if let Some(local) = children(declaration).find_map(|item| {
                    let binding = item.child_by_field_name("name")?;
                    let value = item.child_by_field_name("value")?;
                    (binding.kind() == "identifier"
                        && module.text(binding) == name
                        && js_callable(value))
                    .then(|| module.text(binding))
                }) {
                    return Some(local);
                }
            } else if js_callable(declaration)
                && let Some(local) = declaration.child_by_field_name("name")
                && (default && name == "default" || !default && module.text(local) == name)
            {
                return Some(module.text(local));
            }
        }
        if let Some(clause) = children(statement).find(|node| node.kind() == "export_clause") {
            for item in children(clause) {
                if let Some(local) = item.child_by_field_name("name")
                    && local.kind() == "identifier"
                    && item.child(0).is_none_or(|token| token.kind() != "type")
                    && let exported = item.child_by_field_name("alias").unwrap_or(local)
                    && specifier(module, exported).unwrap_or_else(|| module.text(exported)) == name
                {
                    return Some(module.text(local));
                }
            }
        }
    }
    None
}

fn js_reference(
    result: &mut BTreeMap<String, (JsDemand, usize)>,
    module: &Module,
    source: Node<'_>,
    demand: JsDemand,
) -> Result<(), Reason> {
    let spec = specifier(module, source).ok_or(Reason::DynamicImportUnresolved)?;
    if spec.starts_with(['/', '\\']) {
        return Err(Reason::PathOutsideRoot);
    }
    match result.entry(spec.to_owned()) {
        std::collections::btree_map::Entry::Vacant(entry) => {
            entry.insert((demand, source.start_position().row + 1));
        }
        std::collections::btree_map::Entry::Occupied(mut entry) => {
            let (previous, line) = entry.get_mut();
            previous.merge(demand);
            *line = (*line).min(source.start_position().row + 1);
        }
    }
    Ok(())
}

fn unwrap_js(mut node: Node<'_>) -> Node<'_> {
    while matches!(
        node.kind(),
        "parenthesized_expression"
            | "as_expression"
            | "satisfies_expression"
            | "non_null_expression"
    ) {
        let Some(inner) = node
            .child_by_field_name("expression")
            .or_else(|| children(node).next())
        else {
            break;
        };
        node = inner;
    }
    node
}

fn js_property_key<'a>(module: &'a Module, node: Node<'a>) -> Option<&'a str> {
    let node = unwrap_js(node);
    match node.kind() {
        "computed_property_name" => {
            let inner = unwrap_js(children(node).next()?);
            specifier(module, inner)
        }
        "string" => specifier(module, node),
        "identifier"
        | "property_identifier"
        | "private_property_identifier"
        | "shorthand_property_identifier"
        | "number" => Some(module.text(node)),
        _ => None,
    }
}

fn js_class(node: Node<'_>) -> bool {
    matches!(
        node.kind(),
        "class_declaration" | "class" | "abstract_class_declaration"
    )
}

fn js_class_base(class: Node<'_>) -> Option<Node<'_>> {
    let heritage = children(class).find(|child| child.kind() == "class_heritage")?;
    let extends = children(heritage)
        .find(|child| child.kind() == "extends_clause")
        .unwrap_or(heritage);
    children(extends).find(|child| {
        !matches!(
            child.kind(),
            "implements_clause" | "type_arguments" | "comment"
        )
    })
}

fn js_scope(node: Node<'_>, hoisted: bool) -> bool {
    matches!(
        node.kind(),
        "program" | "class_static_block" | "internal_module"
    ) || js_callable(node)
        || !hoisted
            && (js_class(node)
                || matches!(
                    node.kind(),
                    "statement_block"
                        | "switch_body"
                        | "catch_clause"
                        | "for_statement"
                        | "for_in_statement"
                ))
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct JsConstructorImport<'a> {
    spec: &'a str,
    name: &'a str,
    member: bool,
}

impl JsConstructorImport<'_> {
    fn is_builtin(self) -> bool {
        !self.member
            && matches!(
                (
                    self.spec.strip_prefix("node:").unwrap_or(self.spec),
                    self.name
                ),
                ("url", "URL" | "URLSearchParams")
                    | ("buffer", "Buffer")
                    | ("util", "TextEncoder" | "TextDecoder")
                    | ("events", "EventEmitter" | "default")
            )
    }
}

const JS_BUILTIN_CONSTRUCTORS: &[&str] = &[
    "Array",
    "ArrayBuffer",
    "BigInt64Array",
    "BigUint64Array",
    "Boolean",
    "Buffer",
    "DataView",
    "Date",
    "Error",
    "EvalError",
    "Float32Array",
    "Float64Array",
    "Int8Array",
    "Int16Array",
    "Int32Array",
    "Map",
    "Number",
    "Object",
    "Promise",
    "RangeError",
    "ReferenceError",
    "RegExp",
    "Set",
    "SharedArrayBuffer",
    "String",
    "SyntaxError",
    "TextDecoder",
    "TextEncoder",
    "TypeError",
    "URIError",
    "AggregateError",
    "Uint8Array",
    "Uint8ClampedArray",
    "Uint16Array",
    "Uint32Array",
    "URL",
    "URLSearchParams",
    "WeakMap",
    "WeakSet",
    "AbortController",
    "Headers",
    "Request",
    "Response",
    "FormData",
    "Blob",
    "File",
    "Event",
    "CustomEvent",
];

enum JsConstructorExport<'a> {
    Local(Node<'a>),
    Import(JsConstructorImport<'a>, usize),
}

fn js_constructor_export<'a>(
    module: &'a Module,
    name: &'a str,
    deadline: Deadline,
) -> Result<JsConstructorExport<'a>, Reason> {
    let mut explicit = None;
    let mut wildcard = None;
    let mut ambiguous_wildcard = false;
    for statement in
        children(module.tree.root_node()).filter(|node| node.kind() == "export_statement")
    {
        deadline.check()?;
        let has_token = |kind: &str| {
            statement
                .children(&mut statement.walk())
                .any(|token| token.kind() == kind)
        };
        if has_token("type") {
            continue;
        }
        let source = statement.child_by_field_name("source");
        let make_import = |name| {
            let spec = source
                .and_then(|node| specifier(module, node))
                .ok_or(Reason::DynamicImportUnresolved)?;
            Ok(JsConstructorExport::Import(
                JsConstructorImport {
                    spec,
                    name,
                    member: false,
                },
                statement.start_position().row + 1,
            ))
        };
        let mut record = |target| {
            if explicit.replace(target).is_some() {
                return Err(Reason::DynamicImportUnresolved);
            }
            Ok(())
        };
        if has_token("default") && name == "default" {
            let target = statement
                .child_by_field_name("declaration")
                .map(|decl| decl.child_by_field_name("name").unwrap_or(decl))
                .or_else(|| statement.child_by_field_name("value"))
                .or_else(|| {
                    children(statement).find(|node| !matches!(node.kind(), "comment" | "decorator"))
                })
                .ok_or(Reason::DynamicImportUnresolved)?;
            record(JsConstructorExport::Local(target))?;
        } else if let Some(clause) = children(statement).find(|node| node.kind() == "export_clause")
        {
            for item in children(clause) {
                deadline.check()?;
                if item.child(0).is_some_and(|token| token.kind() == "type") {
                    continue;
                }
                let Some(local) = item.child_by_field_name("name") else {
                    continue;
                };
                let exported = item.child_by_field_name("alias").unwrap_or(local);
                if specifier(module, exported).unwrap_or_else(|| module.text(exported)) == name {
                    record(if source.is_some() {
                        make_import(specifier(module, local).unwrap_or_else(|| module.text(local)))?
                    } else {
                        JsConstructorExport::Local(local)
                    })?;
                }
            }
        } else if let Some(decl) = statement.child_by_field_name("declaration") {
            if !has_token("default") {
                let declarations =
                    if matches!(decl.kind(), "lexical_declaration" | "variable_declaration") {
                        children(decl).collect::<Vec<_>>()
                    } else {
                        vec![decl]
                    };
                for declaration in declarations {
                    if let Some(pattern) = declaration.child_by_field_name("name") {
                        for local in js_pattern_names(pattern) {
                            if module.text(local) == name {
                                record(JsConstructorExport::Local(local))?;
                            }
                        }
                    }
                }
            }
        } else if let Some(namespace) =
            children(statement).find(|node| node.kind() == "namespace_export")
        {
            if children(namespace)
                .any(|node| specifier(module, node).unwrap_or_else(|| module.text(node)) == name)
            {
                record(JsConstructorExport::Local(namespace))?;
            }
        } else if name != "default" && source.is_some() && has_token("*") {
            ambiguous_wildcard |= wildcard.replace(make_import(name)?).is_some();
        }
    }
    explicit
        .or(if ambiguous_wildcard { None } else { wildcard })
        .ok_or(Reason::DynamicImportUnresolved)
}

#[derive(Clone, Copy)]
enum JsBinding<'a> {
    Class(Node<'a>),
    Alias(Node<'a>),
    Import(JsConstructorImport<'a>),
    Dynamic,
}

#[derive(Default)]
struct JsConstructors<'a> {
    bindings: BTreeMap<(usize, &'a str), JsBinding<'a>>,
    methods: BTreeMap<usize, Vec<Node<'a>>>,
    writes: Vec<(Node<'a>, bool)>,
    written_globals: BTreeSet<&'a str>,
}

fn js_pattern_names<'a>(pattern: Node<'a>) -> Vec<Node<'a>> {
    let mut names = Vec::new();
    let mut pending = vec![pattern];
    while let Some(node) = pending.pop().map(unwrap_js) {
        match node.kind() {
            "identifier" | "type_identifier" | "shorthand_property_identifier_pattern" => {
                names.push(node);
            }
            "assignment_pattern" | "object_assignment_pattern" => {
                pending.extend(node.child_by_field_name("left"));
            }
            "pair_pattern" => pending.extend(node.child_by_field_name("value")),
            "required_parameter" | "optional_parameter" => pending.extend(
                node.child_by_field_name("pattern")
                    .or_else(|| node.child_by_field_name("name")),
            ),
            "formal_parameters" | "array_pattern" | "object_pattern" | "rest_pattern" => {
                pending.extend(children(node));
            }
            _ => {}
        }
    }
    names
}

fn js_member_root(mut node: Node<'_>) -> Node<'_> {
    while matches!(node.kind(), "member_expression" | "subscript_expression") {
        let Some(object) = node.child_by_field_name("object") else {
            break;
        };
        node = unwrap_js(object);
    }
    node
}

impl<'a> JsConstructors<'a> {
    fn bind(
        &mut self,
        module: &'a Module,
        scope: Node<'a>,
        pattern: Node<'a>,
        binding: JsBinding<'a>,
    ) {
        for name in js_pattern_names(pattern) {
            self.bindings
                .entry((scope.id(), module.text(name)))
                .and_modify(|old| *old = JsBinding::Dynamic)
                .or_insert(binding);
        }
    }

    fn declaration(
        &mut self,
        module: &'a Module,
        declaration: Node<'a>,
        name: Node<'a>,
        binding: JsBinding<'a>,
        hoisted: bool,
    ) {
        if let Some(scope) = std::iter::successors(declaration.parent(), |node| node.parent())
            .find(|node| js_scope(*node, hoisted))
        {
            let body_scope =
                if hoisted && (js_callable(scope) || scope.kind() == "class_static_block") {
                    scope.child_by_field_name("body").unwrap_or(scope)
                } else {
                    scope
                };
            // A var declaration can reuse a parameter's binding before its initializer runs.
            let binding = if body_scope != scope
                && self.bindings.contains_key(&(scope.id(), module.text(name)))
            {
                JsBinding::Dynamic
            } else {
                binding
            };
            self.bind(module, body_scope, name, binding);
        }
    }

    fn index(&mut self, module: &'a Module, node: Node<'a>) {
        let name = node.child_by_field_name("name");
        match node.kind() {
            "class_declaration" | "class" | "abstract_class_declaration" => {
                if let Some(name) = name {
                    let binding = JsBinding::Class(node);
                    self.bind(module, node, name, binding);
                    if node.kind() != "class" {
                        self.declaration(module, node, name, binding, false);
                    }
                }
            }
            "variable_declarator" => {
                if let Some(name) = name {
                    let binding = match node.child_by_field_name("value").map(unwrap_js) {
                        Some(value) if name.kind() == "identifier" && js_class(value) => {
                            JsBinding::Class(value)
                        }
                        Some(value)
                            if name.kind() == "identifier"
                                && matches!(
                                    value.kind(),
                                    "identifier" | "member_expression" | "call_expression"
                                )
                                && node
                                    .parent()
                                    .and_then(|declaration| declaration.child(0))
                                    .is_some_and(|keyword| keyword.kind() == "const") =>
                        {
                            JsBinding::Alias(value)
                        }
                        _ => JsBinding::Dynamic,
                    };
                    let hoisted = node
                        .parent()
                        .is_some_and(|p| p.kind() == "variable_declaration");
                    self.declaration(module, node, name, binding, hoisted);
                }
            }
            "function_declaration"
            | "generator_function_declaration"
            | "function_signature"
            | "enum_declaration"
            | "internal_module"
            | "module" => {
                if let Some(name) = name {
                    self.declaration(module, node, name, JsBinding::Dynamic, false);
                }
            }
            "import_statement" => {
                let source = node
                    .child_by_field_name("source")
                    .and_then(|node| specifier(module, node));
                for local in js_runtime_imports(node).into_iter().flatten() {
                    let exported = local.parent().and_then(|parent| match parent.kind() {
                        "import_specifier" => parent.child_by_field_name("name").map(|name| {
                            specifier(module, name).unwrap_or_else(|| module.text(name))
                        }),
                        "import_clause" => Some("default"),
                        "namespace_import" => Some("*"),
                        _ => None,
                    });
                    let binding = match source.zip(exported) {
                        Some((spec, name)) => JsBinding::Import(JsConstructorImport {
                            spec,
                            name,
                            member: false,
                        }),
                        None => JsBinding::Dynamic,
                    };
                    self.declaration(module, node, local, binding, false);
                }
                if let Some(clause) =
                    children(node).find(|child| child.kind() == "import_require_clause")
                    && let Some(local) = children(clause).find(|child| child.kind() == "identifier")
                {
                    self.declaration(module, node, local, JsBinding::Dynamic, false);
                }
            }
            "import_alias" => {
                if let Some(local) = children(node).next() {
                    self.declaration(module, node, local, JsBinding::Dynamic, false);
                }
            }
            "assignment_expression" | "augmented_assignment_expression" | "update_expression" => {
                self.writes.extend(
                    node.child_by_field_name("left")
                        .or_else(|| node.child_by_field_name("argument"))
                        .map(|target| (target, false)),
                );
            }
            "unary_expression" if node.child(0).is_some_and(|op| op.kind() == "delete") => {
                self.writes.extend(
                    node.child_by_field_name("argument")
                        .map(|target| (target, false)),
                );
            }
            "call_expression" => {
                let mutator = node.child_by_field_name("function").is_some_and(|callee| {
                    let object = callee.child_by_field_name("object");
                    let property = callee.child_by_field_name("property");
                    matches!(
                        (
                            object.map(|node| module.text(node)),
                            property.map(|node| module.text(node))
                        ),
                        (
                            Some("Object"),
                            Some(
                                "assign" | "defineProperties" | "defineProperty" | "setPrototypeOf"
                            )
                        ) | (
                            Some("Reflect"),
                            Some("defineProperty" | "deleteProperty" | "set" | "setPrototypeOf")
                        )
                    )
                });
                if mutator
                    && let Some(target) = node
                        .child_by_field_name("arguments")
                        .and_then(|args| children(args).next())
                {
                    self.writes.push((target, true));
                }
            }
            "for_in_statement" => {
                if let Some(left) = node.child_by_field_name("left") {
                    match node.child_by_field_name("kind").map(|kind| kind.kind()) {
                        Some("var") => {
                            self.declaration(module, node, left, JsBinding::Dynamic, true)
                        }
                        Some(_) => self.bind(module, node, left, JsBinding::Dynamic),
                        None => self.writes.push((left, false)),
                    }
                }
            }
            _ => {}
        }
        if js_callable(node) || node.kind() == "catch_clause" {
            if let Some(params) = node
                .child_by_field_name("parameters")
                .or_else(|| node.child_by_field_name("parameter"))
            {
                self.bind(module, node, params, JsBinding::Dynamic);
            }
            if matches!(node.kind(), "function_expression" | "generator_function")
                && let Some(name) = name
            {
                self.bind(module, node, name, JsBinding::Dynamic);
            }
        }
    }

    fn binding_key(&self, at: Node<'a>, name: &'a str) -> Option<(usize, &'a str)> {
        std::iter::successors(at.parent(), |node| node.parent())
            .map(|scope| (scope.id(), name))
            .find(|key| self.bindings.contains_key(key))
    }

    fn invalidate_writes(&mut self, module: &'a Module, deadline: Deadline) -> Result<(), Reason> {
        for (write, object_mutation) in std::mem::take(&mut self.writes) {
            deadline.check()?;
            let write = unwrap_js(write);
            let through_member = object_mutation
                || matches!(write.kind(), "member_expression" | "subscript_expression");
            let ordinary_static_property = !object_mutation
                && write.kind() == "member_expression"
                && write
                    .child_by_field_name("object")
                    .is_some_and(|object| unwrap_js(object).kind() == "identifier")
                && write
                    .child_by_field_name("property")
                    .is_some_and(|property| {
                        let name = module.text(property);
                        property.kind() == "property_identifier"
                            && !name.contains('\\')
                            && !matches!(name, "constructor" | "prototype" | "__proto__")
                    });
            for mut target in js_pattern_names(js_member_root(write)) {
                loop {
                    deadline.check()?;
                    let name = module.text(target);
                    let Some(key) = self.binding_key(target, name) else {
                        self.written_globals.insert(name);
                        break;
                    };
                    if ordinary_static_property
                        && matches!(self.bindings.get(&key), Some(JsBinding::Class(_)))
                    {
                        break;
                    }
                    match self.bindings.insert(key, JsBinding::Dynamic) {
                        Some(JsBinding::Alias(value)) if through_member => {
                            target = js_member_root(value);
                            if target.kind() != "identifier" {
                                break;
                            }
                        }
                        _ => break,
                    }
                }
            }
        }
        Ok(())
    }

    fn resolve(
        &mut self,
        module: &'a Module,
        mut target: Node<'a>,
        mut allow_global: bool,
        roots: &mut Vec<Node<'a>>,
        deadline: Deadline,
    ) -> Result<Option<JsConstructorImport<'a>>, Reason> {
        let mut seen = BTreeSet::new();
        let mut member = None;
        loop {
            deadline.check()?;
            target = unwrap_js(target);
            if !seen.insert(target.id()) {
                return Err(Reason::DynamicImportUnresolved);
            }
            if target.kind() == "member_expression" {
                let property = target
                    .child_by_field_name("property")
                    .filter(|property| property.kind() == "property_identifier")
                    .ok_or(Reason::DynamicImportUnresolved)?;
                let name = module.text(property);
                if matches!(
                    name,
                    "Function" | "Proxy" | "constructor" | "__proto__" | "prototype"
                ) || name.contains('\\')
                    || target.child_by_field_name("optional_chain").is_some()
                {
                    return Err(Reason::DynamicImportUnresolved);
                }
                member.get_or_insert(name);
                target = target
                    .child_by_field_name("object")
                    .ok_or(Reason::DynamicImportUnresolved)?;
                continue;
            }
            if target.kind() == "call_expression" && member.is_some() {
                let function = target
                    .child_by_field_name("function")
                    .filter(|function| {
                        function.kind() == "identifier" && module.text(*function) == "require"
                    })
                    .ok_or(Reason::DynamicImportUnresolved)?;
                if self.binding_key(function, "require").is_some()
                    || self.written_globals.contains("require")
                {
                    return Err(Reason::DynamicImportUnresolved);
                }
                let args = target
                    .child_by_field_name("arguments")
                    .ok_or(Reason::DynamicImportUnresolved)?;
                let mut args = children(args);
                let spec = args
                    .next()
                    .and_then(|arg| specifier(module, arg))
                    .filter(|spec| bare_package(spec).is_some())
                    .ok_or(Reason::DynamicImportUnresolved)?;
                if args.next().is_some() {
                    return Err(Reason::DynamicImportUnresolved);
                }
                return Ok(member.map(|name| JsConstructorImport {
                    spec,
                    name,
                    member: true,
                }));
            }
            let name = module.text(target);
            if matches!(name, "Function" | "Proxy")
                || target.kind() == "identifier" && name.contains('\\')
            {
                return Err(Reason::DynamicImportUnresolved);
            }
            let binding = if js_class(target) {
                Some(JsBinding::Class(target))
            } else if matches!(target.kind(), "identifier" | "type_identifier") {
                // Exported declaration names must use the outer, writable binding.
                let at = target
                    .parent()
                    .filter(|parent| {
                        js_class(*parent) && parent.child_by_field_name("name") == Some(target)
                    })
                    .unwrap_or(target);
                self.binding_key(at, name)
                    .and_then(|key| self.bindings.get(&key))
                    .copied()
            } else {
                return Err(Reason::DynamicImportUnresolved);
            };
            match binding {
                Some(JsBinding::Alias(value))
                    if value.end_byte() < target.start_byte()
                        || !allow_global
                            && target
                                .parent()
                                .is_some_and(|parent| parent.kind() == "export_specifier") =>
                {
                    target = value;
                }
                Some(JsBinding::Class(class)) if member.is_none() => {
                    if let Some(methods) = self.methods.remove(&class.id()) {
                        roots.extend(methods);
                    }
                    let Some(base) = js_class_base(class) else {
                        return Ok(None);
                    };
                    target = base;
                    allow_global = true;
                }
                Some(JsBinding::Import(mut import)) if member.is_some() || import.name != "*" => {
                    if let Some(name) = member {
                        import.name = name;
                        import.member = true;
                    }
                    return Ok(Some(import));
                }
                None if allow_global
                    && member.is_none()
                    && !self.written_globals.contains(name)
                    && JS_BUILTIN_CONSTRUCTORS.contains(&name) =>
                {
                    return Ok(None);
                }
                _ => return Err(Reason::DynamicImportUnresolved),
            }
        }
    }
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct JsConstructorTarget {
    spec: String,
    name: String,
    member: bool,
}

impl From<JsConstructorImport<'_>> for JsConstructorTarget {
    fn from(import: JsConstructorImport<'_>) -> Self {
        Self {
            spec: import.spec.to_owned(),
            name: import.name.to_owned(),
            member: import.member,
        }
    }
}

impl JsConstructorTarget {
    fn is_builtin(&self) -> bool {
        JsConstructorImport {
            spec: &self.spec,
            name: &self.name,
            member: self.member,
        }
        .is_builtin()
    }
}

struct JsReferences {
    imports: BTreeMap<String, (JsDemand, usize)>,
    constructors: BTreeMap<JsConstructorTarget, BTreeSet<(usize, usize)>>,
    forwarded: Option<(JsConstructorTarget, usize)>,
}

struct JsIndex {
    depth: usize,
    nodes: Vec<NodeKey>,
}

fn js_index(module: &Module, max_depth: usize, deadline: Deadline) -> Result<&JsIndex, Reason> {
    deadline.check()?;
    if module.js_index.get().is_none() {
        let mut index = JsIndex {
            depth: 0,
            nodes: Vec::new(),
        };
        let mut pending = vec![(0, module.tree.root_node())];
        while let Some((depth, node)) = pending.pop() {
            deadline.check()?;
            if depth > max_depth {
                return Err(Reason::DepthLimitExceeded);
            }
            index.depth = index.depth.max(depth);
            if js_callable(node)
                || matches!(
                    node.kind(),
                    "class_declaration"
                        | "class"
                        | "abstract_class_declaration"
                        | "variable_declarator"
                        | "function_signature"
                        | "enum_declaration"
                        | "internal_module"
                        | "module"
                        | "import_statement"
                        | "import_alias"
                        | "assignment_expression"
                        | "augmented_assignment_expression"
                        | "update_expression"
                        | "unary_expression"
                        | "call_expression"
                        | "for_in_statement"
                        | "catch_clause"
                )
            {
                index.nodes.push(node.into());
            }
            pending.extend(children(node).map(|child| (depth + 1, child)));
        }
        let _ = module.js_index.set(index);
    }
    let index = module.js_index.get().ok_or(Reason::ParseError)?;
    if index.depth > max_depth {
        return Err(Reason::DepthLimitExceeded);
    }
    Ok(index)
}

fn references_js<'a>(
    module: &'a Module,
    line: Option<usize>,
    demand: &'a JsDemand,
    max_depth: usize,
    deadline: Deadline,
) -> Result<JsReferences, SourceError> {
    let mut result = BTreeMap::new();
    let mut constructor_imports = BTreeMap::<_, BTreeSet<_>>::new();
    let mut defer = line.is_some() || !matches!(demand, JsDemand::All);
    let mut uses = BTreeSet::new();
    let mut imports = Vec::new();
    let mut names: BTreeMap<&str, Vec<Node<'_>>> = BTreeMap::new();
    let mut constructors = JsConstructors::default();
    let mut roots = vec![module.tree.root_node()];
    {
        for &key in &js_index(module, max_depth, deadline)?.nodes {
            deadline.check()?;
            let node = module.node(key).ok_or(Reason::ParseError)?;
            constructors.index(module, node);
            if !defer || !js_callable(node) {
                continue;
            }
            let name = match node.kind() {
                "function_declaration" | "generator_function_declaration" | "method_definition" => {
                    node.child_by_field_name("name")
                }
                _ => node.parent().and_then(|parent| match parent.kind() {
                    "variable_declarator" => parent.child_by_field_name("name"),
                    "pair" => parent.child_by_field_name("key"),
                    _ => None,
                }),
            };
            if let Some(name) = name {
                match js_property_key(module, name) {
                    Some("constructor")
                        if node.kind() == "method_definition"
                            && name.kind() != "computed_property_name"
                            && !node
                                .children(&mut node.walk())
                                .any(|part| part.kind() == "static") =>
                    {
                        if let Some(class) = node
                            .parent()
                            .filter(|parent| parent.kind() == "class_body")
                            .and_then(|body| body.parent())
                            .filter(|class| js_class(*class))
                        {
                            constructors
                                .methods
                                .entry(class.id())
                                .or_default()
                                .push(node);
                        } else {
                            names.entry("constructor").or_default().push(node);
                        }
                    }
                    Some(key) => {
                        names.entry(key).or_default().push(node);
                    }
                    None => {
                        // A callable with a dynamic computed property key cannot be matched
                        // statically by name, so inspect its body eagerly.
                        roots.push(node);
                    }
                }
            }
            if line.is_some_and(|line| {
                (node.start_position().row + 1..=node.end_position().row + 1).contains(&line)
            }) {
                roots.push(node);
            }
        }
    }

    constructors.invalidate_writes(module, deadline)?;

    let forwarded = if let JsDemand::Constructor(name) = demand {
        match js_constructor_export(module, name, deadline)
            .map_err(|reason| SourceError::classify(reason, ConstructorUnresolved, None))?
        {
            JsConstructorExport::Local(target) => constructors
                .resolve(module, target, false, &mut roots, deadline)
                .map_err(|reason| {
                    SourceError::classify(
                        reason,
                        ConstructorUnresolved,
                        Some(target.start_position().row + 1),
                    )
                })?
                .map(|import| (import, target.start_position().row + 1)),
            JsConstructorExport::Import(import, line) => Some((import, line)),
        }
    } else {
        None
    };

    if line.is_none()
        && let JsDemand::Named(requested) = demand
    {
        for name in requested {
            deadline.check()?;
            if let Some(local) = js_exported_callable(module, name, deadline)
                && let Some(targets) = names.get(local)
            {
                roots.extend(targets);
            } else {
                // A namespace or an unsupported export shape requires a
                // complete inventory of reachable module code.
                defer = false;
                break;
            }
        }
        if !defer {
            roots.truncate(1);
        }
    }

    let mut visited = BTreeSet::new();
    while let Some(root) = roots.pop() {
        let mut pending = vec![(root, 0)];
        while let Some((node, depth)) = pending.pop() {
            deadline.check()?;
            if depth > max_depth {
                return Err(Reason::DepthLimitExceeded.into());
            }
            if defer && node != root && js_callable(node) {
                let deferred = matches!(
                    node.kind(),
                    "function_declaration" | "generator_function_declaration" | "method_definition"
                ) || node.parent().is_some_and(|parent| {
                    matches!(
                        parent.kind(),
                        "variable_declarator" | "pair" | "export_statement"
                    )
                });
                if deferred {
                    pending.extend(
                        children(node)
                            .filter(|part| {
                                matches!(part.kind(), "computed_property_name" | "decorator")
                            })
                            .map(|part| (part, depth + 1)),
                    );
                    continue;
                }
            }
            if !visited.insert(node.id()) {
                continue;
            }
            if defer
                && matches!(
                    node.kind(),
                    "identifier"
                        | "property_identifier"
                        | "private_property_identifier"
                        | "shorthand_property_identifier"
                )
                && !node.parent().is_some_and(|parent| {
                    parent.child_by_field_name("name") == Some(node)
                        || parent.child_by_field_name("key") == Some(node)
                        || parent.kind() == "export_specifier"
                })
                && let Some(targets) = names.remove(module.text(node))
            {
                roots.extend(targets);
            }
            if node.kind() == "import_statement" {
                if let Some((locals, source)) =
                    js_runtime_imports(node).zip(node.child_by_field_name("source"))
                {
                    imports.push((locals, source));
                }
                continue;
            }
            if matches!(node.kind(), "identifier" | "shorthand_property_identifier")
                && !node.parent().is_some_and(|parent| {
                    parent.kind() == "new_expression"
                        && parent.child_by_field_name("constructor") == Some(node)
                })
            {
                uses.insert(module.text(node));
            }
            if node.kind() == "new_expression" {
                let target = node
                    .child_by_field_name("constructor")
                    .map(unwrap_js)
                    .filter(|target| {
                        matches!(target.kind(), "identifier" | "member_expression")
                            && (target.kind() != "member_expression"
                                || js_member_root(*target).kind() == "identifier")
                            && !matches!(module.text(*target), "Function" | "Proxy")
                    })
                    .ok_or_else(|| SourceError::at_node(ConstructorUnresolved, node))?;
                if let Some(import) = constructors
                    .resolve(module, target, true, &mut roots, deadline)
                    .map_err(|reason| {
                        SourceError::classify(
                            reason,
                            ConstructorUnresolved,
                            Some(node.start_position().row + 1),
                        )
                    })?
                {
                    constructor_imports
                        .entry(import)
                        .or_default()
                        .insert((node.start_byte(), node.end_byte()));
                }
            }
            if node.kind() == "call_expression"
                && let Some(function) = node.child_by_field_name("function").map(unwrap_js)
                && function.kind() == "subscript_expression"
            {
                let key = function
                    .child_by_field_name("index")
                    .map(unwrap_js)
                    .and_then(|key| specifier(module, key))
                    .ok_or_else(|| SourceError::at_node(ComputedCallUnresolved, function))?;
                if let Some(targets) = names.remove(key) {
                    roots.extend(targets);
                }
            }
            let source = match node.kind() {
                "export_statement"
                    if !node.child(1).is_some_and(|child| child.kind() == "type") =>
                {
                    node.child_by_field_name("source")
                }
                "call_expression" => {
                    let function = node
                        .child_by_field_name("function")
                        .map(unwrap_js)
                        .ok_or(Reason::ParseError)?;
                    if matches!(module.text(function), "import" | "require") {
                        let args = node
                            .child_by_field_name("arguments")
                            .ok_or_else(|| SourceError::at_node(DynamicLoaderArg, node))?;
                        let mut values = children(args);
                        let first = values
                            .next()
                            .ok_or_else(|| SourceError::at_node(DynamicLoaderArg, node))?;
                        if values.next().is_some() {
                            return Err(SourceError::at_node(DynamicLoaderArg, node));
                        }
                        Some(first)
                    } else {
                        None
                    }
                }
                _ => None,
            };
            if let Some(source) = source {
                let initializing_reexport = node.kind() == "export_statement"
                    && (matches!(demand, JsDemand::Named(names) if names.is_empty())
                        || matches!(demand, JsDemand::Constructor(_)));
                let demand = if initializing_reexport {
                    JsDemand::Named(BTreeSet::new())
                } else {
                    JsDemand::All
                };
                js_reference(&mut result, module, source, demand).map_err(|reason| {
                    SourceError::classify(
                        reason,
                        DynamicLoaderArg,
                        Some(source.start_position().row + 1),
                    )
                })?;
            }
            pending.extend(children(node).map(|child| (child, depth + 1)));
        }
    }
    for (locals, source) in imports {
        deadline.check()?;
        let mut selected = BTreeSet::new();
        let mut demand = None;
        for local in locals
            .iter()
            .filter(|local| uses.contains(module.text(**local)))
        {
            let Some(parent) = local.parent() else {
                demand = Some(JsDemand::All);
                break;
            };
            match parent.kind() {
                "import_specifier" => {
                    if let Some(name) = parent.child_by_field_name("name") {
                        selected.insert(
                            specifier(module, name)
                                .unwrap_or_else(|| module.text(name))
                                .to_owned(),
                        );
                    } else {
                        demand = Some(JsDemand::All);
                        break;
                    }
                }
                "import_clause" => {
                    selected.insert("default".to_owned());
                }
                _ => {
                    demand = Some(JsDemand::All);
                    break;
                }
            }
        }
        js_reference(
            &mut result,
            module,
            source,
            demand.unwrap_or(JsDemand::Named(selected)),
        )
        .map_err(|reason| {
            SourceError::classify(
                reason,
                DynamicLoaderArg,
                Some(source.start_position().row + 1),
            )
        })?;
    }
    Ok(JsReferences {
        imports: result,
        constructors: constructor_imports
            .into_iter()
            .map(|(import, sites)| (import.into(), sites))
            .collect(),
        forwarded: forwarded.map(|(import, line)| (import.into(), line)),
    })
}

fn py_import_item_name<'a>(module: &'a Module, node: Node<'a>) -> Option<&'a str> {
    match node.kind() {
        "dotted_name" | "identifier" => Some(module.text(node)),
        "aliased_import" => node
            .child_by_field_name("name")
            .map(|name| module.text(name)),
        _ => None,
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum PyDemand {
    Entry(usize),
    Module,
    Wildcard,
    ModuleSymbol(String),
    CheckInitializer(Option<String>),
    Symbol(String),
}

fn initializer(path: &Path) -> bool {
    path.file_name().is_some_and(|name| name == "__init__.py")
}

fn py_name<'a>(module: &'a Module, item: Node<'a>) -> Option<&'a str> {
    let name = py_import_item_name(module, item)?;
    Some(item.child_by_field_name("alias").map_or_else(
        || name.split('.').next().unwrap_or(name),
        |alias| module.text(alias),
    ))
}

fn py_direct_child_binding(module: &Module, name: &str, statements: &[Node<'_>]) -> bool {
    let [statement] = statements else {
        return false;
    };
    if statement.kind() != "import_from_statement"
        || statement.parent() != Some(module.tree.root_node())
    {
        return false;
    }
    let Some(prefix) = statement.child_by_field_name("module_name") else {
        return false;
    };
    module.text(prefix) == "."
        && children(*statement).any(|item| {
            item != prefix
                && py_name(module, item) == Some(name)
                && py_import_item_name(module, item) == Some(name)
        })
}

fn py_import_state(
    module: &Module,
    node: Node<'_>,
    sys: &BTreeSet<&str>,
    tables: &BTreeSet<&str>,
) -> bool {
    node.kind() == "identifier" && tables.contains(module.text(node))
        || node.kind() == "attribute"
            && node
                .child_by_field_name("attribute")
                .is_some_and(|attr| matches!(module.text(attr), "modules" | "path"))
            && node
                .child_by_field_name("object")
                .is_some_and(|object| sys.contains(module.text(object)))
}

fn checked_initializer<'a>(
    module: &'a Module,
    symbol: Option<&str>,
    importing_child: bool,
    limit: usize,
    deadline: Deadline,
) -> Result<BTreeMap<&'a str, Vec<Node<'a>>>, SourceError> {
    use super::super::sink_catalog::python_targets;

    let mut declarations: BTreeMap<&str, Vec<Node<'_>>> = BTreeMap::new();
    let mut imports = BTreeSet::from(["importlib"]);
    let mut sys = BTreeSet::from(["sys"]);
    let mut module_tables = BTreeSet::new();
    let mut loaders = BTreeSet::from(["__import__"]);
    let mut calls = Vec::new();
    let mut writes = Vec::new();
    let root = module.tree.root_node();
    let mut queue = vec![(0, root, true)];
    while let Some((depth, node, module_scope)) = queue.pop() {
        deadline.check()?;
        if depth > limit {
            return Err(Reason::DepthLimitExceeded.into());
        }
        let mut descend = true;
        let mut binds = module_scope;
        match node.kind() {
            "import_statement" | "import_from_statement" => {
                let from = node.child_by_field_name("module_name");
                for item in children(node).filter(|item| Some(*item) != from) {
                    if item.kind() == "wildcard_import" {
                        if node.parent() != Some(root)
                            || from.is_none_or(|from| from.kind() != "relative_import")
                        {
                            return Err(SourceError::at_node(WildcardOrCycleUnresolved, item));
                        }
                        continue;
                    }
                    let Some(name) = py_name(module, item) else {
                        continue;
                    };
                    if from.is_none() {
                        match py_import_item_name(module, item) {
                            Some("importlib") => {
                                imports.insert(name);
                            }
                            Some("sys") => {
                                sys.insert(name);
                            }
                            _ => {}
                        }
                    } else if from.is_some_and(|from| module.text(from) == "importlib")
                        && py_import_item_name(module, item) == Some("import_module")
                    {
                        loaders.insert(name);
                    }
                    if from.is_some_and(|from| module.text(from) == "sys")
                        && matches!(py_import_item_name(module, item), Some("modules" | "path"))
                    {
                        module_tables.insert(name);
                    }
                    if binds {
                        declarations.entry(name).or_default().push(node);
                    }
                }
            }
            "function_definition" | "class_definition" | "decorated_definition" => {
                let declaration = node.child_by_field_name("definition").unwrap_or(node);
                if binds && let Some(name) = declaration.child_by_field_name("name") {
                    declarations
                        .entry(module.text(name))
                        .or_default()
                        .push(node);
                }
                if declaration.kind() == "function_definition" {
                    let body = declaration.child_by_field_name("body");
                    queue.extend(
                        children(declaration)
                            .filter(|child| Some(*child) != body)
                            .map(|child| (depth + 1, child, false)),
                    );
                    if node != declaration {
                        queue.extend(
                            children(node)
                                .filter(|child| *child != declaration)
                                .map(|child| (depth + 1, child, false)),
                        );
                    }
                    descend = false;
                }
                // Class bodies execute, but their local names are not package globals.
                binds = false;
            }
            "call" => {
                if let Some(function) = node.child_by_field_name("function") {
                    calls.push((node, function));
                }
            }
            "assignment"
            | "augmented_assignment"
            | "delete_statement"
            | "named_expression"
            | "for_statement"
            | "as_pattern"
            | "except_clause"
            | "case_clause" => {
                if binds {
                    for target in python_targets(node) {
                        declarations
                            .entry(module.text(target))
                            .or_default()
                            .push(node);
                    }
                }
                if let Some(target) = node.child_by_field_name("left") {
                    writes.push(target);
                }
                if node.kind() == "delete_statement" {
                    writes.extend(children(node));
                }
            }
            _ => {}
        }
        if descend {
            queue.extend(children(node).map(|child| (depth + 1, child, binds)));
        }
    }
    for name in ["__path__", "__spec__", "__loader__"] {
        if declarations.contains_key(name) {
            return Err(SourceError::at_node(
                PythonImportStateMutation,
                declarations[name][0],
            ));
        }
    }
    if symbol.is_some_and(|name| {
        let binding = declarations.get(name);
        if importing_child {
            binding.is_some_and(|statements| {
                declarations.contains_key("__getattr__")
                    || !py_direct_child_binding(module, name, statements)
            })
        } else {
            binding.is_none() && declarations.contains_key("__getattr__")
        }
    }) {
        return Err(SourceError::at_node(
            ResolverConfigUnresolved,
            declarations
                .get("__getattr__")
                .or_else(|| symbol.and_then(|name| declarations.get(name)))
                .expect("ambiguous binding exists")[0],
        ));
    }

    let is_modules = |node| py_import_state(module, node, &sys, &module_tables);
    for target in writes {
        deadline.check()?;
        if is_modules(target) || target.child_by_field_name("value").is_some_and(is_modules) {
            return Err(SourceError::at_node(PythonImportStateMutation, target));
        }
    }
    for (call, function) in calls {
        deadline.check()?;
        let dynamic = loaders.contains(module.text(function))
            || function
                .child_by_field_name("object")
                .zip(function.child_by_field_name("attribute"))
                .is_some_and(|(object, attr)| {
                    imports.contains(module.text(object)) && module.text(attr) == "import_module"
                });
        if function
            .child_by_field_name("object")
            .is_some_and(is_modules)
        {
            return Err(SourceError::at_node(PythonImportStateMutation, call));
        }
        if dynamic {
            let literal = call
                .child_by_field_name("arguments")
                .and_then(|args| children(args).next())
                .and_then(|arg| {
                    if arg.kind() != "string" {
                        return None;
                    }
                    let text = module.text(arg);
                    let quote = text.chars().next().filter(|ch| matches!(ch, '\'' | '"'))?;
                    let text = text.strip_prefix(quote)?.strip_suffix(quote)?;
                    (!text.is_empty()
                        && text
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_'))
                    .then_some(text)
                });
            if symbol.is_none()
                || literal.is_none_or(|spec| {
                    symbol.is_some_and(|name| spec.split('.').any(|part| part == name))
                })
            {
                return Err(SourceError::at_node(DynamicLoaderArg, call));
            }
        }
    }
    Ok(declarations)
}

fn py_initializer_selection<'a>(
    module: &'a Module,
    symbol: &'a str,
    max_depth: usize,
    deadline: Deadline,
) -> Result<(BTreeSet<&'a str>, BTreeSet<usize>), SourceError> {
    let declarations = checked_initializer(module, Some(symbol), false, max_depth, deadline)?;
    let mut names = BTreeSet::from([symbol]);
    let mut definitions = BTreeSet::new();
    let mut todo = names.clone();
    while let Some(name) = todo.pop_first() {
        deadline.check()?;
        let Some(declarations) = declarations.get(name) else {
            continue;
        };
        let [statement] = declarations.as_slice() else {
            return Err(Reason::AmbiguousImport.into());
        };
        let mut owner = *statement;
        while let Some(parent) = owner.parent() {
            if parent == module.tree.root_node() {
                break;
            }
            owner = parent;
        }
        if owner != *statement && !matches!(owner.kind(), "expression_statement") {
            return Err(SourceError::at_node(ResolverConfigUnresolved, *statement));
        }
        definitions.insert(owner.id());
        if matches!(
            statement.kind(),
            "import_statement" | "import_from_statement"
        ) {
            continue;
        }
        let mut pending = vec![(0, owner)];
        while let Some((depth, node)) = pending.pop() {
            deadline.check()?;
            if depth > max_depth {
                return Err(Reason::DepthLimitExceeded.into());
            }
            if node.kind() == "identifier" {
                let name = module.text(node);
                if names.insert(name) {
                    todo.insert(name);
                }
            }
            pending.extend(children(node).map(|child| (depth + 1, child)));
        }
    }
    Ok((names, definitions))
}

#[derive(Clone, Copy)]
enum PyLocal {
    Function(NodeKey),
    Class(NodeKey),
    Instance(NodeKey),
    Parameter,
    Other,
}

fn py_scope(node: Node<'_>) -> Option<Node<'_>> {
    let mut child = node;
    while let Some(parent) = child.parent() {
        if parent.kind() == "module"
            || matches!(parent.kind(), "function_definition" | "class_definition")
                && parent.child_by_field_name("body") == Some(child)
        {
            return Some(parent);
        }
        child = parent;
    }
    None
}

pub(super) fn python_method_class(function: Node<'_>) -> Option<Node<'_>> {
    let suite = function.parent().and_then(|parent| {
        if parent.kind() == "decorated_definition" {
            parent.parent()
        } else {
            Some(parent)
        }
    })?;
    let class = suite.parent()?;
    (class.kind() == "class_definition" && class.child_by_field_name("body") == Some(suite))
        .then_some(class)
}

pub(super) fn python_receiver<'a>(module: &Module, function: Node<'a>) -> Option<Node<'a>> {
    python_method_class(function)?;
    if let Some(parent) = function
        .parent()
        .filter(|node| node.kind() == "decorated_definition")
        && children(parent)
            .filter(|node| node.kind() == "decorator")
            .any(|node| {
                let decorator = module.text(node).trim_start_matches('@').trim();
                decorator == "staticmethod" || decorator == "builtins.staticmethod"
            })
    {
        return None;
    }
    let parameter = children(function.child_by_field_name("parameters")?)
        .find(|node| node.kind() != "comment")?;
    let name = match parameter.kind() {
        "identifier" => parameter,
        "typed_parameter" => children(parameter).next()?,
        _ => return None,
    };
    (name.kind() == "identifier").then_some(name)
}

type PyBindings = BTreeMap<usize, BTreeMap<String, PyLocal>>;

fn py_name_resolution(bindings: &PyBindings, mut scope: Node<'_>, name: &str) -> Option<PyLocal> {
    loop {
        if let Some(binding) = bindings.get(&scope.id()).and_then(|names| names.get(name)) {
            return Some(*binding);
        }
        scope = py_scope(scope)?;
        // Class namespaces are not closure scopes for code in methods.
        while scope.kind() == "class_definition" {
            scope = py_scope(scope)?;
        }
    }
}

struct PyEntryIndex {
    bindings: PyBindings,
    calls: BTreeMap<usize, Vec<NodeKey>>,
    classes: BTreeMap<usize, Vec<NodeKey>>,
    functions: Vec<(NodeKey, usize, usize)>,
}

fn index_py_entry(
    module: &Module,
    limit: usize,
    deadline: Deadline,
) -> Result<PyEntryIndex, Reason> {
    use super::super::sink_catalog::python_targets;

    let root = module.tree.root_node();
    let mut bindings = PyBindings::new();
    let mut calls = BTreeMap::<usize, Vec<NodeKey>>::new();
    let mut classes = BTreeMap::<usize, Vec<NodeKey>>::new();
    let mut pending = vec![(0, root, root)];
    let mut functions = Vec::new();
    while let Some((depth, node, scope)) = pending.pop() {
        deadline.check()?;
        if depth > limit {
            return Err(Reason::DepthLimitExceeded);
        }
        let mut bind = |owner: Node<'_>, name: &str, value| {
            bindings
                .entry(owner.id())
                .or_default()
                .entry(name.to_owned())
                .and_modify(|existing| *existing = PyLocal::Other)
                .or_insert(value);
        };
        match node.kind() {
            "function_definition" | "class_definition" => {
                if let Some(name) = node.child_by_field_name("name") {
                    let class = node.kind() == "class_definition";
                    bind(
                        scope,
                        module.text(name),
                        if class {
                            PyLocal::Class(node.into())
                        } else {
                            PyLocal::Function(node.into())
                        },
                    );
                    if class {
                        classes.entry(scope.id()).or_default().push(node.into());
                    }
                }
                if node.kind() == "function_definition" {
                    functions.push((
                        node.into(),
                        node.start_position().row,
                        node.end_position().row,
                    ));
                    if let Some(params) = node.child_by_field_name("parameters") {
                        for param in children(params) {
                            deadline.check()?;
                            let target = param
                                .child_by_field_name("name")
                                .or_else(|| {
                                    (param.kind() == "typed_parameter")
                                        .then(|| children(param).next())
                                        .flatten()
                                })
                                .unwrap_or(param);
                            for name in python_targets(target) {
                                bind(node, module.text(name), PyLocal::Parameter);
                            }
                        }
                    }
                }
            }
            "import_statement" | "import_from_statement" => {
                let from = node.child_by_field_name("module_name");
                for item in children(node).filter(|item| Some(*item) != from) {
                    if let Some(name) = py_name(module, item) {
                        bind(scope, name, PyLocal::Other);
                    }
                }
            }
            "assignment"
            | "augmented_assignment"
            | "for_statement"
            | "for_in_clause"
            | "named_expression"
            | "as_pattern"
            | "except_clause"
            | "case_clause"
            | "delete_statement"
            | "global_statement"
            | "nonlocal_statement" => {
                if node.kind() == "assignment"
                    && let Some(target) = node.child_by_field_name("left")
                    && target.kind() == "identifier"
                    && node
                        .child_by_field_name("right")
                        .is_some_and(|value| value.kind() == "call")
                {
                    bind(scope, module.text(target), PyLocal::Instance(node.into()));
                } else {
                    for target in python_targets(node) {
                        bind(scope, module.text(target), PyLocal::Other);
                    }
                }
            }
            "call" => {
                if let Some(callee) = node.child_by_field_name("function") {
                    calls.entry(scope.id()).or_default().push(callee.into());
                }
            }
            _ => {}
        }
        let body = matches!(node.kind(), "function_definition" | "class_definition")
            .then(|| node.child_by_field_name("body"))
            .flatten();
        pending.extend(children(node).map(|child| {
            let owner = if Some(child) == body { node } else { scope };
            (depth + 1, child, owner)
        }));
    }
    Ok(PyEntryIndex {
        bindings,
        calls,
        classes,
        functions,
    })
}

fn entry_functions(
    module: &Module,
    line: usize,
    limit: usize,
    deadline: Deadline,
) -> Result<BTreeSet<usize>, Reason> {
    deadline.check()?;
    if module.py_entry_index.get().is_none() {
        let _ = module
            .py_entry_index
            .set(index_py_entry(module, limit, deadline)?);
    }
    let index = module.py_entry_index.get().ok_or(Reason::ParseError)?;
    let mut queue = vec![module.tree.root_node()];
    for &(function, first, last) in &index.functions {
        deadline.check()?;
        if first < line && last + 1 >= line {
            queue.push(module.node(function).ok_or(Reason::ParseError)?);
        }
    }
    let mut active = BTreeSet::new();
    let mut visited = BTreeSet::new();
    while let Some(owner) = queue.pop() {
        deadline.check()?;
        if !visited.insert(owner.id()) {
            continue;
        }
        if owner.kind() == "function_definition" {
            active.insert(owner.id());
        }
        for &class in index.classes.get(&owner.id()).into_iter().flatten() {
            deadline.check()?;
            queue.push(module.node(class).ok_or(Reason::ParseError)?);
        }
        for &callee in index.calls.get(&owner.id()).into_iter().flatten() {
            deadline.check()?;
            let scope = owner;
            let callee = module.node(callee).ok_or(Reason::ParseError)?;
            let binding = match callee.kind() {
                "identifier" if scope.kind() != "class_definition" => {
                    py_name_resolution(&index.bindings, scope, module.text(callee))
                }
                "attribute" => {
                    let Some((receiver, member)) = callee
                        .child_by_field_name("object")
                        .zip(callee.child_by_field_name("attribute"))
                    else {
                        continue;
                    };
                    if receiver.kind() != "identifier" {
                        continue;
                    }
                    let name = module.text(receiver);
                    let class = match py_name_resolution(&index.bindings, scope, name) {
                        Some(PyLocal::Class(class)) => module.node(class),
                        Some(PyLocal::Instance(assignment)) => {
                            let assignment = module.node(assignment).ok_or(Reason::ParseError)?;
                            let constructor = assignment
                                .child_by_field_name("right")
                                .and_then(|call| call.child_by_field_name("function"))
                                .filter(|node| node.kind() == "identifier");
                            py_scope(assignment)
                                .zip(constructor)
                                .and_then(|(owner, constructor)| {
                                    let body = owner.child_by_field_name("body").unwrap_or(owner);
                                    super::super::sink_catalog::python_dominates(
                                        assignment,
                                        body,
                                        callee.start_byte(),
                                    )
                                    .then(|| {
                                        py_name_resolution(
                                            &index.bindings,
                                            owner,
                                            module.text(constructor),
                                        )
                                    })
                                    .flatten()
                                })
                                .and_then(|binding| match binding {
                                    PyLocal::Class(class) => module.node(class),
                                    _ => None,
                                })
                        }
                        Some(PyLocal::Parameter) if scope.kind() == "function_definition" => {
                            python_receiver(module, scope)
                                .filter(|first| module.text(*first) == name)
                                .and_then(|_| python_method_class(scope))
                        }
                        _ => None,
                    };
                    class.and_then(|class| {
                        if let Some(method) = index
                            .bindings
                            .get(&class.id())
                            .and_then(|names| names.get(module.text(member)))
                        {
                            return Some(*method);
                        }
                        let mut bases = children(class.child_by_field_name("superclasses")?);
                        let (Some(base), None) = (bases.next(), bases.next()) else {
                            return None;
                        };
                        if base.kind() != "identifier" {
                            return None;
                        }
                        let PyLocal::Class(owner) = py_name_resolution(
                            &index.bindings,
                            py_scope(class)?,
                            module.text(base),
                        )?
                        else {
                            return None;
                        };
                        let owner = module.node(owner)?;
                        if owner.end_byte() >= class.start_byte()
                            || owner.child_by_field_name("superclasses").is_some()
                        {
                            return None;
                        }
                        index
                            .bindings
                            .get(&owner.id())
                            .and_then(|names| names.get(module.text(member)))
                            .copied()
                    })
                }
                _ => None,
            };
            if let Some(PyLocal::Function(function)) = binding {
                queue.push(module.node(function).ok_or(Reason::ParseError)?);
            }
        }
    }
    Ok(active)
}
fn py_entry_names<'a>(
    module: &'a Module,
    line: usize,
    active: &BTreeSet<usize>,
    deadline: Deadline,
) -> Result<(usize, BTreeSet<&'a str>), Reason> {
    use super::super::sink_catalog::python_targets;

    let mut names = BTreeSet::new();
    let mut assignments: BTreeMap<&str, Vec<Node<'_>>> = BTreeMap::new();
    let mut stack = vec![(module.tree.root_node(), false)];
    while let Some((node, in_function)) = stack.pop() {
        deadline.check()?;
        if node.kind() == "function_definition" && !active.contains(&node.id()) {
            continue;
        }
        if matches!(node.kind(), "import_statement" | "import_from_statement") {
            continue;
        }
        let in_function = in_function || node.kind() == "function_definition";
        if node.kind() == "identifier"
            && (in_function
                || node.start_position().row < line && node.end_position().row + 1 >= line)
        {
            names.insert(module.text(node));
        }
        if !in_function
            && matches!(node.kind(), "assignment" | "augmented_assignment")
            && let Some(value) = node.child_by_field_name("right")
        {
            for target in python_targets(node) {
                assignments
                    .entry(module.text(target))
                    .or_default()
                    .push(value);
            }
        }
        stack.extend(children(node).map(|child| (child, in_function)));
    }
    let mut wanted = names.clone();
    while let Some(name) = wanted.pop_first() {
        deadline.check()?;
        if let Some(values) = assignments.get(name) {
            let mut stack = values.clone();
            while let Some(part) = stack.pop() {
                deadline.check()?;
                if part.kind() == "identifier" {
                    let name = module.text(part);
                    if names.insert(name) {
                        wanted.insert(name);
                    }
                }
                stack.extend(children(part));
            }
        }
    }
    Ok((line, names))
}

fn references_py<'a>(
    module: &'a Module,
    max_depth: usize,
    deadline: Deadline,
    demand: &'a PyDemand,
    include_wildcards: bool,
) -> Result<BTreeMap<PyImportRef<'a>, usize>, SourceError> {
    let selection = match demand {
        PyDemand::CheckInitializer(symbol) => {
            checked_initializer(module, symbol.as_deref(), true, max_depth, deadline)?;
            None
        }
        PyDemand::Symbol(symbol) => Some(py_initializer_selection(
            module, symbol, max_depth, deadline,
        )?),
        _ => None,
    };
    let entry_line = match demand {
        PyDemand::Entry(line) => Some(*line),
        PyDemand::ModuleSymbol(symbol) => {
            let mut matches = children(module.tree.root_node()).filter(|node| {
                let definition = node.child_by_field_name("definition").unwrap_or(*node);
                definition.kind() == "function_definition"
                    && definition
                        .child_by_field_name("name")
                        .is_some_and(|name| module.text(name) == symbol)
            });
            match (matches.next(), matches.next()) {
                (Some(node), None) => Some(
                    node.child_by_field_name("definition")
                        .unwrap_or(node)
                        .start_position()
                        .row
                        + 1,
                ),
                _ => None,
            }
        }
        _ => None,
    };
    let functions = entry_line
        .map(|line| entry_functions(module, line, max_depth, deadline))
        .transpose()?;
    let entry_names = entry_line
        .zip(functions.as_ref())
        .map(|(line, functions)| py_entry_names(module, line, functions, deadline))
        .transpose()?;
    let mut result = BTreeMap::new();
    let mut remaining = MAX_PY_REFERENCE_BYTES;
    let mut add = |reference: PyImportRef<'a>, node: Node<'_>| -> Result<(), Reason> {
        let bytes = reference.module.len() + reference.member.map_or(0, |name| 1 + name.len());
        remaining = remaining
            .checked_sub(bytes)
            .ok_or(Reason::ImportReferenceLimitExceeded)?;
        result
            .entry(reference)
            .or_insert_with(|| node.start_position().row + 1);
        Ok(())
    };
    let root = module.tree.root_node();
    for statement in children(root).filter(|node| node.kind() == "import_from_statement") {
        deadline.check()?;
        if !children(statement).any(|child| child.kind() == "wildcard_import") {
            continue;
        }
        let from = statement
            .child_by_field_name("module_name")
            .filter(|from| from.kind() == "relative_import")
            .ok_or_else(|| SourceError::at_node(WildcardOrCycleUnresolved, statement))?;
        let spec = module.text(from);
        if spec.bytes().all(|byte| byte == b'.') || matches!(demand, PyDemand::Wildcard) {
            return Err(SourceError::at_node(WildcardOrCycleUnresolved, statement));
        }
        if include_wildcards {
            add(
                PyImportRef {
                    module: spec,
                    member: Some("*"),
                    bare_dots: false,
                    required: true,
                },
                statement,
            )?;
        }
    }
    if matches!(demand, PyDemand::CheckInitializer(_)) {
        return Ok(result);
    }
    let mut dynamic_import_aliases = BTreeSet::new();
    let mut importlib_aliases = BTreeSet::new();
    let mut qualified_dynamic_calls = BTreeMap::new();
    let mut direct_calls = BTreeMap::new();
    let mut sys_aliases = BTreeSet::from(["sys"]);
    let mut module_tables = BTreeSet::new();
    let mut import_state_targets = Vec::new();
    let mut cursor = module.tree.walk();
    let mut depth = 0;
    loop {
        deadline.check()?;
        if depth > max_depth {
            return Err(Reason::DepthLimitExceeded.into());
        }
        let node = cursor.node();
        let descend = !selection.as_ref().is_some_and(|(_, definitions)| {
            node.parent() == Some(module.tree.root_node()) && !definitions.contains(&node.id())
        }) && !(node.kind() == "function_definition"
            && functions
                .as_ref()
                .is_some_and(|active| !active.contains(&node.id())));
        let wanted = |child| {
            !selection.as_ref().is_some_and(|(names, _)| {
                py_name(module, child).is_none_or(|name| !names.contains(name))
            }) && !entry_names.as_ref().is_some_and(|(line, names)| {
                !(node.start_position().row < *line && node.end_position().row + 1 >= *line)
                    && py_name(module, child).is_none_or(|name| !names.contains(name))
            })
        };
        if descend {
            match node.kind() {
                "import_statement" => {
                    for child in children(node) {
                        deadline.check()?;
                        if wanted(child)
                            && let Some(name) = py_import_item_name(module, child)
                        {
                            if name == "importlib"
                                && let Some(alias) = py_name(module, child)
                            {
                                importlib_aliases.insert(alias);
                            }
                            if name == "sys"
                                && let Some(alias) = py_name(module, child)
                            {
                                sys_aliases.insert(alias);
                            }
                            add(
                                PyImportRef {
                                    module: name,
                                    member: None,
                                    bare_dots: false,
                                    required: false,
                                },
                                node,
                            )?;
                        }
                    }
                }
                "import_from_statement" => {
                    if let Some(mod_node) = node.child_by_field_name("module_name") {
                        let mod_text = module.text(mod_node);
                        let is_relative = mod_node.kind() == "relative_import";
                        let has_wildcard = children(node).any(|c| c.kind() == "wildcard_import");
                        if mod_text == "importlib" {
                            for child in children(node) {
                                if child != mod_node
                                    && py_import_item_name(module, child) == Some("import_module")
                                {
                                    let alias = child
                                        .child_by_field_name("alias")
                                        .map_or("import_module", |alias| module.text(alias));
                                    dynamic_import_aliases.insert(alias);
                                }
                            }
                        }
                        if mod_text == "sys" {
                            module_tables.extend(children(node).filter_map(|child| {
                                (child != mod_node
                                    && matches!(
                                        py_import_item_name(module, child),
                                        Some("path" | "modules")
                                    ))
                                .then(|| py_name(module, child))
                                .flatten()
                            }));
                        }
                        let bare_dots = is_relative && mod_text.bytes().all(|b| b == b'.');
                        if has_wildcard && node.parent() != Some(root) {
                            return Err(SourceError::at_node(WildcardOrCycleUnresolved, node));
                        }
                        if !has_wildcard {
                            for child in children(node).filter(|child| *child != mod_node) {
                                deadline.check()?;
                                if wanted(child)
                                    && let Some(member) = py_import_item_name(module, child)
                                {
                                    add(
                                        PyImportRef {
                                            module: mod_text,
                                            member: Some(member),
                                            bare_dots,
                                            required: bare_dots,
                                        },
                                        node,
                                    )?;
                                }
                            }
                        }
                    }
                }
                "call" => {
                    if let Some(function) = node.child_by_field_name("function") {
                        let fn_text = module.text(function);
                        if fn_text == "__import__" {
                            return Err(SourceError::at_node(DynamicLoaderArg, node));
                        }
                        if function.kind() == "attribute"
                            && function
                                .child_by_field_name("attribute")
                                .is_some_and(|attr| module.text(attr) == "import_module")
                            && let Some(object) = function.child_by_field_name("object")
                        {
                            qualified_dynamic_calls
                                .entry(module.text(object))
                                .or_insert(node);
                        }
                        if function.kind() == "identifier" {
                            direct_calls.entry(fn_text).or_insert(node);
                        }
                        import_state_targets.extend(function.child_by_field_name("object"));
                    }
                }
                "assignment" | "augmented_assignment" => {
                    import_state_targets.extend(node.child_by_field_name("left"));
                }
                "delete_statement" => import_state_targets.extend(children(node)),
                _ => {}
            }
        }

        if descend && cursor.goto_first_child() {
            depth += 1;
            continue;
        }
        while !cursor.goto_next_sibling() {
            deadline.check()?;
            if !cursor.goto_parent() {
                for target in import_state_targets {
                    deadline.check()?;
                    let is_import_state =
                        |node| py_import_state(module, node, &sys_aliases, &module_tables);
                    if is_import_state(target)
                        || target
                            .child_by_field_name("value")
                            .is_some_and(is_import_state)
                    {
                        return Err(SourceError::at_node(PythonImportStateMutation, target));
                    }
                }
                let loader = dynamic_import_aliases
                    .iter()
                    .filter_map(|name| direct_calls.get(name))
                    .chain(
                        importlib_aliases
                            .iter()
                            .filter_map(|name| qualified_dynamic_calls.get(name)),
                    )
                    .min_by_key(|node| node.start_byte());
                return match loader {
                    Some(node) => Err(SourceError::at_node(DynamicLoaderArg, *node)),
                    None => Ok(result),
                };
            }
            depth -= 1;
        }
    }
}

fn validate_python_exports(
    module: &Module,
    limit: usize,
    deadline: Deadline,
) -> Result<BTreeSet<String>, SourceError> {
    let declarations = checked_initializer(module, None, false, limit, deadline)?;
    if declarations.contains_key("__getattr__") {
        return Err(SourceError::at_node(
            WildcardOrCycleUnresolved,
            declarations["__getattr__"][0],
        ));
    }
    let root = module.tree.root_node();
    let mut pending = vec![(root, 0)];
    let mut explicit_exports = None;
    while let Some((node, depth)) = pending.pop() {
        deadline.check()?;
        if depth > limit {
            return Err(Reason::DepthLimitExceeded.into());
        }
        if node.kind() == "identifier" && module.text(node) == "__all__" {
            let literal = node
                .parent()
                .filter(|assignment| {
                    assignment.kind() == "assignment"
                        && assignment.child_by_field_name("left") == Some(node)
                        && assignment.parent().and_then(|statement| statement.parent())
                            == Some(root)
                })
                .and_then(|assignment| assignment.child_by_field_name("right"))
                .filter(|value| matches!(value.kind(), "list" | "tuple"));
            if explicit_exports.is_some()
                || literal.is_none_or(|value| {
                    !children(value).all(|name| {
                        let text = module.text(name);
                        name.kind() == "string"
                            && text
                                .get(1..text.len().saturating_sub(1))
                                .is_some_and(|name| declarations.contains_key(name))
                    })
                })
            {
                return Err(SourceError::at_node(WildcardOrCycleUnresolved, node));
            }
            explicit_exports = literal.map(|value| {
                children(value)
                    .filter_map(|node| {
                        let text = module.text(node);
                        text.get(1..text.len().checked_sub(1)?).map(str::to_owned)
                    })
                    .collect()
            });
        }
        if node.kind() == "call"
            && node.child_by_field_name("function").is_some_and(|callee| {
                let name = callee.child_by_field_name("attribute").unwrap_or(callee);
                matches!(
                    module.text(name),
                    "exec" | "eval" | "globals" | "locals" | "vars" | "setattr" | "delattr"
                )
            })
        {
            return Err(SourceError::at_node(WildcardOrCycleUnresolved, node));
        }
        pending.extend(children(node).map(|child| (child, depth + 1)));
    }
    Ok(explicit_exports.unwrap_or_else(|| {
        declarations
            .keys()
            .filter(|name| !name.starts_with('_'))
            .map(|name| (*name).to_owned())
            .collect()
    }))
}

fn load_python(
    root: &Path,
    slice: &mut Slice,
    line: usize,
    limits: AstSliceLimits,
    deadline: Deadline,
    cache: &mut ModuleCache,
) -> Result<(), SourceError> {
    use PyDemand::{CheckInitializer, Entry, Module as WholeModule, ModuleSymbol, Symbol};

    if limits.max_files_per_slice == 0 {
        return Err(Reason::FileLimitExceeded.into());
    }
    let initial = (slice.entry.clone(), Entry(line));
    let mut seen = BTreeSet::from([initial.clone()]);
    let mut discovered = BTreeSet::from([slice.entry.clone()]);
    let mut queue = BTreeSet::from([(0, initial)]);
    let mut reexports: BTreeMap<(PathBuf, String), BTreeSet<(PathBuf, String)>> = BTreeMap::new();
    let mut expanded_wildcards = BTreeSet::new();
    let mut dependencies: BTreeMap<PathBuf, BTreeSet<PathBuf>> = BTreeMap::new();
    let mut wildcard_edges = BTreeMap::new();

    while let Some((hop, (path, demand))) = queue.pop_first() {
        deadline.check()?;
        if !slice.files.contains_key(&path) {
            let module = cache.load(root, &path, limits, deadline)?;
            if module.language != Language::Python {
                return Err(Reason::IoError.into());
            }
            slice.files.insert(path.clone(), module);
        }
        let module = &slice.files[&path];
        if matches!(demand, PyDemand::Wildcard) {
            slice.python_wildcard_exports.insert(
                path.clone(),
                validate_python_exports(module, limits.max_ast_depth, deadline)
                    .map_err(|error| error.with_path(&path))?,
            );
        }
        let refs = references_py(
            module,
            limits.max_ast_depth,
            deadline,
            &demand,
            expanded_wildcards.insert(path.clone()),
        )
        .map_err(|error| error.with_path(&path))?;
        let mut enqueue = |target: PathBuf, demand: PyDemand| -> Result<(), Reason> {
            if seen.insert((target.clone(), demand.clone())) {
                if hop == limits.max_import_hops {
                    return Err(Reason::HopLimitExceeded);
                }
                discovered.insert(target.clone());
                if discovered.len() > limits.max_files_per_slice {
                    return Err(Reason::FileLimitExceeded);
                }
                queue.insert((hop + 1, (target, demand)));
            }
            Ok(())
        };
        for (reference, line) in refs {
            if reference.member == Some("*") {
                let target = resolve_py_module(
                    root,
                    &path,
                    reference.module,
                    deadline,
                    cache,
                    |init, child| enqueue(init, CheckInitializer(child)),
                )?
                .filter(|target| !initializer(target) && *target != path)
                .ok_or_else(|| {
                    SourceError::dynamic(WildcardOrCycleUnresolved, Some(line)).with_path(&path)
                })?;
                enqueue(target.clone(), PyDemand::Wildcard)?;
                wildcard_edges.insert((path.clone(), target.clone()), line);
                dependencies
                    .entry(path.clone())
                    .or_default()
                    .insert(target.clone());
                slice
                    .imports
                    .insert((path.clone(), reference.module.to_owned()), target);
                continue;
            }
            let Some(target) =
                resolve_py_ref(root, &path, reference, deadline, cache, |init, child| {
                    enqueue(init, CheckInitializer(child))
                })?
            else {
                continue;
            };
            let next = if initializer(&target.path) {
                match target.symbol {
                    Some(symbol) => Symbol(symbol),
                    None => CheckInitializer(None),
                }
            } else {
                target.symbol.map_or(WholeModule, ModuleSymbol)
            };
            dependencies
                .entry(path.clone())
                .or_default()
                .insert(target.path.clone());
            if let (Symbol(source), Symbol(destination)) = (&demand, &next) {
                let origin = (path.clone(), source.clone());
                let destination = (target.path.clone(), destination.clone());
                let mut pending = vec![&destination];
                let mut visited = BTreeSet::new();
                while let Some(node) = pending.pop() {
                    deadline.check()?;
                    if node == &origin {
                        return Err(SourceError::dynamic(WildcardOrCycleUnresolved, Some(line))
                            .with_path(&path));
                    }
                    if visited.insert(node)
                        && let Some(edges) = reexports.get(node)
                    {
                        pending.extend(edges);
                    }
                }
                reexports.entry(origin).or_default().insert(destination);
            }
            enqueue(target.path.clone(), next)?;
            slice
                .imports
                .insert((path.clone(), target.spec), target.path);
        }
    }
    if !wildcard_edges.is_empty() {
        reject_wildcard_cycles(&dependencies, &wildcard_edges, deadline)?;
    }
    Ok(())
}

fn reject_wildcard_cycles(
    dependencies: &BTreeMap<PathBuf, BTreeSet<PathBuf>>,
    wildcard_edges: &BTreeMap<(PathBuf, PathBuf), usize>,
    deadline: Deadline,
) -> Result<(), SourceError> {
    let mut reverse = BTreeMap::<&Path, Vec<&Path>>::new();
    for (source, targets) in dependencies {
        for target in targets {
            deadline.check()?;
            reverse.entry(target).or_default().push(source);
        }
    }
    let mut seen = BTreeSet::new();
    let mut order = Vec::new();
    let mut pending = Vec::new();
    for source in dependencies.keys() {
        pending.push((source.as_path(), false));
        while let Some((node, finished)) = pending.pop() {
            deadline.check()?;
            if finished {
                order.push(node);
            } else if seen.insert(node) {
                pending.push((node, true));
                if let Some(targets) = dependencies.get(node) {
                    pending.extend(targets.iter().map(|target| (target.as_path(), false)));
                }
            }
        }
    }
    let mut component = BTreeMap::new();
    let mut pending = Vec::new();
    for (id, source) in order.into_iter().rev().enumerate() {
        pending.push(source);
        while let Some(node) = pending.pop() {
            deadline.check()?;
            if let std::collections::btree_map::Entry::Vacant(entry) = component.entry(node) {
                entry.insert(id);
                pending.extend(reverse.get(node).into_iter().flatten().copied());
            }
        }
    }
    for ((source, target), &line) in wildcard_edges {
        deadline.check()?;
        if component.get(source.as_path()) == component.get(target.as_path()) {
            return Err(
                SourceError::dynamic(WildcardOrCycleUnresolved, Some(line)).with_path(source)
            );
        }
    }
    Ok(())
}

pub(super) fn load(
    root: &Path,
    entry: &Path,
    line: usize,
    limits: AstSliceLimits,
    deadline: Deadline,
    cache: &mut ModuleCache,
) -> Result<Slice, SourceError> {
    cache.check_root(root, deadline)?;
    let expected_lang = language_for(entry).ok_or(Reason::IoError)?;
    let entry = canonical(root, &relative(entry)?, deadline)?.ok_or(Reason::IoError)?;
    if language_for(&entry) != Some(expected_lang) {
        return Err(Reason::IoError.into());
    }
    let mut slice = Slice {
        language: expected_lang,
        entry: entry.clone(),
        files: BTreeMap::new(),
        imports: BTreeMap::new(),
        data_imports: BTreeSet::new(),
        opaque_metadata_import: false,
        opaque_constructors: BTreeMap::new(),
        python_wildcard_exports: BTreeMap::new(),
    };
    if limits.max_files_per_slice == 0 {
        return Err(Reason::FileLimitExceeded.into());
    }
    if expected_lang == Language::Python {
        load_python(root, &mut slice, line, limits, deadline, cache)?;
        cache.check_root(root, deadline)?;
        return Ok(slice);
    }
    let mut discovered = BTreeSet::from([entry.clone()]);
    let mut scheduled = BTreeSet::new();
    let mut queue = BTreeSet::from([(0, entry, JsDemand::All)]);
    let mut constructor_edges = BTreeMap::new();
    while let Some((hop, path, demand)) = queue.pop_first() {
        deadline.check()?;
        if hop > limits.max_import_hops {
            return Err(Reason::HopLimitExceeded.into());
        }
        let module = cache.load(root, &path, limits, deadline)?;
        if module.language != expected_lang {
            return Err(Reason::IoError.into());
        }
        let refs = cache
            .js_references(
                &path,
                &module,
                (hop == 0).then_some(line),
                &demand,
                limits.max_ast_depth,
                deadline,
            )
            .map_err(|error| error.with_path(&path))?;
        let dependencies =
            refs.forwarded
                .iter()
                .map(|(import, line)| (import, None, Some(*line)))
                .chain(refs.constructors.iter().map(|(import, sites)| {
                    (
                        import,
                        Some(sites),
                        sites
                            .first()
                            .and_then(|(start, end)| {
                                module
                                    .tree
                                    .root_node()
                                    .descendant_for_byte_range(*start, *end)
                            })
                            .map(|node| node.start_position().row + 1),
                    )
                }))
                .map(|(import, sites, line)| {
                    (
                        import.spec.clone(),
                        JsDemand::Constructor(import.name.clone()),
                        Some((import, sites)),
                        line,
                    )
                })
                .chain(refs.imports.iter().map(|(spec, (demand, line))| {
                    (spec.clone(), demand.clone(), None, Some(*line))
                }));
        for (spec, next, constructor, line) in dependencies {
            let resolver_error = |reason| {
                SourceError::classify(reason, ResolverConfigUnresolved, line).with_path(&path)
            };
            let constructor_error =
                || SourceError::dynamic(ConstructorUnresolved, line).with_path(&path);
            deadline.check()?;
            let resolution = if spec.starts_with(['/', '\\']) {
                return Err(Reason::PathOutsideRoot.into());
            } else if spec.starts_with('.') {
                match cache.resolve_js(root, &path, &spec, JsResolveKind::Relative, deadline) {
                    Err(Reason::IoError | Reason::AmbiguousImport) if constructor.is_some() => {
                        return Err(constructor_error());
                    }
                    result => result.map_err(resolver_error)?,
                }
            } else if spec.starts_with("node:") {
                None
            } else {
                let mapped = cache
                    .resolve_js(root, &path, &spec, JsResolveKind::Mapped, deadline)
                    .map_err(resolver_error)?;
                if mapped.is_some() {
                    mapped
                } else if constructor.is_some() {
                    cache
                        .resolve_js(root, &path, &spec, JsResolveKind::Constructor, deadline)
                        .map_err(resolver_error)?
                } else {
                    slice
                        .imports
                        .get(&(path.clone(), spec.clone()))
                        .cloned()
                        .map(JsImport::Code)
                }
            };
            if let Some((import, sites)) = constructor {
                if resolution.is_none() && import.is_builtin() {
                    continue;
                }
                let state = match &resolution {
                    Some(JsImport::Code(target)) if !import.member => {
                        JsConstructorResolution::Local(target.clone())
                    }
                    None if sites.is_some() && bare_package(&spec).is_some() => {
                        JsConstructorResolution::OpaqueExternal
                    }
                    _ => JsConstructorResolution::Unresolved,
                };
                match state {
                    JsConstructorResolution::OpaqueExternal => {
                        slice
                            .opaque_constructors
                            .entry(path.clone())
                            .or_default()
                            .extend(sites.into_iter().flatten().copied());
                        continue;
                    }
                    JsConstructorResolution::Unresolved => {
                        return Err(constructor_error());
                    }
                    JsConstructorResolution::Local(target) => {
                        if sites.is_none()
                            && let (
                                JsDemand::Constructor(origin),
                                JsDemand::Constructor(destination),
                            ) = (&demand, &next)
                        {
                            constructor_edges.insert(
                                (path.clone(), origin.clone()),
                                ((target, destination.clone()), line),
                            );
                        }
                    }
                }
            }
            let target = match resolution {
                Some(JsImport::Code(target)) => target,
                Some(JsImport::Data) => {
                    slice.data_imports.insert((path.clone(), spec));
                    continue;
                }
                Some(JsImport::OpaqueMetadata) => {
                    slice.opaque_metadata_import = true;
                    continue;
                }
                None => continue,
            };
            if (constructor.is_some() || !scheduled.contains(&(target.clone(), JsDemand::All)))
                && scheduled.insert((target.clone(), next.clone()))
            {
                discovered.insert(target.clone());
                if hop == limits.max_import_hops {
                    return Err(Reason::HopLimitExceeded.into());
                }
                if discovered.len() > limits.max_files_per_slice {
                    return Err(Reason::FileLimitExceeded.into());
                }
                queue.insert((hop + 1, target.clone(), next));
            }
            slice.imports.insert((path.clone(), spec), target);
        }
        slice.files.insert(path, module);
    }
    for origin in constructor_edges.keys() {
        let mut seen = BTreeSet::new();
        let mut cursor = origin;
        while let Some((target, line)) = constructor_edges.get(cursor) {
            deadline.check()?;
            if !seen.insert(cursor) {
                return Err(
                    SourceError::dynamic(WildcardOrCycleUnresolved, *line).with_path(&cursor.0)
                );
            }
            if seen.len() > limits.max_import_hops {
                return Err(Reason::HopLimitExceeded.into());
            }
            cursor = target;
        }
    }
    cache.check_root(root, deadline)?;
    Ok(slice)
}

#[cfg(test)]
mod tests {
    use super::super::{Family, cancel_after, flow};
    use super::*;
    use std::{
        cell::Cell,
        time::{Duration, Instant},
    };

    fn deadline() -> Deadline {
        let end = Instant::now() + Duration::from_secs(10);
        Deadline {
            slice: end,
            scan: end,
        }
    }

    #[test]
    fn cached_directory_names_preserve_case_and_unicode_lookup_candidates() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().canonicalize().unwrap();
        let mut cache = ModuleCache::new(1024);
        std::fs::write(root.join("Config.TS"), "export {};").unwrap();
        assert!(
            cache
                .may_exist(&root, Path::new(""), OsStr::new("config.ts"), deadline())
                .unwrap()
        );
        assert!(
            cache
                .may_exist(&root, Path::new(""), OsStr::new("configé.ts"), deadline())
                .unwrap()
        );
    }

    #[test]
    fn a_timed_out_shared_module_can_be_loaded_without_a_duplicate_charge() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path().canonicalize().unwrap();
        let path = Path::new("shared.js");
        let input = "0;\n".repeat(8192);
        std::fs::write(root.join(path), &input).unwrap();
        let limits = AstSliceLimits::default();
        let mut cache = ModuleCache::new(input.len());
        cache.check_root(&root, deadline()).unwrap();
        assert!(matches!(
            cancel_after(3, Reason::SliceTimeout, || {
                cache.load(&root, path, limits, deadline())
            }),
            Err(Reason::SliceTimeout)
        ));
        assert_eq!(cache.remaining, input.len());
        assert!(cache.modules.is_empty());
        let module = cache.load(&root, path, limits, deadline()).unwrap();
        assert_eq!(cache.remaining, 0);
        assert!(Rc::ptr_eq(
            &module,
            &cache.load(&root, path, limits, deadline()).unwrap()
        ));
    }

    #[test]
    fn parse_progress_cancels_after_input_has_started() {
        for reason in [Reason::SliceTimeout, Reason::ScanBudgetExhausted] {
            let inputs = Cell::new(0);
            let progress = Cell::new(0);
            let result = parse(
                Path::new("input.js"),
                "0;\n".repeat(10_000),
                || {
                    inputs.set(inputs.get() + 1);
                    Ok(())
                },
                || {
                    progress.set(progress.get() + 1);
                    Err(reason)
                },
            );
            assert!(matches!(result, Err(observed) if observed == reason));
            assert_eq!(progress.get(), 1);
            assert!(inputs.get() > 0);
        }
        let result = parse(
            Path::new("input.js"),
            "0;".into(),
            || Err(Reason::SliceTimeout),
            || Ok(()),
        );
        assert!(matches!(result, Err(Reason::SliceTimeout)));
    }

    #[test]
    fn cooperative_read_import_and_classification_cancellation() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path().canonicalize().unwrap();
        let source = root.join("input.js");
        let reader = crate::remediation::CanonicalReadRoot::open(&root).unwrap();
        std::fs::write(&source, " ".repeat(32768)).unwrap();
        let limits = AstSliceLimits::default();
        let mut remaining = limits.max_total_bytes_per_scan;
        assert_eq!(
            cancel_after(2, Reason::SliceTimeout, || read(
                &reader,
                &source,
                limits,
                deadline(),
                &mut remaining
            )),
            Err(Reason::SliceTimeout)
        );
        assert_eq!(remaining, limits.max_total_bytes_per_scan - 8192);

        std::fs::write(root.join("helper.ts"), "export const x = 1;").unwrap();
        assert_eq!(
            cancel_after(2, Reason::SliceTimeout, || resolve_js(
                &root,
                Path::new("input.js"),
                "./helper.js",
                deadline()
            )),
            Err(Reason::SliceTimeout)
        );

        std::fs::write(&source, "0;\n".repeat(100)).unwrap();
        let slice = load(
            &root,
            Path::new("input.js"),
            1,
            limits,
            deadline(),
            &mut ModuleCache::new(limits.max_total_bytes_per_scan),
        )
        .unwrap();
        assert_eq!(
            cancel_after(6, Reason::ScanBudgetExhausted, || flow::classify(
                &slice,
                Family::Command,
                100,
                4,
                deadline()
            )),
            Err(Reason::ScanBudgetExhausted)
        );
    }
}
