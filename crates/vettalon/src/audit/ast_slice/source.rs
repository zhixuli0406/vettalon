use std::collections::{BTreeMap, BTreeSet};
use std::io::{ErrorKind, Read};
use std::ops::ControlFlow;
use std::path::{Component, Path, PathBuf};
use std::rc::Rc;

use tree_sitter::{Node, Parser, Tree};

use super::{AstSliceLimits, Deadline, IncompleteReason as Reason};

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
}

impl Module {
    pub fn text(&self, node: Node<'_>) -> &str {
        &self.text[node.byte_range()]
    }
}

pub(super) struct Slice {
    pub language: Language,
    pub entry: PathBuf,
    pub files: BTreeMap<PathBuf, Rc<Module>>,
    pub imports: BTreeMap<(PathBuf, String), PathBuf>,
    pub data_imports: BTreeSet<(PathBuf, String)>,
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
    (0..node.named_child_count())
        .filter_map(move |i| node.named_child(i as u32))
        .filter(|child| child.kind() != "comment")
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

fn canonical(root: &Path, relative: &Path, deadline: Deadline) -> Result<Option<PathBuf>, Reason> {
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
    if metadata.is_dir() {
        return Ok(None);
    }
    if !metadata.is_file() || relative.to_str().is_none() {
        return Err(Reason::IoError);
    }
    Ok(Some(relative.to_owned()))
}

#[derive(Debug, PartialEq, Eq)]
enum JsImport {
    Code(PathBuf),
    Data,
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
    )?;
    if base.extension().and_then(|ext| ext.to_str()) == Some("json") {
        let path = canonical(root, &base, deadline)?.ok_or(Reason::IoError)?;
        return (path.extension().and_then(|ext| ext.to_str()) == Some("json"))
            .then_some(JsImport::Data)
            .ok_or(Reason::IoError);
    }
    if language_for(&base) == Some(Language::JsTs)
        && let Some(path) = canonical(root, &base, deadline)?
    {
        if language_for(&path) != Some(Language::JsTs) {
            return Err(Reason::IoError);
        }
        return Ok(JsImport::Code(path));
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
        0 => Err(Reason::IoError),
        1 => Ok(JsImport::Code(found.pop_first().expect("one candidate"))),
        _ => Err(Reason::AmbiguousImport),
    }
}

struct JsPaths {
    base: PathBuf,
    mappings: serde_json::Map<String, serde_json::Value>,
}

fn js_paths(root: &Path, importer: &Path, deadline: Deadline) -> Result<Option<JsPaths>, Reason> {
    let Some(mut config) = importer
        .parent()
        .into_iter()
        .flat_map(Path::ancestors)
        .map(|directory| directory.join("tsconfig.json"))
        .find_map(|candidate| canonical(root, &candidate, deadline).transpose())
        .transpose()?
    else {
        return Ok(None);
    };
    for _ in 0..6 {
        deadline.check()?;
        let file = crate::remediation::open_canonical_regular(&root.join(&config))
            .map_err(|_| Reason::IoError)?;
        if file.metadata().map_err(|_| Reason::IoError)?.len() > 64 * 1024 {
            return Ok(None);
        }
        let Some(document): Option<serde_json::Value> =
            serde_json::from_reader(file.take(64 * 1024)).ok()
        else {
            return Ok(None);
        };
        let dir = config.parent().unwrap_or_else(|| Path::new(""));
        if let Some(mappings) = document
            .get("compilerOptions")
            .and_then(|options| options.get("paths"))
            .and_then(serde_json::Value::as_object)
        {
            let options = &document["compilerOptions"];
            let base = relative(
                &dir.join(
                    options
                        .get("baseUrl")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("."),
                ),
            )?;
            return Ok(Some(JsPaths {
                base,
                mappings: mappings.clone(),
            }));
        }
        let Some(parent) = document.get("extends").and_then(serde_json::Value::as_str) else {
            return Ok(None);
        };
        if !parent.starts_with(['.']) {
            return Ok(None);
        }
        let Ok(mut path) = relative(&dir.join(parent)) else {
            return Ok(None);
        };
        if path.extension().is_none() {
            path.set_extension("json");
        }
        let Some(next) = canonical(root, &path, deadline)? else {
            return Ok(None);
        };
        config = next;
    }
    Ok(None)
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
) -> Result<(Option<PathBuf>, Option<PathBuf>), Reason> {
    let module = canonical(root, &base.join(format!("{name}.py")), deadline)?;
    let package = canonical(root, &base.join(name).join("__init__.py"), deadline)?;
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
            let (_, package) = py_candidates(root, parent_dir, name, deadline)?;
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
        let (module, package) = py_candidates(root, &base, segment, deadline)?;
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
        if let Some(path) = resolve_py_module(root, importer, &spec, deadline, |init, child| {
            checks.insert((init, child));
            Ok(())
        })? {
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
    if let Some(path) = resolve_py_module(root, importer, prefix, deadline, &mut visit_package)? {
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
    modules: BTreeMap<PathBuf, Result<Rc<Module>, Reason>>,
}

impl ModuleCache {
    pub(super) fn new(remaining: usize) -> Self {
        Self {
            remaining,
            modules: BTreeMap::new(),
        }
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
        let loaded = read(&root.join(path), limits, deadline, &mut remaining)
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
    path: &Path,
    limits: AstSliceLimits,
    deadline: Deadline,
    remaining: &mut usize,
) -> Result<String, Reason> {
    deadline.check()?;
    let file = crate::remediation::open_canonical_regular(path).map_err(|_| Reason::IoError)?;
    let len = file.metadata().map_err(|_| Reason::IoError)?.len();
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
    result: &mut BTreeMap<String, JsDemand>,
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
            entry.insert(demand);
        }
        std::collections::btree_map::Entry::Occupied(mut entry) => entry.get_mut().merge(demand),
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
}

impl JsConstructorImport<'_> {
    fn is_builtin(self) -> bool {
        matches!(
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
    Import(JsConstructorImport<'a>),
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
            Ok(JsConstructorExport::Import(JsConstructorImport {
                spec,
                name,
            }))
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
    writes: Vec<Node<'a>>,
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
                            if name.kind() == "identifier" && value.kind() == "identifier" =>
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
                        _ => None,
                    });
                    let binding = match source.zip(exported) {
                        Some((spec, name)) => JsBinding::Import(JsConstructorImport { spec, name }),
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
                        .or_else(|| node.child_by_field_name("argument")),
                );
            }
            "for_in_statement" => {
                if let Some(left) = node.child_by_field_name("left") {
                    match node.child_by_field_name("kind").map(|kind| kind.kind()) {
                        Some("var") => {
                            self.declaration(module, node, left, JsBinding::Dynamic, true)
                        }
                        Some(_) => self.bind(module, node, left, JsBinding::Dynamic),
                        None => self.writes.push(left),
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
        for write in std::mem::take(&mut self.writes) {
            deadline.check()?;
            for target in js_pattern_names(write) {
                let name = module.text(target);
                if let Some(key) = self.binding_key(target, name) {
                    self.bindings.insert(key, JsBinding::Dynamic);
                } else {
                    self.written_globals.insert(name);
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
        loop {
            deadline.check()?;
            target = unwrap_js(target);
            if !seen.insert(target.id()) {
                return Err(Reason::DynamicImportUnresolved);
            }
            let name = module.text(target);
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
                Some(JsBinding::Alias(value)) => target = value,
                Some(JsBinding::Class(class)) => {
                    if let Some(methods) = self.methods.remove(&class.id()) {
                        roots.extend(methods);
                    }
                    let Some(base) = js_class_base(class) else {
                        return Ok(None);
                    };
                    target = base;
                    allow_global = true;
                }
                Some(JsBinding::Import(import)) => return Ok(Some(import)),
                None if allow_global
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

struct JsReferences<'a> {
    imports: BTreeMap<String, JsDemand>,
    constructors: BTreeSet<JsConstructorImport<'a>>,
    forwarded: Option<JsConstructorImport<'a>>,
}

fn references_js<'a>(
    module: &'a Module,
    line: Option<usize>,
    demand: &'a JsDemand,
    max_depth: usize,
    deadline: Deadline,
) -> Result<JsReferences<'a>, Reason> {
    let mut result = BTreeMap::new();
    let mut constructor_imports = BTreeSet::new();
    let mut defer = line.is_some() || matches!(demand, JsDemand::Named(_));
    let mut uses = BTreeSet::new();
    let mut imports = Vec::new();
    let mut names: BTreeMap<&str, Vec<Node<'_>>> = BTreeMap::new();
    let mut constructors = JsConstructors::default();
    let mut roots = vec![module.tree.root_node()];
    {
        let mut pending = vec![(module.tree.root_node(), 0)];
        while let Some((node, depth)) = pending.pop() {
            deadline.check()?;
            if depth > max_depth {
                return Err(Reason::DepthLimitExceeded);
            }
            pending.extend(children(node).map(|child| (child, depth + 1)));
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
        match js_constructor_export(module, name, deadline)? {
            JsConstructorExport::Local(target) => {
                constructors.resolve(module, target, false, &mut roots, deadline)?
            }
            JsConstructorExport::Import(import) => Some(import),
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
                return Err(Reason::DepthLimitExceeded);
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
            if matches!(node.kind(), "identifier" | "shorthand_property_identifier") {
                uses.insert(module.text(node));
            }
            if node.kind() == "new_expression" {
                let target = node
                    .child_by_field_name("constructor")
                    .map(unwrap_js)
                    .filter(|target| target.kind() == "identifier")
                    .ok_or(Reason::DynamicImportUnresolved)?;
                if let Some(import) =
                    constructors.resolve(module, target, true, &mut roots, deadline)?
                {
                    constructor_imports.insert(import);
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
                    .ok_or(Reason::DynamicImportUnresolved)?;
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
                            .ok_or(Reason::DynamicImportUnresolved)?;
                        let mut values = children(args);
                        let first = values.next().ok_or(Reason::DynamicImportUnresolved)?;
                        if values.next().is_some() {
                            return Err(Reason::DynamicImportUnresolved);
                        }
                        Some(first)
                    } else {
                        None
                    }
                }
                _ => None,
            };
            if let Some(source) = source {
                js_reference(&mut result, module, source, JsDemand::All)?;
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
        )?;
    }
    Ok(JsReferences {
        imports: result,
        constructors: constructor_imports,
        forwarded,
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

fn checked_initializer<'a>(
    module: &'a Module,
    symbol: Option<&str>,
    importing_child: bool,
    limit: usize,
    deadline: Deadline,
) -> Result<BTreeMap<&'a str, Vec<Node<'a>>>, Reason> {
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
            return Err(Reason::DepthLimitExceeded);
        }
        let mut descend = true;
        let mut binds = module_scope;
        match node.kind() {
            "import_statement" | "import_from_statement" => {
                let from = node.child_by_field_name("module_name");
                for item in children(node).filter(|item| Some(*item) != from) {
                    if item.kind() == "wildcard_import" {
                        return Err(Reason::DynamicImportUnresolved);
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
            return Err(Reason::DynamicImportUnresolved);
        }
    }
    if importing_child && symbol.is_some_and(|name| declarations.contains_key(name))
        || !importing_child
            && symbol.is_some_and(|name| !declarations.contains_key(name))
            && declarations.contains_key("__getattr__")
    {
        return Err(Reason::DynamicImportUnresolved);
    }

    let is_modules = |node: Node<'_>| {
        node.kind() == "identifier" && module_tables.contains(module.text(node))
            || node.kind() == "attribute"
                && node
                    .child_by_field_name("attribute")
                    .is_some_and(|attr| matches!(module.text(attr), "modules" | "path"))
                && node
                    .child_by_field_name("object")
                    .is_some_and(|object| sys.contains(module.text(object)))
    };
    for target in writes {
        deadline.check()?;
        if is_modules(target) || target.child_by_field_name("value").is_some_and(is_modules) {
            return Err(Reason::DynamicImportUnresolved);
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
            return Err(Reason::DynamicImportUnresolved);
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
                return Err(Reason::DynamicImportUnresolved);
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
) -> Result<(BTreeSet<&'a str>, BTreeSet<usize>), Reason> {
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
            return Err(Reason::AmbiguousImport);
        };
        let mut owner = *statement;
        while let Some(parent) = owner.parent() {
            if parent == module.tree.root_node() {
                break;
            }
            owner = parent;
        }
        if owner != *statement && !matches!(owner.kind(), "expression_statement") {
            return Err(Reason::DynamicImportUnresolved);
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
                return Err(Reason::DepthLimitExceeded);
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
enum PyLocal<'a> {
    Function(Node<'a>),
    Class(Node<'a>),
    Instance(Node<'a>),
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

fn py_name_resolution<'a>(
    bindings: &BTreeMap<(usize, &str), PyLocal<'a>>,
    mut scope: Node<'a>,
    name: &str,
) -> Option<PyLocal<'a>> {
    loop {
        if let Some(binding) = bindings.get(&(scope.id(), name)) {
            return Some(*binding);
        }
        scope = py_scope(scope)?;
        // Class namespaces are not closure scopes for code in methods.
        while scope.kind() == "class_definition" {
            scope = py_scope(scope)?;
        }
    }
}

fn entry_functions<'a>(
    module: &'a Module,
    line: usize,
    limit: usize,
    deadline: Deadline,
) -> Result<BTreeSet<usize>, Reason> {
    use super::super::sink_catalog::python_targets;

    let root = module.tree.root_node();
    let mut bindings = BTreeMap::new();
    let mut calls = BTreeMap::<usize, Vec<(Node<'_>, Node<'_>)>>::new();
    let mut classes = BTreeMap::<usize, Vec<Node<'_>>>::new();
    let mut pending = vec![(0, root)];
    let mut active = BTreeSet::new();
    let mut queue = vec![root];
    while let Some((depth, node)) = pending.pop() {
        deadline.check()?;
        if depth > limit {
            return Err(Reason::DepthLimitExceeded);
        }
        let Some(scope) = py_scope(node).or_else(|| (node == root).then_some(root)) else {
            continue;
        };
        let mut bind = |owner: Node<'a>, name: &'a str, value| {
            bindings
                .entry((owner.id(), name))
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
                            PyLocal::Class(node)
                        } else {
                            PyLocal::Function(node)
                        },
                    );
                    if class {
                        classes.entry(scope.id()).or_default().push(node);
                    }
                }
                if node.kind() == "function_definition" {
                    if node.start_position().row < line && node.end_position().row + 1 >= line {
                        queue.push(node);
                    }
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
                    bind(scope, module.text(target), PyLocal::Instance(node));
                } else {
                    for target in python_targets(node) {
                        bind(scope, module.text(target), PyLocal::Other);
                    }
                }
            }
            "call" => {
                if let Some(callee) = node.child_by_field_name("function") {
                    calls.entry(scope.id()).or_default().push((scope, callee));
                }
            }
            _ => {}
        }
        pending.extend(children(node).map(|child| (depth + 1, child)));
    }
    let mut visited = BTreeSet::new();
    while let Some(owner) = queue.pop() {
        deadline.check()?;
        if !visited.insert(owner.id()) {
            continue;
        }
        if owner.kind() == "function_definition" {
            active.insert(owner.id());
        }
        queue.extend(classes.get(&owner.id()).into_iter().flatten().copied());
        for &(scope, callee) in calls.get(&owner.id()).into_iter().flatten() {
            deadline.check()?;
            let binding = match callee.kind() {
                "identifier" if scope.kind() != "class_definition" => {
                    py_name_resolution(&bindings, scope, module.text(callee))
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
                    let class = match py_name_resolution(&bindings, scope, name) {
                        Some(PyLocal::Class(class)) => Some(class),
                        Some(PyLocal::Instance(assignment)) => {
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
                                            &bindings,
                                            owner,
                                            module.text(constructor),
                                        )
                                    })
                                    .flatten()
                                })
                                .and_then(|binding| match binding {
                                    PyLocal::Class(class) => Some(class),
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
                        if let Some(method) = bindings.get(&(class.id(), module.text(member))) {
                            return Some(*method);
                        }
                        let mut bases = children(class.child_by_field_name("superclasses")?);
                        let (Some(base), None) = (bases.next(), bases.next()) else {
                            return None;
                        };
                        if base.kind() != "identifier" {
                            return None;
                        }
                        let PyLocal::Class(owner) =
                            py_name_resolution(&bindings, py_scope(class)?, module.text(base))?
                        else {
                            return None;
                        };
                        if owner.end_byte() >= class.start_byte()
                            || owner.child_by_field_name("superclasses").is_some()
                        {
                            return None;
                        }
                        bindings.get(&(owner.id(), module.text(member))).copied()
                    })
                }
                _ => None,
            };
            if let Some(PyLocal::Function(function)) = binding {
                queue.push(function);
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
) -> Result<BTreeSet<PyImportRef<'a>>, Reason> {
    let selection = match demand {
        PyDemand::CheckInitializer(symbol) => {
            checked_initializer(module, symbol.as_deref(), true, max_depth, deadline)?;
            return Ok(BTreeSet::new());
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
    let mut result = BTreeSet::new();
    let mut remaining = MAX_PY_REFERENCE_BYTES;
    let mut add = |reference: PyImportRef<'a>| {
        let bytes = reference.module.len() + reference.member.map_or(0, |name| 1 + name.len());
        remaining = remaining
            .checked_sub(bytes)
            .ok_or(Reason::ImportReferenceLimitExceeded)?;
        result.insert(reference);
        Ok(())
    };
    let mut dynamic_import_aliases = BTreeSet::new();
    let mut importlib_aliases = BTreeSet::new();
    let mut qualified_dynamic_calls = BTreeSet::new();
    let mut direct_calls = BTreeSet::new();
    let mut cursor = module.tree.walk();
    let mut depth = 0;
    loop {
        deadline.check()?;
        if depth > max_depth {
            return Err(Reason::DepthLimitExceeded);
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
                            add(PyImportRef {
                                module: name,
                                member: None,
                                bare_dots: false,
                                required: false,
                            })?;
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
                        let bare_dots = is_relative && mod_text.bytes().all(|b| b == b'.');
                        if has_wildcard {
                            return Err(Reason::DynamicImportUnresolved);
                        }
                        if !has_wildcard {
                            for child in children(node).filter(|child| *child != mod_node) {
                                deadline.check()?;
                                if wanted(child)
                                    && let Some(member) = py_import_item_name(module, child)
                                {
                                    add(PyImportRef {
                                        module: mod_text,
                                        member: Some(member),
                                        bare_dots,
                                        required: bare_dots,
                                    })?;
                                }
                            }
                        }
                    }
                }
                "call" => {
                    if let Some(function) = node.child_by_field_name("function") {
                        let fn_text = module.text(function);
                        if fn_text == "__import__" {
                            return Err(Reason::DynamicImportUnresolved);
                        }
                        if function.kind() == "attribute"
                            && function
                                .child_by_field_name("attribute")
                                .is_some_and(|attr| module.text(attr) == "import_module")
                            && let Some(object) = function.child_by_field_name("object")
                        {
                            qualified_dynamic_calls.insert(module.text(object));
                        }
                        if function.kind() == "identifier" {
                            direct_calls.insert(fn_text);
                        }
                    }
                }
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
                return if dynamic_import_aliases.is_disjoint(&direct_calls)
                    && importlib_aliases.is_disjoint(&qualified_dynamic_calls)
                {
                    Ok(result)
                } else {
                    Err(Reason::DynamicImportUnresolved)
                };
            }
            depth -= 1;
        }
    }
}

fn load_python(
    root: &Path,
    slice: &mut Slice,
    line: usize,
    limits: AstSliceLimits,
    deadline: Deadline,
    cache: &mut ModuleCache,
) -> Result<(), Reason> {
    use PyDemand::{CheckInitializer, Entry, Module as WholeModule, ModuleSymbol, Symbol};

    if limits.max_files_per_slice == 0 {
        return Err(Reason::FileLimitExceeded);
    }
    let initial = (slice.entry.clone(), Entry(line));
    let mut seen = BTreeSet::from([initial.clone()]);
    let mut discovered = BTreeSet::from([slice.entry.clone()]);
    let mut queue = BTreeSet::from([(0, initial)]);
    let mut reexports: BTreeMap<(PathBuf, String), BTreeSet<(PathBuf, String)>> = BTreeMap::new();

    while let Some((hop, (path, demand))) = queue.pop_first() {
        deadline.check()?;
        if !slice.files.contains_key(&path) {
            let module = cache.load(root, &path, limits, deadline)?;
            if module.language != Language::Python {
                return Err(Reason::IoError);
            }
            slice.files.insert(path.clone(), module);
        }
        let refs = references_py(&slice.files[&path], limits.max_ast_depth, deadline, &demand)?;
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
        for reference in refs {
            let Some(target) = resolve_py_ref(root, &path, reference, deadline, |init, child| {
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
            if let (Symbol(source), Symbol(destination)) = (&demand, &next) {
                let origin = (path.clone(), source.clone());
                let destination = (target.path.clone(), destination.clone());
                let mut pending = vec![&destination];
                let mut visited = BTreeSet::new();
                while let Some(node) = pending.pop() {
                    deadline.check()?;
                    if node == &origin {
                        return Err(Reason::DynamicImportUnresolved);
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
    Ok(())
}

pub(super) fn load(
    root: &Path,
    entry: &Path,
    line: usize,
    limits: AstSliceLimits,
    deadline: Deadline,
    cache: &mut ModuleCache,
) -> Result<Slice, Reason> {
    let expected_lang = language_for(entry).ok_or(Reason::IoError)?;
    let entry = canonical(root, &relative(entry)?, deadline)?.ok_or(Reason::IoError)?;
    if language_for(&entry) != Some(expected_lang) {
        return Err(Reason::IoError);
    }
    let mut slice = Slice {
        language: expected_lang,
        entry: entry.clone(),
        files: BTreeMap::new(),
        imports: BTreeMap::new(),
        data_imports: BTreeSet::new(),
    };
    if limits.max_files_per_slice == 0 {
        return Err(Reason::FileLimitExceeded);
    }
    if expected_lang == Language::Python {
        load_python(root, &mut slice, line, limits, deadline, cache)?;
        return Ok(slice);
    }
    let mut discovered = BTreeSet::from([entry.clone()]);
    let mut scheduled = BTreeSet::new();
    let mut queue = BTreeSet::from([(0, entry, JsDemand::All)]);
    let mut constructor_edges = BTreeMap::new();
    while let Some((hop, path, demand)) = queue.pop_first() {
        deadline.check()?;
        if hop > limits.max_import_hops {
            return Err(Reason::HopLimitExceeded);
        }
        let module = cache.load(root, &path, limits, deadline)?;
        if module.language != expected_lang {
            return Err(Reason::IoError);
        }
        let refs = references_js(
            &module,
            (hop == 0).then_some(line),
            &demand,
            limits.max_ast_depth,
            deadline,
        )?;
        let mut aliases = None;
        let constructor_specs: BTreeSet<_> = refs
            .constructors
            .iter()
            .chain(&refs.forwarded)
            .map(|import| import.spec)
            .collect();
        let dependency = |import: JsConstructorImport<'_>, forwarded| {
            (!import.is_builtin()).then(|| {
                (
                    import.spec.to_owned(),
                    JsDemand::Constructor(import.name.to_owned()),
                    forwarded,
                )
            })
        };
        let dependencies = refs
            .forwarded
            .into_iter()
            .filter_map(|import| dependency(import, true))
            .chain(
                refs.constructors
                    .iter()
                    .filter_map(|&import| dependency(import, false)),
            )
            .chain(
                refs.imports
                    .into_iter()
                    .filter(|(spec, _)| !constructor_specs.contains(spec.as_str()))
                    .map(|(spec, demand)| (spec, demand, false)),
            );
        for (spec, next, forwarded) in dependencies {
            deadline.check()?;
            let constructor = matches!(next, JsDemand::Constructor(_));
            let resolution = if spec.starts_with(['/', '\\']) {
                return Err(Reason::PathOutsideRoot);
            } else if spec.starts_with('.') {
                match resolve_js(root, &path, &spec, deadline) {
                    Err(Reason::IoError | Reason::AmbiguousImport) if constructor => {
                        return Err(Reason::DynamicImportUnresolved);
                    }
                    result => Some(result?),
                }
            } else if spec.starts_with("node:") {
                None
            } else {
                let mappings = match &aliases {
                    Some(mappings) => mappings,
                    None => aliases.insert(js_paths(root, &path, deadline)?),
                };
                mappings
                    .as_ref()
                    .map(|mapping| mapping.resolve(root, &spec, deadline))
                    .transpose()?
                    .flatten()
            };
            let target = match resolution {
                Some(JsImport::Code(target)) => target,
                _ if constructor => return Err(Reason::DynamicImportUnresolved),
                Some(JsImport::Data) => {
                    slice.data_imports.insert((path.clone(), spec));
                    continue;
                }
                None => continue,
            };
            if forwarded
                && let (JsDemand::Constructor(origin), JsDemand::Constructor(destination)) =
                    (&demand, &next)
            {
                let origin = (path.clone(), origin.clone());
                let destination = (target.clone(), destination.clone());
                constructor_edges.insert(origin, destination);
            }
            if (constructor || !scheduled.contains(&(target.clone(), JsDemand::All)))
                && scheduled.insert((target.clone(), next.clone()))
            {
                discovered.insert(target.clone());
                if hop == limits.max_import_hops {
                    return Err(Reason::HopLimitExceeded);
                }
                if discovered.len() > limits.max_files_per_slice {
                    return Err(Reason::FileLimitExceeded);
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
        while let Some(target) = constructor_edges.get(cursor) {
            deadline.check()?;
            if !seen.insert(cursor) {
                return Err(Reason::DynamicImportUnresolved);
            }
            if seen.len() > limits.max_import_hops {
                return Err(Reason::HopLimitExceeded);
            }
            cursor = target;
        }
    }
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
    fn a_timed_out_shared_module_can_be_loaded_without_a_duplicate_charge() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path().canonicalize().unwrap();
        let path = Path::new("shared.js");
        let input = "0;\n".repeat(8192);
        std::fs::write(root.join(path), &input).unwrap();
        let limits = AstSliceLimits::default();
        let mut cache = ModuleCache::new(input.len());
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
        std::fs::write(&source, " ".repeat(32768)).unwrap();
        let limits = AstSliceLimits::default();
        let mut remaining = limits.max_total_bytes_per_scan;
        assert_eq!(
            cancel_after(2, Reason::SliceTimeout, || read(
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
