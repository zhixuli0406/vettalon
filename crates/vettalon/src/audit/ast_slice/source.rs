use std::collections::{BTreeMap, BTreeSet};
use std::io::{ErrorKind, Read};
use std::ops::ControlFlow;
use std::path::{Component, Path, PathBuf};

use tree_sitter::{Node, ParseOptions, Parser, Tree};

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
    pub files: BTreeMap<PathBuf, Module>,
    pub imports: BTreeMap<(PathBuf, String), PathBuf>,
    pub data_imports: BTreeSet<(PathBuf, String)>,
}

pub(super) fn language_for(path: &Path) -> Option<Language> {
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
    let mut cancel = |_: &tree_sitter::ParseState| match check_progress() {
        Ok(()) => ControlFlow::Continue(()),
        Err(reason) => {
            cancellation = Some(reason);
            ControlFlow::Break(())
        }
    };
    let mut input_error = None;
    let mut input = |offset, _| match check_input() {
        Ok(()) => text.as_bytes().get(offset..).unwrap_or_default(),
        Err(reason) => {
            input_error = Some(reason);
            &[]
        }
    };
    let tree = parser.parse_with_options(
        &mut input,
        None,
        Some(ParseOptions::new().progress_callback(&mut cancel)),
    );
    if let Some(reason) = cancellation.or(input_error) {
        return Err(reason);
    }
    check_input()?;
    let tree = tree
        .filter(|tree| !tree.root_node().has_error())
        .ok_or(Reason::ParseError)?;
    Ok(Module {
        language: lang,
        text,
        tree,
    })
}

fn references_js(
    module: &Module,
    max_depth: usize,
    deadline: Deadline,
) -> Result<BTreeSet<String>, Reason> {
    let mut result = BTreeSet::new();
    let mut cursor = module.tree.walk();
    let mut depth = 0;
    loop {
        deadline.check()?;
        if depth > max_depth {
            return Err(Reason::DepthLimitExceeded);
        }
        let node = cursor.node();
        let source = match node.kind() {
            "import_statement" | "export_statement" => node.child_by_field_name("source"),
            "call_expression" => {
                let function = node
                    .child_by_field_name("function")
                    .ok_or(Reason::ParseError)?;
                match module.text(function) {
                    "import" | "require" => {
                        let args = node
                            .child_by_field_name("arguments")
                            .ok_or(Reason::DynamicImportUnresolved)?;
                        let mut values = children(args);
                        let first = values.next().ok_or(Reason::DynamicImportUnresolved)?;
                        if specifier(module, first).is_none() || values.next().is_some() {
                            return Err(Reason::DynamicImportUnresolved);
                        }
                        // Import expressions resolve asynchronously. Their references
                        // are included in the inventory even when their value is unused.
                        Some(first)
                    }
                    _ => None,
                }
            }
            _ => None,
        };
        if let Some(source) = source {
            let spec = specifier(module, source).ok_or(Reason::DynamicImportUnresolved)?;
            if spec.starts_with("./") || spec.starts_with("../") || matches!(spec, "." | "..") {
                result.insert(spec.to_owned());
            } else if spec.starts_with('/') || spec.starts_with('\\') {
                return Err(Reason::PathOutsideRoot);
            }
        }

        if cursor.goto_first_child() {
            depth += 1;
            continue;
        }
        while !cursor.goto_next_sibling() {
            deadline.check()?;
            if !cursor.goto_parent() {
                return Ok(result);
            }
            depth -= 1;
        }
    }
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
                            let first = scope
                                .child_by_field_name("parameters")
                                .and_then(|node| children(node).next());
                            let first_name = first.map(|node| {
                                node.child_by_field_name("name")
                                    .or_else(|| {
                                        (node.kind() == "typed_parameter")
                                            .then(|| children(node).next())
                                            .flatten()
                                    })
                                    .unwrap_or(node)
                            });
                            // The first parameter of a plain method receives the instance.
                            (scope
                                .parent()
                                .is_some_and(|node| node.kind() != "decorated_definition")
                                && first_name.is_some_and(|first| module.text(first) == name))
                            .then(|| {
                                py_scope(scope).filter(|owner| owner.kind() == "class_definition")
                            })
                            .flatten()
                        }
                        _ => None,
                    };
                    class
                        .and_then(|class| bindings.get(&(class.id(), module.text(member))).copied())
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
    remaining: &mut usize,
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
            let text = read(&root.join(&path), limits, deadline, remaining)?;
            let module = parse(&path, text, || deadline.check(), || deadline.check())?;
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
    remaining: &mut usize,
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
    if expected_lang == Language::Python {
        load_python(root, &mut slice, line, limits, deadline, remaining)?;
        return Ok(slice);
    }
    let mut discovered = BTreeSet::from([entry.clone()]);
    let mut queue = BTreeSet::from([(0, entry)]);
    while let Some((hop, path)) = queue.pop_first() {
        deadline.check()?;
        if hop > limits.max_import_hops {
            return Err(Reason::HopLimitExceeded);
        }
        if slice.files.len() >= limits.max_files_per_slice {
            return Err(Reason::FileLimitExceeded);
        }
        let text = read(&root.join(&path), limits, deadline, remaining)?;
        let module = parse(&path, text, || deadline.check(), || deadline.check())?;
        if module.language != expected_lang {
            return Err(Reason::IoError);
        }
        let refs = references_js(&module, limits.max_ast_depth, deadline)?;
        for spec in refs {
            let JsImport::Code(target) = resolve_js(root, &path, &spec, deadline)? else {
                slice.data_imports.insert((path.clone(), spec));
                continue;
            };
            if discovered.insert(target.clone()) {
                if hop == limits.max_import_hops {
                    return Err(Reason::HopLimitExceeded);
                }
                if discovered.len() > limits.max_files_per_slice {
                    return Err(Reason::FileLimitExceeded);
                }
                queue.insert((hop + 1, target.clone()));
            }
            slice.imports.insert((path.clone(), spec), target);
        }
        slice.files.insert(path, module);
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
            &mut remaining,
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
