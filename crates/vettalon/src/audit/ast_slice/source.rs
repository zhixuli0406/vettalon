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

fn resolve_js(
    root: &Path,
    importer: &Path,
    spec: &str,
    deadline: Deadline,
) -> Result<PathBuf, Reason> {
    let base = relative(
        &importer
            .parent()
            .unwrap_or_else(|| Path::new(""))
            .join(spec),
    )?;
    if language_for(&base) == Some(Language::JsTs)
        && let Some(path) = canonical(root, &base, deadline)?
    {
        if language_for(&path) != Some(Language::JsTs) {
            return Err(Reason::IoError);
        }
        return Ok(path);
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
        1 => Ok(found.pop_first().expect("one candidate")),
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
    mut enqueue_package: impl FnMut(PathBuf) -> Result<(), Reason>,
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
        for (index, component) in parent.iter().enumerate() {
            deadline.check()?;
            let name = component.to_str().ok_or(Reason::IoError)?;
            let (_, package) = py_candidates(root, &base, name, deadline)?;
            let Some(init) = package else {
                return Ok(None);
            };
            if index == package_depth - dots {
                base_init = Some(init.clone());
            }
            enqueue_package(init)?;
            base.push(component);
        }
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
        enqueue_package(init)?;
        base.push(segment);
    }
    Ok(None)
}

fn resolve_py_ref(
    root: &Path,
    importer: &Path,
    reference: PyImportRef<'_>,
    deadline: Deadline,
    mut enqueue: impl FnMut(PathBuf) -> Result<(), Reason>,
) -> Result<Option<(String, PathBuf)>, Reason> {
    let prefix = reference.module;
    let spec = match reference.member {
        Some(member) if reference.bare_dots => format!("{prefix}{member}"),
        Some(member) => format!("{prefix}.{member}"),
        None => prefix.to_owned(),
    };
    if let Some(path) = resolve_py_module(root, importer, &spec, deadline, &mut enqueue)? {
        return Ok(Some((spec, path)));
    }
    if reference.bare_dots
        && reference.member.is_some()
        && let Some(path) = resolve_py_module(root, importer, prefix, deadline, &mut enqueue)?
    {
        return Ok(Some((prefix.to_owned(), path)));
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
    let language = match path.extension().and_then(|ext| ext.to_str()) {
        Some("ts" | "cts" | "mts") => tree_sitter_typescript::LANGUAGE_TYPESCRIPT,
        Some("tsx") => tree_sitter_typescript::LANGUAGE_TSX,
        Some("py") => tree_sitter_python::LANGUAGE,
        Some("js" | "mjs" | "cjs" | "jsx") => tree_sitter_javascript::LANGUAGE,
        _ => return Err(Reason::ParseError),
    };
    let mut parser = Parser::new();
    parser
        .set_language(&language.into())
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

fn references_py<'a>(
    module: &'a Module,
    max_depth: usize,
    deadline: Deadline,
) -> Result<BTreeSet<PyImportRef<'a>>, Reason> {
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
    let mut direct_calls = BTreeSet::new();
    let mut cursor = module.tree.walk();
    let mut depth = 0;
    loop {
        deadline.check()?;
        if depth > max_depth {
            return Err(Reason::DepthLimitExceeded);
        }
        let node = cursor.node();
        match node.kind() {
            "import_statement" => {
                for child in children(node) {
                    deadline.check()?;
                    if let Some(name) = py_import_item_name(module, child) {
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
                    if (!bare_dots || has_wildcard) && (!has_wildcard || is_relative) {
                        add(PyImportRef {
                            module: mod_text,
                            member: None,
                            bare_dots,
                            required: is_relative && !has_wildcard,
                        })?;
                    }
                    if !has_wildcard {
                        for child in children(node).filter(|child| *child != mod_node) {
                            deadline.check()?;
                            if let Some(member) = py_import_item_name(module, child) {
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
                    if fn_text == "__import__"
                        || (function.kind() == "attribute"
                            && function
                                .child_by_field_name("attribute")
                                .is_some_and(|attr| module.text(attr) == "import_module"))
                    {
                        return Err(Reason::DynamicImportUnresolved);
                    }
                    if function.kind() == "identifier" {
                        direct_calls.insert(fn_text);
                    }
                }
            }
            _ => {}
        }

        if cursor.goto_first_child() {
            depth += 1;
            continue;
        }
        while !cursor.goto_next_sibling() {
            deadline.check()?;
            if !cursor.goto_parent() {
                return if dynamic_import_aliases.is_disjoint(&direct_calls) {
                    Ok(result)
                } else {
                    Err(Reason::DynamicImportUnresolved)
                };
            }
            depth -= 1;
        }
    }
}

pub(super) fn load(
    root: &Path,
    entry: &Path,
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
    };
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
        match expected_lang {
            Language::JsTs => {
                let refs = references_js(&module, limits.max_ast_depth, deadline)?;
                for spec in refs {
                    let target = resolve_js(root, &path, &spec, deadline)?;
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
            }
            Language::Python => {
                let refs = references_py(&module, limits.max_ast_depth, deadline)?;
                let mut enqueue = |target: PathBuf| {
                    if discovered.insert(target.clone()) {
                        if hop == limits.max_import_hops {
                            return Err(Reason::HopLimitExceeded);
                        }
                        if discovered.len() > limits.max_files_per_slice {
                            return Err(Reason::FileLimitExceeded);
                        }
                        queue.insert((hop + 1, target));
                    }
                    Ok(())
                };
                for reference in refs {
                    if let Some((spec, target)) =
                        resolve_py_ref(root, &path, reference, deadline, &mut enqueue)?
                    {
                        enqueue(target.clone())?;
                        slice.imports.insert((path.clone(), spec), target);
                    }
                }
            }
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
