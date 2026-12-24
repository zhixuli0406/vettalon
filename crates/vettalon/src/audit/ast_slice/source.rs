use std::collections::{BTreeMap, BTreeSet};
use std::io::{ErrorKind, Read};
use std::ops::ControlFlow;
use std::path::{Component, Path, PathBuf};

use tree_sitter::{Node, ParseOptions, Parser, Tree};

use super::{AstSliceLimits, Deadline, IncompleteReason as Reason};

const EXTENSIONS: &[&str] = &["js", "mjs", "cjs", "ts", "mts", "cts", "jsx", "tsx"];

pub(super) struct Module {
    pub text: String,
    pub tree: Tree,
}

impl Module {
    pub fn text(&self, node: Node<'_>) -> &str {
        &self.text[node.byte_range()]
    }
}

pub(super) struct Slice {
    pub entry: PathBuf,
    pub files: BTreeMap<PathBuf, Module>,
    pub imports: BTreeMap<(PathBuf, String), PathBuf>,
}

pub(super) fn supported(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| EXTENSIONS.contains(&ext))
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

fn resolve(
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
    if supported(&base)
        && let Some(path) = canonical(root, &base, deadline)?
    {
        return Ok(path);
    }
    let mut variants = Vec::new();
    match base.extension().and_then(|ext| ext.to_str()) {
        Some("js") => variants.extend([base.with_extension("ts"), base.with_extension("tsx")]),
        Some(_) => {}
        None => {
            for ext in EXTENSIONS {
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
            found.insert(path);
        }
    }
    match found.len() {
        0 => Err(Reason::IoError),
        1 => Ok(found.pop_first().expect("one candidate")),
        _ => Err(Reason::AmbiguousImport),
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
    let language = match path.extension().and_then(|ext| ext.to_str()) {
        Some("ts" | "cts" | "mts") => tree_sitter_typescript::LANGUAGE_TYPESCRIPT,
        Some("tsx") => tree_sitter_typescript::LANGUAGE_TSX,
        _ => tree_sitter_javascript::LANGUAGE,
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
    Ok(Module { text, tree })
}

fn references(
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

pub(super) fn load(
    root: &Path,
    entry: &Path,
    limits: AstSliceLimits,
    deadline: Deadline,
    remaining: &mut usize,
) -> Result<Slice, Reason> {
    let entry = canonical(root, &relative(entry)?, deadline)?.ok_or(Reason::IoError)?;
    let mut slice = Slice {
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
        let references = references(&module, limits.max_ast_depth, deadline)?;
        for spec in references {
            let target = resolve(root, &path, &spec, deadline)?;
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
            cancel_after(2, Reason::SliceTimeout, || resolve(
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
