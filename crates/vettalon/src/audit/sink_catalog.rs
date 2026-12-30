//! Local import provenance and argument semantics for command and path sinks.

use std::collections::{HashMap, HashSet};
use std::ops::ControlFlow;
use std::path::Path;

use tree_sitter::{Node, ParseOptions, ParseState, Parser, Tree};

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(super) enum Api {
    ChildProcess,
    Launcher,
    NodeFs,
    Subprocess,
    OsProcess,
    OsFileIo,
    PythonFileIo,
    Asyncio,
    BuiltinOpen,
    Pathlib,
    Shutil,
    Tarfile,
    Zipfile,
    GitPython,
}

impl Api {
    fn python(self) -> bool {
        !matches!(self, Self::ChildProcess | Self::Launcher | Self::NodeFs)
    }

    pub(super) fn cwe(self) -> &'static str {
        match self {
            Self::ChildProcess
            | Self::Launcher
            | Self::Subprocess
            | Self::OsProcess
            | Self::Asyncio => "CWE-78",
            _ => "CWE-22",
        }
    }

    pub(super) fn rule(self) -> &'static str {
        match self {
            Self::ChildProcess => "vettalon.ts.cwe78.child-process",
            Self::Launcher => "vettalon.ts.cwe78.launcher",
            Self::NodeFs => "vettalon.ts.cwe22.node-fs",
            Self::Subprocess => "vettalon.py.cwe78.subprocess",
            Self::OsProcess => "vettalon.py.cwe78.os-process",
            Self::OsFileIo => "vettalon.py.cwe22.os-file-io",
            Self::PythonFileIo => "vettalon.py.cwe22.file-io",
            Self::Asyncio => "vettalon.py.cwe78.asyncio",
            Self::BuiltinOpen => "vettalon.py.cwe22.builtin-open",
            Self::Pathlib => "vettalon.py.cwe22.path-io",
            Self::Shutil => "vettalon.py.cwe22.shutil",
            Self::Tarfile => "vettalon.py.cwe22.tarfile",
            Self::Zipfile => "vettalon.py.cwe22.zipfile",
            Self::GitPython => "vettalon.py.cwe22.gitpython",
        }
    }
}

pub(super) fn js_declaration(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| {
            [".d.ts", ".d.mts", ".d.cts"]
                .iter()
                .any(|suffix| name.ends_with(suffix))
        })
}

fn nul_compatible_input<'a>(path: &Path, source: &'a str) -> std::borrow::Cow<'a, [u8]> {
    let bytes = source.as_bytes();
    if path.extension().is_none_or(|extension| extension == "py") || !bytes.contains(&0) {
        return std::borrow::Cow::Borrowed(bytes);
    }
    std::borrow::Cow::Owned(
        bytes
            .iter()
            .map(|byte| if *byte == 0 { b' ' } else { *byte })
            .collect(),
    )
}

fn nul_offsets_are_literal(source: &str, normalized: bool, tree: &Tree) -> bool {
    if !normalized {
        return true;
    }
    source
        .bytes()
        .enumerate()
        .filter(|(_, byte)| *byte == 0)
        .all(|(offset, _)| {
            tree.root_node()
                .descendant_for_byte_range(offset, offset + 1)
                .is_some_and(|node| {
                    node.kind() == "comment"
                        || node.kind() == "string_fragment"
                            && node
                                .parent()
                                .is_some_and(|parent| parent.kind() == "template_string")
                })
        })
}

fn parse_input(
    parser: &mut Parser,
    bytes: &[u8],
    check_input: &mut impl FnMut() -> bool,
    progress: &mut impl FnMut(&ParseState) -> ControlFlow<()>,
) -> Option<Tree> {
    let mut input = |offset, _| {
        if check_input() {
            bytes.get(offset..).unwrap_or_default()
        } else {
            &[]
        }
    };
    parser.parse_with_options(
        &mut input,
        None,
        Some(ParseOptions::new().progress_callback(progress)),
    )
}

fn imported_type(node: Node<'_>, input: &[u8]) -> bool {
    if node.kind() != "member_expression" {
        return false;
    }
    let context = std::iter::successors(node.parent(), Node::parent)
        .take(4)
        .find(|parent| !parent.is_error());
    if !context.is_some_and(|node| {
        matches!(
            node.kind(),
            "type_annotation" | "type_arguments" | "interface_body"
        )
    }) || input
        .get(node.end_byte()..)
        .and_then(|suffix| suffix.iter().find(|byte| !byte.is_ascii_whitespace()))
        .is_none_or(|byte| !matches!(*byte, b'[' | b'<'))
    {
        return false;
    }
    let Some(call) = node
        .child_by_field_name("object")
        .filter(|call| call.kind() == "call_expression")
    else {
        return false;
    };
    node.child(1).is_some_and(|dot| dot.kind() == ".")
        && node
            .child_by_field_name("property")
            .is_some_and(|name| name.kind() == "property_identifier")
        && call
            .child_by_field_name("function")
            .is_some_and(|function| function.kind() == "import")
        && call.child_by_field_name("arguments").is_some_and(|args| {
            args.named_child_count() == 1
                && args
                    .named_child(0)
                    .is_some_and(|arg| arg.kind() == "string")
        })
        && !node.has_error()
}

fn contextual_method_name(node: Node<'_>) -> bool {
    node.kind() == "abstract_method_signature"
        && node.parent().is_some_and(|parent| {
            parent.is_error()
                && parent
                    .parent()
                    .is_some_and(|class| class.kind() == "class_body")
        })
        && node.child(0).is_some_and(|name| name.kind() == "abstract")
        && node
            .child_by_field_name("name")
            .is_some_and(|name| name.is_missing())
        && node.child_by_field_name("parameters").is_some()
}

pub(super) fn parse_source(
    path: &Path,
    source: &str,
    parser: &mut Parser,
    mut check_input: impl FnMut() -> bool,
    mut progress: impl FnMut(&ParseState) -> ControlFlow<()>,
) -> Option<Tree> {
    let bytes = nul_compatible_input(path, source);
    let tree = parse_input(parser, &bytes, &mut check_input, &mut progress)?;
    if !nul_offsets_are_literal(source, matches!(bytes, std::borrow::Cow::Owned(_)), &tree) {
        return None;
    }
    if !tree.root_node().has_error() {
        return Some(tree);
    }
    if !matches!(
        path.extension().and_then(|ext| ext.to_str()),
        Some("ts" | "tsx" | "mts" | "cts")
    ) {
        return None;
    }
    // Resolve ambiguous grammar tokens only in type positions and contextual
    // method names. The original text and all byte offsets remain available.
    let mut cursor = tree.walk();
    let mut normalized = bytes.into_owned();
    let mut changed = 0;
    loop {
        if !check_input() || changed > 32 {
            return None;
        }
        let node = cursor.node();
        if imported_type(node, source.as_bytes()) {
            for byte in &mut normalized[node.byte_range()] {
                if !matches!(*byte, b'\r' | b'\n') {
                    *byte = b' ';
                }
            }
            normalized[node.start_byte()] = b'T';
            changed += 1;
        } else if contextual_method_name(node) {
            normalized[node.start_byte()] = b'_';
            changed += 1;
        }
        if cursor.goto_first_child() {
            continue;
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() {
                if changed == 0 {
                    return None;
                }
                let tree = parse_input(parser, &normalized, &mut check_input, &mut progress)?;
                return (!tree.root_node().has_error()).then_some(tree);
            }
        }
    }
}

pub(super) fn grammar(path: &Path) -> Option<tree_sitter::Language> {
    if js_declaration(path) {
        return None;
    }
    Some(
        match path.extension()?.to_str()? {
            "js" | "mjs" | "cjs" | "jsx" => tree_sitter_javascript::LANGUAGE,
            "ts" | "mts" | "cts" => tree_sitter_typescript::LANGUAGE_TYPESCRIPT,
            "tsx" => tree_sitter_typescript::LANGUAGE_TSX,
            "py" => tree_sitter_python::LANGUAGE,
            _ => return None,
        }
        .into(),
    )
}

pub(super) fn walk<'tree, E>(
    tree: &'tree Tree,
    mut visit: impl FnMut(Node<'tree>) -> Result<(), E>,
) -> Result<(), E> {
    let mut cursor = tree.walk();
    loop {
        visit(cursor.node())?;
        if cursor.goto_first_child() {
            continue;
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() {
                return Ok(());
            }
        }
    }
}

fn children(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    (0..node.named_child_count())
        .filter_map(move |i| node.named_child(i as u32))
        .filter(|child| child.kind() != "comment")
}

/// Collect Python binding and mutation targets without visiting read expressions.
pub(super) fn python_targets(node: Node<'_>) -> Vec<Node<'_>> {
    let mut targets = Vec::new();
    let mut pending = vec![node];
    while let Some(target) = pending.pop() {
        match target.kind() {
            "identifier" => targets.push(target),
            "assignment" | "augmented_assignment" | "for_statement" | "for_in_clause" => {
                pending.extend(target.child_by_field_name("left"))
            }
            "named_expression" => pending.extend(target.child_by_field_name("name")),
            "as_pattern" => pending.extend(target.child_by_field_name("alias")),
            "except_clause" => pending.extend(target.child_by_field_name("alias")),
            "case_clause" => {
                pending.extend(children(target).filter(|child| child.kind() == "case_pattern"))
            }
            "attribute" => pending.extend(target.child_by_field_name("object")),
            "subscript" => pending.extend(target.child_by_field_name("value")),
            "dotted_name" if target.named_child_count() == 1 => pending.extend(children(target)),
            "dict_pattern" => {
                let mut cursor = target.walk();
                pending.extend(target.children_by_field_name("value", &mut cursor));
                pending.extend(children(target).filter(|node| node.kind() == "splat_pattern"));
            }
            "class_pattern" | "keyword_pattern" => pending.extend(children(target).skip(1)),
            "delete_statement"
            | "global_statement"
            | "nonlocal_statement"
            | "pattern_list"
            | "list_pattern"
            | "tuple_pattern"
            | "expression_list"
            | "as_pattern_target"
            | "case_pattern"
            | "splat_pattern"
            | "list_splat_pattern"
            | "dictionary_splat_pattern"
            | "union_pattern"
            | "tuple"
            | "list"
            | "parenthesized_expression" => pending.extend(children(target)),
            _ => {}
        }
    }
    targets
}

pub(super) fn python_member_targets(node: Node<'_>) -> Vec<Node<'_>> {
    let mut found = Vec::new();
    let mut pending = match node.kind() {
        "assignment" | "augmented_assignment" | "for_statement" | "for_in_clause" => {
            node.child_by_field_name("left").into_iter().collect()
        }
        "delete_statement" => children(node).collect(),
        "as_pattern" => node.child_by_field_name("alias").into_iter().collect(),
        _ => Vec::new(),
    };
    while let Some(part) = pending.pop() {
        match part.kind() {
            "attribute" => found.extend(part.child_by_field_name("attribute")),
            "subscript" => pending.extend(part.child_by_field_name("value")),
            "as_pattern_target"
            | "tuple_pattern"
            | "list_pattern"
            | "pattern_list"
            | "expression_list"
            | "parenthesized_expression"
            | "tuple"
            | "list" => pending.extend(children(part)),
            _ => {}
        }
    }
    found
}

pub(super) fn python_dominates(statement: Node<'_>, scope: Node<'_>, before: usize) -> bool {
    if statement.end_byte() > before {
        return false;
    }
    let parent = statement.parent().and_then(|parent| {
        if parent.kind() == "expression_statement" {
            parent.parent()
        } else {
            Some(parent)
        }
    });
    parent.is_some_and(|block| {
        block == scope
            || block.kind() == "block" && block.start_byte() <= before && before < block.end_byte()
    })
}

pub(super) fn python_annotation(parameter: Node<'_>) -> Option<Node<'_>> {
    let annotation = parameter.child_by_field_name("type")?;
    if annotation.kind() == "type" {
        children(annotation).next()
    } else {
        Some(annotation)
    }
}

fn parent_nodes(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    std::iter::successors(node.parent(), Node::parent)
}

fn callable_scope(kind: &str) -> bool {
    matches!(
        kind,
        "function_declaration"
            | "generator_function_declaration"
            | "function_expression"
            | "generator_function"
            | "arrow_function"
            | "method_definition"
            | "function_definition"
            | "lambda"
    )
}

fn scope(kind: &str) -> bool {
    callable_scope(kind)
        || matches!(
            kind,
            "program"
                | "module"
                | "statement_block"
                | "catch_clause"
                | "class_definition"
                | "class_body"
                | "for_statement"
                | "for_in_statement"
                | "switch_body"
                | "list_comprehension"
                | "dictionary_comprehension"
                | "set_comprehension"
                | "generator_expression"
        )
}

#[derive(Clone)]
struct Origin<'a> {
    module: &'a str,
    members: Vec<&'a str>,
    instance: Instance,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Instance {
    None,
    Path { dynamic: bool },
    Repo,
    File(PythonFile),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum PythonFile {
    Tar,
    Zip,
    Workbook,
    Image,
}

impl PythonFile {
    pub(super) fn constructor(module: &str, name: &str) -> Option<Self> {
        match (module, name) {
            ("tarfile", "open" | "TarFile" | "TarFile.open") => Some(Self::Tar),
            ("zipfile", "ZipFile") => Some(Self::Zip),
            ("openpyxl", "Workbook" | "load_workbook") => Some(Self::Workbook),
            ("PIL.Image", "open") => Some(Self::Image),
            _ => None,
        }
    }

    pub(super) fn argument(self, method: &str) -> Option<(usize, &'static str)> {
        match (self, method) {
            (Self::Tar | Self::Zip, "extract") => Some((1, "path")),
            (Self::Tar | Self::Zip, "extractall") => Some((0, "path")),
            (Self::Workbook, "save") => Some((0, "filename")),
            (Self::Image, "save") => Some((0, "fp")),
            _ => None,
        }
    }

    fn api(self) -> Api {
        match self {
            Self::Tar => Api::Tarfile,
            Self::Zip => Api::Zipfile,
            Self::Workbook | Self::Image => Api::PythonFileIo,
        }
    }
}

impl<'a> Origin<'a> {
    fn module(module: &'a str) -> Self {
        Self {
            module: module.strip_prefix("node:").unwrap_or(module),
            members: Vec::new(),
            instance: Instance::None,
        }
    }

    fn member(mut self, member: &'a str) -> Self {
        self.members.push(member);
        self
    }
}

#[derive(Clone)]
enum Definition<'tree, 'text> {
    Import(Origin<'text>),
    Value(Node<'tree>, Option<&'text str>),
    Annotation(Node<'tree>),
    Function(Node<'tree>),
    Unknown,
}

pub(super) struct Bindings<'tree, 'text> {
    text: &'text str,
    python: bool,
    names: HashMap<(usize, &'text str), (usize, Definition<'tree, 'text>)>,
    js_writes: HashSet<&'text str>,
    dispatch_names: HashSet<&'text str>,
    ambiguous_dispatch: bool,
    python_star_import: bool,
}

impl<'tree, 'text> Bindings<'tree, 'text> {
    pub(super) fn collect<E>(
        tree: &'tree Tree,
        text: &'text str,
        mut check: impl FnMut() -> Result<(), E>,
    ) -> Result<Self, E> {
        let mut env = Self {
            text,
            python: tree.root_node().kind() == "module",
            names: HashMap::new(),
            js_writes: Default::default(),
            dispatch_names: Default::default(),
            ambiguous_dispatch: false,
            python_star_import: false,
        };
        walk(tree, |node| {
            check()?;
            env.record(node);
            if env.python {
                for member in python_member_targets(node) {
                    env.dispatch_names.insert(&text[member.byte_range()]);
                }
            } else {
                env.record_dispatch(node);
            }
            Ok(())
        })?;
        Ok(env)
    }

    fn scope(&self, kind: &str) -> bool {
        scope(kind) && (!self.python || kind != "for_statement")
    }

    fn text(&self, node: Node<'_>) -> &'text str {
        &self.text[node.byte_range()]
    }

    fn string(&self, node: Node<'_>) -> Option<&'text str> {
        let text = self.text(node);
        let content = text.get(1..text.len().checked_sub(1)?)?;
        (node.kind() == "string" && !content.contains(['\\', '\0'])).then_some(content)
    }

    fn bind(
        &mut self,
        owner: Node<'tree>,
        name: Node<'_>,
        at: usize,
        def: Definition<'tree, 'text>,
    ) {
        self.names
            .entry((owner.id(), self.text(name)))
            .and_modify(|existing| *existing = (0, Definition::Unknown))
            .or_insert((at, def));
    }

    fn unknown_pattern(&mut self, owner: Node<'tree>, pattern: Node<'tree>) {
        let mut pending = vec![pattern];
        while let Some(node) = pending.pop() {
            match node.kind() {
                "identifier" | "shorthand_property_identifier_pattern" => {
                    self.bind(owner, node, 0, Definition::Unknown)
                }
                "member_expression" | "attribute" | "subscript" | "subscript_expression" => {}
                "pair_pattern"
                | "assignment_pattern"
                | "object_assignment_pattern"
                | "required_parameter"
                | "optional_parameter"
                | "typed_parameter"
                | "typed_default_parameter"
                | "default_parameter" => {
                    pending.extend(
                        node.child_by_field_name("pattern")
                            .or_else(|| node.child_by_field_name("left"))
                            .or_else(|| node.child_by_field_name("name"))
                            .or_else(|| node.child_by_field_name("value"))
                            .or_else(|| children(node).next()),
                    );
                }
                _ => pending.extend(children(node)),
            }
        }
    }

    fn bind_value(
        &mut self,
        owner: Node<'tree>,
        target: Node<'tree>,
        node: Node<'tree>,
        value: Option<Node<'tree>>,
    ) {
        match (target.kind(), value) {
            ("identifier", Some(value)) => self.bind(
                owner,
                target,
                node.end_byte(),
                Definition::Value(value, None),
            ),
            ("object_pattern", Some(value)) if !self.python => {
                for item in children(target) {
                    let (name, key) = match item.kind() {
                        "shorthand_property_identifier_pattern" => (Some(item), Some(item)),
                        "pair_pattern" => (
                            item.child_by_field_name("value"),
                            item.child_by_field_name("key"),
                        ),
                        _ => (None, None),
                    };
                    match (name, key) {
                        (Some(name), Some(key))
                            if matches!(
                                name.kind(),
                                "identifier" | "shorthand_property_identifier_pattern"
                            ) && matches!(
                                key.kind(),
                                "property_identifier" | "shorthand_property_identifier_pattern"
                            ) =>
                        {
                            self.bind(
                                owner,
                                name,
                                node.end_byte(),
                                Definition::Value(value, Some(self.text(key))),
                            )
                        }
                        _ => self.unknown_pattern(owner, item),
                    }
                }
            }
            _ => self.unknown_pattern(owner, target),
        }
    }

    fn record(&mut self, node: Node<'tree>) {
        let kind = node.kind();
        if !matches!(
            kind,
            "import_statement"
                | "import_from_statement"
                | "variable_declarator"
                | "assignment"
                | "named_expression"
                | "global_statement"
                | "nonlocal_statement"
                | "assignment_expression"
                | "augmented_assignment"
                | "augmented_assignment_expression"
                | "update_expression"
                | "for_statement"
                | "for_in_statement"
                | "for_in_clause"
                | "as_pattern"
                | "except_clause"
                | "case_clause"
                | "delete_statement"
                | "catch_clause"
                | "class_declaration"
                | "class_definition"
        ) && !callable_scope(kind)
        {
            return;
        }
        let Some(owner) = parent_nodes(node).find(|n| self.scope(n.kind())) else {
            return;
        };
        if callable_scope(kind) || matches!(kind, "class_declaration" | "class_definition") {
            if let Some(name) = node.child_by_field_name("name") {
                if !matches!(
                    kind,
                    "function_expression" | "generator_function" | "method_definition"
                ) {
                    let definition = if !self.python && kind == "function_declaration" {
                        Definition::Function(node)
                    } else {
                        Definition::Unknown
                    };
                    self.bind(owner, name, 0, definition);
                } else if kind != "method_definition" {
                    self.bind(node, name, 0, Definition::Unknown);
                }
            }
            if let Some(parameters) = node
                .child_by_field_name("parameters")
                .or_else(|| node.child_by_field_name("parameter"))
            {
                if self.python {
                    for parameter in children(parameters) {
                        let name = parameter.child_by_field_name("name").or_else(|| {
                            (parameter.kind() == "typed_parameter")
                                .then(|| children(parameter).next())
                                .flatten()
                        });
                        if let Some(name) = name.filter(|name| name.kind() == "identifier")
                            && let Some(annotation) = python_annotation(parameter)
                        {
                            self.bind(node, name, 0, Definition::Annotation(annotation));
                        } else {
                            self.unknown_pattern(node, parameter);
                        }
                    }
                } else {
                    self.unknown_pattern(node, parameters);
                }
            }
            return;
        }
        match kind {
            "import_statement" if !self.python => self.js_import(owner, node),
            "import_statement" | "import_from_statement" => self.py_import(owner, node),
            "variable_declarator" => {
                let owner = if node
                    .parent()
                    .is_some_and(|p| p.kind() == "variable_declaration")
                {
                    parent_nodes(node)
                        .find(|n| callable_scope(n.kind()) || n.kind() == "program")
                        .unwrap_or(owner)
                } else {
                    owner
                };
                if let Some(target) = node.child_by_field_name("name") {
                    self.bind_value(owner, target, node, node.child_by_field_name("value"));
                }
            }
            "assignment" | "augmented_assignment" if self.python => {
                if let Some(target) = node.child_by_field_name("left")
                    && kind == "assignment"
                    && target.kind() == "identifier"
                {
                    self.bind_value(owner, target, node, node.child_by_field_name("right"));
                } else {
                    for target in python_targets(node) {
                        self.bind(owner, target, 0, Definition::Unknown);
                    }
                }
            }
            "assignment_expression" | "augmented_assignment_expression" | "update_expression" => {
                if let Some(target) = node
                    .child_by_field_name("left")
                    .or_else(|| node.child_by_field_name("argument"))
                {
                    let mut pending = vec![target];
                    while let Some(part) = pending.pop() {
                        match part.kind() {
                            "identifier" | "shorthand_property_identifier_pattern" => {
                                self.js_writes.insert(self.text(part));
                            }
                            _ => pending.extend(children(part)),
                        }
                    }
                }
            }
            "for_in_statement" | "for_statement" | "for_in_clause" => {
                if let Some(target) = node.child_by_field_name("left") {
                    let owner = if kind == "for_in_statement" {
                        node
                    } else {
                        owner
                    };
                    self.unknown_pattern(owner, target);
                }
            }
            "as_pattern" | "except_clause" | "case_clause" => {
                if self.python
                    && let Some((value, _)) = python_context(node)
                {
                    for target in python_targets(node) {
                        self.bind_value(owner, target, node, Some(value));
                    }
                    return;
                }
                for target in python_targets(node) {
                    self.bind(owner, target, 0, Definition::Unknown);
                }
            }
            "catch_clause" => {
                if let Some(target) = node.child_by_field_name("parameter") {
                    self.unknown_pattern(node, target);
                }
            }
            "named_expression" => {
                if let Some(target) = node.child_by_field_name("name") {
                    self.unknown_pattern(owner, target);
                }
            }
            "global_statement" | "nonlocal_statement" | "delete_statement" => {
                self.unknown_pattern(owner, node);
            }
            _ => {}
        }
    }

    fn direct_python_statement(&self, node: Node<'tree>, owner: Node<'tree>) -> bool {
        let mut parent = node.parent();
        if parent.is_some_and(|p| p.kind() == "expression_statement") {
            parent = parent.and_then(|p| p.parent());
        }
        parent == Some(owner)
            || parent.is_some_and(|p| p.kind() == "block" && p.parent() == Some(owner))
    }

    fn js_import(&mut self, owner: Node<'tree>, node: Node<'tree>) {
        let Some(module) = node
            .child_by_field_name("source")
            .and_then(|n| self.string(n))
        else {
            return;
        };
        if node.child(1).is_some_and(|n| n.kind() == "type") {
            return;
        }
        let Some(clause) = children(node).find(|n| n.kind() == "import_clause") else {
            return;
        };
        let origin = Origin::module(module);
        for binding in children(clause) {
            match binding.kind() {
                "identifier" => self.bind(owner, binding, 0, Definition::Import(origin.clone())),
                "namespace_import" => {
                    if let Some(name) = children(binding).next() {
                        self.bind(owner, name, 0, Definition::Import(origin.clone()));
                    }
                }
                "named_imports" => {
                    for item in children(binding) {
                        if item.child(0).is_some_and(|n| n.kind() == "type") {
                            continue;
                        }
                        if let Some(name) = item.child_by_field_name("name") {
                            let local = item.child_by_field_name("alias").unwrap_or(name);
                            self.bind(
                                owner,
                                local,
                                0,
                                Definition::Import(origin.clone().member(self.text(name))),
                            );
                        }
                    }
                }
                _ => {}
            }
        }
    }

    fn py_import(&mut self, owner: Node<'tree>, node: Node<'tree>) {
        let module = node.child_by_field_name("module_name");
        for item in children(node).filter(|item| Some(*item) != module) {
            if item.kind() == "wildcard_import" {
                self.python_star_import = true;
                continue;
            }
            let name = item.child_by_field_name("name").unwrap_or(item);
            let Some(local) = item
                .child_by_field_name("alias")
                .or_else(|| children(name).next())
            else {
                continue;
            };
            let origin = match module {
                Some(module) => Origin::module(self.text(module)).member(self.text(name)),
                None if local == name || item.kind() == "aliased_import" => {
                    Origin::module(self.text(name))
                }
                None => Origin::module(self.text(local)),
            };
            let def = if self.direct_python_statement(node, owner) {
                Definition::Import(origin)
            } else {
                Definition::Unknown
            };
            self.bind(owner, local, node.end_byte(), def);
        }
    }

    fn definition(&self, node: Node<'tree>) -> Option<&(usize, Definition<'tree, 'text>)> {
        let name = self.text(node);
        let mut inside_function = false;
        for parent in parent_nodes(node).filter(|n| self.scope(n.kind())) {
            if self.python && inside_function && parent.kind() == "class_definition" {
                continue;
            }
            if let Some(found) = self.names.get(&(parent.id(), name)) {
                return Some(found);
            }
            inside_function |= callable_scope(parent.kind());
        }
        None
    }

    fn origin(&self, node: Node<'tree>, fuel: u8) -> Option<Origin<'text>> {
        let fuel = fuel.checked_sub(1)?;
        match node.kind() {
            "identifier" => {
                if self.js_writes.contains(self.text(node)) || self.python_star_import {
                    return None;
                }
                match self.definition(node) {
                    Some((at, def)) if *at <= node.start_byte() => match def {
                        Definition::Import(origin) => Some(origin.clone()),
                        Definition::Value(value, member) => {
                            if self.python {
                                let owner =
                                    parent_nodes(*value).find(|node| self.scope(node.kind()))?;
                                let scope = owner.child_by_field_name("body").unwrap_or(owner);
                                let parent = value.parent()?;
                                if !python_dominates(parent, scope, node.start_byte())
                                    && !python_context(parent).is_some_and(|(_, body)| {
                                        body.start_byte() <= node.start_byte()
                                            && node.end_byte() <= body.end_byte()
                                    })
                                {
                                    return None;
                                }
                            }
                            let origin = self.origin(*value, fuel)?;
                            Some(match member {
                                Some(member) => origin.member(member),
                                None => origin,
                            })
                        }
                        Definition::Annotation(annotation) => {
                            let mut origin = self.origin(*annotation, fuel)?;
                            if origin.module != "git"
                                || origin.members != ["Repo"]
                                || origin.instance != Instance::None
                            {
                                return None;
                            }
                            origin.members.clear();
                            origin.instance = Instance::Repo;
                            Some(origin)
                        }
                        Definition::Unknown | Definition::Function(_) => None,
                    },
                    None if self.python && self.text(node) == "open" => {
                        Some(Origin::module("builtins").member("open"))
                    }
                    _ => None,
                }
            }
            "subscript_expression" => {
                let object = node.child_by_field_name("object")?;
                let index = self.string(node.child_by_field_name("index")?)?;
                Some(self.origin(object, fuel)?.member(index))
            }
            "binary_operator" if self.python => {
                let left = node.child_by_field_name("left")?;
                let right = node.child_by_field_name("right")?;
                let mut origin = self.origin(left, fuel)?;
                if node.child_by_field_name("operator")?.kind() != "/" || !origin.members.is_empty()
                {
                    return None;
                }
                let Instance::Path { dynamic } = origin.instance else {
                    return None;
                };
                origin.instance = Instance::Path {
                    dynamic: dynamic || self.dynamic(right, false),
                };
                Some(origin)
            }
            "member_expression" | "attribute" => {
                let object = node.child_by_field_name("object")?;
                let member =
                    node.child_by_field_name(if self.python { "attribute" } else { "property" })?;
                Some(self.origin(object, fuel)?.member(self.text(member)))
            }
            "parenthesized_expression" | "non_null_expression" => {
                self.origin(children(node).next()?, fuel)
            }
            "call" | "call_expression" => {
                let function = node.child_by_field_name("function")?;
                let args = node.child_by_field_name("arguments")?;
                if !self.python
                    && self.text(function) == "require"
                    && self.definition(function).is_none()
                    && !self.js_writes.contains("require")
                {
                    let mut items = children(args);
                    let module = self.string(items.next()?)?;
                    return items.next().is_none().then(|| Origin::module(module));
                }
                let mut origin = self.origin(function, fuel)?;
                if !self.python && origin.module == "util" && origin.members == ["promisify"] {
                    let mut arguments = children(args);
                    let target = arguments.next()?;
                    return arguments
                        .next()
                        .is_none()
                        .then(|| self.origin(target, fuel))
                        .flatten();
                }
                origin.instance = match (origin.module, origin.members.as_slice(), origin.instance)
                {
                    ("pathlib", ["Path"], Instance::None) => Instance::Path {
                        dynamic: children(args).any(|arg| self.dynamic(arg, false)),
                    },
                    (
                        "pathlib",
                        ["joinpath" | "with_name" | "with_suffix"],
                        Instance::Path { dynamic },
                    ) => Instance::Path {
                        dynamic: dynamic || children(args).any(|arg| self.dynamic(arg, false)),
                    },
                    (
                        "pathlib",
                        ["resolve" | "absolute" | "expanduser"],
                        path @ Instance::Path { .. },
                    ) => path,
                    ("git", ["Repo"] | ["Repo", "init" | "clone_from"], Instance::None) => {
                        Instance::Repo
                    }
                    (module, members, Instance::None) => {
                        let (module, name) = match (module, members) {
                            ("PIL", ["Image", name]) => ("PIL.Image", *name),
                            ("tarfile", ["TarFile", "open"]) => ("tarfile", "TarFile.open"),
                            (module, [name]) => (module, *name),
                            _ => return None,
                        };
                        Instance::File(PythonFile::constructor(module, name)?)
                    }
                    _ => return None,
                };
                origin.members.clear();
                Some(origin)
            }
            _ => None,
        }
    }

    fn dynamic(&self, node: Node<'_>, argv: bool) -> bool {
        Self::dynamic_inner(node, argv, 32)
    }

    fn dynamic_inner(node: Node<'_>, argv: bool, fuel: u8) -> bool {
        let Some(fuel) = fuel.checked_sub(1) else {
            return true;
        };
        match node.kind() {
            "string" => children(node).any(|child| child.kind() == "interpolation"),
            "template_string" => {
                children(node).any(|child| child.kind() == "template_substitution")
            }
            "integer" | "float" | "number" | "true" | "false" | "null" | "none" => false,
            "concatenated_string" | "parenthesized_expression" => {
                children(node).any(|child| Self::dynamic_inner(child, argv, fuel))
            }
            "list" | "tuple" | "array" if argv => {
                children(node).any(|child| Self::dynamic_inner(child, false, fuel))
            }
            "keyword_argument" => node
                .child_by_field_name("value")
                .is_some_and(|value| Self::dynamic_inner(value, argv, fuel)),
            _ => true,
        }
    }

    fn record_dispatch(&mut self, node: Node<'tree>) {
        match node.kind() {
            "class_heritage" => self.ambiguous_dispatch = true,
            "call_expression" => {
                if let Some(callee) = node.child_by_field_name("function")
                    && let Some((object, property)) = callee
                        .child_by_field_name("object")
                        .zip(callee.child_by_field_name("property"))
                    && matches!(
                        (self.text(object), self.text(property)),
                        (
                            "Object",
                            "defineProperty" | "defineProperties" | "assign" | "setPrototypeOf"
                        ) | (
                            "Reflect",
                            "defineProperty" | "set" | "setPrototypeOf" | "deleteProperty"
                        )
                    )
                {
                    self.ambiguous_dispatch = true;
                }
            }
            "member_expression" | "subscript_expression" => {
                let Some(parent) = node.parent() else { return };
                let property = node.child_by_field_name("property");
                if property.is_some_and(|key| self.text(key) == "prototype") {
                    self.ambiguous_dispatch = true;
                }
                if parent.child_by_field_name("left") == Some(node)
                    || parent.kind() == "update_expression"
                    || (parent.kind() == "unary_expression"
                        && parent
                            .child_by_field_name("operator")
                            .is_some_and(|op| op.kind() == "delete"))
                {
                    if let Some(key) = property {
                        self.dispatch_names.insert(self.text(key));
                    } else {
                        self.ambiguous_dispatch = true;
                    }
                }
            }
            _ => {}
        }
    }

    pub(super) fn local_callable(&self, callee: Node<'tree>) -> Option<Node<'tree>> {
        self.wrapper_target(callee)
    }

    fn wrapper_target(&self, callee: Node<'tree>) -> Option<Node<'tree>> {
        if callee.kind() == "identifier" && !self.js_writes.contains(self.text(callee)) {
            match self.definition(callee)? {
                (_, Definition::Function(function)) => Some(*function),
                (at, Definition::Value(value, None))
                    if *at <= callee.start_byte()
                        && matches!(value.kind(), "arrow_function" | "function_expression")
                        && value.parent()?.parent()?.child(0)?.kind() == "const" =>
                {
                    Some(*value)
                }
                _ => None,
            }
        } else {
            let method = js_this_method(callee, |node| self.text(node))?;
            let name = self.text(method.child_by_field_name("name")?);
            (!self.ambiguous_dispatch && !self.dispatch_names.contains(name)).then_some(method)
        }
    }

    fn wrapper_summary(&self, callee: Node<'tree>, fuel: u8) -> Option<WrapperSummary> {
        let fuel = fuel.checked_sub(1)?;
        let function = self.wrapper_target(callee)?;
        let params = function
            .child_by_field_name("parameters")
            .into_iter()
            .flat_map(children)
            .filter(|node| node.kind() != "comment")
            .chain(function.child_by_field_name("parameter"))
            .map(|parameter| {
                let binding = parameter
                    .child_by_field_name("pattern")
                    .unwrap_or(parameter);
                (binding.kind() == "identifier" && parameter.child_by_field_name("value").is_none())
                    .then(|| self.text(binding))
            })
            .collect::<Option<Vec<_>>>()?;
        if params.len() > 32 {
            return None;
        }
        let body = function.child_by_field_name("body")?;
        let mut pending = vec![body];
        let mut bounded = 0;
        let mut result = None;
        while let Some(node) = pending.pop() {
            bounded += 1;
            if bounded > 96 {
                return None;
            }
            match node.kind() {
                "statement_block"
                | "try_statement"
                | "catch_clause"
                | "lexical_declaration"
                | "variable_declaration"
                | "expression_statement"
                | "return_statement"
                | "await_expression"
                | "parenthesized_expression" => {
                    pending.extend(children(node).filter(|child| child.kind() != "comment"));
                }
                "variable_declarator" => pending.extend(node.child_by_field_name("value")),
                "call_expression" => {
                    if let Some(summary) = self.forwarded_call(node, &params, fuel) {
                        if result
                            .as_ref()
                            .is_some_and(|previous: &WrapperSummary| previous.api != summary.api)
                        {
                            return None;
                        }
                        let previous =
                            result.map_or(0, |previous: WrapperSummary| previous.parameters);
                        result = Some(WrapperSummary {
                            api: summary.api,
                            parameters: previous | summary.parameters,
                        });
                    }
                }
                _ => {}
            }
        }
        result
    }

    fn forwarded_call(
        &self,
        call: Node<'tree>,
        params: &[&str],
        fuel: u8,
    ) -> Option<WrapperSummary> {
        let nested = call.child_by_field_name("function")?;
        let args = call.child_by_field_name("arguments")?;
        if children(args).any(|arg| arg.kind() == "spread_element") {
            return None;
        }
        let inner = self.wrapper_summary(nested, fuel);
        let mut mask = 0;
        let mut api = None;
        for (index, param) in params.iter().enumerate() {
            let forwards = |node| self.forwards_parameter(node, param, 12);
            let matched = self
                .classify_direct(call, |node, _| forwards(node))
                .or_else(|| {
                    let inner = inner.as_ref()?;
                    children(args)
                        .enumerate()
                        .take(32)
                        .any(|(arg, node)| inner.parameters & (1 << arg) != 0 && forwards(node))
                        .then_some(inner.api)
                });
            if let Some(matched) = matched
                && api.is_none_or(|api| api == matched)
            {
                api = Some(matched);
                mask |= 1 << index;
            }
        }
        api.map(|api| WrapperSummary {
            api,
            parameters: mask,
        })
    }

    fn forwards_parameter(&self, node: Node<'tree>, parameter: &str, fuel: u8) -> bool {
        let Some(fuel) = fuel.checked_sub(1) else {
            return false;
        };
        match node.kind() {
            "identifier" => self.text(node) == parameter && !self.js_writes.contains(parameter),
            "array"
            | "template_string"
            | "template_substitution"
            | "parenthesized_expression"
            | "binary_expression" => {
                children(node).any(|part| self.forwards_parameter(part, parameter, fuel))
            }
            _ => false,
        }
    }

    pub(super) fn classify(&self, call: Node<'tree>) -> Option<Api> {
        self.classify_direct(call, |node, argv| self.dynamic(node, argv))
            .or_else(|| {
                if self.python {
                    return None;
                }
                let summary = self.wrapper_summary(call.child_by_field_name("function")?, 2)?;
                let args = call.child_by_field_name("arguments")?;
                if children(args).any(|arg| arg.kind() == "spread_element") {
                    return None;
                }
                children(args)
                    .enumerate()
                    .take(32)
                    .any(|(index, arg)| {
                        summary.parameters & (1 << index) != 0 && self.dynamic(arg, true)
                    })
                    .then_some(summary.api)
            })
    }

    fn classify_direct(
        &self,
        call: Node<'tree>,
        js_dynamic: impl Fn(Node<'tree>, bool) -> bool,
    ) -> Option<Api> {
        let origin = self.origin(call.child_by_field_name("function")?, 32)?;
        let args = call.child_by_field_name("arguments")?;
        let positional = |index| {
            children(args)
                .filter(|n| n.kind() != "keyword_argument")
                .nth(index)
        };
        let keyword = |key: &str| {
            children(args).find_map(|n| {
                (n.kind() == "keyword_argument"
                    && n.child_by_field_name("name")
                        .is_some_and(|name| self.text(name) == key))
                .then(|| n.child_by_field_name("value"))
                .flatten()
            })
        };
        let dynamic = |index, names: &[&str], argv| {
            positional(index)
                .or_else(|| names.iter().find_map(|name| keyword(name)))
                .is_some_and(|n| {
                    if self.python {
                        self.dynamic(n, argv)
                    } else {
                        js_dynamic(n, argv)
                    }
                })
        };
        let path = |names: &[&str]| dynamic(0, names, false);
        match (origin.module, origin.members.as_slice(), origin.instance) {
            (
                "child_process",
                [
                    method @ ("exec" | "execSync" | "execFile" | "execFileSync" | "spawn"
                    | "spawnSync" | "fork"),
                ],
                Instance::None,
            ) => {
                let command = dynamic(0, &[], false);
                let argv = !matches!(*method, "exec" | "execSync")
                    && positional(1).is_some_and(|n| n.kind() != "object" && js_dynamic(n, true));
                (command || argv).then_some(Api::ChildProcess)
            }
            ("cross-spawn", [] | ["default" | "spawn" | "sync"], Instance::None) => (path(&[])
                || positional(1)
                    .is_some_and(|node| node.kind() != "object" && js_dynamic(node, true)))
            .then_some(Api::ChildProcess),
            ("open", [] | ["default" | "openApp"], Instance::None) => {
                path(&[]).then_some(Api::Launcher)
            }
            (
                "execa",
                [] | ["default" | "execa" | "execaCommand" | "execaSync" | "execaCommandSync"],
                Instance::None,
            ) => (path(&[])
                || positional(1).is_some_and(|n| n.kind() != "object" && js_dynamic(n, true)))
            .then_some(Api::Launcher),
            (
                "fs" | "fs/promises" | "fs-extra",
                [method] | ["promises", method],
                Instance::None,
            ) => {
                let paths = js_file_paths(origin.module, method)?;
                (path(&[]) || paths == 2 && dynamic(1, &[], false)).then_some(Api::NodeFs)
            }
            ("os", [method], Instance::None) if os_file_paths(method).is_some() => {
                let (first, second) = os_file_paths(method)?;
                (path(&[first]) || second.is_some_and(|name| dynamic(1, &[name], false)))
                    .then_some(Api::OsFileIo)
            }
            (_, [method], Instance::File(receiver)) if !self.dispatch_names.contains(method) => {
                let (index, name) = receiver.argument(method)?;
                dynamic(index, &[name], false).then_some(receiver.api())
            }
            ("PIL", ["Image", method], Instance::None) if *method == "open" => {
                path(&["fp"]).then_some(Api::PythonFileIo)
            }
            (module, [method], Instance::None)
                if additional_python_path(module, method).is_some() =>
            {
                path(&[additional_python_path(module, method)?]).then_some(Api::PythonFileIo)
            }
            (
                "subprocess",
                [
                    "run" | "Popen" | "call" | "check_call" | "check_output" | "getoutput"
                    | "getstatusoutput",
                ],
                Instance::None,
            ) => {
                let shell =
                    keyword("shell").is_some_and(|v| v.kind() == "true" || self.dynamic(v, false));
                (shell
                    || dynamic(0, &["args", "cmd"], true)
                    || keyword("executable").is_some_and(|n| self.dynamic(n, false)))
                .then_some(Api::Subprocess)
            }
            ("os", [method], Instance::None) if os_process(method) => dynamic(
                usize::from(method.starts_with("spawn")),
                &["path", "file", "command", "cmd"],
                false,
            )
            .then_some(Api::OsProcess),
            ("asyncio", ["create_subprocess_shell" | "create_subprocess_exec"], Instance::None) => {
                path(&["cmd", "program"]).then_some(Api::Asyncio)
            }
            ("builtins" | "io", ["open"], Instance::None) => {
                path(&["file"]).then_some(Api::BuiltinOpen)
            }
            ("pathlib", [method], Instance::Path { dynamic: root }) if pathlib_io(method) => (root
                || matches!(
                    origin.members[0],
                    "rename" | "replace" | "symlink_to" | "hardlink_to" | "glob" | "rglob"
                ) && path(&["target"]))
            .then_some(Api::Pathlib),
            (
                "shutil",
                [
                    "copy" | "copy2" | "copyfile" | "copytree" | "move" | "rmtree"
                    | "unpack_archive",
                ],
                Instance::None,
            ) => (path(&["src", "path", "filename"])
                || origin.members[0] != "rmtree" && dynamic(1, &["dst", "extract_dir"], false))
            .then_some(Api::Shutil),
            ("tarfile", ["open"], Instance::None) => path(&["name"]).then_some(Api::Tarfile),
            ("zipfile", ["ZipFile"], Instance::None) => path(&["file"]).then_some(Api::Zipfile),
            ("git", ["Repo"] | ["Repo", "init"], Instance::None) => {
                path(&["path"]).then_some(Api::GitPython)
            }
            ("git", ["Repo", "clone_from"], Instance::None) => {
                dynamic(1, &["to_path"], false).then_some(Api::GitPython)
            }
            ("git", ["index", "add"], Instance::Repo) => {
                dynamic(0, &["items"], true).then_some(Api::GitPython)
            }
            ("git", ["git", "add"], Instance::Repo) => children(args)
                .filter(|arg| arg.kind() != "comment")
                .any(|arg| self.dynamic(arg, true))
                .then_some(Api::GitPython),
            _ => None,
        }
        .filter(|api| api.python() == self.python)
    }
}

struct WrapperSummary {
    api: Api,
    parameters: u32,
}

pub(super) fn js_this_method<'tree, 'text>(
    callee: Node<'tree>,
    text: impl Fn(Node<'tree>) -> &'text str,
) -> Option<Node<'tree>> {
    if callee.kind() != "member_expression"
        || callee.child_by_field_name("object")?.kind() != "this"
    {
        return None;
    }
    let property = callee.child_by_field_name("property")?;
    let name = text(property);
    let owner = parent_nodes(callee).find(|node| callable_scope(node.kind()))?;
    if owner.kind() != "method_definition" || name == "constructor" {
        return None;
    }
    let body = owner.parent().filter(|node| node.kind() == "class_body")?;
    let class = body.parent()?;
    if children(class).any(|node| node.kind() == "class_heritage") {
        return None;
    }
    let mut methods = children(body).filter(|node| {
        node.child_by_field_name("name")
            .or_else(|| node.child_by_field_name("property"))
            .is_some_and(|key| text(key) == name)
    });
    let target = methods.next()?;
    if target.kind() != "method_definition"
        || methods.next().is_some()
        || [target, owner].iter().any(|method| {
            let mut cursor = method.walk();
            method
                .children(&mut cursor)
                .any(|node| matches!(node.kind(), "static" | "get" | "set" | "decorator"))
        })
    {
        return None;
    }
    let mut cursor = target.walk();
    let private = property.kind() == "private_property_identifier"
        || target
            .children(&mut cursor)
            .any(|node| node.kind() == "accessibility_modifier" && text(node) == "private");
    if !private && parent_nodes(class).any(|node| node.kind() == "export_statement") {
        return None;
    }
    Some(target)
}

pub(super) fn non_shell_binary(value: &str) -> bool {
    let name = value.to_ascii_lowercase();
    matches!(
        name.strip_suffix(".exe").unwrap_or(&name),
        "git"
            | "go"
            | "gofmt"
            | "adb"
            | "kubectl"
            | "helm"
            | "cargo"
            | "rustc"
            | "rustfmt"
            | "rg"
            | "grep"
            | "cat"
            | "ls"
            | "cp"
            | "mv"
            | "mkdir"
            | "rm"
            | "zip"
            | "unzip"
            | "gzip"
            | "gunzip"
            | "diff"
            | "patch"
            | "stat"
            | "file"
            | "wc"
            | "head"
            | "tail"
            | "sort"
            | "uniq"
            | "tr"
            | "cut"
            | "echo"
            | "printf"
            | "uname"
            | "whoami"
            | "pwd"
            | "date"
            | "dirname"
            | "basename"
            | "realpath"
            | "readlink"
            | "sha256sum"
            | "shasum"
            | "md5sum"
            | "openssl"
            | "cosign"
            | "gpg"
            | "gh"
            | "jq"
            | "docker"
            | "podman"
            | "ffmpeg"
            | "ffprobe"
            | "clang"
            | "gcc"
            | "protoc"
            | "xcodebuild"
            | "simctl"
            | "curl"
            | "wget"
            | "pdftotext"
            | "sqlite3"
            | "true"
            | "false"
            | "test"
    )
}

pub(super) fn pathlib_io(method: &str) -> bool {
    matches!(
        method,
        "open"
            | "read_text"
            | "read_bytes"
            | "write_text"
            | "write_bytes"
            | "unlink"
            | "rmdir"
            | "mkdir"
            | "rename"
            | "replace"
            | "touch"
            | "symlink_to"
            | "hardlink_to"
            | "glob"
            | "rglob"
            | "iterdir"
    )
}

pub(super) fn os_file_paths(method: &str) -> Option<(&'static str, Option<&'static str>)> {
    match method {
        "rename" | "replace" | "symlink" | "link" => Some(("src", Some("dst"))),
        "remove" | "unlink" | "rmdir" | "mkdir" | "makedirs" | "open" | "listdir" | "scandir"
        | "chmod" => Some(("path", None)),
        "walk" => Some(("top", None)),
        _ => None,
    }
}

pub(super) fn additional_python_path(module: &str, method: &str) -> Option<&'static str> {
    match (module, method) {
        ("aiofiles", "open") => Some("file"),
        ("openpyxl", "load_workbook") | ("codecs", "open") => Some("filename"),
        ("PIL.Image", "open") => Some("fp"),
        ("sqlite3", "connect") => Some("database"),
        ("tarfile", "TarFile" | "TarFile.open") => Some("name"),
        _ => None,
    }
}

pub(super) fn python_context(node: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    let item = node
        .parent()
        .filter(|parent| parent.kind() == "with_item")?;
    let statement = item
        .parent()?
        .parent()
        .filter(|parent| parent.kind() == "with_statement")?;
    Some((
        children(node).find(|child| Some(*child) != node.child_by_field_name("alias"))?,
        statement.child_by_field_name("body")?,
    ))
}

pub(super) fn python_file_api(module: &str, name: &str) -> bool {
    matches!(
        (module, name),
        (
            "shutil",
            "copy" | "copy2" | "copyfile" | "copytree" | "move" | "rmtree" | "unpack_archive"
        ) | ("tarfile", "open")
            | ("zipfile", "ZipFile")
            | ("git", "Repo")
    )
}

pub(super) fn os_process(method: &str) -> bool {
    matches!(
        method,
        "system"
            | "popen"
            | "execl"
            | "execle"
            | "execlp"
            | "execlpe"
            | "execv"
            | "execve"
            | "execvp"
            | "execvpe"
            | "spawnl"
            | "spawnle"
            | "spawnlp"
            | "spawnlpe"
            | "spawnv"
            | "spawnve"
            | "spawnvp"
            | "spawnvpe"
    )
}

pub(super) fn js_file_paths(module: &str, method: &str) -> Option<usize> {
    Some(match (module, method) {
        ("fs-extra", "copy" | "copySync" | "move" | "moveSync") => 2,
        (
            "fs-extra",
            "outputFile" | "outputFileSync" | "writeJson" | "writeJsonSync" | "readJson"
            | "readJsonSync" | "remove" | "removeSync" | "ensureDir" | "ensureDirSync"
            | "ensureFile" | "ensureFileSync",
        ) => 1,
        ("fs" | "fs/promises" | "fs-extra", method) => match method {
            "rename" | "renameSync" | "copyFile" | "copyFileSync" | "cp" | "cpSync" | "symlink"
            | "symlinkSync" | "link" | "linkSync" => 2,
            "readFile" | "readFileSync" | "writeFile" | "writeFileSync" | "appendFile"
            | "appendFileSync" | "open" | "openSync" | "access" | "accessSync" | "readdir"
            | "readdirSync" | "rm" | "rmSync" | "unlink" | "unlinkSync" | "mkdir" | "mkdirSync"
            | "stat" | "statSync" | "lstat" | "lstatSync" | "realpath" | "realpathSync"
            | "createReadStream" | "createWriteStream" | "chmod" | "chmodSync" | "chown"
            | "chownSync" | "truncate" | "truncateSync" | "opendir" | "opendirSync"
            | "existsSync" => 1,
            _ => return None,
        },
        _ => return None,
    })
}
