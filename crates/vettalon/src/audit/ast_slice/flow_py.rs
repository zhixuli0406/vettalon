use std::collections::BTreeMap;
use std::path::Path;
use std::rc::Rc;

use tree_sitter::Node;

use super::super::sink_catalog::{
    PythonFile, additional_python_path, non_shell_binary, os_file_paths, os_process, pathlib_io,
    python_annotation, python_context, python_dominates, python_file_api, python_member_targets,
    python_targets,
};
use super::source::{Module, NodeKey, Slice, children, python_method_class, python_receiver};
use super::{Classification as Class, Deadline, Family, IncompleteReason as Reason, Step};

type Result<T> = std::result::Result<T, Reason>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Value {
    String,
    SelfReceiver,
    Sequence {
        kind: SequenceKind,
        executable: Atom,
        tainted: bool,
        unknown: bool,
        literals: bool,
        git_operands: bool,
    },
    Dict {
        tainted: bool,
        unknown: bool,
    },
    Input,
    Unknown,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SequenceKind {
    List,
    Tuple,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Atom {
    Literal,
    NonShellBinary,
    Empty,
    Input,
    Unknown,
}

impl Value {
    fn atom(self) -> Atom {
        match self {
            Self::String => Atom::Literal,
            Self::Input => Atom::Input,
            _ => Atom::Unknown,
        }
    }

    fn mutable(self) -> bool {
        matches!(
            self,
            Self::Sequence {
                kind: SequenceKind::List,
                ..
            } | Self::Dict { .. }
        )
    }
}

#[derive(Clone, Copy)]
enum Binding<'a> {
    Missing,
    Unknown,
    Parameter(Option<Node<'a>>),
    Assignment(Node<'a>),
    ParameterUpdate(Node<'a>, bool),
    Import(&'a str, Option<&'a str>),
    DottedImport(&'a str),
    Function(Node<'a>),
    Class(Node<'a>),
}

#[derive(Clone, Copy)]
struct Scope<'a> {
    slice: &'a Slice,
    path: &'a Path,
    module: &'a Module,
    function: Option<Node<'a>>,
    class: Option<Node<'a>>,
}

impl<'a> Scope<'a> {
    fn at(
        slice: &'a Slice,
        path: &'a Path,
        module: &'a Module,
        mut node: Node<'a>,
    ) -> Option<Self> {
        let mut function = None;
        let definition_site = node.kind() == "function_definition";
        while let Some(parent) = node.parent() {
            match parent.kind() {
                "function_definition"
                    if function.is_none() && field(parent, "body") == Some(node) =>
                {
                    function = Some(parent)
                }
                "class_definition" if function.is_none() && !definition_site => return None,
                "lambda"
                | "list_comprehension"
                | "set_comprehension"
                | "dictionary_comprehension"
                | "generator_expression" => return None,
                _ => {}
            }
            node = parent;
        }
        Some(Self {
            slice,
            path,
            module,
            function,
            class: function.and_then(python_method_class),
        })
    }

    fn body(self) -> Node<'a> {
        self.function
            .and_then(|node| node.child_by_field_name("body"))
            .unwrap_or_else(|| self.module.tree.root_node())
    }

    fn text(self, node: Node<'a>) -> &'a str {
        self.module.text(node)
    }

    fn step(self, node: Node<'a>) -> Step {
        Step {
            path: self
                .path
                .to_string_lossy()
                .replace(std::path::MAIN_SEPARATOR, "/"),
            line: node.start_position().row + 1,
            byte_start: node.start_byte(),
            byte_end: node.end_byte(),
            symbol: super::super::src_io::clip_label(if node.kind() == "identifier" {
                self.text(node).to_owned()
            } else {
                node.kind().to_owned()
            }),
        }
    }
}

fn field<'a>(node: Node<'a>, name: &str) -> Option<Node<'a>> {
    node.child_by_field_name(name)
}

fn parameters(function: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    field(function, "parameters").into_iter().flat_map(children)
}

fn parameter(node: Node<'_>) -> Option<(Node<'_>, Option<Node<'_>>)> {
    match node.kind() {
        "identifier" => Some((node, None)),
        "default_parameter" => Some((field(node, "name")?, field(node, "value"))),
        "typed_parameter" => Some((children(node).next()?, None)),
        "typed_default_parameter" => Some((field(node, "name")?, field(node, "value"))),
        _ => None,
    }
    .filter(|(name, _)| name.kind() == "identifier")
}

fn walk<'a>(
    node: Node<'a>,
    deadline: Deadline,
    visit: &mut impl FnMut(Node<'a>) -> bool,
) -> Result<()> {
    deadline.check()?;
    if visit(node) {
        for child in children(node) {
            walk(child, deadline, visit)?;
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct BindingSite {
    order: usize,
    node: NodeKey,
    global: bool,
}

#[derive(Default)]
pub(super) struct BindingSites {
    names: BTreeMap<String, Vec<BindingSite>>,
    wildcards: Vec<BindingSite>,
}

impl<'a> Scope<'a> {
    fn binding_sites(self, body: Node<'a>, deadline: Deadline) -> Result<Rc<BindingSites>> {
        deadline.check()?;
        if let Some(sites) = self.module.python_bindings.borrow().get(&body.id()) {
            return Ok(Rc::clone(sites));
        }
        let mut sites = BindingSites::default();
        let mut pending = vec![body];
        let mut order = 0;
        while let Some(node) = pending.pop() {
            deadline.check()?;
            order += 1;
            let mut names = BTreeMap::new();
            match node.kind() {
                "function_definition" | "class_definition" | "decorated_definition" => {
                    let definition = field(node, "definition").unwrap_or(node);
                    if let Some(name) = field(definition, "name") {
                        names.insert(self.text(name), false);
                    }
                    if self.function.is_none() {
                        walk(node, deadline, &mut |part| {
                            if part.kind() == "global_statement" {
                                for id in children(part).filter(|id| id.kind() == "identifier") {
                                    names.insert(self.text(id), true);
                                }
                                return false;
                            }
                            true
                        })?;
                    }
                }
                "import_statement" | "import_from_statement" => {
                    let from = field(node, "module_name");
                    for item in children(node).filter(|item| Some(*item) != from) {
                        deadline.check()?;
                        if item.kind() == "wildcard_import" {
                            sites.wildcards.push(BindingSite {
                                order,
                                node: node.into(),
                                global: false,
                            });
                        }
                        let imported = field(item, "name").unwrap_or(item);
                        if matches!(imported.kind(), "dotted_name" | "identifier") {
                            let spec = self.text(imported);
                            let name = field(item, "alias")
                                .map(|alias| self.text(alias))
                                .unwrap_or_else(|| spec.split('.').next().unwrap_or(spec));
                            names.insert(name, false);
                        }
                    }
                }
                _ => {
                    if matches!(
                        node.kind(),
                        "assignment"
                            | "augmented_assignment"
                            | "global_statement"
                            | "nonlocal_statement"
                            | "delete_statement"
                            | "for_statement"
                            | "for_in_clause"
                            | "named_expression"
                            | "as_pattern"
                            | "except_clause"
                            | "case_clause"
                    ) {
                        names.extend(
                            python_targets(node)
                                .into_iter()
                                .map(|name| (self.text(name), false)),
                        );
                    }
                    let start = pending.len();
                    pending.extend(children(node));
                    pending[start..].reverse();
                }
            }
            for (name, global) in names {
                sites
                    .names
                    .entry(name.to_owned())
                    .or_default()
                    .push(BindingSite {
                        order,
                        node: node.into(),
                        global,
                    });
            }
        }
        let sites = Rc::new(sites);
        self.module
            .python_bindings
            .borrow_mut()
            .insert(body.id(), Rc::clone(&sites));
        Ok(sites)
    }

    fn local_binding(self, name: &str, before: usize, deadline: Deadline) -> Result<Binding<'a>> {
        let body = self.body();
        let mut result = Binding::Missing;
        let mut record = |binding| {
            result = match (result, binding) {
                (Binding::Missing, Binding::ParameterUpdate(_, _)) => Binding::Unknown,
                (Binding::Missing, binding) => binding,
                (Binding::Parameter(_), update @ Binding::ParameterUpdate(_, _)) => update,
                _ => Binding::Unknown,
            };
        };
        if let Some(function) = self.function {
            for param in parameters(function) {
                deadline.check()?;
                if let Some((identifier, _)) = parameter(param) {
                    if self.text(identifier) == name {
                        record(Binding::Parameter(python_annotation(param)));
                    }
                } else {
                    record(Binding::Unknown);
                }
            }
        }
        let sites = self.binding_sites(body, deadline)?;
        let assigned = sites.names.get(name).map_or(&[][..], Vec::as_slice);
        let mut named = assigned.iter().peekable();
        let mut wildcard = sites.wildcards.iter().peekable();
        while let Some(site) = match (named.peek(), wildcard.peek()) {
            (Some(left), Some(right)) if left.order <= right.order => named.next(),
            (_, Some(_)) => wildcard.next(),
            (Some(_), None) => named.next(),
            (None, None) => None,
        } {
            deadline.check()?;
            let node = self.module.node(site.node).ok_or(Reason::ParseError)?;
            let stable = python_dominates(node, body, before);
            match node.kind() {
                "function_definition" | "class_definition" | "decorated_definition" => {
                    let definition = field(node, "definition").unwrap_or(node);
                    if field(definition, "name").is_some_and(|n| self.text(n) == name) {
                        record(match (stable, definition.kind()) {
                            (true, "function_definition") => Binding::Function(definition),
                            (true, "class_definition") if node == definition => {
                                Binding::Class(definition)
                            }
                            _ => Binding::Unknown,
                        });
                    }
                    if site.global {
                        record(Binding::Unknown);
                    }
                }
                "import_statement" | "import_from_statement" => {
                    let from = field(node, "module_name");
                    for item in children(node).filter(|item| Some(*item) != from) {
                        deadline.check()?;
                        if item.kind() == "wildcard_import" {
                            let Some(spec) = from.map(|from| self.text(from)) else {
                                record(Binding::Unknown);
                                continue;
                            };
                            let exports = self
                                .slice
                                .imports
                                .get(&(self.path.to_owned(), spec.to_owned()))
                                .and_then(|target| self.slice.python_wildcard_exports.get(target));
                            match exports {
                                Some(exports) if stable && exports.contains(name) => {
                                    if let Some(export) = exports.get(name) {
                                        record(Binding::Import(spec, Some(export.as_str())));
                                    }
                                }
                                Some(exports) if !exports.contains(name) => {}
                                _ => record(Binding::Unknown),
                            }
                            continue;
                        }
                        let imported = field(item, "name").unwrap_or(item);
                        if !matches!(imported.kind(), "dotted_name" | "identifier") {
                            continue;
                        }
                        let spec = self.text(imported);
                        let alias = field(item, "alias").map(|n| self.text(n));
                        let bound = alias.unwrap_or_else(|| spec.split('.').next().unwrap_or(spec));
                        if bound == name {
                            record(if !stable {
                                Binding::Unknown
                            } else if from.is_none() && alias.is_none() && spec.contains('.') {
                                Binding::DottedImport(spec)
                            } else if let Some(from) = from {
                                Binding::Import(self.text(from), Some(spec))
                            } else {
                                Binding::Import(spec, None)
                            });
                        }
                    }
                }
                "assignment"
                | "augmented_assignment"
                | "global_statement"
                | "nonlocal_statement"
                | "delete_statement"
                | "for_statement"
                | "for_in_clause"
                | "named_expression"
                | "as_pattern"
                | "except_clause"
                | "case_clause" => {
                    if node.kind() == "assignment"
                        && field(node, "left").is_some_and(|target| target.kind() == "identifier")
                        && let Some(rhs) = field(node, "right")
                    {
                        let mut input = false;
                        walk(rhs, deadline, &mut |part| {
                            input |= part.kind() == "identifier" && self.text(part) == name;
                            !input
                        })?;
                        if input
                            && matches!(rhs.kind(), "call" | "binary_operator")
                            && self.function.is_some()
                        {
                            if rhs.end_byte() <= before {
                                record(Binding::ParameterUpdate(rhs, stable));
                            } else if !rhs.byte_range().contains(&before) {
                                record(Binding::Unknown);
                            }
                        } else if stable {
                            record(Binding::Assignment(rhs));
                        } else {
                            record(Binding::Unknown);
                        }
                    } else if let Some((value, block)) = python_context(node)
                        && block.start_byte() <= before
                        && before < block.end_byte()
                    {
                        record(Binding::Assignment(value));
                    } else {
                        record(Binding::Unknown);
                    }
                }
                _ => {}
            }
        }
        Ok(result)
    }

    fn binding(self, name: &str, before: usize, deadline: Deadline) -> Result<(Self, Binding<'a>)> {
        let mut scope = self;
        let mut offset = before;
        loop {
            let local = scope.local_binding(name, offset, deadline)?;
            let Some(function) = scope.function else {
                return Ok((scope, local));
            };
            if !matches!(local, Binding::Missing) {
                return Ok((scope, local));
            }
            scope = match Self::at(self.slice, self.path, self.module, function) {
                Some(parent) => parent,
                None => return Ok((scope, Binding::Unknown)),
            };
            offset = function.start_byte();
        }
    }
}

#[derive(Default)]
struct Args<'a> {
    positional: Vec<Node<'a>>,
    keywords: BTreeMap<&'a str, Node<'a>>,
}

fn python_git_operands(scope: Scope<'_>, argv: &[Node<'_>]) -> bool {
    if let [program, command, separator, ..] = argv {
        matches!(
            simple_python_key(scope.text(*program)),
            Some("git" | "git.exe")
        ) && simple_python_key(scope.text(*command)) == Some("status")
            && simple_python_key(scope.text(*separator)) == Some("--")
    } else {
        false
    }
}

impl<'a> Args<'a> {
    fn read(scope: Scope<'a>, call: Node<'a>, deadline: Deadline) -> Result<Option<Self>> {
        let mut args = Self::default();
        for node in field(call, "arguments").into_iter().flat_map(children) {
            deadline.check()?;
            match node.kind() {
                "comment" => {}
                "keyword_argument" => {
                    let (Some(name), Some(value)) = (field(node, "name"), field(node, "value"))
                    else {
                        return Ok(None);
                    };
                    if args.keywords.insert(scope.text(name), value).is_some() {
                        return Ok(None);
                    }
                }
                "list_splat" | "dictionary_splat" | "generator_expression" => return Ok(None),
                _ => args.positional.push(node),
            }
        }
        Ok(Some(args))
    }

    fn get(&self, index: usize, keyword: &str) -> Option<Node<'a>> {
        match (self.positional.get(index), self.keywords.get(keyword)) {
            (Some(node), None) | (None, Some(node)) => Some(*node),
            _ => None,
        }
    }
}

struct Flow<'a> {
    slice: &'a Slice,
    family: Family,
    deadline: Deadline,
    active: Vec<(&'a Path, usize)>,
    candidates: usize,
    uncertain: bool,
    best: (Class, Vec<Step>),
}

type Values<'a> = BTreeMap<(usize, &'a str), Value>;

fn plain_string(node: Node<'_>) -> bool {
    node.kind() == "string"
        && children(node).all(|n| match n.kind() {
            "string_start" | "string_end" => true,
            "string_content" => n.named_child_count() == 0,
            _ => false,
        })
}

fn decorated(node: Node<'_>) -> bool {
    node.parent()
        .is_some_and(|parent| parent.kind() == "decorated_definition")
}

fn python_async(node: Node<'_>) -> bool {
    node.child(0).is_some_and(|token| token.kind() == "async")
}

fn python_return(node: Node<'_>) -> Option<Node<'_>> {
    (node.kind() == "return_statement")
        .then(|| children(node).next())
        .flatten()
}

fn only_python_expression(statement: Node<'_>) -> Option<Node<'_>> {
    if statement.kind() != "expression_statement" {
        return None;
    }
    let mut expressions = children(statement).filter(|node| node.kind() != "comment");
    match (expressions.next(), expressions.next()) {
        (Some(node), None) => Some(node),
        _ => None,
    }
}

fn only_python_statement(block: Node<'_>) -> Option<Node<'_>> {
    let mut statements = children(block);
    match (statements.next(), statements.next()) {
        (Some(statement), None) => Some(statement),
        _ => None,
    }
}

fn python_guard_prelude(statements: &[Node<'_>], allowed: Node<'_>) -> bool {
    statements.iter().all(|statement| {
        if statement.kind() == "expression_statement"
            && let Some(assignment) = children(*statement)
                .next()
                .filter(|node| node.kind() == "assignment")
            && field(assignment, "left").is_some_and(|target| target.kind() == "identifier")
            && let Some(value) = field(assignment, "right")
        {
            value == allowed || matches!(value.kind(), "string" | "identifier" | "true" | "false")
        } else {
            false
        }
    })
}

fn simple_python_key(raw: &str) -> Option<&str> {
    let quote = raw.chars().next().filter(|ch| matches!(ch, '\'' | '"'))?;
    let contents = raw.strip_prefix(quote)?.strip_suffix(quote)?;
    (!contents.contains(['\\', '\'', '"'])).then_some(contents)
}

impl From<Atom> for Value {
    fn from(atom: Atom) -> Self {
        match atom {
            Atom::Literal | Atom::NonShellBinary => Self::String,
            Atom::Input => Self::Input,
            Atom::Unknown | Atom::Empty => Self::Unknown,
        }
    }
}

impl<'a> Flow<'a> {
    fn only_read(
        &self,
        scope: Scope<'a>,
        name: &str,
        read: Node<'a>,
        declaration: Option<Node<'a>>,
    ) -> Result<bool> {
        let mut stable = true;
        walk(scope.body(), self.deadline, &mut |node| {
            if node.kind() == "identifier"
                && scope.text(node) == name
                && node != read
                && Some(node) != declaration
            {
                stable = false;
            }
            stable
        })?;
        Ok(stable)
    }

    fn indexed_value(
        &self,
        scope: Scope<'a>,
        container: Node<'a>,
        key: Node<'a>,
        default: Option<Node<'a>>,
        values: &Values<'a>,
        depth: usize,
    ) -> Result<Value> {
        if !plain_string(key) && key.kind() != "integer" {
            return Ok(Value::Unknown);
        }
        if self.value(scope, container, values, depth + 1)? == Value::Input {
            return Ok(Value::Input);
        }
        let (owner, source) = if container.kind() == "identifier" {
            let (owner, Binding::Assignment(rhs)) =
                scope.binding(scope.text(container), container.start_byte(), self.deadline)?
            else {
                return Ok(Value::Unknown);
            };
            let declaration = rhs.parent().and_then(|parent| field(parent, "left"));
            if matches!(rhs.kind(), "dictionary" | "list")
                && !self.only_read(owner, scope.text(container), container, declaration)?
            {
                return Ok(Value::Unknown);
            }
            (owner, rhs)
        } else {
            (scope, container)
        };
        if source.kind() == "dictionary" && plain_string(key) {
            let Some(key) = simple_python_key(scope.text(key)) else {
                return Ok(Value::Unknown);
            };
            let mut selected = None;
            for pair in children(source) {
                self.deadline.check()?;
                let Some((candidate, value)) = field(pair, "key").zip(field(pair, "value")) else {
                    return Ok(Value::Unknown);
                };
                let Some(candidate) = simple_python_key(owner.text(candidate)) else {
                    return Ok(Value::Unknown);
                };
                if candidate == key {
                    selected = Some(value);
                }
            }
            return match selected {
                Some(value) => self.value(owner, value, values, depth + 1),
                None => default.map_or(Ok(Value::Unknown), |arg| {
                    self.value(scope, arg, values, depth + 1)
                }),
            };
        }
        if matches!(source.kind(), "list" | "tuple")
            && key.kind() == "integer"
            && let Ok(index) = scope.text(key).parse::<usize>()
        {
            let mut result = None;
            for (position, member) in children(source).enumerate() {
                self.deadline.check()?;
                if member.kind() == "list_splat" {
                    return Ok(Value::Unknown);
                }
                if index == position {
                    result = Some(member);
                }
            }
            if let Some(member) = result {
                return self.value(owner, member, values, depth + 1);
            }
        }
        Ok(Value::Unknown)
    }

    fn returned_input(
        &self,
        caller: Scope<'a>,
        call: Node<'a>,
        values: &Values<'a>,
        depth: usize,
    ) -> Result<Value> {
        let awaited = call.kind() == "await";
        let call = if awaited {
            children(call).next().unwrap_or(call)
        } else {
            call
        };
        let Some(function) = field(call, "function") else {
            return Ok(Value::Unknown);
        };
        let Some((target, definition, hops)) = self.target(caller, function)? else {
            return Ok(Value::Unknown);
        };
        if decorated(definition) || hops > 2 || python_async(definition) != awaited {
            return Ok(Value::Unknown);
        }
        let Some(bindings) = self.bound_arguments(caller, call, target, definition)? else {
            return Ok(Value::Unknown);
        };
        let scope = Scope {
            function: Some(definition),
            class: python_method_class(definition),
            ..target
        };
        let mut forwarded = values.clone();
        for (name, arg) in bindings {
            forwarded.insert(
                (definition.id(), name),
                self.value(caller, arg, values, depth + 1)?,
            );
        }
        let mut statements = vec![scope.body()];
        while let Some(statement) = statements.pop() {
            self.deadline.check()?;
            if matches!(
                statement.kind(),
                "function_definition" | "class_definition" | "decorated_definition" | "lambda"
            ) {
                continue;
            }
            if let Some(result) = python_return(statement)
                && self.value(scope, result, &forwarded, depth + 1)? == Value::Input
            {
                return Ok(Value::Input);
            }
            statements.extend(children(statement));
        }
        Ok(Value::Unknown)
    }

    fn executable(&self, scope: Scope<'a>, node: Node<'a>, value: Value) -> Atom {
        if node.kind() == "string"
            && value == Value::String
            && let Some(binary) = simple_python_key(scope.text(node))
            && non_shell_binary(binary)
        {
            Atom::NonShellBinary
        } else {
            value.atom()
        }
    }

    fn list_updates(
        &self,
        scope: Scope<'a>,
        read: Node<'a>,
        declaration: Node<'a>,
        mut result: Value,
        values: &Values<'a>,
        depth: usize,
    ) -> Result<Value> {
        let Some(assignment) = declaration
            .parent()
            .and_then(|assignment| assignment.parent())
        else {
            return Ok(Value::Unknown);
        };
        let Some(block) = assignment.parent() else {
            return Ok(Value::Unknown);
        };
        let mut use_site = read;
        while let Some(parent) = use_site.parent() {
            if parent == block {
                break;
            }
            if matches!(
                parent.kind(),
                "function_definition" | "lambda" | "class_definition"
            ) {
                return Ok(Value::Unknown);
            }
            use_site = parent;
        }
        if use_site.parent() != Some(block) {
            return Ok(Value::Unknown);
        }
        let name = scope.text(declaration);
        let mut allowed = vec![declaration, read];
        let mut pending: Vec<_> = children(block)
            .filter(|stmt| {
                assignment.end_byte() <= stmt.start_byte()
                    && stmt.start_byte() <= use_site.start_byte()
            })
            .map(|stmt| (stmt, false))
            .collect();
        pending.reverse();
        while let Some((statement, conditional)) = pending.pop() {
            self.deadline.check()?;
            if statement.end_byte() > read.start_byte()
                && statement != use_site
                && !matches!(
                    statement.kind(),
                    "block" | "try_statement" | "if_statement" | "for_statement"
                )
            {
                continue;
            }
            if matches!(
                statement.kind(),
                "block"
                    | "if_statement"
                    | "elif_clause"
                    | "else_clause"
                    | "for_statement"
                    | "try_statement"
            ) {
                let mut nested: Vec<_> = children(statement)
                    .filter(|part| part.start_byte() < read.start_byte())
                    .map(|part| (part, conditional || statement.kind() != "block"))
                    .collect();
                nested.reverse();
                pending.extend(nested);
                continue;
            }
            let Some(call) = children(statement)
                .next()
                .filter(|node| node.kind() == "call")
            else {
                continue;
            };
            let Some(member) = field(call, "function").filter(|node| node.kind() == "attribute")
            else {
                continue;
            };
            let Some(receiver) = field(member, "object")
                .filter(|node| node.kind() == "identifier" && scope.text(*node) == name)
            else {
                continue;
            };
            let Some(method) = field(member, "attribute") else {
                return Ok(Value::Unknown);
            };
            let Some(args) = Args::read(scope, call, self.deadline)? else {
                return Ok(Value::Unknown);
            };
            let ([argument], true) = (args.positional.as_slice(), args.keywords.is_empty()) else {
                return Ok(Value::Unknown);
            };
            let value = self.value(scope, *argument, values, depth + 1)?;
            let (added, input, unresolved, constant) = match (scope.text(method), value) {
                ("append", value) => {
                    let atom = self.executable(scope, *argument, value);
                    (
                        atom,
                        atom == Atom::Input,
                        atom == Atom::Unknown,
                        matches!(atom, Atom::Literal | Atom::NonShellBinary),
                    )
                }
                ("extend", Value::Input) => (Atom::Input, true, false, false),
                (
                    "extend",
                    Value::Sequence {
                        executable,
                        tainted,
                        unknown,
                        literals,
                        ..
                    },
                ) => (executable, tainted, unknown, literals),
                _ => return Ok(Value::Unknown),
            };
            let Value::Sequence {
                kind,
                executable,
                tainted,
                unknown,
                literals,
                git_operands,
            } = result
            else {
                return Ok(Value::Unknown);
            };
            result = Value::Sequence {
                kind,
                executable: if executable == Atom::Empty && conditional {
                    Atom::Unknown
                } else if executable == Atom::Empty {
                    added
                } else {
                    executable
                },
                tainted: tainted || input,
                unknown: unknown || unresolved,
                literals: literals && constant,
                git_operands,
            };
            allowed.push(receiver);
        }
        let mut stable = true;
        walk(scope.body(), self.deadline, &mut |node| {
            if node.kind() == "identifier" && scope.text(node) == name && !allowed.contains(&node) {
                stable = false;
            }
            stable
        })?;
        Ok(if stable { result } else { Value::Unknown })
    }

    fn value(
        &self,
        scope: Scope<'a>,
        node: Node<'a>,
        values: &Values<'a>,
        depth: usize,
    ) -> Result<Value> {
        self.deadline.check()?;
        if depth >= 16 {
            return Ok(Value::Unknown);
        }
        Ok(match node.kind() {
            "string" if plain_string(node) && scope.text(node).starts_with(['\'', '"']) => {
                Value::String
            }
            "list" | "tuple" => {
                let mut items = children(node);
                let executable = if let Some(first) = items.next() {
                    if first.kind() == "list_splat" {
                        return Ok(Value::Unknown);
                    }
                    self.executable(scope, first, self.value(scope, first, values, depth + 1)?)
                } else {
                    Atom::Empty
                };
                let mut tainted = executable == Atom::Input;
                let mut unknown = executable == Atom::Unknown;
                let mut literals = matches!(
                    executable,
                    Atom::Literal | Atom::NonShellBinary | Atom::Empty
                );
                for item in items {
                    if matches!(item.kind(), "list_splat" | "dictionary_splat") {
                        return Ok(Value::Unknown);
                    }
                    let atom = self.value(scope, item, values, depth + 1)?.atom();
                    tainted |= atom == Atom::Input;
                    unknown |= atom == Atom::Unknown;
                    literals &= atom == Atom::Literal;
                }
                Value::Sequence {
                    kind: if node.kind() == "list" {
                        SequenceKind::List
                    } else {
                        SequenceKind::Tuple
                    },
                    executable,
                    tainted,
                    unknown,
                    literals,
                    git_operands: python_git_operands(
                        scope,
                        &children(node).take(3).collect::<Vec<_>>(),
                    ),
                }
            }
            "dictionary" => {
                let mut tainted = false;
                let mut unknown = false;
                for item in children(node) {
                    if item.kind() != "pair" {
                        return Ok(Value::Unknown);
                    }
                    for part in children(item) {
                        let atom = self.value(scope, part, values, depth + 1)?.atom();
                        tainted |= atom == Atom::Input;
                        unknown |= atom == Atom::Unknown;
                    }
                }
                Value::Dict { tainted, unknown }
            }
            "binary_operator" if field(node, "operator").is_some_and(|op| op.kind() == "+") => {
                let Some((left, right)) = field(node, "left").zip(field(node, "right")) else {
                    return Ok(Value::Unknown);
                };
                let a = self.value(scope, left, values, depth + 1)?;
                let b = self.value(scope, right, values, depth + 1)?;
                match (a, b) {
                    (Value::String, Value::String) => Value::String,
                    (Value::String, Value::Input) | (Value::Input, Value::String) => Value::Input,
                    (
                        Value::Sequence {
                            kind,
                            executable,
                            tainted,
                            unknown,
                            literals,
                            git_operands,
                        },
                        Value::Sequence {
                            kind: right_kind,
                            executable: right_executable,
                            tainted: right_input,
                            unknown: right_unknown,
                            literals: right_literals,
                            git_operands: right_git_operands,
                        },
                    ) if kind == right_kind => Value::Sequence {
                        kind,
                        executable: if executable == Atom::Empty {
                            right_executable
                        } else {
                            executable
                        },
                        tainted: tainted || right_input,
                        unknown: unknown || right_unknown,
                        literals: literals && right_literals,
                        git_operands: git_operands
                            || executable == Atom::Empty && right_git_operands,
                    },
                    _ => Value::Unknown,
                }
            }
            "string" | "concatenated_string" => {
                let mut tainted = false;
                let mut unknown = false;
                for part in children(node) {
                    let value = match part.kind() {
                        "interpolation" if field(part, "format_specifier").is_none() => {
                            match field(part, "expression") {
                                Some(expr) => self.value(scope, expr, values, depth + 1)?,
                                None => Value::Unknown,
                            }
                        }
                        "string" | "concatenated_string" => {
                            self.value(scope, part, values, depth + 1)?
                        }
                        "string_start" | "string_end" | "string_content" => continue,
                        _ => Value::Unknown,
                    };
                    tainted |= value == Value::Input;
                    unknown |= !matches!(value, Value::Input | Value::String);
                }
                if tainted {
                    Value::Input
                } else if !unknown && node.kind() == "concatenated_string" {
                    Value::String
                } else {
                    Value::Unknown
                }
            }
            "subscript" => {
                let mut cursor = node.walk();
                let mut indexes = node.children_by_field_name("subscript", &mut cursor);
                let Some(container) = field(node, "value") else {
                    return Ok(Value::Unknown);
                };
                match (indexes.next(), indexes.next()) {
                    (Some(key), None) => {
                        self.indexed_value(scope, container, key, None, values, depth + 1)?
                    }
                    _ => Value::Unknown,
                }
            }
            "attribute" => {
                if let Some((owner, rhs)) = self.constructor_attribute(scope, node)? {
                    self.value(owner, rhs, &Values::new(), depth + 1)?
                } else if let Some(object) = field(node, "object")
                    && self.value(scope, object, values, depth + 1)? == Value::Input
                {
                    Value::Input
                } else {
                    Value::Unknown
                }
            }
            "binary_operator" if field(node, "operator").is_some_and(|op| op.kind() == "/") => {
                let Some((left, right)) = field(node, "left").zip(field(node, "right")) else {
                    return Ok(Value::Unknown);
                };
                if self.path_value(scope, left)?.is_none() {
                    return Ok(Value::Unknown);
                }
                match (
                    self.value(scope, left, values, depth + 1)?,
                    self.value(scope, right, values, depth + 1)?,
                ) {
                    (Value::Input, _) | (_, Value::Input) => Value::Input,
                    (Value::String, Value::String) => Value::String,
                    _ => Value::Unknown,
                }
            }
            "call" => {
                let Some(callee) = field(node, "function") else {
                    return Ok(Value::Unknown);
                };
                if self.api(scope, callee)? == Some(("builtins", "str"))
                    && let Some(args) = Args::read(scope, node, self.deadline)?
                    && let ([part], true) = (args.positional.as_slice(), args.keywords.is_empty())
                {
                    self.value(scope, *part, values, depth + 1)?.atom().into()
                } else if let Some(object) = Self::method(scope, node, "get")
                    && let Some(args) = Args::read(scope, node, self.deadline)?
                    && args.keywords.is_empty()
                    && let [key] | [key, _] = args.positional.as_slice()
                {
                    self.indexed_value(
                        scope,
                        object,
                        *key,
                        args.positional.get(1).copied(),
                        values,
                        depth + 1,
                    )?
                } else if self.os_path_api(scope, callee)?.is_some_and(|method| {
                    matches!(method, "join" | "abspath" | "realpath" | "normpath")
                }) {
                    let Some(args) = Args::read(scope, node, self.deadline)? else {
                        return Ok(Value::Unknown);
                    };
                    let mut tainted = false;
                    let mut literal = !args.positional.is_empty() && args.keywords.is_empty();
                    for component in args.positional {
                        let value = self.value(scope, component, values, depth + 1)?;
                        tainted |= value == Value::Input;
                        literal &= value == Value::String;
                    }
                    if tainted {
                        Value::Input
                    } else if literal {
                        Value::String
                    } else {
                        Value::Unknown
                    }
                } else if let Some(path) = self.path_value(scope, node)? {
                    self.value(scope, path, values, depth + 1)?
                } else {
                    self.returned_input(scope, node, values, depth + 1)?
                }
            }
            "await" => self.returned_input(scope, node, values, depth + 1)?,
            "identifier" => {
                let name = scope.text(node);
                let (owner, binding) = scope.binding(name, node.start_byte(), self.deadline)?;
                match binding {
                    Binding::Parameter(_) => {
                        let value = owner
                            .function
                            .and_then(|function| values.get(&(function.id(), name)))
                            .copied()
                            .unwrap_or_else(|| {
                                if owner
                                    .function
                                    .and_then(|function| python_receiver(owner.module, function))
                                    .is_some_and(|first| owner.text(first) == name)
                                {
                                    Value::SelfReceiver
                                } else if values.is_empty() {
                                    Value::Input
                                } else {
                                    Value::Unknown
                                }
                            });
                        if value.mutable() && !self.only_read(owner, name, node, None)? {
                            Value::Unknown
                        } else {
                            value
                        }
                    }
                    Binding::ParameterUpdate(rhs, dominates) => {
                        let updated = self.value(owner, rhs, values, depth + 1)?;
                        if dominates || updated == Value::Input {
                            updated
                        } else if values.is_empty() {
                            Value::Input
                        } else {
                            owner
                                .function
                                .and_then(|function| values.get(&(function.id(), name)))
                                .copied()
                                .filter(|input| *input == Value::Input)
                                .unwrap_or(Value::Unknown)
                        }
                    }
                    Binding::Assignment(rhs) => {
                        let result = self.value(owner, rhs, values, depth + 1)?;
                        let declaration = rhs.parent().and_then(|parent| field(parent, "left"));
                        if let Value::Sequence {
                            kind: SequenceKind::List,
                            ..
                        } = result
                            && let Some(declaration) = declaration
                            && !self.only_read(owner, name, node, Some(declaration))?
                        {
                            self.list_updates(owner, node, declaration, result, values, depth)?
                        } else if result.mutable()
                            && !self.only_read(owner, name, node, declaration)?
                        {
                            Value::Unknown
                        } else {
                            result
                        }
                    }
                    _ if self
                        .iteration_source(scope, node)
                        .is_some_and(|(_, source)| {
                            source.kind() == "identifier"
                                && matches!(
                                    scope.binding(
                                        scope.text(source),
                                        source.start_byte(),
                                        self.deadline
                                    ),
                                    Ok((_, Binding::Parameter(_)))
                                )
                        }) =>
                    {
                        Value::Input
                    }
                    _ => Value::Unknown,
                }
            }
            "parenthesized_expression" => match children(node).next() {
                Some(inner) => self.value(scope, inner, values, depth + 1)?,
                None => Value::Unknown,
            },
            _ => Value::Unknown,
        })
    }

    fn api(&self, scope: Scope<'a>, callee: Node<'a>) -> Result<Option<(&'a str, &'a str)>> {
        if let Some((object, member)) = field(callee, "object").zip(field(callee, "attribute"))
            && field(object, "attribute").is_some_and(|attribute| scope.text(attribute) == "Image")
            && let Some(package) =
                field(object, "object").filter(|node| node.kind() == "identifier")
        {
            let (owner, binding) =
                scope.binding(scope.text(package), callee.start_byte(), self.deadline)?;
            if matches!(
                binding,
                Binding::DottedImport("PIL.Image") | Binding::Import("PIL", None)
            ) && !["PIL", "PIL.Image"].iter().any(|spec| {
                self.slice
                    .imports
                    .contains_key(&(owner.path.to_path_buf(), (*spec).to_owned()))
            }) {
                return Ok(Some(("PIL.Image", scope.text(member))));
            }
        }
        let (object, attribute) = match callee.kind() {
            "identifier" => (callee, None),
            "attribute" => match (field(callee, "object"), field(callee, "attribute")) {
                (Some(object), Some(attribute)) if object.kind() == "identifier" => {
                    (object, Some(scope.text(attribute)))
                }
                _ => return Ok(None),
            },
            _ => return Ok(None),
        };
        let (owner, binding) =
            scope.binding(scope.text(object), callee.start_byte(), self.deadline)?;
        Ok(match binding {
            Binding::Missing
                if attribute.is_none() && matches!(scope.text(object), "open" | "str") =>
            {
                Some(("builtins", scope.text(object)))
            }
            Binding::Import(
                spec @ ("os" | "os.path" | "subprocess" | "pathlib" | "shlex" | "shutil"
                | "tarfile" | "zipfile" | "git" | "asyncio" | "builtins" | "io"
                | "aiofiles" | "openpyxl" | "PIL.Image" | "codecs" | "sqlite3"),
                member,
            ) if !self
                .slice
                .imports
                .contains_key(&(owner.path.to_path_buf(), spec.to_owned())) =>
            {
                match (member, attribute) {
                    (Some(name), None) | (None, Some(name)) => Some((spec, name)),
                    _ => None,
                }
            }
            Binding::Import("PIL", Some("Image"))
                if !self
                    .slice
                    .imports
                    .contains_key(&(owner.path.to_path_buf(), "PIL".to_owned())) =>
            {
                attribute.map(|name| ("PIL.Image", name))
            }
            _ => None,
        })
    }

    fn file_receiver(
        &self,
        scope: Scope<'a>,
        node: Node<'a>,
        fuel: usize,
    ) -> Result<Option<PythonFile>> {
        if fuel == 0 {
            return Ok(None);
        }
        match node.kind() {
            "identifier" => {
                let (owner, binding) =
                    scope.binding(scope.text(node), node.start_byte(), self.deadline)?;
                if let Binding::Assignment(rhs) = binding {
                    return self.file_receiver(owner, rhs, fuel - 1);
                }
            }
            "call" => {
                if let Some(callee) = field(node, "function") {
                    if let Some((module, name)) = self.api(scope, callee)? {
                        return Ok(PythonFile::constructor(module, name));
                    }
                    if let Some(receiver) = Self::method(scope, node, "open")
                        && self.api(scope, receiver)? == Some(("tarfile", "TarFile"))
                    {
                        return Ok(Some(PythonFile::Tar));
                    }
                }
            }
            _ => {}
        }
        Ok(None)
    }

    fn file_method_argument(
        &self,
        scope: Scope<'a>,
        callee: Node<'a>,
    ) -> Result<Option<(usize, &'static str)>> {
        let Some((object, attribute)) = field(callee, "object").zip(field(callee, "attribute"))
        else {
            return Ok(None);
        };
        let method = scope.text(attribute);
        let Some(argument) = self
            .file_receiver(scope, object, 8)?
            .and_then(|receiver| receiver.argument(method))
        else {
            return Ok(None);
        };
        Ok(self.member_is_stable(scope, method)?.then_some(argument))
    }

    fn git_repo(&self, scope: Scope<'a>, node: Node<'a>, fuel: usize) -> Result<bool> {
        self.deadline.check()?;
        if fuel == 0 {
            return Ok(false);
        }
        if node.kind() == "identifier" {
            return match scope.binding(scope.text(node), node.start_byte(), self.deadline)? {
                (owner, Binding::Assignment(rhs)) => self.git_repo(owner, rhs, fuel - 1),
                (owner, Binding::Parameter(Some(annotation))) => {
                    let Some(outer) = owner.function.and_then(|function| {
                        Scope::at(owner.slice, owner.path, owner.module, function)
                    }) else {
                        return Ok(false);
                    };
                    Ok(self.api(outer, annotation)? == Some(("git", "Repo")))
                }
                _ => Ok(false),
            };
        }
        Ok(node.kind() == "call"
            && if let Some(function) = field(node, "function") {
                self.api(scope, function)? == Some(("git", "Repo"))
                    || self.git_constructor(scope, function)?.is_some()
            } else {
                false
            })
    }

    fn git_constructor(&self, scope: Scope<'a>, callee: Node<'a>) -> Result<Option<&'a str>> {
        let Some((object, method)) = field(callee, "object").zip(field(callee, "attribute")) else {
            return Ok(None);
        };
        let method = scope.text(method);
        Ok((matches!(method, "init" | "clone_from")
            && self.api(scope, object)? == Some(("git", "Repo")))
        .then_some(method))
    }

    fn git_path_method(&self, scope: Scope<'a>, callee: Node<'a>) -> Result<bool> {
        let Some((parent, receiver_kind)) = field(callee, "object")
            .and_then(|object| field(object, "object").zip(field(object, "attribute")))
        else {
            return Ok(false);
        };
        let index_add = matches!(scope.text(receiver_kind), "index" | "git")
            && field(callee, "attribute").is_some_and(|attr| scope.text(attr) == "add");
        Ok(index_add && self.git_repo(scope, parent, 12)?)
    }

    fn os_path_api(&self, scope: Scope<'a>, callee: Node<'a>) -> Result<Option<&'a str>> {
        if let Some(("os.path", name)) = self.api(scope, callee)? {
            return Ok(Some(name));
        }
        let Some((object, method)) = field(callee, "object").zip(field(callee, "attribute")) else {
            return Ok(None);
        };
        Ok((self.api(scope, object)? == Some(("os", "path"))).then(|| scope.text(method)))
    }

    fn path_arg(&self, scope: Scope<'a>, node: Node<'a>) -> Result<Option<Node<'a>>> {
        if node.kind() != "call" {
            return Ok(None);
        }
        let Some(callee) = field(node, "function") else {
            return Ok(None);
        };
        if self.api(scope, callee)? != Some(("pathlib", "Path")) {
            return Ok(None);
        }
        let Some(args) = Args::read(scope, node, self.deadline)? else {
            return Ok(None);
        };
        Ok(if args.positional.len() == 1 && args.keywords.is_empty() {
            args.positional.first().copied()
        } else {
            None
        })
    }

    fn method<'n>(scope: Scope<'n>, call: Node<'n>, name: &str) -> Option<Node<'n>> {
        if call.kind() != "call" {
            return None;
        }
        let callee = field(call, "function")?;
        let attribute = field(callee, "attribute")?;
        (scope.text(attribute) == name)
            .then(|| field(callee, "object"))
            .flatten()
    }

    fn path_value(&self, scope: Scope<'a>, node: Node<'a>) -> Result<Option<Node<'a>>> {
        if let Some(inner) = self.path_arg(scope, node)? {
            return Ok(Some(inner));
        }
        if let Some(receiver) = Self::method(scope, node, "resolve")
            && let Some(args) = Args::read(scope, node, self.deadline)?
            && args.positional.is_empty()
            && args.keywords.is_empty()
        {
            return self.path_arg(scope, receiver);
        }
        if node.kind() == "binary_operator"
            && field(node, "operator").is_some_and(|op| op.kind() == "/")
            && let Some(left) = field(node, "left")
            && self.path_value(scope, left)?.is_some()
        {
            return Ok(Some(node));
        }
        if node.kind() == "identifier"
            && let (owner, Binding::Assignment(rhs)) =
                scope.binding(scope.text(node), node.start_byte(), self.deadline)?
            && owner.function == scope.function
        {
            if let Some(inner) = self.path_arg(owner, rhs)? {
                return Ok(Some(inner));
            }
            if let Some(receiver) = Self::method(owner, rhs, "resolve")
                && let Some(args) = Args::read(owner, rhs, self.deadline)?
                && args.positional.is_empty()
                && args.keywords.is_empty()
            {
                return self.path_arg(owner, receiver);
            }
        }
        Ok(None)
    }

    fn normalization(&self, scope: Scope<'a>, expression: Node<'a>) -> Result<Option<Node<'a>>> {
        if expression.kind() != "call" {
            return Ok(None);
        }
        let Some(callee) = field(expression, "function") else {
            return Ok(None);
        };
        let Some(args) = Args::read(scope, expression, self.deadline)? else {
            return Ok(None);
        };
        if let Some(receiver) = Self::method(scope, expression, "resolve")
            && args.positional.is_empty()
            && (args.keywords.is_empty()
                || args.keywords.len() == 1
                    && args
                        .keywords
                        .get("strict")
                        .is_some_and(|value| matches!(value.kind(), "true" | "false")))
        {
            if receiver.kind() == "identifier"
                && let (owner, Binding::Assignment(value)) =
                    scope.binding(scope.text(receiver), receiver.start_byte(), self.deadline)?
            {
                return self.path_arg(owner, value);
            }
            if let Some((owner, value)) = self.constructor_attribute(scope, receiver)? {
                return self.path_arg(owner, value);
            }
            return self.path_arg(scope, receiver);
        }
        if matches!(
            self.os_path_api(scope, callee)?,
            Some("realpath" | "abspath")
        ) && args.keywords.is_empty()
            && let [path] = args.positional.as_slice()
        {
            return Ok(Some(*path));
        }
        Ok(None)
    }

    fn resolved_path(&self, scope: Scope<'a>, expression: Node<'a>) -> Result<bool> {
        let value = self.guard_expression(scope, expression)?;
        Ok(self.normalization(scope, value)?.is_some())
    }

    fn constructor_attribute(
        &self,
        scope: Scope<'a>,
        node: Node<'a>,
    ) -> Result<Option<(Scope<'a>, Node<'a>)>> {
        let Some(class) = scope.class else {
            return Ok(None);
        };
        let Some((object, attribute)) = field(node, "object").zip(field(node, "attribute")) else {
            return Ok(None);
        };
        if !self.method_receiver(scope, object)? || field(class, "superclasses").is_some() {
            return Ok(None);
        }
        let name = scope.text(attribute);
        let Some(initializer) = self.class_method(scope, class, "__init__")? else {
            return Ok(None);
        };
        if decorated(initializer) {
            return Ok(None);
        }
        let Some(body) = field(initializer, "body") else {
            return Ok(None);
        };
        let Some(init_scope) = Scope::at(scope.slice, scope.path, scope.module, body) else {
            return Ok(None);
        };
        let Some(receiver) = python_receiver(scope.module, initializer) else {
            return Ok(None);
        };
        let mut value = None;
        let mut stable = true;
        walk(scope.module.tree.root_node(), self.deadline, &mut |part| {
            if (part.kind() == "function_definition"
                || part.kind() == "class_definition" && part != class)
                && field(part, "name").is_some_and(|key| scope.text(key) == name)
            {
                stable = false;
            }
            if part.kind() == "call" {
                stable &= field(part, "function").is_none_or(|callee| {
                    !matches!(
                        scope.text(callee),
                        "setattr" | "delattr" | "builtins.setattr" | "builtins.delattr"
                    )
                });
            }
            if part.parent().and_then(|p| p.parent()) == field(class, "body")
                && python_targets(part)
                    .iter()
                    .any(|target| scope.text(*target) == name)
            {
                stable = false;
            }
            if python_member_targets(part)
                .iter()
                .any(|target| scope.text(*target) == name || scope.text(*target) == "__dict__")
            {
                let direct = part.kind() == "assignment"
                    && part.parent().and_then(|statement| statement.parent()) == Some(body)
                    && field(part, "left").is_some_and(|left| {
                        left.kind() == "attribute"
                            && field(left, "object").is_some_and(|object| {
                                object.kind() == "identifier"
                                    && scope.text(object) == scope.text(receiver)
                            })
                            && field(left, "attribute").is_some_and(|key| scope.text(key) == name)
                    });
                if direct && value.is_none() {
                    value = field(part, "right");
                    stable &= value.is_some();
                } else {
                    stable = false;
                }
            }
            stable
        })?;
        Ok(value.filter(|_| stable).map(|value| (init_scope, value)))
    }

    fn workspace_cwd(&self, scope: Scope<'a>, node: Node<'a>) -> Result<bool> {
        let Some(callee) = field(node, "function") else {
            return Ok(false);
        };
        Ok(self.api(scope, callee)? == Some(("os", "getcwd"))
            && Args::read(scope, node, self.deadline)?
                .is_some_and(|args| args.positional.is_empty() && args.keywords.is_empty()))
    }

    fn cwd_default(&self, scope: Scope<'a>, statement: Node<'a>) -> Result<Option<&'a str>> {
        if statement.kind() != "if_statement" || field(statement, "alternative").is_some() {
            return Ok(None);
        }
        let Some(condition) = field(statement, "condition") else {
            return Ok(None);
        };
        let elements = children(condition).collect::<Vec<_>>();
        let [name, none] = elements.as_slice() else {
            return Ok(None);
        };
        if condition.kind() != "comparison_operator"
            || condition.child(1).is_none_or(|op| op.kind() != "is")
            || name.kind() != "identifier"
            || none.kind() != "none"
        {
            return Ok(None);
        }
        let Some(assignment) = field(statement, "consequence")
            .and_then(only_python_statement)
            .filter(|node| node.kind() == "expression_statement")
            .and_then(|node| children(node).next())
            .filter(|node| node.kind() == "assignment")
        else {
            return Ok(None);
        };
        let Some((left, right)) = field(assignment, "left").zip(field(assignment, "right")) else {
            return Ok(None);
        };
        let name = scope.text(*name);
        Ok((left.kind() == "identifier"
            && scope.text(left) == name
            && self.workspace_cwd(scope, right)?)
        .then_some(name))
    }

    fn trusted_base(&self, scope: Scope<'a>, node: Node<'a>) -> Result<bool> {
        let (owner, value) = if node.kind() == "attribute" {
            let Some(binding) = self.constructor_attribute(scope, node)? else {
                return Ok(false);
            };
            binding
        } else if node.kind() == "identifier" {
            let (owner, Binding::Assignment(value)) =
                scope.binding(scope.text(node), node.start_byte(), self.deadline)?
            else {
                return Ok(false);
            };
            (owner, value)
        } else {
            (scope, node)
        };
        if let Some(base) =
            simple_python_key(owner.text(value)).filter(|_| value.kind() == "string")
        {
            let base = Path::new(base);
            return Ok(base.is_absolute()
                && base.components().all(|component| {
                    !matches!(
                        component,
                        std::path::Component::ParentDir | std::path::Component::CurDir
                    )
                }));
        }
        let normalized = self.normalization(owner, value)?;
        Ok(self.workspace_cwd(owner, value)?
            || normalized.is_some_and(plain_string)
            || (if let Some(raw) = normalized {
                self.workspace_cwd(owner, raw)?
            } else {
                false
            })
            || self.path_arg(owner, value)?.is_some_and(|arg| {
                plain_string(arg)
                    && simple_python_key(owner.text(arg)).is_some_and(|base| {
                        let path = Path::new(base);
                        path.is_absolute()
                            && !path
                                .components()
                                .any(|part| matches!(part, std::path::Component::ParentDir))
                    })
            }))
    }

    fn trusted_roots(&self, scope: Scope<'a>, node: Node<'a>) -> Result<bool> {
        let (owner, roots) = if node.kind() == "identifier" {
            let (owner, Binding::Assignment(roots)) =
                scope.binding(scope.text(node), node.start_byte(), self.deadline)?
            else {
                return Ok(false);
            };
            if roots.kind() != "tuple" {
                return Ok(false);
            }
            (owner, roots)
        } else {
            (scope, node)
        };
        if !matches!(roots.kind(), "tuple" | "list") {
            return Ok(false);
        }
        let mut saw_root = false;
        for root in children(roots) {
            self.deadline.check()?;
            if !self.trusted_base(owner, root)? {
                return Ok(false);
            }
            saw_root = true;
        }
        Ok(saw_root)
    }

    fn bound_arguments(
        &self,
        caller: Scope<'a>,
        call: Node<'a>,
        target: Scope<'a>,
        function: Node<'a>,
    ) -> Result<Option<BTreeMap<&'a str, Node<'a>>>> {
        let Some(args) = Args::read(caller, call, self.deadline)? else {
            return Ok(None);
        };
        let mut bound = BTreeMap::new();
        let mut keywords = args.keywords;
        let mut count = 0;
        let receiver = usize::from(python_receiver(target.module, function).is_some());
        for (index, node) in parameters(function)
            .filter(|node| node.kind() != "comment")
            .skip(receiver)
            .enumerate()
        {
            self.deadline.check()?;
            let Some((param, default)) = parameter(node) else {
                return Ok(None);
            };
            let name = target.text(param);
            match (args.positional.get(index), keywords.remove(name)) {
                (Some(value), None) => {
                    bound.insert(name, *value);
                }
                (None, Some(value)) => {
                    bound.insert(name, value);
                }
                (None, None) if default.is_some() => {}
                _ => return Ok(None),
            }
            count += 1;
        }
        Ok((count >= args.positional.len() && keywords.is_empty()).then_some(bound))
    }

    fn guard_expression(&self, scope: Scope<'a>, test: Node<'a>) -> Result<Node<'a>> {
        let test = if test.kind() == "parenthesized_expression" {
            children(test).next().unwrap_or(test)
        } else {
            test
        };
        if test.kind() == "identifier"
            && let (owner, Binding::Assignment(value) | Binding::ParameterUpdate(value, true)) =
                scope.binding(scope.text(test), test.start_byte(), self.deadline)?
            && owner.function == scope.function
        {
            return Ok(value);
        }
        Ok(test)
    }

    fn imported_guard(&self, caller: Scope<'a>, test: Node<'a>, path: Node<'a>) -> Result<bool> {
        let test = self.guard_expression(caller, test)?;
        let awaited = test.kind() == "await";
        let call = if awaited {
            children(test).next().unwrap_or(test)
        } else {
            test
        };
        let Some(callee) = field(call, "function") else {
            return Ok(false);
        };
        let Some((target, function, hops)) = self.target(caller, callee)? else {
            return Ok(false);
        };
        if hops > 2
            || decorated(function)
            || python_async(function) != awaited
            || !self.resolved_path(caller, path)?
        {
            return Ok(false);
        }
        let Some(mut bound) = self.bound_arguments(caller, call, target, function)? else {
            return Ok(false);
        };
        let mut scope = Scope {
            function: Some(function),
            class: python_method_class(function),
            ..target
        };
        let mut statements: Vec<_> = children(scope.body()).take(13).collect();
        if let [statement] = statements.as_slice()
            && let Some(delegate) = python_return(*statement)
            && delegate.kind() == "call"
            && let Some(callee) = field(delegate, "function")
            && let Some((next, definition, used)) = self.target(scope, callee)?
        {
            if hops.max(1) + used.max(1) > 2 || decorated(definition) || python_async(definition) {
                return Ok(false);
            }
            let Some(next_bound) = self.bound_arguments(scope, delegate, next, definition)? else {
                return Ok(false);
            };
            let Some(mapped) = next_bound
                .into_iter()
                .map(|(name, arg)| {
                    (arg.kind() == "identifier")
                        .then(|| bound.get(scope.text(arg)).copied())
                        .flatten()
                        .map(|original| (name, original))
                })
                .collect()
            else {
                return Ok(false);
            };
            scope = Scope {
                function: Some(definition),
                class: python_method_class(definition),
                ..next
            };
            statements = children(scope.body()).take(13).collect();
            bound = mapped;
        }
        if statements.len() > 12 {
            return Ok(false);
        }
        let Some(test) = statements
            .last()
            .and_then(|statement| python_return(*statement))
        else {
            return Ok(false);
        };
        let test = self.guard_expression(scope, test)?;
        let same_path = |node: Node<'a>| -> Result<bool> {
            if node.kind() != "identifier" {
                return Ok(false);
            }
            let Some(arg) = bound.get(scope.text(node)).copied() else {
                return Ok(false);
            };
            Ok(arg.kind() == "identifier"
                && caller.text(arg) == caller.text(path)
                && matches!(
                    scope.local_binding(scope.text(node), node.start_byte(), self.deadline)?,
                    Binding::Parameter(_)
                ))
        };
        let base_ok = |node: Node<'a>| match bound
            .get(scope.text(node))
            .filter(|_| node.kind() == "identifier")
        {
            Some(arg) => self.trusted_base(caller, *arg),
            None => self.trusted_base(scope, node),
        };
        let list_ok = |node: Node<'a>| match bound
            .get(scope.text(node))
            .filter(|_| node.kind() == "identifier")
        {
            Some(arg) => self.trusted_roots(caller, *arg),
            None => self.trusted_roots(scope, node),
        };
        if let [iteration, _] = statements.as_slice()
            && test.kind() == "false"
        {
            return self.collection_guard(scope, *iteration, &same_path, &list_ok, |node| {
                node.kind() == "true"
            });
        }
        if !python_guard_prelude(&statements[..statements.len() - 1], test) {
            return Ok(false);
        }
        self.path_predicate(scope, test, &same_path, &base_ok, &list_ok)
    }

    fn path_predicate(
        &self,
        scope: Scope<'a>,
        test: Node<'a>,
        same_path: &impl Fn(Node<'a>) -> Result<bool>,
        base_ok: &impl Fn(Node<'a>) -> Result<bool>,
        list_ok: &impl Fn(Node<'a>) -> Result<bool>,
    ) -> Result<bool> {
        if test.kind() == "parenthesized_expression"
            && let Some(inner) = children(test).next()
        {
            return self.path_predicate(scope, inner, same_path, base_ok, list_ok);
        }
        if test.kind() == "boolean_operator"
            && field(test, "operator").is_some_and(|op| op.kind() == "or")
            && let Some((left, right)) = field(test, "left").zip(field(test, "right"))
        {
            return Ok(
                self.path_predicate(scope, left, same_path, base_ok, list_ok)?
                    && self.path_predicate(scope, right, same_path, base_ok, list_ok)?,
            );
        }
        if let Some(receiver) = Self::method(scope, test, "startswith")
            && same_path(receiver)?
            && let Some(args) = Args::read(scope, test, self.deadline)?
            && let ([prefix], true) = (args.positional.as_slice(), args.keywords.is_empty())
            && field(*prefix, "operator").is_some_and(|op| op.kind() == "+")
            && let Some((base, separator)) = field(*prefix, "left").zip(field(*prefix, "right"))
        {
            return Ok(base_ok(base)? && self.api(scope, separator)? == Some(("os", "sep")));
        }
        if let Some(receiver) = Self::method(scope, test, "is_relative_to")
            && let Some(args) = Args::read(scope, test, self.deadline)?
            && let ([base], true) = (args.positional.as_slice(), args.keywords.is_empty())
        {
            return Ok(same_path(receiver)? && base_ok(*base)?);
        }
        if let Some(callee) = field(test, "function")
            && callee.kind() == "identifier"
            && scope.text(callee) == "any"
            && matches!(
                scope.binding("any", callee.start_byte(), self.deadline)?.1,
                Binding::Missing
            )
            && let Some(args) = field(test, "arguments")
        {
            let generator = if args.kind() == "generator_expression" {
                Some(args)
            } else {
                children(args)
                    .next()
                    .filter(|node| node.kind() == "generator_expression")
            };
            if let Some(generator) = generator
                && let Some(predicate) = field(generator, "body")
            {
                let mut clauses = children(generator).filter(|node| *node != predicate);
                if let (Some(iter), None) = (clauses.next(), clauses.next())
                    && iter.kind() == "for_in_clause"
                    && let Some((item, roots)) = field(iter, "left").zip(field(iter, "right"))
                    && item.kind() == "identifier"
                    && let Some(receiver) = Self::method(scope, predicate, "is_relative_to")
                    && scope.text(item) != scope.text(receiver)
                    && same_path(receiver)?
                    && let Some(inputs) = Args::read(scope, predicate, self.deadline)?
                    && let ([input], true) =
                        (inputs.positional.as_slice(), inputs.keywords.is_empty())
                    && input.kind() == "identifier"
                    && scope.text(*input) == scope.text(item)
                {
                    return list_ok(roots);
                }
            }
        }
        if test.kind() == "comparison_operator"
            && test
                .child_by_field_name("operators")
                .is_some_and(|op| op.kind() == "==")
        {
            let mut operands = children(test);
            if let (Some(a), Some(b), None) = (operands.next(), operands.next(), operands.next()) {
                return Ok(same_path(a)? && base_ok(b)? || same_path(b)? && base_ok(a)?);
            }
        }
        Ok(false)
    }

    fn collection_guard(
        &self,
        scope: Scope<'a>,
        iteration: Node<'a>,
        same_path: &impl Fn(Node<'a>) -> Result<bool>,
        list_ok: &impl Fn(Node<'a>) -> Result<bool>,
        accepts: impl FnOnce(Node<'a>) -> bool,
    ) -> Result<bool> {
        if iteration.kind() != "for_statement" || field(iteration, "alternative").is_some() {
            return Ok(false);
        }
        let Some((element, roots)) = field(iteration, "left").zip(field(iteration, "right")) else {
            return Ok(false);
        };
        if element.kind() != "identifier" || !list_ok(roots)? {
            return Ok(false);
        }
        let Some(branch) = field(iteration, "body").and_then(only_python_statement) else {
            return Ok(false);
        };
        if branch.kind() != "if_statement" || field(branch, "alternative").is_some() {
            return Ok(false);
        }
        let Some((test, result)) = field(branch, "condition").zip(
            field(branch, "consequence")
                .and_then(only_python_statement)
                .and_then(python_return),
        ) else {
            return Ok(false);
        };
        if !accepts(result) {
            return Ok(false);
        }
        let same = |node: Node<'a>| Ok(scope.text(node) != scope.text(element) && same_path(node)?);
        let base = |node: Node<'a>| {
            Ok(node.kind() == "identifier" && scope.text(node) == scope.text(element))
        };
        self.path_predicate(scope, test, &same, &base, &|_| Ok(false))
    }

    fn normalized_from_param(
        &self,
        scope: Scope<'a>,
        expression: Node<'a>,
        params: &BTreeMap<&'a str, Node<'a>>,
        fuel: usize,
    ) -> Result<bool> {
        self.deadline.check()?;
        if fuel == 0 {
            return Ok(false);
        }
        if expression.kind() == "conditional_expression" {
            let mut elements = children(expression);
            let (Some(a), Some(_), Some(b), None) = (
                elements.next(),
                elements.next(),
                elements.next(),
                elements.next(),
            ) else {
                return Ok(false);
            };
            return Ok(self.normalized_from_param(scope, a, params, fuel - 1)?
                && self.normalized_from_param(scope, b, params, fuel - 1)?);
        }
        let mut raw = self.normalization(scope, expression)?;
        if raw.is_none()
            && let Some(receiver) = Self::method(scope, expression, "resolve")
            && Args::read(scope, expression, self.deadline)?
                .is_some_and(|args| args.positional.is_empty() && args.keywords.is_empty())
            && receiver.kind() == "binary_operator"
            && field(receiver, "operator").is_some_and(|op| op.kind() == "/")
            && let Some(base) = field(receiver, "left")
            && self.path_value(scope, base)?.is_some()
        {
            raw = field(receiver, "right");
        }
        let Some(raw) = raw.filter(|node| node.kind() == "identifier") else {
            return Ok(false);
        };
        Ok(params.contains_key(scope.text(raw))
            && matches!(
                scope.local_binding(scope.text(raw), raw.start_byte(), self.deadline)?,
                Binding::Parameter(_)
            ))
    }

    fn sanitizer_return(&self, caller: Scope<'a>, arg: Node<'a>, fuel: usize) -> Result<bool> {
        self.deadline.check()?;
        if fuel == 0 {
            return Ok(false);
        }
        let expression = self.guard_expression(caller, arg)?;
        if let Some(callee) = field(expression, "function")
            && self.api(caller, callee)? == Some(("builtins", "str"))
            && let Some(args) = Args::read(caller, expression, self.deadline)?
            && let ([inner], true) = (args.positional.as_slice(), args.keywords.is_empty())
        {
            return self.sanitizer_return(caller, *inner, fuel - 1);
        }
        let awaited = expression.kind() == "await";
        let call = if awaited {
            children(expression).next().unwrap_or(expression)
        } else {
            expression
        };
        let Some(function) = field(call, "function") else {
            return Ok(false);
        };
        let Some((target, definition, hops)) = self.target(caller, function)? else {
            return Ok(false);
        };
        let used = hops.max(1);
        if used > fuel
            || (decorated(definition) && python_method_class(definition).is_none())
            || python_async(definition) != awaited
        {
            return Ok(false);
        }
        let Some(params) = self.bound_arguments(caller, call, target, definition)? else {
            return Ok(false);
        };
        let scope = Scope {
            function: Some(definition),
            class: python_method_class(definition),
            ..target
        };
        let statements: Vec<_> = children(scope.body()).take(13).collect();
        if statements.len() > 12 {
            return Ok(false);
        }
        let mut cwd_base = None;
        if let [statement] = statements.as_slice()
            && let Some(inner) = python_return(*statement)
            && matches!(inner.kind(), "call" | "await")
        {
            return self.sanitizer_return(scope, inner, fuel - used);
        }
        if let Some(first) = statements.first()
            && let Some(name) = self.cwd_default(scope, *first)?
            && match params.get(name) {
                Some(arg) => arg.kind() == "none" || self.trusted_base(caller, *arg)?,
                None => parameters(definition)
                    .filter_map(parameter)
                    .any(|(param, default)| {
                        scope.text(param) == name
                            && default.is_some_and(|value| value.kind() == "none")
                    }),
            }
        {
            cwd_base = Some((name, *first));
        }
        let trusted = |node: Node<'a>| {
            let value = self.guard_expression(scope, node)?;
            if let Some((base, _)) = cwd_base
                && self
                    .normalization(scope, value)?
                    .is_some_and(|raw| raw.kind() == "identifier" && scope.text(raw) == base)
            {
                return Ok(true);
            }
            match params
                .get(scope.text(node))
                .filter(|_| node.kind() == "identifier")
            {
                Some(arg) => self.trusted_base(caller, *arg),
                None => self.trusted_base(scope, node),
            }
        };
        let list = |node: Node<'a>| match params
            .get(scope.text(node))
            .filter(|_| node.kind() == "identifier")
        {
            Some(arg) => self.trusted_roots(caller, *arg),
            None => self.trusted_roots(scope, node),
        };
        if let Some(result) = statements.last().and_then(|node| python_return(*node)) {
            let normalized = self.guard_expression(scope, result)?;
            if !self.normalized_from_param(scope, normalized, &params, 8)? {
                return if statements.len() == 1
                    || statements.len() == 2 && python_guard_prelude(&statements[..1], normalized)
                {
                    self.sanitizer_return(scope, normalized, fuel - used)
                } else {
                    Ok(false)
                };
            }
            if result.kind() != "identifier" || statements.len() < 3 {
                return Ok(false);
            }
            let guard = statements[statements.len() - 2];
            if guard.kind() != "if_statement"
                || field(guard, "alternative").is_some()
                || !field(guard, "consequence")
                    .and_then(only_python_statement)
                    .is_some_and(|node| node.kind() == "raise_statement")
            {
                return Ok(false);
            }
            let Some(negated) =
                field(guard, "condition").filter(|node| node.kind() == "not_operator")
            else {
                return Ok(false);
            };
            let Some(test) = field(negated, "argument") else {
                return Ok(false);
            };
            let test = self.guard_expression(scope, test)?;
            for statement in &statements[..statements.len() - 2] {
                if let Some((base, default)) = cwd_base {
                    if default == *statement {
                        continue;
                    }
                    if children(*statement)
                        .next()
                        .and_then(|node| field(node, "left"))
                        .is_some_and(|left| scope.text(left) == base)
                    {
                        return Ok(false);
                    }
                }
                if python_guard_prelude(&[*statement], normalized)
                    || python_guard_prelude(&[*statement], test)
                {
                    continue;
                }
                if let Some(value) = children(*statement)
                    .next()
                    .filter(|assignment| assignment.kind() == "assignment")
                    .filter(|assignment| {
                        field(*assignment, "left").is_some_and(|left| left.kind() == "identifier")
                    })
                    .and_then(|assignment| field(assignment, "right"))
                    && trusted(value)?
                {
                    continue;
                }
                return Ok(false);
            }
            let same = |node: Node<'a>| {
                Ok(node.kind() == "identifier"
                    && scope.text(node) == scope.text(result)
                    && self.guard_expression(scope, node)? == normalized)
            };
            return Ok(self.path_predicate(scope, test, &same, &trusted, &list)?
                || self.imported_guard(scope, test, result)?);
        }
        if statements.len() < 3
            || statements
                .last()
                .is_none_or(|node| node.kind() != "raise_statement")
        {
            return Ok(false);
        }
        let iteration = statements[statements.len() - 2];
        let Some(result) = field(iteration, "body")
            .and_then(only_python_statement)
            .and_then(|guard| field(guard, "consequence"))
            .and_then(only_python_statement)
            .and_then(python_return)
        else {
            return Ok(false);
        };
        let normalized = self.guard_expression(scope, result)?;
        if !self.normalized_from_param(scope, normalized, &params, 8)?
            || !python_guard_prelude(&statements[..statements.len() - 2], normalized)
        {
            return Ok(false);
        }
        let same = |node: Node<'a>| {
            Ok(node.kind() == "identifier"
                && scope.text(node) == scope.text(result)
                && self.guard_expression(scope, node)? == normalized)
        };
        self.collection_guard(scope, iteration, &same, &list, |node| node == result)
    }

    fn relative_assertion(
        &self,
        scope: Scope<'a>,
        expression: Node<'a>,
        checked: &impl Fn(Node<'a>) -> Result<bool>,
        trusted: &impl Fn(Node<'a>) -> Result<bool>,
    ) -> Result<bool> {
        let Some(target) = Self::method(scope, expression, "relative_to") else {
            return Ok(false);
        };
        let Some(args) = Args::read(scope, expression, self.deadline)? else {
            return Ok(false);
        };
        let ([base], true) = (args.positional.as_slice(), args.keywords.is_empty()) else {
            return Ok(false);
        };
        Ok(checked(target)? && trusted(*base)?)
    }

    fn containment_rejection(
        &self,
        scope: Scope<'a>,
        condition: Node<'a>,
        same: &impl Fn(Node<'a>) -> Result<bool>,
        trusted: &impl Fn(Node<'a>) -> Result<bool>,
    ) -> Result<bool> {
        let condition = if condition.kind() == "parenthesized_expression" {
            children(condition).next().unwrap_or(condition)
        } else {
            condition
        };
        if condition.kind() == "not_operator"
            && let Some(test) = field(condition, "argument")
        {
            return self.path_predicate(
                scope,
                self.guard_expression(scope, test)?,
                same,
                trusted,
                &|_| Ok(false),
            );
        }
        if condition.kind() == "boolean_operator"
            && field(condition, "operator").is_some_and(|op| op.kind() == "and")
            && let Some((left, right)) = field(condition, "left").zip(field(condition, "right"))
        {
            let boundary = |unequal: Node<'a>, negated: Node<'a>| -> Result<bool> {
                if unequal.kind() != "comparison_operator"
                    || field(unequal, "operators").is_none_or(|op| op.kind() != "!=")
                    || negated.kind() != "not_operator"
                {
                    return Ok(false);
                }
                let values: Vec<_> = children(unequal).collect();
                let [first, second] = values.as_slice() else {
                    return Ok(false);
                };
                let (subject, base) = if same(*first)? {
                    (*first, *second)
                } else {
                    (*second, *first)
                };
                if !same(subject)? || !trusted(base)? {
                    return Ok(false);
                }
                let Some(check) = field(negated, "argument") else {
                    return Ok(false);
                };
                if Self::method(scope, check, "startswith").is_none() {
                    return Ok(false);
                }
                self.path_predicate(
                    scope,
                    check,
                    same,
                    &|candidate| {
                        Ok(scope.text(candidate) == scope.text(base) && trusted(candidate)?)
                    },
                    &|_| Ok(false),
                )
            };
            return Ok(boundary(left, right)? || boundary(right, left)?);
        }
        if condition.kind() == "comparison_operator"
            && field(condition, "operators").is_some_and(|op| op.kind() == "!=")
        {
            let operands: Vec<_> = children(condition).collect();
            if let [test, base] = operands.as_slice()
                && trusted(*base)?
                && let Some(callee) = field(*test, "function")
                && self.os_path_api(scope, callee)? == Some("commonpath")
                && let Some(args) = Args::read(scope, *test, self.deadline)?
                && let ([sequence], true) = (args.positional.as_slice(), args.keywords.is_empty())
                && matches!(sequence.kind(), "list" | "tuple")
            {
                let pair: Vec<_> = children(*sequence).collect();
                if let [left, right] = pair.as_slice() {
                    return Ok((scope.text(*left) == scope.text(*base) && same(*right)?)
                        || (scope.text(*right) == scope.text(*base) && same(*left)?));
                }
            }
        }
        Ok(false)
    }

    fn raising_validator(
        &self,
        caller: Scope<'a>,
        call: Node<'a>,
        matches_path: &impl Fn(Node<'a>) -> bool,
    ) -> Result<bool> {
        let Some(callee) = field(call, "function") else {
            return Ok(false);
        };
        let Some((target, function, hops)) = self.target(caller, callee)? else {
            return Ok(false);
        };
        if hops > 2 || python_async(function) || decorated(function) {
            return Ok(false);
        }
        let Some(arguments) = self.bound_arguments(caller, call, target, function)? else {
            return Ok(false);
        };
        if !arguments.values().any(|arg| matches_path(*arg)) {
            return Ok(false);
        }
        let scope = Scope {
            function: Some(function),
            class: python_method_class(function),
            ..target
        };
        let statements: Vec<_> = children(scope.body())
            .filter(|node| node.kind() != "comment")
            .take(9)
            .collect();
        let Some((last, prefix)) = statements.split_last() else {
            return Ok(false);
        };
        if statements.len() > 8 {
            return Ok(false);
        }
        let normalize_checked = |node| -> Result<bool> {
            let value = self.guard_expression(scope, node)?;
            let Some(input) = self.normalization(scope, value)? else {
                return Ok(false);
            };
            Ok(input.kind() == "identifier"
                && arguments
                    .get(scope.text(input))
                    .is_some_and(|arg| matches_path(*arg))
                && matches!(
                    scope
                        .binding(scope.text(input), input.start_byte(), self.deadline)?
                        .1,
                    Binding::Parameter(_)
                ))
        };
        let trusted = |node| {
            let reference = Self::method(scope, node, "resolve")
                .filter(|_| {
                    field(node, "arguments").is_some_and(|args| children(args).next().is_none())
                })
                .unwrap_or(node);
            match arguments
                .get(scope.text(reference))
                .filter(|_| reference.kind() == "identifier")
            {
                Some(arg) => self.trusted_base(caller, *arg),
                None => self.trusted_base(scope, node),
            }
        };
        // The validator is linear until its terminal check.
        for statement in prefix {
            let Some(assignment) =
                only_python_expression(*statement).filter(|node| node.kind() == "assignment")
            else {
                return Ok(false);
            };
            let Some((left, value)) = field(assignment, "left").zip(field(assignment, "right"))
            else {
                return Ok(false);
            };
            if left.kind() != "identifier"
                || arguments.contains_key(scope.text(left))
                || !(normalize_checked(value)? || trusted(value)?)
            {
                return Ok(false);
            }
        }
        if let Some(expression) = only_python_expression(*last)
            && self.relative_assertion(scope, expression, &normalize_checked, &trusted)?
        {
            return Ok(true);
        }
        if last.kind() == "if_statement"
            && field(*last, "alternative").is_none()
            && field(*last, "consequence")
                .and_then(only_python_statement)
                .is_some_and(|stmt| stmt.kind() == "raise_statement")
            && let Some(test) = field(*last, "condition")
        {
            return self.containment_rejection(scope, test, &normalize_checked, &trusted);
        }
        Ok(false)
    }

    fn iteration_source(&self, scope: Scope<'a>, node: Node<'a>) -> Option<(Node<'a>, Node<'a>)> {
        if node.kind() != "identifier" {
            return None;
        }
        let mut current = node;
        while let Some(parent) = current.parent() {
            if parent == scope.body() {
                return None;
            }
            if parent.kind() == "for_statement"
                && field(parent, "body") == Some(current)
                && field(parent, "left").is_some_and(|key| {
                    key.kind() == "identifier" && scope.text(key) == scope.text(node)
                })
            {
                return field(parent, "right").map(|source| (parent, source));
            }
            current = parent;
        }
        None
    }

    fn iteration_binding_stable(&self, scope: Scope<'a>, node: Node<'a>) -> Result<bool> {
        let name = scope.text(node);
        let mut unchanged = true;
        walk(scope.body(), self.deadline, &mut |part| {
            if matches!(
                part.kind(),
                "assignment"
                    | "augmented_assignment"
                    | "named_expression"
                    | "delete_statement"
                    | "as_pattern"
                    | "except_clause"
                    | "global_statement"
                    | "nonlocal_statement"
            ) {
                unchanged &= !python_targets(part)
                    .iter()
                    .any(|target| scope.text(*target) == name);
            }
            unchanged
        })?;
        Ok(unchanged)
    }

    fn guarded_iteration(
        &self,
        scope: Scope<'a>,
        iteration: Node<'a>,
        source: Node<'a>,
    ) -> Result<bool> {
        let collection = self.guard_expression(scope, source)?;
        if collection.kind() == "list_comprehension"
            && let Some(body) = field(collection, "body")
            && children(collection).filter(|node| *node != body).count() == 1
            && self.sanitizer_return(scope, body, 2)?
            && (source.kind() != "identifier"
                || self.only_read(
                    scope,
                    scope.text(source),
                    source,
                    collection.parent().and_then(|parent| field(parent, "left")),
                )?)
        {
            return Ok(true);
        }
        if source.kind() != "identifier" {
            return Ok(false);
        }
        let mut statement = iteration;
        for _ in 0..8 {
            self.deadline.check()?;
            let Some(previous) = statement.prev_named_sibling() else {
                break;
            };
            statement = previous;
            if previous.kind() != "for_statement" || field(previous, "alternative").is_some() {
                continue;
            }
            let Some((item, iterable)) = field(previous, "left").zip(field(previous, "right"))
            else {
                continue;
            };
            if item.kind() != "identifier"
                || iterable.kind() != "identifier"
                || scope.text(source) != scope.text(iterable)
            {
                continue;
            }
            let Some(validator) = field(previous, "body")
                .and_then(only_python_statement)
                .and_then(only_python_expression)
            else {
                continue;
            };
            let binding = scope
                .binding(scope.text(source), source.start_byte(), self.deadline)?
                .1;
            let declaration = match binding {
                Binding::Parameter(_) => None,
                Binding::Assignment(value) => {
                    value.parent().and_then(|assign| field(assign, "left"))
                }
                _ => continue,
            };
            let mut stable = true;
            walk(scope.body(), self.deadline, &mut |part| {
                if part.kind() == "identifier" && scope.text(part) == scope.text(source) {
                    stable &= part == source || part == iterable || Some(part) == declaration;
                }
                stable
            })?;
            if stable
                && self.raising_validator(scope, validator, &|arg| {
                    arg.kind() == "identifier" && scope.text(arg) == scope.text(item)
                })?
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn private_parameter_guard(&self, scope: Scope<'a>, arg: Node<'a>) -> Result<bool> {
        let Some((class, function)) = scope.class.zip(scope.function) else {
            return Ok(false);
        };
        let Some(name) = field(function, "name").map(|node| scope.text(node)) else {
            return Ok(false);
        };
        if !name.starts_with('_')
            || name.starts_with("__")
            || !matches!(
                scope.local_binding(scope.text(arg), arg.start_byte(), self.deadline)?,
                Binding::Parameter(_)
            )
            || field(class, "superclasses").is_some()
            || decorated(function)
            || !self.member_is_stable(scope, name)?
        {
            return Ok(false);
        }
        let mut calls = Vec::new();
        let mut stable = true;
        walk(scope.module.tree.root_node(), self.deadline, &mut |node| {
            if node.kind() == "call"
                && field(node, "function").is_some_and(|callee| {
                    matches!(
                        scope.text(callee),
                        "getattr" | "builtins.getattr" | "vars" | "builtins.vars"
                    )
                })
            {
                stable = false;
            }
            if node.kind() == "attribute"
                && field(node, "attribute").is_some_and(|key| scope.text(key) == name)
            {
                if let Some(call) = node
                    .parent()
                    .filter(|parent| field(*parent, "function") == Some(node))
                {
                    calls.push((call, node));
                } else {
                    stable = false;
                }
            }
            stable && calls.len() <= 16
        })?;
        if !stable || calls.is_empty() || calls.len() > 16 {
            return Ok(false);
        }
        for (call, callee) in calls {
            let Some(caller) = Scope::at(scope.slice, scope.path, scope.module, call)
                .filter(|caller| caller.class == Some(class))
            else {
                return Ok(false);
            };
            if !self
                .target(caller, callee)?
                .is_some_and(|(_, resolved, _)| resolved == function)
            {
                return Ok(false);
            }
            let Some(arguments) = self.bound_arguments(caller, call, scope, function)? else {
                return Ok(false);
            };
            let Some(input) = arguments.get(scope.text(arg)) else {
                return Ok(false);
            };
            if !self.sanitizer_return(caller, *input, 2)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn guarded_path(
        &self,
        scope: Scope<'a>,
        call: Node<'a>,
        arg: Node<'a>,
        values: &Values<'a>,
    ) -> Result<bool> {
        if self.sanitizer_return(scope, arg, 2)? {
            return Ok(true);
        }
        if arg.kind() != "identifier" {
            return Ok(false);
        }
        if self.private_parameter_guard(scope, arg)? {
            return Ok(true);
        }
        let iteration = self.iteration_source(scope, arg);
        if iteration.is_some() && !self.iteration_binding_stable(scope, arg)? {
            return Ok(false);
        }
        if let Some((loop_node, source)) = iteration
            && self.guarded_iteration(scope, loop_node, source)?
        {
            return Ok(true);
        }
        let mut statement = call;
        while let Some(parent) = statement.parent() {
            self.deadline.check()?;
            if matches!(parent.kind(), "block" | "module") {
                break;
            }
            if matches!(
                parent.kind(),
                "function_definition" | "class_definition" | "lambda"
            ) {
                return Ok(false);
            }
            statement = parent;
        }
        let name = scope.text(arg);
        let stable_binding = scope.binding(name, arg.start_byte(), self.deadline)?.1;
        if !matches!(
            stable_binding,
            Binding::Assignment(_) | Binding::Parameter(_) | Binding::ParameterUpdate(_, _)
        ) && iteration.is_none()
        {
            return Ok(false);
        }
        let matches_path = |node: Node<'a>| node.kind() == "identifier" && scope.text(node) == name;
        let matches_normalized =
            |node| -> Result<bool> { Ok(matches_path(node) && self.resolved_path(scope, node)?) };
        let checked_path = |node: Node<'a>| -> Result<bool> {
            Ok(matches_normalized(node)?
                || self.normalization(scope, node)?.is_some_and(matches_path))
        };
        let trusted = |node| self.trusted_base(scope, node);
        let mut preceding = Vec::new();
        let mut enclosing = statement;
        loop {
            let mut cursor = enclosing;
            while preceding.len() < 8 {
                let Some(sibling) = cursor.prev_named_sibling() else {
                    break;
                };
                cursor = sibling;
                if sibling.kind() != "comment" {
                    preceding.push(sibling);
                }
            }
            if preceding.len() == 8 {
                break;
            }
            let Some(parent_block) = enclosing.parent().filter(|node| node.kind() == "block")
            else {
                break;
            };
            let Some(parent) = parent_block.parent() else {
                break;
            };
            if !matches!(
                parent.kind(),
                "with_statement" | "try_statement" | "if_statement" | "for_statement"
            ) {
                break;
            }
            enclosing = parent;
        }
        for sibling in preceding {
            self.deadline.check()?;
            if let Some(expression) = only_python_expression(sibling)
                && (self.raising_validator(scope, expression, &matches_path)?
                    || self.relative_assertion(scope, expression, &checked_path, &trusted)?)
            {
                return Ok(true);
            }
            if sibling.kind() == "if_statement"
                && field(sibling, "alternative").is_none()
                && field(sibling, "consequence")
                    .and_then(only_python_statement)
                    .is_some_and(|stmt| {
                        matches!(stmt.kind(), "raise_statement" | "return_statement")
                    })
                && let Some(test) = field(sibling, "condition")
                && self.containment_rejection(scope, test, &matches_normalized, &trusted)?
            {
                return Ok(true);
            }
        }
        let Some(guard) = statement.prev_named_sibling() else {
            return Ok(false);
        };
        if guard.kind() != "if_statement" || field(guard, "alternative").is_some() {
            return Ok(false);
        }
        let Some(block) = field(guard, "consequence") else {
            return Ok(false);
        };
        if !children(block)
            .find(|n| n.kind() != "comment")
            .is_some_and(|n| matches!(n.kind(), "return_statement" | "raise_statement"))
        {
            return Ok(false);
        }
        let Some(condition) = field(guard, "condition") else {
            return Ok(false);
        };
        if condition.kind() == "not_operator"
            && let Some(test) = field(condition, "argument")
            && self.imported_guard(scope, test, arg)?
        {
            return Ok(true);
        }
        let same_binding = |target: Node<'a>| -> Result<bool> {
            if target.kind() != "identifier" || scope.text(target) != scope.text(arg) {
                return Ok(false);
            }
            let (_, binding) =
                scope.binding(scope.text(arg), target.start_byte(), self.deadline)?;
            Ok(matches!(
                binding,
                Binding::Assignment(_) | Binding::Parameter(_)
            ))
        };
        if condition.kind() == "not_operator"
            && let Some(test) = field(condition, "argument")
            && let Some(target) = Self::method(scope, test, "is_relative_to")
            && same_binding(target)?
            && let (owner, Binding::Assignment(rhs)) =
                scope.binding(scope.text(arg), target.start_byte(), self.deadline)?
            && owner.function == scope.function
            && let Some(receiver) = Self::method(owner, rhs, "resolve")
            && self.path_arg(owner, receiver)?.is_some()
            && let Some(resolve_args) = Args::read(owner, rhs, self.deadline)?
            && resolve_args.positional.is_empty()
            && resolve_args.keywords.is_empty()
            && let Some(args) = Args::read(scope, test, self.deadline)?
            && let ([base], true) = (args.positional.as_slice(), args.keywords.is_empty())
            && self.value(scope, *base, values, 0)? == Value::String
        {
            return Ok(true);
        }
        if condition.kind() != "comparison_operator" {
            return Ok(false);
        }
        let mut operands = children(condition);
        let (Some(test), Some(base), None) = (operands.next(), operands.next(), operands.next())
        else {
            return Ok(false);
        };
        if condition
            .child_by_field_name("operators")
            .is_none_or(|op| op.kind() != "!=")
            || test.kind() != "call"
            || self.value(scope, base, values, 0)? != Value::String
        {
            return Ok(false);
        }
        let Some(os_path) = Self::method(scope, test, "commonpath") else {
            return Ok(false);
        };
        let (Some(os), Some(path)) = (field(os_path, "object"), field(os_path, "attribute")) else {
            return Ok(false);
        };
        if os.kind() != "identifier" || scope.text(path) != "path" {
            return Ok(false);
        }
        let (owner, binding) = scope.binding(scope.text(os), os.start_byte(), self.deadline)?;
        if !matches!(binding, Binding::Import("os", None))
            || self
                .slice
                .imports
                .contains_key(&(owner.path.to_path_buf(), "os".to_owned()))
        {
            return Ok(false);
        }
        let Some(args) = Args::read(scope, test, self.deadline)? else {
            return Ok(false);
        };
        let ([sequence], true) = (args.positional.as_slice(), args.keywords.is_empty()) else {
            return Ok(false);
        };
        if !matches!(sequence.kind(), "list" | "tuple") {
            return Ok(false);
        }
        let mut pair = children(*sequence);
        let (Some(first), Some(target), None) = (pair.next(), pair.next(), pair.next()) else {
            return Ok(false);
        };
        // commonpath is lexical, so only accept a resolved Path value.
        Ok(scope.text(first) == scope.text(base)
            && same_binding(target)?
            && matches!(scope.binding(scope.text(target), target.start_byte(), self.deadline)?.1,
                Binding::Assignment(rhs) if Self::method(scope, rhs, "resolve").is_some())
            && self.path_value(scope, target)?.is_some())
    }

    fn quoted_shell(&self, scope: Scope<'a>, argv: Node<'a>) -> Result<bool> {
        if !matches!(argv.kind(), "list" | "tuple") {
            return Ok(false);
        }
        let mut args = children(argv);
        let (Some(shell), Some(flag), Some(command), None) =
            (args.next(), args.next(), args.next(), args.next())
        else {
            return Ok(false);
        };
        if !matches!(scope.text(shell), "\"/bin/sh\"" | "'/bin/sh'")
            || !matches!(scope.text(flag), "\"-c\"" | "'-c'")
            || command.kind() != "binary_operator"
            || field(command, "operator").is_none_or(|op| op.kind() != "+")
        {
            return Ok(false);
        }
        let (Some(prefix), Some(quote)) = (field(command, "left"), field(command, "right")) else {
            return Ok(false);
        };
        if !plain_string(prefix)
            || !matches!(scope.text(prefix), "\"echo \"" | "'echo '")
            || quote.kind() != "call"
        {
            return Ok(false);
        }
        let Some(callee) = field(quote, "function") else {
            return Ok(false);
        };
        let Some(args) = Args::read(scope, quote, self.deadline)? else {
            return Ok(false);
        };
        Ok(self.api(scope, callee)? == Some(("shlex", "quote"))
            && args.positional.len() == 1
            && args.keywords.is_empty())
    }

    fn sink(
        &self,
        scope: Scope<'a>,
        call: Node<'a>,
        callee: Node<'a>,
        args: &Args<'a>,
        values: &Values<'a>,
    ) -> Result<Class> {
        let api = self.api(scope, callee)?;
        let (argument, command) = match (self.family, api) {
            (
                Family::Command,
                Some(("os", "system") | ("subprocess", "getoutput" | "getstatusoutput")),
            ) => {
                let keyword = if api == Some(("os", "system")) {
                    "command"
                } else {
                    "cmd"
                };
                let argument = args.get(0, keyword);
                if args.positional.len() + args.keywords.len() == 1
                    && let Some(argument) = argument
                    && self.value(scope, argument, values, 0)? == Value::String
                {
                    return Ok(Class::GuardedOrBenignCandidate);
                }
                (argument, true)
            }
            (Family::Command, Some(("os", name))) if os_process(name) => (
                args.get(
                    usize::from(name.starts_with("spawn")),
                    if matches!(name, "system" | "popen") {
                        "command"
                    } else {
                        "path"
                    },
                ),
                true,
            ),
            (Family::Command, Some(("asyncio", "create_subprocess_shell"))) => {
                (args.get(0, "cmd").or_else(|| args.get(0, "program")), true)
            }
            (Family::Command, Some(("asyncio", "create_subprocess_exec"))) => {
                let Some(program) = args.positional.first().copied() else {
                    return Ok(Class::Inconclusive);
                };
                let mut known_context = true;
                for (&name, &value) in &args.keywords {
                    known_context &= match name {
                        "cwd" => {
                            value.kind() == "none"
                                || self.value(scope, value, values, 0)? == Value::String
                        }
                        "env" => {
                            value.kind() == "none"
                                || self.value(scope, value, values, 0)?
                                    == (Value::Dict {
                                        tainted: false,
                                        unknown: false,
                                    })
                        }
                        "stdin" | "stdout" | "stderr" | "limit" => {
                            matches!(value.kind(), "none" | "integer")
                        }
                        _ => false,
                    };
                }
                let executable = self.value(scope, program, values, 0)?;
                let mut literal = executable == Value::String;
                let mut tainted = executable == Value::Input;
                for &argument in &args.positional[1..] {
                    let value = self.value(scope, argument, values, 0)?;
                    literal &= value == Value::String;
                    tainted |= value == Value::Input;
                }
                return Ok(
                    if known_context && (literal || python_git_operands(scope, &args.positional)) {
                        Class::GuardedOrBenignCandidate
                    } else if tainted {
                        Class::CorroboratedSinkFlow
                    } else {
                        Class::Inconclusive
                    },
                );
            }

            (
                Family::Command,
                Some(("subprocess", "run" | "Popen" | "call" | "check_output" | "check_call")),
            ) => {
                if args.positional.len() > 1
                    || args.keywords.keys().any(|name| {
                        !matches!(
                            *name,
                            "args"
                                | "shell"
                                | "check"
                                | "capture_output"
                                | "text"
                                | "stdin"
                                | "stdout"
                                | "stderr"
                                | "input"
                                | "encoding"
                                | "errors"
                                | "timeout"
                                | "bufsize"
                                | "universal_newlines"
                                | "env"
                                | "cwd"
                                | "executable"
                        )
                    })
                {
                    return Ok(Class::Inconclusive);
                }
                if let Some(executable) = args.keywords.get("executable")
                    && executable.kind() != "none"
                {
                    return Ok(
                        if self.value(scope, *executable, values, 0)? == Value::Input {
                            Class::CorroboratedSinkFlow
                        } else {
                            Class::Inconclusive
                        },
                    );
                }
                let Some(arg) = args.get(0, "args") else {
                    return Ok(Class::Inconclusive);
                };
                let shell = match args.keywords.get("shell").map(|n| n.kind()) {
                    Some("true") => true,
                    None | Some("false") => false,
                    _ => return Ok(Class::Inconclusive),
                };
                let mut unresolved_context = false;
                for name in ["env", "cwd"] {
                    if let Some(&node) = args.keywords.get(name) {
                        unresolved_context |= node.kind() != "none"
                            && !matches!(
                                (name, self.value(scope, node, values, 0)?),
                                ("cwd", Value::String)
                                    | (
                                        "env",
                                        Value::Dict {
                                            tainted: false,
                                            unknown: false
                                        }
                                    )
                            );
                    }
                }
                let arg_value = self.value(scope, arg, values, 0)?;
                let constant_arguments = match arg_value {
                    Value::String => true,
                    Value::Sequence {
                        kind,
                        tainted: false,
                        unknown: false,
                        literals: true,
                        executable: Atom::Literal | Atom::NonShellBinary,
                        ..
                    } => kind == SequenceKind::Tuple || arg.kind() == "list",
                    _ => false,
                };
                let mut constant_options = true;
                for (&key, &option) in &args.keywords {
                    if !matches!(key, "args" | "shell" | "env" | "cwd")
                        && !matches!(
                            option.kind(),
                            "true" | "false" | "none" | "integer" | "float"
                        )
                        && self.value(scope, option, values, 0)? != Value::String
                    {
                        constant_options = false;
                        break;
                    }
                }
                if !unresolved_context
                    && constant_options
                    && (constant_arguments || (!shell && self.quoted_shell(scope, arg)?))
                {
                    return Ok(Class::GuardedOrBenignCandidate);
                }
                if !shell
                    && matches!(
                        arg_value,
                        Value::Sequence {
                            executable: Atom::NonShellBinary,
                            unknown: false,
                            git_operands: true,
                            ..
                        }
                    )
                {
                    return Ok(if !unresolved_context && constant_options {
                        Class::GuardedOrBenignCandidate
                    } else {
                        Class::Inconclusive
                    });
                }
                if unresolved_context
                    && !matches!(
                        arg_value,
                        Value::Input
                            | Value::Sequence {
                                executable: Atom::Input,
                                ..
                            }
                    )
                    && !(shell && matches!(arg_value, Value::Sequence { tainted: true, .. }))
                {
                    return Ok(Class::Inconclusive);
                }
                (Some(arg), true)
            }
            (Family::Path, Some(("builtins" | "io", "open"))) => {
                const SLOTS: [&str; 8] = [
                    "file",
                    "mode",
                    "buffering",
                    "encoding",
                    "errors",
                    "newline",
                    "closefd",
                    "opener",
                ];
                if args.positional.len() > SLOTS.len()
                    || args.keywords.keys().any(|name| {
                        SLOTS
                            .iter()
                            .position(|slot| slot == name)
                            .is_none_or(|slot| slot < args.positional.len())
                    })
                    || args
                        .get(7, "opener")
                        .is_some_and(|node| node.kind() != "none")
                {
                    return Ok(Class::Inconclusive);
                }
                (args.get(0, "file"), false)
            }
            (Family::Path, Some(("os", name))) if os_file_paths(name).is_some() => {
                let (first, second) = os_file_paths(name).expect("recognized os file operation");
                return self.path_arguments(
                    scope,
                    call,
                    [
                        args.get(0, first),
                        second.and_then(|name| args.get(1, name)),
                    ],
                    values,
                );
            }
            (Family::Path, Some((module, name)))
                if additional_python_path(module, name).is_some() =>
            {
                (
                    additional_python_path(module, name).and_then(|name| args.get(0, name)),
                    false,
                )
            }
            (Family::Path, Some((module, name))) if python_file_api(module, name) => {
                let primary = match (module, name) {
                    ("tarfile", _) => args.get(0, "name"),
                    ("zipfile", _) => args.get(0, "file"),
                    ("shutil", "unpack_archive") => args.get(0, "filename"),
                    ("shutil", "rmtree") | ("git", _) => args.get(0, "path"),
                    _ => args.get(0, "src"),
                };
                let secondary = match (module, name) {
                    ("shutil", "unpack_archive") => args.get(1, "extract_dir"),
                    ("shutil", "rmtree") => None,
                    ("shutil", _) => args.get(1, "dst"),
                    _ => None,
                };
                return self.path_arguments(scope, call, [primary, secondary], values);
            }
            (Family::Path, _) if self.git_constructor(scope, callee)?.is_some() => (
                if self.git_constructor(scope, callee)? == Some("init") {
                    args.get(0, "path")
                } else {
                    args.get(1, "to_path")
                },
                false,
            ),
            (Family::Path, _) if self.git_path_method(scope, callee)? => {
                return self.path_arguments(
                    scope,
                    call,
                    args.positional
                        .iter()
                        .copied()
                        .map(Some)
                        .chain(std::iter::once(args.keywords.get("items").copied())),
                    values,
                );
            }
            (Family::Path, _) => {
                if let Some((index, keyword)) = self.file_method_argument(scope, callee)? {
                    return self.path_arguments(scope, call, [args.get(index, keyword)], values);
                }
                let (Some(receiver), Some(attribute)) =
                    (field(callee, "object"), field(callee, "attribute"))
                else {
                    return Ok(Class::Inconclusive);
                };
                let method = scope.text(attribute);
                if !pathlib_io(method) {
                    return Ok(Class::Inconclusive);
                }
                let root = if self.guarded_path(scope, call, receiver, values)? {
                    Class::GuardedOrBenignCandidate
                } else {
                    self.path_arguments(scope, call, [self.path_value(scope, receiver)?], values)?
                };
                if matches!(
                    method,
                    "rename" | "replace" | "symlink_to" | "hardlink_to" | "glob" | "rglob"
                ) {
                    let name = if matches!(method, "glob" | "rglob") {
                        "pattern"
                    } else {
                        "target"
                    };
                    let target = self.path_arguments(scope, call, [args.get(0, name)], values)?;
                    return Ok(Self::combine_paths(root, target));
                }
                return Ok(root);
            }
            _ => return Ok(Class::Inconclusive),
        };
        let Some(argument) = argument else {
            return Ok(Class::Inconclusive);
        };
        Ok(
            if !command && self.guarded_path(scope, call, argument, values)? {
                Class::GuardedOrBenignCandidate
            } else {
                match self.value(scope, argument, values, 0)? {
                    Value::String if !command => Class::GuardedOrBenignCandidate,
                    Value::Sequence {
                        executable,
                        tainted,
                        ..
                    } if command && api.is_some_and(|(module, _)| module == "subprocess") => {
                        let shell = args
                            .keywords
                            .get("shell")
                            .is_some_and(|node| node.kind() == "true");
                        if (shell && tainted)
                            || executable == Atom::Input
                            || (tainted
                                && matches!(executable, Atom::Literal | Atom::NonShellBinary))
                        {
                            Class::CorroboratedSinkFlow
                        } else {
                            Class::Inconclusive
                        }
                    }
                    Value::Input => Class::CorroboratedSinkFlow,
                    _ => Class::Inconclusive,
                }
            },
        )
    }

    fn combine_paths(a: Class, b: Class) -> Class {
        if a == Class::CorroboratedSinkFlow || b == Class::CorroboratedSinkFlow {
            Class::CorroboratedSinkFlow
        } else if a == Class::Inconclusive || b == Class::Inconclusive {
            Class::Inconclusive
        } else {
            Class::GuardedOrBenignCandidate
        }
    }

    fn path_arguments(
        &self,
        scope: Scope<'a>,
        call: Node<'a>,
        args: impl IntoIterator<Item = Option<Node<'a>>>,
        values: &Values<'a>,
    ) -> Result<Class> {
        let mut result = None;
        for arg in args.into_iter().flatten() {
            let current = if self.guarded_path(scope, call, arg, values)? {
                Class::GuardedOrBenignCandidate
            } else {
                match self.value(scope, arg, values, 0)? {
                    Value::Input | Value::Sequence { tainted: true, .. } => {
                        Class::CorroboratedSinkFlow
                    }
                    Value::String | Value::Sequence { literals: true, .. } => {
                        Class::GuardedOrBenignCandidate
                    }
                    _ => Class::Inconclusive,
                }
            };
            result = Some(result.map_or(current, |prior| Self::combine_paths(prior, current)));
        }
        Ok(result.unwrap_or(Class::Inconclusive))
    }

    fn exported_function(
        &self,
        path: &'a Path,
        name: &'a str,
        mut hops: usize,
        seen: &mut std::collections::BTreeSet<(&'a Path, &'a str)>,
    ) -> Result<Option<(Scope<'a>, Node<'a>, usize)>> {
        self.deadline.check()?;
        if hops > 16 || !seen.insert((path, name)) {
            return Ok(None);
        }
        let module = &self.slice.files[path];
        let scope = Scope {
            slice: self.slice,
            path,
            module,
            function: None,
            class: None,
        };
        match scope.local_binding(name, usize::MAX, self.deadline)? {
            Binding::Function(function) => Ok(Some((scope, function, hops))),
            Binding::Import(spec, Some(member)) => {
                let Some(target) = self
                    .slice
                    .imports
                    .get(&(path.to_path_buf(), spec.to_owned()))
                else {
                    return Ok(None);
                };
                hops += 1;
                self.exported_function(target, member, hops, seen)
            }
            _ => Ok(None),
        }
    }

    fn member_is_stable(&self, scope: Scope<'a>, name: &str) -> Result<bool> {
        let mut stable = true;
        walk(scope.module.tree.root_node(), self.deadline, &mut |node| {
            stable &= !python_member_targets(node).iter().any(|member| {
                matches!(scope.text(*member), "__dict__") || scope.text(*member) == name
            });
            if node.kind() == "call" {
                stable &= field(node, "function").is_none_or(|callee| {
                    !matches!(
                        scope.text(callee),
                        "setattr" | "delattr" | "builtins.setattr" | "builtins.delattr"
                    )
                });
            }
            stable
        })?;
        Ok(stable)
    }

    fn method_receiver(&self, scope: Scope<'a>, node: Node<'a>) -> Result<bool> {
        let Some(first) = scope
            .function
            .and_then(|function| python_receiver(scope.module, function))
        else {
            return Ok(false);
        };
        if node.kind() != "identifier" || scope.text(node) != scope.text(first) {
            return Ok(false);
        }
        let (owner, binding) = scope.binding(scope.text(node), node.start_byte(), self.deadline)?;
        Ok(owner.function == scope.function && matches!(binding, Binding::Parameter(_)))
    }

    fn class_method(
        &self,
        scope: Scope<'a>,
        class: Node<'a>,
        name: &str,
    ) -> Result<Option<Node<'a>>> {
        let Some(body) = field(class, "body") else {
            return Ok(None);
        };
        let mut found = None;
        for statement in children(body) {
            self.deadline.check()?;
            let definition = field(statement, "definition").unwrap_or(statement);
            if field(definition, "name").is_some_and(|key| scope.text(key) == name) {
                if found.is_some() || definition.kind() != "function_definition" {
                    return Ok(None);
                }
                if statement != definition {
                    let mut decorators =
                        children(statement).filter(|node| node.kind() == "decorator");
                    if decorators
                        .next()
                        .is_none_or(|node| scope.text(node).trim() != "@classmethod")
                        || decorators.next().is_some()
                        || !matches!(
                            scope
                                .binding("classmethod", statement.start_byte(), self.deadline)?
                                .1,
                            Binding::Missing
                        )
                    {
                        return Ok(None);
                    }
                }
                found = Some(definition);
            } else if python_targets(statement)
                .iter()
                .any(|target| scope.text(*target) == name)
            {
                return Ok(None);
            }
        }
        Ok(found)
    }

    fn dispatched_method(
        &self,
        scope: Scope<'a>,
        object: Node<'a>,
        name: &str,
    ) -> Result<Option<(Scope<'a>, Node<'a>, usize)>> {
        let Some(class) = scope.class else {
            return Ok(None);
        };
        if !self.method_receiver(scope, object)? || name.starts_with("__") {
            return Ok(None);
        }
        let local = self.class_method(scope, class, name)?;
        if !self.member_is_stable(scope, name)? {
            return Ok(None);
        }
        let function = if let Some(bases) = field(class, "superclasses") {
            let mut bases = children(bases);
            let (Some(base), None) = (bases.next(), bases.next()) else {
                return Ok(None);
            };
            if base.kind() != "identifier" || local.is_some() {
                return Ok(None);
            }
            let module_scope = Scope {
                function: None,
                class: None,
                ..scope
            };
            let (_, Binding::Class(base)) =
                module_scope.binding(scope.text(base), class.start_byte(), self.deadline)?
            else {
                return Ok(None);
            };
            if field(base, "superclasses").is_some() {
                return Ok(None);
            }
            self.class_method(scope, base, name)?
        } else {
            local
        };
        Ok(function.and_then(|function| {
            let target = Scope::at(
                scope.slice,
                scope.path,
                scope.module,
                field(function, "body")?,
            )?;
            Some((target, function, 0))
        }))
    }

    fn target(
        &self,
        scope: Scope<'a>,
        callee: Node<'a>,
    ) -> Result<Option<(Scope<'a>, Node<'a>, usize)>> {
        let attribute = field(callee, "attribute").map(|name| scope.text(name));
        if let Some((object, name)) = field(callee, "object").zip(attribute)
            && self.method_receiver(scope, object)?
        {
            return self.dispatched_method(scope, object, name);
        }
        let mut object = field(callee, "object").unwrap_or(callee);
        let qualified = (object.kind() == "attribute").then(|| scope.text(object));
        while object.kind() == "attribute" {
            self.deadline.check()?;
            let Some(parent) = field(object, "object") else {
                return Ok(None);
            };
            object = parent;
        }
        if object.kind() != "identifier" {
            return Ok(None);
        }
        let (owner, binding) =
            scope.binding(scope.text(object), callee.start_byte(), self.deadline)?;
        match binding {
            Binding::Function(function) if attribute.is_none() => Ok(Some((owner, function, 0))),
            binding => {
                let (spec, symbol) = match (binding, qualified, attribute) {
                    (Binding::Import(spec, Some(member)), None, None) => (spec, member),
                    (Binding::Import(spec, None), None, Some(member)) => (spec, member),
                    (Binding::DottedImport(spec), Some(qualifier), Some(member))
                        if spec == qualifier =>
                    {
                        (spec, member)
                    }
                    _ => return Ok(None),
                };
                let key = |spec: &str| (owner.path.to_path_buf(), spec.to_owned());
                let Some(path) = self.slice.imports.get(&key(spec)) else {
                    return Ok(None);
                };
                if spec.bytes().all(|byte| byte == b'.')
                    && self
                        .slice
                        .imports
                        .contains_key(&key(&format!("{spec}{symbol}")))
                {
                    return Ok(None);
                }
                self.exported_function(path, symbol, 1, &mut std::collections::BTreeSet::new())
            }
        }
    }

    fn record(&mut self, class: Class, evidence: impl FnOnce() -> Vec<Step>) {
        self.candidates += 1;
        match class {
            Class::Inconclusive => self.uncertain = true,
            Class::CorroboratedSinkFlow if self.best.0 != class => self.best = (class, evidence()),
            Class::GuardedOrBenignCandidate if self.best.0 == Class::Inconclusive => {
                self.best = (class, evidence());
            }
            _ => {}
        }
    }

    fn sink_family(
        &self,
        scope: Scope<'a>,
        callee: Node<'a>,
        api: Option<(&str, &str)>,
    ) -> Result<Option<Family>> {
        match api {
            Some(("os", name)) if os_process(name) => return Ok(Some(Family::Command)),
            Some(
                (
                    "subprocess",
                    "run" | "Popen" | "call" | "check_output" | "check_call" | "getoutput"
                    | "getstatusoutput",
                )
                | ("asyncio", "create_subprocess_shell" | "create_subprocess_exec"),
            ) => return Ok(Some(Family::Command)),
            Some(("builtins" | "io", "open")) => return Ok(Some(Family::Path)),
            Some((module, name))
                if python_file_api(module, name)
                    || additional_python_path(module, name).is_some()
                    || module == "os" && os_file_paths(name).is_some() =>
            {
                return Ok(Some(Family::Path));
            }
            _ => {}
        }
        if self.git_constructor(scope, callee)?.is_some()
            || self.git_path_method(scope, callee)?
            || self.file_method_argument(scope, callee)?.is_some()
        {
            return Ok(Some(Family::Path));
        }
        if let (Some(receiver), Some(attribute)) =
            (field(callee, "object"), field(callee, "attribute"))
            && pathlib_io(scope.text(attribute))
            && self.path_value(scope, receiver)?.is_some()
        {
            return Ok(Some(Family::Path));
        }
        Ok(None)
    }

    fn auxiliary(
        &self,
        scope: Scope<'a>,
        call: Node<'a>,
        callee: Node<'a>,
        api: Option<(&str, &str)>,
    ) -> Result<bool> {
        if self.family == Family::Path
            && self.sanitizer_return(
                scope,
                call.parent()
                    .filter(|parent| parent.kind() == "await")
                    .unwrap_or(call),
                2,
            )?
        {
            return Ok(true);
        }
        if api == Some(("builtins", "str")) {
            return Ok(true);
        }
        if matches!(api, Some(("pathlib", "Path") | ("shlex", "quote")))
            || self
                .os_path_api(scope, callee)?
                .is_some_and(|name| matches!(name, "join" | "abspath" | "realpath" | "normpath"))
        {
            return Ok(true);
        }
        for method in ["resolve", "is_relative_to", "relative_to"] {
            if let Some(receiver) = Self::method(scope, call, method)
                && self.path_value(scope, receiver)?.is_some()
            {
                return Ok(true);
            }
        }
        if let Some(os_path) = Self::method(scope, call, "commonpath")
            && let (Some(os), Some(path)) = (field(os_path, "object"), field(os_path, "attribute"))
            && os.kind() == "identifier"
            && scope.text(path) == "path"
        {
            let (owner, binding) =
                scope.binding(scope.text(os), callee.start_byte(), self.deadline)?;
            return Ok(matches!(binding, Binding::Import("os", None))
                && !self
                    .slice
                    .imports
                    .contains_key(&(owner.path.to_path_buf(), "os".to_owned())));
        }
        Ok(false)
    }

    fn call(
        &mut self,
        scope: Scope<'a>,
        call: Node<'a>,
        values: &Values<'a>,
        hops: usize,
        chain: &[Step],
    ) -> Result<()> {
        self.deadline.check()?;
        let Some(callee) = field(call, "function") else {
            self.record(Class::Inconclusive, Vec::new);
            return Ok(());
        };
        if self.family == Family::Path
            && self.git_path_method(scope, callee)?
            && field(callee, "object")
                .and_then(|object| field(object, "attribute"))
                .is_some_and(|receiver| scope.text(receiver) == "git")
            && let Some(arguments) = field(call, "arguments")
        {
            let args: Vec<_> = children(arguments)
                .filter(|node| node.kind() != "comment")
                .collect();
            let sentinel = args.first().is_some_and(|first| {
                first.kind() == "string" && simple_python_key(scope.text(*first)) == Some("--")
            }) && !args
                .iter()
                .any(|arg| matches!(arg.kind(), "keyword_argument" | "dictionary_splat"));
            let mut class = if sentinel {
                Class::GuardedOrBenignCandidate
            } else {
                Class::Inconclusive
            };
            if !sentinel {
                for arg in args {
                    let value = match arg.kind() {
                        "list_splat" | "dictionary_splat" => children(arg).next().unwrap_or(arg),
                        "keyword_argument" => field(arg, "value").unwrap_or(arg),
                        _ => arg,
                    };
                    if matches!(
                        self.value(scope, value, values, 0)?,
                        Value::Input
                            | Value::Sequence { tainted: true, .. }
                            | Value::Dict { tainted: true, .. }
                    ) {
                        class = Class::CorroboratedSinkFlow;
                        break;
                    }
                }
            }
            self.record(class, || {
                let mut steps = chain.to_vec();
                steps.push(scope.step(callee));
                steps
            });
            return Ok(());
        }
        let Some(args) = Args::read(scope, call, self.deadline)? else {
            self.record(Class::Inconclusive, Vec::new);
            return Ok(());
        };
        let api = self.api(scope, callee)?;
        if let Some(family) = self.sink_family(scope, callee, api)? {
            if family == self.family {
                let class = self.sink(scope, call, callee, &args, values)?;
                self.record(class, || {
                    let mut steps = chain.to_vec();
                    steps.push(scope.step(callee));
                    steps
                });
            }
            return Ok(());
        }
        let Some((target, function, cross_file)) = self.target(scope, callee)? else {
            if !self.auxiliary(scope, call, callee, api)? {
                self.record(Class::Inconclusive, Vec::new);
            }
            return Ok(());
        };
        if cross_file > hops {
            return Err(Reason::HopLimitExceeded);
        }
        let key = (target.path, function.start_byte());
        if self.active.len() >= 16 || self.active.contains(&key) {
            self.record(Class::Inconclusive, Vec::new);
            return Ok(());
        }
        let receiver = python_receiver(target.module, function);
        if receiver.is_some() && self.active.len() >= 2 {
            self.record(Class::Inconclusive, Vec::new);
            return Ok(());
        }
        if decorated(function) && receiver.is_none() {
            self.uncertain = true;
        }
        let mut forwarded = values.clone();
        let mut keywords = args.keywords.clone();
        let mut position = 0;
        if let Some(receiver) = receiver {
            if keywords.contains_key(target.text(receiver)) {
                self.record(Class::Inconclusive, Vec::new);
                return Ok(());
            }
            forwarded.insert((function.id(), target.text(receiver)), Value::SelfReceiver);
        }
        for param in parameters(function)
            .filter(|n| n.kind() != "comment")
            .skip(usize::from(receiver.is_some()))
        {
            self.deadline.check()?;
            let Some((name, default)) = parameter(param) else {
                self.record(Class::Inconclusive, Vec::new);
                return Ok(());
            };
            let name = target.text(name);
            let value = match (
                args.positional.get(position).copied(),
                keywords.remove(name),
                default,
            ) {
                (Some(arg), None, _) | (None, Some(arg), _) => self.value(scope, arg, values, 0)?,
                (None, None, Some(default)) => self.value(target, default, &Values::new(), 0)?,
                _ => {
                    self.record(Class::Inconclusive, Vec::new);
                    return Ok(());
                }
            };
            position += 1;
            forwarded.insert((function.id(), name), value);
        }
        if args.positional.len() > position || !keywords.is_empty() {
            self.record(Class::Inconclusive, Vec::new);
            return Ok(());
        }
        let target_scope = Scope {
            function: Some(function),
            class: python_method_class(function),
            ..target
        };
        let mut chain = chain.to_vec();
        chain.push(scope.step(callee));
        if let Some(name) = field(function, "name") {
            chain.push(target.step(name));
        }
        let before = self.candidates;
        self.active.push(key);
        let result = self.calls(target_scope, None, &forwarded, hops - cross_file, &chain);
        self.active.pop();
        if before == self.candidates {
            self.record(Class::Inconclusive, Vec::new);
        }
        result
    }

    fn calls(
        &mut self,
        scope: Scope<'a>,
        line: Option<usize>,
        values: &Values<'a>,
        hops: usize,
        chain: &[Step],
    ) -> Result<()> {
        let mut cursor = scope.body().walk();
        loop {
            self.deadline.check()?;
            let node = cursor.node();
            let applicable = line.is_none_or(|line| {
                node.start_position().row < line && node.end_position().row + 1 >= line
            });
            if applicable && node.kind() == "call" {
                if let Some(actual) = Scope::at(scope.slice, scope.path, scope.module, node) {
                    self.call(actual, node, values, hops, chain)?;
                } else {
                    self.record(Class::Inconclusive, Vec::new);
                }
            }
            if applicable
                && !(line.is_none()
                    && matches!(
                        node.kind(),
                        "function_definition" | "class_definition" | "lambda"
                    ))
                && cursor.goto_first_child()
            {
                continue;
            }
            while !cursor.goto_next_sibling() {
                if !cursor.goto_parent() {
                    return Ok(());
                }
            }
        }
    }
}

pub(super) fn classify(
    slice: &Slice,
    family: Family,
    line: usize,
    max_hops: usize,
    deadline: Deadline,
) -> Result<(Class, Vec<Step>)> {
    let mut flow = Flow {
        slice,
        family,
        deadline,
        active: Vec::new(),
        candidates: 0,
        uncertain: false,
        best: (Class::Inconclusive, Vec::new()),
    };
    let scope = Scope {
        slice,
        path: &slice.entry,
        module: &slice.files[&slice.entry],
        function: None,
        class: None,
    };
    flow.calls(scope, Some(line), &Values::new(), max_hops, &[])?;
    deadline.check()?;
    if flow.uncertain && flow.best.0 != Class::CorroboratedSinkFlow {
        return Ok((Class::Inconclusive, Vec::new()));
    }
    Ok(flow.best)
}
