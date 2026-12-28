use std::collections::BTreeMap;
use std::path::Path;

use tree_sitter::Node;

use super::super::sink_catalog::{
    os_process, pathlib_io, python_annotation, python_dominates, python_file_api, python_targets,
};
use super::source::{Module, Slice, children};
use super::{Classification as Class, Deadline, Family, IncompleteReason as Reason, Step};

type Result<T> = std::result::Result<T, Reason>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Value {
    String,
    Sequence {
        kind: SequenceKind,
        executable: Atom,
        tainted: bool,
        unknown: bool,
        literals: bool,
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

enum Binding<'a> {
    Missing,
    Unknown,
    Parameter(Option<Node<'a>>),
    Assignment(Node<'a>),
    Import(&'a str, Option<&'a str>),
    DottedImport(&'a str),
    Function(Node<'a>),
}

#[derive(Clone, Copy)]
struct Scope<'a> {
    path: &'a Path,
    module: &'a Module,
    function: Option<Node<'a>>,
}

impl<'a> Scope<'a> {
    fn at(path: &'a Path, module: &'a Module, mut node: Node<'a>) -> Option<Self> {
        let mut function = None;
        while let Some(parent) = node.parent() {
            match parent.kind() {
                "function_definition"
                    if function.is_none() && field(parent, "body") == Some(node) =>
                {
                    function = Some(parent)
                }
                "class_definition"
                | "lambda"
                | "list_comprehension"
                | "set_comprehension"
                | "dictionary_comprehension"
                | "generator_expression" => return None,
                _ => {}
            }
            node = parent;
        }
        Some(Self {
            path,
            module,
            function,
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

fn walk(
    node: Node<'_>,
    deadline: Deadline,
    visit: &mut impl FnMut(Node<'_>) -> bool,
) -> Result<()> {
    deadline.check()?;
    if visit(node) {
        for child in children(node) {
            walk(child, deadline, visit)?;
        }
    }
    Ok(())
}

impl<'a> Scope<'a> {
    fn has_global_declaration(
        self,
        root: Node<'a>,
        name: &str,
        deadline: Deadline,
    ) -> Result<bool> {
        let mut cursor = root.walk();
        loop {
            deadline.check()?;
            let node = cursor.node();
            if node.kind() == "global_statement" {
                let mut found = false;
                walk(node, deadline, &mut |id| {
                    found |= id.kind() == "identifier" && self.text(id) == name;
                    !found
                })?;
                if found {
                    return Ok(true);
                }
            } else if cursor.goto_first_child() {
                continue;
            }
            while !cursor.goto_next_sibling() {
                if !cursor.goto_parent() {
                    return Ok(false);
                }
            }
        }
    }

    fn local_binding(self, name: &str, before: usize, deadline: Deadline) -> Result<Binding<'a>> {
        let body = self.body();
        let mut result = Binding::Missing;
        let mut record = |binding| {
            result = if matches!(result, Binding::Missing) {
                binding
            } else {
                Binding::Unknown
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
        let mut cursor = body.walk();
        loop {
            deadline.check()?;
            let node = cursor.node();
            let stable = python_dominates(node, body, before);
            let descend = match node.kind() {
                "function_definition" | "class_definition" | "decorated_definition" => {
                    let definition = field(node, "definition").unwrap_or(node);
                    if field(definition, "name").is_some_and(|n| self.text(n) == name) {
                        record(if stable && definition.kind() == "function_definition" {
                            Binding::Function(definition)
                        } else {
                            Binding::Unknown
                        });
                    }
                    if self.function.is_none()
                        && self.has_global_declaration(node, name, deadline)?
                    {
                        record(Binding::Unknown);
                    }
                    false
                }
                "import_statement" | "import_from_statement" => {
                    let from = field(node, "module_name");
                    for item in children(node).filter(|item| Some(*item) != from) {
                        deadline.check()?;
                        if item.kind() == "wildcard_import" {
                            record(Binding::Unknown);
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
                    false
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
                    if python_targets(node)
                        .iter()
                        .any(|target| self.text(*target) == name)
                    {
                        record(
                            if stable
                                && node.kind() == "assignment"
                                && field(node, "left")
                                    .is_some_and(|target| target.kind() == "identifier")
                            {
                                field(node, "right").map_or(Binding::Unknown, Binding::Assignment)
                            } else {
                                Binding::Unknown
                            },
                        );
                    }
                    true
                }
                _ => true,
            };
            if descend && cursor.goto_first_child() {
                continue;
            }
            while !cursor.goto_next_sibling() {
                if !cursor.goto_parent() {
                    return Ok(result);
                }
            }
        }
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
            scope = match Self::at(self.path, self.module, function) {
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
            Atom::Literal => Self::String,
            Atom::Input => Self::Input,
            Atom::Unknown => Self::Unknown,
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
                let Some(first) = items.next() else {
                    return Ok(Value::Unknown);
                };
                let executable = self.value(scope, first, values, depth + 1)?.atom();
                let mut tainted = executable == Atom::Input;
                let mut unknown = executable == Atom::Unknown;
                let mut literals = executable == Atom::Literal;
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
                        },
                        Value::Sequence {
                            kind: right_kind,
                            tainted: right_input,
                            unknown: right_unknown,
                            literals: right_literals,
                            ..
                        },
                    ) if kind == right_kind => Value::Sequence {
                        kind,
                        executable,
                        tainted: tainted || right_input,
                        unknown: unknown || right_unknown,
                        literals: literals && right_literals,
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
            "attribute" => match field(node, "object") {
                Some(object) if self.value(scope, object, values, depth + 1)? == Value::Input => {
                    Value::Input
                }
                _ => Value::Unknown,
            },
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
                            .unwrap_or(if values.is_empty() {
                                Value::Input
                            } else {
                                Value::Unknown
                            });
                        if value.mutable() && !self.only_read(owner, name, node, None)? {
                            Value::Unknown
                        } else {
                            value
                        }
                    }
                    Binding::Assignment(rhs) => {
                        let result = self.value(owner, rhs, values, depth + 1)?;
                        let declaration = rhs.parent().and_then(|parent| field(parent, "left"));
                        if result.mutable() && !self.only_read(owner, name, node, declaration)? {
                            Value::Unknown
                        } else {
                            result
                        }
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
                | "tarfile" | "zipfile" | "git" | "asyncio" | "builtins" | "io"),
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
            _ => None,
        })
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
                    let Some(outer) = owner
                        .function
                        .and_then(|function| Scope::at(owner.path, owner.module, function))
                    else {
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
        let index_add = scope.text(receiver_kind) == "index"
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

    fn resolved_path(&self, scope: Scope<'a>, expression: Node<'a>) -> Result<bool> {
        let (owner, value) = if expression.kind() == "identifier" {
            let (owner, Binding::Assignment(value)) = scope.binding(
                scope.text(expression),
                expression.start_byte(),
                self.deadline,
            )?
            else {
                return Ok(false);
            };
            (owner, value)
        } else {
            (scope, expression)
        };
        let Some(receiver) = Self::method(owner, value, "resolve") else {
            return Ok(false);
        };
        let Some(args) = Args::read(owner, value, self.deadline)? else {
            return Ok(false);
        };
        Ok(args.positional.is_empty()
            && args.keywords.is_empty()
            && self.path_arg(owner, receiver)?.is_some())
    }

    fn trusted_base(&self, scope: Scope<'a>, node: Node<'a>) -> Result<bool> {
        if let Some(base) = simple_python_key(scope.text(node))
            && node.kind() == "string"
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
        let (owner, value) = if node.kind() == "identifier" {
            let (owner, Binding::Assignment(value)) =
                scope.binding(scope.text(node), node.start_byte(), self.deadline)?
            else {
                return Ok(false);
            };
            (owner, value)
        } else {
            (scope, node)
        };
        let Some(receiver) = Self::method(owner, value, "resolve") else {
            return Ok(false);
        };
        Ok(self.resolved_path(owner, value)?
            && self.path_arg(owner, receiver)?.is_some_and(plain_string))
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

    fn explicit_shell_command(&self, scope: Scope<'a>, argv: Node<'a>) -> Option<Node<'a>> {
        if !matches!(argv.kind(), "list" | "tuple") {
            return None;
        }
        let mut args = children(argv);
        let executor = scope.text(args.next()?);
        let executor = executor
            .strip_prefix(['\'', '"'])?
            .strip_suffix(['\'', '"'])?;
        if !matches!(
            executor,
            "sh" | "bash" | "dash" | "zsh" | "/bin/sh" | "/bin/bash" | "/bin/dash" | "/bin/zsh"
        ) || !matches!(scope.text(args.next()?), "'-c'" | "\"-c\"")
        {
            return None;
        }
        args.next()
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
        for (index, node) in parameters(function).enumerate() {
            self.deadline.check()?;
            let Some((param, _)) = parameter(node) else {
                return Ok(None);
            };
            let name = target.text(param);
            let arg = match (args.positional.get(index), keywords.remove(name)) {
                (Some(value), None) => *value,
                (None, Some(value)) => value,
                _ => return Ok(None),
            };
            bound.insert(name, arg);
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
            && let (owner, Binding::Assignment(value)) =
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
        let Some(bound) = self.bound_arguments(caller, call, target, function)? else {
            return Ok(false);
        };
        let scope = Scope {
            function: Some(function),
            ..target
        };
        let statements: Vec<_> = children(scope.body()).take(13).collect();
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
        let Some(receiver) = Self::method(scope, expression, "resolve") else {
            return Ok(false);
        };
        let Some(args) = Args::read(scope, expression, self.deadline)? else {
            return Ok(false);
        };
        if !args.positional.is_empty() || !args.keywords.is_empty() {
            return Ok(false);
        }
        let raw = if receiver.kind() == "binary_operator"
            && field(receiver, "operator").is_some_and(|op| op.kind() == "/")
            && let Some(base) = field(receiver, "left")
            && self.path_value(scope, base)?.is_some()
        {
            field(receiver, "right")
        } else {
            self.path_arg(scope, receiver)?
        };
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
        if used > fuel || decorated(definition) || python_async(definition) != awaited {
            return Ok(false);
        }
        let Some(params) = self.bound_arguments(caller, call, target, definition)? else {
            return Ok(false);
        };
        let scope = Scope {
            function: Some(definition),
            ..target
        };
        let statements: Vec<_> = children(scope.body()).take(13).collect();
        if statements.len() > 12 {
            return Ok(false);
        }
        let trusted = |node: Node<'a>| match params
            .get(scope.text(node))
            .filter(|_| node.kind() == "identifier")
        {
            Some(arg) => self.trusted_base(caller, *arg),
            None => self.trusted_base(scope, node),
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
            if !statements[..statements.len() - 2].iter().all(|node| {
                python_guard_prelude(&[*node], normalized) || python_guard_prelude(&[*node], test)
            }) {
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
        let mut statement = call;
        while let Some(parent) = statement.parent() {
            self.deadline.check()?;
            if parent == scope.body() {
                break;
            }
            if !matches!(
                parent.kind(),
                "expression_statement" | "return_statement" | "assignment"
            ) {
                return Ok(false);
            }
            statement = parent;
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
        let (argument, command, guarded) = match (self.family, api) {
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
                false,
            ),
            (
                Family::Command,
                Some(("asyncio", "create_subprocess_shell" | "create_subprocess_exec")),
            ) => (
                args.get(0, "cmd").or_else(|| args.get(0, "program")),
                true,
                false,
            ),
            (Family::Command, Some(("subprocess", "getoutput" | "getstatusoutput"))) => {
                (args.get(0, "cmd"), true, false)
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
                let unresolved_context = ["env", "cwd"].iter().any(|name| {
                    args.keywords
                        .get(name)
                        .is_some_and(|node| node.kind() != "none")
                });
                if !shell && let Some(command) = self.explicit_shell_command(scope, arg) {
                    let command = self.value(scope, command, values, 0)?;
                    if command == Value::Input {
                        return Ok(Class::CorroboratedSinkFlow);
                    }
                    return Ok(
                        if !unresolved_context
                            && (command == Value::String || self.quoted_shell(scope, arg)?)
                        {
                            Class::GuardedOrBenignCandidate
                        } else {
                            Class::Inconclusive
                        },
                    );
                }
                let arg_value = self.value(scope, arg, values, 0)?;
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
                let quoted = !shell && !unresolved_context && self.quoted_shell(scope, arg)?;
                (Some(arg), true, quoted)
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
                (args.get(0, "file"), false, false)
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
                if matches!(method, "rename" | "replace") {
                    let target =
                        self.path_arguments(scope, call, [args.get(0, "target")], values)?;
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
            if guarded || !command && self.guarded_path(scope, call, argument, values)? {
                Class::GuardedOrBenignCandidate
            } else {
                match self.value(scope, argument, values, 0)? {
                    Value::String => Class::GuardedOrBenignCandidate,
                    Value::Sequence {
                        executable,
                        tainted,
                        literals,
                        ..
                    } if command && api.is_some_and(|(module, _)| module == "subprocess") => {
                        let shell = args
                            .keywords
                            .get("shell")
                            .is_some_and(|node| node.kind() == "true");
                        if (shell && tainted) || executable == Atom::Input {
                            Class::CorroboratedSinkFlow
                        } else if literals && !shell {
                            Class::GuardedOrBenignCandidate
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
            path,
            module,
            function: None,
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

    fn target(
        &self,
        scope: Scope<'a>,
        callee: Node<'a>,
    ) -> Result<Option<(Scope<'a>, Node<'a>, usize)>> {
        let attribute = field(callee, "attribute").map(|name| scope.text(name));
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
            Some((module, name)) if python_file_api(module, name) => return Ok(Some(Family::Path)),
            _ => {}
        }
        if self.git_constructor(scope, callee)?.is_some() || self.git_path_method(scope, callee)? {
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
        for method in ["resolve", "is_relative_to"] {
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
        if decorated(function) {
            self.uncertain = true;
        }
        let mut forwarded = values.clone();
        let mut keywords = args.keywords.clone();
        let mut position = 0;
        for param in parameters(function).filter(|n| n.kind() != "comment") {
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
                if let Some(actual) = Scope::at(scope.path, scope.module, node) {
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
        path: &slice.entry,
        module: &slice.files[&slice.entry],
        function: None,
    };
    flow.calls(scope, Some(line), &Values::new(), max_hops, &[])?;
    deadline.check()?;
    if flow.uncertain && flow.best.0 != Class::CorroboratedSinkFlow {
        return Ok((Class::Inconclusive, Vec::new()));
    }
    Ok(flow.best)
}
