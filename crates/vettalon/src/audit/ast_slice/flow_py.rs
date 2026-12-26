use std::collections::BTreeMap;
use std::path::Path;

use tree_sitter::Node;

use super::source::{Module, Slice, children};
use super::{Classification as Class, Deadline, Family, IncompleteReason as Reason, Step};

type Result<T> = std::result::Result<T, Reason>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Value {
    String,
    Argv,
    Input,
    Unknown,
}

enum Binding<'a> {
    Missing,
    Unknown,
    Parameter,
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
                "function_definition" if function.is_none() => function = Some(parent),
                "function_definition"
                | "class_definition"
                | "lambda"
                | "decorated_definition"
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

    fn global(self) -> Self {
        Self {
            function: None,
            ..self
        }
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
                        record(Binding::Parameter);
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
            let direct = node.parent() == Some(body)
                || node.parent().is_some_and(|p| {
                    p.kind() == "expression_statement" && p.parent() == Some(body)
                });
            let stable = direct && node.end_byte() <= before;
            let descend = match node.kind() {
                "function_definition" | "class_definition" => {
                    if field(node, "name").is_some_and(|n| self.text(n) == name) {
                        record(if stable && node.kind() == "function_definition" {
                            Binding::Function(node)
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
                "assignment" | "augmented_assignment" => {
                    if let Some(left) = field(node, "left") {
                        let mut touches = false;
                        walk(left, deadline, &mut |n| {
                            touches |= n.kind() == "identifier" && self.text(n) == name;
                            !touches
                        })?;
                        if touches {
                            record(
                                if stable
                                    && node.kind() == "assignment"
                                    && left.kind() == "identifier"
                                {
                                    field(node, "right")
                                        .map_or(Binding::Unknown, Binding::Assignment)
                                } else {
                                    Binding::Unknown
                                },
                            );
                        }
                    }
                    true
                }
                "global_statement"
                | "nonlocal_statement"
                | "delete_statement"
                | "for_statement"
                | "with_statement"
                | "try_statement"
                | "match_statement"
                | "named_expression"
                | "decorated_definition" => {
                    let mut touches = false;
                    walk(node, deadline, &mut |n| {
                        touches |= n.kind() == "identifier" && self.text(n) == name;
                        !touches
                    })?;
                    if touches {
                        record(Binding::Unknown);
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
        let local = self.local_binding(name, before, deadline)?;
        if let Some(function) = self.function
            && matches!(local, Binding::Missing)
        {
            let global = self.global();
            return Ok((
                global,
                global.local_binding(name, function.start_byte(), deadline)?,
            ));
        }
        Ok((self, local))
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

type Values<'a> = BTreeMap<&'a str, Value>;

fn plain_string(node: Node<'_>) -> bool {
    node.kind() == "string"
        && children(node).all(|n| match n.kind() {
            "string_start" | "string_end" => true,
            "string_content" => n.named_child_count() == 0,
            _ => false,
        })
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
                let mut result = Value::Argv;
                let mut count = 0;
                for item in children(node).filter(|n| n.kind() != "comment") {
                    count += 1;
                    if self.value(scope, item, values, depth + 1)? != Value::String {
                        result = Value::Unknown;
                    }
                }
                if count == 0 { Value::Unknown } else { result }
            }
            "identifier" => {
                let name = scope.text(node);
                let (owner, binding) = scope.binding(name, node.start_byte(), self.deadline)?;
                match binding {
                    Binding::Parameter => match values.get(name).copied().unwrap_or(Value::Input) {
                        Value::Argv if !self.only_read(owner, name, node, None)? => Value::Unknown,
                        value => value,
                    },
                    Binding::Assignment(rhs) => {
                        let result = self.value(owner, rhs, values, depth + 1)?;
                        let declaration = rhs.parent().and_then(|parent| field(parent, "left"));
                        if result == Value::Argv
                            && !self.only_read(owner, name, node, declaration)?
                        {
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
            Binding::Missing if attribute.is_none() && scope.text(object) == "open" => {
                Some(("builtins", "open"))
            }
            Binding::Import(spec @ ("os" | "subprocess" | "pathlib" | "shlex"), member)
                if !self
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

    fn guarded_path(
        &self,
        scope: Scope<'a>,
        call: Node<'a>,
        arg: Node<'a>,
        values: &Values<'a>,
    ) -> Result<bool> {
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
        let same_binding = |target: Node<'a>| -> Result<bool> {
            if target.kind() != "identifier" || scope.text(target) != scope.text(arg) {
                return Ok(false);
            }
            let (_, binding) =
                scope.binding(scope.text(arg), target.start_byte(), self.deadline)?;
            Ok(matches!(
                binding,
                Binding::Assignment(_) | Binding::Parameter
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
            (Family::Command, Some(("os", "system")))
                if args.positional.len() + args.keywords.len() == 1 =>
            {
                (args.get(0, "command"), true, false)
            }
            (
                Family::Command,
                Some(("subprocess", "run" | "Popen" | "call" | "check_output" | "check_call")),
            ) => {
                if args.positional.len() > 1
                    || args.keywords.keys().any(|name| {
                        !matches!(
                            *name,
                            "args" | "shell" | "check" | "capture_output" | "text"
                        )
                    })
                {
                    return Ok(Class::Inconclusive);
                }
                let Some(arg) = args.get(0, "args") else {
                    return Ok(Class::Inconclusive);
                };
                match args.keywords.get("shell").map(|n| n.kind()) {
                    Some("true") => (Some(arg), true, false),
                    None | Some("false") => (Some(arg), true, self.quoted_shell(scope, arg)?),
                    _ => return Ok(Class::Inconclusive),
                }
            }
            (Family::Path, Some(("builtins", "open"))) => {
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
            (Family::Path, _) => {
                let (Some(receiver), Some(attribute)) =
                    (field(callee, "object"), field(callee, "attribute"))
                else {
                    return Ok(Class::Inconclusive);
                };
                if !matches!(
                    scope.text(attribute),
                    "open" | "read_text" | "read_bytes" | "write_text" | "write_bytes"
                ) {
                    return Ok(Class::Inconclusive);
                }
                (
                    self.path_value(scope, receiver)?,
                    false,
                    self.guarded_path(scope, call, receiver, values)?,
                )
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
                    Value::Argv
                        if command
                            && api.is_some_and(|(module, _)| module == "subprocess")
                            && args
                                .keywords
                                .get("shell")
                                .is_none_or(|node| node.kind() == "false") =>
                    {
                        Class::GuardedOrBenignCandidate
                    }
                    Value::Input => Class::CorroboratedSinkFlow,
                    _ => Class::Inconclusive,
                }
            },
        )
    }

    fn target(
        &self,
        scope: Scope<'a>,
        callee: Node<'a>,
    ) -> Result<Option<(Scope<'a>, Node<'a>, bool)>> {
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
            Binding::Function(function) if attribute.is_none() && owner.function.is_none() => {
                Ok(Some((owner, function, false)))
            }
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
                let module = &self.slice.files[path];
                let imported = Scope {
                    path,
                    module,
                    function: None,
                };
                match imported.local_binding(symbol, usize::MAX, self.deadline)? {
                    Binding::Function(function) => Ok(Some((imported, function, true))),
                    _ => Ok(None),
                }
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
            Some(
                ("os", "system")
                | ("subprocess", "run" | "Popen" | "call" | "check_output" | "check_call"),
            ) => return Ok(Some(Family::Command)),
            Some(("builtins", "open")) => return Ok(Some(Family::Path)),
            _ => {}
        }
        if let (Some(receiver), Some(attribute)) =
            (field(callee, "object"), field(callee, "attribute"))
            && matches!(
                scope.text(attribute),
                "open" | "read_text" | "read_bytes" | "write_text" | "write_bytes"
            )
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
        if matches!(api, Some(("pathlib", "Path") | ("shlex", "quote"))) {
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
        if cross_file && hops == 0 {
            return Err(Reason::HopLimitExceeded);
        }
        let key = (target.path, function.start_byte());
        if self.active.len() >= 16 || self.active.contains(&key) {
            self.record(Class::Inconclusive, Vec::new);
            return Ok(());
        }
        let mut forwarded = Values::new();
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
            forwarded.insert(name, value);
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
        let result = self.calls(
            target_scope,
            None,
            &forwarded,
            hops - usize::from(cross_file),
            &chain,
        );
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
