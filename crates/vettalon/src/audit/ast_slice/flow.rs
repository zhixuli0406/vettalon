use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use tree_sitter::Node;

use super::source::{Module, Slice, children, specifier};
use super::{Classification as Class, Deadline, Family, IncompleteReason, Step};

enum Target<'a> {
    Builtin(&'a str, &'a str),
    Function(&'a Path, &'a Module, Node<'a>),
    Via(Box<Target<'a>>, Step),
}

struct Flow<'a> {
    slice: &'a Slice,
    family: Family,
    deadline: Deadline,
    best: (Class, Vec<Step>),
    active: BTreeSet<(&'a Path, usize)>,
    remaining_hops: usize,
    local_depth: usize,
    bindings: RefCell<BTreeMap<&'a Path, super::super::sink_catalog::Bindings<'a, 'a>>>,
    forwarding: BTreeMap<(&'a Path, usize), ForwardingIndex<'a>>,
}

struct ImportBudget<'a> {
    remaining: usize,
    active: BTreeSet<(&'a Path, &'a str)>,
}

type Result<T> = std::result::Result<T, IncompleteReason>;

#[derive(Clone, Copy)]
struct LiteralArgument<'a> {
    literal: bool,
    string: bool,
    command: Option<&'a str>,
    argv: Option<ArgvProof>,
    shell: Option<bool>,
}

type LiteralArguments<'a> = BTreeMap<&'a str, LiteralArgument<'a>>;

#[derive(Clone, Copy)]
struct ArgvProof {
    literal: bool,
    git_operands: bool,
}

fn field<'a>(node: Node<'a>, name: &str) -> Option<Node<'a>> {
    node.child_by_field_name(name)
}

fn encloses(outer: Node<'_>, inner: Node<'_>) -> bool {
    outer.start_byte() <= inner.start_byte() && outer.end_byte() >= inner.end_byte()
}

fn step(path: &Path, module: &Module, node: Node<'_>) -> Step {
    Step {
        path: path
            .to_string_lossy()
            .replace(std::path::MAIN_SEPARATOR, "/"),
        line: node.start_position().row + 1,
        byte_start: node.start_byte(),
        byte_end: node.end_byte(),
        symbol: super::super::src_io::clip_label(module.text(node).to_owned()),
    }
}

fn arguments(node: Node<'_>) -> Vec<Node<'_>> {
    field(node, "arguments")
        .into_iter()
        .flat_map(children)
        .take(5)
        .collect()
}

fn property<'a>(
    module: &Module,
    node: Node<'a>,
    name: &str,
    deadline: Deadline,
) -> Option<Node<'a>> {
    let mut value = None;
    for pair in children(node) {
        deadline.check().ok()?;
        if pair.kind() == "shorthand_property_identifier" {
            if module.text(pair) == name {
                value = Some(pair);
            }
            continue;
        }
        let key = field(pair, "key")?;
        if pair.kind() != "pair" || !matches!(key.kind(), "property_identifier" | "string") {
            return None;
        }
        if module.text(key) == name || specifier(module, key) == Some(name) {
            value = field(pair, "value");
        }
    }
    value
}

fn literal(module: &Module, node: Node<'_>, deadline: Deadline) -> bool {
    if deadline.check().is_err() {
        return false;
    }
    matches!(node.kind(), "number" | "true" | "false" | "null")
        || specifier(module, node).is_some()
        || (node.kind() == "array" && children(node).all(|item| literal(module, item, deadline)))
}

fn simple_parameter(node: Node<'_>) -> Option<Node<'_>> {
    match node.kind() {
        "identifier" => Some(node),
        "required_parameter" if field(node, "value").is_none() => field(node, "pattern"),
        _ => None,
    }
}

fn enclosing_function(mut node: Node<'_>) -> Option<Node<'_>> {
    while let Some(parent) = node.parent() {
        if matches!(
            parent.kind(),
            "function_declaration" | "function_expression" | "arrow_function" | "method_definition"
        ) {
            return Some(parent);
        }
        node = parent;
    }
    None
}

fn is_parameter(module: &Module, at: Node<'_>, name: &str, deadline: Deadline) -> bool {
    enclosing_function(at).is_some_and(|f| {
        field(f, "parameters")
            .into_iter()
            .flat_map(children)
            .take_while(|_| deadline.check().is_ok())
            .filter_map(simple_parameter)
            .chain(field(f, "parameter"))
            .any(|p| module.text(p) == name)
    })
}

fn unwrap_node(node: Node<'_>) -> Node<'_> {
    if node.kind() == "parenthesized_expression" {
        children(node).next().unwrap_or(node)
    } else {
        node
    }
}

fn statements(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    children(node).map(|n| {
        if n.kind() == "export_statement" {
            field(n, "declaration").unwrap_or(n)
        } else {
            n
        }
    })
}

fn const_declarations(node: Node<'_>, deadline: Deadline) -> impl Iterator<Item = Node<'_>> {
    statements(node)
        .take_while(move |_| deadline.check().is_ok())
        .filter(|n| {
            n.kind() == "lexical_declaration"
                && n.child(0).is_some_and(|kind| kind.kind() == "const")
        })
        .flat_map(children)
        .take_while(move |_| deadline.check().is_ok())
        .filter(|n| n.kind() == "variable_declarator")
}

fn const_value<'a>(
    module: &'a Module,
    at: Node<'a>,
    name: &str,
    top: bool,
    deadline: Deadline,
) -> Option<Node<'a>> {
    let body = if top {
        module.tree.root_node()
    } else {
        field(enclosing_function(at)?, "body")?
    };
    let mut scope = at;
    loop {
        deadline.check().ok()?;
        if scope == body || (!top && scope.kind() == "statement_block") {
            let mut declarations = const_declarations(scope, deadline)
                .filter(|d| field(*d, "name").is_some_and(|n| module.text(n) == name));
            if let Some(declaration) = declarations.next() {
                let value = field(declaration, "value")?;
                return (value.end_byte() < at.start_byte()
                    && declarations.next().is_none()
                    && !mutation_or_shadow(module, body, name, Some(declaration), deadline)
                    && (!top || simple_scope(module, at, name, None, deadline)))
                .then_some(value);
            }
        }
        if scope == body {
            return None;
        }
        scope = scope.parent()?;
    }
}

fn contains_identifier(module: &Module, node: Node<'_>, name: &str, deadline: Deadline) -> bool {
    if deadline.check().is_err() {
        return true;
    }
    (matches!(
        node.kind(),
        "identifier" | "shorthand_property_identifier" | "shorthand_property_identifier_pattern"
    ) && module.text(node) == name)
        || children(node).any(|child| contains_identifier(module, child, name, deadline))
}

fn mutation_or_shadow(
    module: &Module,
    node: Node<'_>,
    name: &str,
    allow: Option<Node<'_>>,
    deadline: Deadline,
) -> bool {
    if deadline.check().is_err() {
        return true;
    }
    if Some(node) == allow {
        return false;
    }
    mutation_target(node).is_some_and(|target| contains_identifier(module, target, name, deadline))
        || children(node).any(|child| mutation_or_shadow(module, child, name, allow, deadline))
}

fn mutation_target(node: Node<'_>) -> Option<Node<'_>> {
    match node.kind() {
        "assignment_expression" | "augmented_assignment_expression" | "for_in_statement" => {
            field(node, "left")
        }
        "update_expression" => field(node, "argument"),
        "variable_declarator" | "class_declaration" | "function_declaration" => field(node, "name"),
        "required_parameter" | "optional_parameter" => field(node, "pattern"),
        "catch_clause" | "arrow_function" => field(node, "parameter"),
        "function_expression" => field(node, "name"),
        "formal_parameters" => Some(node),
        _ => None,
    }
}

#[derive(Default)]
struct ForwardingIndex<'a> {
    uses: BTreeMap<&'a str, usize>,
    writes: BTreeSet<&'a str>,
    parameter_names: BTreeMap<&'a str, usize>,
    dynamic_scope: bool,
}

fn identifier_names<'a>(
    module: &'a Module,
    root: Node<'a>,
    names: &mut BTreeSet<&'a str>,
    deadline: Deadline,
) -> Result<()> {
    let mut pending = vec![root];
    while let Some(node) = pending.pop() {
        deadline.check()?;
        if matches!(
            node.kind(),
            "identifier"
                | "shorthand_property_identifier"
                | "shorthand_property_identifier_pattern"
        ) {
            names.insert(module.text(node));
        }
        pending.extend(children(node));
    }
    Ok(())
}

fn index_forwarding<'a>(
    module: &'a Module,
    function: Node<'a>,
    body: Node<'a>,
    params: &[Node<'a>],
    deadline: Deadline,
) -> Result<ForwardingIndex<'a>> {
    let mut index = ForwardingIndex {
        dynamic_scope: has_dynamic_scope(module, function, deadline),
        ..ForwardingIndex::default()
    };
    if index.dynamic_scope {
        deadline.check()?;
        return Ok(index);
    }
    for &param in params {
        let mut names = BTreeSet::new();
        let binding = field(param, "pattern")
            .or_else(|| field(param, "left"))
            .unwrap_or(param);
        identifier_names(module, binding, &mut names, deadline)?;
        let mut pending = vec![param];
        while let Some(node) = pending.pop() {
            deadline.check()?;
            if let Some(target) = mutation_target(node) {
                identifier_names(module, target, &mut names, deadline)?;
            }
            pending.extend(children(node));
        }
        for name in names {
            *index.parameter_names.entry(name).or_default() += 1;
        }
    }
    let mut pending = vec![body];
    while let Some(node) = pending.pop() {
        deadline.check()?;
        if matches!(node.kind(), "identifier" | "shorthand_property_identifier") {
            *index.uses.entry(module.text(node)).or_default() += 1;
        }
        if let Some(target) = mutation_target(node) {
            identifier_names(module, target, &mut index.writes, deadline)?;
        }
        pending.extend(children(node));
    }
    Ok(index)
}

fn simple_scope(
    module: &Module,
    at: Node<'_>,
    name: &str,
    allow: Option<Node<'_>>,
    deadline: Deadline,
) -> bool {
    let Some(function) = enclosing_function(at) else {
        return true;
    };
    enclosing_function(function).is_none()
        && field(function, "name").is_none_or(|id| module.text(id) != name)
        && !is_parameter(module, at, name, deadline)
        && field(function, "body")
            .is_none_or(|body| !mutation_or_shadow(module, body, name, allow, deadline))
}

fn import_name<'a>(
    module: &'a Module,
    statement: Node<'a>,
    name: &str,
    deadline: Deadline,
) -> Result<Option<(Node<'a>, &'a str, &'a str)>> {
    if super::source::js_runtime_imports(statement).is_none() {
        return Ok(None);
    }
    let Some(source) = field(statement, "source") else {
        return Ok(None);
    };
    let Some(spec) = specifier(module, source) else {
        return Ok(None);
    };
    let Some(clause) = children(statement).find(|n| n.kind() == "import_clause") else {
        return Ok(None);
    };
    let mut found = None;
    for binding in children(clause) {
        deadline.check()?;
        let imported = match binding.kind() {
            "identifier" if module.text(binding) == name => Some("default"),
            "namespace_import" if children(binding).any(|n| module.text(n) == name) => Some("*"),
            "named_imports" => {
                for item in children(binding) {
                    deadline.check()?;
                    if item.child(0).is_some_and(|token| token.kind() == "type") {
                        continue;
                    }
                    let Some(imported) = field(item, "name") else {
                        continue;
                    };
                    let local = field(item, "alias").unwrap_or(imported);
                    if module.text(local) == name && found.replace(module.text(imported)).is_some()
                    {
                        return Err(IncompleteReason::AmbiguousImport);
                    }
                }
                None
            }
            _ => None,
        };
        if let Some(imported) = imported
            && found.replace(imported).is_some()
        {
            return Err(IncompleteReason::AmbiguousImport);
        }
    }
    Ok(found.map(|imported| (source, spec, imported)))
}

fn exported_name<'a>(
    module: &'a Module,
    statement: Node<'a>,
    name: &str,
    deadline: Deadline,
) -> Result<Option<&'a str>> {
    let Some(clause) = children(statement).find(|n| n.kind() == "export_clause") else {
        return Ok(None);
    };
    let mut found = None;
    for item in children(clause) {
        deadline.check()?;
        let Some(local) = field(item, "name") else {
            continue;
        };
        let public = field(item, "alias").unwrap_or(local);
        if module.text(public) == name && found.replace(module.text(local)).is_some() {
            return Err(IncompleteReason::AmbiguousImport);
        }
    }
    Ok(found)
}

fn required_module<'a>(module: &'a Module, node: Node<'a>) -> Option<&'a str> {
    let function = field(node, "function")?;
    (node.kind() == "call_expression" && module.text(function) == "require").then(|| {
        arguments(node)
            .first()
            .and_then(|&arg| specifier(module, arg))
    })?
}

enum Resolution<'a> {
    Resolved(Target<'a>),
    NotFound,
    Ambiguous,
}

impl<'a> Resolution<'a> {
    fn target(self) -> Result<Option<Target<'a>>> {
        match self {
            Self::Resolved(target) => Ok(Some(target)),
            Self::NotFound => Ok(None),
            Self::Ambiguous => Err(IncompleteReason::AmbiguousImport),
        }
    }

    fn merge(self, other: Self) -> Self {
        match (self, other) {
            (Self::NotFound, hit) | (hit, Self::NotFound) => hit,
            (Self::Resolved(a), Self::Resolved(b)) if a.binding() == b.binding() => {
                Self::Resolved(a)
            }
            _ => Self::Ambiguous,
        }
    }

    fn merge_local(self, other: Self) -> Self {
        match (self, other) {
            (Self::NotFound, hit) | (hit, Self::NotFound) => hit,
            _ => Self::Ambiguous,
        }
    }

    fn with_hop(self, hop: Step) -> Self {
        match self {
            Self::Resolved(target) => Self::Resolved(Target::Via(Box::new(target), hop)),
            other => other,
        }
    }
}

#[derive(PartialEq, Eq)]
enum Binding<'a> {
    Builtin(&'a str, &'a str),
    Function(&'a Path, usize),
}

impl<'a> Target<'a> {
    fn binding(&self) -> Binding<'a> {
        match self {
            Self::Builtin(spec, name) => Binding::Builtin(spec, name),
            Self::Function(path, _, node) => Binding::Function(path, node.start_byte()),
            Self::Via(next, _) => next.binding(),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CjsObject {
    Module,
    Exports,
}

fn cjs_object(module: &Module, node: Node<'_>) -> Option<CjsObject> {
    let node = unwrap_node(node);
    if node.kind() == "identifier" && module.text(node) == "exports" {
        return Some(CjsObject::Exports);
    }
    let (object, key) = cjs_member(module, node)?;
    (object.kind() == "identifier" && module.text(object) == "module" && key == Some("exports"))
        .then_some(CjsObject::Module)
}

fn cjs_member<'a>(module: &'a Module, node: Node<'a>) -> Option<(Node<'a>, Option<&'a str>)> {
    let object = field(node, "object")?;
    match node.kind() {
        "member_expression" => Some((object, field(node, "property").map(|p| module.text(p)))),
        "subscript_expression" => Some((
            object,
            field(node, "index").and_then(|key| specifier(module, key)),
        )),
        _ => None,
    }
}

impl<'a> Flow<'a> {
    fn opaque_can_affect_sink(&self, path: &Path, call: Node<'_>) -> bool {
        self.slice.opaque_metadata_import
            || self.slice.opaque_constructors.iter().any(|(owner, sites)| {
                let root = self.slice.files[owner].tree.root_node();
                owner != path
                    || sites.iter().any(|&(start, end)| {
                        self.deadline.check().is_err()
                            || root
                                .named_descendant_for_byte_range(start, end)
                                .filter(|node| node.kind() == "new_expression")
                                .and_then(|site| field(site, "arguments"))
                                .is_none_or(|arguments| !encloses(arguments, call))
                    })
            })
    }

    fn follow_spec(
        &self,
        path: &'a Path,
        module: &Module,
        site: Node<'_>,
        spec: &'a str,
        name: &'a str,
        budget: &mut ImportBudget<'a>,
    ) -> Result<Resolution<'a>> {
        self.deadline.check()?;
        let Some(target) = self.slice.imports.get(&(path.to_owned(), spec.to_owned())) else {
            return Ok(if spec.starts_with('.') {
                Resolution::NotFound
            } else {
                Resolution::Resolved(Target::Builtin(spec, name))
            });
        };
        if budget.remaining == 0 {
            return Err(IncompleteReason::HopLimitExceeded);
        }
        let key = (target.as_path(), name);
        if !budget.active.insert(key) {
            return Ok(Resolution::NotFound);
        }
        budget.remaining -= 1;
        let result = self.export(target, &self.slice.files[target], name, budget);
        budget.remaining += 1;
        budget.active.remove(&key);
        result.map(|resolved| resolved.with_hop(step(path, module, site)))
    }

    fn export(
        &self,
        path: &'a Path,
        module: &'a Module,
        name: &'a str,
        budget: &mut ImportBudget<'a>,
    ) -> Result<Resolution<'a>> {
        let root = module.tree.root_node();
        let mut explicit = None;
        let mut stars = Vec::new();
        let mut module_value = None;
        let mut exports_value = None;
        // A rebinding to an opaque value can preserve the alias.
        let mut same_object = Some(true);
        let mut cjs_provable = true;
        let cjs_reference = |node| {
            let source = module.text(node);
            ["exports", "module"].into_iter().any(|binding| {
                source.contains(binding)
                    && contains_identifier(module, node, binding, self.deadline)
            })
        };
        for statement in children(root) {
            self.deadline.check()?;
            if statement.kind() == "export_statement" {
                let source = field(statement, "source");
                let local = exported_name(module, statement, name, self.deadline)?;
                let direct = field(statement, "declaration").or_else(|| field(statement, "value"));
                let is_default = statement
                    .child(1)
                    .is_some_and(|node| node.kind() == "default");
                let binding = if let Some(local) = local {
                    Some((None, Some(local), source))
                } else if let Some(direct) = direct {
                    if is_default {
                        (name == "default").then_some((Some(direct), None, None))
                    } else if direct.kind() == "lexical_declaration" {
                        let immutable = direct.child(0).is_some_and(|kind| kind.kind() == "const");
                        let mut found = None;
                        for decl in children(direct) {
                            self.deadline.check()?;
                            if field(decl, "name").is_some_and(|id| module.text(id) == name) {
                                let value = field(decl, "value").filter(|_| immutable);
                                found = Some((value, None, None));
                            }
                        }
                        found
                    } else {
                        field(direct, "name")
                            .filter(|id| module.text(*id) == name)
                            .map(|_| (Some(direct), None, None))
                    }
                } else {
                    if name != "default"
                        && statement.child(1).is_some_and(|node| node.kind() == "*")
                        && let Some(source) = source
                    {
                        stars.push(source);
                    }
                    None
                };
                if let Some((value, local, source)) = binding
                    && explicit
                        .replace((statement, value, local, source))
                        .is_some()
                {
                    return Ok(Resolution::Ambiguous);
                }
            }
            if !cjs_provable {
                continue;
            }
            let Some(assignment) = children(statement).next().map(unwrap_node).filter(|node| {
                statement.kind() == "expression_statement"
                    && matches!(
                        node.kind(),
                        "assignment_expression" | "augmented_assignment_expression"
                    )
            }) else {
                cjs_provable = !cjs_reference(statement);
                continue;
            };
            let Some((left, right)) = field(assignment, "left").zip(field(assignment, "right"))
            else {
                continue;
            };
            let right = unwrap_node(right);
            let direct = assignment.kind() == "assignment_expression";
            if let Some(lhs) = cjs_object(module, left) {
                let (value, other_value) = match lhs {
                    CjsObject::Module => (&mut module_value, &exports_value),
                    CjsObject::Exports => (&mut exports_value, &module_value),
                };
                if direct && let Some(rhs) = cjs_object(module, right) {
                    if lhs != rhs {
                        *value = *other_value;
                        same_object = Some(true);
                    }
                    continue;
                }
                cjs_provable = !cjs_reference(right);
                same_object = (direct
                    && matches!(
                        right.kind(),
                        "object" | "function_expression" | "arrow_function"
                    ))
                .then_some(false);
                *value = if !direct {
                    None
                } else if name == "default" {
                    Some(right)
                } else if right.kind() == "object" {
                    property(module, right, name, self.deadline)
                } else {
                    None
                };
            } else if let Some((object, key)) = cjs_member(module, left)
                && let Some(object) = cjs_object(module, object)
            {
                cjs_provable = !cjs_reference(right);
                if key.is_some_and(|key| key != name) {
                    continue;
                }
                let (value, other_value) = match object {
                    CjsObject::Module => (&mut module_value, &mut exports_value),
                    CjsObject::Exports => (&mut exports_value, &mut module_value),
                };
                *value = (direct && key.is_some()).then_some(right);
                match same_object {
                    Some(true) => *other_value = *value,
                    Some(false) => {}
                    None => *other_value = None,
                }
            } else {
                cjs_provable = !cjs_reference(statement);
            }
        }

        if let Some((statement, value, local, source)) = explicit {
            return match (value, local, source) {
                (_, Some(local), Some(source)) => match specifier(module, source) {
                    Some(spec) => self.follow_spec(path, module, source, spec, local, budget),
                    None => Ok(Resolution::NotFound),
                },
                (_, Some(local), None) => {
                    self.symbol(path, module, statement, (local, None), budget)
                }
                (Some(value), _, _) => self.export_value(path, module, value, budget),
                _ => Ok(Resolution::NotFound),
            };
        }

        let mut resolved = Resolution::NotFound;
        for source in stars {
            self.deadline.check()?;
            if let Some(spec) = specifier(module, source) {
                resolved =
                    resolved.merge(self.follow_spec(path, module, source, spec, name, budget)?);
            }
        }
        if matches!(resolved, Resolution::NotFound)
            && cjs_provable
            && let Some(value) = module_value
        {
            return self.export_value(path, module, value, budget);
        }
        Ok(resolved)
    }

    fn export_value(
        &self,
        path: &'a Path,
        module: &'a Module,
        value: Node<'a>,
        budget: &mut ImportBudget<'a>,
    ) -> Result<Resolution<'a>> {
        match value.kind() {
            "function_declaration" | "function_expression" | "arrow_function" => {
                Ok(Resolution::Resolved(Target::Function(path, module, value)))
            }
            "identifier" | "shorthand_property_identifier" | "call_expression" => {
                self.resolve_expression(path, module, value, value, budget, 8)
            }
            _ => Ok(Resolution::NotFound),
        }
    }

    fn symbol(
        &self,
        path: &'a Path,
        module: &'a Module,
        at: Node<'a>,
        (name, member): (&'a str, Option<&'a str>),
        budget: &mut ImportBudget<'a>,
    ) -> Result<Resolution<'a>> {
        self.deadline.check()?;
        if !simple_scope(module, at, name, None, self.deadline) {
            return Ok(Resolution::NotFound);
        }
        let root = module.tree.root_node();
        let mut found = Resolution::NotFound;
        for statement in children(root) {
            self.deadline.check()?;
            if let Some((source, spec, imported)) =
                import_name(module, statement, name, self.deadline)?
            {
                let symbol = match (imported, member) {
                    ("*", Some(member)) => member,
                    ("default", Some(member)) if !spec.starts_with('.') => member,
                    (bare, None) if bare != "*" => bare,
                    _ => continue,
                };
                found = found
                    .merge_local(self.follow_spec(path, module, source, spec, symbol, budget)?);
            }
        }
        for declaration in statements(root) {
            self.deadline.check()?;
            if declaration.kind() == "function_declaration"
                && member.is_none()
                && field(declaration, "name").is_some_and(|n| module.text(n) == name)
            {
                found = found.merge_local(Resolution::Resolved(Target::Function(
                    path,
                    module,
                    declaration,
                )));
            }
        }
        for declaration in const_declarations(root, self.deadline) {
            self.deadline.check()?;
            let Some((binding, value)) =
                field(declaration, "name").zip(field(declaration, "value"))
            else {
                continue;
            };
            if module.text(binding) == name
                && member.is_none()
                && matches!(value.kind(), "arrow_function" | "function_expression")
            {
                found =
                    found.merge_local(Resolution::Resolved(Target::Function(path, module, value)));
            }
            let (require, property_member) = if value.kind() == "member_expression" {
                let Some(object) = field(value, "object") else {
                    continue;
                };
                (object, field(value, "property").map(|n| module.text(n)))
            } else {
                (value, None)
            };
            let Some(spec) = required_module(module, require) else {
                continue;
            };
            if binding.kind() == "identifier" && module.text(binding) == name {
                let symbol = member.or(property_member).unwrap_or("default");
                found = found
                    .merge_local(self.follow_spec(path, module, require, spec, symbol, budget)?);
            }
            if binding.kind() == "object_pattern" && member.is_none() {
                for piece in children(binding) {
                    self.deadline.check()?;
                    let imported = match piece.kind() {
                        "shorthand_property_identifier_pattern" if module.text(piece) == name => {
                            Some(name)
                        }
                        "pair_pattern"
                            if field(piece, "value").is_some_and(|n| module.text(n) == name) =>
                        {
                            field(piece, "key").map(|n| module.text(n))
                        }
                        _ => None,
                    };
                    if let Some(imported) = imported {
                        found = found.merge_local(
                            self.follow_spec(path, module, require, spec, imported, budget)?,
                        );
                    }
                }
            }
        }
        self.deadline.check()?;
        Ok(found)
    }

    fn resolve_expression(
        &self,
        path: &'a Path,
        module: &'a Module,
        at: Node<'a>,
        expression: Node<'a>,
        budget: &mut ImportBudget<'a>,
        fuel: u8,
    ) -> Result<Resolution<'a>> {
        let Some(fuel) = fuel.checked_sub(1) else {
            return Ok(Resolution::NotFound);
        };
        let callee = unwrap_node(expression);
        if callee.kind() == "call_expression"
            && let Some(factory) = field(callee, "function")
            && let [wrapped] = arguments(callee).as_slice()
            && let Resolution::Resolved(Target::Builtin("util" | "node:util", "promisify")) =
                self.resolve_expression(path, module, callee, factory, budget, fuel)?
            && let Resolution::Resolved(target @ Target::Builtin(..)) =
                self.resolve_expression(path, module, callee, *wrapped, budget, fuel)?
        {
            return Ok(Resolution::Resolved(target));
        }
        if callee.kind() == "identifier" {
            if let Some(value) = stable_const(module, callee, self.deadline)
                && value.kind() == "call_expression"
            {
                let target = self.resolve_expression(path, module, value, value, budget, fuel)?;
                if !matches!(target, Resolution::NotFound) {
                    return Ok(target);
                }
            }
            return self.symbol(path, module, at, (module.text(callee), None), budget);
        }
        if callee.kind() == "member_expression"
            && let Some((object, property)) = field(callee, "object").zip(field(callee, "property"))
        {
            let member = module.text(property);
            if object.kind() == "identifier" {
                return self.symbol(
                    path,
                    module,
                    at,
                    (module.text(object), Some(member)),
                    budget,
                );
            }
            if let Some(spec) = required_module(module, object)
                && simple_scope(module, at, "require", None, self.deadline)
            {
                return self.follow_spec(path, module, object, spec, member, budget);
            }
        }
        Ok(Resolution::NotFound)
    }

    fn resolve(
        &self,
        path: &'a Path,
        module: &'a Module,
        at: Node<'a>,
        callee: Node<'a>,
    ) -> Result<Resolution<'a>> {
        if callee.kind() == "identifier"
            || field(callee, "object").is_some_and(|node| node.kind() == "this")
        {
            let mut bindings = self.bindings.borrow_mut();
            if let std::collections::btree_map::Entry::Vacant(entry) = bindings.entry(path) {
                entry.insert(super::super::sink_catalog::Bindings::collect(
                    &module.tree,
                    &module.text,
                    || self.deadline.check(),
                )?);
            }
            if let Some(target) = bindings[path].local_callable(callee) {
                return Ok(Resolution::Resolved(Target::Function(path, module, target)));
            }
        }
        let mut budget = ImportBudget {
            remaining: self.remaining_hops,
            active: BTreeSet::new(),
        };
        self.resolve_expression(path, module, at, callee, &mut budget, 8)
    }

    fn classify_call(
        &mut self,
        path: &'a Path,
        module: &'a Module,
        call: Node<'a>,
        bound: &LiteralArguments<'a>,
        chain: &[Step],
    ) -> Result<()> {
        self.deadline.check()?;
        let Some(callee) = field(call, "function") else {
            return Ok(());
        };
        let args = arguments(call);
        let Some(mut target) = self.resolve(path, module, call, callee)?.target()? else {
            return Ok(());
        };
        let mut used_hops = 0;
        let mut chain = chain.to_vec();
        chain.push(step(path, module, callee));
        while let Target::Via(next, hop) = target {
            chain.push(hop);
            used_hops += 1;
            target = *next;
        }
        match target {
            Target::Via(..) => unreachable!("cross-file hops were collected"),
            Target::Builtin(spec, name) => {
                let class = self.sink_class(path, module, call, (spec, name), &args, bound)?;
                let class = if class == Class::GuardedOrBenignCandidate
                    && self.opaque_can_affect_sink(path, call)
                {
                    Class::Inconclusive
                } else {
                    class
                };
                if class > self.best.0 {
                    self.best = (class, chain);
                }
            }
            Target::Function(target_path, target_module, function) => {
                let local = usize::from(target_path == path);
                let path = target_path;
                let key = (path, function.start_byte());
                if self.local_depth + local > 2
                    || self.active.len() >= 16
                    || !self.active.insert(key)
                {
                    return Ok(());
                }
                if let Some(body) = field(function, "body") {
                    let params: Vec<_> = field(function, "parameters")
                        .into_iter()
                        .flat_map(children)
                        .chain(field(function, "parameter"))
                        .collect();
                    let mut forwarded = LiteralArguments::new();
                    let scope = match self.forwarding.entry(key) {
                        std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                        std::collections::btree_map::Entry::Vacant(entry) => {
                            entry.insert(index_forwarding(
                                target_module,
                                function,
                                body,
                                &params,
                                self.deadline,
                            )?)
                        }
                    };
                    for (param, arg) in params.into_iter().zip(args.iter().copied()) {
                        self.deadline.check()?;
                        if arg.kind() == "spread_element" {
                            break;
                        }
                        let Some(binding) = simple_parameter(param)
                            .filter(|binding| binding.kind() == "identifier")
                        else {
                            continue;
                        };
                        let name = target_module.text(binding);
                        if !scope.dynamic_scope
                            && scope.parameter_names.get(name) == Some(&1)
                            && !scope.writes.contains(name)
                            && let Some(value) = forwarded_argument(
                                module,
                                arg,
                                bound,
                                self.deadline,
                                self.family == Family::Command && scope.uses.get(name) == Some(&1),
                            )
                        {
                            forwarded.insert(name, value);
                        }
                    }
                    if let Some(name) = field(function, "name") {
                        chain.push(step(path, target_module, name));
                    }
                    let previous = self.remaining_hops;
                    self.remaining_hops -= used_hops;
                    self.local_depth += local;
                    let result =
                        self.walk_calls(path, target_module, body, None, &forwarded, &chain);
                    self.local_depth -= local;
                    self.remaining_hops = previous;
                    result?;
                }
                self.active.remove(&key);
            }
        }
        Ok(())
    }

    fn walk_calls(
        &mut self,
        path: &'a Path,
        module: &'a Module,
        root: Node<'a>,
        line: Option<usize>,
        bound: &LiteralArguments<'a>,
        chain: &[Step],
    ) -> Result<()> {
        self.deadline.check()?;
        if line.is_none()
            && matches!(
                root.kind(),
                "function_declaration"
                    | "function_expression"
                    | "arrow_function"
                    | "method_definition"
            )
        {
            return Ok(());
        }
        if root.kind() == "call_expression"
            && line.is_none_or(|line| {
                (root.start_position().row + 1..=root.end_position().row + 1).contains(&line)
            })
        {
            self.classify_call(path, module, root, bound, chain)?;
        }
        for node in children(root) {
            self.deadline.check()?;
            if line.is_none_or(|line| {
                (node.start_position().row + 1..=node.end_position().row + 1).contains(&line)
            }) {
                self.walk_calls(path, module, node, line, bound, chain)?;
            }
        }
        Ok(())
    }
}

fn literal_for(
    module: &Module,
    arg: Node<'_>,
    bound: &LiteralArguments<'_>,
    deadline: Deadline,
) -> bool {
    literal(module, arg, deadline)
        || (arg.kind() == "identifier"
            && bound.get(module.text(arg)).is_some_and(|arg| arg.literal))
}

fn static_command<'a>(
    module: &'a Module,
    node: Node<'a>,
    bound: &LiteralArguments<'a>,
    deadline: Deadline,
) -> Option<&'a str> {
    let node = unwrap_node(node);
    specifier(module, node)
        .or_else(|| bound.get(module.text(node)).and_then(|arg| arg.command))
        .or_else(|| stable_const(module, node, deadline).and_then(|node| specifier(module, node)))
}

fn constant_string(
    module: &Module,
    node: Node<'_>,
    bound: &LiteralArguments<'_>,
    deadline: Deadline,
) -> bool {
    let node = unwrap_node(node);
    specifier(module, node).is_some()
        || node.kind() == "identifier"
            && (bound.get(module.text(node)).is_some_and(|arg| arg.string)
                && enclosing_function(node)
                    .is_some_and(|function| !has_dynamic_scope(module, function, deadline))
                || stable_const(module, node, deadline)
                    .and_then(|value| specifier(module, unwrap_node(value)))
                    .is_some())
}

fn has_dynamic_scope(module: &Module, node: Node<'_>, deadline: Deadline) -> bool {
    deadline.check().is_err()
        || node.kind() == "with_statement"
        || node.kind() == "call_expression"
            && field(node, "function").is_some_and(|function| {
                let function = unwrap_node(function);
                function.kind() == "identifier" && module.text(function) == "eval"
            })
        || children(node).any(|child| has_dynamic_scope(module, child, deadline))
}

fn constant_switch_command(
    module: &Module,
    call: Node<'_>,
    command: Node<'_>,
    deadline: Deadline,
) -> bool {
    if command.kind() != "identifier" {
        return false;
    }
    let Some(statement) = call.parent().filter(|parent| {
        matches!(parent.kind(), "return_statement" | "expression_statement")
            && children(*parent).next() == Some(call)
    }) else {
        return false;
    };
    if statement.parent() != enclosing_function(call).and_then(|f| field(f, "body")) {
        return false;
    }
    let mut preceding = statement;
    let mut previous = || {
        loop {
            deadline.check().ok()?;
            preceding = preceding.prev_named_sibling()?;
            if preceding.kind() != "comment" {
                return Some(preceding);
            }
        }
    };
    let Some(selection) = previous().filter(|node| node.kind() == "switch_statement") else {
        return false;
    };
    let Some(declaration) = previous().filter(|node| {
        node.kind() == "lexical_declaration"
            && node.child(0).is_some_and(|kind| kind.kind() == "let")
    }) else {
        return false;
    };
    let name = module.text(command);
    let mut declarations = children(declaration);
    if !declarations.next().is_some_and(|binding| {
        field(binding, "value").is_none()
            && field(binding, "name")
                .is_some_and(|id| id.kind() == "identifier" && module.text(id) == name)
    }) || declarations.next().is_some()
    {
        return false;
    }
    let Some(body) = field(selection, "body") else {
        return false;
    };
    let mut assigned = false;
    let mut rejected = false;
    for arm in children(body) {
        if deadline.check().is_err() {
            return false;
        }
        let mut parts = children(arm);
        match arm.kind() {
            "switch_case" => {
                let (Some(label), Some(statement), Some(exit), None) =
                    (parts.next(), parts.next(), parts.next(), parts.next())
                else {
                    return false;
                };
                if specifier(module, label).is_none()
                    || statement.kind() != "expression_statement"
                    || exit.kind() != "break_statement"
                    || children(exit).next().is_some()
                    || !children(statement).next().is_some_and(|assignment| {
                        assignment.kind() == "assignment_expression"
                            && assignment
                                .child(1)
                                .is_some_and(|operator| operator.kind() == "=")
                            && field(assignment, "left").is_some_and(|left| {
                                left.kind() == "identifier" && module.text(left) == name
                            })
                            && field(assignment, "right")
                                .and_then(|right| specifier(module, right))
                                .is_some_and(token)
                    })
                {
                    return false;
                }
                assigned = true;
            }
            "switch_default" if !rejected && parts.next().is_some_and(rejects) => rejected = true,
            _ => return false,
        }
    }
    assigned && rejected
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
        best: (Class::Inconclusive, Vec::new()),
        active: BTreeSet::new(),
        remaining_hops: max_hops,
        local_depth: 0,
        bindings: RefCell::default(),
        forwarding: BTreeMap::new(),
    };
    let module = &slice.files[&slice.entry];
    flow.walk_calls(
        &slice.entry,
        module,
        module.tree.root_node(),
        Some(line),
        &LiteralArguments::new(),
        &[],
    )?;
    deadline.check()?;
    Ok(flow.best)
}

fn method<'a>(module: &Module, expression: Node<'a>, name: &str) -> Option<Node<'a>> {
    let callee = field(expression, "function")?;
    (expression.kind() == "call_expression"
        && callee.kind() == "member_expression"
        && field(callee, "property").is_some_and(|p| module.text(p) == name))
    .then(|| field(callee, "object"))?
}

fn rejects(node: Node<'_>) -> bool {
    matches!(node.kind(), "return_statement" | "throw_statement")
        || (node.kind() == "statement_block" && children(node).next().is_some_and(rejects))
}

fn guard_expression<'a>(module: &'a Module, expression: Node<'a>, deadline: Deadline) -> Node<'a> {
    let expression = unwrap_node(expression);
    stable_const(module, expression, deadline).map_or(expression, unwrap_node)
}

fn const_js_statement(node: Node<'_>) -> bool {
    node.kind() == "lexical_declaration"
        && node.child(0).is_some_and(|token| token.kind() == "const")
}

fn only_js_statement(node: Node<'_>) -> Option<Node<'_>> {
    if node.kind() != "statement_block" {
        return Some(node);
    }
    let mut statements = children(node);
    match (statements.next(), statements.next()) {
        (Some(statement), None) => Some(statement),
        _ => None,
    }
}

fn returned(node: Node<'_>) -> Option<Node<'_>> {
    (node.kind() == "return_statement")
        .then(|| children(node).next())
        .flatten()
}

fn js_parameter_nodes(function: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    field(function, "parameters")
        .into_iter()
        .flat_map(children)
        .chain(field(function, "parameter"))
}

fn async_function(node: Node<'_>) -> bool {
    node.child(0).is_some_and(|token| token.kind() == "async")
}

fn preceding_guard<'a>(
    module: &'a Module,
    call: Node<'a>,
    mut proves: impl FnMut(Node<'a>) -> Result<bool>,
    deadline: Deadline,
) -> Result<bool> {
    let mut cursor = call;
    while let Some(parent) = cursor.parent() {
        deadline.check()?;
        if parent.kind() == "if_statement"
            && field(parent, "consequence") == Some(cursor)
            && let Some(condition) = field(parent, "condition")
            && proves(guard_expression(module, condition, deadline))?
        {
            return Ok(true);
        }
        if parent.kind() == "statement_block" {
            for sibling in
                children(parent).take_while(|sibling| sibling.start_byte() < cursor.start_byte())
            {
                deadline.check()?;
                if sibling.kind() == "if_statement"
                    && field(sibling, "consequence").is_some_and(rejects)
                    && let Some(test) = field(sibling, "condition").map(unwrap_node)
                    && test.kind() == "unary_expression"
                    && field(test, "operator").is_some_and(|n| module.text(n) == "!")
                    && let Some(arg) = field(test, "argument")
                    && proves(guard_expression(module, arg, deadline))?
                {
                    return Ok(true);
                }
            }
        }
        if matches!(
            parent.kind(),
            "function_declaration" | "function_expression" | "arrow_function" | "method_definition"
        ) {
            break;
        }
        cursor = parent;
    }
    Ok(false)
}

fn token(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

fn literal_switch(module: &Module, call: Node<'_>, argument: Node<'_>, deadline: Deadline) -> bool {
    let Some(function) = enclosing_function(call) else {
        return false;
    };
    let Some(body) = field(function, "body") else {
        return false;
    };
    for statement in children(body).take_while(|node| node.end_byte() <= call.start_byte()) {
        if deadline.check().is_err() {
            return false;
        }
        if statement.kind() != "switch_statement"
            || field(statement, "value")
                .map(unwrap_node)
                .is_none_or(|value| module.text(value) != module.text(argument))
        {
            continue;
        }
        let Some(switch_body) = field(statement, "body") else {
            continue;
        };
        let mut default_rejects = false;
        let mut has_case = false;
        let mut valid = true;
        for arm in children(switch_body) {
            if deadline.check().is_err() {
                return false;
            }
            match arm.kind() {
                "switch_case" => {
                    let mut items = children(arm);
                    valid &= items
                        .next()
                        .is_some_and(|value| specifier(module, value).is_some_and(token))
                        && items.next().is_some_and(|stmt| {
                            stmt.kind() == "break_statement" && children(stmt).next().is_none()
                        })
                        && items.next().is_none();
                    has_case = true;
                }
                "switch_default" if !default_rejects => {
                    default_rejects = children(arm).next().is_some_and(rejects);
                    valid &= default_rejects;
                }
                _ => valid = false,
            }
        }
        if valid && has_case && default_rejects {
            return true;
        }
    }
    false
}

fn unshadowed_intrinsic(module: &Module, at: Node<'_>, name: &str, deadline: Deadline) -> bool {
    let root = module.tree.root_node();
    !is_parameter(module, at, name, deadline)
        && !mutation_or_shadow(module, root, name, None, deadline)
        && statements(root)
            .filter(|node| node.kind() == "import_statement")
            .all(|statement| matches!(import_name(module, statement, name, deadline), Ok(None)))
}

fn url_initializer<'a>(
    module: &'a Module,
    at: Node<'a>,
    object: Node<'a>,
    deadline: Deadline,
) -> Option<(Node<'a>, Node<'a>, Option<Node<'a>>)> {
    if let Some(value) = stable_const(module, object, deadline) {
        return Some((value, field(value.parent()?, "name")?, None));
    }
    let body = field(enclosing_function(at)?, "body")?;
    let before: Vec<_> = statements(body)
        .take(9)
        .take_while(|statement| statement.end_byte() <= at.start_byte())
        .collect();
    let [declaration, attempt] = before.windows(2).find(|pair| {
        children(pair[0]).any(|binding| {
            field(binding, "name").is_some_and(|name| module.text(name) == module.text(object))
        })
    })?
    else {
        return None;
    };
    let (declaration, attempt) = (*declaration, *attempt);
    if declaration.kind() != "lexical_declaration"
        || declaration.child(0)?.kind() != "let"
        || attempt.kind() != "try_statement"
        || field(attempt, "finalizer").is_some()
    {
        return None;
    }
    let [binding] = children(declaration).collect::<Vec<_>>().try_into().ok()?;
    let name = field(binding, "name")?;
    if name.kind() != "identifier"
        || module.text(name) != module.text(object)
        || field(binding, "value").is_some()
    {
        return None;
    }
    let assignment = only_js_statement(field(attempt, "body")?)?;
    let expression = children(assignment).next()?;
    let left = field(expression, "left")?;
    if assignment.kind() != "expression_statement"
        || expression.kind() != "assignment_expression"
        || left.kind() != "identifier"
        || module.text(left) != module.text(name)
    {
        return None;
    }
    let reject = only_js_statement(field(field(attempt, "handler")?, "body")?)?;
    if !url_rejects(module, reject, deadline) {
        return None;
    }
    Some((field(expression, "right")?, name, Some(left)))
}

fn url_rejects(module: &Module, statement: Node<'_>, deadline: Deadline) -> bool {
    let Some(statement) = only_js_statement(statement) else {
        return false;
    };
    if statement.kind() == "throw_statement" {
        return true;
    }
    statement.kind() == "expression_statement"
        && children(statement)
            .next()
            .and_then(|call| field(call, "function"))
            .and_then(|callee| stable_const(module, callee, deadline))
            .filter(|function| matches!(function.kind(), "arrow_function" | "function_expression"))
            .and_then(|function| field(function, "body"))
            .and_then(only_js_statement)
            .is_some_and(|node| node.kind() == "throw_statement")
}

fn url_protocol_guard<'a>(
    module: &'a Module,
    call: Node<'a>,
    input: Node<'a>,
    deadline: Deadline,
) -> Result<bool> {
    let input = unwrap_node(input);
    let Some(object) = field(input, "object").filter(|node| node.kind() == "identifier") else {
        return Ok(false);
    };
    if input.kind() != "member_expression"
        || field(input, "property").is_none_or(|node| module.text(node) != "href")
        || !unshadowed_intrinsic(module, call, "URL", deadline)
    {
        return Ok(false);
    }
    let name = module.text(object);
    let Some((initializer, declaration, assignment)) =
        url_initializer(module, call, object, deadline)
    else {
        return Ok(false);
    };
    if initializer.kind() != "new_expression"
        || field(initializer, "constructor")
            .is_none_or(|node| node.kind() != "identifier" || module.text(node) != "URL")
        || arguments(initializer).len() != 1
    {
        return Ok(false);
    }
    let mut stable = true;
    super::super::sink_catalog::walk(&module.tree, |reference| {
        deadline.check()?;
        if matches!(
            reference.kind(),
            "identifier" | "shorthand_property_identifier"
        ) && module.text(reference) == name
            && reference != declaration
            && Some(reference) != assignment
        {
            stable &= reference.parent().is_some_and(|parent| {
                parent.kind() == "member_expression"
                    && field(parent, "object") == Some(reference)
                    && field(parent, "property").is_some_and(|property| {
                        matches!(module.text(property), "href" | "protocol")
                    })
                    && parent.parent().is_some_and(|use_site| {
                        !matches!(
                            use_site.kind(),
                            "assignment_expression"
                                | "augmented_assignment_expression"
                                | "update_expression"
                                | "unary_expression"
                        )
                    })
            });
        }
        Ok(())
    })?;
    if !stable {
        return Ok(false);
    }
    let property_of = |access: Node<'a>, property: &str| {
        let access = unwrap_node(access);
        access.kind() == "member_expression"
            && field(access, "property").is_some_and(|node| module.text(node) == property)
            && field(access, "object")
                .is_some_and(|node| node.kind() == "identifier" && module.text(node) == name)
    };
    let protocol = |access| property_of(access, "protocol");
    let root = module.tree.root_node();
    let body = enclosing_function(call)
        .and_then(|function| field(function, "body"))
        .unwrap_or(root);
    let shell_safe = preceding_guard(
        module,
        call,
        |test| {
            let Some(regex) = method(module, test, "test") else {
                return Ok(false);
            };
            // URL serialization preserves some command metacharacters.
            Ok(regex.kind() == "regex"
                && matches!(
                    module.text(regex),
                    "/^[A-Za-z0-9:/._?=#-]+$/" | "/^[a-z0-9:/._?=#-]+$/i"
                )
                && matches!(arguments(test).as_slice(), [value] if property_of(*value, "href")))
        },
        deadline,
    )?;
    if !shell_safe {
        return Ok(false);
    }
    let allowed = |value| matches!(specifier(module, value), Some("http:" | "https:"));
    let atom = |test: Node<'a>, operator| {
        let test = unwrap_node(test);
        field(test, "operator").is_some_and(|op| op.kind() == operator)
            && field(test, "left")
                .zip(field(test, "right"))
                .is_some_and(|(left, right)| {
                    (protocol(left) && allowed(right)) || (protocol(right) && allowed(left))
                })
    };
    let collection = |test: Node<'a>| {
        if let Some(array) = method(module, test, "includes") {
            return literal_collection(module, array, deadline).is_some_and(|array| {
                array.kind() == "array"
                    && children(array).next().is_some()
                    && children(array).all(allowed)
            });
        }
        let Some(set) =
            method(module, test, "has").and_then(|node| literal_collection(module, node, deadline))
        else {
            return false;
        };
        set.kind() == "new_expression"
            && field(set, "constructor").is_some_and(|node| module.text(node) == "Set")
            && unshadowed_intrinsic(module, set, "Set", deadline)
            && matches!(arguments(set).as_slice(), [array] if array.kind() == "array"
                && children(*array).next().is_some() && children(*array).all(allowed))
    };
    let predicate = |test: Node<'a>, accepting| {
        let op = if accepting { "===" } else { "!==" };
        let join = if accepting { "||" } else { "&&" };
        atom(test, op)
            || (field(test, "operator").is_some_and(|node| node.kind() == join)
                && field(test, "left")
                    .zip(field(test, "right"))
                    .is_some_and(|(left, right)| atom(left, op) && atom(right, op)))
            || (accepting
                && collection(test)
                && matches!(arguments(test).as_slice(), [access] if protocol(*access)))
    };
    if preceding_guard(module, call, |test| Ok(predicate(test, true)), deadline)? {
        return Ok(true);
    }
    let mut cursor = call;
    while let Some(parent) = cursor.parent() {
        deadline.check()?;
        if parent.kind() == "statement_block" {
            for sibling in
                children(parent).take_while(|node| node.start_byte() < cursor.start_byte())
            {
                deadline.check()?;
                if sibling.kind() == "if_statement"
                    && field(sibling, "consequence").is_some_and(rejects)
                    && field(sibling, "condition")
                        .is_some_and(|test| predicate(unwrap_node(test), false))
                {
                    return Ok(true);
                }
            }
        }
        if parent == body {
            break;
        }
        cursor = parent;
    }
    Ok(false)
}

fn starts_at_zero(module: &Module, args: &[Node<'_>]) -> bool {
    match args {
        [_] => true,
        [_, offset] => offset.kind() == "number" && module.text(*offset) == "0",
        _ => false,
    }
}

fn stable_const<'a>(
    module: &'a Module,
    reference: Node<'a>,
    deadline: Deadline,
) -> Option<Node<'a>> {
    if reference.kind() != "identifier" {
        return None;
    }
    let name = module.text(reference);
    const_value(module, reference, name, false, deadline)
        .or_else(|| const_value(module, reference, name, true, deadline))
}

fn captured_const<'a>(module: &'a Module, node: Node<'a>, deadline: Deadline) -> Option<Node<'a>> {
    let name = module.text(node);
    let mut at = node;
    if node.kind() != "identifier" {
        return None;
    }
    loop {
        deadline.check().ok()?;
        if let Some(value) = const_value(module, at, name, false, deadline)
            .or_else(|| const_value(module, at, name, true, deadline))
        {
            return Some(value);
        }
        let function = enclosing_function(at)?;
        if is_parameter(module, at, name, deadline)
            || field(function, "name").is_some_and(|binding| module.text(binding) == name)
            || field(function, "body")
                .is_some_and(|body| mutation_or_shadow(module, body, name, None, deadline))
        {
            return None;
        }
        at = function;
    }
}

fn shell_option(module: &Module, options: Option<Node<'_>>, deadline: Deadline) -> Option<bool> {
    let Some(options) = options else {
        return Some(false);
    };
    if matches!(options.kind(), "arrow_function" | "function_expression") {
        return Some(false);
    }
    if options.kind() != "object" {
        return None;
    }
    let mut seen = BTreeSet::new();
    let mut shell = false;
    for pair in children(options) {
        deadline.check().ok()?;
        if pair.kind() != "pair" {
            return None;
        }
        let key = field(pair, "key")?;
        let name = match key.kind() {
            "property_identifier" if !module.text(key).contains('\\') => module.text(key),
            "string" => specifier(module, key)?,
            _ => return None,
        };
        if !seen.insert(name) || name == "__proto__" {
            return None;
        }
        let value = field(pair, "value")?;
        match (name, value.kind()) {
            ("shell" | "windowsVerbatimArguments", "false") => {}
            ("shell", "true") => shell = true,
            ("cwd", "string") if specifier(module, value).is_some() => {}
            ("env", "object") if literal_environment(module, value, deadline) => {}
            ("windowsHide" | "detached", "true" | "false") => {}
            ("timeout" | "maxBuffer" | "uid" | "gid", "number") => {}
            ("encoding", "string") if specifier(module, value).is_some() => {}
            _ => return None,
        }
    }
    Some(shell)
}

fn literal_environment(module: &Module, object: Node<'_>, deadline: Deadline) -> bool {
    let mut names = BTreeSet::new();
    children(object).all(|entry| {
        deadline.check().is_ok()
            && entry.kind() == "pair"
            && field(entry, "key").is_some_and(|key| {
                let key = if key.kind() == "string" {
                    specifier(module, key)
                } else if key.kind() == "property_identifier" && !module.text(key).contains('\\') {
                    Some(module.text(key))
                } else {
                    None
                };
                key.is_some_and(|key| key != "__proto__" && names.insert(key))
            })
            && field(entry, "value").is_some_and(|value| specifier(module, value).is_some())
    })
}

fn literal_launcher_url(url: &str) -> bool {
    url.bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b":/._?=#-".contains(&byte))
        && (url.starts_with("https://") || url.starts_with("http://"))
        && reqwest::Url::parse(url).is_ok_and(|url| url.has_host())
}

fn read_only_root_use(module: &Module, reference: Node<'_>) -> bool {
    let Some(parent) = reference.parent() else {
        return false;
    };
    if parent.kind() == "for_in_statement" {
        return field(parent, "right") == Some(reference)
            && field(parent, "operator").is_some_and(|op| op.kind() == "of");
    }
    if parent.kind() != "member_expression" || field(parent, "object") != Some(reference) {
        return false;
    }
    let Some(use_site) = parent.parent() else {
        return false;
    };
    match field(parent, "property").map(|node| module.text(node)) {
        Some("length") => {
            field(use_site, "left") != Some(parent)
                && !matches!(use_site.kind(), "update_expression" | "unary_expression")
        }
        Some("some") if field(use_site, "function") == Some(parent) => {
            matches!(arguments(use_site).as_slice(), [callback] if callback.kind() == "arrow_function"
                && js_parameter_nodes(*callback).count() == 1)
        }
        _ => false,
    }
}

fn literal_collection<'a>(
    module: &'a Module,
    node: Node<'a>,
    deadline: Deadline,
) -> Option<Node<'a>> {
    tracked_collection(module, node, deadline, false)
}

fn tracked_collection<'a>(
    module: &'a Module,
    node: Node<'a>,
    deadline: Deadline,
    allow_push: bool,
) -> Option<Node<'a>> {
    let node = unwrap_node(node);
    if matches!(node.kind(), "array" | "new_expression") {
        return Some(node);
    }
    let initializer = stable_const(module, node, deadline)?;
    let name = module.text(node);
    for &key in module.js_names(name, deadline).ok()? {
        deadline.check().ok()?;
        let reference = module.node(key)?;
        if reference != node {
            let push = allow_push
                && initializer.kind() == "array"
                && reference.parent().is_some_and(|member| {
                    member.kind() == "member_expression"
                        && field(member, "object") == Some(reference)
                        && field(member, "property")
                            .is_some_and(|property| module.text(property) == "push")
                        && member.parent().is_some_and(|call| {
                            call.kind() == "call_expression"
                                && field(call, "function") == Some(member)
                        })
                });
            let stable = push
                || initializer
                    .parent()
                    .and_then(|binding| field(binding, "name"))
                    == Some(reference)
                    && !reference
                        .parent()
                        .and_then(|binding| binding.parent())
                        .and_then(|decl| decl.parent())
                        .is_some_and(|statement| statement.kind() == "export_statement");
            if !stable {
                return None;
            }
        }
    }
    Some(initializer)
}

fn literal_argv_parts<'a>(
    module: &'a Module,
    expression: Node<'a>,
    fuel: u8,
    deadline: Deadline,
) -> Option<Vec<Node<'a>>> {
    deadline.check().ok()?;
    let expression = unwrap_node(expression);
    if expression.kind() == "identifier" && fuel > 0 {
        let value = tracked_collection(module, expression, deadline, false)?;
        return literal_argv_parts(module, value, fuel - 1, deadline);
    }
    if expression.kind() == "array" {
        let items: Vec<_> = children(expression).take(129).collect();
        return (items.len() <= 128 && items.iter().all(|item| item.kind() != "spread_element"))
            .then_some(items);
    }
    if expression.kind() != "call_expression" || fuel == 0 {
        return None;
    }
    let mut parts = literal_argv_parts(
        module,
        method(module, expression, "concat")?,
        fuel - 1,
        deadline,
    )?;
    let arguments = field(expression, "arguments")?;
    for item in children(arguments) {
        parts.extend(literal_argv_parts(module, item, fuel - 1, deadline)?);
        if parts.len() > 128 {
            return None;
        }
    }
    Some(parts)
}

fn argv_proof<'a>(
    module: &'a Module,
    expression: Node<'a>,
    bound: &LiteralArguments<'a>,
    deadline: Deadline,
) -> Option<ArgvProof> {
    let expression = unwrap_node(expression);
    let items = if expression.kind() == "identifier" {
        if let Some(proof) = bound.get(module.text(expression)).and_then(|arg| arg.argv) {
            return Some(proof);
        }
        let initializer = tracked_collection(module, expression, deadline, true)?;
        let mut items = literal_argv_parts(module, initializer, 2, deadline)?;
        let declaration = initializer.parent()?.parent()?;
        let block = declaration.parent()?;
        let function = enclosing_function(expression);
        let mut pushes = Vec::new();
        for &key in module.js_names(module.text(expression), deadline).ok()? {
            deadline.check().ok()?;
            let reference = module.node(key)?;
            if let Some(node) = reference.parent().and_then(|member| member.parent())
                && method(module, node, "push") == Some(reference)
            {
                let valid = enclosing_function(node) == function
                    && node.parent().is_some_and(|stmt| {
                        stmt.kind() == "expression_statement" && stmt.parent() == Some(block)
                    })
                    && declaration.end_byte() < node.start_byte()
                    && node.end_byte() < expression.start_byte();
                if !valid {
                    return None;
                }
                pushes.push(node);
            }
        }
        pushes.sort_by_key(Node::start_byte);
        for push in pushes {
            for item in children(field(push, "arguments")?) {
                if item.kind() == "spread_element" || items.len() == 128 {
                    return None;
                }
                items.push(item);
            }
        }
        items
    } else {
        literal_argv_parts(module, expression, 2, deadline)?
    };
    let git_operands = items.len() >= 2
        && specifier(module, items[0]) == Some("status")
        && specifier(module, items[1]) == Some("--");
    Some(ArgvProof {
        literal: items.iter().all(|item| literal(module, *item, deadline)),
        git_operands,
    })
}

fn known_options<'a>(
    module: &'a Module,
    node: Node<'a>,
    bound: &LiteralArguments<'a>,
    deadline: Deadline,
) -> Option<bool> {
    let node = unwrap_node(node);
    if node.kind() != "identifier" {
        return (node.kind() == "object")
            .then(|| shell_option(module, Some(node), deadline))
            .flatten();
    }
    if let Some(value) = bound.get(module.text(node)).and_then(|arg| arg.shell) {
        return Some(value);
    }
    let value = stable_const(module, node, deadline)?;
    let binding = field(value.parent()?, "name")?;
    let declaration = binding.parent()?.parent()?;
    if declaration
        .parent()
        .is_some_and(|parent| parent.kind() == "export_statement")
    {
        return None;
    }
    for &key in module.js_names(module.text(node), deadline).ok()? {
        deadline.check().ok()?;
        let reference = module.node(key)?;
        if reference != node && reference != binding {
            return None;
        }
    }
    (value.kind() == "object")
        .then(|| shell_option(module, Some(value), deadline))
        .flatten()
}

fn forwarded_argument<'a>(
    module: &'a Module,
    arg: Node<'a>,
    bound: &LiteralArguments<'a>,
    deadline: Deadline,
    command_options: bool,
) -> Option<LiteralArgument<'a>> {
    let value = LiteralArgument {
        literal: literal_for(module, arg, bound, deadline),
        string: constant_string(module, arg, bound, deadline),
        command: static_command(module, arg, bound, deadline),
        argv: command_options
            .then(|| argv_proof(module, arg, bound, deadline))
            .flatten(),
        shell: command_options
            .then(|| known_options(module, arg, bound, deadline))
            .flatten(),
    };
    (value.literal || value.string || value.argv.is_some() || value.shell.is_some())
        .then_some(value)
}

impl<'a> Flow<'a> {
    fn opaque_data(
        &self,
        path: &Path,
        module: &'a Module,
        node: Node<'a>,
        fuel: usize,
    ) -> Result<bool> {
        self.deadline.check()?;
        if fuel == 0 {
            return Ok(true);
        }
        if let Some(spec) = required_module(module, node)
            && self
                .slice
                .data_imports
                .contains(&(path.to_owned(), spec.to_owned()))
        {
            return Ok(true);
        }
        if node.kind() == "identifier" {
            let name = module.text(node);
            for statement in
                children(module.tree.root_node()).filter(|n| n.kind() == "import_statement")
            {
                self.deadline.check()?;
                if let Some((_, spec, _)) = import_name(module, statement, name, self.deadline)?
                    && self
                        .slice
                        .data_imports
                        .contains(&(path.to_owned(), spec.to_owned()))
                {
                    return Ok(true);
                }
            }
            if let Some(value) = stable_const(module, node, self.deadline) {
                return self.opaque_data(path, module, value, fuel - 1);
            }
        }
        for child in children(node) {
            if self.opaque_data(path, module, child, fuel - 1)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn url_sanitizer_return(
        &self,
        path: &'a Path,
        module: &'a Module,
        argument: Node<'a>,
    ) -> Result<bool> {
        let Some((_, target, function, _)) = self.guard_target(path, module, argument, 1)? else {
            return Ok(false);
        };
        let Some(body) = field(function, "body").filter(|body| body.kind() == "statement_block")
        else {
            return Ok(false);
        };
        if async_function(function) {
            return Ok(false);
        }
        let statements: Vec<_> = statements(body).take(9).collect();
        let Some((last, prefix)) = statements.split_last() else {
            return Ok(false);
        };
        if statements.len() > 8 {
            return Ok(false);
        }
        for statement in prefix {
            match statement.kind() {
                "lexical_declaration" | "try_statement" => {}
                "if_statement"
                    if field(*statement, "alternative").is_none()
                        && field(*statement, "consequence")
                            .is_some_and(|branch| url_rejects(target, branch, self.deadline)) => {}
                _ => return Ok(false),
            }
        }
        let Some(value) = returned(*last) else {
            return Ok(false);
        };
        // An early return, including one in a try or catch, cannot bypass the proof.
        let mut count = 0;
        super::super::sink_catalog::walk(&target.tree, |node| {
            self.deadline.check()?;
            if node.kind() == "return_statement" && enclosing_function(node) == Some(function) {
                count += 1;
            }
            Ok(())
        })?;
        Ok(count == 1 && url_protocol_guard(target, *last, value, self.deadline)?)
    }

    fn sink_class(
        &self,
        path: &'a Path,
        module: &'a Module,
        call: Node<'a>,
        (spec, name): (&str, &str),
        args: &[Node<'a>],
        bound: &LiteralArguments<'a>,
    ) -> Result<Class> {
        let Some(&first) = args.first() else {
            return Ok(Class::Inconclusive);
        };
        if self
            .slice
            .data_imports
            .iter()
            .any(|(importer, _)| importer == path)
        {
            for arg in args {
                if self.opaque_data(path, module, *arg, 24)? {
                    return Ok(Class::Inconclusive);
                }
            }
        }
        let spec = spec.strip_prefix("node:").unwrap_or(spec);
        Ok(match self.family {
            Family::Command if matches!(spec, "child_process" | "cross-spawn" | "execa") => {
                let name = match (spec, name) {
                    ("cross-spawn", "default" | "spawn") => "spawn",
                    ("cross-spawn", "sync") => "spawnSync",
                    ("execa", "default" | "execa" | "execaSync") => "spawn",
                    ("execa", "execaCommand" | "execaCommandSync") => "exec",
                    ("cross-spawn" | "execa", _) => return Ok(Class::Inconclusive),
                    (_, name) => name,
                };
                let command_literal = constant_string(module, first, bound, self.deadline)
                    || constant_switch_command(module, call, first, self.deadline);
                let command_guarded = command_literal || self.command_guard(module, call, first)?;
                match name {
                    "exec" | "execSync"
                        if command_guarded
                            && (args.len() == 1
                                || args.len() == 2
                                    && known_options(module, args[1], bound, self.deadline)
                                        .is_some()) =>
                    {
                        Class::GuardedOrBenignCandidate
                    }
                    "exec" | "execSync" if !command_guarded => Class::CorroboratedSinkFlow,
                    "exec" | "execSync" => Class::Inconclusive,
                    "spawn" | "spawnSync" | "execFile" | "execFileSync" => {
                        let argv = args.get(1).copied().filter(|node| {
                            node.kind() != "object" && node.kind() != "spread_element"
                        });
                        let options = if argv.is_some() {
                            args.get(2)
                        } else {
                            args.get(1)
                        }
                        .copied();
                        let proof =
                            argv.and_then(|arg| argv_proof(module, arg, bound, self.deadline));
                        let constant_argv = proof.is_some_and(|proof| proof.literal);
                        let command = static_command(module, first, bound, self.deadline);
                        let safe_operands = matches!(command, Some("git" | "git.exe"))
                            && proof.is_some_and(|proof| proof.git_operands);
                        let dynamic = !command_guarded || argv.is_some() && !constant_argv;
                        let shell = match options {
                            None => Some(false),
                            Some(options) => known_options(module, options, bound, self.deadline),
                        };
                        match shell {
                            Some(_)
                                if command_guarded
                                    && constant_argv
                                    && matches!(args.len(), 2 | 3) =>
                            {
                                Class::GuardedOrBenignCandidate
                            }
                            Some(false) if safe_operands && matches!(args.len(), 2 | 3) => {
                                Class::GuardedOrBenignCandidate
                            }
                            Some(_) if dynamic => Class::CorroboratedSinkFlow,
                            _ => Class::Inconclusive,
                        }
                    }
                    _ => Class::Inconclusive,
                }
            }
            Family::Command if spec == "open" && matches!(name, "default" | "openApp") => {
                if args.len() == 1
                    && (specifier(module, first).is_some_and(literal_launcher_url)
                        || url_protocol_guard(module, call, first, self.deadline)?
                        || self.url_sanitizer_return(path, module, first)?)
                {
                    Class::GuardedOrBenignCandidate
                } else {
                    Class::CorroboratedSinkFlow
                }
            }
            Family::Path => {
                let Some(paths) = super::super::sink_catalog::js_file_paths(spec, name) else {
                    return Ok(Class::Inconclusive);
                };
                let safe = |argument| -> Result<bool> {
                    Ok(specifier(module, argument).is_some()
                        || literal_for(module, argument, bound, self.deadline)
                        || self.path_guard(path, module, call, argument)?)
                };
                if !safe(first)? {
                    Class::CorroboratedSinkFlow
                } else if paths == 1 {
                    Class::GuardedOrBenignCandidate
                } else if let Some(second) = args.get(1) {
                    if safe(*second)? {
                        Class::GuardedOrBenignCandidate
                    } else {
                        Class::CorroboratedSinkFlow
                    }
                } else {
                    Class::Inconclusive
                }
            }
            _ => Class::Inconclusive,
        })
    }

    fn command_guard(&self, module: &Module, call: Node<'_>, arg: Node<'_>) -> Result<bool> {
        let Some(function) = enclosing_function(call) else {
            return Ok(false);
        };
        if arg.kind() != "identifier"
            || !is_parameter(module, call, module.text(arg), self.deadline)
            || has_dynamic_scope(module, function, self.deadline)
            || field(function, "body").is_none_or(|body| {
                mutation_or_shadow(module, body, module.text(arg), None, self.deadline)
            })
        {
            return Ok(false);
        }
        if literal_switch(module, call, arg, self.deadline) {
            return Ok(true);
        }
        preceding_guard(
            module,
            call,
            |test| {
                let values = arguments(test);
                if values.len() != 1 || module.text(values[0]) != module.text(arg) {
                    return Ok(false);
                }
                if let Some(allowlist) = method(module, test, "includes") {
                    let list = literal_collection(module, allowlist, self.deadline);
                    return Ok(list.is_some_and(|list| {
                        list.kind() == "array"
                            && children(list).next().is_some()
                            && children(list).all(|value| {
                                self.deadline.check().is_ok()
                                    && specifier(module, value).is_some_and(token)
                            })
                    }));
                }
                let Some(regex) = method(module, test, "test").filter(|r| r.kind() == "regex")
                else {
                    return Ok(false);
                };
                // An anchored finite alternation with no flags or metacharacters
                // in its members is equivalent to a closed literal token allowlist.
                Ok(module
                    .text(regex)
                    .strip_prefix("/^(?:")
                    .and_then(|s| s.strip_suffix(")$/"))
                    .is_some_and(|s| !s.is_empty() && s.split('|').all(token)))
            },
            self.deadline,
        )
    }

    fn path_builtin(
        &self,
        path: &'a Path,
        module: &'a Module,
        at: Node<'a>,
        callee: Option<Node<'a>>,
        name: &str,
    ) -> Result<bool> {
        let Some(callee) = callee else {
            return Ok(false);
        };
        let at = if matches!(name, "sep" | "relative" | "isAbsolute")
            && let Some(callback) = enclosing_function(at)
            && callback.kind() == "arrow_function"
            && enclosing_function(callback).is_some()
        {
            let binding = field(callee, "object").unwrap_or(callee);
            let name = module.text(binding);
            if binding.kind() != "identifier"
                || is_parameter(module, at, name, self.deadline)
                || field(callback, "body")
                    .is_some_and(|body| mutation_or_shadow(module, body, name, None, self.deadline))
            {
                return Ok(false);
            }
            callback
        } else {
            at
        };
        let target = self.resolve(path, module, at, callee)?.target()?;
        Ok(target.is_some_and(|target| {
            matches!(
                target.binding(),
                Binding::Builtin("path" | "node:path", member) if member == name
            )
        }))
    }

    fn normalized_path_call(
        &self,
        path: &'a Path,
        module: &'a Module,
        expression: Node<'a>,
    ) -> Result<Option<Node<'a>>> {
        let awaited = expression.kind() == "await_expression";
        let call = if awaited {
            children(expression)
                .next()
                .map(unwrap_node)
                .unwrap_or(expression)
        } else {
            expression
        };
        let Some(callee) = field(call, "function") else {
            return Ok(None);
        };
        if !awaited && self.path_builtin(path, module, call, Some(callee), "resolve")? {
            return Ok(Some(call));
        }
        if arguments(call).len() != 1 {
            return Ok(None);
        }
        let resolved = self.resolve(path, module, call, callee)?.target()?;
        Ok(resolved.and_then(|target| {
            matches!(
                (awaited, target.binding()),
                (false, Binding::Builtin("fs" | "node:fs", "realpathSync"))
                    | (
                        true,
                        Binding::Builtin("fs/promises" | "node:fs/promises", "realpath")
                    )
            )
            .then_some(call)
        }))
    }

    fn relative_guard(
        &self,
        path: &'a Path,
        module: &'a Module,
        call: Node<'a>,
        test: Node<'a>,
        (base, resolved): (Node<'a>, Node<'a>),
    ) -> Result<bool> {
        if test.kind() != "binary_expression"
            || field(test, "operator").is_none_or(|operator| module.text(operator) != "&&")
        {
            return Ok(false);
        }
        let negated = |test: Node<'a>| {
            let test = unwrap_node(test);
            (test.kind() == "unary_expression"
                && field(test, "operator").is_some_and(|operator| module.text(operator) == "!"))
            .then(|| field(test, "argument").map(unwrap_node))?
        };
        let Some(prefix) = field(test, "left").and_then(negated) else {
            return Ok(false);
        };
        let Some(absolute) = field(test, "right").and_then(negated) else {
            return Ok(false);
        };
        let Some(relative) = method(module, prefix, "startsWith") else {
            return Ok(false);
        };
        let name = module.text(relative);
        if !starts_at_zero(module, &arguments(prefix))
            || arguments(prefix)
                .first()
                .is_none_or(|&arg| specifier(module, arg) != Some(".."))
            || arguments(absolute)
                .first()
                .is_none_or(|&arg| module.text(arg) != name)
            || !self.path_builtin(
                path,
                module,
                absolute,
                field(absolute, "function"),
                "isAbsolute",
            )?
        {
            return Ok(false);
        }
        let Some(value) = const_value(module, call, name, false, self.deadline) else {
            return Ok(false);
        };
        Ok(
            self.path_builtin(path, module, value, field(value, "function"), "relative")?
                && match arguments(value).as_slice() {
                    [base_ref, resolved_ref] => {
                        stable_const(module, *base_ref, self.deadline) == Some(base)
                            && stable_const(module, *resolved_ref, self.deadline) == Some(resolved)
                    }
                    _ => false,
                },
        )
    }

    fn trusted_path_base(
        &self,
        path: &'a Path,
        module: &'a Module,
        base: Node<'a>,
    ) -> Result<bool> {
        let base = if base.kind() == "identifier" {
            let Some(value) = stable_const(module, base, self.deadline) else {
                return Ok(false);
            };
            value
        } else {
            base
        };
        if let Some(path) = specifier(module, base) {
            return Ok(
                path.starts_with('/') && !path.split('/').any(|part| matches!(part, "." | ".."))
            );
        }
        let args = arguments(base);
        Ok(args.len() == 1
            && specifier(module, args[0]).is_some()
            && self.path_builtin(path, module, base, field(base, "function"), "resolve")?)
    }

    fn class_path_list(&self, module: &'a Module, roots: Node<'a>) -> Result<Option<Node<'a>>> {
        if roots.kind() != "member_expression"
            || field(roots, "object").is_none_or(|object| object.kind() != "this")
        {
            return Ok(None);
        }
        let Some(property) = field(roots, "property") else {
            return Ok(None);
        };
        let name = module.text(property);
        let Some(class) = std::iter::successors(roots.parent(), Node::parent)
            .find(|node| node.kind() == "class_body")
        else {
            return Ok(None);
        };
        let mut declarations = children(class)
            .filter(|node| field(*node, "name").is_some_and(|key| module.text(key) == name));
        let Some(declaration) = declarations.next() else {
            return Ok(None);
        };
        if declarations.next().is_some() || declaration.kind() != "public_field_definition" {
            return Ok(None);
        }
        let mut cursor = declaration.walk();
        let modifiers: BTreeSet<_> = declaration
            .children(&mut cursor)
            .map(|node| module.text(node))
            .collect();
        if !modifiers.contains("readonly")
            || !(modifiers.contains("private") || property.kind() == "private_property_identifier")
            || modifiers.contains("static")
            || field(declaration, "decorator").is_some()
        {
            return Ok(None);
        }
        let mut stable = true;
        super::super::sink_catalog::walk(&module.tree, |node| {
            self.deadline.check()?;
            if let Some(parent) = node.parent() {
                if node.kind() == "this" && parent.kind() != "member_expression" {
                    stable = false;
                }
                if node.kind() == "subscript_expression"
                    && field(node, "index")
                        .is_none_or(|index| specifier(module, index).is_none_or(|key| key == name))
                {
                    stable = false;
                }
                if node != property
                    && matches!(
                        node.kind(),
                        "property_identifier" | "private_property_identifier"
                    )
                    && module.text(node) == name
                    && parent != declaration
                {
                    stable &= parent.kind() == "member_expression"
                        && field(parent, "object").is_some_and(|obj| obj.kind() == "this")
                        && read_only_root_use(module, parent);
                }
            }
            Ok(())
        })?;
        Ok(if stable {
            field(declaration, "value")
        } else {
            None
        })
    }

    fn trusted_path_list(
        &self,
        path: &'a Path,
        module: &'a Module,
        roots: Node<'a>,
    ) -> Result<bool> {
        let reference = roots;
        let mut roots = if roots.kind() == "identifier" {
            let Some(value) = stable_const(module, roots, self.deadline) else {
                return Ok(false);
            };
            value
        } else if roots.kind() == "member_expression" {
            let Some(value) = self.class_path_list(module, roots)? else {
                return Ok(false);
            };
            value
        } else {
            roots
        };
        let mut frozen = false;
        if let Some(callee) = field(roots, "function")
            && let Some(object) = field(callee, "object")
            && module.text(object) == "Object"
            && field(callee, "property").is_some_and(|name| module.text(name) == "freeze")
            && unshadowed_intrinsic(module, roots, "Object", self.deadline)
            && let [array] = arguments(roots).as_slice()
            && array.kind() == "array"
        {
            roots = *array;
            frozen = true;
        }
        if !frozen && reference.kind() == "identifier" {
            let name = module.text(reference);
            let mut stable = true;
            super::super::sink_catalog::walk(&module.tree, |node| {
                self.deadline.check()?;
                if node != reference
                    && matches!(node.kind(), "identifier" | "shorthand_property_identifier")
                    && module.text(node) == name
                {
                    stable &= node.parent().is_some_and(|parent| {
                        field(parent, "name") == Some(node)
                            && parent.kind() == "variable_declarator"
                            && parent
                                .parent()
                                .and_then(|declaration| declaration.parent())
                                .is_none_or(|statement| statement.kind() != "export_statement")
                            || read_only_root_use(module, node)
                    });
                }
                Ok(())
            })?;
            if !stable {
                return Ok(false);
            }
        }
        if roots.kind() == "new_expression"
            && field(roots, "constructor").is_some_and(|ctor| module.text(ctor) == "Set")
            && unshadowed_intrinsic(module, roots, "Set", self.deadline)
            && let [array] = arguments(roots).as_slice()
        {
            roots = *array;
        }
        if roots.kind() != "array" {
            return self.startup_roots(path, module, roots);
        }
        let mut saw_root = false;
        for root in children(roots) {
            if !self.trusted_path_base(path, module, root)? {
                return Ok(false);
            }
            saw_root = true;
        }
        Ok(saw_root)
    }

    fn startup_roots(&self, path: &'a Path, module: &'a Module, roots: Node<'a>) -> Result<bool> {
        if enclosing_function(roots).is_some() {
            return Ok(false);
        }
        let awaited = roots.kind() == "await_expression";
        let mapping = if awaited {
            let Some(all) = children(roots).next() else {
                return Ok(false);
            };
            let args = arguments(all);
            let [mapping] = args.as_slice() else {
                return Ok(false);
            };
            if method(module, all, "all").is_none_or(|object| module.text(object) != "Promise")
                || !unshadowed_intrinsic(module, all, "Promise", self.deadline)
            {
                return Ok(false);
            }
            *mapping
        } else {
            roots
        };
        let Some(input) = method(module, mapping, "map") else {
            return Ok(false);
        };
        let source = stable_const(module, input, self.deadline).unwrap_or(input);
        if source != input {
            let declaration = source.parent().and_then(|node| field(node, "name"));
            let mut stable = true;
            super::super::sink_catalog::walk(&module.tree, |node| {
                self.deadline.check()?;
                if matches!(node.kind(), "identifier" | "shorthand_property_identifier")
                    && module.text(node) == module.text(input)
                {
                    stable &= node == input
                        || Some(node) == declaration
                            && node
                                .parent()
                                .and_then(|node| node.parent())
                                .and_then(|node| node.parent())
                                .is_none_or(|node| node.kind() != "export_statement");
                }
                Ok(())
            })?;
            if !stable {
                return Ok(false);
            }
        }
        let Some(argv) = method(module, source, "slice") else {
            return Ok(false);
        };
        if argv.kind() != "member_expression"
            || field(argv, "object").is_none_or(|node| module.text(node) != "process")
            || field(argv, "property").is_none_or(|node| module.text(node) != "argv")
            || !unshadowed_intrinsic(module, argv, "process", self.deadline)
            || !matches!(arguments(source).as_slice(), [offset] if
                offset.kind() == "number" && module.text(*offset).parse::<usize>().is_ok_and(|n| n >= 2))
        {
            return Ok(false);
        }
        let callbacks = arguments(mapping);
        let [callback] = callbacks.as_slice() else {
            return Ok(false);
        };
        let Some(argument) = js_parameter_nodes(*callback)
            .next()
            .and_then(simple_parameter)
        else {
            return Ok(false);
        };
        let Some(body) = field(*callback, "body") else {
            return Ok(false);
        };
        let Some(normalizer) = self.normalized_path_call(path, module, body)? else {
            return Ok(false);
        };
        Ok(callback.kind() == "arrow_function"
            && (!async_function(*callback) || awaited)
            && (body.kind() != "await_expression" || async_function(*callback))
            && js_parameter_nodes(*callback).count() == 1
            && argument.kind() == "identifier"
            && matches!(arguments(normalizer).as_slice(), [value] if
                value.kind() == "identifier" && module.text(*value) == module.text(argument)))
    }

    fn guard_target(
        &self,
        path: &'a Path,
        module: &'a Module,
        call: Node<'a>,
        fuel: usize,
    ) -> Result<Option<(&'a Path, &'a Module, Node<'a>, usize)>> {
        let Some(callee) = field(call, "function") else {
            return Ok(None);
        };
        let Some(mut target) = self.resolve(path, module, call, callee)?.target()? else {
            return Ok(None);
        };
        let mut used = 0;
        while let Target::Via(inner, _) = target {
            target = *inner;
            used += 1;
        }
        let used = used.max(1);
        if used > fuel {
            return Ok(None);
        }
        Ok(match target {
            Target::Function(path, module, function)
                if !matches!(
                    function.kind(),
                    "generator_function" | "generator_function_declaration"
                ) =>
            {
                Some((path, module, function, fuel - used))
            }
            _ => None,
        })
    }

    fn guard_arguments(
        &self,
        caller: Node<'a>,
        module: &'a Module,
        function: Node<'a>,
    ) -> Option<std::collections::BTreeMap<&'a str, Node<'a>>> {
        let params = js_parameter_nodes(function)
            .map(simple_parameter)
            .collect::<Option<Vec<_>>>()?;
        let args = arguments(caller);
        if params.len() != args.len()
            || field(caller, "arguments").is_none_or(|node| children(node).count() != args.len())
            || args.iter().any(|arg| arg.kind() == "spread_element")
        {
            return None;
        }
        let mut bound = std::collections::BTreeMap::new();
        for (parameter, argument) in params.into_iter().zip(args) {
            if parameter.kind() != "identifier"
                || bound.insert(module.text(parameter), argument).is_some()
            {
                return None;
            }
        }
        Some(bound)
    }

    fn normalize_alias_source(
        &self,
        path: &'a Path,
        module: &'a Module,
        expression: Node<'a>,
    ) -> Result<Option<Node<'a>>> {
        if !self.path_builtin(
            path,
            module,
            expression,
            field(expression, "function"),
            "resolve",
        )? {
            return Ok(None);
        }
        let args = arguments(expression);
        let [value] = args.as_slice() else {
            return Ok(None);
        };
        if self.path_builtin(path, module, *value, field(*value, "function"), "normalize")? {
            let args = arguments(*value);
            return Ok(match args.as_slice() {
                [original] => Some(*original),
                _ => None,
            });
        }
        Ok(Some(*value))
    }

    fn imported_path_guard(
        &self,
        path: &'a Path,
        module: &'a Module,
        call: Node<'a>,
        resolved: Node<'a>,
    ) -> Result<bool> {
        let Some((mut target_path, mut target_module, function, remaining)) =
            self.guard_target(path, module, call, 2)?
        else {
            return Ok(false);
        };
        if async_function(function) {
            return Ok(false);
        }
        let Some(mut body) = field(function, "body") else {
            return Ok(false);
        };
        let Some(mut bindings) = self.guard_arguments(call, target_module, function) else {
            return Ok(false);
        };
        let delegate = if body.kind() == "statement_block" {
            only_js_statement(body).and_then(returned)
        } else {
            Some(body)
        };
        if let Some(delegate) = delegate.filter(|delegate| delegate.kind() == "call_expression")
            && let Some((next_path, next_module, next_function, _)) =
                self.guard_target(target_path, target_module, delegate, remaining)?
        {
            if async_function(next_function) {
                return Ok(false);
            }
            let Some(next_body) = field(next_function, "body") else {
                return Ok(false);
            };
            let Some(next_bindings) = self.guard_arguments(delegate, next_module, next_function)
            else {
                return Ok(false);
            };
            let Some(mapped) = next_bindings
                .into_iter()
                .map(|(name, value)| {
                    (value.kind() == "identifier")
                        .then(|| bindings.get(target_module.text(value)).copied())
                        .flatten()
                        .map(|original| (name, original))
                })
                .collect()
            else {
                return Ok(false);
            };
            target_path = next_path;
            target_module = next_module;
            body = next_body;
            bindings = mapped;
        }
        let bound = |node: Node<'a>| {
            (node.kind() == "identifier")
                .then(|| bindings.get(target_module.text(node)).copied())
                .flatten()
        };
        let is_path = |node: Node<'a>| {
            bound(node).and_then(|arg| stable_const(module, arg, self.deadline)) == Some(resolved)
                && !mutation_or_shadow(
                    target_module,
                    body,
                    target_module.text(node),
                    None,
                    self.deadline,
                )
        };
        let trusted = |node: Node<'a>| match bound(node) {
            Some(arg) => self.trusted_path_base(path, module, arg),
            None => self.trusted_path_base(target_path, target_module, node),
        };
        let trusted_list = |node: Node<'a>| match bound(node) {
            Some(arg) => self.trusted_path_list(path, module, arg),
            None => self.trusted_path_list(target_path, target_module, node),
        };
        if body.kind() != "statement_block" {
            return self.membership_predicate(
                target_path,
                target_module,
                body,
                &is_path,
                &trusted,
                &trusted_list,
            );
        }
        let statements: Vec<_> = children(body).take(13).collect();
        let Some(result) = statements.last().copied().and_then(returned) else {
            return Ok(false);
        };
        if let [iteration, _] = statements.as_slice()
            && result.kind() == "false"
        {
            return self.collection_loop(
                target_path,
                target_module,
                *iteration,
                &is_path,
                &trusted_list,
                |result| result.kind() == "true",
            );
        }
        if statements.len() > 12 {
            return Ok(false);
        }
        let mut prefix = 0;
        for statement in &statements[..statements.len() - 1] {
            if statement.kind() != "if_statement"
                || field(*statement, "alternative").is_some()
                || !field(*statement, "consequence")
                    .and_then(only_js_statement)
                    .and_then(returned)
                    .is_some_and(|value| value.kind() == "false")
            {
                break;
            }
            let Some(test) = field(*statement, "condition").map(unwrap_node) else {
                return Ok(false);
            };
            let argument = field(test, "argument")
                .filter(|_| field(test, "operator").is_some_and(|operator| operator.kind() == "!"));
            let test = argument.map(unwrap_node).unwrap_or(test);
            let simple = matches!(test.kind(), "identifier" | "true" | "false")
                || (test.kind() == "binary_expression"
                    && field(test, "operator")
                        .is_some_and(|op| matches!(op.kind(), "===" | "!=="))
                    && field(test, "left").zip(field(test, "right")).is_some_and(
                        |(left, right)| {
                            [left, right].into_iter().all(|node| {
                                matches!(
                                    node.kind(),
                                    "identifier" | "string" | "number" | "true" | "false" | "null"
                                )
                            })
                        },
                    ));
            if !simple
                && !(self.path_builtin(
                    target_path,
                    target_module,
                    test,
                    field(test, "function"),
                    "isAbsolute",
                )? && matches!(arguments(test).as_slice(), [arg] if is_path(*arg)))
            {
                return Ok(false);
            }
            prefix += 1;
        }
        let statements = &statements[prefix..];
        let result = guard_expression(target_module, result, self.deadline);
        match statements {
            [_] => self.membership_predicate(
                target_path,
                target_module,
                result,
                &is_path,
                &trusted,
                &trusted_list,
            ),
            [declaration, _]
                if declaration.kind() == "lexical_declaration"
                    && declaration
                        .child(0)
                        .is_some_and(|token| token.kind() == "const") =>
            {
                if self.imported_relative_guard(
                    target_path,
                    target_module,
                    *declaration,
                    result,
                    &is_path,
                    &trusted,
                )? {
                    return Ok(true);
                }
                if let Some(alias) = (children(*declaration).count() == 1)
                    .then(|| children(*declaration).next())
                    .flatten()
                    .and_then(|node| field(node, "value"))
                    && let Some(original) =
                        self.normalize_alias_source(target_path, target_module, alias)?
                    && is_path(original)
                {
                    return self.membership_predicate(
                        target_path,
                        target_module,
                        result,
                        &|node| captured_const(target_module, node, self.deadline) == Some(alias),
                        &trusted,
                        &trusted_list,
                    );
                }
                let mut declarations = children(*declaration);
                if let (Some(alias), None) = (declarations.next(), declarations.next())
                    && field(alias, "value") == Some(result)
                {
                    return self.membership_predicate(
                        target_path,
                        target_module,
                        result,
                        &is_path,
                        &trusted,
                        &trusted_list,
                    );
                }
                Ok(false)
            }
            [declaration, attempt, _]
                if declaration.kind() == "lexical_declaration"
                    && declaration
                        .child(0)
                        .is_some_and(|node| node.kind() == "let")
                    && attempt.kind() == "try_statement"
                    && field(*attempt, "finalizer").is_none()
                    && field(*attempt, "handler")
                        .and_then(|handler| field(handler, "body"))
                        .and_then(only_js_statement)
                        .and_then(returned)
                        .is_some_and(|result| result.kind() == "false") =>
            {
                let mut bindings = children(*declaration);
                let Some(binding) = bindings.next().filter(|_| bindings.next().is_none()) else {
                    return Ok(false);
                };
                let Some(name) = field(binding, "name").filter(|name| {
                    name.kind() == "identifier" && field(binding, "value").is_none()
                }) else {
                    return Ok(false);
                };
                let Some(assignment) = field(*attempt, "body")
                    .and_then(only_js_statement)
                    .filter(|node| node.kind() == "expression_statement")
                    .and_then(|node| children(node).next())
                    .filter(|node| node.kind() == "assignment_expression")
                else {
                    return Ok(false);
                };
                let Some((left, right)) = field(assignment, "left").zip(field(assignment, "right"))
                else {
                    return Ok(false);
                };
                let name = target_module.text(name);
                if left.kind() != "identifier"
                    || target_module.text(left) != name
                    || children(body).any(|node| {
                        node != *declaration
                            && node != *attempt
                            && mutation_or_shadow(target_module, node, name, None, self.deadline)
                    })
                    || !self
                        .normalize_alias_source(target_path, target_module, right)?
                        .is_some_and(is_path)
                {
                    return Ok(false);
                }
                self.membership_predicate(
                    target_path,
                    target_module,
                    result,
                    &|node| node.kind() == "identifier" && target_module.text(node) == name,
                    &trusted,
                    &trusted_list,
                )
            }
            _ => Ok(false),
        }
    }

    fn membership_predicate(
        &self,
        path: &'a Path,
        module: &'a Module,
        test: Node<'a>,
        is_path: &impl Fn(Node<'a>) -> bool,
        trusted: &impl Fn(Node<'a>) -> Result<bool>,
        trusted_list: &impl Fn(Node<'a>) -> Result<bool>,
    ) -> Result<bool> {
        let test = unwrap_node(test);
        if let Some(roots) = method(module, test, "some")
            && let [callback] = arguments(test).as_slice()
            && callback.kind() == "arrow_function"
            && let Some(binding) = field(*callback, "parameter").or_else(|| {
                let mut params = field(*callback, "parameters")
                    .into_iter()
                    .flat_map(children);
                match (params.next(), params.next()) {
                    (Some(param), None) => simple_parameter(param),
                    _ => None,
                }
            })
            && !async_function(*callback)
            && let Some(body) = field(*callback, "body")
            && binding.kind() == "identifier"
            && !mutation_or_shadow(module, body, module.text(binding), None, self.deadline)
            && trusted_list(roots)?
        {
            let element = |node: Node<'a>| {
                Ok(node.kind() == "identifier" && module.text(node) == module.text(binding))
            };
            let predicate = if body.kind() == "statement_block" {
                let mut statements =
                    children(body).filter(|statement| statement.kind() != "comment");
                match (statements.next(), statements.next(), statements.next()) {
                    (Some(statement), None, None) => returned(statement),
                    (Some(declaration), Some(statement), None)
                        if const_js_statement(declaration) =>
                    {
                        return if let Some(test) = returned(statement) {
                            self.imported_relative_guard(
                                path,
                                module,
                                declaration,
                                unwrap_node(test),
                                is_path,
                                &element,
                            )
                        } else {
                            Ok(false)
                        };
                    }
                    _ => None,
                }
            } else {
                Some(body)
            };
            if let Some(predicate) = predicate {
                return self.path_predicate(
                    path,
                    module,
                    unwrap_node(predicate),
                    is_path,
                    &element,
                    12,
                );
            }
        }
        self.path_predicate(path, module, test, is_path, trusted, 12)
    }

    fn collection_loop(
        &self,
        path: &'a Path,
        module: &'a Module,
        iteration: Node<'a>,
        is_path: &impl Fn(Node<'a>) -> bool,
        trusted_list: &impl Fn(Node<'a>) -> Result<bool>,
        accepts: impl FnOnce(Node<'a>) -> bool,
    ) -> Result<bool> {
        if iteration.kind() != "for_in_statement"
            || field(iteration, "kind").is_none_or(|kind| kind.kind() != "const")
            || field(iteration, "operator").is_none_or(|op| op.kind() != "of")
        {
            return Ok(false);
        }
        let Some((binding, roots)) = field(iteration, "left").zip(field(iteration, "right")) else {
            return Ok(false);
        };
        if binding.kind() != "identifier" || !trusted_list(roots)? {
            return Ok(false);
        }
        let Some(body) = field(iteration, "body") else {
            return Ok(false);
        };
        let Some(guard) = only_js_statement(body) else {
            return Ok(false);
        };
        if guard.kind() != "if_statement" || field(guard, "alternative").is_some() {
            return Ok(false);
        }
        let Some((condition, result)) = field(guard, "condition").zip(
            field(guard, "consequence")
                .and_then(only_js_statement)
                .and_then(returned),
        ) else {
            return Ok(false);
        };
        if !accepts(result) {
            return Ok(false);
        }
        let element = |node: Node<'a>| {
            Ok(node.kind() == "identifier" && module.text(node) == module.text(binding))
        };
        let distinct_path =
            |node: Node<'a>| module.text(node) != module.text(binding) && is_path(node);
        self.path_predicate(
            path,
            module,
            unwrap_node(condition),
            &distinct_path,
            &element,
            12,
        )
    }

    fn normalized_from_parameter(
        &self,
        path: &'a Path,
        module: &'a Module,
        body: Node<'a>,
        expression: Node<'a>,
        params: &std::collections::BTreeMap<&'a str, Node<'a>>,
        fuel: usize,
    ) -> Result<bool> {
        self.deadline.check()?;
        if fuel == 0 {
            return Ok(false);
        }
        let expression = unwrap_node(expression);
        if expression.kind() == "ternary_expression" {
            let Some((a, b)) =
                field(expression, "consequence").zip(field(expression, "alternative"))
            else {
                return Ok(false);
            };
            return Ok(
                self.normalized_from_parameter(path, module, body, a, params, fuel - 1)?
                    && self.normalized_from_parameter(path, module, body, b, params, fuel - 1)?,
            );
        }
        let Some(call) = self.normalized_path_call(path, module, expression)? else {
            return Ok(false);
        };
        let mut related = false;
        for arg in arguments(call) {
            let value = stable_const(module, arg, self.deadline).unwrap_or(arg);
            let normalized_arg;
            let original =
                if self.path_builtin(path, module, value, field(value, "function"), "normalize")? {
                    normalized_arg = arguments(value);
                    let [original] = normalized_arg.as_slice() else {
                        return Ok(false);
                    };
                    *original
                } else {
                    arg
                };
            if original.kind() != "identifier" && specifier(module, original).is_none() {
                return Ok(false);
            }
            related |= original.kind() == "identifier"
                && params.contains_key(module.text(original))
                && !mutation_or_shadow(module, body, module.text(original), None, self.deadline);
        }
        Ok(related)
    }

    fn sanitizer_prelude(
        &self,
        path: &'a Path,
        module: &'a Module,
        statements: &[Node<'a>],
        normalized: Node<'a>,
        predicate: Option<Node<'a>>,
    ) -> Result<bool> {
        for statement in statements {
            self.deadline.check()?;
            if !const_js_statement(*statement) {
                return Ok(false);
            }
            for declaration in children(*statement) {
                if field(declaration, "name").is_none_or(|node| node.kind() != "identifier") {
                    return Ok(false);
                }
                let Some(value) = field(declaration, "value") else {
                    return Ok(false);
                };
                if value != normalized
                    && Some(value) != predicate
                    && !matches!(
                        value.kind(),
                        "identifier" | "string" | "true" | "false" | "number"
                    )
                    && !self.trusted_path_base(path, module, value)?
                    && !self.trusted_path_list(path, module, value)?
                {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    fn sanitizer_return(
        &self,
        path: &'a Path,
        module: &'a Module,
        arg: Node<'a>,
        fuel: usize,
    ) -> Result<bool> {
        if fuel == 0 {
            return Ok(false);
        }
        let expression = stable_const(module, arg, self.deadline).unwrap_or(arg);
        let awaited = expression.kind() == "await_expression";
        let Some(call) = (if awaited {
            children(expression).next()
        } else {
            Some(expression)
        }) else {
            return Ok(false);
        };
        let Some((target_path, target_module, function, remaining)) =
            self.guard_target(path, module, call, fuel)?
        else {
            return Ok(false);
        };
        if awaited != async_function(function) {
            return Ok(false);
        }
        let Some(params) = self.guard_arguments(call, target_module, function) else {
            return Ok(false);
        };
        let Some(body) = field(function, "body") else {
            return Ok(false);
        };
        if body.kind() != "statement_block" {
            return self.sanitizer_return(target_path, target_module, body, remaining);
        }
        let statements: Vec<_> = children(body).take(13).collect();
        if statements.len() > 12 {
            return Ok(false);
        }
        if let [statement] = statements.as_slice()
            && let Some(inner) = returned(*statement)
            && inner.kind() == "call_expression"
        {
            return self.sanitizer_return(target_path, target_module, inner, remaining);
        }
        let statements = if let [attempt] = statements.as_slice()
            && attempt.kind() == "try_statement"
            && field(*attempt, "finalizer").is_none()
            && field(*attempt, "handler")
                .and_then(|handler| field(handler, "body"))
                .and_then(only_js_statement)
                .is_some_and(|statement| statement.kind() == "throw_statement")
        {
            let Some(attempt_body) = field(*attempt, "body") else {
                return Ok(false);
            };
            children(attempt_body).take(13).collect::<Vec<_>>()
        } else {
            statements
        };
        if statements.len() > 12 {
            return Ok(false);
        }
        let Some(result) = statements.last().copied().and_then(returned) else {
            // A successful iteration may return the validated path; exhaustion must throw.
            if statements
                .last()
                .is_none_or(|node| node.kind() != "throw_statement")
            {
                return Ok(false);
            }
            let Some(iteration) = statements.iter().rev().nth(1).copied() else {
                return Ok(false);
            };
            if statements[..statements.len() - 2]
                .iter()
                .any(|node| !const_js_statement(*node))
            {
                return Ok(false);
            }
            return self.sanitizer_iteration(
                path,
                module,
                target_path,
                target_module,
                body,
                iteration,
                &params,
                &statements[..statements.len() - 2],
            );
        };
        let Some(resolved) = stable_const(target_module, result, self.deadline) else {
            return if statements.len() == 1 {
                self.sanitizer_return(target_path, target_module, result, remaining)
            } else {
                Ok(false)
            };
        };
        if !self.normalized_from_parameter(
            target_path,
            target_module,
            body,
            resolved,
            &params,
            8,
        )? {
            return if statements.len() == 2
                && const_js_statement(statements[0])
                && field(
                    children(statements[0]).next().unwrap_or(statements[0]),
                    "value",
                ) == Some(resolved)
            {
                self.sanitizer_return(target_path, target_module, resolved, remaining)
            } else {
                Ok(false)
            };
        }
        let Some(guard) = statements.iter().rev().nth(1).copied() else {
            return Ok(false);
        };
        if statements[..statements.len() - 2]
            .iter()
            .any(|node| !const_js_statement(*node))
            || guard.kind() != "if_statement"
            || field(guard, "alternative").is_some()
            || !field(guard, "consequence")
                .and_then(only_js_statement)
                .is_some_and(|node| node.kind() == "throw_statement")
        {
            return Ok(false);
        }
        let Some(negated) = field(guard, "condition").map(unwrap_node) else {
            return Ok(false);
        };
        if field(negated, "operator").is_none_or(|operator| operator.kind() != "!") {
            return Ok(false);
        }
        let Some(test) = field(negated, "argument")
            .map(|test| guard_expression(target_module, test, self.deadline))
        else {
            return Ok(false);
        };
        if !self.sanitizer_prelude(
            target_path,
            target_module,
            &statements[..statements.len() - 2],
            resolved,
            Some(test),
        )? {
            return Ok(false);
        }
        let is_path = |node| captured_const(target_module, node, self.deadline) == Some(resolved);
        let trusted = |node: Node<'a>| match params
            .get(target_module.text(node))
            .filter(|_| node.kind() == "identifier")
        {
            Some(arg) => self.trusted_path_base(path, module, *arg),
            None => self.trusted_path_base(target_path, target_module, node),
        };
        let list = |node: Node<'a>| match params
            .get(target_module.text(node))
            .filter(|_| node.kind() == "identifier")
        {
            Some(arg) => self.trusted_path_list(path, module, *arg),
            None => self.trusted_path_list(target_path, target_module, node),
        };
        Ok(self.membership_predicate(
            target_path,
            target_module,
            test,
            &is_path,
            &trusted,
            &list,
        )? || self.imported_path_guard(target_path, target_module, test, resolved)?)
    }

    #[allow(clippy::too_many_arguments)]
    fn sanitizer_iteration(
        &self,
        caller_path: &'a Path,
        caller: &'a Module,
        path: &'a Path,
        module: &'a Module,
        body: Node<'a>,
        iteration: Node<'a>,
        params: &std::collections::BTreeMap<&'a str, Node<'a>>,
        prelude: &[Node<'a>],
    ) -> Result<bool> {
        let result = field(iteration, "body")
            .and_then(only_js_statement)
            .and_then(|guard| field(guard, "consequence"))
            .and_then(only_js_statement)
            .and_then(returned);
        let Some((result, resolved)) = result.and_then(|result| {
            stable_const(module, result, self.deadline).map(|value| (result, value))
        }) else {
            return Ok(false);
        };
        if !self.normalized_from_parameter(path, module, body, resolved, params, 8)? {
            return Ok(false);
        }
        if !self.sanitizer_prelude(path, module, prelude, resolved, None)? {
            return Ok(false);
        }
        let is_path = |node| stable_const(module, node, self.deadline) == Some(resolved);
        let list = |node: Node<'a>| match params
            .get(module.text(node))
            .filter(|_| node.kind() == "identifier")
        {
            Some(arg) => self.trusted_path_list(caller_path, caller, *arg),
            None => self.trusted_path_list(path, module, node),
        };
        self.collection_loop(path, module, iteration, &is_path, &list, |node| {
            node == result
        })
    }

    fn imported_relative_guard(
        &self,
        path: &'a Path,
        module: &'a Module,
        declaration: Node<'a>,
        test: Node<'a>,
        is_path: &impl Fn(Node<'a>) -> bool,
        trusted: &impl Fn(Node<'a>) -> Result<bool>,
    ) -> Result<bool> {
        let mut declarations = children(declaration);
        let (Some(relative), None) = (declarations.next(), declarations.next()) else {
            return Ok(false);
        };
        let Some((name, call)) = field(relative, "name").zip(field(relative, "value")) else {
            return Ok(false);
        };
        let relative_args = arguments(call);
        let [base, file] = relative_args.as_slice() else {
            return Ok(false);
        };
        if name.kind() != "identifier"
            || !is_path(*file)
            || !trusted(*base)?
            || !self.path_builtin(path, module, call, field(call, "function"), "relative")?
        {
            return Ok(false);
        }
        let same =
            |node: Node<'a>| node.kind() == "identifier" && module.text(node) == module.text(name);
        // Equality to an empty relative path proves the two normalized paths coincide.
        if field(test, "operator").is_some_and(|op| op.kind() == "===")
            && let Some((left, right)) = field(test, "left").zip(field(test, "right"))
        {
            return Ok(same(left) && specifier(module, right) == Some("")
                || same(right) && specifier(module, left) == Some(""));
        }
        let mut tests = vec![test];
        let (mut rejects_parent, mut rejects_prefix, mut rejects_absolute) = (false, false, false);
        while let Some(check) = tests.pop() {
            self.deadline.check()?;
            let check = unwrap_node(check);
            if field(check, "operator").is_some_and(|op| op.kind() == "&&") {
                tests.extend(field(check, "left"));
                tests.extend(field(check, "right"));
                continue;
            }
            if field(check, "operator").is_some_and(|op| op.kind() == "!==")
                && let Some((left, right)) = field(check, "left").zip(field(check, "right"))
                && (same(left) && specifier(module, right) == Some("..")
                    || same(right) && specifier(module, left) == Some(".."))
            {
                rejects_parent = true;
                continue;
            }
            if !field(check, "operator").is_some_and(|op| op.kind() == "!") {
                return Ok(false);
            }
            let Some(negated) = field(check, "argument").map(unwrap_node) else {
                return Ok(false);
            };
            let args = arguments(negated);
            if self.path_builtin(
                path,
                module,
                negated,
                field(negated, "function"),
                "isAbsolute",
            )? && args.len() == 1
                && same(args[0])
            {
                rejects_absolute = true;
            } else if method(module, negated, "startsWith").is_some_and(same)
                && starts_at_zero(module, &args)
            {
                let prefix = args[0];
                if specifier(module, prefix) == Some("..") {
                    rejects_parent = true;
                    rejects_prefix = true;
                } else if field(prefix, "operator").is_some_and(|op| op.kind() == "+")
                    && field(prefix, "left").and_then(|left| specifier(module, left)) == Some("..")
                    && let Some(separator) = field(prefix, "right")
                    && self.path_builtin(path, module, separator, Some(separator), "sep")?
                {
                    rejects_prefix = true;
                } else {
                    return Ok(false);
                }
            } else {
                return Ok(false);
            }
        }
        Ok(rejects_parent && rejects_prefix && rejects_absolute)
    }

    fn path_predicate(
        &self,
        path: &'a Path,
        module: &'a Module,
        test: Node<'a>,
        is_path: &impl Fn(Node<'a>) -> bool,
        trusted: &impl Fn(Node<'a>) -> Result<bool>,
        fuel: u8,
    ) -> Result<bool> {
        self.deadline.check()?;
        if fuel == 0 {
            return Ok(false);
        }
        if let Some((left, right)) = field(test, "left").zip(field(test, "right"))
            && let Some(operator) = field(test, "operator")
        {
            match operator.kind() {
                "===" => {
                    return Ok(is_path(left) && trusted(right)? || is_path(right) && trusted(left)?);
                }
                "||" => {
                    return Ok(self.path_predicate(
                        path,
                        module,
                        unwrap_node(left),
                        is_path,
                        trusted,
                        fuel - 1,
                    )? && self.path_predicate(
                        path,
                        module,
                        unwrap_node(right),
                        is_path,
                        trusted,
                        fuel - 1,
                    )?);
                }
                _ => {}
            }
        }
        let Some(object) = method(module, test, "startsWith") else {
            return Ok(false);
        };
        if !is_path(object) {
            return Ok(false);
        }
        let args = arguments(test);
        if !starts_at_zero(module, &args) {
            return Ok(false);
        }
        let prefix = args[0];
        let Some(((base, separator), operator)) = field(prefix, "left")
            .zip(field(prefix, "right"))
            .zip(field(prefix, "operator"))
        else {
            return Ok(false);
        };
        Ok(operator.kind() == "+"
            && trusted(base)?
            && self.path_builtin(path, module, separator, Some(separator), "sep")?)
    }

    fn path_guard(
        &self,
        path: &'a Path,
        module: &'a Module,
        call: Node<'a>,
        arg: Node<'a>,
    ) -> Result<bool> {
        if self.sanitizer_return(path, module, arg, 2)? {
            return Ok(true);
        }
        if arg.kind() != "identifier" {
            return Ok(false);
        }
        let Some(resolved) = const_value(module, call, module.text(arg), false, self.deadline)
        else {
            return Ok(false);
        };
        let resolved = unwrap_node(resolved);
        let normalizer = self.normalized_path_call(path, module, resolved)?;
        if normalizer.is_none() {
            let Some((a, b)) = field(resolved, "consequence")
                .zip(field(resolved, "alternative"))
                .filter(|_| resolved.kind() == "ternary_expression")
            else {
                return Ok(false);
            };
            if self
                .normalized_path_call(path, module, unwrap_node(a))?
                .is_none()
                || self
                    .normalized_path_call(path, module, unwrap_node(b))?
                    .is_none()
            {
                return Ok(false);
            }
        }
        if preceding_guard(
            module,
            call,
            |test| {
                if self.imported_path_guard(path, module, test, resolved)? {
                    return Ok(true);
                }
                self.membership_predicate(
                    path,
                    module,
                    test,
                    &|reference| captured_const(module, reference, self.deadline) == Some(resolved),
                    &|base| self.trusted_path_base(path, module, base),
                    &|roots| self.trusted_path_list(path, module, roots),
                )
            },
            self.deadline,
        )? {
            return Ok(true);
        }
        let Some(normalizer) = normalizer else {
            return Ok(false);
        };
        let resolved_args = arguments(normalizer);
        let [base, _] = resolved_args.as_slice() else {
            return Ok(false);
        };
        let Some(base_value) = stable_const(module, *base, self.deadline) else {
            return Ok(false);
        };
        let base_arguments = arguments(base_value);
        if base_arguments.len() != 1
            || specifier(module, base_arguments[0]).is_none()
            || !self.path_builtin(
                path,
                module,
                base_value,
                field(base_value, "function"),
                "resolve",
            )?
        {
            return Ok(false);
        }
        preceding_guard(
            module,
            call,
            |test| {
                if test.kind() == "binary_expression"
                    && field(test, "operator").is_some_and(|op| module.text(op) == "===")
                    && field(test, "left")
                        .and_then(|left| stable_const(module, left, self.deadline))
                        == Some(resolved)
                    && field(test, "right")
                        .and_then(|right| stable_const(module, right, self.deadline))
                        == Some(base_value)
                {
                    return Ok(true);
                }
                let Some(object) = method(module, test, "startsWith") else {
                    return self.relative_guard(path, module, call, test, (base_value, resolved));
                };
                if stable_const(module, object, self.deadline) != Some(resolved) {
                    return Ok(false);
                }
                let values = arguments(test);
                if !starts_at_zero(module, &values) {
                    return Ok(false);
                }
                let prefix = values[0];
                let prefix = if prefix.kind() == "identifier" {
                    let Some(value) = stable_const(module, prefix, self.deadline) else {
                        return Ok(false);
                    };
                    value
                } else {
                    prefix
                };
                let Some(left) = field(prefix, "left") else {
                    return Ok(false);
                };
                let Some(right) = field(prefix, "right") else {
                    return Ok(false);
                };
                Ok(prefix.kind() == "binary_expression"
                    && field(prefix, "operator").is_some_and(|op| module.text(op) == "+")
                    && stable_const(module, left, self.deadline) == Some(base_value)
                    && field(right, "property")
                        .is_some_and(|property| module.text(property) == "sep")
                    && self.path_builtin(path, module, right, Some(right), "sep")?)
            },
            self.deadline,
        )
    }
}
