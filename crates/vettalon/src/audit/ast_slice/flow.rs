use std::{collections::BTreeSet, path::Path};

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
}

struct ImportBudget<'a> {
    remaining: usize,
    active: BTreeSet<(&'a Path, &'a str)>,
}

type Result<T> = std::result::Result<T, IncompleteReason>;

fn field<'a>(node: Node<'a>, name: &str) -> Option<Node<'a>> {
    node.child_by_field_name(name)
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
    let mut declarations = const_declarations(body, deadline).filter(|d| {
        d.start_byte() < at.start_byte()
            && field(*d, "name").is_some_and(|n| module.text(n) == name)
    });
    let declaration = declarations.next()?;
    let value = field(declaration, "value")?;
    (declarations.next().is_none()
        && !mutation_or_shadow(module, body, name, Some(declaration), deadline)
        && (!top || simple_scope(module, at, name, None, deadline)))
    .then_some(value)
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
    let target = match node.kind() {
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
    };
    target.is_some_and(|target| contains_identifier(module, target, name, deadline))
        || children(node).any(|child| mutation_or_shadow(module, child, name, allow, deadline))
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
            "identifier" | "shorthand_property_identifier" => {
                self.symbol(path, module, value, (module.text(value), None), budget)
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

    fn resolve(
        &self,
        path: &'a Path,
        module: &'a Module,
        at: Node<'a>,
        callee: Node<'a>,
    ) -> Result<Resolution<'a>> {
        let mut budget = ImportBudget {
            remaining: self.remaining_hops,
            active: BTreeSet::new(),
        };
        if callee.kind() == "identifier" {
            return self.symbol(path, module, at, (module.text(callee), None), &mut budget);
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
                    &mut budget,
                );
            }
            if let Some(spec) = required_module(module, object)
                && simple_scope(module, at, "require", None, self.deadline)
            {
                return self.follow_spec(path, module, object, spec, member, &mut budget);
            }
        }
        Ok(Resolution::NotFound)
    }

    fn classify_call(
        &mut self,
        path: &'a Path,
        module: &'a Module,
        call: Node<'a>,
        bound: &BTreeSet<&str>,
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
                if class > self.best.0 {
                    self.best = (class, chain);
                }
            }
            Target::Function(path, target_module, function) => {
                let key = (path, function.start_byte());
                if self.active.len() >= 16 || !self.active.insert(key) {
                    return Ok(());
                }
                if let Some(body) = field(function, "body") {
                    let params = || {
                        field(function, "parameters")
                            .into_iter()
                            .flat_map(children)
                            .chain(field(function, "parameter"))
                    };
                    let mut forwarded = BTreeSet::new();
                    for (param, arg) in params().zip(args.iter().copied()) {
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
                        if literal_for(module, arg, bound, self.deadline)
                            && !params().filter(|&other| other != param).any(|other| {
                                let binding = field(other, "pattern")
                                    .or_else(|| field(other, "left"))
                                    .unwrap_or(other);
                                contains_identifier(target_module, binding, name, self.deadline)
                                    || mutation_or_shadow(
                                        target_module,
                                        other,
                                        name,
                                        None,
                                        self.deadline,
                                    )
                            })
                            && !mutation_or_shadow(target_module, body, name, None, self.deadline)
                        {
                            forwarded.insert(name);
                        }
                    }
                    if let Some(name) = field(function, "name") {
                        chain.push(step(path, target_module, name));
                    }
                    let previous = self.remaining_hops;
                    self.remaining_hops -= used_hops;
                    let result =
                        self.walk_calls(path, target_module, body, None, &forwarded, &chain);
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
        bound: &BTreeSet<&str>,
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

fn literal_for(module: &Module, arg: Node<'_>, bound: &BTreeSet<&str>, deadline: Deadline) -> bool {
    literal(module, arg, deadline)
        || (arg.kind() == "identifier" && bound.contains(module.text(arg)))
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
    };
    let module = &slice.files[&slice.entry];
    flow.walk_calls(
        &slice.entry,
        module,
        module.tree.root_node(),
        Some(line),
        &BTreeSet::new(),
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

fn token(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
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
                }
                "switch_default" => default_rejects |= children(arm).next().is_some_and(rejects),
                _ => valid = false,
            }
        }
        if valid && default_rejects {
            return true;
        }
    }
    false
}

fn constant_switch_mapping(
    module: &Module,
    call: Node<'_>,
    name: &str,
    deadline: Deadline,
) -> Option<()> {
    let function = enclosing_function(call)?;
    let body = field(function, "body")?;
    if is_parameter(module, call, name, deadline) {
        return None;
    }
    let mut declaration = None;
    let mut mapping = None;
    for statement in children(body) {
        deadline.check().ok()?;
        if statement.end_byte() > call.start_byte() {
            break;
        }
        if statement.kind() == "lexical_declaration"
            && statement
                .child(0)
                .is_some_and(|keyword| keyword.kind() == "let")
        {
            let mut declarations = children(statement);
            if let Some(local) = declarations.next()
                && declarations.next().is_none()
                && field(local, "value").is_none()
                && field(local, "name").is_some_and(|node| module.text(node) == name)
            {
                if declaration.replace(statement).is_some() {
                    return None;
                }
                continue;
            }
        }
        if statement.kind() == "switch_statement"
            && declaration.is_some()
            && mapped_switch_arms(module, field(statement, "body")?, name, deadline)
        {
            if mapping.replace(statement).is_some() {
                return None;
            }
            continue;
        }
        if mutation_or_shadow(module, statement, name, None, deadline) {
            return None;
        }
    }
    let containing_statement = children(body)
        .take_while(|_| deadline.check().is_ok())
        .find(|statement| statement.byte_range().contains(&call.start_byte()))?;
    if declaration.is_some()
        && mapping.is_some()
        && !mutation_or_shadow(module, containing_statement, name, None, deadline)
    {
        Some(())
    } else {
        None
    }
}

fn mapped_switch_arms(module: &Module, body: Node<'_>, name: &str, deadline: Deadline) -> bool {
    let mut mapped = false;
    let mut rejected = false;
    for arm in children(body) {
        if deadline.check().is_err() {
            return false;
        }
        let mut nodes = children(arm);
        match arm.kind() {
            "switch_case" => {
                let (Some(label), Some(assignment), Some(end)) =
                    (nodes.next(), nodes.next(), nodes.next())
                else {
                    return false;
                };
                let assignment = children(assignment).next();
                if specifier(module, label).is_none()
                    || end.kind() != "break_statement"
                    || children(end).next().is_some()
                    || nodes.next().is_some()
                    || !assignment.is_some_and(|value| {
                        value.kind() == "assignment_expression"
                            && field(value, "left").is_some_and(|id| {
                                id.kind() == "identifier" && module.text(id) == name
                            })
                            && field(value, "right")
                                .and_then(|value| specifier(module, value))
                                .is_some_and(token)
                    })
                {
                    return false;
                }
                mapped = true;
            }
            "switch_default" if !rejected && nodes.next().is_some_and(rejects) => rejected = true,
            _ => return false,
        }
    }
    mapped && rejected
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

fn used_only_as_test(module: &Module, name: &str, use_node: Node<'_>, deadline: Deadline) -> bool {
    let mut cursor = module.tree.walk();
    loop {
        if deadline.check().is_err() {
            return false;
        }
        let node = cursor.node();
        if matches!(
            node.kind(),
            "identifier"
                | "shorthand_property_identifier"
                | "shorthand_property_identifier_pattern"
        ) && module.text(node) == name
            && node != use_node
            && !node.parent().is_some_and(|parent| {
                parent.kind() == "variable_declarator"
                    && field(parent, "name") == Some(node)
                    && parent
                        .parent()
                        .and_then(|decl| decl.parent())
                        .is_none_or(|decl| decl.kind() != "export_statement")
            })
        {
            return false;
        }
        if cursor.goto_first_child() {
            continue;
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() {
                return true;
            }
        }
    }
}

fn shell_option(module: &Module, options: Option<Node<'_>>, deadline: Deadline) -> Option<bool> {
    let Some(options) = options else {
        return Some(false);
    };
    if options.kind() != "object" {
        return None;
    }
    let mut shell = None;
    for pair in children(options) {
        deadline.check().ok()?;
        if pair.kind() != "pair" {
            return None;
        }
        let key = field(pair, "key")?;
        if !matches!(key.kind(), "property_identifier" | "string") {
            return None;
        }
        if module.text(key) == "shell" || specifier(module, key) == Some("shell") {
            if shell.is_some() {
                return None;
            }
            shell = Some(match field(pair, "value")?.kind() {
                "false" => false,
                "true" => true,
                _ => return None,
            });
        }
    }
    Some(shell.unwrap_or(false))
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

    fn sink_class(
        &self,
        path: &'a Path,
        module: &'a Module,
        call: Node<'a>,
        (spec, name): (&str, &str),
        args: &[Node<'a>],
        bound: &BTreeSet<&str>,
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
            Family::Command if spec == "child_process" => {
                let command_literal = literal_for(module, first, bound, self.deadline);
                match name {
                    "exec" | "execSync" if !command_literal => {
                        if self.command_guard(module, call, first)? {
                            Class::GuardedOrBenignCandidate
                        } else {
                            Class::CorroboratedSinkFlow
                        }
                    }
                    "exec" | "execSync" => Class::Inconclusive,
                    "spawn" | "spawnSync" | "execFile" | "execFileSync" => {
                        let mut rest = args.iter().skip(1).copied();
                        let second = rest.next();
                        // The options overload has the options object in slot two.
                        let (args, options) = match second {
                            Some(node) if node.kind() == "array" => (Some(node), rest.next()),
                            Some(node) if node.kind() == "object" => (None, Some(node)),
                            Some(node)
                                if args
                                    .get(2)
                                    .is_some_and(|options| options.kind() == "object") =>
                            {
                                (Some(node), rest.next())
                            }
                            None => (None, None),
                            _ => return Ok(Class::Inconclusive),
                        };
                        let args_literal =
                            args.is_none_or(|args| literal(module, args, self.deadline));
                        match shell_option(module, options, self.deadline) {
                            Some(false) if command_literal && args_literal => {
                                Class::GuardedOrBenignCandidate
                            }
                            Some(true)
                                if !args_literal
                                    || (!command_literal
                                        && !self.command_guard(module, call, first)?) =>
                            {
                                Class::CorroboratedSinkFlow
                            }
                            Some(true) if !command_literal => Class::GuardedOrBenignCandidate,
                            _ => Class::Inconclusive,
                        }
                    }
                    _ => Class::Inconclusive,
                }
            }
            Family::Command
                if matches!(
                    (spec, name),
                    ("open", "default" | "openApp")
                        | (
                            "execa",
                            "default" | "execa" | "execaCommand" | "execaSync" | "execaCommandSync"
                        )
                ) =>
            {
                if literal_for(module, first, bound, self.deadline) {
                    Class::GuardedOrBenignCandidate
                } else {
                    Class::CorroboratedSinkFlow
                }
            }
            Family::Path
                if matches!(spec, "fs" | "fs/promises")
                    && super::super::sink_catalog::node_fs(name, true, true).is_some() =>
            {
                let safe = |argument| -> Result<bool> {
                    Ok(specifier(module, argument).is_some()
                        || literal_for(module, argument, bound, self.deadline)
                        || self.path_guard(path, module, call, argument)?)
                };
                let second_path =
                    matches!(name, "rename" | "renameSync" | "copyFile" | "copyFileSync");
                if !safe(first)? {
                    Class::CorroboratedSinkFlow
                } else if !second_path {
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
        if arg.kind() == "identifier"
            && constant_switch_mapping(module, call, module.text(arg), self.deadline).is_some()
        {
            return Ok(true);
        }
        if arg.kind() != "identifier"
            || !is_parameter(module, call, module.text(arg), self.deadline)
            || enclosing_function(call)
                .and_then(|f| field(f, "body"))
                .is_none_or(|body| {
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
                    let list = if allowlist.kind() == "array" {
                        Some(allowlist)
                    } else if allowlist.kind() == "identifier" {
                        let value =
                            const_value(module, call, module.text(allowlist), false, self.deadline)
                                .or_else(|| {
                                    const_value(
                                        module,
                                        call,
                                        module.text(allowlist),
                                        true,
                                        self.deadline,
                                    )
                                });
                        value.filter(|&v| {
                            v.kind() == "array"
                                && used_only_as_test(
                                    module,
                                    module.text(allowlist),
                                    allowlist,
                                    self.deadline,
                                )
                        })
                    } else {
                        None
                    };
                    return Ok(list.is_some_and(|list| {
                        list.kind() == "array"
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
                // in its members is equivalent to the literal command list.
                Ok(module
                    .text(regex)
                    .strip_prefix("/^(?:")
                    .and_then(|s| s.strip_suffix(")$/"))
                    .is_some_and(|s| s.split('|').all(token)))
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
        let at = if name == "sep"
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
        } else {
            roots
        };
        let mut frozen = false;
        if let Some(callee) = field(roots, "function")
            && let Some(object) = field(callee, "object")
            && module.text(object) == "Object"
            && field(callee, "property").is_some_and(|name| module.text(name) == "freeze")
            && !mutation_or_shadow(
                module,
                module.tree.root_node(),
                "Object",
                None,
                self.deadline,
            )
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
                            || parent.kind() == "for_in_statement"
                                && field(parent, "right") == Some(node)
                                && field(parent, "operator").is_some_and(|op| op.kind() == "of")
                            || parent.kind() == "member_expression"
                                && field(parent, "object") == Some(node)
                                && field(parent, "property")
                                    .is_some_and(|property| module.text(property) == "length")
                                && !parent.parent().is_some_and(|use_site| {
                                    field(use_site, "left") == Some(parent)
                                        || use_site.kind() == "update_expression"
                                })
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
            && !mutation_or_shadow(module, module.tree.root_node(), "Set", None, self.deadline)
            && let [array] = arguments(roots).as_slice()
        {
            roots = *array;
        }
        if roots.kind() != "array" {
            return Ok(false);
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

    fn imported_path_guard(
        &self,
        path: &'a Path,
        module: &'a Module,
        call: Node<'a>,
        resolved: Node<'a>,
    ) -> Result<bool> {
        let Some((target_path, target_module, function, _)) =
            self.guard_target(path, module, call, 2)?
        else {
            return Ok(false);
        };
        if async_function(function) {
            return Ok(false);
        }
        let Some(body) = field(function, "body") else {
            return Ok(false);
        };
        let Some(bindings) = self.guard_arguments(call, target_module, function) else {
            return Ok(false);
        };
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
        let result = guard_expression(target_module, result, self.deadline);
        match statements.as_slice() {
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
            && let Some(predicate) = if body.kind() == "statement_block" {
                let mut statements = children(body);
                match (statements.next(), statements.next()) {
                    (Some(statement), None) => returned(statement),
                    _ => None,
                }
            } else {
                Some(body)
            }
            && binding.kind() == "identifier"
            && !mutation_or_shadow(module, predicate, module.text(binding), None, self.deadline)
        {
            let trusted_list = trusted_list(roots)?;
            if trusted_list {
                let element = |node: Node<'a>| {
                    Ok(node.kind() == "identifier" && module.text(node) == module.text(binding))
                };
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
        if arguments(expression)
            .iter()
            .any(|arg| arg.kind() != "identifier" && specifier(module, *arg).is_none())
        {
            return Ok(false);
        }
        Ok(self.path_builtin(
            path,
            module,
            expression,
            field(expression, "function"),
            "resolve",
        )? && arguments(expression).iter().any(|arg| {
            arg.kind() == "identifier"
                && params.contains_key(module.text(*arg))
                && !mutation_or_shadow(module, body, module.text(*arg), None, self.deadline)
        }))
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
        let resolved_args = arguments(resolved);
        if resolved_args.is_empty()
            || !self.path_builtin(
                path,
                module,
                resolved,
                field(resolved, "function"),
                "resolve",
            )?
        {
            return Ok(false);
        }
        if preceding_guard(
            module,
            call,
            |test| self.imported_path_guard(path, module, test, resolved),
            self.deadline,
        )? {
            return Ok(true);
        }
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
