//! Go syntax to crypto calls, and calls to facts.
//!
//! One walk over the tree with a cursor records the blocks, what every name
//! is bound to, every call and every literal of ours. A name is then looked
//! up by Go's rules (spec, "Declarations and scope"): the innermost block
//! that declares it before the use; order does not matter at package level.
//! Every node and every step of a lookup spends `max_nodes`.

use crate::facts::{
    Call, Found, alg, known, long, offset, param, push, push_tls, push_tls_group, push_tls_suites, text_param, unknown,
    unresolved,
};
use crate::goapi::{self, HashOf, Plain, What};
use crate::jca;
use fx_core::{
    Confidence, ExtractError, FactSink, LimitKind, ParamValue, Resolved, Role, Setting, UnresolvedReason, Via,
};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use tree_sitter::{Node, Parser, Tree};

/// Most names between a use and its value.
const MAX_DEPTH: u32 = 16;
/// Most fields in `a.b.c`.
const MAX_FIELDS: usize = 4;
/// The longest path kept.
const MAX_PATH: usize = 256;
/// Most parentheses around one expression.
const MAX_WRAPPERS: u32 = 16;
/// Most packages of ours in `import . "…"`.
const MAX_DOTS: usize = 64;
/// Most suites of one TLS list.
const MAX_SUITES: usize = 256;

/// Reads `bytes` as Go and pushes its facts.
pub(crate) fn extract(bytes: &[u8], sink: &mut FactSink<'_>, max_nodes: u64) -> Result<(), ExtractError> {
    let src = std::str::from_utf8(bytes).map_err(|e| ExtractError::Malformed {
        at: offset(e.valid_up_to()),
    })?;
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_go::LANGUAGE.into())
        .expect("the pinned grammar and runtime share an ABI");
    let tree = parse(&mut parser, src);
    let mut file = File::new(bytes, max_nodes);
    let complete = file.walk(tree.root_node());
    // All calls first: one may take another as its argument, and then the
    // other is not a use of its own.
    let sites: Vec<_> = file
        .calls
        .iter()
        .filter_map(|c| Some((c.node.id(), file.site(c)?)))
        .collect();
    let literals: Vec<_> = file
        .literals
        .iter()
        .filter_map(|&(n, scope)| Some((n.id(), file.options(n, scope)?)))
        .collect();
    for (id, (call, found)) in sites.into_iter().chain(literals) {
        if !file.part.borrow().contains(&id) {
            for x in found {
                push(sink, &call, x)?;
            }
        }
    }
    for &(n, scope) in &file.references {
        file.reference(sink, n, scope)?;
    }
    for limit in &file.limits {
        file.version_limit(sink, limit)?;
    }
    for list in &file.lists {
        file.tls_list(sink, list)?;
    }
    if !complete || file.fuel.get() == 0 {
        return Err(ExtractError::LimitExceeded(LimitKind::Nodes));
    }
    match file.error_at {
        Some(at) => Err(ExtractError::Malformed { at: offset(at) }),
        None => Ok(()),
    }
}

/// The tree of `src`. The grammar takes only a type in `new(…)`, as Go did
/// before 1.26. When that breaks a file, it is parsed again with each `new` of
/// a value as a call of some other name of three letters: every byte keeps its
/// place, and the text of a node is still read from `src`.
fn parse(parser: &mut Parser, src: &str) -> Tree {
    let mut read = |text: &str| {
        parser
            .parse(text, None)
            .expect("a parse without a timeout or a cancel flag always returns a tree")
    };
    let tree = read(src);
    if !tree.root_node().has_error() || !src.contains("new(") {
        return tree;
    }
    let mut text = String::with_capacity(src.len());
    // Steps to find where types end: brackets in brackets stay linear.
    let mut steps = src.len().saturating_mul(4);
    for part in src.split_inclusive("new(") {
        match part.strip_suffix("new(") {
            Some(before) if takes_value(src.get(text.len() + part.len()..).unwrap_or(""), &mut steps) => {
                text.push_str(before);
                text.push_str("neW(");
            }
            Some(_) | None => text.push_str(part),
        }
    }
    let again = read(&text);
    if again.root_node().has_error() { tree } else { again }
}

/// Whether `new(` before `rest` is given a value, such as `[]byte("a")` or
/// `*p + 1`, and not a type. `T` and `pkg.T` may be either: the grammar takes
/// them as values too.
fn takes_value(rest: &str, steps: &mut usize) -> bool {
    let composite = ["[", "*", "map[", "chan", "<-", "func", "struct", "interface", "("];
    let rest = rest.trim_start();
    if !composite.iter().any(|t| rest.starts_with(t)) {
        return true;
    }
    after_type(rest, steps).is_none_or(|after| !after.trim_start().starts_with([')', ',']))
}

/// What follows the type `s` starts with, or `None` when it starts with none.
/// In a loop: a type in a type is always the last part of it, or in brackets.
fn after_type<'s>(mut s: &'s str, steps: &mut usize) -> Option<&'s str> {
    loop {
        s = s.trim_start();
        let word = s.find(|c: char| !c.is_alphanumeric() && c != '_').unwrap_or(s.len());
        let (name, rest) = s.split_at(word);
        s = match name {
            "" if s.starts_with('*') => &s[1..],
            "" if s.starts_with("<-") => &s[2..],
            // `[]T`, `[4]T`; `(T)`.
            "" if s.starts_with('[') => after_brackets(s, steps)?,
            "" if s.starts_with('(') => return after_brackets(s, steps),
            "" => return None,
            "map" => after_brackets(rest, steps)?,
            "chan" => rest.trim_start().strip_prefix("<-").unwrap_or(rest),
            "struct" | "interface" => return after_brackets(rest, steps),
            "func" => {
                let after = after_brackets(rest, steps)?;
                // Its result, if it has one.
                match after.trim_start().chars().next() {
                    Some(c) if c.is_alphabetic() || matches!(c, '_' | '*' | '[' | '(' | '<') => after,
                    Some(_) | None => return Some(after),
                }
            }
            // `pkg.T`, `T[int]`.
            _ if rest.starts_with('.') => &rest[1..],
            _ if rest.starts_with('[') => return after_brackets(rest, steps),
            _ => return Some(rest),
        };
    }
}

/// What follows the pair of brackets `s` starts with. Brackets in a struct's
/// tags and comments count too: then the file is read as if not rewritten.
fn after_brackets<'s>(s: &'s str, steps: &mut usize) -> Option<&'s str> {
    let s = s.trim_start();
    let mut open = 0usize;
    for (i, b) in s.bytes().enumerate() {
        *steps = steps.checked_sub(1)?;
        match b {
            b'(' | b'[' | b'{' => open += 1,
            b')' | b']' | b'}' => {
                open = open.checked_sub(1)?;
                if open == 0 {
                    return s.get(i + 1..);
                }
            }
            _ if open == 0 => return None,
            _ => {}
        }
    }
    None
}

/// What a declaration binds a name to.
#[derive(Debug)]
enum Bound<'t> {
    /// An import: its path, and where it is written.
    Import(String, Range<usize>),
    /// A value, and the block of the expression. A call that gives several
    /// values stands for its first.
    Const(Node<'t>, usize),
    Var(Node<'t>, usize),
    /// `var h func() hash.Hash`: a value may follow.
    Empty,
    /// A parameter, a loop variable, a function, a type: not known here.
    Opaque,
}

#[derive(Debug)]
struct Name<'t> {
    /// The byte its declaration ends at: it has no meaning before.
    from: usize,
    bound: Bound<'t>,
    /// Assignments, increments and `&name` after the declaration.
    writes: usize,
    /// What the last one wrote.
    last: Option<(Node<'t>, usize)>,
}

/// `name = value` somewhere, to be matched with its declaration.
#[derive(Debug)]
struct Write<'t> {
    name: &'t str,
    scope: usize,
    at: usize,
    value: Option<(Node<'t>, usize)>,
}

/// What a name means where it is used; `bool`: for sure.
#[derive(Debug)]
enum Meaning<'a, 't> {
    Import(&'a str, &'a Range<usize>),
    Value(Node<'t>, usize, bool),
    Opaque,
    /// Nothing in the file declares it.
    Missing,
}

/// A name of a package: `crypto/sha256.New`.
#[derive(Clone, Debug)]
struct Path {
    text: String,
    sure: bool,
    /// Reached through a variable or a constant.
    constant: bool,
    import: Range<usize>,
}

impl Path {
    fn via(&self) -> Via {
        if self.constant { Via::Constant } else { Via::Import }
    }
}

/// Something an argument says: how it was reached, whether that is sure,
/// and where it is written.
#[derive(Clone, Debug)]
struct Read<T> {
    value: T,
    via: Via,
    sure: bool,
    from: Range<usize>,
}

/// A hash an argument names. `id` is `None` outside the registry.
#[derive(Debug)]
struct Digest {
    id: Option<&'static str>,
    via: Via,
    sure: bool,
}

/// An expression, or why there is none to read.
type Argument<'t> = Result<Node<'t>, UnresolvedReason>;
type Curve = Result<Read<&'static str>, UnresolvedReason>;

#[derive(Debug)]
struct Site<'t> {
    node: Node<'t>,
    scope: usize,
    /// Only compared: `key.Curve != elliptic.P256()`.
    compared: bool,
}

/// `MinVersion: tls.VersionTLS12`, or `config.MinVersion = …`.
#[derive(Debug)]
struct VersionLimit<'t> {
    setting: Setting,
    name: &'t str,
    value: Node<'t>,
    scope: usize,
    /// The literal it is in, when its type is written.
    of: Option<Node<'t>>,
}

/// `[]tls.CurveID{…}` or `[]uint16{…}`.
#[derive(Debug)]
struct List<'t> {
    node: Node<'t>,
    /// The type as written, and that of an element.
    of: Node<'t>,
    element: Node<'t>,
    scope: usize,
    /// The field it is the value of, if one named as `tls.Config`'s, and the
    /// literal that field is in.
    key: Option<&'t str>,
    of_field: Option<Node<'t>>,
}

struct File<'t> {
    src: &'t [u8],
    fuel: Cell<u64>,
    /// What the walk leaves for the lookups after it.
    reserve: u64,
    /// The block around each block; block 0 is the package and the file.
    scopes: Vec<usize>,
    names: BTreeMap<(usize, &'t str), Name<'t>>,
    writes: Vec<Write<'t>>,
    /// Packages of ours in `import . "…"`.
    dots: BTreeMap<String, Range<usize>>,
    calls: Vec<Site<'t>>,
    references: Vec<(Node<'t>, usize)>,
    literals: Vec<(Node<'t>, usize)>,
    limits: Vec<VersionLimit<'t>>,
    lists: Vec<List<'t>>,
    /// Nodes read as part of a call around them, or through a variable.
    part: RefCell<BTreeSet<usize>>,
    error_at: Option<usize>,
    partial: bool,
}

impl<'t> File<'t> {
    fn new(src: &'t [u8], max_nodes: u64) -> Self {
        Self {
            src,
            fuel: Cell::new(max_nodes),
            reserve: max_nodes / 4,
            scopes: vec![0],
            names: BTreeMap::new(),
            writes: Vec::new(),
            dots: BTreeMap::new(),
            calls: Vec::new(),
            references: Vec::new(),
            literals: Vec::new(),
            limits: Vec::new(),
            lists: Vec::new(),
            part: RefCell::new(BTreeSet::new()),
            error_at: None,
            partial: false,
        }
    }

    /// Spends one step; false when none is left.
    fn spend(&self) -> bool {
        let left = self.fuel.get();
        self.fuel.set(left.saturating_sub(1));
        left > 1
    }

    fn text(&self, n: Node<'_>) -> &'t str {
        self.src
            .get(n.byte_range())
            .and_then(|b| std::str::from_utf8(b).ok())
            .unwrap_or("")
    }

    /// Visits every node once, parents first, without recursion. False when
    /// the node budget ran out.
    fn walk(&mut self, root: Node<'t>) -> bool {
        let mut cursor = root.walk();
        // Each ancestor, and the block its children are in.
        let mut above: Vec<(Node<'t>, usize)> = Vec::new();
        let complete = loop {
            if !self.spend() || self.fuel.get() < self.reserve {
                break false;
            }
            let node = cursor.node();
            let scope = above.last().map_or(0, |(_, s)| *s);
            let inside = self.enter(node, &above, scope);
            if cursor.goto_first_child() {
                above.push((node, inside));
                continue;
            }
            let more = loop {
                if cursor.goto_next_sibling() {
                    break true;
                }
                if !cursor.goto_parent() {
                    break false;
                }
                above.pop();
            };
            if !more {
                break true;
            }
        };
        self.partial = !complete;
        self.settle();
        complete
    }

    /// Records what `node` declares or does; returns the block of its children.
    fn enter(&mut self, node: Node<'t>, above: &[(Node<'t>, usize)], scope: usize) -> usize {
        if (node.is_error() || node.is_missing()) && self.error_at.is_none() {
            self.error_at = Some(node.start_byte());
        }
        match node.kind() {
            "function_declaration" => {
                self.opaque(node.child_by_field_name("name"), scope, node.start_byte());
                return self.function(node, scope);
            }
            "method_declaration" | "func_literal" => return self.function(node, scope),
            "block"
            | "if_statement"
            | "for_statement"
            | "expression_switch_statement"
            | "select_statement"
            | "expression_case"
            | "default_case"
            | "type_case"
            | "communication_case" => return self.open(scope),
            "type_switch_statement" => {
                let inside = self.open(scope);
                if let Some(alias) = node.child_by_field_name("alias") {
                    self.declare_all(alias, inside, alias.end_byte());
                }
                return inside;
            }
            "import_spec" => self.import(node),
            "const_spec" | "var_spec" => self.spec(node, scope),
            "type_spec" | "type_alias" => self.opaque(node.child_by_field_name("name"), scope, node.start_byte()),
            "short_var_declaration" => self.assign(node, scope, true),
            "assignment_statement" => {
                self.assign(node, scope, false);
                self.field_limit(node, scope);
            }
            "range_clause" | "receive_statement" => {
                if let Some(left) = node.child_by_field_name("left") {
                    let mut c = node.walk();
                    if node.children(&mut c).any(|x| x.kind() == ":=") {
                        self.declare_all(left, scope, node.end_byte());
                    } else {
                        for n in list(left) {
                            self.write(Some(n), scope, None);
                        }
                    }
                }
            }
            "inc_statement" | "dec_statement" => self.write(node.named_child(0), scope, None),
            // Whoever holds the address may write through it.
            "unary_expression" if is_address(node) => {
                self.write(node.child_by_field_name("operand"), scope, None);
            }
            "call_expression" => self.calls.push(Site {
                node,
                scope,
                compared: is_compared(above),
            }),
            "selector_expression" => {
                if let Some(name) = node.child_by_field_name("field")
                    && is_passed(self.text(name))
                    && is_use(above)
                {
                    self.references.push((node, scope));
                }
            }
            "composite_literal" => self.literal(node, above, scope),
            "keyed_element" => self.keyed(node, above, scope),
            _ => {}
        }
        scope
    }

    fn open(&mut self, parent: usize) -> usize {
        self.scopes.push(parent);
        self.scopes.len() - 1
    }

    fn bind(&mut self, name: &'t str, scope: usize, from: usize, bound: Bound<'t>) {
        if name == "_" {
            return;
        }
        // Nothing has an order at package level.
        let from = if scope == 0 { 0 } else { from };
        self.names
            .entry((scope, name))
            // Twice in one block: Go refuses it, so the code is broken.
            .and_modify(|n| n.bound = Bound::Opaque)
            .or_insert(Name {
                from,
                bound,
                writes: 0,
                last: None,
            });
    }

    fn opaque(&mut self, name: Option<Node<'t>>, scope: usize, from: usize) {
        if let Some(n) = name {
            self.bind(self.text(n), scope, from, Bound::Opaque);
        }
    }

    /// Opens the block of a function, with its parameters and results.
    fn function(&mut self, node: Node<'t>, scope: usize) -> usize {
        let inside = self.open(scope);
        for field in ["type_parameters", "receiver", "parameters", "result"] {
            let Some(list) = node
                .child_by_field_name(field)
                .filter(|l| matches!(l.kind(), "parameter_list" | "type_parameter_list"))
            else {
                continue;
            };
            let mut c = list.walk();
            for p in list.named_children(&mut c) {
                let mut c = p.walk();
                for name in p.children_by_field_name("name", &mut c) {
                    if !self.spend() {
                        return inside;
                    }
                    if name.kind() == "identifier" {
                        self.opaque(Some(name), inside, 0);
                    }
                }
            }
        }
        inside
    }

    fn import(&mut self, node: Node<'t>) {
        let Some(path) = node.child_by_field_name("path") else {
            return;
        };
        let path = self.text(path).trim_matches(['"', '`']);
        if path.len() > MAX_PATH / 2 {
            return;
        }
        let at = node.byte_range();
        match node.child_by_field_name("name") {
            Some(n) if n.kind() == "dot" => {
                if goapi::ours(path) && self.dots.len() < MAX_DOTS {
                    self.dots.entry(path.to_owned()).or_insert(at);
                }
            }
            Some(n) if n.kind() == "blank_identifier" => {}
            Some(n) => self.bind(self.text(n), 0, 0, Bound::Import(path.to_owned(), at)),
            // The package's own name, which by custom ends the path.
            None => {
                let name = path.rsplit('/').next().unwrap_or(path);
                self.bind(name, 0, 0, Bound::Import(path.to_owned(), at));
            }
        }
    }

    /// `const a, b = 1, 2` and `var a, b T = x, y`.
    fn spec(&mut self, node: Node<'t>, scope: usize) {
        let constant = node.kind() == "const_spec";
        let mut c = node.walk();
        let names: Vec<_> = node
            .children_by_field_name("name", &mut c)
            .filter(|n| n.kind() == "identifier")
            .collect();
        let values = node.child_by_field_name("value").map(list);
        for (i, name) in names.iter().enumerate() {
            if !self.spend() {
                return;
            }
            let bound = match &values {
                // The expression before it, again: not followed.
                None if constant => Bound::Opaque,
                None => Bound::Empty,
                Some(v) => match paired(v, names.len(), i) {
                    Some(x) if constant => Bound::Const(x, scope),
                    Some(x) => Bound::Var(x, scope),
                    None => Bound::Opaque,
                },
            };
            self.bind(self.text(*name), scope, node.end_byte(), bound);
        }
    }

    /// `a, b := x, y` declares what the block does not have yet, and writes
    /// the rest; `a, b = x, y` only writes.
    fn assign(&mut self, node: Node<'t>, scope: usize, declares: bool) {
        let (Some(left), Some(right)) = (node.child_by_field_name("left"), node.child_by_field_name("right")) else {
            return;
        };
        let (names, values) = (list(left), list(right));
        // `x += 1` gives no value to follow.
        let plain = declares
            || node
                .child_by_field_name("operator")
                .is_some_and(|o| self.text(o) == "=");
        for (i, name) in names.iter().enumerate() {
            if !self.spend() {
                return;
            }
            let value = paired(&values, names.len(), i).filter(|_| plain).map(|v| (v, scope));
            let text = self.text(*name);
            if declares && name.kind() == "identifier" && !self.names.contains_key(&(scope, text)) {
                let bound = value.map_or(Bound::Opaque, |(v, s)| Bound::Var(v, s));
                self.bind(text, scope, node.end_byte(), bound);
            } else {
                self.write(Some(*name), scope, value);
            }
        }
    }

    fn declare_all(&mut self, left: Node<'t>, scope: usize, from: usize) {
        for n in list(left) {
            self.opaque(Some(n).filter(|n| n.kind() == "identifier"), scope, from);
        }
    }

    fn write(&mut self, target: Option<Node<'t>>, scope: usize, value: Option<(Node<'t>, usize)>) {
        if let Some(n) = target.map(inner).filter(|n| n.kind() == "identifier") {
            self.writes.push(Write {
                name: self.text(n),
                scope,
                at: n.start_byte(),
                value,
            });
        }
    }

    /// `config.MinVersion = tls.VersionTLS12`.
    fn field_limit(&mut self, node: Node<'t>, scope: usize) {
        let (Some(left), Some(right)) = (node.child_by_field_name("left"), node.child_by_field_name("right")) else {
            return;
        };
        for (target, value) in list(left).into_iter().zip(list(right)) {
            let field = target
                .child_by_field_name("field")
                .filter(|_| target.kind() == "selector_expression")
                .map_or("", |f| self.text(f));
            if let Some(setting) = version_field(field) {
                self.limits.push(VersionLimit {
                    setting,
                    name: field,
                    value,
                    scope,
                    of: None,
                });
            }
        }
    }

    /// `MinVersion: tls.VersionTLS12`.
    fn keyed(&mut self, node: Node<'t>, above: &[(Node<'t>, usize)], scope: usize) {
        let (Some(key), Some(value)) = (node.child_by_field_name("key"), node.child_by_field_name("value")) else {
            return;
        };
        let name = self.text(key);
        if let Some(setting) = version_field(name) {
            // The body of the literal, then the literal. One inside another
            // may leave its type out.
            let of = nth_above(above, 1).filter(|n| n.kind() == "composite_literal");
            self.limits.push(VersionLimit {
                setting,
                name,
                value: element(value),
                scope,
                of,
            });
        }
    }

    fn literal(&mut self, node: Node<'t>, above: &[(Node<'t>, usize)], scope: usize) {
        let Some(of) = node.child_by_field_name("type") else {
            return;
        };
        match of.kind() {
            "qualified_type" | "type_identifier" => self.literals.push((node, scope)),
            "slice_type" | "array_type" | "implicit_length_array_type" => {
                let Some(element) = of.child_by_field_name("element") else {
                    return;
                };
                if !matches!(element.kind(), "qualified_type" | "type_identifier") {
                    return;
                }
                // `CurvePreferences: []tls.CurveID{…}`: an element of its own,
                // then the body of the literal, then the literal.
                let key = nth_above(above, 1)
                    .filter(|n| n.kind() == "keyed_element")
                    .and_then(|n| n.child_by_field_name("key"))
                    .map_or("", |k| self.text(k));
                self.lists.push(List {
                    node,
                    of,
                    element,
                    scope,
                    key: Some(key).filter(|k| matches!(*k, "CurvePreferences" | "CipherSuites")),
                    of_field: nth_above(above, 3).filter(|n| n.kind() == "composite_literal"),
                });
            }
            _ => {}
        }
    }

    /// Counts every write against the declaration it is of.
    fn settle(&mut self) {
        for w in std::mem::take(&mut self.writes) {
            if let Some(key) = self.declared(w.name, w.scope, w.at)
                && let Some(n) = self.names.get_mut(&key)
            {
                n.writes += 1;
                n.last = w.value;
            }
        }
    }

    /// The block whose declaration of `name` is in force at byte `at`.
    fn declared(&self, name: &'t str, mut scope: usize, at: usize) -> Option<(usize, &'t str)> {
        loop {
            if !self.spend() {
                return None;
            }
            if self.names.get(&(scope, name)).is_some_and(|n| n.from <= at) {
                return Some((scope, name));
            }
            if scope == 0 {
                return None;
            }
            scope = self.scopes.get(scope).copied().unwrap_or(0);
        }
    }

    /// What the identifier `n` means in `scope`.
    fn meaning(&self, n: Node<'t>, scope: usize) -> Meaning<'_, 't> {
        let Some(key) = self.declared(self.text(n), scope, n.start_byte()) else {
            return Meaning::Missing;
        };
        let Some(name) = self.names.get(&key) else {
            return Meaning::Missing;
        };
        match (&name.bound, name.writes, name.last) {
            (Bound::Import(path, at), _, _) => Meaning::Import(path, at),
            (Bound::Const(v, s), _, _) => Meaning::Value(*v, *s, true),
            // Another file of the package may write what is declared there.
            (Bound::Var(v, s), 0, _) => Meaning::Value(*v, *s, key.0 != 0),
            // Its one value, unless it is used before it has it.
            (Bound::Empty, 1, Some((v, s))) => Meaning::Value(v, s, false),
            (Bound::Var(..) | Bound::Empty | Bound::Opaque, _, _) => Meaning::Opaque,
        }
    }

    /// The name of a package an expression is, through variables.
    fn path(&self, n: Node<'t>, scope: usize, depth: u32) -> Option<Path> {
        let mut fields = Vec::new();
        let mut base = inner(n);
        while base.kind() == "selector_expression" {
            if fields.len() == MAX_FIELDS {
                return None;
            }
            fields.push(self.text(base.child_by_field_name("field")?));
            base = inner(base.child_by_field_name("operand")?);
        }
        if base.kind() != "identifier" || depth == 0 {
            return None;
        }
        let mut p = match self.meaning(base, scope) {
            Meaning::Import(path, at) => Path {
                // A package is no value by itself.
                text: format!("{path}.{}", fields.pop()?),
                sure: true,
                constant: false,
                import: at.clone(),
            },
            Meaning::Value(v, s, sure) => {
                let mut p = self.path(v, s, depth - 1)?;
                p.sure &= sure;
                p.constant = true;
                self.part.borrow_mut().insert(inner(v).id());
                p
            }
            Meaning::Missing => self.dot(self.text(base))?,
            Meaning::Opaque => return None,
        };
        for f in fields.iter().rev() {
            if p.text.len() + f.len() >= MAX_PATH {
                return None;
            }
            p.text.push('.');
            p.text.push_str(f);
        }
        Some(p)
    }

    /// A name `import . "crypto/sha256"` brings. Go refuses one that another
    /// dot import or the package declares too: a name known there is that one.
    fn dot(&self, name: &str) -> Option<Path> {
        let (text, at) = self.dots.iter().find_map(|(package, at)| {
            if !self.spend() || name.len() >= MAX_PATH / 2 {
                return None;
            }
            let path = format!("{package}.{name}");
            goapi::is_known(&path).then_some((path, at))
        })?;
        Some(Path {
            text,
            sure: true,
            constant: false,
            import: at.clone(),
        })
    }

    /// The name a type is: `tls.Config`.
    fn type_path(&self, n: Node<'t>, scope: usize) -> Option<Path> {
        match n.kind() {
            "qualified_type" => {
                let Meaning::Import(path, at) = self.meaning(n.child_by_field_name("package")?, scope) else {
                    return None;
                };
                Some(Path {
                    text: format!("{path}.{}", self.text(n.child_by_field_name("name")?)),
                    sure: true,
                    constant: false,
                    import: at.clone(),
                })
            }
            "type_identifier" if matches!(self.meaning(n, scope), Meaning::Missing) => self.dot(self.text(n)),
            _ => None,
        }
    }

    /// Follows variables to the expression they hold: where it is, whether
    /// that is sure, and whether there was a variable.
    fn follow(&self, n: Node<'t>, scope: usize) -> Result<(Node<'t>, usize, bool, bool), UnresolvedReason> {
        let (mut n, mut scope, mut sure, mut constant) = (inner(n), scope, true, false);
        for _ in 0..MAX_DEPTH {
            if n.kind() != "identifier" {
                return Ok((n, scope, sure, constant));
            }
            match self.meaning(n, scope) {
                Meaning::Value(v, s, certain) => {
                    (n, scope, sure, constant) = (inner(v), s, sure && certain, true);
                }
                // Another file of the package declares it, or Go does.
                Meaning::Missing => return Err(UnresolvedReason::UnresolvedImport),
                Meaning::Import(..) | Meaning::Opaque => return Err(UnresolvedReason::DynamicValue),
            }
        }
        Err(UnresolvedReason::LimitExceeded)
    }

    /// Why an expression that is no literal has no value here.
    fn no_value(&self, n: Node<'t>, scope: usize) -> UnresolvedReason {
        match n.kind() {
            // `config.KeySize`: of another package, or a field.
            "selector_expression" if self.path(n, scope, MAX_DEPTH).is_some() => UnresolvedReason::UnresolvedImport,
            "binary_expression" => UnresolvedReason::UnsupportedSyntax,
            _ => UnresolvedReason::DynamicValue,
        }
    }

    fn integer(&self, n: Node<'t>, scope: usize) -> Result<Read<u64>, UnresolvedReason> {
        let (n, scope, sure, constant) = self.follow(n, scope)?;
        if n.kind() != "int_literal" {
            return Err(self.no_value(n, scope));
        }
        if long(n) {
            return Err(UnresolvedReason::LimitExceeded);
        }
        Ok(Read {
            value: number(self.text(n)).ok_or(UnresolvedReason::UnsupportedSyntax)?,
            via: if constant { Via::Constant } else { Via::Literal },
            sure,
            from: n.byte_range(),
        })
    }

    /// A string without escapes.
    fn string(&self, n: Node<'t>, scope: usize) -> Result<Read<&'t str>, UnresolvedReason> {
        let (n, scope, sure, constant) = self.follow(n, scope)?;
        if !matches!(n.kind(), "interpreted_string_literal" | "raw_string_literal") {
            return Err(self.no_value(n, scope));
        }
        let text = self.text(n);
        let value = text.get(1..text.len().saturating_sub(1)).unwrap_or("");
        if long(n) || value.contains('\\') {
            return Err(UnresolvedReason::UnsupportedSyntax);
        }
        Ok(Read {
            value,
            via: if constant { Via::Constant } else { Via::Literal },
            sure,
            from: n.byte_range(),
        })
    }

    /// The argument in place `at`.
    fn argument(&self, call: Node<'t>, at: usize) -> Argument<'t> {
        let dynamic = UnresolvedReason::DynamicValue;
        let list = call.child_by_field_name("arguments").ok_or(dynamic)?;
        let mut c = list.walk();
        let mut place = 0;
        for n in list.named_children(&mut c) {
            if !self.spend() {
                return Err(UnresolvedReason::LimitExceeded);
            }
            match n.kind() {
                "comment" => {}
                // `f(args...)`
                "variadic_argument" => return Err(dynamic),
                _ if place == at => return Ok(n),
                _ => place += 1,
            }
        }
        // `f(g())` passes every value `g` returns.
        Err(if place == 1 {
            dynamic
        } else {
            UnresolvedReason::UnsupportedSyntax
        })
    }

    /// The call an expression is, through variables: the call, what it
    /// calls, and the path of that.
    fn object(&self, n: Node<'t>, scope: usize) -> Result<(Node<'t>, Node<'t>, Path), UnresolvedReason> {
        let (held, s, sure, constant) = self.follow(n, scope)?;
        let dynamic = UnresolvedReason::DynamicValue;
        let f = Some(held)
            .filter(|h| h.kind() == "call_expression")
            .and_then(function)
            .ok_or(dynamic)?;
        let mut p = self.path(f, s, MAX_DEPTH).ok_or(dynamic)?;
        p.sure &= sure;
        p.constant |= constant;
        Ok((held, f, p))
    }

    /// Marks a call as part of the one that takes it, unless a variable holds
    /// it: then it may have other uses.
    fn take(&self, held: Node<'t>, p: &Path) {
        if !p.constant {
            self.part.borrow_mut().insert(held.id());
        }
    }

    /// A hash: `sha256.New`, `sha256.New()` or `crypto.SHA256`.
    fn digest(&self, n: Node<'t>, scope: usize) -> Result<Digest, UnresolvedReason> {
        let n = inner(n);
        if let Some(p) = self.path(n, scope, MAX_DEPTH) {
            // Another package's value, or a hash not read here.
            let id = goapi::hash_object(&p.text).ok_or(UnresolvedReason::UnresolvedImport)?;
            self.part.borrow_mut().insert(n.id());
            return Ok(Digest {
                id,
                via: p.via(),
                sure: p.sure,
            });
        }
        let (held, _, p) = self.object(n, scope)?;
        match goapi::api(&p.text) {
            Some(What::Plain(x)) if x.role == Some(Role::Hash) => {
                self.take(held, &p);
                Ok(Digest {
                    id: x.id,
                    via: p.via(),
                    sure: p.sure,
                })
            }
            _ => Err(UnresolvedReason::DynamicValue),
        }
    }

    /// How sure a fact is that rests on `sure`, in this file.
    fn rate(&self, sure: bool) -> Confidence {
        if sure && !self.partial && self.error_at.is_none() {
            Confidence::Proven
        } else {
            Confidence::Inferred
        }
    }

    /// As [`File::rate`], for something read in a call.
    fn within(&self, call: &Call, sure: bool) -> Confidence {
        self.rate(sure && call.confidence == Confidence::Proven)
    }

    fn call_of(&self, path: &Path, at: Range<usize>) -> Call {
        Call {
            language: "go",
            list: None,
            import: Some(path.import.clone()),
            at,
            provider: goapi::provider(&path.text),
            confidence: self.rate(path.sure),
            symbol: path.text.clone(),
        }
    }

    /// The facts of one call, when it is on an API of ours.
    fn site(&self, site: &Site<'t>) -> Option<(Call, Vec<Found>)> {
        let (node, scope) = (site.node, site.scope);
        let f = function(node)?;
        let path = self.path(f, scope, MAX_DEPTH)?;
        let what = goapi::api(&path.text)?;
        let call = self.call_of(&path, tail(f));
        let curve = |at| self.curve(self.argument(node, at), scope);
        let found = match what {
            What::Plain(p) => vec![self.plain(&p, node, scope, &path, &call)],
            What::Block(id) => vec![start(id, Some(Role::SymmetricEncryption), &path, &call)],
            What::Mode(mode) => vec![self.mode(mode, self.argument(node, 0), scope, &call)],
            What::Xts => vec![self.xts(self.argument(node, 0), scope, &call)],
            What::Blake(id, key) => {
                let mut x = start(Some(id), None, &path, &call);
                x.role = match self.argument(node, key).and_then(|n| self.is_empty(n, scope)) {
                    Ok((true, sure)) => known(Role::Hash, Via::Import, self.within(&call, sure)),
                    Ok((false, sure)) => known(Role::Mac, Via::Import, self.within(&call, sure)),
                    Err(why) => Resolved::unknown(why),
                };
                vec![x]
            }
            What::Ecdsa(at) => vec![on_curve("ecdsa", Role::DigitalSignature, &curve(at), &path, &call)],
            What::EcKey(at) => either(&curve(at), &path, &call),
            What::Curve(_) if site.compared => return None,
            What::Curve(value) => {
                let value = Read {
                    value,
                    via: path.via(),
                    sure: path.sure,
                    from: call.at.clone(),
                };
                either(&Ok(value), &path, &call)
            }
            What::Set(family, at) => vec![self.set(family, self.argument(node, at), scope, &path, &call)],
            What::DhKem => vec![self.dh_kem(self.argument(node, 0), scope, &path, &call)],
            What::Hpke => goapi::HPKE
                .into_iter()
                .enumerate()
                .map(|(i, role)| self.hpke_part(self.argument(node, i), role, scope, &call))
                .collect(),
            What::Named(role) => vec![self.named(self.argument(node, 0), role, scope, &call)],
            What::NaclBox => vec![
                start(Some("x25519"), Some(Role::KeyEstablishment), &path, &call),
                start(None, Some(Role::SymmetricEncryption), &path, &call),
            ],
        };
        Some((call, found))
    }

    fn plain(&self, p: &Plain, node: Node<'t>, scope: usize, path: &Path, call: &Call) -> Found {
        let mut x = described(p, path, call);
        // Options written out, here or in a variable, are not a second use.
        let options = p
            .options
            .and_then(|at| self.argument(node, at).ok())
            .and_then(|n| self.follow(self.pointed(n, scope), scope).ok())
            .map(|(n, s, ..)| (self.pointed(n, s), s))
            .filter(|(n, _)| n.kind() == "composite_literal");
        if let Some((n, _)) = options {
            self.part.borrow_mut().insert(n.id());
        }
        let digest = match p.hash {
            HashOf::Given(at) => Some(self.argument(node, at).and_then(|n| self.digest(n, scope))),
            HashOf::Options => Some(match options {
                Some((n, s)) => self
                    .field(n, "Hash")
                    .ok_or(UnresolvedReason::UnsupportedSyntax)
                    .and_then(|v| self.digest(v, s)),
                None => Err(UnresolvedReason::DynamicValue),
            }),
            HashOf::Nothing | HashOf::Fixed(_) | HashOf::Other => None,
        };
        if let Some(d) = digest {
            self.hash(&mut x, d, call);
        }
        if let Some(at) = p.bits {
            match self.argument(node, at).and_then(|n| self.integer(n, scope)) {
                Ok(b) => {
                    let value = known(ParamValue::Int(b.value), b.via, self.within(call, b.sure));
                    x.params.insert(param("key-bits"), value);
                    x.size = Some(b.from);
                }
                Err(why) => unknown(&mut x.params, "key-bits", why),
            }
        }
        x
    }

    fn hash(&self, x: &mut Found, digest: Result<Digest, UnresolvedReason>, call: &Call) {
        match digest {
            Ok(Digest { id: Some(h), via, sure }) => {
                text_param(&mut x.params, "hash", h, via, self.within(call, sure));
            }
            Ok(Digest { id: None, .. }) => unknown(&mut x.params, "hash", UnresolvedReason::UnsupportedSyntax),
            Err(why) => unknown(&mut x.params, "hash", why),
        }
    }

    /// Whether a slice of bytes is empty, and whether that is sure: `nil`,
    /// `[]byte{}`, `[]byte("key")`, or a variable that holds one.
    fn is_empty(&self, n: Node<'t>, scope: usize) -> Result<(bool, bool), UnresolvedReason> {
        let (n, scope, sure, _) = self.follow(n, scope)?;
        let dynamic = UnresolvedReason::DynamicValue;
        match n.kind() {
            "nil" => Ok((true, sure)),
            "composite_literal" => {
                let body = n.child_by_field_name("body").ok_or(dynamic)?;
                let mut c = body.walk();
                let empty = body.named_children(&mut c).all(|x| x.kind() == "comment");
                Ok((empty, sure))
            }
            "type_conversion_expression" => {
                let (n, s, certain, _) = self.follow(n.child_by_field_name("operand").ok_or(dynamic)?, scope)?;
                if n.kind() == "nil" {
                    return Ok((true, sure && certain));
                }
                let text = self.string(n, s)?;
                Ok((text.value.is_empty(), sure && certain && text.sure))
            }
            _ => Err(self.no_value(n, scope)),
        }
    }

    /// `&x`, or Go 1.26's `new(x)`: the expression pointed to.
    fn pointed(&self, n: Node<'t>, scope: usize) -> Node<'t> {
        let n = inner(n);
        if is_address(n) {
            return n.child_by_field_name("operand").map_or(n, inner);
        }
        let is_new = n.kind() == "call_expression"
            && function(n).is_some_and(|f| {
                f.kind() == "identifier" && self.text(f) == "new" && matches!(self.meaning(f, scope), Meaning::Missing)
            });
        match self.argument(n, 0) {
            Ok(x) if is_new => inner(x),
            Ok(_) | Err(_) => n,
        }
    }

    /// The value of a field in a struct literal.
    fn field(&self, literal: Node<'t>, name: &str) -> Option<Node<'t>> {
        let body = literal.child_by_field_name("body")?;
        let mut c = body.walk();
        for e in body.named_children(&mut c) {
            if !self.spend() {
                return None;
            }
            if e.child_by_field_name("key").is_some_and(|k| self.text(k) == name) {
                return e.child_by_field_name("value").map(element);
            }
        }
        None
    }

    /// `&rsa.PSSOptions{…}`, or `ecdsa.PublicKey{Curve: elliptic.P256()}`.
    fn options(&self, node: Node<'t>, scope: usize) -> Option<(Call, Vec<Found>)> {
        let of = node.child_by_field_name("type")?;
        let path = self.type_path(of, scope)?;
        let call = self.call_of(&path, of.byte_range());
        if matches!(path.text.as_str(), "crypto/ecdsa.PublicKey" | "crypto/ecdsa.PrivateKey") {
            let curve = self.curve(Ok(self.field(node, "Curve")?), scope);
            let x = on_curve("ecdsa", Role::DigitalSignature, &curve, &path, &call);
            return Some((call, vec![x]));
        }
        let mut x = described(&goapi::options(&path.text)?, &path, &call);
        if let Some(n) = self.field(node, "Hash") {
            self.hash(&mut x, self.digest(n, scope), &call);
        }
        Some((call, vec![x]))
    }

    /// A mode of operation around the block cipher `block` holds.
    fn mode(&self, mode: &'static str, block: Argument<'t>, scope: usize, call: &Call) -> Found {
        let role = known(Role::SymmetricEncryption, Via::Import, call.confidence);
        let mut x = match block.and_then(|n| self.object(n, scope)) {
            Ok((held, f, p)) => match goapi::api(&p.text) {
                Some(What::Block(id)) => {
                    // A block cipher in a variable has a mode: no second use.
                    self.part.borrow_mut().insert(held.id());
                    self.around(id, &p, f, role, call)
                }
                _ => unresolved(UnresolvedReason::DynamicValue, role, call.at.clone()),
            },
            Err(why) => unresolved(why, role, call.at.clone()),
        };
        text_param(&mut x.params, "mode", mode, Via::Import, call.confidence);
        x
    }

    /// `xts.NewCipher(aes.NewCipher, key)`.
    fn xts(&self, constructor: Argument<'t>, scope: usize, call: &Call) -> Found {
        let role = known(Role::SymmetricEncryption, Via::Import, call.confidence);
        let held = constructor
            .ok()
            .and_then(|n| Some((inner(n), self.path(n, scope, MAX_DEPTH)?)))
            .and_then(|(n, p)| match goapi::api(&p.text) {
                Some(What::Block(id)) => Some(self.around(id, &p, n, role.clone(), call)),
                _ => None,
            });
        let mut x = held.unwrap_or_else(|| unresolved(UnresolvedReason::DynamicValue, role, call.at.clone()));
        text_param(&mut x.params, "mode", "xts", Via::Import, call.confidence);
        x
    }

    /// The fact of a mode: the algorithm is that of the constructor `f`.
    fn around(&self, id: Option<&str>, p: &Path, f: Node<'t>, role: Resolved<Role>, call: &Call) -> Found {
        let confidence = self.within(call, p.sure);
        let mut x = unresolved(UnresolvedReason::UnsupportedSyntax, role, call.at.clone());
        if let Some(id) = id {
            x.algorithm = known(alg(id), p.via(), confidence);
            x.confidence = confidence;
        }
        x.value = Some(tail(f));
        text_param(&mut x.params, "name", goapi::spelled(&p.text), p.via(), confidence);
        x
    }

    /// `elliptic.P256()`, through variables.
    fn curve(&self, n: Argument<'t>, scope: usize) -> Curve {
        let (held, f, p) = self.object(n?, scope)?;
        let Some(What::Curve(value)) = goapi::api(&p.text) else {
            return Err(UnresolvedReason::UnresolvedImport);
        };
        // A curve in a variable is there for the key.
        self.part.borrow_mut().insert(held.id());
        Ok(Read {
            value,
            via: p.via(),
            sure: p.sure,
            from: tail(f),
        })
    }

    /// `mldsa.GenerateKey(mldsa.MLDSA65())`: the set is a call or a constant.
    fn set(&self, family: &'static str, n: Argument<'t>, scope: usize, path: &Path, call: &Call) -> Found {
        let mut x = start(Some(family), Some(Role::DigitalSignature), path, call);
        let read = n.and_then(|n| {
            let (held, p) = match self.path(n, scope, MAX_DEPTH) {
                Some(p) => (inner(n), p),
                None => self.object(n, scope).map(|(held, _, p)| (held, p))?,
            };
            let id = goapi::set(&p.text).ok_or(UnresolvedReason::UnresolvedImport)?;
            self.part.borrow_mut().insert(held.id());
            Ok((id, p, held))
        });
        match read {
            Ok((id, p, held)) => {
                x.confidence = self.within(call, p.sure);
                x.algorithm = known(alg(id), p.via(), x.confidence);
                x.size = Some(tail(function(held).unwrap_or(held)));
            }
            Err(why) => unknown(&mut x.params, "parameter-set", why),
        }
        x
    }

    /// `hpke.DHKEM(ecdh.X25519())`.
    fn dh_kem(&self, n: Argument<'t>, scope: usize, path: &Path, call: &Call) -> Found {
        let mut x = start(Some("ecdh"), Some(Role::KeyEstablishment), path, call);
        match n.and_then(|n| self.object(n, scope)) {
            Ok((held, f, p)) => match goapi::api(&p.text) {
                Some(What::Plain(Plain { id: Some(id), .. })) if p.text.starts_with("crypto/ecdh.") => {
                    self.take(held, &p);
                    x.confidence = self.within(call, p.sure);
                    x.algorithm = known(alg(id), p.via(), x.confidence);
                    x.size = Some(tail(f));
                }
                _ => unknown(&mut x.params, "curve", UnresolvedReason::UnresolvedImport),
            },
            Err(why) => unknown(&mut x.params, "curve", why),
        }
        x
    }

    /// One argument of CIRCL's `hpke.NewSuite`.
    fn hpke_part(&self, n: Argument<'t>, role: Role, scope: usize, call: &Call) -> Found {
        let role = known(role, Via::Import, call.confidence);
        let n = match n {
            Ok(n) => inner(n),
            Err(why) => return unresolved(why, role, call.at.clone()),
        };
        let Some(p) = self.path(n, scope, MAX_DEPTH) else {
            return unresolved(UnresolvedReason::DynamicValue, role, tail(n));
        };
        let Some(part) = goapi::hpke(&p.text) else {
            return unresolved(UnresolvedReason::UnresolvedImport, role, tail(n));
        };
        let confidence = self.within(call, p.sure);
        let mut x = unresolved(UnresolvedReason::UnsupportedSyntax, role, tail(n));
        if let Some(id) = part.id {
            x.algorithm = known(alg(id), p.via(), confidence);
            x.confidence = confidence;
        }
        text_param(&mut x.params, "name", goapi::spelled(&p.text), p.via(), confidence);
        if let Some(m) = part.mode {
            text_param(&mut x.params, "mode", m, p.via(), confidence);
        }
        if let HashOf::Fixed(h) = part.hash {
            text_param(&mut x.params, "hash", h, p.via(), confidence);
        }
        x
    }

    /// CIRCL's `schemes.ByName("ML-KEM-768")`.
    fn named(&self, n: Argument<'t>, role: Role, scope: usize, call: &Call) -> Found {
        let role = known(role, Via::Import, call.confidence);
        match n.and_then(|n| self.string(n, scope)) {
            Ok(name) => {
                let confidence = self.within(call, name.sure);
                let mut x = unresolved(UnresolvedReason::UnsupportedSyntax, role, name.from);
                if let Some(id) = goapi::registered(&name.value.to_ascii_lowercase()) {
                    x.algorithm = known(alg(id), name.via, confidence);
                    x.confidence = confidence;
                }
                text_param(&mut x.params, "name", name.value, name.via, confidence);
                x
            }
            Err(why) => unresolved(why, role, call.at.clone()),
        }
    }

    /// `sha256.New`, `crypto.SHA256` or `x509.SHA256WithRSA` passed around:
    /// who takes it is not followed.
    fn reference(&self, sink: &mut FactSink<'_>, n: Node<'t>, scope: usize) -> Result<(), ExtractError> {
        if self.part.borrow().contains(&n.id()) {
            return Ok(());
        }
        let Some(path) = self.path(n, scope, MAX_DEPTH) else {
            return Ok(());
        };
        let Some(p) = goapi::passed(&path.text) else {
            return Ok(());
        };
        let mut call = self.call_of(&path, tail(n));
        call.confidence = Confidence::Inferred;
        let x = described(&p, &path, &call);
        push(sink, &call, x)
    }

    /// Whether the literal `of` is a `tls.Config`: a field of that name in
    /// another type may be passed on, or not.
    fn is_config(&self, of: Option<Node<'t>>, scope: usize) -> bool {
        of.and_then(|l| self.type_path(l.child_by_field_name("type")?, scope))
            .is_some_and(|p| p.text == "crypto/tls.Config")
    }

    /// The symbol of a list: the field of `tls.Config` it is for, the field of
    /// another type, or what it holds.
    fn list_symbol(&self, l: &List<'t>, set: bool, held: &str) -> String {
        match l.key {
            Some(key) if set => format!("crypto/tls.Config.{key}"),
            Some(key) => key.to_owned(),
            None => held.to_owned(),
        }
    }

    fn version_limit(&self, sink: &mut FactSink<'_>, limit: &VersionLimit<'t>) -> Result<(), ExtractError> {
        let Some(path) = self.path(limit.value, limit.scope, MAX_DEPTH) else {
            return Ok(());
        };
        let Some(version) = goapi::tls_version(&path.text) else {
            return Ok(());
        };
        let config = self.is_config(limit.of, limit.scope);
        let at = tail(inner(limit.value));
        let mut call = self.call_of(&path, at.clone());
        call.confidence = self.rate(path.sure && config);
        call.symbol = if config {
            format!("crypto/tls.Config.{}", limit.name)
        } else {
            limit.name.to_owned()
        };
        push_tls(sink, &call, &at, limit.setting, version)
    }

    /// The groups or the suites a TLS configuration offers. Go ignores their
    /// order, so none is stated.
    fn tls_list(&self, sink: &mut FactSink<'_>, l: &List<'t>) -> Result<(), ExtractError> {
        let groups = self
            .type_path(l.element, l.scope)
            .is_some_and(|p| p.text == "crypto/tls.CurveID");
        if !groups && self.text(l.element) != "uint16" {
            return Ok(());
        }
        let Some(body) = l.node.child_by_field_name("body") else {
            return Ok(());
        };
        let mut c = body.walk();
        let mut suites: Vec<Path> = Vec::new();
        let mut whole = true;
        for e in body.named_children(&mut c).filter(|e| e.kind() != "comment") {
            if !self.spend() {
                return Ok(());
            }
            let e = element(e.child_by_field_name("value").unwrap_or(e));
            let path = self.path(e, l.scope, MAX_DEPTH);
            if groups {
                self.group(sink, l, e, path)?;
                continue;
            }
            match path.filter(|p| p.text.starts_with("crypto/tls.TLS_")) {
                Some(p) if suites.len() < MAX_SUITES => suites.push(p),
                // A suite by its number, or more of them than exist.
                Some(_) | None => whole = false,
            }
        }
        let Some(first) = suites.first() else {
            return Ok(());
        };
        let at = l.of.byte_range();
        let mut call = self.call_of(first, at.clone());
        let set = l.key.is_some() && self.is_config(l.of_field, l.scope);
        call.confidence = self.rate(set && whole && suites.iter().all(|p| p.sure));
        call.symbol = self.list_symbol(l, set, &first.text);
        let names: Vec<_> = suites
            .iter()
            .filter_map(|p| p.text.strip_prefix("crypto/tls."))
            .collect();
        push_tls_suites(sink, &call, &at, &names)
    }

    fn group(
        &self,
        sink: &mut FactSink<'_>,
        l: &List<'t>,
        e: Node<'t>,
        path: Option<Path>,
    ) -> Result<(), ExtractError> {
        let id = path.as_ref().and_then(|p| goapi::tls_group(&p.text));
        let set = l.key.is_some() && self.is_config(l.of_field, l.scope);
        let held = path.as_ref().map_or("crypto/tls.CurveID", |p| &p.text);
        let symbol = self.list_symbol(l, set, held);
        let call = Call {
            language: "go",
            // What the groups of one list have in common.
            list: Some(l.of.byte_range()),
            confidence: self.rate(set && path.as_ref().is_none_or(|p| p.sure)),
            import: path.map(|p| p.import),
            at: tail(e),
            provider: goapi::provider("crypto/tls"),
            symbol,
        };
        let role = known(Role::KeyEstablishment, Via::Import, call.confidence);
        let mut x = unresolved(UnresolvedReason::DynamicValue, role, call.at.clone());
        if let Some(id) = id {
            x.algorithm = known(alg(id), Via::Import, call.confidence);
            x.confidence = call.confidence;
        }
        text_param(&mut x.params, "name", self.text(e), Via::Import, call.confidence);
        push_tls_group(sink, &call, x)
    }
}

/// A fact whose algorithm the API's name fixes.
fn start(id: Option<&str>, role: Option<Role>, path: &Path, call: &Call) -> Found {
    let role = match role {
        Some(r) => known(r, Via::Import, call.confidence),
        None => Resolved::unknown(UnresolvedReason::Ambiguous),
    };
    let mut x = unresolved(UnresolvedReason::UnsupportedSyntax, role, call.at.clone());
    if let Some(id) = id {
        x.algorithm = known(alg(id), path.via(), call.confidence);
        x.confidence = call.confidence;
    }
    let name = goapi::spelled(&path.text);
    text_param(&mut x.params, "name", name, path.via(), call.confidence);
    x
}

/// All that an API's name says.
fn described(p: &Plain, path: &Path, call: &Call) -> Found {
    let mut x = start(p.id, p.role, path, call);
    let hash = match p.hash {
        HashOf::Fixed(h) => Some(h),
        HashOf::Nothing | HashOf::Given(_) | HashOf::Options | HashOf::Other => None,
    };
    if matches!(p.hash, HashOf::Other) {
        unknown(&mut x.params, "hash", UnresolvedReason::UnsupportedSyntax);
    }
    for (key, value) in [("mode", p.mode), ("padding", p.padding), ("hash", hash)] {
        if let Some(v) = value {
            text_param(&mut x.params, key, v, path.via(), call.confidence);
        }
    }
    x
}

/// A key of `family` on a curve.
fn on_curve(family: &'static str, role: Role, curve: &Curve, path: &Path, call: &Call) -> Found {
    let mut x = start(Some(family), Some(role), path, call);
    match curve {
        Ok(c) => {
            let confidence = if c.sure { call.confidence } else { Confidence::Inferred };
            x.size = Some(c.from.clone());
            match jca::curve(c.value) {
                Ok(suffix) => {
                    x.algorithm = known(alg(jca::curve_id(family, suffix)), c.via, confidence);
                    x.confidence = confidence;
                }
                // A curve without an id keeps its name (A-50).
                Err(other) => text_param(&mut x.params, "curve", &other, c.via, confidence),
            }
        }
        Err(why) => unknown(&mut x.params, "curve", *why),
    }
    x
}

/// A curve or a key that may sign or agree: one candidate each (ADR-0001).
fn either(curve: &Curve, path: &Path, call: &Call) -> Vec<Found> {
    [("ecdsa", Role::DigitalSignature), ("ecdh", Role::KeyEstablishment)]
        .into_iter()
        .map(|(family, role)| {
            let mut x = on_curve(family, role, curve, path, call);
            x.algorithm.confidence = Confidence::Candidate;
            x.role = known(role, path.via(), Confidence::Candidate);
            x.confidence = Confidence::Candidate;
            x
        })
        .collect()
}

/// `2048`, `2_048`, `0x800`, `0o4000`, `04000`, `0b1`.
fn number(text: &str) -> Option<u64> {
    let digits = text.replace('_', "").to_ascii_lowercase();
    let (radix, digits) = match digits.split_at_checked(2) {
        Some(("0x", d)) => (16, d),
        Some(("0o", d)) => (8, d),
        Some(("0b", d)) => (2, d),
        Some(_) if digits.starts_with('0') => (8, digits.as_str()),
        _ => (10, digits.as_str()),
    };
    u64::from_str_radix(digits, radix).ok()
}

/// A field code passes around without calling it.
fn is_passed(name: &str) -> bool {
    name.starts_with("New") || name.contains("With") || goapi::is_constant(name)
}

fn version_field(name: &str) -> Option<Setting> {
    match name {
        "MinVersion" => Some(Setting::MinVersion),
        "MaxVersion" => Some(Setting::MaxVersion),
        _ => None,
    }
}

fn nth_above<'t>(above: &[(Node<'t>, usize)], n: usize) -> Option<Node<'t>> {
    above.iter().rev().nth(n).map(|(n, _)| *n)
}

/// Whether an expression under `above` is a value that then goes somewhere:
/// not a call, a comparison, a `case` or a key.
fn is_use(above: &[(Node<'_>, usize)]) -> bool {
    let (Some(parent), Some(holder)) = (nth_above(above, 0), nth_above(above, 1)) else {
        return false;
    };
    let is = |field| holder.child_by_field_name(field).is_some_and(|x| x.id() == parent.id());
    match (parent.kind(), holder.kind()) {
        ("argument_list", _) | ("expression_list", "return_statement") | ("literal_element", "literal_value") => true,
        ("expression_list", "short_var_declaration" | "assignment_statement") => is("right"),
        ("expression_list", "var_spec" | "const_spec") | ("literal_element", "keyed_element") => is("value"),
        _ => false,
    }
}

/// `x == f()`, or `case f():`.
fn is_compared(above: &[(Node<'_>, usize)]) -> bool {
    let kind = |n| nth_above(above, n).map_or("", |n| n.kind());
    kind(0) == "binary_expression" || (kind(0) == "expression_list" && kind(1) == "expression_case")
}

/// The expressions of a list, or the one expression.
fn list(n: Node<'_>) -> Vec<Node<'_>> {
    if n.kind() != "expression_list" {
        return vec![n];
    }
    let mut c = n.walk();
    n.named_children(&mut c).filter(|x| x.kind() != "comment").collect()
}

/// The value name `i` of `names` gets: its own, or the first of a call.
fn paired<'t>(values: &[Node<'t>], names: usize, i: usize) -> Option<Node<'t>> {
    if values.len() == names {
        values.get(i).copied()
    } else {
        values.first().copied().filter(|_| i == 0 && values.len() == 1)
    }
}

/// What a call calls, without type arguments.
fn function(call: Node<'_>) -> Option<Node<'_>> {
    let f = inner(call.child_by_field_name("function")?);
    if f.kind() == "index_expression" {
        return f.child_by_field_name("operand").map(inner);
    }
    Some(f)
}

fn is_address(n: Node<'_>) -> bool {
    n.kind() == "unary_expression" && n.child(0).is_some_and(|o| o.kind() == "&")
}

/// The expression of an element of a literal.
fn element(n: Node<'_>) -> Node<'_> {
    if n.kind() != "literal_element" {
        return inner(n);
    }
    let mut c = n.walk();
    let first = n.named_children(&mut c).find(|x| x.kind() != "comment");
    inner(first.unwrap_or(n))
}

/// `(x)`: the expression inside.
fn inner(mut n: Node<'_>) -> Node<'_> {
    for _ in 0..MAX_WRAPPERS {
        if n.kind() != "parenthesized_expression" {
            break;
        }
        let mut c = n.walk();
        let next = n.named_children(&mut c).find(|x| x.kind() != "comment");
        match next {
            Some(x) => n = x,
            None => break,
        }
    }
    n
}

/// `a.b`, or `b` when that is too long for a span.
fn tail(n: Node<'_>) -> Range<usize> {
    match n.child_by_field_name("field") {
        Some(f) if long(n) => f.byte_range(),
        _ => n.byte_range(),
    }
}

#[cfg(test)]
mod tests {
    use super::takes_value;

    #[test]
    fn the_search_for_the_end_of_a_type_is_bounded() {
        let takes = |rest, mut steps| takes_value(rest, &mut steps);
        assert!(!takes("[1 << 3]int)", 8));
        // Out of steps: taken for a value, and the file is read as written.
        assert!(takes("[1 << 3]int)", 7));
        assert!(takes("[1 << 3", 100));
    }
}
