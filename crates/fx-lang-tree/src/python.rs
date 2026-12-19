//! Python syntax to crypto calls, and calls to facts.
//!
//! One walk over the tree with a cursor records the scopes, what every name
//! is bound to, and every call. A name is then looked up by Python's scope
//! rules (reference §4.2): a function sees its own names, those of the
//! functions around it and the module's, never a class body's. Every node
//! and every step of a lookup spends `max_nodes`.

use crate::facts::{Call, Found, alg, known, long, offset, param, push, push_tls, text_param};
use crate::jca;
use crate::pyapi::{self, Arg, HashOf, Plain, What};
use fx_core::{
    Confidence, ExtractError, FactSink, LimitKind, ParamName, ParamValue, Resolved, Role, Setting, UnresolvedReason,
    Via,
};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use tree_sitter::{Node, Parser};

/// Most names between a use and its value.
const MAX_DEPTH: u32 = 16;
/// Most attributes in `a.b.c`.
const MAX_ATTRIBUTES: usize = 8;
/// The longest dotted path kept.
const MAX_PATH: usize = 256;
/// Most parentheses around one expression, and targets in `a = b = value`.
const MAX_WRAPPERS: u32 = 16;
/// Most modules of ours in `import *`: more than there are.
const MAX_STARS: usize = 64;
/// Most bindings of one name that are compared.
const MAX_BOUND: usize = 4;

/// Reads `bytes` as Python and pushes its facts.
pub(crate) fn extract(bytes: &[u8], sink: &mut FactSink<'_>, max_nodes: u64) -> Result<(), ExtractError> {
    let src = std::str::from_utf8(bytes).map_err(|e| ExtractError::Malformed {
        at: offset(e.valid_up_to()),
    })?;
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_python::LANGUAGE.into())
        .expect("the pinned grammar and runtime share an ABI");
    let tree = parser
        .parse(src, None)
        .expect("a parse without a timeout or a cancel flag always returns a tree");
    let mut file = File::new(bytes, max_nodes);
    let complete = file.walk(tree.root_node());
    // All calls first: one may take another as its argument, and then the
    // other is not a use of its own.
    let sites: Vec<_> = file
        .calls
        .iter()
        .filter_map(|&(n, scope)| Some((n.id(), file.site(n, scope)?)))
        .collect();
    for (id, (call, found)) in sites {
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
    if !complete || file.fuel.get() == 0 {
        return Err(ExtractError::LimitExceeded(LimitKind::Nodes));
    }
    match file.error_at {
        Some(at) => Err(ExtractError::Malformed { at: offset(at) }),
        None => Ok(()),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Frame {
    /// The module, a function or a lambda.
    Function,
    /// Only code directly in the body sees its names.
    Class,
    /// `[x for x in y]`: its targets are its own; `:=` binds outside.
    Comprehension,
}

#[derive(Debug)]
struct Scope {
    parent: Option<usize>,
    frame: Frame,
}

/// One way a name gets its meaning.
#[derive(Debug)]
enum Bound<'t> {
    /// An import: the full dotted path, and where it is written.
    Import(String, Range<usize>),
    /// `name = expression`, and the scope of the expression.
    Value(Node<'t>, usize),
    /// A parameter, a loop variable, a function: not known here.
    Opaque,
}

#[derive(Debug, Default)]
struct Name<'t> {
    bound: Vec<Bound<'t>>,
    more: bool,
}

/// What a name means where it is used; `bool`: for sure.
#[derive(Debug)]
enum Meaning<'a, 't> {
    Import(&'a str, &'a Range<usize>, bool),
    Value(Node<'t>, usize, bool),
    Opaque,
    /// Nothing in the file binds it.
    Missing,
}

/// A dotted path, as imports give it.
#[derive(Clone, Debug)]
struct Path {
    text: String,
    sure: bool,
    /// Reached through a variable.
    constant: bool,
    import: Option<Range<usize>>,
}

impl Path {
    fn via(&self) -> Via {
        if self.constant { Via::Constant } else { Via::Import }
    }
}

/// An argument of a call.
#[derive(Debug)]
enum Given<'t> {
    Here(Node<'t>),
    Absent,
    /// `*args` or `**kwargs` may hold it.
    Hidden,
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

#[derive(Debug)]
enum Value {
    Str(Read<String>),
    Int(Read<u64>),
    Nothing,
    Unknown(UnresolvedReason),
}

/// A hash an argument names. `id` is `None` outside the registry.
#[derive(Debug)]
struct Digest {
    id: Option<&'static str>,
    name: Read<String>,
}

/// `context.minimum_version = …`, or such a keyword argument.
#[derive(Debug)]
struct VersionLimit<'t> {
    setting: Setting,
    symbol: String,
    value: Node<'t>,
    scope: usize,
}

struct File<'t> {
    src: &'t [u8],
    fuel: Cell<u64>,
    /// What the walk leaves for the lookups after it.
    reserve: u64,
    scopes: Vec<Scope>,
    names: BTreeMap<(usize, &'t str), Name<'t>>,
    /// `global x` and `nonlocal x`, by the scope that says so.
    globals: BTreeSet<(usize, &'t str)>,
    nonlocals: BTreeSet<(usize, &'t str)>,
    /// Modules of ours in `from m import *`, each once.
    stars: BTreeMap<String, Range<usize>>,
    /// Any `from m import *`: it may bind any name of the module.
    starred: bool,
    /// The scope a node starts (a body), or declares into (parameters).
    starts: BTreeMap<usize, usize>,
    declares: BTreeMap<usize, usize>,
    /// Names `from hashlib import sha256` and the like bind.
    passed: BTreeSet<&'t str>,
    calls: Vec<(Node<'t>, usize)>,
    references: Vec<(Node<'t>, usize)>,
    limits: Vec<VersionLimit<'t>>,
    /// Nodes read as part of a call around them, or through a variable.
    part: RefCell<BTreeSet<usize>>,
    /// Arguments that set the protocol of a TLS context, for sure.
    set: RefCell<BTreeSet<usize>>,
    error_at: Option<usize>,
    partial: bool,
}

impl<'t> File<'t> {
    fn new(src: &'t [u8], max_nodes: u64) -> Self {
        Self {
            src,
            fuel: Cell::new(max_nodes),
            reserve: max_nodes / 4,
            scopes: vec![Scope {
                parent: None,
                frame: Frame::Function,
            }],
            names: BTreeMap::new(),
            globals: BTreeSet::new(),
            nonlocals: BTreeSet::new(),
            stars: BTreeMap::new(),
            starred: false,
            starts: BTreeMap::new(),
            declares: BTreeMap::new(),
            passed: BTreeSet::new(),
            calls: Vec::new(),
            references: Vec::new(),
            limits: Vec::new(),
            part: RefCell::new(BTreeSet::new()),
            set: RefCell::new(BTreeSet::new()),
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
        // Each ancestor, and the scope its children are in.
        let mut above: Vec<(Node<'t>, usize)> = Vec::new();
        let complete = loop {
            if !self.spend() || self.fuel.get() < self.reserve {
                break false;
            }
            let node = cursor.node();
            let (parent, scope) = above.last().map_or((None, 0), |(n, s)| (Some(*n), *s));
            let inside = self.enter(node, parent, scope);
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

    /// Records what `node` binds or does; returns the scope of its children.
    fn enter(&mut self, node: Node<'t>, parent: Option<Node<'t>>, scope: usize) -> usize {
        if (node.is_error() || node.is_missing()) && self.error_at.is_none() {
            self.error_at = Some(node.start_byte());
        }
        let scope = self.starts.get(&node.id()).copied().unwrap_or(scope);
        match node.kind() {
            "function_definition" | "lambda" => self.function(node, scope),
            "class_definition" => {
                self.opaque(node.child_by_field_name("name"), scope);
                if let Some(body) = node.child_by_field_name("body") {
                    let inside = self.open(scope, Frame::Class);
                    self.starts.insert(body.id(), inside);
                }
            }
            "list_comprehension" | "set_comprehension" | "dictionary_comprehension" | "generator_expression" => {
                // The first iterable is evaluated outside (Python 3's 6.2.4).
                let mut c = node.walk();
                let first = node.named_children(&mut c).find(|n| n.kind() == "for_in_clause");
                if let Some(iterable) = first.and_then(|f| f.child_by_field_name("right")) {
                    self.starts.insert(iterable.id(), scope);
                }
                return self.open(scope, Frame::Comprehension);
            }
            "parameters" | "lambda_parameters" => {
                if let Some(inside) = self.declares.get(&node.id()).copied() {
                    let mut c = node.walk();
                    for p in node.named_children(&mut c) {
                        self.parameter(p, inside);
                    }
                }
            }
            "assignment" => self.assignment(node, scope),
            "augmented_assignment" | "for_statement" | "for_in_clause" => {
                if let Some(left) = node.child_by_field_name("left") {
                    self.targets(left, scope);
                }
            }
            "named_expression" => self.walrus(node, scope),
            "as_pattern_target" => self.targets(node, scope),
            "except_clause" => {
                if let Some(alias) = node.child_by_field_name("alias") {
                    self.targets(alias, scope);
                }
            }
            "as_pattern" if parent.is_some_and(|p| p.kind() == "case_pattern") => {
                let mut c = node.walk();
                let last = node.named_children(&mut c).last();
                self.opaque(last.filter(|n| n.kind() == "identifier"), scope);
            }
            "case_pattern" => {
                // `case x:` binds x; `case a.b:` compares.
                let name = node
                    .named_child(0)
                    .filter(|n| n.kind() == "dotted_name" && n.named_child_count() == 1);
                self.opaque(name, scope);
            }
            // `case Box(v=x):` binds x, not v.
            "keyword_pattern" => {
                let mut c = node.walk();
                let value = node.named_children(&mut c).nth(1);
                let name = value.filter(|n| n.kind() == "dotted_name" && n.named_child_count() == 1);
                self.opaque(name, scope);
            }
            "splat_pattern" => self.opaque(node.named_child(0), scope),
            "global_statement" | "nonlocal_statement" => {
                let mut c = node.walk();
                for n in node.named_children(&mut c) {
                    let name = (scope, self.text(n));
                    if node.kind() == "global_statement" {
                        self.globals.insert(name);
                    } else {
                        self.nonlocals.insert(name);
                    }
                }
            }
            "import_statement" => self.import(node, scope),
            "import_from_statement" => self.import_from(node, scope),
            "call" => self.calls.push((node, scope)),
            "keyword_argument" => {
                if let (Some(name), Some(value)) = (node.child_by_field_name("name"), node.child_by_field_name("value"))
                {
                    self.limit(self.text(name), "", value, scope);
                }
            }
            "attribute" => {
                let name = node.child_by_field_name("attribute").map_or("", |a| self.text(a));
                if let Some(p) = parent
                    && is_passed(name)
                    && is_use(node, p)
                {
                    self.references.push((node, scope));
                }
            }
            "identifier" => {
                if let Some(p) = parent
                    && self.passed.contains(self.text(node))
                    && is_use(node, p)
                {
                    self.references.push((node, scope));
                }
            }
            _ => {}
        }
        scope
    }

    fn open(&mut self, parent: usize, frame: Frame) -> usize {
        self.scopes.push(Scope {
            parent: Some(parent),
            frame,
        });
        self.scopes.len() - 1
    }

    fn bind(&mut self, name: &'t str, scope: usize, to: Bound<'t>) {
        let n = self.names.entry((scope, name)).or_default();
        if n.bound.len() < MAX_BOUND {
            n.bound.push(to);
        } else {
            n.more = true;
        }
    }

    fn opaque(&mut self, name: Option<Node<'t>>, scope: usize) {
        if let Some(n) = name {
            self.bind(self.text(n), scope, Bound::Opaque);
        }
    }

    /// Defaults, decorators and annotations belong to the scope around the
    /// function; only its parameters and its body are its own.
    fn function(&mut self, node: Node<'t>, scope: usize) {
        self.opaque(node.child_by_field_name("name"), scope);
        let inside = self.open(scope, Frame::Function);
        if let Some(p) = node.child_by_field_name("parameters") {
            self.declares.insert(p.id(), inside);
        }
        if let Some(b) = node.child_by_field_name("body") {
            self.starts.insert(b.id(), inside);
        }
    }

    fn parameter(&mut self, p: Node<'t>, inside: usize) {
        match p.kind() {
            "identifier" => self.opaque(Some(p), inside),
            "default_parameter" | "typed_default_parameter" => {
                if let Some(name) = p.child_by_field_name("name") {
                    self.targets(name, inside);
                }
            }
            "typed_parameter" | "list_splat_pattern" | "dictionary_splat_pattern" => {
                // `*args: int` nests a splat in the typed parameter.
                let mut n = p.named_child(0);
                while let Some(x) = n.filter(|x| x.kind().ends_with("_splat_pattern")) {
                    n = x.named_child(0);
                }
                self.opaque(n.filter(|x| x.kind() == "identifier"), inside);
            }
            // Python 2's `def f((a, b)):`.
            "tuple_pattern" => self.targets(p, inside),
            _ => {}
        }
    }

    /// Every name in an assignment target. `a.b` and `a[b]` bind none.
    fn targets(&mut self, n: Node<'t>, scope: usize) {
        let mut todo = vec![n];
        while let Some(n) = todo.pop() {
            if !self.spend() {
                return;
            }
            match n.kind() {
                "identifier" => self.opaque(Some(n), scope),
                "pattern_list"
                | "tuple_pattern"
                | "list_pattern"
                | "list_splat_pattern"
                | "expression_list"
                | "tuple"
                | "list"
                | "list_splat"
                | "parenthesized_expression"
                | "as_pattern_target" => {
                    let mut c = n.walk();
                    todo.extend(n.named_children(&mut c));
                }
                _ => {}
            }
        }
    }

    fn assignment(&mut self, node: Node<'t>, scope: usize) {
        // `x: int` alone gives no value.
        let (Some(left), Some(mut right)) = (node.child_by_field_name("left"), node.child_by_field_name("right"))
        else {
            return;
        };
        for _ in 0..MAX_WRAPPERS {
            match right
                .child_by_field_name("right")
                .filter(|_| right.kind() == "assignment")
            {
                Some(r) => right = r,
                None => break,
            }
        }
        match left.kind() {
            "identifier" if right.kind() != "assignment" => {
                self.bind(self.text(left), scope, Bound::Value(right, scope));
            }
            "attribute" => {
                if let Some(name) = left.child_by_field_name("attribute") {
                    self.limit(self.text(name), "SSLContext.", right, scope);
                }
            }
            _ => self.targets(left, scope),
        }
    }

    fn walrus(&mut self, node: Node<'t>, scope: usize) {
        let (Some(name), Some(value)) = (node.child_by_field_name("name"), node.child_by_field_name("value")) else {
            return;
        };
        let mut to = scope;
        while self.frame(to) == Frame::Comprehension && self.spend() {
            to = self.scopes.get(to).and_then(|s| s.parent).unwrap_or(0);
        }
        self.bind(self.text(name), to, Bound::Value(value, scope));
    }

    /// A name that says a TLS version limit is set.
    fn limit(&mut self, name: &str, on: &str, value: Node<'t>, scope: usize) {
        let setting = if name.ends_with("minimum_version") {
            Setting::MinVersion
        } else if name.ends_with("maximum_version") {
            Setting::MaxVersion
        } else {
            return;
        };
        if name.is_ascii() && name.len() <= MAX_PATH / 4 {
            self.limits.push(VersionLimit {
                setting,
                symbol: format!("{on}{name}"),
                value,
                scope,
            });
        }
    }

    fn import(&mut self, node: Node<'t>, scope: usize) {
        let mut c = node.walk();
        for n in node.children_by_field_name("name", &mut c) {
            let (path, alias) = imported(n);
            let Some(full) = path.and_then(|p| self.dotted(p)) else {
                continue;
            };
            let at = n.byte_range();
            match (alias, path.and_then(|p| p.named_child(0))) {
                (Some(a), _) => self.bind(self.text(a), scope, Bound::Import(full, at)),
                // `import a.b` binds `a`.
                (None, Some(top)) => {
                    let first = full.split('.').next().unwrap_or("").to_owned();
                    self.bind(self.text(top), scope, Bound::Import(first, at));
                }
                (None, None) => {}
            }
        }
    }

    fn import_from(&mut self, node: Node<'t>, scope: usize) {
        let Some(module) = node.child_by_field_name("module_name").and_then(|m| self.dotted(m)) else {
            return;
        };
        let mut c = node.walk();
        if let Some(star) = node.named_children(&mut c).find(|n| n.kind() == "wildcard_import") {
            self.starred = true;
            if pyapi::ours(&module) && self.stars.len() < MAX_STARS {
                self.stars.entry(module).or_insert_with(|| star.byte_range());
            }
            return;
        }
        let mut c = node.walk();
        for n in node.children_by_field_name("name", &mut c) {
            if !self.spend() {
                return;
            }
            let (path, alias) = imported(n);
            let (Some(path), Some(name)) = (path, alias.or(path)) else {
                continue;
            };
            let name = self.text(name);
            let full = format!("{module}.{}", self.text(path));
            if full.len() > MAX_PATH {
                self.bind(name, scope, Bound::Opaque);
                continue;
            }
            if pyapi::constructor(&full).is_some() || pyapi::protocol(&full).is_some() {
                self.passed.insert(name);
            }
            self.bind(name, scope, Bound::Import(full, n.byte_range()));
        }
    }

    /// `a.b.c` without spaces; PyCryptodome's two names are one.
    fn dotted(&self, n: Node<'_>) -> Option<String> {
        let t = self.text(n);
        if t.len() > MAX_PATH {
            return None;
        }
        let t: String = t.chars().filter(|c| !c.is_whitespace() && *c != '\\').collect();
        Some(match t.strip_prefix("Cryptodome") {
            Some(rest) if rest.is_empty() || rest.starts_with('.') => format!("Crypto{rest}"),
            _ => t,
        })
    }

    /// Gives what `global` and `nonlocal` names are bound to, to the scope
    /// they name.
    fn settle(&mut self) {
        let moves: Vec<_> = self
            .globals
            .iter()
            .map(|k| (*k, true))
            .chain(self.nonlocals.iter().map(|k| (*k, false)))
            .collect();
        for ((scope, name), global) in moves {
            if scope == 0 {
                continue;
            }
            let Some(from) = self.names.remove(&(scope, name)) else {
                continue;
            };
            let mut to = if global {
                Some(0)
            } else {
                self.scopes.get(scope).and_then(|s| s.parent)
            };
            while let Some(i) = to.filter(|_| !global) {
                if !self.spend() || (self.frame(i) != Frame::Class && self.names.contains_key(&(i, name))) {
                    break;
                }
                to = self.scopes.get(i).and_then(|s| s.parent);
            }
            if let Some(i) = to {
                let n = self.names.entry((i, name)).or_default();
                n.more |= from.more || n.bound.len() + from.bound.len() > MAX_BOUND;
                n.bound.extend(from.bound);
                n.bound.truncate(MAX_BOUND);
            }
        }
    }

    fn frame(&self, scope: usize) -> Frame {
        self.scopes.get(scope).map_or(Frame::Function, |s| s.frame)
    }

    /// What `name` means in `scope`.
    fn meaning(&self, name: &'t str, scope: usize) -> Meaning<'_, 't> {
        let mut at = Some(scope);
        let mut here = true;
        while let Some(mut i) = at {
            if !self.spend() {
                return Meaning::Opaque;
            }
            // A class body's names, and its `global`s, are not its methods'.
            let seen = here || self.frame(i) != Frame::Class;
            if seen && self.globals.contains(&(i, name)) {
                i = 0;
            }
            if seen && let Some(n) = self.names.get(&(i, name)) {
                // `from x import *` may bind any name of the module again.
                return Self::told(n, i != 0 || !self.starred);
            }
            here = false;
            at = self.scopes.get(i).and_then(|s| s.parent);
        }
        Meaning::Missing
    }

    fn told<'a>(n: &'a Name<'t>, sure: bool) -> Meaning<'a, 't> {
        let imports: Vec<_> = n
            .bound
            .iter()
            .filter_map(|b| match b {
                Bound::Import(path, at) => Some((path, at)),
                Bound::Value(..) | Bound::Opaque => None,
            })
            .collect();
        // `try: import a except ImportError: a = None`, or another's `a`.
        if let Some((path, at)) = imports.iter().find(|(p, _)| pyapi::ours(p)).or_else(|| imports.first()) {
            let one = !n.more && imports.len() == n.bound.len() && imports.iter().all(|(p, _)| p == path);
            return Meaning::Import(path, at, sure && one);
        }
        match n.bound.as_slice() {
            [Bound::Value(v, s)] if !n.more => Meaning::Value(*v, *s, sure),
            _ => Meaning::Opaque,
        }
    }

    /// The dotted path an expression is, through imports and variables.
    fn path(&self, n: Node<'t>, scope: usize, depth: u32) -> Option<Path> {
        let mut attributes = Vec::new();
        let mut base = inner(n);
        while base.kind() == "attribute" {
            if attributes.len() == MAX_ATTRIBUTES {
                return None;
            }
            attributes.push(self.text(base.child_by_field_name("attribute")?));
            base = inner(base.child_by_field_name("object")?);
        }
        if base.kind() != "identifier" || depth == 0 {
            return None;
        }
        let name = self.text(base);
        let mut p = match self.meaning(name, scope) {
            Meaning::Import(path, at, sure) => Path {
                text: path.to_owned(),
                sure,
                constant: false,
                import: Some(at.clone()),
            },
            Meaning::Value(v, s, sure) => {
                let mut p = self.path(v, s, depth - 1)?;
                p.sure &= sure;
                p.constant = true;
                self.part.borrow_mut().insert(inner(v).id());
                p
            }
            Meaning::Missing => {
                let (module, at) = self.stars.iter().find(|(m, _)| {
                    self.spend() && m.len() + name.len() < MAX_PATH && known_name(&format!("{m}.{name}"))
                })?;
                Path {
                    text: format!("{module}.{name}"),
                    sure: false,
                    constant: false,
                    import: Some(at.clone()),
                }
            }
            Meaning::Opaque => return None,
        };
        for a in attributes.iter().rev() {
            if p.text.len() + a.len() >= MAX_PATH {
                return None;
            }
            p.text.push('.');
            p.text.push_str(a);
        }
        Some(p)
    }

    /// Follows variables to the expression they hold: where it is, whether
    /// that is sure, and whether there was a variable.
    fn follow(&self, n: Node<'t>, scope: usize) -> Result<(Node<'t>, usize, bool, bool), UnresolvedReason> {
        let (mut n, mut scope, mut sure, mut constant) = (inner(n), scope, true, false);
        for _ in 0..MAX_DEPTH {
            if n.kind() != "identifier" {
                return Ok((n, scope, sure, constant));
            }
            match self.meaning(self.text(n), scope) {
                Meaning::Value(v, s, certain) => {
                    (n, scope, sure, constant) = (inner(v), s, sure && certain, true);
                }
                Meaning::Import(..) => return Err(UnresolvedReason::UnresolvedImport),
                // The module it is taken from may bind it.
                Meaning::Missing if self.starred => return Err(UnresolvedReason::UnresolvedImport),
                Meaning::Opaque | Meaning::Missing => return Err(UnresolvedReason::DynamicValue),
            }
        }
        Err(UnresolvedReason::LimitExceeded)
    }

    /// Reads a string, an integer or `None`.
    fn value(&self, n: Node<'t>, scope: usize) -> Value {
        let (n, scope, sure, constant) = match self.follow(n, scope) {
            Ok(x) => x,
            Err(why) => return Value::Unknown(why),
        };
        if long(n) {
            return Value::Unknown(UnresolvedReason::LimitExceeded);
        }
        let via = if constant { Via::Constant } else { Via::Literal };
        let unsupported = Value::Unknown(UnresolvedReason::UnsupportedSyntax);
        let from = n.byte_range();
        match n.kind() {
            // `f"sha{bits}"`: computed when it runs.
            "string" if self.is_formatted(n) => Value::Unknown(UnresolvedReason::DynamicValue),
            "string" => self.string(n).map_or(unsupported, |s| {
                Value::Str(Read {
                    value: s.to_owned(),
                    via,
                    sure,
                    from,
                })
            }),
            "integer" => {
                let digits = self.text(n).replace('_', "").to_ascii_lowercase();
                let parsed = match digits.strip_prefix("0x") {
                    Some(hex) => u64::from_str_radix(hex, 16),
                    None => digits.parse(),
                };
                parsed.map_or(unsupported, |value| Value::Int(Read { value, via, sure, from }))
            }
            "none" => Value::Nothing,
            // `const.ALGORITHM`, or `self.algorithm`.
            "attribute" => Value::Unknown(match self.path(n, scope, MAX_DEPTH) {
                Some(_) => UnresolvedReason::UnresolvedImport,
                None => UnresolvedReason::DynamicValue,
            }),
            "concatenated_string" => unsupported,
            _ => Value::Unknown(UnresolvedReason::DynamicValue),
        }
    }

    fn is_formatted(&self, n: Node<'t>) -> bool {
        n.child(0).is_some_and(|open| {
            let prefix = self.text(open).to_ascii_lowercase();
            prefix.contains(['f', 't'])
        })
    }

    /// A plain string: no bytes, no substitutions, no escapes.
    fn string(&self, n: Node<'t>) -> Option<&'t str> {
        let mut c = n.walk();
        let parts: Vec<_> = n.children(&mut c).collect();
        let (open, close) = (parts.first()?, parts.last()?);
        if close.kind() != "string_end" || self.text(*open).to_ascii_lowercase().contains(['b']) {
            return None;
        }
        let text = std::str::from_utf8(self.src.get(open.end_byte()..close.start_byte())?).ok()?;
        (!text.contains(['\\', '\n'])).then_some(text)
    }

    /// The argument `a` of `call`.
    fn given(&self, call: Node<'t>, a: Arg) -> Given<'t> {
        let Some(list) = call
            .child_by_field_name("arguments")
            .filter(|l| l.kind() == "argument_list")
        else {
            return Given::Hidden;
        };
        let (mut place, mut hidden) = (0, false);
        let mut c = list.walk();
        for n in list.named_children(&mut c) {
            if !self.spend() {
                return Given::Hidden;
            }
            match n.kind() {
                "comment" => {}
                "keyword_argument" => {
                    if n.child_by_field_name("name").is_some_and(|x| self.text(x) == a.keyword) {
                        return n.child_by_field_name("value").map_or(Given::Hidden, Given::Here);
                    }
                }
                "list_splat" | "dictionary_splat" => hidden = true,
                _ => {
                    if !hidden && a.place == Some(place) {
                        return Given::Here(n);
                    }
                    place += 1;
                }
            }
        }
        if hidden { Given::Hidden } else { Given::Absent }
    }

    /// A hash, by name, as a constructor, or as an object.
    fn digest(&self, n: Node<'t>, scope: usize) -> Result<Digest, UnresolvedReason> {
        let n = inner(n);
        if let Some(p) = self.path(n, scope, MAX_DEPTH)
            && let Some(id) = pyapi::hash_object(&p.text)
        {
            self.part.borrow_mut().insert(n.id());
            return Ok(Digest {
                id,
                name: Read {
                    value: pyapi::spelled(&p.text).to_owned(),
                    via: p.via(),
                    sure: p.sure,
                    from: tail(n),
                },
            });
        }
        let (held, s, sure, constant) = self.follow(n, scope)?;
        if held.kind() != "call" {
            return match self.value(n, scope) {
                Value::Str(name) => Ok(Digest {
                    id: pyapi::digest(&name.value),
                    name,
                }),
                Value::Unknown(why) => Err(why),
                Value::Int(_) | Value::Nothing => Err(UnresolvedReason::UnsupportedSyntax),
            };
        }
        let dynamic = UnresolvedReason::DynamicValue;
        let f = held.child_by_field_name("function").ok_or(dynamic)?;
        let p = self.path(f, s, MAX_DEPTH).ok_or(dynamic)?;
        match pyapi::api(&p.text) {
            Some((_, What::Plain(x))) if x.role == Some(Role::Hash) => {
                // A hash kept in a variable may have other uses.
                if !constant {
                    self.part.borrow_mut().insert(held.id());
                }
                Ok(Digest {
                    id: x.id,
                    name: Read {
                        value: pyapi::spelled(&p.text).to_owned(),
                        via: if constant { Via::Constant } else { p.via() },
                        sure: sure && p.sure,
                        from: tail(f),
                    },
                })
            }
            _ => Err(dynamic),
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

    /// The facts of one call, when it is on an API of ours.
    fn site(&self, node: Node<'t>, scope: usize) -> Option<(Call, Vec<Found>)> {
        let f = inner(node.child_by_field_name("function")?);
        let (path, provider, what) = self
            .called(f, scope)
            .or_else(|| self.by_attribute_name(node, f, scope))?;
        let call = Call {
            language: "python",
            import: path.import.clone(),
            at: tail(f),
            provider,
            confidence: self.rate(path.sure),
            symbol: path.text.clone(),
        };
        let found = match what {
            What::Plain(p) => vec![self.plain(&p, node, scope, &path, &call)],
            What::HashNamed(a) => vec![self.named_hash(a, node, scope, &call)],
            What::Cipher => vec![self.cipher(node, scope, &call)],
            What::Block(id) => vec![self.block(id, node, scope, &path, &call)],
            What::AesKey(mode) => vec![self.aes_key(mode, node, scope, &path, &call)],
            What::EcKey(a) => self.ec_key(a, node, scope, &path, &call),
            What::Dss => ["ecdsa", "dsa"]
                .into_iter()
                .map(|id| {
                    let mut x = start(Some(id), Some(Role::DigitalSignature), &path, &call);
                    x.algorithm.confidence = Confidence::Candidate;
                    x.confidence = Confidence::Candidate;
                    x
                })
                .collect(),
            What::Fernet => {
                let mut aes = start(Some("aes-128"), Some(Role::SymmetricEncryption), &path, &call);
                text_param(&mut aes.params, "mode", "cbc", path.via(), call.confidence);
                let mut mac = start(Some("hmac"), Some(Role::Mac), &path, &call);
                text_param(&mut mac.params, "hash", "sha-256", path.via(), call.confidence);
                vec![aes, mac]
            }
            What::Hpke => pyapi::HPKE
                .into_iter()
                .map(|(a, role)| self.hpke_part(a, role, node, scope, &call))
                .collect(),
            What::TlsVersion(a) => {
                if path.sure
                    && let Given::Here(n) = self.given(node, a)
                {
                    self.set.borrow_mut().insert(inner(n).id());
                }
                return None;
            }
            What::Mgf(a) => {
                if let Given::Here(n) = self.given(node, a) {
                    // Its hash belongs to the padding: `digest` marks it so.
                    drop(self.digest(n, scope));
                }
                return None;
            }
        };
        Some((call, found))
    }

    fn called(&self, f: Node<'t>, scope: usize) -> Option<(Path, &'static str, What)> {
        let path = self.path(f, scope, MAX_DEPTH)?;
        let (provider, what) = pyapi::api(&path.text)?;
        Some((path, provider, what))
    }

    /// `getattr(hashlib, name)`: a hash by name.
    fn by_attribute_name(&self, call: Node<'t>, f: Node<'t>, scope: usize) -> Option<(Path, &'static str, What)> {
        if f.kind() != "identifier"
            || self.text(f) != "getattr"
            || !matches!(self.meaning("getattr", scope), Meaning::Missing)
        {
            return None;
        }
        let place = |place| Arg {
            place: Some(place),
            keyword: "",
        };
        let Given::Here(module) = self.given(call, place(0)) else {
            return None;
        };
        let path = self.path(module, scope, MAX_DEPTH).filter(|p| p.text == "hashlib")?;
        Some((path, pyapi::STDLIB, What::HashNamed(place(1))))
    }

    fn plain(&self, p: &Plain, node: Node<'t>, scope: usize, path: &Path, call: &Call) -> Found {
        let keyword = |keyword: &'static str| self.given(node, Arg { place: None, keyword });
        let (mut id, mut role) = (p.id, p.role);
        // BLAKE2 with a key is a MAC (RFC 7693).
        if matches!(id, Some("blake2b" | "blake2s")) && matches!(keyword("key"), Given::Here(_)) {
            role = Some(Role::Mac);
        }
        // `SHA512.new(truncate="256")` is SHA-512/256.
        if path.text == "Crypto.Hash.SHA512.new" && !matches!(keyword("truncate"), Given::Absent) {
            id = None;
        }
        let mut x = start(id, role, path, call);
        for (key, value) in [("mode", p.mode), ("padding", p.padding)] {
            if let Some(v) = value {
                text_param(&mut x.params, key, v, path.via(), call.confidence);
            }
        }
        // PyCryptodome's `PBKDF2(…, prf=f)`: the function decides, not a hash.
        let prf = Arg {
            place: Some(4),
            keyword: "prf",
        };
        let has_prf = path.text == "Crypto.Protocol.KDF.PBKDF2"
            && match self.given(node, prf) {
                Given::Here(n) => !self.is_none(n, scope),
                Given::Absent => false,
                Given::Hidden => true,
            };
        if let HashOf::Given(a, default) = p.hash {
            let hash = match self.hash_argument(a, node, scope) {
                Ok(None) if has_prf => Err(UnresolvedReason::DynamicValue),
                other => other,
            };
            match hash {
                Ok(Some(d)) => match d.id {
                    Some(h) => {
                        let confidence = self.within(call, d.name.sure);
                        text_param(&mut x.params, "hash", h, d.name.via, confidence);
                    }
                    None => unknown(&mut x.params, "hash", UnresolvedReason::UnsupportedSyntax),
                },
                Ok(None) => match default {
                    Some(h) => text_param(&mut x.params, "hash", h, Via::LibraryDefault, Confidence::Inferred),
                    // Required now; older versions had defaults of their own.
                    None => unknown(&mut x.params, "hash", UnresolvedReason::Ambiguous),
                },
                Err(why) => unknown(&mut x.params, "hash", why),
            }
        }
        if let Some(a) = p.bits {
            self.key_bits(&mut x, self.bits(a, node, scope), call);
        }
        x
    }

    fn key_bits(&self, x: &mut Found, bits: Result<Read<u64>, UnresolvedReason>, call: &Call) {
        match bits {
            Ok(b) => {
                let value = known(ParamValue::Int(b.value), b.via, self.within(call, b.sure));
                x.params.insert(param("key-bits"), value);
                x.size = Some(b.from);
            }
            Err(why) => unknown(&mut x.params, "key-bits", why),
        }
    }

    /// `None`, as itself or through variables.
    fn is_none(&self, n: Node<'t>, scope: usize) -> bool {
        self.follow(n, scope).is_ok_and(|(n, ..)| n.kind() == "none")
    }

    /// `Ok(None)`: not given, or `None`.
    fn hash_argument(&self, a: Arg, node: Node<'t>, scope: usize) -> Result<Option<Digest>, UnresolvedReason> {
        match self.given(node, a) {
            Given::Here(n) if self.is_none(n, scope) => Ok(None),
            Given::Here(n) => self.digest(n, scope).map(Some),
            Given::Absent => Ok(None),
            Given::Hidden => Err(UnresolvedReason::DynamicValue),
        }
    }

    fn bits(&self, a: Arg, node: Node<'t>, scope: usize) -> Result<Read<u64>, UnresolvedReason> {
        match self.given(node, a) {
            Given::Here(n) => match self.value(n, scope) {
                Value::Int(bits) => Ok(bits),
                Value::Unknown(why) => Err(why),
                Value::Str(_) | Value::Nothing => Err(UnresolvedReason::UnsupportedSyntax),
            },
            Given::Absent => Err(UnresolvedReason::UnsupportedSyntax),
            Given::Hidden => Err(UnresolvedReason::DynamicValue),
        }
    }

    /// `hashlib.new(name)` and `hashlib.file_digest(file, digest)`.
    fn named_hash(&self, a: Arg, node: Node<'t>, scope: usize, call: &Call) -> Found {
        let role = known(Role::Hash, Via::Import, call.confidence);
        let at = match self.given(node, a) {
            Given::Here(n) if !long(n) => n.byte_range(),
            Given::Here(_) | Given::Absent | Given::Hidden => call.at.clone(),
        };
        let digest = match self.hash_argument(a, node, scope) {
            Ok(Some(d)) => d,
            Ok(None) => return unresolved(UnresolvedReason::UnsupportedSyntax, role, at),
            Err(why) => return unresolved(why, role, at),
        };
        let confidence = self.within(call, digest.name.sure);
        let mut x = unresolved(UnresolvedReason::UnsupportedSyntax, role, at);
        if let Some(id) = digest.id {
            x.algorithm = known(alg(id), digest.name.via, confidence);
            x.confidence = confidence;
        }
        let name = digest.name;
        text_param(&mut x.params, "name", &name.value, name.via, confidence);
        x.value = Some(name.from);
        x
    }

    /// The call an argument is, through variables: the call, what it calls,
    /// and the path of that.
    fn object(&self, n: Node<'t>, scope: usize) -> Result<(Node<'t>, Node<'t>, Path), UnresolvedReason> {
        let (held, s, sure, constant) = self.follow(n, scope)?;
        // `ec.SECP256R1` without its brackets was taken too.
        let f = match held.kind() {
            "call" => held
                .child_by_field_name("function")
                .ok_or(UnresolvedReason::DynamicValue)?,
            _ => held,
        };
        let mut p = self.path(f, s, MAX_DEPTH).ok_or(UnresolvedReason::DynamicValue)?;
        p.sure &= sure;
        p.constant |= constant;
        Ok((held, f, p))
    }

    /// pyca's `Cipher(algorithms.AES(key), modes.CBC(iv))`.
    fn cipher(&self, node: Node<'t>, scope: usize, call: &Call) -> Found {
        let argument = |place, keyword: &'static str| {
            let place = Some(place);
            self.given(node, Arg { place, keyword })
        };
        let role = known(Role::SymmetricEncryption, Via::Import, call.confidence);
        let algorithm = match argument(0, "algorithm") {
            Given::Here(n) => self.object(n, scope),
            Given::Absent | Given::Hidden => Err(UnresolvedReason::DynamicValue),
        };
        let mut x = match algorithm {
            Ok((held, f, p)) => match pyapi::api(&p.text) {
                Some((_, What::Plain(a))) if a.role == Some(Role::SymmetricEncryption) => {
                    // An algorithm object has no use but this one.
                    self.part.borrow_mut().insert(held.id());
                    let confidence = self.within(call, p.sure);
                    // Built before the call: the use is the call.
                    let at = if p.constant { call.at.clone() } else { tail(f) };
                    let mut x = unresolved(UnresolvedReason::UnsupportedSyntax, role, at);
                    x.value = Some(tail(f));
                    if let Some(id) = a.id {
                        x.algorithm = known(alg(id), p.via(), confidence);
                        x.confidence = confidence;
                    }
                    text_param(&mut x.params, "name", pyapi::spelled(&p.text), p.via(), confidence);
                    x
                }
                _ => unresolved(UnresolvedReason::DynamicValue, role, call.at.clone()),
            },
            Err(why) => unresolved(why, role, call.at.clone()),
        };
        match argument(1, "mode") {
            Given::Here(n) if inner(n).kind() == "none" => {}
            Given::Here(n) => match self.object(n, scope) {
                Ok((_, _, p)) => self.mode(&mut x, &p, call),
                Err(why) => unknown(&mut x.params, "mode", why),
            },
            Given::Absent => {}
            Given::Hidden => unknown(&mut x.params, "mode", UnresolvedReason::DynamicValue),
        }
        x
    }

    fn mode(&self, x: &mut Found, p: &Path, call: &Call) {
        match pyapi::mode(&p.text) {
            Some(m) => text_param(&mut x.params, "mode", m, p.via(), self.within(call, p.sure)),
            None => unknown(&mut x.params, "mode", UnresolvedReason::UnresolvedImport),
        }
    }

    /// One argument of `hpke.Suite(KEM.X25519, KDF.HKDF_SHA256, AEAD.AES_128_GCM)`.
    fn hpke_part(&self, a: Arg, role: Role, node: Node<'t>, scope: usize, call: &Call) -> Found {
        let role = known(role, Via::Import, call.confidence);
        let Given::Here(n) = self.given(node, a) else {
            return unresolved(UnresolvedReason::DynamicValue, role, call.at.clone());
        };
        let Some(p) = self.path(n, scope, MAX_DEPTH) else {
            return unresolved(UnresolvedReason::DynamicValue, role, tail(inner(n)));
        };
        let Some(part) = pyapi::hpke(&p.text) else {
            return unresolved(UnresolvedReason::UnresolvedImport, role, tail(inner(n)));
        };
        let confidence = self.within(call, p.sure);
        let mut x = unresolved(UnresolvedReason::UnsupportedSyntax, role, tail(inner(n)));
        if let Some(id) = part.id {
            x.algorithm = known(alg(id), p.via(), confidence);
            x.confidence = confidence;
        }
        text_param(&mut x.params, "name", pyapi::spelled(&p.text), p.via(), confidence);
        if let Some(m) = part.mode {
            text_param(&mut x.params, "mode", m, p.via(), confidence);
        }
        if let HashOf::Given(_, Some(h)) = part.hash {
            text_param(&mut x.params, "hash", h, p.via(), confidence);
        }
        x
    }

    /// PyCryptodome's `AES.new(key, AES.MODE_CBC, iv)`.
    fn block(&self, id: Option<&'static str>, node: Node<'t>, scope: usize, path: &Path, call: &Call) -> Found {
        let mut x = start(id, Some(Role::SymmetricEncryption), path, call);
        let mode = Arg {
            place: Some(1),
            keyword: "mode",
        };
        match self.given(node, mode) {
            Given::Here(n) => match self.path(n, scope, MAX_DEPTH) {
                Some(p) => self.mode(&mut x, &p, call),
                None => unknown(&mut x.params, "mode", UnresolvedReason::DynamicValue),
            },
            // PyCrypto's default; PyCryptodome asks for one.
            Given::Absent => text_param(&mut x.params, "mode", "ecb", Via::LibraryDefault, Confidence::Inferred),
            Given::Hidden => unknown(&mut x.params, "mode", UnresolvedReason::DynamicValue),
        }
        x
    }

    /// `AESGCM.generate_key(bit_length=256)`.
    fn aes_key(&self, mode: &'static str, node: Node<'t>, scope: usize, path: &Path, call: &Call) -> Found {
        let size = Arg {
            place: Some(0),
            keyword: "bit_length",
        };
        let mut x = start(Some("aes"), Some(Role::SymmetricEncryption), path, call);
        text_param(&mut x.params, "mode", mode, path.via(), call.confidence);
        let bits = self.bits(size, node, scope);
        // SIV takes two AES keys in one (RFC 5297).
        let keys = if mode == "siv" { 2 } else { 1 };
        let id = match bits.as_ref().map(|b| (b.value / keys, b.value % keys)) {
            Ok((128, 0)) => "aes-128",
            Ok((192, 0)) => "aes-192",
            Ok((256, 0)) => "aes-256",
            _ => {
                self.key_bits(&mut x, bits, call);
                return x;
            }
        };
        if let Ok(b) = bits {
            x.confidence = self.within(call, b.sure);
            x.algorithm = known(alg(id), b.via, x.confidence);
            x.size = Some(b.from);
        }
        x
    }

    /// A curve by its class or its name, in lower case.
    fn curve(&self, n: Node<'t>, scope: usize) -> Result<Read<String>, UnresolvedReason> {
        if let Ok((_, f, p)) = self.object(n, scope) {
            return match pyapi::curve(&p.text) {
                Some(value) => Ok(Read {
                    value,
                    via: p.via(),
                    sure: p.sure,
                    from: tail(f),
                }),
                None => Err(UnresolvedReason::UnresolvedImport),
            };
        }
        match self.value(n, scope) {
            Value::Str(mut name) => {
                name.value.make_ascii_lowercase();
                // PyCryptodome also takes `p256`.
                if let Some(d) = name.value.strip_prefix('p').filter(|d| d.parse::<u16>().is_ok()) {
                    name.value = format!("p-{d}");
                }
                Ok(name)
            }
            Value::Unknown(why) => Err(why),
            Value::Int(_) | Value::Nothing => Err(UnresolvedReason::UnsupportedSyntax),
        }
    }

    /// An EC key may sign or agree: one candidate each (ADR-0001).
    fn ec_key(&self, a: Arg, node: Node<'t>, scope: usize, path: &Path, call: &Call) -> Vec<Found> {
        let curve = match self.given(node, a) {
            Given::Here(n) => self.curve(n, scope),
            Given::Absent => Err(UnresolvedReason::UnsupportedSyntax),
            Given::Hidden => Err(UnresolvedReason::DynamicValue),
        };
        if let Ok(c) = &curve
            && let Some((id, role)) = pyapi::modern_curve(&c.value)
        {
            let mut x = start(Some(id), Some(role), path, call);
            x.confidence = self.within(call, c.sure);
            x.algorithm = known(alg(id), c.via, x.confidence);
            x.size = Some(c.from.clone());
            return vec![x];
        }
        [("ecdsa", Role::DigitalSignature), ("ecdh", Role::KeyEstablishment)]
            .into_iter()
            .map(|(family, role)| {
                let mut x = start(Some(family), Some(role), path, call);
                let (mut id, mut via) = (family, path.via());
                match &curve {
                    Ok(c) => {
                        x.size = Some(c.from.clone());
                        match jca::curve(&c.value) {
                            Ok(suffix) => (id, via) = (jca::curve_id(family, suffix), c.via),
                            // A curve without an id keeps its name (A-50).
                            Err(other) => text_param(&mut x.params, "curve", &other, c.via, Confidence::Inferred),
                        }
                    }
                    Err(why) => unknown(&mut x.params, "curve", *why),
                }
                x.algorithm = known(alg(id), via, Confidence::Candidate);
                x.role = known(role, path.via(), Confidence::Candidate);
                x.confidence = Confidence::Candidate;
                x
            })
            .collect()
    }

    /// `hashlib.sha256` passed around, or a protocol of `ssl`.
    fn reference(&self, sink: &mut FactSink<'_>, n: Node<'t>, scope: usize) -> Result<(), ExtractError> {
        if self.part.borrow().contains(&n.id()) {
            return Ok(());
        }
        let Some(path) = self.path(n, scope, MAX_DEPTH) else {
            return Ok(());
        };
        let mut call = Call {
            language: "python",
            import: path.import.clone(),
            at: tail(n),
            provider: pyapi::STDLIB,
            confidence: Confidence::Inferred,
            symbol: path.text.clone(),
        };
        if let Some(version) = pyapi::protocol(&path.text) {
            if self.set.borrow().contains(&n.id()) {
                call.confidence = self.rate(path.sure);
            }
            let at = call.at.clone();
            return push_tls(sink, &call, &at, Setting::Versions, version);
        }
        let Some(id) = pyapi::constructor(&path.text) else {
            return Ok(());
        };
        let x = start(Some(id), Some(Role::Hash), &path, &call);
        push(sink, &call, x)
    }

    fn version_limit(&self, sink: &mut FactSink<'_>, limit: &VersionLimit<'t>) -> Result<(), ExtractError> {
        let Some(path) = self.path(limit.value, limit.scope, MAX_DEPTH) else {
            return Ok(());
        };
        let Some(version) = pyapi::tls_version(&path.text) else {
            return Ok(());
        };
        let at = tail(inner(limit.value));
        let call = Call {
            language: "python",
            import: path.import,
            at: at.clone(),
            provider: pyapi::STDLIB,
            // The type of the object that has the attribute is not known.
            confidence: Confidence::Inferred,
            symbol: limit.symbol.clone(),
        };
        push_tls(sink, &call, &at, limit.setting, version)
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
    let name = pyapi::spelled(&path.text);
    text_param(&mut x.params, "name", name, path.via(), call.confidence);
    x
}

fn unresolved(why: UnresolvedReason, role: Resolved<Role>, at: Range<usize>) -> Found {
    Found {
        algorithm: Resolved::unknown(why),
        role,
        params: BTreeMap::new(),
        at,
        value: None,
        size: None,
        confidence: Confidence::Unresolved { reason: why },
    }
}

fn unknown(params: &mut BTreeMap<ParamName, Resolved<ParamValue>>, key: &str, why: UnresolvedReason) {
    params.insert(param(key), Resolved::unknown(why));
}

/// A name a star import may have brought.
fn known_name(path: &str) -> bool {
    pyapi::api(path).is_some()
        || pyapi::hash_object(path).is_some()
        || pyapi::protocol(path).is_some()
        // A module: `from Crypto.Cipher import *`, then `AES.new`.
        || pyapi::api(&format!("{path}.new")).is_some()
}

/// An attribute code passes around without calling it.
fn is_passed(name: &str) -> bool {
    pyapi::CONSTRUCTORS.contains(&name) || name.starts_with("PROTOCOL_")
}

/// Whether `n`, a child of `parent`, reads a value that then goes somewhere:
/// not a name being bound, a call, a comparison or an annotation.
fn is_use(n: Node<'_>, parent: Node<'_>) -> bool {
    let is = |field| parent.child_by_field_name(field).is_some_and(|x| x.id() == n.id());
    match parent.kind() {
        "argument_list"
        | "dictionary"
        | "list"
        | "tuple"
        | "set"
        | "expression_list"
        | "return_statement"
        | "yield"
        | "conditional_expression"
        | "boolean_operator"
        | "parenthesized_expression" => true,
        "keyword_argument" | "pair" | "lambda" | "default_parameter" | "typed_default_parameter" => {
            is("value") || is("body")
        }
        "assignment" => is("right"),
        _ => false,
    }
}

/// What an import clause names, and its alias.
fn imported(n: Node<'_>) -> (Option<Node<'_>>, Option<Node<'_>>) {
    if n.kind() == "aliased_import" {
        (n.child_by_field_name("name"), n.child_by_field_name("alias"))
    } else {
        (Some(n), None)
    }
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

/// `a.b.c`, or `c` when that is too long for a span.
fn tail(n: Node<'_>) -> Range<usize> {
    match n.child_by_field_name("attribute") {
        Some(a) if long(n) => a.byte_range(),
        _ => n.byte_range(),
    }
}
