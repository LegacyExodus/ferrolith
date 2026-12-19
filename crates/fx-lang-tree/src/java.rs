//! Java syntax to JCA calls, and calls to facts.
//!
//! One walk over the tree with a cursor records the imports, the scopes,
//! every declaration and every `getInstance`, `initialize` and `init`. Names
//! are then looked up by Java's scope rules (JLS 6.3 and 6.4). Every node
//! and every step of a lookup spends `max_nodes`.
//!
//! [`tls`] reads JSSE's settings, [`library`] Bouncy Castle and JWT names.

mod library;
mod tls;

use crate::facts::{Call, Found, alg, known, long, offset, param, push, text_param};
use crate::jca::{self, Engine, Mapped, Names, Open, Store};
use crate::{javalib, jsse};
use fx_core::{
    Confidence, ExtractError, FactSink, LimitKind, ParamName, ParamValue, Resolved, Role, UnresolvedReason, Via,
};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use tree_sitter::{Node, Parser};

/// Most steps spent on one argument: constants that repeat each other must
/// not grow without bound.
const MAX_VALUE_STEPS: u32 = 256;
/// Most constants and operators between an argument and its string.
const MAX_VALUE_DEPTH: u32 = 16;
/// Most parentheses and casts around one expression.
const MAX_WRAPPERS: u32 = 16;
/// Imports on demand looked through without spending the budget.
const FREE_IMPORTS: usize = 64;
/// Most names of lists read through variables, over the file: one long list
/// that every line uses must not give facts without bound.
const MAX_HELD: usize = 1 << 16;
/// Most arguments looked at: one more than a list read may have.
const MAX_ARGUMENTS: usize = 513;
/// The longest qualified name of a class.
const MAX_PATH: usize = 256;

/// Reads `bytes` as Java and pushes its facts.
pub(crate) fn extract(bytes: &[u8], sink: &mut FactSink<'_>, max_nodes: u64) -> Result<(), ExtractError> {
    let src = std::str::from_utf8(bytes).map_err(|e| ExtractError::Malformed {
        at: offset(e.valid_up_to()),
    })?;
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_java::LANGUAGE.into())
        .expect("the pinned grammar and runtime share an ABI");
    let tree = parser
        .parse(src, None)
        .expect("a parse without a timeout or a cancel flag always returns a tree");
    let mut file = File::new(bytes, max_nodes);
    let complete = file.walk(tree.root_node());
    file.partial = file.error_at.is_some() || !complete;
    let objects = file.objects();
    for site in &file.sites {
        if site.engine.names == Names::TlsContext {
            file.context(sink, site)?;
            continue;
        }
        for fact in file.facts(site, &objects) {
            push(
                sink,
                &Call {
                    language: "java",
                    list: None,
                    import: site.import.clone(),
                    at: call_span(site.call),
                    provider: "jca",
                    confidence: site.confidence,
                    symbol: format!("{}.getInstance", site.engine.class),
                },
                fact,
            )?;
        }
    }
    for (call, fact) in file.castle(&objects) {
        push(sink, &call, fact)?;
    }
    for (n, scope) in &file.tokens {
        for (call, fact) in file.token(*n, *scope) {
            push(sink, &call, fact)?;
        }
    }
    for g in &file.lists {
        file.given_list(sink, g)?;
    }
    for g in &file.properties {
        file.property(sink, g)?;
    }
    if !complete || file.fuel.get() == 0 {
        return Err(ExtractError::LimitExceeded(LimitKind::Nodes));
    }
    match file.error_at {
        Some(at) => Err(ExtractError::Malformed { at: offset(at) }),
        None => Ok(()),
    }
}

/// The body of a class, interface, enum, record or annotation type.
#[derive(Clone, Copy, Debug)]
struct Body {
    /// It extends or implements something, so a name it does not declare may
    /// be inherited.
    supers: bool,
}

#[derive(Debug)]
struct Scope {
    parent: Option<usize>,
    body: Option<Body>,
}

/// What a declaration says about its value.
#[derive(Clone, Copy, Debug)]
enum Kind {
    /// A field. `settled`: no other file can write it (`final`, `private`,
    /// or an interface constant). `last`: nothing can (`final`).
    Field { settled: bool, last: bool },
    /// A local variable; `last`: declared `final`.
    Local { last: bool },
    /// A parameter, a pattern variable, a loop variable: a value from elsewhere.
    Opaque,
}

#[derive(Clone, Copy, Debug)]
struct Binding<'t> {
    kind: Kind,
    /// Its type as declared, or for `var` the `new` it starts with.
    of: Option<Node<'t>>,
    init: Option<Node<'t>>,
    start: usize,
}

/// A type or a type parameter: the scope of its body, when it has the only
/// one of that name there, and where its name is.
#[derive(Clone, Copy, Debug)]
struct Type {
    body: Option<usize>,
    start: usize,
}

/// A declaration: its scope and name.
type Key<'t> = (usize, &'t str);

/// A use of a name: where it is, for the scope rules.
#[derive(Clone, Copy, Debug)]
struct Use<'t> {
    name: &'t str,
    scope: usize,
    at: usize,
    /// `this.x`: a field, whatever locals are called `x`.
    field: bool,
}

/// A recognized `X.getInstance(…)`.
#[derive(Debug)]
struct Site<'t> {
    engine: &'static Engine,
    confidence: Confidence,
    /// The import that names the class.
    import: Option<Range<usize>>,
    call: Node<'t>,
    scope: usize,
}

/// An `x.initialize(…)` or `x.init(…)`.
#[derive(Debug)]
struct Sizing<'t> {
    method: &'t str,
    object: Use<'t>,
    call: Node<'t>,
}

/// What happens to each variable that may hold a generator.
#[derive(Debug, Default)]
struct Objects<'t> {
    /// How many values other than `null` it is given.
    values: BTreeMap<Key<'t>, u32>,
    sizings: BTreeMap<Key<'t>, Vec<usize>>,
}

/// An argument, as far as the file tells it.
#[derive(Debug)]
enum Value {
    Str {
        text: String,
        via: Via,
        /// The binding is certain by Java's scope rules.
        sure: bool,
        from: Range<usize>,
    },
    Int {
        value: u64,
        via: Via,
    },
    Unknown(UnresolvedReason),
}

/// What a generator is sized with, and where that is written.
#[derive(Debug)]
enum Size {
    Bits(u64, Via, Range<usize>),
    Curve(String, Via, Range<usize>),
    /// A parameter set by name (`NamedParameterSpec.ML_KEM_768`).
    Set(String, Range<usize>),
    Unknown(UnresolvedReason),
}

/// What every fact of one expression shares.
#[derive(Debug)]
struct Basis {
    params: BTreeMap<ParamName, Resolved<ParamValue>>,
    at: Range<usize>,
    value: Option<Range<usize>>,
    /// How the algorithm is known.
    via: Via,
    confidence: Confidence,
    role: Resolved<Role>,
    /// Where a parameter set is written, when it was read.
    sized: Option<Range<usize>>,
}

struct File<'t> {
    src: &'t [u8],
    /// A syntax error, or the node budget ran out: nothing is proven.
    partial: bool,
    /// The file names Bouncy Castle, or a JWT library.
    castle: bool,
    jwt: bool,
    fuel: Cell<u64>,
    /// What is left of [`MAX_HELD`].
    held: Cell<usize>,
    /// Where a list holds something not known, and its name if it has one.
    unknown: RefCell<BTreeSet<(usize, String)>>,
    scopes: Vec<Scope>,
    bindings: BTreeMap<Key<'t>, Binding<'t>>,
    /// Every name a variable has anywhere, and every name written to.
    variables: BTreeSet<&'t str>,
    assigned: BTreeSet<&'t str>,
    /// Every array with an element written to.
    elements_set: BTreeSet<&'t str>,
    /// Types and type parameters, by the scope that declares them.
    types: BTreeMap<Key<'t>, Type>,
    /// Every name a type has anywhere in the file.
    type_names: BTreeSet<&'t str>,
    /// `import a.b.C`: the simple name, the full name and the import.
    single: BTreeMap<&'t str, (String, Range<usize>)>,
    /// `import a.b.*`.
    on_demand: BTreeMap<String, Range<usize>>,
    /// `import static a.b.C.getInstance` or `a.b.C.*`: the classes.
    statics: Vec<(String, Range<usize>)>,
    own_get_instance: bool,
    sites: Vec<Site<'t>>,
    pending: Vec<(Node<'t>, usize)>,
    sizings: Vec<Sizing<'t>>,
    /// Objects and calls that may be Bouncy Castle's.
    makes: Vec<(Node<'t>, usize)>,
    /// Constants and calls that may name a JOSE algorithm.
    tokens: Vec<(Node<'t>, usize)>,
    lists: Vec<tls::Given<'t>>,
    /// Calls of `setProperty`.
    properties: Vec<tls::Given<'t>>,
    /// The variable each initializer or assigned expression goes to.
    goes_to: BTreeMap<usize, Use<'t>>,
    /// Every value given to a name: the name and the expression.
    given: Vec<(Use<'t>, Node<'t>)>,
    error_at: Option<usize>,
}

impl<'t> File<'t> {
    fn new(src: &'t [u8], max_nodes: u64) -> Self {
        let holds = |word: &str| memchr::memmem::find(src, word.as_bytes()).is_some();
        Self {
            src,
            partial: false,
            castle: holds(javalib::CASTLE),
            jwt: holds("jsonwebtoken") || holds("jose") || holds("auth0"),
            fuel: Cell::new(max_nodes),
            held: Cell::new(MAX_HELD),
            unknown: RefCell::new(BTreeSet::new()),
            scopes: vec![Scope {
                parent: None,
                body: None,
            }],
            bindings: BTreeMap::new(),
            variables: BTreeSet::new(),
            assigned: BTreeSet::new(),
            elements_set: BTreeSet::new(),
            types: BTreeMap::new(),
            type_names: BTreeSet::new(),
            single: BTreeMap::new(),
            on_demand: BTreeMap::new(),
            statics: Vec::new(),
            own_get_instance: false,
            sites: Vec::new(),
            pending: Vec::new(),
            sizings: Vec::new(),
            makes: Vec::new(),
            tokens: Vec::new(),
            lists: Vec::new(),
            properties: Vec::new(),
            goes_to: BTreeMap::new(),
            given: Vec::new(),
            error_at: None,
        }
    }

    /// Spends one step; false when none is left.
    fn spend(&self) -> bool {
        let left = self.fuel.get();
        self.fuel.set(left.saturating_sub(1));
        left > 1
    }

    /// Takes `n` names from [`MAX_HELD`]; false when they are not left.
    fn take_held(&self, n: usize) -> bool {
        let left = self.held.get().checked_sub(n);
        self.held.set(left.unwrap_or(0));
        left.is_some()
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
            if !self.spend() {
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
        // Which class a call names depends on the whole file: a nested type
        // of that name may come after the call.
        for (call, scope) in std::mem::take(&mut self.pending) {
            if let Some((engine, confidence, import)) = self.engine(call, scope) {
                self.sites.push(Site {
                    engine,
                    confidence: if self.error_at.is_some() || !complete {
                        Confidence::Inferred
                    } else {
                        confidence
                    },
                    import,
                    call,
                    scope,
                });
            }
        }
        complete
    }

    /// Records what `node` declares or does; returns the scope of its children.
    fn enter(&mut self, node: Node<'t>, parent: Option<Node<'t>>, scope: usize) -> usize {
        if (node.is_error() || node.is_missing()) && self.error_at.is_none() {
            self.error_at = Some(node.start_byte());
        }
        match node.kind() {
            "class_body" | "interface_body" | "enum_body" | "annotation_type_body" => {
                return self.type_body(parent, scope);
            }
            // Its type parameters and a record's components are its own.
            "class_declaration"
            | "interface_declaration"
            | "enum_declaration"
            | "record_declaration"
            | "annotation_type_declaration" => return self.open(scope, None),
            "block"
            | "constructor_body"
            | "switch_block"
            | "lambda_expression"
            | "for_statement"
            | "enhanced_for_statement"
            | "catch_clause"
            | "try_with_resources_statement"
            | "constructor_declaration"
            | "compact_constructor_declaration" => {
                let inside = self.open(scope, None);
                let loop_variable = node
                    .child_by_field_name("name")
                    .filter(|_| node.kind() == "enhanced_for_statement");
                // `x -> …`: a lambda's only parameter, bare.
                let bare = node
                    .child_by_field_name("parameters")
                    .filter(|p| p.kind() == "identifier");
                for name in loop_variable.into_iter().chain(bare) {
                    self.declare(name, inside, Kind::Opaque, None, node.child_by_field_name("type"));
                }
                return inside;
            }
            "method_declaration" => {
                self.own_get_instance |= node
                    .child_by_field_name("name")
                    .is_some_and(|n| self.text(n) == "getInstance");
                return self.open(scope, None);
            }
            "type_parameter" => {
                let mut c = node.walk();
                if let Some(n) = node.named_children(&mut c).find(|x| x.kind() == "type_identifier") {
                    self.declare_type(n, scope, None);
                }
            }
            "import_declaration" => self.import(node),
            "variable_declarator" => self.variable(node, parent, scope),
            "formal_parameter" | "catch_formal_parameter" | "resource" | "instanceof_expression" => {
                if let Some(n) = node.child_by_field_name("name") {
                    let of = node
                        .child_by_field_name("type")
                        .or_else(|| node.child_by_field_name("right"));
                    self.declare(n, scope, Kind::Opaque, None, of);
                }
            }
            "identifier"
                if parent.is_some_and(|p| {
                    matches!(
                        p.kind(),
                        "inferred_parameters" | "type_pattern" | "record_pattern_component"
                    )
                }) =>
            {
                self.declare(node, scope, Kind::Opaque, None, None);
            }
            "assignment_expression" => self.assignment(node, scope),
            // `x++`
            "update_expression" => {
                if let Some(to) = first(node).and_then(|x| self.variable_use(x, scope)) {
                    self.assigned.insert(to.name);
                }
            }
            "method_invocation" => self.invocation(node, scope),
            "object_creation_expression" => {
                if self.castle {
                    self.makes.push((node, scope));
                }
                if node
                    .child_by_field_name("type")
                    .is_some_and(|t| self.text_of(t).ends_with("SSLParameters"))
                {
                    self.lists.push(tls::Given { node, scope });
                }
            }
            "field_access" if self.jwt => self.tokens.push((node, scope)),
            _ => {}
        }
        scope
    }

    fn open(&mut self, parent: usize, body: Option<Body>) -> usize {
        self.scopes.push(Scope {
            parent: Some(parent),
            body,
        });
        self.scopes.len() - 1
    }

    fn type_body(&mut self, parent: Option<Node<'t>>, scope: usize) -> usize {
        let supers = parent.is_none_or(|p| match p.kind() {
            "class_declaration" | "enum_declaration" | "record_declaration" => {
                p.child_by_field_name("superclass").is_some() || p.child_by_field_name("interfaces").is_some()
            }
            "interface_declaration" => {
                let mut c = p.walk();
                p.named_children(&mut c).any(|x| x.kind() == "extends_interfaces")
            }
            "annotation_type_declaration" => false,
            // An anonymous class, or an enum constant's body.
            _ => true,
        });
        let inside = self.open(scope, Some(Body { supers }));
        if let Some(name) = parent
            .filter(|p| p.kind().ends_with("_declaration"))
            .and_then(|p| p.child_by_field_name("name"))
        {
            let outer = self.scopes.get(scope).and_then(|s| s.parent).unwrap_or(0);
            self.declare_type(name, outer, Some(inside));
        }
        inside
    }

    fn declare_type(&mut self, name: Node<'t>, scope: usize, body: Option<usize>) {
        let start = name.start_byte();
        let name = self.text(name);
        self.type_names.insert(name);
        self.types
            .entry((scope, name))
            // Two types of one name: neither is looked into.
            .and_modify(|t| t.body = None)
            .or_insert(Type { body, start });
    }

    /// The type of this file that `name` is at `at`, or `None`: a type from
    /// elsewhere. And whether that is certain: a type on the way that extends
    /// or implements something may have inherited one of that name.
    fn named_type(&self, name: &'t str, scope: usize, at: usize) -> (Option<Type>, bool) {
        let mut certain = true;
        if !self.type_names.contains(name) {
            return (None, certain);
        }
        let mut next = Some(scope);
        while let Some((i, here)) = next.and_then(|i| Some((i, self.scopes.get(i)?))) {
            if !self.spend() {
                return (None, false);
            }
            if let Some(t) = self.types.get(&(i, name)) {
                // A local class is in scope from its declaration on.
                if here.parent.is_none() || here.body.is_some() || t.start < at {
                    return (Some(*t), certain);
                }
            }
            certain &= here.body.is_none_or(|b| !b.supers);
            next = here.parent;
        }
        (None, certain)
    }

    fn declare(&mut self, name: Node<'t>, scope: usize, kind: Kind, init: Option<Node<'t>>, of: Option<Node<'t>>) {
        let binding = Binding {
            kind,
            of,
            init,
            start: name.start_byte(),
        };
        let name = self.text(name);
        self.variables.insert(name);
        self.bindings
            .entry((scope, name))
            // Pattern variables of one block may share a name: no value then.
            .and_modify(|b| {
                b.kind = Kind::Opaque;
                b.of = None;
            })
            .or_insert(binding);
    }

    fn variable(&mut self, node: Node<'t>, parent: Option<Node<'t>>, scope: usize) {
        let Some(name) = node.child_by_field_name("name") else {
            return;
        };
        let modifiers = parent
            .and_then(|p| p.named_child(0))
            .filter(|m| m.kind() == "modifiers");
        let has = |word: &str| {
            modifiers.is_some_and(|m| {
                let mut c = m.walk();
                m.children(&mut c).any(|x| x.kind() == word)
            })
        };
        let kind = match parent.map(|p| p.kind()) {
            Some("local_variable_declaration") => Kind::Local { last: has("final") },
            Some("field_declaration") => Kind::Field {
                settled: has("final") || has("private"),
                last: has("final"),
            },
            // Interface fields are `static final` whether they say so or not.
            Some("constant_declaration") => Kind::Field {
                settled: true,
                last: true,
            },
            _ => Kind::Opaque,
        };
        // `String x[] = {…}`: an array is not its first value.
        let init = node
            .child_by_field_name("value")
            .filter(|_| node.child_by_field_name("dimensions").is_none());
        let of = parent.and_then(|p| p.child_by_field_name("type"));
        let of = if of.is_some_and(|t| self.text_of(t) == "var") {
            init.map(inner).filter(|v| v.kind() == "object_creation_expression")
        } else {
            of
        };
        self.declare(name, scope, kind, init, of);
        if let Some(v) = init {
            let to = Use {
                name: self.text(name),
                scope,
                // Its own declaration is in scope from here on.
                at: name.start_byte() + 1,
                field: matches!(kind, Kind::Field { .. }),
            };
            self.gives(to, v);
        }
    }

    fn assignment(&mut self, node: Node<'t>, scope: usize) {
        let (Some(left), Some(right)) = (node.child_by_field_name("left"), node.child_by_field_name("right")) else {
            return;
        };
        if let Some(to) = self.variable_use(left, scope) {
            self.assigned.insert(to.name);
            self.gives(to, right);
        } else if let Some(name) = inner(left).child_by_field_name("field") {
            // `other.x = …`: some `x` is written.
            self.assigned.insert(self.text(name));
        } else if let Some(array) = inner(left).child_by_field_name("array") {
            // `x[0] = …`
            let name = array.child_by_field_name("field").unwrap_or(array);
            self.elements_set.insert(self.text_of(name));
        }
    }

    fn gives(&mut self, to: Use<'t>, value: Node<'t>) {
        let value = inner(value);
        self.goes_to.insert(value.id(), to);
        self.given.push((to, value));
    }

    /// `x` or `this.x`.
    fn variable_use(&self, n: Node<'t>, scope: usize) -> Option<Use<'t>> {
        let n = inner(n);
        let (name, field) = match n.kind() {
            "identifier" => (n, false),
            "field_access" if n.child_by_field_name("object")?.kind() == "this" => {
                (n.child_by_field_name("field")?, true)
            }
            _ => return None,
        };
        Some(Use {
            name: self.text(name),
            scope,
            at: n.start_byte(),
            field,
        })
    }

    fn import(&mut self, node: Node<'t>) {
        let Some(path) = first(node).filter(|p| p.byte_range().len() <= 512) else {
            return;
        };
        let full = squeeze(self.text(path));
        let mut c = node.walk();
        let (mut is_static, mut star) = (false, false);
        for x in node.children(&mut c) {
            is_static |= x.kind() == "static";
            star |= x.kind() == "asterisk";
        }
        let at = path.byte_range();
        match (is_static, star) {
            (false, true) => {
                self.on_demand.insert(full, at);
            }
            (false, false) => {
                let simple = path.child_by_field_name("name").unwrap_or(path);
                self.single.insert(self.text(simple), (full, at));
            }
            (true, true) => self.statics.push((full, at)),
            (true, false) => {
                if let Some(class) = full.strip_suffix(".getInstance") {
                    self.statics.push((class.to_owned(), at));
                }
            }
        }
    }

    fn invocation(&mut self, node: Node<'t>, scope: usize) {
        let Some(name) = node.child_by_field_name("name") else {
            return;
        };
        match self.text(name) {
            "getInstance" => self.pending.push((node, scope)),
            method @ ("initialize" | "init") => {
                if let Some(object) = node
                    .child_by_field_name("object")
                    .and_then(|o| self.variable_use(o, scope))
                {
                    self.sizings.push(Sizing {
                        method,
                        object,
                        call: node,
                    });
                }
            }
            "setProperty" => self.properties.push(tls::Given { node, scope }),
            method if jsse::setter(method).is_some() => self.lists.push(tls::Given { node, scope }),
            _ => {
                if self.castle {
                    self.makes.push((node, scope));
                }
                if self.jwt {
                    self.tokens.push((node, scope));
                }
            }
        }
    }

    /// The text of a name; nothing for an expression longer than one.
    fn text_of(&self, n: Node<'_>) -> &'t str {
        if n.byte_range().len() > MAX_PATH {
            return "";
        }
        self.text(n)
    }

    /// Whether the file imports from `package`.
    fn imports(&self, package: &str) -> bool {
        self.on_demand.contains_key(package)
            || self
                .single
                .values()
                .any(|(full, _)| full.strip_prefix(package).is_some_and(|r| r.starts_with('.')))
    }

    /// What a fact of this file can be at most.
    fn rate(&self, c: Confidence) -> Confidence {
        if self.partial {
            weaker(c, Confidence::Inferred)
        } else {
            c
        }
    }

    /// The class `n` names, if `known` has it by its full name; how sure
    /// that is, and the import that says so.
    fn class_of<T>(
        &self,
        n: Node<'t>,
        scope: usize,
        known: impl Fn(&str) -> Option<T>,
    ) -> Option<(T, Confidence, Option<Range<usize>>)> {
        let value = matches!(n.kind(), "identifier" | "field_access");
        if !value && !matches!(n.kind(), "type_identifier" | "scoped_type_identifier") {
            return None;
        }
        let text = self.text_of(n);
        let path = squeeze(text);
        // Compared as written: `head` is a word of the source.
        let word = text
            .find(|c: char| !c.is_alphanumeric() && c != '_' && c != '$')
            .map_or(text, |i| text.get(..i).unwrap_or(""));
        if word.is_empty() {
            return None;
        }
        let (own, certain) = self.named_type(word, scope, n.start_byte());
        if own.is_some() {
            return None;
        }
        // A variable of that name would hide the class (JLS 6.4.2).
        let sure = certain && !(value && self.variables.contains(word));
        let rated = |c| if sure { c } else { Confidence::Inferred };
        if let Some((full, at)) = self.single.get(word) {
            let rest = path.strip_prefix(word).unwrap_or("");
            let found = known(&format!("{full}{rest}"))?;
            return Some((found, rated(Confidence::Proven), Some(at.clone())));
        }
        if path.len() > word.len()
            && let Some(found) = known(&path)
        {
            return Some((found, Confidence::Proven, None));
        }
        for (i, (package, at)) in self.on_demand.iter().enumerate() {
            // Read even when the walk spent the budget: the first few are few.
            if i >= FREE_IMPORTS && !self.spend() {
                return None;
            }
            if let Some(found) = known(&format!("{package}.{path}")) {
                // A class of the file's package would win.
                return Some((found, Confidence::Inferred, Some(at.clone())));
            }
        }
        None
    }

    /// The JCA class a `getInstance` call is on, and how sure that is.
    fn engine(&self, call: Node<'t>, scope: usize) -> Option<(&'static Engine, Confidence, Option<Range<usize>>)> {
        let Some(object) = call.child_by_field_name("object") else {
            // A bare call: a static import, unless the file has its own.
            if self.own_get_instance {
                return None;
            }
            let mut named = self.statics.iter().filter_map(|(c, at)| Some((full_engine(c)?, at)));
            let (engine, at) = named.next()?;
            return match named.next() {
                // An inherited `getInstance` would win over the import.
                None => Some((engine, Confidence::Inferred, Some(at.clone()))),
                Some(_) => None,
            };
        };
        self.class_of(object, scope, full_engine)
    }

    /// The declaration a use refers to, and whether that is certain: a type
    /// on the way that extends or implements something may have inherited a
    /// field of that name.
    fn resolve(&self, u: Use<'t>) -> Option<(Key<'t>, bool)> {
        let mut certain = true;
        let mut scope = Some(u.scope);
        while let Some(i) = scope {
            if !self.spend() {
                return None;
            }
            if let Some(b) = self.bindings.get(&(i, u.name)) {
                let is_field = matches!(b.kind, Kind::Field { .. });
                // A local is in scope only after its declaration.
                if is_field || (!u.field && b.start < u.at) {
                    return Some(((i, u.name), certain));
                }
            }
            let here = self.scopes.get(i)?;
            if let Some(body) = here.body {
                if u.field {
                    // `this.x` is this type's, declared or inherited.
                    return None;
                }
                certain &= !body.supers;
            }
            scope = here.parent;
        }
        None
    }

    /// The one value a declaration has for good, if the file shows it.
    fn settled(&self, key: Key<'t>) -> Option<Node<'t>> {
        let b = self.bindings.get(&key)?;
        let written = self.assigned.contains(key.1);
        let fixed = match b.kind {
            Kind::Field { settled, last } => settled && (last || !written),
            Kind::Local { last } => last || !written,
            Kind::Opaque => false,
        };
        b.init.filter(|_| fixed)
    }

    /// What `n` is a constant for: the expression, its scope, and whether
    /// the binding is certain. `Err`: why it is not known.
    fn constant(&self, n: Node<'t>, scope: usize) -> Result<(Node<'t>, usize, bool), UnresolvedReason> {
        let elsewhere = UnresolvedReason::UnresolvedImport;
        let (key, certain) = if let Some(u) = self.variable_use(n, scope) {
            self.resolve(u).ok_or(elsewhere)?
        } else {
            // `Algs.RSA`, where `Algs` is a type of this file.
            let object = n
                .child_by_field_name("object")
                .filter(|o| o.kind() == "identifier")
                .ok_or(elsewhere)?;
            let name = n.child_by_field_name("field").ok_or(elsewhere)?;
            let owner = self.text(object);
            if self.variables.contains(owner) {
                return Err(elsewhere);
            }
            let (own, certain) = self.named_type(owner, scope, n.start_byte());
            let body = own.and_then(|t| t.body).ok_or(elsewhere)?;
            let key = (body, self.text(name));
            if !self.bindings.contains_key(&key) {
                return Err(elsewhere);
            }
            (key, certain)
        };
        let init = self.settled(key).ok_or(UnresolvedReason::DynamicValue)?;
        Ok((init, key.0, certain))
    }

    /// Reads a string or an integer. Recursion is bounded by `depth`.
    fn value(&self, n: Node<'t>, scope: usize, depth: u32, steps: &mut u32) -> Value {
        let n = inner(n);
        if depth == 0 || *steps == 0 || long(n) || !self.spend() {
            return Value::Unknown(UnresolvedReason::LimitExceeded);
        }
        *steps -= 1;
        let from = n.byte_range();
        let unsupported = Value::Unknown(UnresolvedReason::UnsupportedSyntax);
        match n.kind() {
            "string_literal" => {
                let t = self.text(n);
                // Escapes and text blocks have their own rules.
                if t.contains('\\') || t.starts_with("\"\"\"") {
                    return unsupported;
                }
                match t.strip_prefix('"').and_then(|t| t.strip_suffix('"')) {
                    Some(t) => Value::Str {
                        text: t.to_owned(),
                        via: Via::Literal,
                        sure: true,
                        from,
                    },
                    None => unsupported,
                }
            }
            "decimal_integer_literal" => {
                let digits = self.text(n).trim_end_matches(['l', 'L']).replace('_', "");
                digits.parse().map_or(unsupported, |value| Value::Int {
                    value,
                    via: Via::Literal,
                })
            }
            "binary_expression" if n.child_by_field_name("operator").is_some_and(|o| o.kind() == "+") => {
                let (Some(l), Some(r)) = (n.child_by_field_name("left"), n.child_by_field_name("right")) else {
                    return unsupported;
                };
                let l = self.value(l, scope, depth - 1, steps);
                let r = self.value(r, scope, depth - 1, steps);
                match (l, r) {
                    (
                        Value::Str {
                            text: a,
                            via: x,
                            sure: s,
                            ..
                        },
                        Value::Str {
                            text: b,
                            via: y,
                            sure: t,
                            ..
                        },
                    ) => Value::Str {
                        text: a + &b,
                        via: if x == Via::Literal { y } else { x },
                        sure: s && t,
                        from,
                    },
                    (Value::Unknown(why), _) | (_, Value::Unknown(why)) => Value::Unknown(why),
                    _ => unsupported,
                }
            }
            "identifier" | "field_access" => match self.constant(n, scope) {
                Err(why) => Value::Unknown(why),
                Ok((init, scope, certain)) => match self.value(init, scope, depth - 1, steps) {
                    Value::Str { text, sure, from, .. } => Value::Str {
                        text,
                        via: Via::Constant,
                        sure: sure && certain,
                        from,
                    },
                    Value::Int { value, .. } => Value::Int {
                        value,
                        via: Via::Constant,
                    },
                    unknown @ Value::Unknown(_) => unknown,
                },
            },
            _ => Value::Unknown(UnresolvedReason::DynamicValue),
        }
    }

    /// Reads an argument, with a fresh step budget.
    fn argument(&self, n: Node<'t>, scope: usize) -> Value {
        let mut steps = MAX_VALUE_STEPS;
        self.value(n, scope, MAX_VALUE_DEPTH, &mut steps)
    }

    /// Where each variable's values and sizes come from.
    fn objects(&self) -> Objects<'t> {
        let mut o = Objects::default();
        for (to, value) in &self.given {
            if value.kind() != "null_literal"
                && let Some((key, _)) = self.resolve(*to)
            {
                *o.values.entry(key).or_default() += 1;
            }
        }
        for (i, s) in self.sizings.iter().enumerate() {
            if let Some((key, _)) = self.resolve(s.object) {
                o.sizings.entry(key).or_default().push(i);
            }
        }
        o
    }

    /// The size the generator made at `site` is given.
    fn size(&self, site: &Site<'t>, objects: &Objects<'t>) -> Size {
        match site.engine.sized_by {
            Some(method) => self.size_of(site.call, method, objects),
            None => Size::Unknown(UnresolvedReason::DynamicValue),
        }
    }

    /// The size `method` gives the generator that `made` makes.
    fn size_of(&self, made: Node<'t>, method: &str, objects: &Objects<'t>) -> Size {
        // Not set where this file shows it: the provider's default, or a key
        // from elsewhere.
        let unset = Size::Unknown(UnresolvedReason::DynamicValue);
        let Some((key, _)) = self.goes_to.get(&made.id()).and_then(|to| self.resolve(*to)) else {
            return unset;
        };
        if objects.values.get(&key) != Some(&1) {
            return Size::Unknown(UnresolvedReason::Ambiguous);
        }
        let mut named = objects
            .sizings
            .get(&key)
            .into_iter()
            .flatten()
            .filter_map(|i| self.sizings.get(*i))
            .filter(|s| s.method == method);
        match (named.next(), named.next()) {
            (Some(s), None) => argument(s.call).map_or(unset, |a| self.spec(a, s.object.scope, MAX_VALUE_DEPTH)),
            (None, _) => unset,
            (Some(_), Some(_)) => Size::Unknown(UnresolvedReason::Ambiguous),
        }
    }

    /// A key size, or an `AlgorithmParameterSpec` that holds one.
    fn spec(&self, n: Node<'t>, scope: usize, depth: u32) -> Size {
        let n = inner(n);
        if depth == 0 || long(n) || !self.spend() {
            return Size::Unknown(UnresolvedReason::LimitExceeded);
        }
        let at = n.byte_range();
        let unknown = Size::Unknown(UnresolvedReason::DynamicValue);
        let read = |a: Option<Node<'t>>| {
            a.map_or(Value::Unknown(UnresolvedReason::UnsupportedSyntax), |a| {
                self.argument(a, scope)
            })
        };
        let name = |a: Option<Node<'t>>, make: fn(String, Via, Range<usize>) -> Size| match read(a) {
            Value::Str { text, via, .. } => make(text, via, at.clone()),
            Value::Unknown(why) => Size::Unknown(why),
            Value::Int { .. } => Size::Unknown(UnresolvedReason::UnsupportedSyntax),
        };
        let bits = |a: Option<Node<'t>>| match read(a) {
            Value::Int { value, via } => Size::Bits(value, via, at.clone()),
            Value::Unknown(why) => Size::Unknown(why),
            Value::Str { .. } => Size::Unknown(UnresolvedReason::UnsupportedSyntax),
        };
        match n.kind() {
            "decimal_integer_literal" => bits(Some(n)),
            "object_creation_expression" => {
                let class = n.child_by_field_name("type").map_or("", |t| self.text(t));
                match class.rsplit('.').next().unwrap_or(class).trim() {
                    "ECGenParameterSpec" => name(argument(n), Size::Curve),
                    "NamedParameterSpec" => name(argument(n), |s, _, at| Size::Set(s, at)),
                    "RSAKeyGenParameterSpec" | "DHGenParameterSpec" => bits(argument(n)),
                    // Bouncy Castle's: `(exponent, random, strength, certainty)`.
                    "RSAKeyGenerationParameters" => bits(arguments(n).get(2).copied()),
                    // `(random, MLKEMParameters.ml_kem_768)`
                    "MLKEMKeyGenerationParameters"
                    | "MLDSAKeyGenerationParameters"
                    | "SLHDSAKeyGenerationParameters" => {
                        arguments(n).get(1).map_or(unknown, |a| self.spec(*a, scope, depth - 1))
                    }
                    _ => unknown,
                }
            }
            // Bouncy Castle's `ECNamedCurveTable.getParameterSpec("secp256r1")`.
            "method_invocation" => {
                let called = n.child_by_field_name("name").map_or("", |x| self.text(x));
                let on = n.child_by_field_name("object").map_or("", |x| self.text(x));
                if called == "getParameterSpec" && on == "ECNamedCurveTable" {
                    name(argument(n), Size::Curve)
                } else {
                    unknown
                }
            }
            // `NamedParameterSpec.ML_KEM_768`, Bouncy Castle's
            // `MLDSAParameterSpec.ml_dsa_65`.
            "field_access"
                if n.child_by_field_name("object").is_some_and(|o| {
                    matches!(
                        self.text(o),
                        "NamedParameterSpec"
                            | "MLKEMParameterSpec"
                            | "MLDSAParameterSpec"
                            | "SLHDSAParameterSpec"
                            | "MLKEMParameters"
                            | "MLDSAParameters"
                            | "SLHDSAParameters"
                    )
                }) =>
            {
                let set = n.child_by_field_name("field").map_or("", |x| self.text(x));
                let set = set.replace('_', "-");
                // `SLHDSAParameters.sha2_128s` leaves the family out.
                let bare = set.starts_with("sha");
                Size::Set(if bare { format!("slh-dsa-{set}") } else { set }, at)
            }
            "identifier" | "field_access" => match self.constant(n, scope) {
                Ok((init, scope, _)) => match self.spec(init, scope, depth - 1) {
                    Size::Bits(b, _, at) => Size::Bits(b, Via::Constant, at),
                    Size::Curve(c, _, at) => Size::Curve(c, Via::Constant, at),
                    Size::Set(s, at) => Size::Set(s, at),
                    Size::Unknown(why) => Size::Unknown(why),
                },
                Err(why) => Size::Unknown(why),
            },
            _ => unknown,
        }
    }

    /// The facts of one call.
    fn facts(&self, site: &Site<'t>, objects: &Objects<'t>) -> Vec<Found> {
        let role = |r: Option<Role>| match r.or(site.engine.role) {
            Some(r) => known(r, Via::Import, site.confidence),
            // An RSA or EC key may sign, encrypt or agree.
            None => Resolved::unknown(UnresolvedReason::Ambiguous),
        };
        let unresolved = |why, at, r| Found {
            algorithm: Resolved::unknown(why),
            role: role(r),
            params: BTreeMap::new(),
            at,
            value: None,
            size: None,
            confidence: Confidence::Unresolved { reason: why },
        };
        let Some(a) = argument(site.call) else {
            return vec![unresolved(
                UnresolvedReason::UnsupportedSyntax,
                call_span(site.call),
                None,
            )];
        };
        if long(a) {
            return vec![unresolved(UnresolvedReason::LimitExceeded, call_span(site.call), None)];
        }
        let at = a.byte_range();
        if site.engine.names == Names::KeyStore && self.is_default_type(a) {
            return Vec::new();
        }
        let (name, via, sure, from) = match self.argument(a, site.scope) {
            Value::Str { text, via, sure, from } => (text, via, sure, from),
            Value::Int { .. } => return vec![unresolved(UnresolvedReason::UnsupportedSyntax, at, None)],
            Value::Unknown(why) => return vec![unresolved(why, at, None)],
        };
        let confidence = if sure { site.confidence } else { Confidence::Inferred };
        let mut params = BTreeMap::new();
        text_param(&mut params, "name", &name, via, confidence);
        if site.engine.names == Names::KeyStore {
            return key_store(&name, params, &at, &from);
        }
        let m = jca::map(site.engine.names, &name);
        let size = if m.open == Open::Nothing {
            Size::Unknown(UnresolvedReason::DynamicValue)
        } else {
            self.size(site, objects)
        };
        // A generic name (`XDH`, `ML-KEM`) with its set, by name or by size.
        let (m, sized) = match library::with_set(m, &name, &size) {
            Some((m, at)) => (m, Some(at)),
            None => (m, None),
        };
        let basis = Basis {
            params,
            at,
            value: Some(from),
            via,
            confidence,
            role: role(m.role),
            sized,
        };
        shape(m, UnresolvedReason::UnsupportedSyntax, basis, &size)
    }

    /// `KeyStore.getDefaultType()`: `PKCS12`, unless the JDK is set otherwise.
    fn is_default_type(&self, n: Node<'t>) -> bool {
        let n = inner(n);
        n.kind() == "method_invocation"
            && n.child_by_field_name("name")
                .is_some_and(|x| self.text(x) == "getDefaultType")
    }
}

/// What the type of a key store implies. The file does not write it.
fn key_store(
    name: &str,
    params: BTreeMap<ParamName, Resolved<ParamValue>>,
    at: &Range<usize>,
    from: &Range<usize>,
) -> Vec<Found> {
    let (via, guess) = (Via::LibraryDefault, Confidence::Inferred);
    let implied = |id: &str, role| Found {
        algorithm: known(alg(id), via, guess),
        role: known(role, via, guess),
        params: params.clone(),
        at: at.clone(),
        value: Some(from.clone()),
        size: None,
        confidence: guess,
    };
    let sha1 = implied("sha-1", Role::Hash);
    match jca::key_store(name) {
        Store::Jks => vec![sha1],
        Store::Jceks => {
            let mut keys = implied("3des", Role::SymmetricEncryption);
            text_param(&mut keys.params, "mode", "cbc", via, guess);
            text_param(&mut keys.params, "hash", "md5", via, guess);
            vec![sha1, keys]
        }
        Store::Open => Vec::new(),
        Store::Other => {
            let why = UnresolvedReason::UnsupportedSyntax;
            vec![Found {
                params,
                value: Some(from.clone()),
                ..crate::facts::unresolved(why, Resolved::unknown(UnresolvedReason::Ambiguous), at.clone())
            }]
        }
    }
}

/// The facts of what a name or a class says. `why`: the reason when the
/// registry does not have it.
fn shape(m: Mapped, why: UnresolvedReason, b: Basis, size: &Size) -> Vec<Found> {
    let Basis {
        mut params,
        at,
        value,
        via,
        confidence,
        role,
        sized,
    } = b;
    if let Some(mode) = m.mode {
        text_param(&mut params, "mode", mode, via, confidence);
    } else if m.default_mode {
        // SunJCE's default, which the file does not state.
        text_param(&mut params, "mode", "ecb", Via::LibraryDefault, Confidence::Inferred);
    }
    for (key, value) in [("hash", m.hash), ("padding", m.padding)] {
        if let Some(v) = value {
            text_param(&mut params, key, v, via, confidence);
        }
    }
    if m.other_hash {
        params.insert(param("hash"), Resolved::unknown(UnresolvedReason::UnsupportedSyntax));
    }
    let Some(id) = m.id else {
        // XDH and EdDSA: the key says which curve.
        let why = if m.open == Open::Set {
            UnresolvedReason::DynamicValue
        } else {
            why
        };
        return vec![Found {
            params,
            value,
            ..crate::facts::unresolved(why, role, at)
        }];
    };
    let confidence = if sized.is_some() {
        weaker(confidence, Confidence::Inferred)
    } else {
        confidence
    };
    let found = Found {
        algorithm: known(alg(id), via, confidence),
        role,
        params,
        at,
        value,
        size: sized,
        confidence,
    };
    match m.open {
        Open::Nothing | Open::Set => vec![found],
        Open::Bits => vec![found.bits(size)],
        Open::Aes => vec![found.aes(size)],
        Open::Curve => vec![found.curve(id, size)],
        // An EC key may sign or agree: one candidate each (ADR-0001).
        Open::EcKey => [("ecdsa", Role::DigitalSignature), ("ecdh", Role::KeyEstablishment)]
            .into_iter()
            .map(|(family, role)| {
                let mut x = Found {
                    algorithm: known(alg(family), via, Confidence::Candidate),
                    role: known(role, via, Confidence::Candidate),
                    params: found.params.clone(),
                    at: found.at.clone(),
                    value: found.value.clone(),
                    size: None,
                    confidence: Confidence::Candidate,
                }
                .curve(family, size);
                x.algorithm.confidence = Confidence::Candidate;
                x.confidence = Confidence::Candidate;
                x
            })
            .collect(),
    }
}

/// The less sure of two.
fn weaker(a: Confidence, b: Confidence) -> Confidence {
    if a == Confidence::Proven { b } else { a }
}

impl Found {
    /// The id a size decides. The order of the statements is not checked,
    /// so the fact is inferred.
    fn narrow(mut self, id: &str, via: Via, at: &Range<usize>) -> Self {
        self.algorithm = known(alg(id), via, Confidence::Inferred);
        self.confidence = Confidence::Inferred;
        self.size = Some(at.clone());
        self
    }

    fn bits(mut self, size: &Size) -> Self {
        let bits = match size {
            Size::Bits(b, via, at) => {
                self.size = Some(at.clone());
                known(ParamValue::Int(*b), *via, Confidence::Inferred)
            }
            Size::Curve(..) | Size::Set(..) => Resolved::unknown(UnresolvedReason::UnsupportedSyntax),
            Size::Unknown(why) => Resolved::unknown(*why),
        };
        self.params.insert(param("key-bits"), bits);
        self
    }

    fn aes(self, size: &Size) -> Self {
        match size {
            Size::Bits(128, via, at) => self.narrow("aes-128", *via, at),
            Size::Bits(192, via, at) => self.narrow("aes-192", *via, at),
            Size::Bits(256, via, at) => self.narrow("aes-256", *via, at),
            Size::Bits(..) | Size::Curve(..) | Size::Set(..) | Size::Unknown(_) => self.bits(size),
        }
    }

    fn curve(mut self, family: &'static str, size: &Size) -> Self {
        let why = match size {
            Size::Curve(name, via, at) => match jca::curve(name) {
                Ok(suffix) => return self.narrow(jca::curve_id(family, suffix), *via, at),
                Err(other) => {
                    // A curve without an id of its own keeps its name (A-50).
                    text_param(&mut self.params, "curve", &other, *via, Confidence::Inferred);
                    self.size = Some(at.clone());
                    return self;
                }
            },
            Size::Bits(b, _, at) => match jca::curve_of_size(*b) {
                Some(suffix) => return self.narrow(jca::curve_id(family, suffix), Via::LibraryDefault, at),
                None => UnresolvedReason::UnsupportedSyntax,
            },
            Size::Set(..) => UnresolvedReason::UnsupportedSyntax,
            Size::Unknown(why) => *why,
        };
        self.params.insert(param("curve"), Resolved::unknown(why));
        self
    }
}

/// The parameter set a size names, or the JDK's for a number of bits.
fn parameter_set(generic: &str, size: &Size) -> Option<(String, Range<usize>)> {
    match size {
        Size::Set(s, at) => Some((s.to_ascii_lowercase(), at.clone())),
        Size::Bits(bits, _, at) => {
            let set = match (generic.to_ascii_lowercase().as_str(), bits) {
                ("xdh", 255) => "x25519",
                ("xdh", 448) => "x448",
                ("eddsa", 255) => "ed25519",
                ("eddsa", 448) => "ed448",
                _ => return None,
            };
            Some((set.to_owned(), at.clone()))
        }
        Size::Curve(..) | Size::Unknown(_) => None,
    }
}

/// A JCA class by its full name.
fn full_engine(full: &str) -> Option<&'static Engine> {
    let (package, class) = full.rsplit_once('.')?;
    jca::engine(class).filter(|e| e.package == package)
}

/// The call, or the name of its method or class when the call is too long for
/// a span.
fn call_span(call: Node<'_>) -> Range<usize> {
    let name = call
        .child_by_field_name("name")
        .or_else(|| call.child_by_field_name("type"));
    match name {
        Some(name) if long(call) => name.byte_range(),
        _ => call.byte_range(),
    }
}

/// The first child that is not a comment.
fn first(n: Node<'_>) -> Option<Node<'_>> {
    let mut c = n.walk();
    n.named_children(&mut c).find(|x| !x.kind().ends_with("_comment"))
}

/// The arguments of a call or a constructor.
fn arguments(call: Node<'_>) -> Vec<Node<'_>> {
    let Some(list) = call.child_by_field_name("arguments") else {
        return Vec::new();
    };
    let mut c = list.walk();
    list.named_children(&mut c)
        .filter(|x| !x.kind().ends_with("_comment"))
        .take(MAX_ARGUMENTS)
        .collect()
}

/// The first argument of a call or a constructor.
fn argument(call: Node<'_>) -> Option<Node<'_>> {
    first(call.child_by_field_name("arguments")?)
}

/// `(x)`, `(T) x`: the expression inside.
fn inner(mut n: Node<'_>) -> Node<'_> {
    for _ in 0..MAX_WRAPPERS {
        let next = match n.kind() {
            "parenthesized_expression" => first(n),
            "cast_expression" => n.child_by_field_name("value"),
            _ => None,
        };
        match next {
            Some(x) => n = x,
            None => break,
        }
    }
    n
}

/// A qualified name without the spaces and comments Java allows in it.
fn squeeze(t: &str) -> String {
    let mut out = String::with_capacity(t.len());
    let mut rest = t;
    while let Some(c) = rest.chars().next() {
        if let Some(r) = rest.strip_prefix("/*") {
            rest = r.split_once("*/").map_or("", |(_, r)| r);
        } else if let Some(r) = rest.strip_prefix("//") {
            rest = r.split_once('\n').map_or("", |(_, r)| r);
        } else {
            if !c.is_whitespace() {
                out.push(c);
            }
            rest = rest.get(c.len_utf8()..).unwrap_or("");
        }
    }
    out
}
