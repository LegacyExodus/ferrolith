//! JSSE: contexts, the lists its objects are given, and the properties that
//! hold such lists.

use super::{File, MAX_VALUE_DEPTH, Site, Value, argument, arguments, call_span, first, inner, weaker};
use crate::facts::{
    Call, Found, alg, known, long, param, push_tls_list, push_tls_suites, push_tls_use, text_param, unresolved,
};
use crate::jsse::{self, Context, ListOf};
use fx_core::{
    Confidence, ExtractError, FactSink, ParamValue, ProtocolVersion, Resolved, Role, Setting, UnresolvedReason, Via,
};
use std::collections::BTreeSet;
use std::ops::Range;
use tree_sitter::Node;

/// Most names read from one list: more suites than exist.
const MAX_ITEMS: usize = 512;

/// A call that gives JSSE a list, or may.
#[derive(Debug)]
pub(super) struct Given<'t> {
    pub(super) node: Node<'t>,
    pub(super) scope: usize,
}

/// The JSSE class an object is of, how sure that is, and the import.
type Jsse = (&'static str, Confidence, Option<Range<usize>>);

/// The elements of a list.
struct Items<'t> {
    of: Vec<(Node<'t>, usize)>,
    /// Read through a variable, whose elements another file may change.
    held: bool,
}

/// One name of a list, or why it is not known.
struct Name {
    text: Result<String, UnresolvedReason>,
    via: Via,
    sure: bool,
    at: Range<usize>,
}

/// Where a list is set, and how sure that is.
struct Target {
    list: ListOf,
    call: Call,
    /// It is JSSE's whatever it holds, so what is not known is stated.
    certain: bool,
    /// It may hold more than the names read.
    open: bool,
}

impl<'t> File<'t> {
    fn tls_call(&self, node: Node<'t>, symbol: String, confidence: Confidence, import: Option<Range<usize>>) -> Call {
        Call {
            language: "java",
            list: None,
            import,
            at: call_span(node),
            provider: "jsse",
            confidence: self.rate(confidence),
            symbol,
        }
    }

    /// `SSLContext.getInstance(name)`.
    pub(super) fn context(&self, sink: &mut FactSink<'_>, site: &Site<'t>) -> Result<(), ExtractError> {
        let call = self.tls_call(
            site.call,
            "SSLContext.getInstance".to_owned(),
            Confidence::Inferred,
            site.import.clone(),
        );
        let role = || Resolved::unknown(UnresolvedReason::Ambiguous);
        let Some(a) = argument(site.call).filter(|a| !long(*a)) else {
            let x = unresolved(UnresolvedReason::UnsupportedSyntax, role(), call.at.clone());
            return push_tls_use(sink, &call, x);
        };
        let at = a.byte_range();
        match self.argument(a, site.scope) {
            Value::Str { text, via, .. } => match jsse::context(&text) {
                Context::Limit(v) => push_tls_list(sink, &call, &at, Setting::MaxVersion, vec![v]),
                Context::Default => Ok(()),
                Context::Other => {
                    let mut x = unresolved(UnresolvedReason::UnsupportedSyntax, role(), at);
                    text_param(&mut x.params, "name", &text, via, call.confidence);
                    push_tls_use(sink, &call, x)
                }
            },
            Value::Int { .. } => push_tls_use(sink, &call, unresolved(UnresolvedReason::UnsupportedSyntax, role(), at)),
            Value::Unknown(why) => push_tls_use(sink, &call, unresolved(why, role(), at)),
        }
    }

    /// `x.setEnabledProtocols(…)` and its like, or `new SSLParameters(…)`.
    pub(super) fn given_list(&self, sink: &mut FactSink<'_>, g: &Given<'t>) -> Result<(), ExtractError> {
        if g.node.kind() == "object_creation_expression" {
            let Some((class, confidence, import)) = g
                .node
                .child_by_field_name("type")
                .and_then(|t| self.class_of(t, g.scope, jsse::class))
            else {
                return Ok(());
            };
            for (a, list) in arguments(g.node).into_iter().zip([ListOf::Suites, ListOf::Versions]) {
                let call = self.tls_call(g.node, class.to_owned(), confidence, import.clone());
                self.list(
                    sink,
                    a,
                    g.scope,
                    Target {
                        list,
                        call,
                        certain: true,
                        open: false,
                    },
                )?;
            }
            return Ok(());
        }
        let method = g.node.child_by_field_name("name").map_or("", |n| self.text(n));
        let (Some(list), Some(a)) = (jsse::setter(method), argument(g.node)) else {
            return Ok(());
        };
        let (symbol, confidence, import, certain) = match self.receiver(g) {
            Some((class, confidence, import)) => (format!("{class}.{method}"), confidence, import, true),
            // Only JSSE, and what wraps it, has methods named `setEnabled…`.
            None => (
                method.to_owned(),
                Confidence::Inferred,
                None,
                method.starts_with("setEnabled") && self.imports(jsse::PACKAGE),
            ),
        };
        let call = self.tls_call(g.node, symbol, confidence, import);
        self.list(
            sink,
            a,
            g.scope,
            Target {
                list,
                call,
                certain,
                open: false,
            },
        )
    }

    /// What a setter is called on, if that is an object of JSSE's.
    fn receiver(&self, g: &Given<'t>) -> Option<Jsse> {
        let mut n = g.node.child_by_field_name("object")?;
        for _ in 0..MAX_VALUE_DEPTH {
            if n.kind() != "parenthesized_expression" {
                break;
            }
            n = first(n)?;
        }
        let (t, scope, certain) = match n.kind() {
            "cast_expression" | "object_creation_expression" => (n.child_by_field_name("type")?, g.scope, true),
            _ => {
                let (key, certain) = self.resolve(self.variable_use(n, g.scope)?)?;
                (self.bindings.get(&key)?.of?, key.0, certain)
            }
        };
        // `var x = new SSLParameters()`.
        let t = if t.kind() == "object_creation_expression" {
            t.child_by_field_name("type")?
        } else {
            t
        };
        let (class, confidence, import) = self.class_of(t, scope, jsse::class)?;
        Some((class, if certain { confidence } else { Confidence::Inferred }, import))
    }

    /// `System.setProperty("https.protocols", "TLSv1.2")`.
    pub(super) fn property(&self, sink: &mut FactSink<'_>, g: &Given<'t>) -> Result<(), ExtractError> {
        let on = g.node.child_by_field_name("object");
        let system = on.is_some_and(|o| match o.kind() {
            "identifier" => {
                self.text(o) == "System"
                    && !self.variables.contains("System")
                    && !self.type_names.contains("System")
                    && !self.single.contains_key("System")
            }
            "field_access" => self.text(o) == "java.lang.System",
            _ => false,
        });
        let args = arguments(g.node);
        let (true, [key, value]) = (system, args.as_slice()) else {
            return Ok(());
        };
        let Value::Str { text: key, .. } = self.argument(*key, g.scope) else {
            return Ok(());
        };
        let Some(list) = jsse::property(&key) else {
            return Ok(());
        };
        let call = self.tls_call(g.node, key, Confidence::Inferred, None);
        let at = if long(*value) {
            call.at.clone()
        } else {
            value.byte_range()
        };
        let names = match self.argument(*value, g.scope) {
            Value::Str { text, via, sure, .. } => {
                // The fact of a group named twice would be the same fact.
                let mut seen = BTreeSet::new();
                let names: Vec<_> = text
                    .split(',')
                    .map(str::trim)
                    .filter(|t| !t.is_empty() && seen.insert(*t))
                    .take(MAX_ITEMS)
                    .map(|t| Name {
                        text: Ok(t.to_owned()),
                        via,
                        sure,
                        at: at.clone(),
                    })
                    .collect();
                if via == Via::Constant && !self.take_held(names.len()) {
                    vec![Name {
                        text: Err(UnresolvedReason::LimitExceeded),
                        via,
                        sure,
                        at: at.clone(),
                    }]
                } else {
                    names
                }
            }
            Value::Int { .. } => return Ok(()),
            Value::Unknown(why) => vec![Name {
                text: Err(why),
                via: Via::Literal,
                sure: true,
                at: at.clone(),
            }],
        };
        let s = Target {
            list,
            call,
            certain: true,
            open: false,
        };
        self.names(sink, &s, names, &at)
    }

    /// The list given as `a`.
    fn list(&self, sink: &mut FactSink<'_>, a: Node<'t>, scope: usize, mut s: Target) -> Result<(), ExtractError> {
        let at = if long(a) { s.call.at.clone() } else { a.byte_range() };
        if inner(a).kind() == "null_literal" {
            // Nothing is set.
            return Ok(());
        }
        let items = match self.items(a, scope, MAX_VALUE_DEPTH) {
            Ok(items) => items,
            Err(why) => {
                let unknown = Name {
                    text: Err(why),
                    via: Via::Literal,
                    sure: true,
                    at: at.clone(),
                };
                return self.names(sink, &s, vec![unknown], &at);
            }
        };
        if items.held {
            s.call.confidence = weaker(s.call.confidence, Confidence::Inferred);
        }
        s.open = items.of.len() > MAX_ITEMS;
        let held = items.held;
        let mut names = Vec::new();
        for (n, scope) in items.of.into_iter().take(MAX_ITEMS) {
            // A list that two calls share is two uses: each at its call.
            let at = if held {
                at.clone()
            } else if long(n) {
                s.call.at.clone()
            } else {
                n.byte_range()
            };
            names.push(match self.argument(n, scope) {
                Value::Str { text, via, sure, .. } => Name {
                    text: Ok(text),
                    via,
                    sure,
                    at,
                },
                Value::Int { .. } => Name {
                    text: Err(UnresolvedReason::UnsupportedSyntax),
                    via: Via::Literal,
                    sure: true,
                    at,
                },
                Value::Unknown(why) => Name {
                    text: Err(why),
                    via: Via::Literal,
                    sure: true,
                    at,
                },
            });
        }
        self.names(sink, &s, names, &at)
    }

    /// States what a list holds: its versions or suites as one setting, each
    /// group as a use, and each element that is not known.
    fn names(
        &self,
        sink: &mut FactSink<'_>,
        s: &Target,
        names: Vec<Name>,
        at: &Range<usize>,
    ) -> Result<(), ExtractError> {
        let is_known = |n: &Name| {
            n.text.as_ref().is_ok_and(|t| match s.list {
                ListOf::Versions => jsse::version(t).is_some(),
                ListOf::Suites => jsse::is_suite(t),
                ListOf::Groups => jsse::group(t).is_some(),
            })
        };
        let hello = |n: &Name| s.list == ListOf::Versions && n.text.as_deref() == Ok(jsse::HELLO);
        let (found, rest): (Vec<Name>, Vec<Name>) = names.into_iter().partition(&is_known);
        if found.is_empty() && !s.certain {
            return Ok(());
        }
        let whole = rest.is_empty() && !s.open && found.iter().all(|n| n.sure);
        let mut call = Call {
            confidence: if whole {
                s.call.confidence
            } else {
                weaker(s.call.confidence, Confidence::Inferred)
            },
            import: s.call.import.clone(),
            at: s.call.at.clone(),
            symbol: s.call.symbol.clone(),
            list: None,
            language: s.call.language,
            provider: s.call.provider,
        };
        let texts: Vec<&str> = found.iter().filter_map(|n| n.text.as_deref().ok()).collect();
        match s.list {
            _ if found.is_empty() => {}
            ListOf::Versions => {
                let mut versions: Vec<ProtocolVersion> = Vec::new();
                for v in texts.iter().filter_map(|t| jsse::version(t)) {
                    if !versions.contains(&v) {
                        versions.push(v);
                    }
                }
                push_tls_list(sink, &call, at, Setting::Versions, versions)?;
            }
            ListOf::Suites => push_tls_suites(sink, &call, at, &texts)?,
            ListOf::Groups => {
                let mut seen = BTreeSet::new();
                for n in found
                    .iter()
                    .filter(|n| seen.insert((n.at.start, n.text.as_deref().ok())))
                {
                    call.confidence = if n.sure {
                        s.call.confidence
                    } else {
                        Confidence::Inferred
                    };
                    if let Some(x) = n.text.as_deref().ok().and_then(|t| group(t, n, call.confidence)) {
                        push_tls_use(sink, &call, x)?;
                    }
                }
            }
        }
        for n in rest.iter().filter(|n| !hello(n)) {
            // One place says once that something there is not known.
            let place = (n.at.start, n.text.as_deref().unwrap_or("").to_owned());
            if !self.unknown.borrow_mut().insert(place) {
                continue;
            }
            let why = n
                .text
                .as_ref()
                .err()
                .copied()
                .unwrap_or(UnresolvedReason::UnsupportedSyntax);
            let role = if s.list == ListOf::Groups {
                known(Role::KeyEstablishment, Via::Import, s.call.confidence)
            } else {
                Resolved::unknown(UnresolvedReason::Ambiguous)
            };
            let mut x = unresolved(why, role, n.at.clone());
            if let Ok(t) = &n.text {
                text_param(&mut x.params, "name", t, n.via, s.call.confidence);
            }
            push_tls_use(sink, &s.call, x)?;
        }
        Ok(())
    }

    /// The elements of an array or of a `List.of(…)`, as far as the file
    /// shows them.
    fn items(&self, n: Node<'t>, scope: usize, depth: u32) -> Result<Items<'t>, UnresolvedReason> {
        let n = inner(n);
        if depth == 0 || !self.spend() {
            return Err(UnresolvedReason::LimitExceeded);
        }
        let dynamic = UnresolvedReason::DynamicValue;
        let here = |of: Vec<Node<'t>>| Items {
            of: of.into_iter().map(|x| (x, scope)).collect(),
            held: false,
        };
        match n.kind() {
            "array_creation_expression" => self.items(n.child_by_field_name("value").ok_or(dynamic)?, scope, depth - 1),
            "array_initializer" => Ok(here(children(n))),
            "identifier" | "field_access" => {
                let (init, scope, _) = self.constant(n, scope)?;
                let name = n.child_by_field_name("field").unwrap_or(n);
                if self.elements_set.contains(self.text(name)) {
                    return Err(dynamic);
                }
                if self.held.get() == 0 {
                    return Err(UnresolvedReason::LimitExceeded);
                }
                let mut items = self.items(init, scope, depth - 1)?;
                if !self.take_held(items.of.len()) {
                    return Err(UnresolvedReason::LimitExceeded);
                }
                items.held = true;
                Ok(items)
            }
            "method_invocation" => {
                let object = n.child_by_field_name("object").ok_or(dynamic)?;
                let method = n.child_by_field_name("name").map_or("", |x| self.text(x));
                if method == "toArray" {
                    return self.items(object, scope, depth - 1);
                }
                let made = matches!(
                    (self.text_of(object), method),
                    ("List" | "Set", "of") | ("Arrays", "asList") | ("Collections", "singletonList" | "singleton")
                );
                let args = arguments(n);
                match args.as_slice() {
                    _ if !made => Err(dynamic),
                    // `Arrays.asList(NAMES)`: the array's elements.
                    [only] if inner(*only).kind() != "string_literal" => {
                        self.items(*only, scope, depth - 1).or_else(|_| Ok(here(args)))
                    }
                    _ => Ok(here(args)),
                }
            }
            _ => Err(dynamic),
        }
    }
}

fn children(n: Node<'_>) -> Vec<Node<'_>> {
    let mut c = n.walk();
    n.named_children(&mut c)
        .filter(|x| !x.kind().ends_with("_comment"))
        // One more, so that it shows.
        .take(MAX_ITEMS + 1)
        .collect()
}

fn group(name: &str, n: &Name, confidence: Confidence) -> Option<Found> {
    let g = jsse::group(name)?;
    let mut x = unresolved(
        UnresolvedReason::DynamicValue,
        known(Role::KeyEstablishment, Via::Import, confidence),
        n.at.clone(),
    );
    x.algorithm = known(alg(g.id), n.via, confidence);
    x.confidence = confidence;
    text_param(&mut x.params, "name", name, n.via, confidence);
    if let Some(b) = g.bits {
        x.params
            .insert(param("key-bits"), known(ParamValue::Int(b), n.via, confidence));
    }
    if let Some(c) = &g.curve {
        text_param(&mut x.params, "curve", c, n.via, confidence);
    }
    Some(x)
}
