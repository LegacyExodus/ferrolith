//! The `oxc` path (ADR-0012 decision 1): parse, build `oxc_semantic`, then
//! walk its flat node list (no recursion of our own) for calls whose callee
//! resolves, through bindings, to `node:crypto` or `SubtleCrypto`.
//!
//! **Resolution** follows what the bytes prove, nothing else:
//! - `import … from "crypto"` or `"node:crypto"` (default, namespace, named,
//!   renamed), `require("crypto")` with `require` unbound, `import x =
//!   require("crypto")`, and `await import("crypto")`;
//! - destructuring of those, nested (`const { webcrypto: { subtle } } = …`);
//! - `const` aliases, and `let`/`var` never written again, up to
//!   [`MAX_HOPS`] links;
//! - the WebCrypto global: unbound `crypto`, or `globalThis`, `window`,
//!   `self` or `global` `.crypto`;
//! - property paths: `.webcrypto`, `.subtle`, then a function.
//!
//! A call that resolves is `proven`. A distinctive Node function name
//! (`createHash`, …) on a receiver that does not resolve, such as a
//! parameter, is `inferred`; so is a Node function on the WebCrypto global.

#![expect(
    clippy::wildcard_enum_match_arm,
    reason = "oxc's AST enums have dozens of variants; this module reads a few and treats every other as no crypto call, or an unknown value"
)]

use crate::emit::{Arg, Call, Family, Parser};
use fx_core::{Confidence, UnresolvedReason, Via};
use oxc_allocator::Allocator;
use oxc_ast::AstKind;
use oxc_ast::ast::{
    Argument, BindingPattern, CallExpression, Expression, ModuleExportName, ObjectPropertyKind, PropertyKey,
    TSModuleReference,
};
use oxc_parser::{ParseOptions, Parser as OxcParser};
use oxc_semantic::SymbolId;
use oxc_semantic::{Semantic, SemanticBuilder};
use oxc_span::{GetSpan, SourceType, Span};
use std::ops::Range;

/// The longest chain of aliases followed. Real code uses one or two.
pub(crate) const MAX_HOPS: u32 = 16;

/// Why oxc did not read the file.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum NoTree {
    /// oxc stopped with a fatal error and returned no program.
    Fatal,
}

/// What oxc found: the calls, and the number of AST nodes (for `max_nodes`).
pub(crate) struct Found {
    pub(crate) calls: Vec<Call>,
    pub(crate) nodes: u64,
}

/// Parses `src` (the file's view, as text) and returns the calls it makes.
pub(crate) fn calls(src: &str, source_type: SourceType) -> Result<Found, NoTree> {
    let alloc = Allocator::default();
    let options = ParseOptions {
        // CommonJS allows a top-level `return` (ADR-0012 decision 1).
        allow_return_outside_function: true,
        ..ParseOptions::default()
    };
    let ret = OxcParser::new(&alloc, src, source_type).with_options(options).parse();
    if ret.fatal_error {
        return Err(NoTree::Fatal);
    }
    let semantic = SemanticBuilder::new()
        .with_build_nodes(true)
        .build(&ret.program)
        .semantic;
    let r = Resolver {
        s: &semantic,
        budget: std::cell::Cell::new(MAX_VALUE_NODES),
    };
    let mut calls = Vec::new();
    for node in semantic.nodes().iter() {
        if let AstKind::CallExpression(call) = node.kind()
            && let Some(c) = r.call(call)
        {
            calls.push(c);
        }
    }
    Ok(Found {
        calls,
        nodes: u64::try_from(semantic.nodes().len()).unwrap_or(u64::MAX),
    })
}

/// What an expression is, as far as the crypto APIs go.
#[derive(Clone, Copy, Debug)]
enum Origin {
    /// The `node:crypto` module.
    NodeModule,
    /// A `Crypto` object: the WebCrypto global or `node:crypto`'s `webcrypto`.
    CryptoObject,
    /// `globalThis`, `window`, `self` or `global`.
    GlobalObject,
    /// A `SubtleCrypto`.
    Subtle,
    /// A function of a family. `true`: the family is only inferred (a Node
    /// function on the WebCrypto global).
    Func(Family, &'static crate::api::Func, bool),
}

/// An origin and the place that bound it, if any.
type Resolved = (Origin, Option<Range<usize>>);

struct Resolver<'s, 'a> {
    s: &'s Semantic<'a>,
    /// Values left to read for the current argument ([`MAX_VALUE_NODES`]).
    budget: std::cell::Cell<u32>,
}

/// The most values read for one argument. An algorithm object needs a few
/// dozen; constants that each repeat the last one four times would
/// otherwise grow 4^n.
pub(crate) const MAX_VALUE_NODES: u32 = 256;

/// The deepest destructuring pattern followed.
const MAX_PATTERN_DEPTH: u32 = 64;

fn span(s: Span) -> Range<usize> {
    s.start as usize..s.end as usize
}

fn is_crypto_module(name: &str) -> bool {
    name == "crypto" || name == "node:crypto"
}

fn module_export_name<'b>(n: &'b ModuleExportName<'_>) -> &'b str {
    match n {
        ModuleExportName::IdentifierName(i) => i.name.as_str(),
        ModuleExportName::IdentifierReference(i) => i.name.as_str(),
        ModuleExportName::StringLiteral(s) => s.value.as_str().unwrap_or(""),
    }
}

fn project(o: Origin, prop: &str) -> Option<Origin> {
    Some(match (o, prop) {
        (Origin::NodeModule, "webcrypto") => Origin::CryptoObject,
        (Origin::NodeModule | Origin::CryptoObject, "subtle") => Origin::Subtle,
        (Origin::GlobalObject, "crypto") => Origin::CryptoObject,
        (Origin::NodeModule, f) => Origin::Func(Family::Node, Family::Node.func(f)?, false),
        (Origin::CryptoObject, f) => Origin::Func(Family::Node, Family::Node.func(f)?, true),
        (Origin::Subtle, f) => Origin::Func(Family::Subtle, Family::Subtle.func(f)?, false),
        _ => return None,
    })
}

impl<'a> Resolver<'_, 'a> {
    fn call(&self, call: &CallExpression<'a>) -> Option<Call> {
        let callee = call.callee.get_inner_expression();
        let (origin, binding, receiver_last) = match callee {
            Expression::StaticMemberExpression(m) => {
                let name = m.property.name.as_str();
                match self
                    .origin(&m.object, 0)
                    .and_then(|(o, b)| Some((project(o, name)?, b)))
                {
                    Some((o, b)) => (Some(o), b, None),
                    // A receiver this file defines without the API is not the API.
                    None if self.is_local(&m.object, name) => return None,
                    None => (None, None, Some((name, last_name(&m.object)))),
                }
            }
            Expression::ComputedMemberExpression(m) => {
                let name = static_string(&m.expression)?;
                match self
                    .origin(&m.object, 0)
                    .and_then(|(o, b)| Some((project(o, &name)?, b)))
                {
                    Some((o, b)) => (Some(o), b, None),
                    None => return None,
                }
            }
            Expression::Identifier(id) => match self.origin(callee, 0) {
                Some((o @ Origin::Func(..), b)) => (Some(o), b, None),
                // A bare distinctive name that does not resolve (a wrapper
                // module's export, a parameter): inferred, as in the fallback.
                // A function defined in this file is not: its own calls are found.
                _ if !self.is_local(callee, "") => (None, None, Some((id.name.as_str(), None))),
                _ => return None,
            },
            _ => return None,
        };
        let (family, func, confidence) = match (origin, receiver_last) {
            (Some(Origin::Func(family, func, inferred)), _) => (
                family,
                func,
                if inferred {
                    Confidence::Inferred
                } else {
                    Confidence::Proven
                },
            ),
            (None, Some((name, last))) => {
                // An unknown receiver: a distinctive Node name, or a `subtle` method on
                // something named `subtle`.
                if let Some(f) = Family::Node.func(name).filter(|f| f.distinctive) {
                    (Family::Node, f, Confidence::Inferred)
                } else if last == Some("subtle") {
                    (Family::Subtle, Family::Subtle.func(name)?, Confidence::Inferred)
                } else {
                    return None;
                }
            }
            _ => return None,
        };
        let args = call.arguments.iter().map(|a| self.argument(a)).collect();
        Some(Call {
            family,
            func,
            confidence,
            parser: Parser::Oxc,
            call: span(call.span),
            binding,
            args,
        })
    }

    /// What `e` is, following bindings up to [`MAX_HOPS`].
    fn origin(&self, e: &Expression<'a>, hops: u32) -> Option<Resolved> {
        if hops > MAX_HOPS {
            return None;
        }
        match e.get_inner_expression() {
            Expression::Identifier(id) => {
                let reference = id.reference_id.get()?;
                match self.s.scoping().get_reference(reference).symbol_id() {
                    None => match id.name.as_str() {
                        "crypto" => Some((Origin::CryptoObject, None)),
                        "globalThis" | "window" | "self" | "global" => Some((Origin::GlobalObject, None)),
                        _ => None,
                    },
                    Some(symbol) => self.symbol(symbol, hops + 1),
                }
            }
            Expression::StaticMemberExpression(m) => {
                let (o, b) = self.origin(&m.object, hops + 1)?;
                Some((project(o, m.property.name.as_str())?, b))
            }
            Expression::ComputedMemberExpression(m) => {
                let (o, b) = self.origin(&m.object, hops + 1)?;
                Some((project(o, &static_string(&m.expression)?)?, b))
            }
            Expression::CallExpression(c) if self.is_require_of_crypto(c) || self.is_builtin_crypto(c) => {
                Some((Origin::NodeModule, Some(span(c.span))))
            }
            Expression::AwaitExpression(a) => match a.argument.get_inner_expression() {
                Expression::ImportExpression(i) if static_string(&i.source).is_some_and(|m| is_crypto_module(&m)) => {
                    Some((Origin::NodeModule, Some(span(i.span))))
                }
                _ => None,
            },
            _ => None,
        }
    }

    /// Whether `e` names something this file defines that is not the API:
    /// a function or class, or a binding never written again whose value is
    /// a function, a class, a literal, or an object whose `method` is its own
    /// function (or absent, with no spread). `method` is empty for a bare call.
    fn is_local(&self, e: &Expression<'a>, method: &str) -> bool {
        let Expression::Identifier(id) = e.get_inner_expression() else {
            return false;
        };
        let Some(sym) = id
            .reference_id
            .get()
            .and_then(|r| self.s.scoping().get_reference(r).symbol_id())
        else {
            return false;
        };
        match self.s.symbol_declaration(sym).kind() {
            AstKind::Function(_) | AstKind::Class(_) => true,
            AstKind::VariableDeclarator(d) if !self.s.scoping().symbol_is_mutated(sym) => {
                let (BindingPattern::BindingIdentifier(_), Some(init)) = (&d.id, &d.init) else {
                    return false;
                };
                match init.get_inner_expression() {
                    Expression::ArrowFunctionExpression(_)
                    | Expression::FunctionExpression(_)
                    | Expression::ClassExpression(_)
                    | Expression::StringLiteral(_)
                    | Expression::NumericLiteral(_)
                    | Expression::TemplateLiteral(_)
                    | Expression::ArrayExpression(_) => true,
                    Expression::ObjectExpression(o) if !method.is_empty() => {
                        let mut own = None;
                        for p in &o.properties {
                            match p {
                                ObjectPropertyKind::SpreadProperty(_) => return false,
                                ObjectPropertyKind::ObjectProperty(p) => {
                                    if property_name(&p.key).as_deref() == Some(method) {
                                        own = Some(matches!(
                                            p.value.get_inner_expression(),
                                            Expression::ArrowFunctionExpression(_) | Expression::FunctionExpression(_)
                                        ));
                                    }
                                }
                                ObjectPropertyKind::MethodProperty(m) => {
                                    if property_name(&m.key).as_deref() == Some(method) {
                                        own = Some(true);
                                    }
                                }
                            }
                        }
                        own.unwrap_or(true)
                    }
                    _ => false,
                }
            }
            _ => false,
        }
    }

    /// `process.getBuiltinModule("crypto")` with `process` not bound in the file.
    fn is_builtin_crypto(&self, c: &CallExpression<'a>) -> bool {
        let Expression::StaticMemberExpression(m) = c.callee.get_inner_expression() else {
            return false;
        };
        let Expression::Identifier(obj) = &m.object else {
            return false;
        };
        let unbound = obj
            .reference_id
            .get()
            .is_some_and(|r| self.s.scoping().get_reference(r).symbol_id().is_none());
        obj.name == "process"
            && unbound
            && m.property.name == "getBuiltinModule"
            && c.arguments
                .first()
                .and_then(Argument::as_expression)
                .and_then(static_string)
                .is_some_and(|n| is_crypto_module(&n))
    }

    /// `require("crypto")` with `require` not bound in the file.
    fn is_require_of_crypto(&self, c: &CallExpression<'a>) -> bool {
        let Expression::Identifier(callee) = &c.callee else {
            return false;
        };
        let unbound = callee
            .reference_id
            .get()
            .is_some_and(|r| self.s.scoping().get_reference(r).symbol_id().is_none());
        callee.name == "require"
            && unbound
            && c.arguments.len() == 1
            && c.arguments
                .first()
                .and_then(Argument::as_expression)
                .and_then(static_string)
                .is_some_and(|m| is_crypto_module(&m))
    }

    /// What a symbol is bound to.
    fn symbol(&self, symbol: SymbolId, hops: u32) -> Option<Resolved> {
        let scoping = self.s.scoping();
        let decl = self.s.symbol_declaration(symbol);
        match decl.kind() {
            AstKind::ImportSpecifier(spec) => {
                let AstKind::ImportDeclaration(d) = self.s.nodes().parent_kind(decl.id()) else {
                    return None;
                };
                let m = d.source.value.as_str()?;
                is_crypto_module(m).then_some(())?;
                let name = module_export_name(&spec.imported);
                Some((project(Origin::NodeModule, name)?, Some(span(d.span))))
            }
            AstKind::ImportDefaultSpecifier(_) | AstKind::ImportNamespaceSpecifier(_) => {
                let AstKind::ImportDeclaration(d) = self.s.nodes().parent_kind(decl.id()) else {
                    return None;
                };
                is_crypto_module(d.source.value.as_str()?).then_some((Origin::NodeModule, Some(span(d.span))))
            }
            AstKind::TSImportEqualsDeclaration(d) => match &d.module_reference {
                TSModuleReference::ExternalModuleReference(r) if is_crypto_module(r.expression.value.as_str()?) => {
                    Some((Origin::NodeModule, Some(span(d.span))))
                }
                _ => None,
            },
            AstKind::VariableDeclarator(d) => {
                // A binding written again later could hold anything.
                if scoping.symbol_is_mutated(symbol) {
                    return None;
                }
                let init = d.init.as_ref()?;
                let path = path_to(&d.id, symbol, &mut Vec::new(), 0)?;
                let (mut o, b) = self.origin(init, hops)?;
                for key in path {
                    o = project(o, &key)?;
                }
                let b = b.or_else(|| Some(span(d.span)));
                Some((o, b))
            }
            _ => None,
        }
    }

    /// An argument's value, as far as the bytes tell.
    fn argument(&self, a: &Argument<'a>) -> Arg {
        self.budget.set(MAX_VALUE_NODES);
        match a.as_expression() {
            Some(e) => self.value(e, span(e.span()), 0),
            None => Arg::Unknown {
                reason: UnresolvedReason::DynamicValue,
                at: span(a.span()),
            },
        }
    }

    /// The value of `e`, reported at `at` (the place it is used).
    fn value(&self, e: &Expression<'a>, at: Range<usize>, hops: u32) -> Arg {
        let via = if hops == 0 { Via::Literal } else { Via::Constant };
        let unknown = |reason| Arg::Unknown { reason, at: at.clone() };
        if hops > MAX_HOPS {
            return unknown(UnresolvedReason::DynamicValue);
        }
        match self.budget.get().checked_sub(1) {
            Some(left) => self.budget.set(left),
            None => return unknown(UnresolvedReason::LimitExceeded),
        }
        match e.get_inner_expression() {
            Expression::StringLiteral(s) => match s.value.as_str() {
                Some(t) => Arg::Str {
                    text: t.to_owned(),
                    at,
                    via,
                },
                None => unknown(UnresolvedReason::UnsupportedSyntax),
            },
            Expression::TemplateLiteral(t) => match t.single_quasi().and_then(|q| q.as_str()) {
                Some(text) => Arg::Str {
                    text: text.to_owned(),
                    at,
                    via,
                },
                None => unknown(UnresolvedReason::DynamicValue),
            },
            // Decimal integers as written; no float is read (D7).
            Expression::NumericLiteral(n) => {
                match n.raw.as_ref().and_then(|r| r.replace('_', "").parse::<u64>().ok()) {
                    Some(value) => Arg::Int { value, at, via },
                    None => unknown(UnresolvedReason::UnsupportedSyntax),
                }
            }
            Expression::NullLiteral(_) => Arg::Null { at },
            Expression::UnaryExpression(u) if e.is_void_0() || u.operator.as_str() == "void" => Arg::Null { at },
            Expression::ObjectExpression(o) => {
                let mut props = Vec::new();
                let mut open = false;
                for p in &o.properties {
                    match p {
                        ObjectPropertyKind::ObjectProperty(p) => match property_name(&p.key) {
                            Some(k) => {
                                // Through a constant, the use site: two calls
                                // passing one object give a fact each, not one span twice.
                                let at = if hops == 0 { span(p.value.span()) } else { at.clone() };
                                props.push((k, self.value(&p.value, at, hops)));
                            }
                            None => open = true,
                        },
                        // A spread, or a method (never an algorithm name).
                        ObjectPropertyKind::SpreadProperty(_) | ObjectPropertyKind::MethodProperty(_) => open = true,
                    }
                }
                Arg::Obj { props, at, open }
            }
            Expression::Identifier(id) => {
                let symbol = id
                    .reference_id
                    .get()
                    .and_then(|r| self.s.scoping().get_reference(r).symbol_id());
                let Some(symbol) = symbol else {
                    return if id.name == "undefined" {
                        Arg::Null { at }
                    } else {
                        unknown(UnresolvedReason::DynamicValue)
                    };
                };
                if self.s.scoping().symbol_is_mutated(symbol) {
                    return unknown(UnresolvedReason::DynamicValue);
                }
                match self.s.symbol_declaration(symbol).kind() {
                    AstKind::VariableDeclarator(d) => match (&d.id, &d.init) {
                        (BindingPattern::BindingIdentifier(_), Some(init)) => self.value(init, at, hops + 1),
                        _ => unknown(UnresolvedReason::DynamicValue),
                    },
                    AstKind::ImportSpecifier(_) | AstKind::ImportDefaultSpecifier(_) => {
                        // A value from another module: not followed (cross-file, v0.2).
                        unknown(UnresolvedReason::UnresolvedImport)
                    }
                    _ => unknown(UnresolvedReason::DynamicValue),
                }
            }
            _ => unknown(UnresolvedReason::DynamicValue),
        }
    }
}

/// The keys from a pattern's root to the binding of `symbol`
/// (`{ webcrypto: { subtle } }` gives `["webcrypto", "subtle"]`). Array
/// patterns and computed keys are not followed.
fn path_to(p: &BindingPattern<'_>, symbol: SymbolId, keys: &mut Vec<String>, depth: u32) -> Option<Vec<String>> {
    if depth > MAX_PATTERN_DEPTH {
        return None;
    }
    match p {
        BindingPattern::BindingIdentifier(b) => (b.symbol_id.get() == Some(symbol)).then(|| keys.clone()),
        BindingPattern::AssignmentPattern(a) => path_to(&a.left, symbol, keys, depth + 1),
        BindingPattern::ObjectPattern(o) => {
            for prop in &o.properties {
                let Some(k) = property_name(&prop.key) else {
                    continue;
                };
                keys.push(k);
                if let Some(found) = path_to(&prop.value, symbol, keys, depth + 1) {
                    return Some(found);
                }
                keys.pop();
            }
            None
        }
        BindingPattern::ArrayPattern(_) => None,
    }
}

/// A property key's name when it is static.
fn property_name(k: &PropertyKey<'_>) -> Option<String> {
    k.static_name().and_then(|n| n.as_str().map(str::to_owned))
}

/// A string the expression always is: a literal or a template without substitutions.
fn static_string(e: &Expression<'_>) -> Option<String> {
    match e.get_inner_expression() {
        Expression::StringLiteral(s) => s.value.as_str().map(str::to_owned),
        Expression::TemplateLiteral(t) => t.single_quasi().and_then(|q| q.as_str()).map(str::to_owned),
        _ => None,
    }
}

/// The last name in a receiver: `subtle` in `this.subtle` or `subtle`.
fn last_name<'b>(e: &'b Expression<'_>) -> Option<&'b str> {
    match e.get_inner_expression() {
        Expression::Identifier(i) => Some(i.name.as_str()),
        Expression::StaticMemberExpression(m) => Some(m.property.name.as_str()),
        _ => None,
    }
}
