//! The fallback (ADR-0012 decision 2): tree-sitter JavaScript or
//! TypeScript, for a file outside the guard or one oxc returns no tree for.
//!
//! It walks the tree with a cursor, never recursing, so nesting costs no
//! stack. It sees syntax only: no scopes, so no binding is proven. A call is
//! recognized by its receiver and name, as in [`crate::oxc`]'s inferred
//! case, and every fact is `inferred`:
//! - `crypto.<f>` and `require("crypto").<f>` for a Node function;
//! - `<…>.subtle.<m>` or `subtle.<m>` for a `SubtleCrypto` method;
//! - a distinctive Node function name on any receiver, or called bare.
//!
//! Values are literals only (strings without escapes, decimal integers,
//! `null`, objects of those); anything else is unresolved.

use crate::emit::{Arg, Call, Family, Parser};
use fx_core::{Confidence, UnresolvedReason, Via};
use std::ops::Range;
use tree_sitter::{Node, Parser as TsParser, TreeCursor};

/// The deepest object nesting read in an argument (`{ hash: { name } }` is 2).
const MAX_VALUE_DEPTH: u32 = 4;

/// Which grammar.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Grammar {
    JavaScript,
    TypeScript,
    Tsx,
}

/// The calls tree-sitter finds, and whether the node budget ran out first.
pub(crate) struct Found {
    pub(crate) calls: Vec<Call>,
    pub(crate) nodes_exceeded: bool,
}

/// Parses `src` and returns the calls it makes, stopping after `max_nodes` nodes.
pub(crate) fn calls(src: &str, grammar: Grammar, max_nodes: u64) -> Found {
    let mut parser = TsParser::new();
    let language = match grammar {
        Grammar::JavaScript => tree_sitter_javascript::LANGUAGE.into(),
        Grammar::TypeScript => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
        Grammar::Tsx => tree_sitter_typescript::LANGUAGE_TSX.into(),
    };
    let mut found = Found {
        calls: Vec::new(),
        nodes_exceeded: false,
    };
    if parser.set_language(&language).is_err() {
        // A grammar built against another ABI: a build error, caught by the tests.
        return found;
    }
    // No cancellation flag or timeout is set, so a tree always comes back.
    let Some(tree) = parser.parse(src, None) else {
        return found;
    };
    let bytes = src.as_bytes();
    let mut cursor = tree.walk();
    let mut seen: u64 = 0;
    loop {
        seen += 1;
        if seen > max_nodes {
            found.nodes_exceeded = true;
            break;
        }
        let node = cursor.node();
        if node.kind() == "call_expression"
            && let Some(c) = call(node, bytes)
        {
            found.calls.push(c);
        }
        if !next(&mut cursor) {
            break;
        }
    }
    found
}

/// Pre-order step without recursion.
fn next(cursor: &mut TreeCursor<'_>) -> bool {
    if cursor.goto_first_child() {
        return true;
    }
    loop {
        if cursor.goto_next_sibling() {
            return true;
        }
        if !cursor.goto_parent() {
            return false;
        }
    }
}

fn text<'s>(n: Node<'_>, src: &'s [u8]) -> &'s str {
    n.utf8_text(src).unwrap_or("")
}

/// `x`, `(x)`, `x as T`, `x!`, `x satisfies T`: the expression inside.
fn inner(mut n: Node<'_>) -> Node<'_> {
    for _ in 0..MAX_VALUE_DEPTH * 4 {
        match n.kind() {
            "parenthesized_expression" | "as_expression" | "non_null_expression" | "satisfies_expression" => {
                match n.named_child(0) {
                    Some(c) => n = c,
                    None => break,
                }
            }
            _ => break,
        }
    }
    n
}

fn call(node: Node<'_>, src: &[u8]) -> Option<Call> {
    let function = inner(node.child_by_field_name("function")?);
    let (family, func) = match function.kind() {
        "member_expression" => {
            let name = text(function.child_by_field_name("property")?, src);
            let object = inner(function.child_by_field_name("object")?);
            let last = match object.kind() {
                "identifier" => Some(text(object, src)),
                "member_expression" => object.child_by_field_name("property").map(|p| text(p, src)),
                _ => None,
            };
            let node_receiver = last == Some("crypto") || is_require_of_crypto(object, src);
            if last == Some("subtle") {
                (Family::Subtle, Family::Subtle.func(name)?)
            } else {
                let f = Family::Node.func(name)?;
                if !(node_receiver || f.distinctive) {
                    return None;
                }
                (Family::Node, f)
            }
        }
        "identifier" => {
            let f = Family::Node.func(text(function, src)).filter(|f| f.distinctive)?;
            (Family::Node, f)
        }
        _ => return None,
    };
    let mut args = Vec::new();
    if let Some(list) = node.child_by_field_name("arguments") {
        let mut c = list.walk();
        for a in list.named_children(&mut c) {
            if a.kind() != "comment" {
                args.push(value(a, src, 0));
            }
        }
    }
    Some(Call {
        family,
        func,
        confidence: Confidence::Inferred,
        parser: Parser::TreeSitter,
        call: node.byte_range(),
        binding: None,
        args,
    })
}

fn is_require_of_crypto(n: Node<'_>, src: &[u8]) -> bool {
    if n.kind() != "call_expression" {
        return false;
    }
    let callee = n.child_by_field_name("function");
    let arg = n.child_by_field_name("arguments").and_then(|a| a.named_child(0));
    callee.is_some_and(|c| text(c, src) == "require")
        && arg.is_some_and(|a| matches!(string(a, src).as_deref(), Some("crypto" | "node:crypto")))
}

/// A string literal without escapes, or a template without substitutions.
fn string(n: Node<'_>, src: &[u8]) -> Option<String> {
    let t = text(n, src);
    match n.kind() {
        "string" | "template_string" if t.len() >= 2 && !t.contains('\\') && !t.contains("${") => {
            Some(t[1..t.len() - 1].to_owned())
        }
        _ => None,
    }
}

fn value(n: Node<'_>, src: &[u8], depth: u32) -> Arg {
    let n = inner(n);
    let at: Range<usize> = n.byte_range();
    let unknown = |reason| Arg::Unknown { reason, at: at.clone() };
    if depth > MAX_VALUE_DEPTH {
        return unknown(UnresolvedReason::DynamicValue);
    }
    match n.kind() {
        "string" | "template_string" => match string(n, src) {
            Some(text) => Arg::Str {
                text,
                at,
                via: Via::Literal,
            },
            None => unknown(UnresolvedReason::DynamicValue),
        },
        "number" => match text(n, src).replace('_', "").parse::<u64>() {
            Ok(value) => Arg::Int {
                value,
                at,
                via: Via::Literal,
            },
            Err(_) => unknown(UnresolvedReason::UnsupportedSyntax),
        },
        "null" | "undefined" => Arg::Null { at },
        "identifier" if text(n, src) == "undefined" => Arg::Null { at },
        "object" => {
            let mut props = Vec::new();
            let mut open = false;
            let mut c = n.walk();
            for p in n.named_children(&mut c) {
                match p.kind() {
                    "pair" => {
                        let key = p.child_by_field_name("key").and_then(|k| match k.kind() {
                            "property_identifier" => Some(text(k, src).to_owned()),
                            "string" => string(k, src),
                            _ => None,
                        });
                        match (key, p.child_by_field_name("value")) {
                            (Some(k), Some(v)) => props.push((k, value(v, src, depth + 1))),
                            _ => open = true,
                        }
                    }
                    "comment" => {}
                    // A shorthand `{ name }` names a variable the fallback cannot read.
                    "shorthand_property_identifier" => props.push((
                        text(p, src).to_owned(),
                        Arg::Unknown {
                            reason: UnresolvedReason::DynamicValue,
                            at: p.byte_range(),
                        },
                    )),
                    _ => open = true,
                }
            }
            Arg::Obj { props, at, open }
        }
        _ => unknown(UnresolvedReason::DynamicValue),
    }
}
