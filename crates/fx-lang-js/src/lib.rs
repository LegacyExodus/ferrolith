//! JavaScript and TypeScript source (QUEUE B-07, ADR-0012): calls to
//! `node:crypto` and WebCrypto's `SubtleCrypto`, as `crypto-use` facts.
//!
//! | Path | When | Bindings | Facts |
//! |---|---|---|---|
//! | `oxc` + `oxc_semantic` | the file passes the guard and oxc returns a tree | resolved: imports, `require`, destructuring, `const` aliases | `proven`; `inferred` for a distinctive name on an unresolved receiver |
//! | tree-sitter (fallback) | otherwise | none | `inferred`; the file is listed `parser-fallback` |
//!
//! **The guard** (ADR-0012 decision 1), all three:
//! - **size:** at most [`MAX_OXC_BYTES`];
//! - **stack:** the file runs on a stack of [`STACK_PER_BYTE`] bytes per
//!   source byte, plus [`BASE_STACK`]. The extractor states it through
//!   [`Extractor::stack_bytes`] and the pipeline provides it; `extract`
//!   itself starts no thread (the extractor contract);
//! - **time:** byte-scan bracket depth at most [`MAX_BRACKET_DEPTH`], which
//!   bounds oxc's quadratic nested parentheses.
//!
//! **Facts.** One `crypto-use` per algorithm a call states, at the argument
//! that states it (or the call, when the function fixes it): the registry
//! id, the role, `name` as written, and `mode`, `hash`, `key-bits`, `curve`
//! or `padding` when the call states them. A value the bytes do not fix
//! (a parameter, a computed string) is unresolved with its reason, never
//! guessed (ADR-0001). An EC key pair gives two `candidate` facts, ECDSA and
//! ECDH, because the key may do either. `context` is unresolved
//! (`no-context-signal`): source code rarely says which protocol it serves.
//!
//! **Budgets** (R12): `max_bytes` before parsing; `max_nodes` over the AST
//! (oxc) or the walk (tree-sitter). `max_depth` does not apply: source
//! nests deeper than configurations (p99.9 194 brackets), and the guard
//! bounds recursion instead.
//!
//! **Not covered yet:** `tls` and `https` options (`ciphers`, `ecdhCurve`,
//! `minVersion`), key objects (`createPrivateKey`), npm libraries
//! (`node-forge`, `jose`, `@noble/*`), and values from other files.

mod api;
mod emit;
mod oxc;
mod tree;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use fx_core::{ExtractError, Extractor, ExtractorId, FactSink, FileInput, LimitKind, Limits};
use oxc_span::SourceType;
use std::sync::OnceLock;
use tree::Grammar;

/// The largest file oxc parses (ADR-0012).
pub const MAX_OXC_BYTES: usize = 256 << 10;

/// The deepest byte-scan bracket nesting oxc parses (ADR-0012): nested
/// parentheses cost oxc time quadratic in their depth.
pub const MAX_BRACKET_DEPTH: usize = 1_000;

/// Stack per source byte for recursion without brackets (ADR-0012): 2.3
/// times the worst measured in release builds (661, TypeScript open
/// generics, `tests/hostile.rs` `measure`). Debug builds only run tests;
/// their value is proven by the hostile suite, not measured shape by shape.
pub const STACK_PER_BYTE: u64 = if cfg!(debug_assertions) { 6_144 } else { 1_536 };

/// Stack for bracketed nesting, which the guard caps at
/// [`MAX_BRACKET_DEPTH`] levels whatever the file's size: release builds
/// measured at most 1.45 MB for 1,000 levels (`ts-tuple-open`), so 4 MiB
/// is 2.9 times that. Debug builds: 32 MiB.
pub const BASE_STACK: u64 = if cfg!(debug_assertions) { 32 << 20 } else { 4 << 20 };

/// The extractor.
#[derive(Debug)]
pub struct JsSource;

/// Every extractor in this crate.
pub static EXTRACTORS: &[&dyn Extractor] = &[&JsSource];

fn grammar(path: &str) -> Option<(Grammar, SourceType)> {
    let ext = path.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase())?;
    // oxc's own reading of the extension. A `.js` or `.jsx` file is a module
    // only if it uses module syntax (CommonJS is still common); `.cjs` is a script.
    let st = SourceType::from_extension(&ext).ok()?;
    let st = match ext.as_str() {
        "js" | "jsx" => st.with_unambiguous(true),
        "cjs" => st.with_script(true),
        _ => st,
    };
    Some(match ext.as_str() {
        "js" | "cjs" | "mjs" | "jsx" => (Grammar::JavaScript, st),
        "ts" | "mts" | "cts" => (Grammar::TypeScript, st),
        "tsx" => (Grammar::Tsx, st),
        _ => return None,
    })
}

/// The file gate: some name the API map can match must appear (no case).
/// Every way to reach `node:crypto` or `SubtleCrypto` spells `crypto` or
/// `subtle`, and every inferred match is a distinctive function name.
fn gate() -> &'static AhoCorasick {
    static GATE: OnceLock<AhoCorasick> = OnceLock::new();
    GATE.get_or_init(|| {
        AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .match_kind(MatchKind::LeftmostFirst)
            .build(api::gate_terms())
            .expect("a valid gate")
    })
}

/// Byte-scan bracket depth (ADR-0012): every `(`, `[`, `{`, strings and
/// comments included. It may overcount, which only sends a file to the
/// fallback; it never undercounts.
fn bracket_depth(bytes: &[u8]) -> usize {
    let (mut d, mut max) = (0usize, 0usize);
    for &b in bytes {
        match b {
            b'(' | b'[' | b'{' => {
                d += 1;
                max = max.max(d);
            }
            b')' | b']' | b'}' => d = d.saturating_sub(1),
            _ => {}
        }
    }
    max
}

/// Whether oxc may parse these bytes (size and time; the stack is the pipeline's).
fn guard_passes(bytes: &[u8]) -> bool {
    bytes.len() <= MAX_OXC_BYTES && bracket_depth(bytes) <= MAX_BRACKET_DEPTH
}

impl Extractor for JsSource {
    fn id(&self) -> ExtractorId {
        ExtractorId::new("lang-js").expect("a valid id")
    }

    fn version(&self) -> u32 {
        // Counting starts at 2 (A-64, `fx-cli/tests/extractor_versions.rs`).
        2
    }

    fn accepts(&self, file: &FileInput<'_>) -> bool {
        file.is_text() && grammar(file.path().as_str()).is_some() && gate().is_match(file.bytes())
    }

    fn stack_bytes(&self, file: &FileInput<'_>) -> u64 {
        let bytes = file.bytes();
        if guard_passes(bytes) {
            BASE_STACK + STACK_PER_BYTE * u64::try_from(bytes.len()).unwrap_or(u64::MAX)
        } else {
            0
        }
    }

    fn extract(&self, sink: &mut FactSink<'_>, limits: &Limits) -> Result<(), ExtractError> {
        let file = sink.file();
        let bytes = file.bytes();
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > limits.max_bytes {
            return Err(ExtractError::LimitExceeded(LimitKind::Bytes));
        }
        let Some((grammar, source_type)) = grammar(file.path().as_str()) else {
            return Ok(());
        };
        let Ok(src) = std::str::from_utf8(bytes) else {
            let at = std::str::from_utf8(bytes).err().map_or(0, |e| e.valid_up_to());
            return Err(ExtractError::Malformed {
                at: u64::try_from(at).unwrap_or(u64::MAX),
            });
        };
        if guard_passes(bytes)
            && let Ok(found) = oxc::calls(src, source_type)
        {
            for c in &found.calls {
                c.emit(sink)?;
            }
            if found.nodes > limits.max_nodes {
                return Err(ExtractError::LimitExceeded(LimitKind::Nodes));
            }
            return Ok(());
        }
        let found = tree::calls(src, grammar, limits.max_nodes);
        for c in &found.calls {
            c.emit(sink)?;
        }
        if found.nodes_exceeded {
            return Err(ExtractError::LimitExceeded(LimitKind::Nodes));
        }
        // Read in full, by the fallback: listed as a notice (ADR-0012 decision 2).
        Err(ExtractError::Fallback)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_gate_holds_every_distinctive_name() {
        for f in api::NODE.iter().filter(|f| f.distinctive) {
            assert!(gate().is_match(f.name.as_bytes()), "{}", f.name);
        }
        assert!(gate().is_match(b"require('node:crypto')"));
        assert!(gate().is_match(b"x.SUBTLE.digest"));
        assert!(!gate().is_match(b"const h = x.digest('hex');"));
    }

    #[test]
    fn bracket_depth_counts_every_opener() {
        assert_eq!(bracket_depth(b"f(a[{}])"), 3);
        assert_eq!(bracket_depth(b"'((('"), 3, "strings count: it may only overcount");
        assert_eq!(bracket_depth(b")))((("), 3);
        assert!(guard_passes(&vec![b'('; MAX_BRACKET_DEPTH]));
        assert!(!guard_passes(&vec![b'('; MAX_BRACKET_DEPTH + 1]));
        assert!(guard_passes(&vec![b' '; MAX_OXC_BYTES]));
        assert!(!guard_passes(&vec![b' '; MAX_OXC_BYTES + 1]));
    }

    #[test]
    fn extensions_pick_the_grammar() {
        assert_eq!(grammar("a/b.ts").map(|g| g.0), Some(Grammar::TypeScript));
        assert_eq!(grammar("a/b.TSX").map(|g| g.0), Some(Grammar::Tsx));
        assert_eq!(grammar("a/b.cjs").map(|g| g.0), Some(Grammar::JavaScript));
        assert_eq!(grammar("a/b.json"), None);
        assert_eq!(grammar("Makefile"), None);
    }
}
