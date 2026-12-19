//! Source languages read with tree-sitter (QUEUE B-07b, ADR-0012 decision 3).
//! One language so far: Java, through the Java Cryptography Architecture
//! (JCA): every `X.getInstance("name")` of `java.security` and
//! `javax.crypto`, as `crypto-use` facts.
//!
//! **What proves a call.** tree-sitter gives syntax, not types, but Java says
//! enough in one file: an explicit `import javax.crypto.Cipher`, or the full
//! name at the call, fixes which class `Cipher` is. Such a call is `proven`.
//! `import javax.crypto.*` is `inferred`: a class of the file's own package
//! would win over it. Without any import the class cannot be the JCA's, so
//! there is no fact; nor when the file declares or imports another class of
//! that name.
//!
//! **What proves a name.** A string, or a constant of the same file whose
//! binding is certain by Java's scope rules. A parameter, a call, or a
//! constant of another file is unresolved with its reason (ADR-0001).
//!
//! **Key sizes** come from the generator's one `initialize` or `init`, when
//! the variable is given one generator and sized once. They are `inferred`:
//! the order of the statements is not checked.
//!
//! **A file with a syntax error** is read as far as tree-sitter recovers.
//! Its facts are at most `inferred`, since the broken part may hide a
//! declaration, and it is listed `malformed`.
//!
//! **Budgets** (R12): [`MAX_BYTES`] and `max_bytes` before parsing,
//! `max_nodes` over the walk and every lookup. Nothing recurses on the depth
//! of the source, so `max_depth` does not apply.

#![warn(missing_docs)]

mod java;
mod jca;

use aho_corasick::AhoCorasick;
use fx_core::{ExtractError, Extractor, ExtractorId, FactSink, FileInput, LimitKind, Limits};
use std::sync::OnceLock;

/// The largest source file parsed. tree-sitter's memory reaches 461 bytes
/// per source byte on hostile input (ADR-0012), so this bounds it near
/// 480 MB. A larger file is listed `too-large`.
pub const MAX_BYTES: u64 = 1 << 20;

/// Java source.
#[derive(Debug)]
pub struct JavaSource;

/// Every extractor in this crate.
pub static EXTRACTORS: &[&dyn Extractor] = &[&JavaSource];

/// Every JCA call spells `getInstance`, and its class is imported from, or
/// written with, `java.security` or `javax.crypto`. Spaces are legal around
/// the dot, so the last words are looked for alone.
fn gate(bytes: &[u8]) -> bool {
    static GATE: OnceLock<AhoCorasick> = OnceLock::new();
    let gate = GATE.get_or_init(|| AhoCorasick::new(["getInstance", "security", "crypto"]).expect("a valid gate"));
    let mut seen = [false; 2];
    for m in gate.find_overlapping_iter(bytes) {
        seen[usize::from(m.pattern().as_usize() != 0)] = true;
        if seen == [true; 2] {
            return true;
        }
    }
    false
}

impl Extractor for JavaSource {
    fn id(&self) -> ExtractorId {
        ExtractorId::new("lang-java").expect("a valid id")
    }

    fn version(&self) -> u32 {
        // Counting starts at 2 (A-64).
        2
    }

    fn accepts(&self, file: &FileInput<'_>) -> bool {
        file.is_text()
            && file
                .path()
                .as_str()
                .rsplit_once('.')
                .is_some_and(|(_, e)| e.eq_ignore_ascii_case("java"))
            && gate(file.bytes())
    }

    fn extract(&self, sink: &mut FactSink<'_>, limits: &Limits) -> Result<(), ExtractError> {
        let bytes = sink.file().bytes();
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > limits.max_bytes.min(MAX_BYTES) {
            return Err(ExtractError::LimitExceeded(LimitKind::Bytes));
        }
        java::extract(bytes, sink, limits.max_nodes)
    }
}
