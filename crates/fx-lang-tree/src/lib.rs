//! Source languages read with tree-sitter (QUEUE B-07b, ADR-0012 decision 3).
//! - **Java**, through the Java Cryptography Architecture (JCA): every
//!   `X.getInstance("name")` of `java.security` and `javax.crypto`.
//! - **Python**: `hashlib`, `hmac`, `cryptography` (pyca), PyCryptodome, and
//!   the TLS versions of `ssl`.
//! - **Go**: `crypto/...`, `golang.org/x/crypto`, CIRCL, and what a
//!   `tls.Config` offers.
//!
//! **What proves a Java call.** tree-sitter gives syntax, not types, but Java
//! says enough in one file: an explicit `import javax.crypto.Cipher`, or the full
//! name at the call, fixes which class `Cipher` is. Such a call is `proven`.
//! `import javax.crypto.*` is `inferred`: a class of the file's own package
//! would win over it. Without any import the class cannot be the JCA's, so
//! there is no fact; nor when the file declares or imports another class of
//! that name.
//!
//! **What proves a Python call.** An import, followed by Python's own scope
//! rules from the name to the API's full path. A name with a second meaning,
//! or one `import *` may bind again, is `inferred`.
//!
//! **What proves a Go call.** An import, followed by Go's scope rules from
//! the name to the API. Go has no shadowing by another file, so only a value
//! that another file may write is `inferred`.
//!
//! **What proves a name.** A string, or a constant of the same file whose
//! binding is certain by the language's scope rules. A parameter, a call, or a
//! constant of another file is unresolved with its reason (ADR-0001).
//!
//! **Java key sizes** come from the generator's one `initialize` or `init`, when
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

mod facts;
mod goapi;
mod golang;
mod java;
mod javalib;
mod jca;
mod jsse;
mod pyapi;
mod python;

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

/// Python source.
#[derive(Debug)]
pub struct PythonSource;

/// Go source.
#[derive(Debug)]
pub struct GoSource;

/// Every extractor in this crate.
pub static EXTRACTORS: &[&dyn Extractor] = &[&JavaSource, &PythonSource, &GoSource];

/// A library, a method or a property only this reader knows; or
/// `getInstance`, which every JCA call spells, with the package its class is
/// imported from. Spaces are legal around the dot, so the last words are
/// looked for alone.
fn gate(bytes: &[u8]) -> bool {
    static GATE: OnceLock<AhoCorasick> = OnceLock::new();
    const WORDS: [&str; 17] = [
        "getInstance",
        "security",
        "crypto",
        "ssl",
        "bouncycastle",
        "jsonwebtoken",
        "jose",
        "auth0",
        "SSLParameters",
        "setEnabledProtocols",
        "setEnabledCipherSuites",
        "setProtocols",
        "setCipherSuites",
        "setNamedGroups",
        "https.protocols",
        "https.cipherSuites",
        "jdk.tls.",
    ];
    let gate = GATE.get_or_init(|| AhoCorasick::new(WORDS).expect("a valid gate"));
    let mut seen = [false; 2];
    for m in gate.find_overlapping_iter(bytes) {
        match m.pattern().as_usize() {
            0 => seen[0] = true,
            1..=3 => seen[1] = true,
            _ => return true,
        }
        if seen == [true; 2] {
            return true;
        }
    }
    false
}

/// Every module read is named in the file. `ssl` is too common a word, so its
/// versions are looked for instead.
fn python_gate(bytes: &[u8]) -> bool {
    static GATE: OnceLock<AhoCorasick> = OnceLock::new();
    let words = ["hashlib", "hmac", "cryptography", "Crypto", "PROTOCOL_", "TLSVersion"];
    GATE.get_or_init(|| AhoCorasick::new(words).expect("a valid gate"))
        .is_match(bytes)
}

/// Every package read is imported by its path, in quotes.
fn go_gate(bytes: &[u8]) -> bool {
    static GATE: OnceLock<AhoCorasick> = OnceLock::new();
    let words = [
        "\"crypto/",
        "\"crypto\"",
        "`crypto",
        "golang.org/x/crypto/",
        "cloudflare/circl/",
    ];
    GATE.get_or_init(|| AhoCorasick::new(words).expect("a valid gate"))
        .is_match(bytes)
}

fn has_extension(file: &FileInput<'_>, extensions: &[&str]) -> bool {
    file.path()
        .as_str()
        .rsplit_once('.')
        .is_some_and(|(_, e)| extensions.iter().any(|x| e.eq_ignore_ascii_case(x)))
}

/// Refuses a file over the size limit.
fn check_size(bytes: &[u8], limits: &Limits) -> Result<(), ExtractError> {
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > limits.max_bytes.min(MAX_BYTES) {
        return Err(ExtractError::LimitExceeded(LimitKind::Bytes));
    }
    Ok(())
}

impl Extractor for JavaSource {
    fn id(&self) -> ExtractorId {
        ExtractorId::new("lang-java").expect("a valid id")
    }

    fn version(&self) -> u32 {
        // 3: TLS settings, key stores, Bouncy Castle and JWT names (B-07e).
        3
    }

    fn accepts(&self, file: &FileInput<'_>) -> bool {
        file.is_text() && has_extension(file, &["java"]) && gate(file.bytes())
    }

    fn extract(&self, sink: &mut FactSink<'_>, limits: &Limits) -> Result<(), ExtractError> {
        let bytes = sink.file().bytes();
        check_size(bytes, limits)?;
        java::extract(bytes, sink, limits.max_nodes)
    }
}

impl Extractor for PythonSource {
    fn id(&self) -> ExtractorId {
        ExtractorId::new("lang-python").expect("a valid id")
    }

    fn version(&self) -> u32 {
        // Counting starts at 2 (A-64).
        2
    }

    fn accepts(&self, file: &FileInput<'_>) -> bool {
        file.is_text() && has_extension(file, &["py", "pyw"]) && python_gate(file.bytes())
    }

    fn extract(&self, sink: &mut FactSink<'_>, limits: &Limits) -> Result<(), ExtractError> {
        let bytes = sink.file().bytes();
        check_size(bytes, limits)?;
        python::extract(bytes, sink, limits.max_nodes)
    }
}

impl Extractor for GoSource {
    fn id(&self) -> ExtractorId {
        ExtractorId::new("lang-go").expect("a valid id")
    }

    fn version(&self) -> u32 {
        // Counting starts at 2 (A-64).
        2
    }

    fn accepts(&self, file: &FileInput<'_>) -> bool {
        file.is_text() && has_extension(file, &["go"]) && go_gate(file.bytes())
    }

    fn extract(&self, sink: &mut FactSink<'_>, limits: &Limits) -> Result<(), ExtractError> {
        let bytes = sink.file().bytes();
        check_size(bytes, limits)?;
        golang::extract(bytes, sink, limits.max_nodes)
    }
}
