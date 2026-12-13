//! The crypto vocabulary and the prefilter (ARCHITECTURE §10, QUEUE A-02).
//!
//! Language extractors are the expensive stage. Before running them, the
//! pipeline asks [`Prefilter::passes`] whether a text file mentions any
//! crypto term at all: an API name, a library, an algorithm or curve, an
//! OID, a PEM header or a protocol keyword. A file with none is not handed to
//! language extractors. Certificates, keystores, configs and lockfiles never
//! go through the prefilter: they are routed by path and type.
//!
//! **The prefilter may pass too much, never too little.** A false pass costs
//! time; a false skip is a silent miss (R2). So terms match without regard
//! to ASCII case, and only short names that are also common word fragments
//! (`rsa` in `universal`, `des` in `description`) need a word boundary, see
//! [`Boundary`] and assumption A-8.
//!
//! Every registered algorithm id (ADR-0008) is a term automatically, so a
//! new registry id is covered the day it is added.

mod terms;

use aho_corasick::{AhoCorasick, MatchKind};
pub use terms::TERMS;

/// What a term names. Used to explain why a file passed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// A crypto API or concept: `cipher`, `keypair`, `generatekey`.
    Api,
    /// A crypto library or module: `openssl`, `libsodium`, `ring::`.
    Library,
    /// An algorithm, mode or parameter set: `ecdsa`, `aes`, `rs256`.
    Algorithm,
    /// A named curve or group: `secp384r1`, `prime256v1`, `ffdhe`.
    Curve,
    /// An object identifier, dotted or DER-encoded in hex.
    Oid,
    /// A PEM or key-file header.
    Pem,
    /// A protocol or its configuration keywords: `tls`, `ssh-`, `kexalgorithms`.
    Protocol,
}

/// Where a match must sit to count.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Boundary {
    /// Anywhere: the term is distinctive on its own (at least 4 bytes).
    Anywhere,
    /// It must start a word; anything may follow (`rsa` in `rsassa`).
    Prefix,
    /// It must start and end a word.
    Word,
}

/// One term of the vocabulary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Term {
    /// The text, lowercase ASCII. Matching ignores ASCII case.
    pub text: &'static str,
    /// What it names.
    pub kind: Kind,
    /// Where a match must sit.
    pub boundary: Boundary,
}

/// The first term that made a file pass, for `fx explain`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hit {
    /// The term.
    pub term: Term,
    /// Byte offset of the match in the text.
    pub at: usize,
}

/// The vocabulary compiled into one automaton. Build it once and share it;
/// it is immutable and `Sync`.
#[derive(Clone, Debug)]
pub struct Prefilter {
    terms: Vec<Term>,
    automaton: AhoCorasick,
}

impl Default for Prefilter {
    fn default() -> Self {
        Self::new()
    }
}

impl Prefilter {
    /// [`TERMS`] plus every registered algorithm id.
    pub fn new() -> Self {
        let registry = fx_core::ALGORITHMS.iter().map(|a| Term {
            text: a.id,
            kind: Kind::Algorithm,
            // Ids of 3 bytes or fewer (`rsa`, `des`, `dh`) are word fragments too.
            boundary: if a.id.len() <= 3 {
                Boundary::Word
            } else {
                Boundary::Anywhere
            },
        });
        let terms: Vec<Term> = TERMS.iter().copied().chain(registry).collect();
        let automaton = AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .match_kind(MatchKind::Standard)
            .build(terms.iter().map(|t| t.text))
            .expect("the vocabulary is a valid pattern set");
        Self { terms, automaton }
    }

    /// Every term, [`TERMS`] first, then the registry ids.
    pub fn terms(&self) -> &[Term] {
        &self.terms
    }

    /// Whether `text` mentions any term where that term counts.
    pub fn passes(&self, text: &[u8]) -> bool {
        self.first_hit(text).is_some()
    }

    /// The first counting match, in order of where matches end.
    pub fn first_hit(&self, text: &[u8]) -> Option<Hit> {
        // Overlapping search: a match that fails its boundary must not hide
        // another term that matches at the same place.
        self.automaton.find_overlapping_iter(text).find_map(|m| {
            let term = self.terms[m.pattern().as_usize()];
            counts(text, m.start(), m.end(), term.boundary).then_some(Hit { term, at: m.start() })
        })
    }
}

/// Whether a match of `text[start..end]` sits where its boundary allows.
fn counts(text: &[u8], start: usize, end: usize, boundary: Boundary) -> bool {
    match boundary {
        Boundary::Anywhere => true,
        Boundary::Prefix => starts_word(text, start),
        Boundary::Word => starts_word(text, start) && ends_word(text, end),
    }
}

/// A word starts after a character that is neither a letter nor a digit, at a
/// camelCase hump (`isRsa`), at an acronym-to-TitleCase boundary
/// (`HTTPTlsConfig`, `EVPRsaKey`), or at a digit-to-uppercase boundary
/// (`http2Tls`). A digit before a lowercase letter still sits inside a number
/// or hex literal (`0x5c` is not the JOSE `x5c`).
fn starts_word(text: &[u8], start: usize) -> bool {
    let Some(prev) = start.checked_sub(1).map(|i| text[i]) else {
        return true;
    };
    let cur = text[start];
    !prev.is_ascii_alphanumeric()
        || (prev.is_ascii_lowercase() && cur.is_ascii_uppercase())
        || (prev.is_ascii_digit() && cur.is_ascii_uppercase())
        || (prev.is_ascii_uppercase()
            && cur.is_ascii_uppercase()
            && text.get(start + 1).is_some_and(u8::is_ascii_lowercase))
}

/// A word ends before a non-letter, or before a camelCase hump (`rsaKey`).
/// Digits may follow (`aes256`, `RSA2048`).
fn ends_word(text: &[u8], end: usize) -> bool {
    text.get(end)
        .is_none_or(|next| !next.is_ascii_alphabetic() || next.is_ascii_uppercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boundaries_follow_words_and_camel_case() {
        let word = |s: &str, term: &str| {
            let start = s.to_ascii_lowercase().find(term).expect("present");
            counts(s.as_bytes(), start, start + term.len(), Boundary::Word)
        };
        for yes in [
            "RSA",
            "rsa",
            "'rsa'",
            "rsa_key",
            "rsa-oaep",
            "RSA2048",
            "isRsa",
            "getRSA",
            "getRSAKey",
            "rsaKey",
            "RSAKey",
            "EVPRsaKey",
            "http2Rsa",
        ] {
            assert!(word(yes, "rsa"), "{yes}");
        }
        assert!(counts(b"HTTPTlsConfig", 4, 7, Boundary::Prefix));
        assert!(counts(b"http2Tls", 5, 8, Boundary::Prefix));
        assert!(!counts(b"UNIVERSAL", 5, 8, Boundary::Word));
        assert!(!counts(b"UNIVERSAL", 5, 8, Boundary::Prefix));
        for no in ["universal", "traversal", "parsable", "getrsakey", "ISRSA"] {
            assert!(!word(no, "rsa"), "{no}");
        }
        assert!(counts(b"rsassa", 0, 3, Boundary::Prefix));
        assert!(!counts(b"rsassa", 0, 3, Boundary::Word));
        assert!(!counts(b"versa", 2, 5, Boundary::Prefix));
        assert!(!counts(b"0x5c", 1, 4, Boundary::Word), "inside a hex literal");
        assert!(counts(b"\"x5c\"", 1, 4, Boundary::Word));
    }
}
