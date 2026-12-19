//! What the extractors share: budgets, text decoding, TOML reading, offsets and drafts.

use crate::PARSER_DEPTH_CEILING;
use fx_core::{
    ByteRange, Confidence, Dependency, DraftStep, Ecosystem, ExtractError, FactDraft, LimitKind, Limits, PackageName,
    PackageVersion, Payload, Resolved, UnresolvedReason,
};
use std::ops::Range;
use toml::Spanned;
use toml::de::DeTable;

const BOM: &str = "\u{feff}";

/// The file's view as UTF-8 text, after the byte budget.
///
/// Returns the whole text and the part to parse: a UTF-8 byte order mark is
/// skipped, as npm and Cargo do. Offsets are always into the whole text.
pub(crate) fn text<'a>(bytes: &'a [u8], limits: &Limits) -> Result<(&'a str, &'a str), ExtractError> {
    let len = u64::try_from(bytes.len()).map_err(|_| ExtractError::LimitExceeded(LimitKind::Bytes))?;
    if len > limits.max_bytes {
        return Err(ExtractError::LimitExceeded(LimitKind::Bytes));
    }
    let whole = std::str::from_utf8(bytes).map_err(|e| ExtractError::Malformed {
        at: to_u64(e.valid_up_to()),
    })?;
    Ok((whole, whole.strip_prefix(BOM).unwrap_or(whole)))
}

/// The last `/`-separated part of a path.
pub(crate) fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// A TOML document as a tree of spanned tables: `body` after the depth
/// pre-scan. Tables stay tables, so nothing is read by position.
pub(crate) fn toml_tree<'a>(whole: &str, body: &'a str, limits: &Limits) -> Result<DeTable<'a>, ExtractError> {
    if toml_too_deep(body, depth_budget(limits)) {
        return Err(ExtractError::LimitExceeded(LimitKind::Depth));
    }
    DeTable::parse(body)
        .map(Spanned::into_inner)
        .map_err(|e| ExtractError::Malformed {
            at: toml_at(whole, body, &e.span().unwrap_or(0..0)),
        })
}

/// Where a TOML parser span over `body` starts in `whole`.
pub(crate) fn toml_at(whole: &str, body: &str, span: &Range<usize>) -> u64 {
    offset_in(whole, body).saturating_add(to_u64(span.start))
}

/// The range in `whole` of a TOML parser span over `body`; a string's
/// without its quotes.
pub(crate) fn toml_range(whole: &str, body: &str, span: Range<usize>) -> Result<ByteRange, ExtractError> {
    let at = offset_in(whole, body).saturating_add(to_u64(span.start));
    let part = body.get(span).ok_or(ExtractError::Malformed { at })?;
    unquoted(range_of(whole, part)?, part)
}

/// The depth budget for this parse: the caller's, never above the ceiling.
pub(crate) fn depth_budget(limits: &Limits) -> u32 {
    limits.max_depth.min(PARSER_DEPTH_CEILING)
}

/// Whether JSON text nests brackets deeper than `limit`, outside strings.
///
/// Runs before the parser, so a hostile file meets a budget error rather
/// than the parser's own recursion limit (R12).
pub(crate) fn json_too_deep(text: &str, limit: u32) -> bool {
    let mut depth: u32 = 0;
    let mut in_string = false;
    let mut escaped = false;
    for &b in text.as_bytes() {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth = depth.saturating_add(1);
                if depth > limit {
                    return true;
                }
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    false
}

/// Whether TOML text nests tables and arrays deeper than `limit`, outside
/// strings and comments.
///
/// A level is a bracket or a dotted segment, so the count matches the tables
/// the parser builds: a header `[a.b]` is two levels deep and the keys under
/// it start there; a key `a.b = 1` opens one table; an inline table's keys
/// count inside its brace. Dots in values (floats, times) never count. The
/// `toml` parser bounds a key path and the bracket nesting separately (80
/// each), not their sum, so this count is what holds `max_depth` (AB-04).
pub(crate) fn toml_too_deep(text: &str, limit: u32) -> bool {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum State {
        Code,
        Comment,
        Basic,
        Literal,
        MultiBasic,
        MultiLiteral,
    }
    /// An open bracket: whether it is an inline table, and the key dots
    /// counted when it opened, restored when it closes.
    struct Open {
        table: bool,
        dots: u32,
    }
    let bytes = text.as_bytes();
    let triple = |i: usize, q: u8| bytes.get(i..i + 3) == Some(&[q, q, q][..]);
    let mut state = State::Code;
    // Never longer than `limit + 1`: the scan stops as soon as it is deeper.
    let mut open: Vec<Open> = Vec::new();
    // Levels of the last table header, where the keys under it start.
    let mut header: u32 = 0;
    // Dotted segments of the key being read, inside the innermost bracket.
    let mut dots: u32 = 0;
    let mut in_header = false;
    let mut expect_key = true;
    let mut line_start = true;
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        let mut step = 1;
        let mut deeper = false;
        match state {
            State::Code => {
                match b {
                    b' ' | b'\t' | b'\r' => {}
                    b'\n' => {
                        // A new line in an array holds values; anywhere else, a
                        // new key, whose dots start from zero (siblings never add up).
                        expect_key = open.last().is_none_or(|o| o.table);
                        if expect_key {
                            dots = 0;
                        }
                        line_start = open.is_empty();
                    }
                    b'#' => state = State::Comment,
                    b'"' if triple(i, b'"') => (state, step) = (State::MultiBasic, 3),
                    b'"' => state = State::Basic,
                    b'\'' if triple(i, b'\'') => (state, step) = (State::MultiLiteral, 3),
                    b'\'' => state = State::Literal,
                    b'[' | b'{' => {
                        if b == b'[' && line_start && open.is_empty() {
                            // A table header: it sets where the next keys start.
                            (in_header, header, dots) = (true, 0, 0);
                        }
                        open.push(Open { table: b == b'{', dots });
                        expect_key = b == b'{';
                        dots = 0;
                        deeper = true;
                    }
                    b']' | b'}' => {
                        dots = open.pop().map_or(0, |o| o.dots);
                        if in_header && open.is_empty() {
                            in_header = false;
                            dots = 0;
                            expect_key = true;
                        }
                    }
                    b'=' => expect_key = false,
                    b',' => {
                        // In an inline table, the next key starts from zero.
                        expect_key = open.last().is_some_and(|o| o.table);
                        if expect_key {
                            dots = 0;
                        }
                    }
                    b'.' if in_header || expect_key => {
                        dots = dots.saturating_add(1);
                        deeper = true;
                    }
                    _ => {}
                }
                if !matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b'[') {
                    line_start = false;
                }
            }
            State::Comment => {
                if b == b'\n' {
                    state = State::Code;
                    expect_key = open.last().is_none_or(|o| o.table);
                    if expect_key {
                        dots = 0;
                    }
                    line_start = open.is_empty();
                }
            }
            State::Basic => match b {
                b'\\' => step = 2,
                b'"' | b'\n' => state = State::Code,
                _ => {}
            },
            State::Literal => {
                if b == b'\'' || b == b'\n' {
                    state = State::Code;
                }
            }
            // TOML 1.0.0 allows 1 or 2 unescaped quotes directly before the
            // closing `"""` or `'''` (3, 4 or 5 consecutive quotes). Consuming
            // the full run of >=3 quotes also stops an invalid 6-quote run from
            // opening a single-line string and hiding brackets behind it.
            State::MultiBasic => match b {
                b'\\' => step = 2,
                b'"' if triple(i, b'"') => {
                    let mut n = 3;
                    while bytes.get(i + n) == Some(&b'"') {
                        n += 1;
                    }
                    (state, step) = (State::Code, n);
                }
                _ => {}
            },
            State::MultiLiteral => {
                if triple(i, b'\'') {
                    let mut n = 3;
                    while bytes.get(i + n) == Some(&b'\'') {
                        n += 1;
                    }
                    (state, step) = (State::Code, n);
                }
            }
        }
        if deeper {
            // Levels now: the header's (outside the header line), every open
            // bracket, the dots inside each of them, and the current key's.
            let brackets = u32::try_from(open.len()).unwrap_or(u32::MAX);
            let inner: u32 = open.iter().map(|o| o.dots).fold(dots, u32::saturating_add);
            let base = if in_header { 0 } else { header };
            let level = base.saturating_add(brackets).saturating_add(inner);
            if level > limit {
                return true;
            }
            if in_header {
                header = header.max(level);
            }
        }
        i = i.saturating_add(step);
    }
    false
}

/// Counts lockfile entries against `max_nodes`.
pub(crate) struct Budget {
    left: u64,
    spent: bool,
}

impl Budget {
    pub(crate) fn new(limits: &Limits) -> Self {
        Self {
            left: limits.max_nodes,
            spent: false,
        }
    }

    /// Takes one entry, or fails once the budget is spent.
    pub(crate) fn take(&mut self) -> Result<(), ExtractError> {
        match self.left.checked_sub(1) {
            Some(left) => {
                self.left = left;
                Ok(())
            }
            None => {
                self.spent = true;
                Err(ExtractError::LimitExceeded(LimitKind::Nodes))
            }
        }
    }

    /// Whether a [`Budget::take`] has failed. A parser that reports errors
    /// through its own error type checks this to tell a budget stop apart.
    pub(crate) fn spent(&self) -> bool {
        self.spent
    }
}

pub(crate) fn to_u64(n: usize) -> u64 {
    // usize is at most 64 bits on every target Rust supports.
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// Where `part`, a slice of `whole`, starts in `whole`.
pub(crate) fn offset_in(whole: &str, part: &str) -> u64 {
    let start = part.as_ptr().addr().wrapping_sub(whole.as_ptr().addr());
    debug_assert!(start <= whole.len(), "part is a slice of whole");
    to_u64(start)
}

/// The byte range of `part`, a slice of `whole`.
pub(crate) fn range_of(whole: &str, part: &str) -> Result<ByteRange, ExtractError> {
    let start = offset_in(whole, part);
    let end = start.saturating_add(to_u64(part.len()));
    Ok(ByteRange::new(start, end)?)
}

/// The range of a quoted string token without its quotes, which are one
/// character (`"`, `'`) or three (`"""`, `'''`) on each side.
pub(crate) fn unquoted(range: ByteRange, token: &str) -> Result<ByteRange, ExtractError> {
    let quote = ["\"\"\"", "'''", "\"", "'"]
        .into_iter()
        .find(|q| token.len() >= 2 * q.len() && token.starts_with(q) && token.ends_with(q));
    let Some(q) = quote else {
        return Ok(range);
    };
    let q = to_u64(q.len());
    Ok(ByteRange::new(
        range.start.saturating_add(q),
        range.end.saturating_sub(q),
    )?)
}

/// Whether `s` is a valid PEP 440 version identifier (PEP 440,
/// <https://peps.python.org/pep-0440/>, checked 2026-12-11; matches
/// `pip._vendor.packaging.version.VERSION_PATTERN`).
pub(crate) fn is_pep440_version(s: &str) -> bool {
    let b = s.as_bytes();
    let is_sep = |c: u8| matches!(c, b'.' | b'_' | b'-');
    let digits = |i: &mut usize| -> bool {
        let start = *i;
        while b.get(*i).is_some_and(u8::is_ascii_digit) {
            *i += 1;
        }
        *i > start
    };
    let alnum = |i: &mut usize| -> bool {
        let start = *i;
        while b.get(*i).is_some_and(u8::is_ascii_alphanumeric) {
            *i += 1;
        }
        *i > start
    };
    let word = |i: usize, choices: &[&[u8]]| -> Option<usize> {
        choices.iter().find_map(|w| {
            let end = i.checked_add(w.len())?;
            b.get(i..end)?.eq_ignore_ascii_case(w).then_some(end)
        })
    };

    let mut i = 0;
    // Optional leading `v` / `V`.
    if matches!(b.get(i), Some(b'v' | b'V')) {
        i += 1;
    }
    // Optional epoch `[0-9]+!`.
    let before_epoch = i;
    if digits(&mut i) && b.get(i) == Some(&b'!') {
        i += 1;
    } else {
        i = before_epoch;
    }
    // Required release segment `[0-9]+(\.[0-9]+)*`.
    if !digits(&mut i) {
        return false;
    }
    while b.get(i) == Some(&b'.') {
        let dot = i;
        i += 1;
        if !digits(&mut i) {
            i = dot;
            break;
        }
    }
    // Optional pre-release `[._-]?(alpha|a|beta|b|preview|pre|c|rc)[._-]?[0-9]*`.
    let before_pre = i;
    if b.get(i).copied().is_some_and(is_sep) {
        i += 1;
    }
    if let Some(after) = word(i, &[b"alpha", b"beta", b"preview", b"pre", b"rc", b"a", b"b", b"c"]) {
        i = after;
        if b.get(i).copied().is_some_and(is_sep) {
            i += 1;
        }
        let _ = digits(&mut i);
    } else {
        i = before_pre;
    }
    // Optional post-release `-[0-9]+` or `[._-]?(post|rev|r)[._-]?[0-9]*`.
    let before_post = i;
    if b.get(i) == Some(&b'-') && b.get(i + 1).is_some_and(u8::is_ascii_digit) {
        i += 1;
        let _ = digits(&mut i);
    } else {
        if b.get(i).copied().is_some_and(is_sep) {
            i += 1;
        }
        if let Some(after) = word(i, &[b"post", b"rev", b"r"]) {
            i = after;
            if b.get(i).copied().is_some_and(is_sep) {
                i += 1;
            }
            let _ = digits(&mut i);
        } else {
            i = before_post;
        }
    }
    // Optional dev-release `[._-]?dev[._-]?[0-9]*`.
    let before_dev = i;
    if b.get(i).copied().is_some_and(is_sep) {
        i += 1;
    }
    if let Some(after) = word(i, &[b"dev"]) {
        i = after;
        if b.get(i).copied().is_some_and(is_sep) {
            i += 1;
        }
        let _ = digits(&mut i);
    } else {
        i = before_dev;
    }
    // Optional local version `+[a-z0-9]+([._-][a-z0-9]+)*`.
    if b.get(i) == Some(&b'+') {
        i += 1;
        if !alnum(&mut i) {
            return false;
        }
        while b.get(i).copied().is_some_and(is_sep) {
            i += 1;
            if !alnum(&mut i) {
                return false;
            }
        }
    }
    i == b.len()
}

/// Whether `name` is an npm package name in shape: one segment, or
/// `@scope/name`; no segment empty. (npm's other rules, lower case and
/// URL-safe characters, are its registry's, not the lockfile's.)
pub(crate) fn is_npm_name(name: &str) -> bool {
    let mut parts = name.split('/');
    match (parts.next(), parts.next(), parts.next()) {
        (Some(pkg), None, None) => !pkg.is_empty() && !pkg.starts_with('@'),
        (Some(scope), Some(pkg), None) => scope.len() > 1 && scope.starts_with('@') && !pkg.is_empty(),
        _ => false,
    }
}

/// `name@rest` split at the first `@` after byte 0 (a scoped name starts
/// with one): the name and what follows. `None` without a non-empty rest.
pub(crate) fn split_at_version(spec: &str) -> Option<(&str, &str)> {
    let at = spec.get(1..)?.find('@')? + 1;
    let (name, rest) = (spec.get(..at)?, spec.get(at + 1..)?);
    (!rest.is_empty()).then_some((name, rest))
}

/// A `dependency` fact. A name or version the contract refuses (empty, too
/// long, whitespace or control characters) makes the file malformed at `at`.
pub(crate) fn dependency(
    ecosystem: Ecosystem,
    name: &str,
    version: &str,
    range: ByteRange,
    derivation: Vec<DraftStep>,
    at: u64,
) -> Result<FactDraft, ExtractError> {
    let malformed = |_| ExtractError::Malformed { at };
    Ok(FactDraft {
        range,
        payload: Payload::Dependency(Dependency {
            ecosystem,
            name: PackageName::new(name).map_err(malformed)?,
            version: PackageVersion::new(version).map_err(malformed)?,
        }),
        context: Resolved::unknown(UnresolvedReason::NoContextSignal),
        confidence: Confidence::Proven,
        derivation,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_depth_counts_brackets_outside_strings_only() {
        assert!(!json_too_deep(r#"{"a":[1,{"b":2}]}"#, 3));
        assert!(json_too_deep(r#"{"a":[1,{"b":2}]}"#, 2));
        // Brackets inside strings, and escaped quotes, do not count.
        assert!(!json_too_deep(r#"{"a":"[[[[\"[[[[{{{{"}"#, 1));
        assert!(json_too_deep(&"[".repeat(101), 100));
        assert!(!json_too_deep(&"[".repeat(100), 100));
    }

    #[test]
    fn toml_depth_skips_strings_and_comments() {
        assert!(!toml_too_deep("[[package]]\nname = \"a\"\n", 2));
        assert!(toml_too_deep("[[package]]\n", 1));
        assert!(!toml_too_deep("a = \"[[[[\" # [[[[\nb = '[[[['\n", 1));
        assert!(!toml_too_deep("a = \"\"\"\n[[[[ \" ]]\n\"\"\"\nb = '''[[[[ ' '''\n", 0));
        assert!(!toml_too_deep("a = \"\\\"[[[[\"\n", 0));
        // TOML 1.0.0 4- and 5-quote multiline closings and empty multiline strings.
        assert!(!toml_too_deep("a = [\"\"\"x\"\"\"\", \"[[[\"]\n", 1));
        assert!(!toml_too_deep("a = [\"\"\"x\"\"\"\"\", \"[[[\"]\n", 1));
        assert!(!toml_too_deep("a = ['''x'''', \"[[[\"]\n", 1));
        assert!(!toml_too_deep("a = ['''x''''', \"[[[\"]\n", 1));
        assert!(!toml_too_deep("a = [\"\"\"\"\"\"\"\", \"[[[\"]\n", 1));
        assert!(toml_too_deep("a = [\"\"\"x\"\"\"\", [[[[1]]]]]\n", 3));
        assert!(toml_too_deep("a = ['''x'''', [[[[1]]]]]\n", 3));
        assert!(toml_too_deep(&format!("a = {}", "[".repeat(101)), 100));
    }

    #[test]
    fn pep440_versions() {
        for ok in [
            "1",
            "1.0",
            "v1.0",
            "V2.3.4",
            "1!2.0",
            "1.0a1",
            "1.0alpha",
            "1.0.rc1",
            "1.0-1",
            "1.0.post1.dev2+abc.1",
            "1.0+a-b_c.d",
            "1.0-post1",
            "1.0_r2",
            "1.0dev",
            "1.0.dev0",
            "1.0a1-1",
            "1.0-1.dev1",
        ] {
            assert!(is_pep440_version(ok), "{ok}");
        }
        for bad in [
            "",
            "=1.0",
            "1.2.*",
            "1.0,!=1.1",
            "TBD",
            "latest",
            "1.",
            ".1",
            "1..2",
            "1.0+",
            "1.0+a.",
            "1.0-",
            "1.0a1b2",
            "1!",
            "1.0 2.0",
        ] {
            assert!(!is_pep440_version(bad), "{bad}");
        }
    }

    #[test]
    fn file_name_is_the_last_segment() {
        assert_eq!(file_name("a/b/package-lock.json"), "package-lock.json");
        assert_eq!(file_name("package-lock.json"), "package-lock.json");
    }

    #[test]
    fn budget_allows_exactly_max_nodes() {
        let limits = Limits {
            max_bytes: 10,
            max_depth: 10,
            max_nodes: 2,
        };
        let mut b = Budget::new(&limits);
        assert!(b.take().is_ok());
        assert!(b.take().is_ok());
        assert_eq!(b.take(), Err(ExtractError::LimitExceeded(LimitKind::Nodes)));
    }

    #[test]
    fn unquoted_strips_one_or_three_quotes() {
        let r = ByteRange::new(10, 17).unwrap();
        assert_eq!(unquoted(r, "\"1.2.3\"").unwrap(), ByteRange::new(11, 16).unwrap());
        let r = ByteRange::new(0, 11).unwrap();
        assert_eq!(unquoted(r, "'''1.2.3'''").unwrap(), ByteRange::new(3, 8).unwrap());
        let r = ByteRange::new(0, 1).unwrap();
        assert_eq!(unquoted(r, "\"").unwrap(), r);
    }
}
