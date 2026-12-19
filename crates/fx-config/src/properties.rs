//! `java.util.Properties` reader for `java.security` and Spring Boot
//! `.properties` files (QUEUE B-03a, B-03b), read from the file's bytes alone
//! (ADR-0004).
//!
//! Primary source: Java SE `java.util.Properties.load(Reader)` /
//! `load(InputStream)` specification and OpenJDK `java.util.Properties`
//! (`LineReader`, `load0`, `loadConvert`, read 2026-12-20):
//! - Whitespace is space (`' '`), tab (`'\t'`) and form feed (`'\f'`).
//! - Comment lines begin with `'#'` or `'!'` after optional leading whitespace
//!   and never continue across physical lines.
//! - Logical lines continue across physical lines when terminated by an odd
//!   number of `'\\'` bytes immediately before `\r\n`, `\n` or `\r`; the
//!   continuation `'\\'`, line terminator and leading whitespace of the next
//!   line are discarded.
//! - Keys end at the first unescaped `'='`, `':'` or whitespace; optional
//!   whitespace, at most one `'='` or `':'` and optional whitespace separate
//!   the key from the value.
//! - Escapes: `\t`, `\r`, `\n`, `\f`, `\uXXXX` (exact four hex digits,
//!   combining UTF-16 surrogate pairs; malformed `\u` is rejected as
//!   `Malformed` at the backslash), and `\<c>` -> `<c>` for any other byte.
//! - Raw non-ASCII bytes preserve valid UTF-8 (Spring Boot `Reader` mode) and
//!   fall back per invalid byte to ISO-8859-1 (`InputStream` mode), so a
//!   Latin-1 byte never aborts the file.

use crate::common::offset;
use fx_core::{ExtractError, LimitKind, Limits};
use std::ops::Range;

/// One logical key-value entry from a `.properties` file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Property {
    /// Decoded key text.
    pub(crate) key: String,
    /// Decoded value text.
    pub(crate) value: String,
    /// File byte range of the full logical entry (first key byte through end
    /// of the logical line).
    pub(crate) entry_range: Range<usize>,
    /// File byte range of the raw key.
    pub(crate) key_range: Range<usize>,
    /// File byte range of the raw value (or `entry_range` when the value is
    /// empty).
    pub(crate) value_range: Range<usize>,
    /// True when `value` matches `&raw[value_range]` byte for byte (no
    /// continuations, no escapes, valid UTF-8), so sub-ranges inside `value`
    /// map directly to file offsets.
    pub(crate) verbatim: bool,
}

impl Property {
    /// Maps a byte sub-range of `self.value` back to the file, or returns
    /// `self.value_range` when the value was unescaped or wrapped across lines.
    pub(crate) fn value_subrange(&self, sub: &Range<usize>) -> Range<usize> {
        if self.verbatim {
            (self.value_range.start + sub.start)..(self.value_range.start + sub.end)
        } else {
            self.value_range.clone()
        }
    }
}

fn is_prop_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | 0x0c)
}

fn is_eol(b: u8) -> bool {
    matches!(b, b'\r' | b'\n')
}

/// Parses `raw` as a `java.util.Properties` file under `limits`, charging one
/// node per logical entry from `budget`. Linear time, zero recursion.
pub(crate) fn parse(raw: &[u8], limits: &Limits, budget: &mut u64) -> Result<Vec<Property>, ExtractError> {
    parse_inner(raw, limits, budget, false).map(|mut docs| docs.pop().unwrap_or_default())
}

/// Parses `raw` as a Spring Boot multi-document `.properties` file where
/// `#---` or `!---` on its own line splits profile documents (Spring Boot 2.4+
/// `OriginTrackedPropertiesLoader`), returning one `Vec<Property>` per
/// document.
pub(crate) fn parse_documents(
    raw: &[u8],
    limits: &Limits,
    budget: &mut u64,
) -> Result<Vec<Vec<Property>>, ExtractError> {
    parse_inner(raw, limits, budget, true)
}

fn is_doc_separator(line: &[u8]) -> bool {
    let mut s = line;
    while let Some(&b) = s.last() {
        if is_prop_ws(b) || is_eol(b) {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s == b"#---" || s == b"!---"
}

fn parse_inner(
    raw: &[u8],
    limits: &Limits,
    budget: &mut u64,
    split_docs: bool,
) -> Result<Vec<Vec<Property>>, ExtractError> {
    if u64::try_from(raw.len()).map_or(true, |n| n > limits.max_bytes) {
        return Err(ExtractError::LimitExceeded(LimitKind::Bytes));
    }
    let mut i = if raw.starts_with(&[0xEF, 0xBB, 0xBF]) { 3 } else { 0 };
    let mut docs: Vec<Vec<Property>> = vec![Vec::new()];
    let mut line: Vec<(u8, usize)> = Vec::new();

    while i < raw.len() {
        // Skip leading blank lines and whitespace before a new logical line.
        while i < raw.len() && (is_prop_ws(raw[i]) || is_eol(raw[i])) {
            i += 1;
        }
        if i >= raw.len() {
            break;
        }
        // Comment line: '#' or '!' as first non-whitespace byte; never continues.
        if matches!(raw[i], b'#' | b'!') {
            let start = i;
            while i < raw.len() && !is_eol(raw[i]) {
                i += 1;
            }
            if split_docs && is_doc_separator(&raw[start..i]) {
                docs.push(Vec::new());
            }
            continue;
        }

        // Read one logical line into `line`, handling odd trailing backslashes.
        line.clear();
        let mut preceding_backslash = false;
        let mut had_continuation = false;
        while i < raw.len() {
            let b = raw[i];
            if is_eol(b) {
                if preceding_backslash {
                    // Discard the trailing continuation backslash.
                    line.pop();
                    had_continuation = true;
                    preceding_backslash = false;
                    // Consume \r\n, \r, or \n.
                    if b == b'\r' && raw.get(i + 1) == Some(&b'\n') {
                        i += 2;
                    } else {
                        i += 1;
                    }
                    // Discard leading whitespace on the continuation line.
                    while i < raw.len() && is_prop_ws(raw[i]) {
                        i += 1;
                    }
                    continue;
                }
                break;
            }
            if b == b'\\' {
                preceding_backslash = !preceding_backslash;
            } else {
                preceding_backslash = false;
            }
            line.push((b, i));
            i += 1;
        }
        // Trailing unescaped backslash right at EOF is dropped by LineReader.
        if preceding_backslash {
            line.pop();
            had_continuation = true;
        }
        if line.is_empty() {
            continue;
        }

        *budget = budget
            .checked_sub(1)
            .ok_or(ExtractError::LimitExceeded(LimitKind::Nodes))?;

        let entry_start = line[0].1;
        let entry_end = line[line.len() - 1].1 + 1;
        let entry_range = entry_start..entry_end;

        // Split key and value following Properties.load0.
        let mut key_len = 0;
        let mut bs = false;
        let mut has_sep = false;
        while key_len < line.len() {
            let b = line[key_len].0;
            if matches!(b, b'=' | b':') && !bs {
                has_sep = true;
                break;
            }
            if is_prop_ws(b) && !bs {
                break;
            }
            if b == b'\\' {
                bs = !bs;
            } else {
                bs = false;
            }
            key_len += 1;
        }

        let key_slice = &line[..key_len];
        let key_range = if let (Some(&(_, s)), Some(&(_, e))) = (key_slice.first(), key_slice.last()) {
            s..(e + 1)
        } else {
            entry_range.clone()
        };

        let mut val_idx = key_len;
        if has_sep {
            val_idx += 1;
            while val_idx < line.len() && is_prop_ws(line[val_idx].0) {
                val_idx += 1;
            }
        } else {
            while val_idx < line.len() && is_prop_ws(line[val_idx].0) {
                val_idx += 1;
            }
            if val_idx < line.len() && matches!(line[val_idx].0, b'=' | b':') {
                val_idx += 1;
                while val_idx < line.len() && is_prop_ws(line[val_idx].0) {
                    val_idx += 1;
                }
            }
        }

        let val_slice = &line[val_idx..];
        let (value_range, value_contiguous) =
            if let (Some(&(_, s)), Some(&(_, e))) = (val_slice.first(), val_slice.last()) {
                let r = s..(e + 1);
                let contiguous = !had_continuation && r.len() == val_slice.len();
                (r, contiguous)
            } else {
                (entry_range.clone(), false)
            };

        let (key, _) = decode_slice(key_slice)?;
        let (value, val_had_escape) = decode_slice(val_slice)?;
        let verbatim = value_contiguous
            && !val_had_escape
            && raw.get(value_range.clone()).and_then(|s| std::str::from_utf8(s).ok()) == Some(value.as_str());

        if let Some(doc) = docs.last_mut() {
            doc.push(Property {
                key,
                value,
                entry_range,
                key_range,
                value_range,
                verbatim,
            });
        }
    }

    Ok(docs)
}

/// Decodes a `Properties` key or value slice according to `loadConvert`,
/// returning `(decoded, had_escape)`.
fn decode_slice(slice: &[(u8, usize)]) -> Result<(String, bool), ExtractError> {
    let mut out = String::with_capacity(slice.len());
    let mut had_escape = false;
    let mut i = 0;

    while i < slice.len() {
        let (b, at) = slice[i];
        if b == b'\\' {
            had_escape = true;
            i += 1;
            let Some(&(next, _)) = slice.get(i) else {
                break;
            };
            i += 1;
            match next {
                b't' => out.push('\t'),
                b'r' => out.push('\r'),
                b'n' => out.push('\n'),
                b'f' => out.push('\x0c'),
                b'u' => {
                    let unit = parse_hex4(slice, i, at)?;
                    i += 4;
                    if (0xD800..=0xDBFF).contains(&unit) {
                        // Combine a UTF-16 surrogate pair when immediately followed by \uDC00..\uDFFF.
                        if slice.get(i).map(|x| x.0) == Some(b'\\')
                            && slice.get(i + 1).map(|x| x.0) == Some(b'u')
                            && let Ok(low) = parse_hex4(slice, i + 2, slice[i].1)
                            && (0xDC00..=0xDFFF).contains(&low)
                        {
                            i += 6;
                            let cp = 0x10000 + ((u32::from(unit) - 0xD800) << 10) + (u32::from(low) - 0xDC00);
                            out.push(char::from_u32(cp).unwrap_or(char::REPLACEMENT_CHARACTER));
                        } else {
                            out.push(char::REPLACEMENT_CHARACTER);
                        }
                    } else if (0xDC00..=0xDFFF).contains(&unit) {
                        out.push(char::REPLACEMENT_CHARACTER);
                    } else {
                        out.push(char::from_u32(u32::from(unit)).unwrap_or(char::REPLACEMENT_CHARACTER));
                    }
                }
                other => push_non_escape_byte(&mut out, other),
            }
            continue;
        }

        // Fast path for ASCII runs.
        if b < 0x80 {
            out.push(char::from(b));
            i += 1;
            continue;
        }

        // Non-ASCII: decode a valid UTF-8 sequence if present, else fall back
        // to ISO-8859-1 for this single byte so Latin-1 files never fail.
        let mut buf = [0u8; 4];
        let mut len = 0;
        while len < 4 && i + len < slice.len() {
            let nb = slice[i + len].0;
            if nb == b'\\' || (len > 0 && nb < 0x80) {
                break;
            }
            buf[len] = nb;
            len += 1;
        }
        if let Some((ch, used)) = decode_leading_utf8(&buf[..len]) {
            out.push(ch);
            i += used;
        } else {
            out.push(char::from(b));
            i += 1;
        }
    }

    Ok((out, had_escape))
}

fn push_non_escape_byte(out: &mut String, b: u8) {
    out.push(char::from(b));
}

fn decode_leading_utf8(bytes: &[u8]) -> Option<(char, usize)> {
    match std::str::from_utf8(bytes) {
        Ok(s) => s.chars().next().map(|c| (c, c.len_utf8())),
        Err(e) if e.valid_up_to() > 0 => {
            let valid = std::str::from_utf8(&bytes[..e.valid_up_to()]).ok()?;
            valid.chars().next().map(|c| (c, c.len_utf8()))
        }
        Err(_) => None,
    }
}

fn parse_hex4(slice: &[(u8, usize)], start: usize, slash_at: usize) -> Result<u16, ExtractError> {
    let mut val: u16 = 0;
    for k in 0..4 {
        let Some(&(b, _)) = slice.get(start + k) else {
            return Err(ExtractError::Malformed { at: offset(slash_at) });
        };
        let d = match b {
            b'0'..=b'9' => u16::from(b - b'0'),
            b'a'..=b'f' => u16::from(b - b'a' + 10),
            b'A'..=b'F' => u16::from(b - b'A' + 10),
            _ => return Err(ExtractError::Malformed { at: offset(slash_at) }),
        };
        val = (val << 4) | d;
    }
    Ok(val)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits() -> Limits {
        Limits {
            max_bytes: 1 << 20,
            max_depth: 64,
            max_nodes: 10_000,
        }
    }

    fn run(raw: &[u8]) -> Result<Vec<Property>, ExtractError> {
        let l = limits();
        let mut budget = l.max_nodes;
        parse(raw, &l, &mut budget)
    }

    #[test]
    fn separators_comments_and_continuations_match_java_properties() {
        let raw = b"\xEF\xBB\xBF# comment \\\nnot_continued=1\n! bang comment\n  a = b\nc:d\ne   f\ng\\\n  h = i, \\\n    j\n";
        let props = run(raw).expect("parses");
        let pairs: Vec<(&str, &str)> = props.iter().map(|p| (p.key.as_str(), p.value.as_str())).collect();
        assert_eq!(
            pairs,
            [
                ("not_continued", "1"),
                ("a", "b"),
                ("c", "d"),
                ("e", "f"),
                ("gh", "i, j"),
            ]
        );
        assert!(props[1].verbatim);
        assert!(!props[4].verbatim);
    }

    #[test]
    fn escaped_separators_unicode_and_even_backslashes() {
        let raw = b"k\\=1\\:2\\ 3 = val\\\\\nnext=\\u0053\\u0048\\u0041-256\\t\\n\\z\nempty=\nkey_only\n";
        let props = run(raw).expect("parses");
        let pairs: Vec<(&str, &str)> = props.iter().map(|p| (p.key.as_str(), p.value.as_str())).collect();
        assert_eq!(
            pairs,
            [
                ("k=1:2 3", "val\\"),
                ("next", "SHA-256\t\nz"),
                ("empty", ""),
                ("key_only", ""),
            ]
        );
    }

    #[test]
    fn malformed_unicode_escape_reports_backslash_offset() {
        let raw = b"a=\\u123Z\n";
        assert_eq!(run(raw), Err(ExtractError::Malformed { at: 2 }));
        let short = b"a=\\u12";
        assert_eq!(run(short), Err(ExtractError::Malformed { at: 2 }));
    }

    #[test]
    fn latin1_bytes_in_comments_and_values_do_not_abort() {
        let raw = b"# caf\xe9\nkey=val\xe9\n";
        let props = run(raw).expect("latin1 parses");
        assert_eq!(props.len(), 1);
        assert_eq!(props[0].key, "key");
        assert_eq!(props[0].value, "val\u{00e9}");
    }

    #[test]
    fn continuation_into_blank_line_ends_the_entry() {
        let raw = b"a=1,\\\n\nb=2\n";
        let props = run(raw).expect("parses");
        let pairs: Vec<(&str, &str)> = props.iter().map(|p| (p.key.as_str(), p.value.as_str())).collect();
        assert_eq!(pairs, [("a", "1,"), ("b", "2")]);
    }
}
