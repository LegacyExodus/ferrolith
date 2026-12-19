//! PEM certificate blocks (RFC 7468 §5): `-----BEGIN CERTIFICATE-----`,
//! base64, `-----END CERTIFICATE-----`. OpenSSL's `X509 CERTIFICATE` and
//! `TRUSTED CERTIFICATE` labels hold a certificate too (the latter followed
//! by OpenSSL's trust settings, which are not read).
//!
//! A marker is `-----BEGIN <label>-----` or `-----END <label>-----` on one
//! line (RFC 7468 §2), its label upper-case letters and digits in words
//! joined by one space or hyphen, as every label RFC 7468 and OpenSSL use.
//! Markers are found anywhere in a line, since source code holds them inside
//! strings. A certificate BEGIN opens a block and the next END with its label
//! closes it, so a marker mentioned in a comment or string before a block
//! never swallows the block. A BEGIN that closes nothing (a mention, or a
//! block cut short) is reported, never skipped in silence.
//!
//! RFC 7468 §3 lets parsers skip whitespace between base64 lines. Source
//! code often holds a certificate inside a string, so these count as
//! whitespace too:
//! - the escapes `\n` and `\r`, and `\` before a line break (a continuation);
//! - a seam between string literals: a quote, a gap, an optional `+`, `,`
//!   or `.`, a gap, an optional prefix of one or two of `b`, `r`, `u`
//!   (Python), and a quote (`"…" +` then `"…"` in JS, Go and Java; `"…" "…"`
//!   in Python and C; `"…",` then `"…"` in a C array; `b"…"` in Python;
//!   `"…" .` in Perl and PHP). A gap is blanks, `//` comments to the end of
//!   their line (Go's `+ // trufflehog:ignore`) and `\` line continuations
//!   (C's `"…"\` then `"…"`);
//! - a comment leader at the start of a line: `*` (C and JSDoc blocks), `#`,
//!   or `//` followed by a blank. A base64 line may begin with `//`, never
//!   with `// `.
//!
//! JSON's `\/` is `/`. Anything else that is not base64 makes the block
//! undecodable; the strict DER read after it catches a seam that joined the
//! wrong things.
//!
//! PEM is ASCII (RFC 7468 §3), so blocks are found in bytes: the rest of the
//! file may be in any encoding (Latin-1 comments, stray bytes) and never
//! stops the reader.

use std::ops::Range;

/// The labels whose contents are one X.509 certificate.
pub(crate) const LABELS: [&str; 3] = ["CERTIFICATE", "X509 CERTIFICATE", "TRUSTED CERTIFICATE"];

/// One block: from the start of its BEGIN line to the end of its END line,
/// and the base64 text between them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Block {
    pub(crate) whole: Range<usize>,
    pub(crate) body: Range<usize>,
    /// The label, as written in the BEGIN marker.
    pub(crate) label: Range<usize>,
}

const DASHES: &[u8] = b"-----";

/// The longest label read: RFC 7468's and OpenSSL's are under 40 bytes.
const LABEL_MAX: usize = 64;

/// Where `needle` first occurs in `hay`: one pass, the first byte found
/// with `position` and the rest compared there.
pub(crate) fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    let (&first, rest) = needle.split_first()?;
    let mut from = 0;
    while let Some(i) = hay.get(from..)?.iter().position(|&b| b == first) {
        let at = from + i;
        if hay.get(at + 1..at + needle.len()) == Some(rest) {
            return Some(at);
        }
        from = at + 1;
    }
    None
}

/// A marker: whether it is a BEGIN, its label, and where it ends.
struct Marker<'a> {
    begin: bool,
    label: &'a [u8],
    end: usize,
}

/// `[A-Z0-9]+([ -][A-Z0-9]+)*`.
fn is_label(label: &[u8]) -> bool {
    let word = |b: &u8| b.is_ascii_uppercase() || b.is_ascii_digit();
    label
        .split(|&b| b == b' ' || b == b'-')
        .all(|w| !w.is_empty() && w.iter().all(word))
}

/// The marker that starts at `at`, if one does.
fn marker(text: &[u8], at: usize) -> Option<Marker<'_>> {
    let rest = text.get(at..)?;
    let (begin, skip) = if rest.starts_with(b"-----BEGIN ") {
        (true, 11)
    } else if rest.starts_with(b"-----END ") {
        (false, 9)
    } else {
        return None;
    };
    let tail = rest.get(skip..)?;
    let len = find(tail.get(..tail.len().min(LABEL_MAX + DASHES.len()))?, DASHES)?;
    let label = tail.get(..len)?;
    is_label(label).then_some(Marker {
        begin,
        label,
        end: at + skip + len + DASHES.len(),
    })
}

/// Whether `text` has a certificate BEGIN marker: one pass, no allocation.
#[cfg(test)]
pub(crate) fn has_certificate(text: &[u8]) -> bool {
    has_label(text, &LABELS)
}

/// The labels of a PKCS #7 or CMS message (RFC 7468 §§ 8, 9), whose
/// `SignedData` may carry certificates (`pkcs7.rs`).
pub(crate) const BUNDLE_LABELS: [&str; 2] = ["PKCS7", "CMS"];

/// Certificate and bundle labels: what `x509-cert` reads.
pub(crate) const CERT_OR_BUNDLE: [&str; 5] = [LABELS[0], LABELS[1], LABELS[2], BUNDLE_LABELS[0], BUNDLE_LABELS[1]];

/// Whether `text` has a BEGIN marker with one of `labels`.
pub(crate) fn has_label(text: &[u8], labels: &[&str]) -> bool {
    let mut from = 0;
    while let Some(i) = text.get(from..).and_then(|t| find(t, b"-----BEGIN ")) {
        let at = from + i;
        if marker(text, at).is_some_and(|m| labels.iter().any(|l| l.as_bytes() == m.label)) {
            return true;
        }
        from = at + 1;
    }
    false
}

/// Every certificate block of `text`, in order, and the first BEGIN that
/// opened no block: one with no END after it, another BEGIN before its END,
/// or an END with another label.
#[cfg(test)]
pub(crate) fn blocks(text: &[u8]) -> (Vec<Block>, Option<usize>) {
    blocks_with(text, &LABELS)
}

/// As [`blocks`], for the blocks with one of `labels`.
pub(crate) fn blocks_with(text: &[u8], labels: &[&str]) -> (Vec<Block>, Option<usize>) {
    let mut out = Vec::new();
    let mut stray: Option<usize> = None;
    let mut open: Option<(usize, &[u8], usize)> = None;
    let mut from = 0;
    while let Some(i) = text.get(from..).and_then(|t| find(t, DASHES)) {
        let at = from + i;
        let Some(m) = marker(text, at) else {
            from = at + 1;
            continue;
        };
        let opened = open.take();
        if m.begin {
            if let Some((o, _, _)) = opened {
                stray.get_or_insert(o);
            }
            if labels.iter().any(|l| l.as_bytes() == m.label) {
                open = Some((at, m.label, m.end));
            }
        } else if let Some((o, label, body)) = opened {
            if label == m.label {
                // The label sits after `-----BEGIN `.
                let start = o + 11;
                out.push(Block {
                    whole: o..m.end,
                    body: body..at,
                    label: start..start + label.len(),
                });
            } else {
                stray.get_or_insert(o);
            }
        }
        // A marker's closing dashes may open the next one: two blocks joined
        // on one dash run are both read.
        from = m.end.saturating_sub(DASHES.len());
    }
    if let Some((o, _, _)) = open {
        stray.get_or_insert(o);
    }
    (out, stray)
}

/// Past blanks, `//` comments to the end of their line, and `\` line
/// continuations, from `i`.
fn gap(b: &[u8], mut i: usize) -> usize {
    loop {
        let from = i;
        while matches!(b.get(i), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            i += 1;
        }
        if b.get(i..i + 2) == Some(b"//") {
            while !matches!(b.get(i), None | Some(b'\n')) {
                i += 1;
            }
        }
        if b.get(i) == Some(&b'\\') && matches!(b.get(i + 1), Some(b'\n' | b'\r')) {
            i += 1;
        }
        if i == from {
            return i;
        }
    }
}

/// Past a comment leader at the start of the line at `i`, if it has one:
/// blanks, then `*` (not `*/`), `#`, or `//` and a blank.
fn after_leader(b: &[u8], i: usize) -> usize {
    let mut j = i;
    while matches!(b.get(j), Some(b' ' | b'\t')) {
        j += 1;
    }
    match (b.get(j), b.get(j + 1)) {
        (Some(b'*'), Some(b'/')) => i,
        (Some(b'*' | b'#'), _) => j + 1,
        (Some(b'/'), Some(b'/')) if matches!(b.get(j + 2), Some(b' ' | b'\t')) => j + 2,
        _ => i,
    }
}

/// Decodes base64 (RFC 4648 §4) with whitespace and `\n` or `\r` escapes
/// skipped, `=` padding only at the end, and no bits left over. `None` for
/// anything else, or past `max` decoded bytes.
pub(crate) fn base64(text: &[u8], max: usize) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len().min(max) / 4 * 3);
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    let mut padding = 0usize;
    let b = text;
    let mut i = 0;
    while let Some(&c) = b.get(i) {
        i += 1;
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => {
                padding += 1;
                continue;
            }
            b'\n' => {
                i = after_leader(b, i);
                continue;
            }
            b' ' | b'\t' | b'\r' => continue,
            b'\\' => match b.get(i) {
                // A CR's LF, if any, is whitespace.
                Some(b'n' | b'r' | b'\n' | b'\r') => {
                    i += 1;
                    continue;
                }
                Some(b'/') => {
                    i += 1;
                    63
                }
                _ => return None,
            },
            // A seam between string literals (see the module comment).
            b'"' | b'\'' | b'`' => {
                let mut j = gap(b, i);
                if matches!(b.get(j), Some(b'+' | b',' | b'.')) {
                    j = gap(b, j + 1);
                }
                for _ in 0..2 {
                    if matches!(b.get(j), Some(b'b' | b'B' | b'r' | b'R' | b'u' | b'U')) {
                        j += 1;
                    }
                }
                if !matches!(b.get(j), Some(b'"' | b'\'' | b'`')) {
                    return None;
                }
                i = j + 1;
                continue;
            }
            _ => return None,
        };
        if padding > 0 {
            return None; // data after padding
        }
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((acc >> bits) & 0xff).ok()?);
            if out.len() > max {
                return None;
            }
        }
    }
    // Two leftover characters leave 4 bits (`==`), three leave 2 bits (`=`);
    // padding may also be left out. The leftover bits must be zero.
    let consistent = matches!((bits, padding), (0, 0) | (4, 2) | (2, 1) | (4, 0) | (2, 0));
    (consistent && acc & ((1 << bits) - 1) == 0).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base64(text: &str, max: usize) -> Option<Vec<u8>> {
        super::base64(text.as_bytes(), max)
    }

    /// Matches after a false start, and both spans of a block exact
    /// (GA-31: every scan that moved past a failed candidate could be broken).
    #[test]
    fn scans_go_on_after_a_false_start() {
        assert_eq!(find(b"--a--b", b"-b"), Some(4));
        assert_eq!(find(b"xx-a-a-b", b"-b"), Some(6));
        assert_eq!(find(b"--a", b"-b"), None);
        assert!(has_certificate(
            b"-----BEGIN PRIVATE KEY-----\nAA\n-----END PRIVATE KEY-----\n-----BEGIN CERTIFICATE-----\n"
        ));
        assert!(!has_certificate(b"-----BEGIN PRIVATE KEY-----\n-----BEGIN X-----\n"));
        let text: &[u8] = b"x ----- no marker\n-----BEGIN CERTIFICATE-----\nTWFu\n-----END CERTIFICATE-----\ntail";
        let (got, stray) = blocks(text);
        assert_eq!(stray, None);
        let begin = find(text, b"-----BEGIN").expect("begin");
        let end_at = find(text, b"-----END").expect("end");
        let end = end_at + b"-----END CERTIFICATE-----".len();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].whole, begin..end);
        assert_eq!(got[0].body, begin + b"-----BEGIN CERTIFICATE-----".len()..end_at);
        assert_eq!(text.get(got[0].body.clone()), Some(&b"\nTWFu\n"[..]));
    }

    /// The byte limit is inclusive; escaped line breaks and literal seams
    /// with a `+` are skipped (GA-31).
    #[test]
    fn base64_limits_escapes_and_seams() {
        assert_eq!(base64("TWFu", 3), Some(b"Man".to_vec()), "exactly the limit");
        assert_eq!(base64("TWFu", 2), None, "one over");
        assert_eq!(base64("TW\\nFu", 10), Some(b"Man".to_vec()));
        assert_eq!(base64("TW\" + \"Fu", 10), Some(b"Man".to_vec()));
        assert_eq!(base64("TW\",\n  \"Fu", 10), Some(b"Man".to_vec()));
    }

    #[test]
    fn base64_is_strict_but_skips_line_breaks() {
        assert_eq!(base64("TWFu", 10), Some(b"Man".to_vec()));
        assert_eq!(base64("TW\nE=", 10), Some(b"Ma".to_vec()));
        assert_eq!(base64("TQ==", 10), Some(b"M".to_vec()));
        assert_eq!(base64("TQ", 10), Some(b"M".to_vec()), "padding left out");
        assert_eq!(base64("TWE", 10), Some(b"Ma".to_vec()), "padding left out");
        assert_eq!(base64("TW\\nE=", 10), Some(b"Ma".to_vec()), "a \\n escape in a string");
        assert_eq!(
            base64("TW\n\" +\n  \"Fu", 10),
            Some(b"Man".to_vec()),
            "a JS string seam"
        );
        assert_eq!(base64("TW\" \"Fu", 10), Some(b"Man".to_vec()), "a Python string seam");
        assert_eq!(base64("TW\" x \"Fu", 10), None, "not a seam");
        assert_eq!(base64("TQ=a", 10), None, "data after padding");
        // Zero bits after the padding: only the padding rule refuses it.
        assert_eq!(base64("TQ=A", 10), None, "data after padding, leftover bits clear");
        assert_eq!(base64("TW\" xFu", 10), None, "a quote, then text that is not a quote");
        assert_eq!(base64("TR==", 10), None, "leftover bits set");
        assert_eq!(base64("T*Fu", 10), None);
        assert_eq!(base64("TWFuTWFu", 3), None, "over the size cap");
    }

    /// The idioms source code writes a certificate in (audit GA-16).
    #[test]
    fn source_code_idioms_are_read() {
        let man = Some(b"Man".to_vec());
        for (text, why) in [
            ("TW\",\n    \"Fu", "a C array"),
            ("TW\"\n    b\"Fu", "a Python byte string"),
            ("TW\" rb\"Fu", "two prefix letters"),
            ("TW\\\nFu", "a backslash continuation"),
            ("TW\\\r\nFu", "a backslash continuation, CRLF"),
            ("TW\\\rFu", "a backslash continuation, CR"),
            ("TW\" + // a linter's note\n\t`Fu", "Go: a comment after the plus"),
            ("TW\" // note\n + \"Fu", "a comment before the plus"),
            ("TW\" .\n    \"Fu", "Perl and PHP: a dot"),
            ("TW\"\\\n\"Fu", "C: a continuation between literals"),
            ("TW\n * Fu", "a C or JSDoc comment"),
            ("TW\n *\tFu", "a C comment, tab"),
            ("TW\n# Fu", "a shell or Python comment"),
            ("TW\n  // Fu", "a line comment"),
        ] {
            assert_eq!(base64(text, 10), man, "{why}");
        }
        assert_eq!(base64("T\\/\\/\\/", 10), Some(vec![0x4f, 0xff, 0xff]), "JSON's \\/");
        // A base64 line may begin with `//`: not a comment without a blank.
        assert_eq!(
            base64("AAAA\n//8A", 10),
            Some(vec![0, 0, 0, 0xff, 0xff, 0]),
            "// then base64"
        );
        for (text, why) in [
            ("TW\" brb\"Fu", "three prefix letters"),
            ("TW\" x\"Fu", "another letter"),
            ("TW\",,\"Fu", "two commas"),
            ("TW\" +,\"Fu", "a plus and a comma"),
            ("TW\\tFu", "another escape"),
            ("TW\\ Fu", "an escaped blank"),
            ("TWFu\"", "a quote that closes nothing"),
            ("TW\\", "a backslash at the end"),
            ("TW\" .. \"Fu", "two dots"),
            ("TWF\n */", "a comment's end is no leader"),
            ("TW\nFu * ", "a star inside a line"),
            ("TW\n ** Fu", "two stars"),
        ] {
            assert_eq!(base64(text, 10), None, "{why}");
        }
    }

    fn found(text: &str) -> (Vec<&str>, Option<usize>) {
        let (blocks, stray) = blocks(text.as_bytes());
        let bodies = blocks.iter().map(|b| text[b.body.clone()].trim()).collect();
        (bodies, stray)
    }

    /// A marker is one line; the nearest BEGIN before an END opens the
    /// block; a BEGIN that opens nothing is reported (audit GA-16).
    #[test]
    fn markers_pair_as_openssl_pairs_them() {
        const B: &str = "-----BEGIN CERTIFICATE-----";
        const E: &str = "-----END CERTIFICATE-----";
        let prefix = format!("const P = \"-----BEGIN \";\n{B}\nAAAA\n{E}\n");
        assert_eq!(found(&prefix), (vec!["AAAA"], None), "a bare BEGIN is not a marker");
        let minified = format!("P=\"-----BEGIN \";C=\"{B}\\nAAAA\\n{E}\"");
        assert_eq!(found(&minified).0, ["\\nAAAA\\n"], "on one line");
        let comment = format!("// Matches {B} blocks\nx = `\n{B}\nAAAA\n{E}\n`");
        assert_eq!(found(&comment), (vec!["AAAA"], Some(11)), "the mention is reported");
        let cut = format!("{B}\nAA\n{B}\nBBBB\n{E}\n{B}\nCC");
        assert_eq!(found(&cut), (vec!["BBBB"], Some(0)), "cut short, twice");
        let twice = format!("{B}\nAA\n{B}\nBB\n{B}\nCCCC\n{E}");
        assert_eq!(found(&twice), (vec!["CCCC"], Some(0)), "the first stray is reported");
        let joined = format!("{B}\nAAAA\n-----END CERTIFICATE-----BEGIN CERTIFICATE-----\nBBBB\n{E}");
        assert_eq!(
            found(&joined),
            (vec!["AAAA", "BBBB"], None),
            "two blocks on one dash run"
        );
        let other = format!("{B}\nAA\n-----END TRUSTED CERTIFICATE-----\n{B}\nBB\n{E}");
        assert_eq!(found(&other), (vec!["BB"], Some(0)), "an END with another label");
        let key = format!("{B}\nAA\n-----BEGIN PRIVATE KEY-----\nKK\n-----END PRIVATE KEY-----\n{E}");
        assert_eq!(found(&key), (vec![], Some(0)), "a key's BEGIN inside");
        let label = "-----BEGIN CERTIFICATE\n-----\nAA\n-----END CERTIFICATE\n-----";
        assert_eq!(found(label), (vec![], None), "a label across lines is no marker");
        let lower = format!("{B}\n-----BEGIN not a label-----\nAAAA\n{E}");
        assert_eq!(
            found(&lower).1,
            None,
            "a lower-case label is no marker, so the block stays open"
        );
        for bad in ["certificate", "CERT  X", "CERT-", " CERT", "A\"B", "A_B", "A\nB"] {
            assert!(!is_label(bad.as_bytes()), "{bad}");
        }
        for good in [
            "CERTIFICATE",
            "X509 CRL",
            "RSA PRIVATE KEY",
            "SSH2-ENCRYPTED PRIVATE KEY",
            "PKCS7",
        ] {
            assert!(is_label(good.as_bytes()), "{good}");
        }
        let long = format!("-----BEGIN {}-----", "A".repeat(LABEL_MAX + 1));
        assert!(marker(long.as_bytes(), 0).is_none(), "a label over the cap");
        let at_cap = format!("-----BEGIN {}-----", "A".repeat(LABEL_MAX));
        assert!(marker(at_cap.as_bytes(), 0).is_some(), "a label at the cap");
        assert!(has_certificate(comment.as_bytes()));
        assert!(!has_certificate(b"-----BEGIN PRIVATE KEY----- -----BEGIN CERT"));
        assert!(has_certificate(b"x-----BEGIN X509 CERTIFICATE-----"));
        assert!(has_certificate(
            b"-----BEGIN PRIVATE KEY-----\n-----BEGIN CERTIFICATE-----"
        ));
    }

    #[test]
    fn find_is_a_substring_search() {
        assert_eq!(find(b"a--b---c", b"---"), Some(4));
        assert_eq!(find(b"----", b"-----"), None);
        assert_eq!(find(b"-----", b"-----"), Some(0));
        assert_eq!(find(b"abc", b""), None);
    }

    #[test]
    fn blocks_are_found_by_label() {
        let text = "x\n-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n-----BEGIN PRIVATE KEY-----\nBB\n-----END PRIVATE KEY-----\n-----BEGIN TRUSTED CERTIFICATE-----\nCC\n-----END TRUSTED CERTIFICATE-----";
        let (found, open) = blocks(text.as_bytes());
        assert_eq!(open, None);
        let bodies: Vec<&str> = found.iter().map(|b| text[b.body.clone()].trim()).collect();
        assert_eq!(bodies, ["AAAA", "CC"]);
        let (found, open) = blocks(b"-----BEGIN CERTIFICATE-----\nAAAA\n");
        assert_eq!((found.len(), open), (0, Some(0)), "a BEGIN with no END");
        let (found, open) = blocks(b"\xe9\xff-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\xe9");
        assert_eq!(
            (found.len(), open),
            (1, None),
            "bytes that are not UTF-8 around a block"
        );
    }
}
