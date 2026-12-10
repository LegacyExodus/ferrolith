//! PEM certificate blocks (RFC 7468 §5): `-----BEGIN CERTIFICATE-----`,
//! base64, `-----END CERTIFICATE-----`. OpenSSL's `X509 CERTIFICATE` and
//! `TRUSTED CERTIFICATE` labels hold a certificate too (the latter followed
//! by OpenSSL's trust settings, which are not read).
//!
//! RFC 7468 §3 lets parsers skip whitespace between base64 lines. Source
//! code often holds a certificate inside a string with `\n` escapes for its
//! line breaks, so the two characters `\n` (and `\r`) count as whitespace
//! too, and so does a seam between string literals (`"…" +` then `"…"`), the
//! way JS, Go, Java, Python and C split a long string. Anything else that is
//! not base64 makes the block undecodable; the strict DER read after it
//! catches a seam that joined the wrong things.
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
}

/// Where `needle` first occurs in `hay`.
fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Every certificate block of `text`, in order. A BEGIN with no matching
/// END is `Err` at the BEGIN, after the blocks before it.
pub(crate) fn blocks(text: &[u8]) -> (Vec<Block>, Option<usize>) {
    const BEGIN: &[u8] = b"-----BEGIN ";
    const DASHES: &[u8] = b"-----";
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(found) = text.get(from..).and_then(|t| find(t, BEGIN)) {
        let begin = from + found;
        let label_start = begin + BEGIN.len();
        let Some(label_len) = text.get(label_start..).and_then(|t| find(t, DASHES)) else {
            return (out, Some(begin));
        };
        let label = text.get(label_start..label_start + label_len).unwrap_or_default();
        let body_start = label_start + label_len + DASHES.len();
        if !LABELS.iter().any(|l| l.as_bytes() == label) {
            from = body_start;
            continue;
        }
        let end_marker = [b"-----END ".as_slice(), label, DASHES].concat();
        let Some(end_at) = text.get(body_start..).and_then(|t| find(t, &end_marker)) else {
            return (out, Some(begin));
        };
        let body_end = body_start + end_at;
        let whole_end = body_end + end_marker.len();
        out.push(Block {
            whole: begin..whole_end,
            body: body_start..body_end,
        });
        from = whole_end;
    }
    (out, None)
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
            b' ' | b'\t' | b'\r' | b'\n' => continue,
            b'\\' if matches!(b.get(i), Some(b'n' | b'r')) => {
                i += 1;
                continue;
            }
            // A seam between string literals: a quote, blanks, an optional
            // `+`, blanks, a quote (`"…\n" +\n  "…"` in JS, Go and Java;
            // `"…" "…"` in Python and C).
            b'"' | b'\'' | b'`' => {
                let blank = |j: &mut usize| {
                    while matches!(b.get(*j), Some(b' ' | b'\t' | b'\r' | b'\n')) {
                        *j += 1;
                    }
                };
                let mut j = i;
                blank(&mut j);
                if b.get(j) == Some(&b'+') {
                    j += 1;
                    blank(&mut j);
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
