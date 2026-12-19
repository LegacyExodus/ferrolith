//! Spans in the LF view of a file (D5).
//!
//! Text files are read through their **LF view**: every CRLF becomes LF and
//! nothing else changes (a lone CR stays). A CRLF checkout and an LF checkout
//! therefore give the same offsets, lines, columns, span digests and ids.
//! Binary files (DER, PKCS#12) use their raw bytes and have no lines.

use crate::{ContractError, Digest256};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;

/// The LF view of a text file: CRLF becomes LF; everything else is kept.
pub fn lf_view(raw: &[u8]) -> Cow<'_, [u8]> {
    // SIMD search (memchr); a file without CRLF is borrowed, not copied.
    let mut crlf = memchr::memmem::find_iter(raw, b"\r\n").peekable();
    if crlf.peek().is_none() {
        return Cow::Borrowed(raw);
    }
    let mut out = Vec::with_capacity(raw.len());
    let mut from = 0;
    for at in crlf {
        // Keep everything up to the CR, drop the CR, keep the LF.
        out.extend_from_slice(&raw[from..at]);
        from = at + 1;
    }
    out.extend_from_slice(&raw[from..]);
    Cow::Owned(out)
}

/// A half-open byte range `[start, end)` in a file's view.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ByteRange {
    /// First byte.
    pub start: u64,
    /// One past the last byte.
    pub end: u64,
}

impl ByteRange {
    /// A range; `start` must not exceed `end`.
    pub fn new(start: u64, end: u64) -> Result<Self, ContractError> {
        if start > end {
            return Err(ContractError::new(
                "ByteRange",
                format!("start {start} is after end {end}"),
            ));
        }
        Ok(Self { start, end })
    }

    fn slice<'b>(&self, bytes: &'b [u8]) -> Result<&'b [u8], ContractError> {
        let out_of_bounds = || {
            ContractError::new(
                "ByteRange",
                format!("{}..{} is outside 0..{}", self.start, self.end, bytes.len()),
            )
        };
        let start = usize::try_from(self.start).map_err(|_| out_of_bounds())?;
        let end = usize::try_from(self.end).map_err(|_| out_of_bounds())?;
        if start > end {
            return Err(ContractError::new(
                "ByteRange",
                format!("start {start} is after end {end}"),
            ));
        }
        bytes.get(start..end).ok_or_else(out_of_bounds)
    }
}

/// A 1-based line and column. Columns count characters: every byte that is
/// not a UTF-8 continuation byte starts one (SARIF `unicodeCodePoints`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pos {
    /// Line, from 1.
    pub line: u64,
    /// Column, from 1.
    pub col: u64,
}

/// Start and end positions of a span in a text file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LineRange {
    /// Position of the first byte.
    pub start: Pos,
    /// Position just after the last byte.
    pub end: Pos,
}

/// Where a fact is, and a digest of exactly the bytes it covers.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Span {
    /// First byte in the view.
    pub start: u64,
    /// One past the last byte in the view.
    pub end: u64,
    /// SHA-256 of the covered bytes, so anyone can check the span against the file.
    pub digest: Digest256,
    /// Lines and columns; absent for binary files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lines: Option<LineRange>,
}

impl Span {
    /// Builds a span over `view`. Pass the file's [`LineIndex`] for text files.
    pub fn new(view: &[u8], index: Option<&LineIndex>, range: ByteRange) -> Result<Self, ContractError> {
        let covered = range.slice(view)?;
        let lines = index.map(|ix| LineRange {
            start: ix.pos(view, range.start),
            end: ix.pos(view, range.end),
        });
        Ok(Self {
            start: range.start,
            end: range.end,
            digest: Digest256::of(covered),
            lines,
        })
    }

    /// The byte range.
    pub fn range(&self) -> ByteRange {
        ByteRange {
            start: self.start,
            end: self.end,
        }
    }

    /// Checks that `start <= end` and that the lines, if any, are ordered.
    pub fn check(&self) -> Result<(), ContractError> {
        ByteRange::new(self.start, self.end)?;
        if let Some(l) = self.lines {
            let valid = |p: Pos| p.line >= 1 && p.col >= 1;
            if !(valid(l.start) && valid(l.end) && l.start <= l.end) {
                return Err(ContractError::new("Span", format!("bad line range {l:?}")));
            }
        }
        Ok(())
    }
}

/// Byte offsets of line starts in a text view, for turning offsets into [`Pos`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LineIndex {
    starts: Vec<u64>,
    /// In lines longer than [`MARK`] only: an offset every `MARK` bytes, and
    /// the characters of its line before it. Columns are then counted from
    /// the nearest mark, not from the start of a line that may be the whole
    /// file (minified code, generated lists; A-76).
    marks: Vec<(u64, u64)>,
}

/// The most bytes [`LineIndex::pos`] counts through.
const MARK: usize = 4096;

/// Characters in `b`: every byte but UTF-8 continuation bytes.
fn chars(b: &[u8]) -> u64 {
    b.iter().filter(|b| (**b & 0xC0) != 0x80).count() as u64
}

impl LineIndex {
    /// Indexes `view`. Only LF ends a line.
    pub fn new(view: &[u8]) -> Self {
        let mut starts = vec![0];
        starts.extend(memchr::memchr_iter(b'\n', view).map(|i| i as u64 + 1));
        let mut marks = Vec::new();
        let offset = |s: u64| usize::try_from(s).expect("line starts are offsets into the view");
        for (i, &s) in starts.iter().enumerate() {
            let start = offset(s);
            let end = starts.get(i + 1).map_or(view.len(), |&n| offset(n));
            if end - start <= MARK {
                continue;
            }
            let mut seen = 0;
            let mut at = start;
            while end - at > MARK {
                seen += chars(&view[at..at + MARK]);
                at += MARK;
                marks.push((at as u64, seen));
            }
        }
        Self { starts, marks }
    }

    /// The position of `offset`, clamped to the end of `view`.
    pub fn pos(&self, view: &[u8], offset: u64) -> Pos {
        let end = usize::try_from(offset).map_or(view.len(), |o| o.min(view.len()));
        let line = self.starts.partition_point(|&s| s <= end as u64);
        let start = self.starts[line - 1];
        let mark = self.marks[..self.marks.partition_point(|m| m.0 <= end as u64)]
            .last()
            .filter(|m| m.0 > start);
        let (from, seen) = mark.copied().unwrap_or((start, 0));
        let from = usize::try_from(from).expect("marks and line starts are offsets into the view");
        Pos {
            line: line as u64,
            col: 1 + seen + chars(&view[from..end]),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::strategy::Just;

    /// The byte loop `lf_view` replaced (A-22): the reference it must equal.
    fn lf_view_reference(raw: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(raw.len());
        let mut i = 0;
        while i < raw.len() {
            if raw[i] == b'\r' && raw.get(i + 1) == Some(&b'\n') {
                i += 1;
                continue;
            }
            out.push(raw[i]);
            i += 1;
        }
        out
    }

    /// The iterator `LineIndex::new` replaced (A-22).
    fn starts_reference(view: &[u8]) -> Vec<u64> {
        let mut starts = vec![0];
        starts.extend(
            view.iter()
                .enumerate()
                .filter(|(_, b)| **b == b'\n')
                .map(|(i, _)| i as u64 + 1),
        );
        starts
    }

    proptest::proptest! {
        /// Bytes drawn mostly from CR, LF and a letter, so CRLF, lone CR,
        /// CRCRLF and runs at both ends all occur.
        #[test]
        fn lf_view_equals_the_byte_loop(raw in proptest::collection::vec(
            proptest::prop_oneof![Just(b'\r'), Just(b'\n'), Just(b'a'), proptest::num::u8::ANY],
            0..300,
        )) {
            let fast = lf_view(&raw);
            let reference = lf_view_reference(&raw);
            proptest::prop_assert_eq!(fast.as_ref(), reference.as_slice());
            proptest::prop_assert_eq!(matches!(fast, Cow::Borrowed(_)), !raw.windows(2).any(|w| w == b"\r\n"));
        }

        /// Long lines of one- to four-byte characters, against a count from
        /// the start of the line at every offset (A-76).
        #[test]
        fn positions_on_long_lines_equal_the_plain_count(
            lines in proptest::collection::vec((0usize..3 * MARK, 0usize..4), 1..4),
            picks in proptest::collection::vec(0usize..40_000, 40),
        ) {
            let view: Vec<u8> = lines
                .iter()
                .flat_map(|&(n, c)| ["a", "é", "€", "🔑"][c].repeat(n / (c + 1)).into_bytes().into_iter().chain(*b"\n"))
                .collect();
            let ix = LineIndex::new(&view);
            let edges = (0..view.len()).filter(|o| o % MARK <= 1 || o % MARK == MARK - 1);
            for o in picks.into_iter().chain(edges) {
                let end = o.min(view.len());
                let start = view[..end].iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1);
                let want = Pos {
                    line: 1 + view[..start].iter().filter(|&&b| b == b'\n').count() as u64,
                    col: 1 + chars(&view[start..end]),
                };
                proptest::prop_assert_eq!(ix.pos(&view, o as u64), want);
            }
        }

        #[test]
        fn line_starts_equal_the_byte_loop(view in proptest::collection::vec(
            proptest::prop_oneof![Just(b'\n'), Just(b'x'), proptest::num::u8::ANY],
            0..300,
        )) {
            proptest::prop_assert_eq!(LineIndex::new(&view).starts, starts_reference(&view));
        }
    }

    #[test]
    fn lf_view_handles_long_inputs_across_simd_blocks() {
        // CRLF at every offset modulo 64 crosses any SIMD block boundary.
        let mut raw = Vec::new();
        for (i, letter) in (0..4096_usize).zip((b'a'..=b'z').cycle()) {
            raw.push(letter);
            if i % 63 == 0 {
                raw.extend_from_slice(b"\r\n");
            }
        }
        let view = lf_view(&raw);
        assert_eq!(view.as_ref(), lf_view_reference(&raw).as_slice());
        assert_eq!(LineIndex::new(&view).starts, starts_reference(&view));
    }

    #[test]
    fn lf_view_only_rewrites_crlf() {
        assert_eq!(lf_view(b"a\r\nb\rc\n\r\n").as_ref(), b"a\nb\rc\n\n");
        assert!(matches!(lf_view(b"a\nb"), Cow::Borrowed(_)));
    }

    #[test]
    fn crlf_and_lf_checkouts_give_equal_spans() {
        let lf = b"line one\nkey = \"RSA\"\n";
        let crlf = b"line one\r\nkey = \"RSA\"\r\n";
        let (a, b) = (lf_view(lf), lf_view(crlf));
        let range = ByteRange::new(15, 20).unwrap_or(ByteRange { start: 0, end: 0 });
        let sa = Span::new(&a, Some(&LineIndex::new(&a)), range);
        let sb = Span::new(&b, Some(&LineIndex::new(&b)), range);
        assert!(sa.is_ok());
        assert_eq!(sa, sb);
        let lines = sa.ok().and_then(|s| s.lines);
        assert_eq!(
            lines.map(|l| (l.start, l.end)),
            Some((Pos { line: 2, col: 7 }, Pos { line: 2, col: 12 }))
        );
    }

    #[test]
    fn columns_count_characters_not_bytes() {
        let v = "é=1\n".as_bytes();
        let ix = LineIndex::new(v);
        assert_eq!(ix.pos(v, 2), Pos { line: 1, col: 2 }); // after the 2-byte 'é'
        assert_eq!(ix.pos(v, 4), Pos { line: 1, col: 4 }); // the LF itself ends line 1
        assert_eq!(ix.pos(v, 5), Pos { line: 2, col: 1 });
        assert_eq!(ix.pos(v, 99), Pos { line: 2, col: 1 }, "clamped");
    }

    #[test]
    fn out_of_bounds_ranges_are_errors() {
        assert!(Span::new(b"abc", None, ByteRange { start: 2, end: 4 }).is_err());
        assert!(Span::new(b"abc", None, ByteRange { start: 3, end: 2 }).is_err());
        assert!(ByteRange::new(3, 2).is_err());
        let s = Span::new(b"abc", None, ByteRange { start: 0, end: 3 });
        assert_eq!(s.map(|s| (s.digest, s.lines)), Ok((Digest256::of(b"abc"), None)));
    }
}
