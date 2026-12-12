//! A strict, bounded DER reader (ITU-T X.690 §8, §10): one tag-length-value
//! at a time, never recursive. Callers walk the fixed shape of a
//! certificate, so nesting is bounded by the code, not by the input.
//!
//! Refused, as DER refuses them: the indefinite length, a long-form length
//! that could be short or has a leading zero byte, a length past the end of
//! its parent, and tag numbers of 31 or more (no X.509 field uses one).

use std::ops::Range;

/// One element: its identifier octet, where its contents lie, and where the
/// whole element lies, both as ranges into the input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Tlv {
    pub(crate) tag: u8,
    pub(crate) content: Range<usize>,
    pub(crate) whole: Range<usize>,
}

pub(crate) const SEQUENCE: u8 = 0x30;
pub(crate) const INTEGER: u8 = 0x02;
pub(crate) const BIT_STRING: u8 = 0x03;
pub(crate) const OCTET_STRING: u8 = 0x04;
pub(crate) const OID: u8 = 0x06;
pub(crate) const BOOLEAN: u8 = 0x01;
pub(crate) const UTC_TIME: u8 = 0x17;
pub(crate) const GENERALIZED_TIME: u8 = 0x18;

/// Why the reader stopped: the offset of the first bad byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Bad(pub(crate) usize);

/// Reads the elements of `range` of `bytes`, one after another, counting
/// each against a shared element budget.
pub(crate) struct Reader<'a, 'b> {
    bytes: &'a [u8],
    pos: usize,
    end: usize,
    budget: &'b mut u64,
}

/// The budget ran out: the caller reports a node limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Spent;

/// A read that failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Error {
    Bad(Bad),
    Spent(Spent),
}

impl From<Bad> for Error {
    fn from(b: Bad) -> Self {
        Error::Bad(b)
    }
}

impl<'a, 'b> Reader<'a, 'b> {
    pub(crate) fn new(bytes: &'a [u8], range: Range<usize>, budget: &'b mut u64) -> Self {
        let end = range.end.min(bytes.len());
        Self {
            bytes,
            pos: range.start.min(end),
            end,
            budget,
        }
    }

    /// Whether every element has been read.
    pub(crate) fn is_empty(&self) -> bool {
        self.pos >= self.end
    }

    /// The next element, whatever its tag.
    pub(crate) fn next(&mut self) -> Result<Tlv, Error> {
        *self.budget = self.budget.checked_sub(1).ok_or(Error::Spent(Spent))?;
        let start = self.pos;
        let bad = |at: usize| Error::Bad(Bad(at));
        let tag = *self.bytes.get(start).filter(|_| start < self.end).ok_or(bad(start))?;
        if tag & 0x1f == 0x1f {
            return Err(bad(start));
        }
        let first = *self
            .bytes
            .get(start + 1)
            .filter(|_| start + 1 < self.end)
            .ok_or(bad(start + 1))?;
        let (len, header) = if first < 0x80 {
            (usize::from(first), 2)
        } else {
            let n = usize::from(first & 0x7f);
            // 0x80 is the indefinite length; more than 4 length bytes is
            // larger than any input this reader is given.
            if n == 0 || n > 4 {
                return Err(bad(start + 1));
            }
            let digits = self
                .bytes
                .get(start + 2..start + 2 + n)
                .filter(|_| start + 2 + n <= self.end);
            let digits = digits.ok_or(bad(start + 2))?;
            if digits.first() == Some(&0) {
                return Err(bad(start + 2));
            }
            let len = digits.iter().fold(0usize, |acc, &d| (acc << 8) | usize::from(d));
            if len < 0x80 {
                return Err(bad(start + 1));
            }
            (len, 2 + n)
        };
        let content_start = start + header;
        let content_end = content_start
            .checked_add(len)
            .filter(|&e| e <= self.end)
            .ok_or(bad(start + 1))?;
        // X.690 §8.2.1, §8.3.1, §8.6.2: a BOOLEAN is one octet, an INTEGER at
        // least one, and a BIT STRING starts with its count of unused bits, 0
        // to 7 (audit GA-23, GA-28). As OpenSSL, a count with no bits after it
        // is read, though X.690 wants 0 there (`ossl_c2i_ASN1_BIT_STRING`).
        let content = self.bytes.get(content_start..content_end).unwrap_or_default();
        let fits = match tag {
            BOOLEAN => content.len() == 1,
            INTEGER => !content.is_empty(),
            BIT_STRING => matches!(content, [0..=7, ..]),
            _ => true,
        };
        if !fits {
            return Err(bad(content_start));
        }
        self.pos = content_end;
        Ok(Tlv {
            tag,
            content: content_start..content_end,
            whole: start..content_end,
        })
    }

    /// Nothing may follow the elements read: a SEQUENCE is read in full.
    pub(crate) fn finish(&self) -> Result<(), Error> {
        if self.is_empty() {
            Ok(())
        } else {
            Err(Error::Bad(Bad(self.pos)))
        }
    }

    /// The next element, which must have tag `tag`.
    pub(crate) fn expect(&mut self, tag: u8) -> Result<Tlv, Error> {
        let at = self.pos;
        let t = self.next()?;
        if t.tag == tag { Ok(t) } else { Err(Error::Bad(Bad(at))) }
    }

    /// The next element if it has tag `tag`; otherwise nothing is consumed.
    pub(crate) fn optional(&mut self, tag: u8) -> Result<Option<Tlv>, Error> {
        if self.bytes.get(self.pos).filter(|_| self.pos < self.end) == Some(&tag) {
            self.next().map(Some)
        } else {
            Ok(None)
        }
    }

    /// A reader over the contents of `t`, sharing this reader's budget.
    pub(crate) fn inside<'c>(&'c mut self, t: &Tlv) -> Reader<'a, 'c> {
        Reader {
            bytes: self.bytes,
            pos: t.content.start,
            end: t.content.end,
            budget: self.budget,
        }
    }
}

/// The dotted form of an OBJECT IDENTIFIER's contents (X.690 §8.19), or
/// `None` when they are not a canonical encoding (an empty value, a
/// sub-identifier with a leading 0x80 byte, or one that does not end) or are
/// over 64 bytes. An arc may be any size, as OpenSSL prints it: ITU-T X.667's
/// `2.25.<UUID>` is 128 bits (audit GA-27).
pub(crate) fn oid(content: &[u8]) -> Option<String> {
    if content.is_empty() || content.len() > 64 {
        return None;
    }
    let mut out = String::new();
    // One arc, in base-10^9 limbs, least significant first.
    let mut arc: Vec<u64> = vec![0];
    let mut fresh = true;
    for &b in content {
        if fresh && b == 0x80 {
            return None;
        }
        let mut carry = u64::from(b & 0x7f);
        for limb in &mut arc {
            // A limb is under 10^9, so this stays under 2^37.
            let v = *limb * 128 + carry;
            *limb = v % LIMB;
            carry = v / LIMB;
        }
        if carry > 0 {
            arc.push(carry);
        }
        fresh = b & 0x80 == 0;
        if fresh {
            if out.is_empty() {
                // The first sub-identifier holds two arcs: 40 * X + Y, X at most 2.
                match arc.as_slice() {
                    [0..=39] => out.push_str("0."),
                    [40..=79] => {
                        subtract(&mut arc, 40);
                        out.push_str("1.");
                    }
                    _ => {
                        subtract(&mut arc, 80);
                        out.push_str("2.");
                    }
                }
            } else {
                out.push('.');
            }
            decimal(&mut out, &arc);
            arc = vec![0];
        }
    }
    fresh.then_some(out)
}

/// The base of [`oid`]'s limbs: nine decimal digits each.
const LIMB: u64 = 1_000_000_000;

/// `arc -= n`, for an `arc` of at least `n` and `n` under one limb.
fn subtract(arc: &mut Vec<u64>, n: u64) {
    let mut borrow = n;
    for limb in arc.iter_mut() {
        if *limb >= borrow {
            *limb -= borrow;
            break;
        }
        *limb = *limb + LIMB - borrow;
        borrow = 1;
    }
    while arc.len() > 1 && arc.last() == Some(&0) {
        arc.pop();
    }
}

/// Appends `arc` in decimal: the top limb as is, the others as nine digits.
fn decimal(out: &mut String, arc: &[u64]) {
    let mut limbs = arc.iter().rev();
    if let Some(top) = limbs.next() {
        out.push_str(&top.to_string());
    }
    for limb in limbs {
        let digits = limb.to_string();
        for _ in digits.len()..9 {
            out.push('0');
        }
        out.push_str(&digits);
    }
}

/// The size in bits of a non-negative INTEGER's contents: leading zero
/// bytes are skipped, then the top byte's leading zero bits.
pub(crate) fn unsigned_bits(content: &[u8]) -> u64 {
    let digits: &[u8] = match content.iter().position(|&b| b != 0) {
        Some(i) => content.get(i..).unwrap_or_default(),
        None => return 0,
    };
    let top = digits.first().map_or(0, |b| u64::from(b.leading_zeros()));
    u64::try_from(digits.len())
        .unwrap_or(u64::MAX)
        .saturating_mul(8)
        .saturating_sub(top)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(bytes: &[u8]) -> Result<Tlv, Error> {
        let mut budget = 100;
        Reader::new(bytes, 0..bytes.len(), &mut budget).next()
    }

    fn bad_at(r: Result<Tlv, Error>) -> Option<usize> {
        match r {
            Err(Error::Bad(Bad(at))) => Some(at),
            Ok(_) | Err(Error::Spent(_)) => None,
        }
    }

    /// X.690 §8.1.3 lengths and the reader's window (GA-31: each boundary
    /// below let a mutant live). The offsets name the first bad byte.
    #[test]
    fn lengths_and_windows_follow_x690() {
        let mut budget = 100;
        let in_window = |bytes: &[u8], end: usize, budget: &mut u64| bad_at(Reader::new(bytes, 0..end, budget).next());
        // A window that ends before the tag, or right after it.
        assert_eq!(in_window(&[OCTET_STRING, 0], 0, &mut budget), Some(0));
        assert_eq!(in_window(&[OCTET_STRING, 0x81, 0x80], 1, &mut budget), Some(1));
        // 0x80 is the indefinite length, refused at the length octet.
        let mut indefinite = vec![OCTET_STRING, 0x80];
        indefinite.resize(2 + 0x80, 0);
        assert_eq!(bad_at(read(&indefinite)), Some(1));
        // More than four length octets is refused there, before any is read.
        assert_eq!(bad_at(read(&[OCTET_STRING, 0x85, 1, 0, 0, 0, 0])), Some(1));
        assert_eq!(bad_at(read(&[OCTET_STRING, 0x85, 1])), Some(1));
        // A length octet missing, at the end of the bytes or of the window.
        assert_eq!(bad_at(read(&[OCTET_STRING, 0x81])), Some(2));
        let mut past = vec![OCTET_STRING, 0x81, 0x80];
        past.resize(3 + 0x80, 0);
        assert_eq!(in_window(&past, 2, &mut budget), Some(2));
        // A long form after another element: offsets count from its own tag.
        let mut two = vec![0x05, 0x00, OCTET_STRING, 0x81, 0x80];
        two.resize(5 + 0x80, 0xaa);
        let mut r = Reader::new(&two, 0..two.len(), &mut budget);
        assert_eq!(r.next().map(|t| t.whole), Ok(0..2));
        assert_eq!(r.next().map(|t| (t.content, t.whole)), Ok((5..133, 2..133)));
        // Four length octets: the longest, and minimal only from 16 MiB.
        let mut big = vec![OCTET_STRING, 0x84, 1, 0, 0, 0];
        big.resize(6 + (1 << 24), 0);
        assert_eq!(read(&big).map(|t| t.content), Ok(6..6 + (1 << 24)));
        // `optional` sees nothing past its window, whatever follows it.
        let pair = [0x05, 0x00, 0x05, 0x00];
        let mut r = Reader::new(&pair, 0..2, &mut budget);
        assert!(r.next().is_ok());
        assert_eq!(r.optional(0x05), Ok(None));
    }

    /// An OBJECT IDENTIFIER's contents up to 64 bytes are read (GA-31).
    #[test]
    fn oids_up_to_64_bytes_are_read() {
        let mut content = vec![0x2a];
        content.resize(64, 0x01);
        let dotted = oid(&content).expect("64 bytes");
        assert_eq!(dotted, format!("1.2{}", ".1".repeat(63)));
        content.push(0x01);
        assert_eq!(oid(&content), None, "65 bytes");
    }

    /// X.690 §8.2.1, §8.3.1, §8.6.2 (audit GA-23, GA-28).
    #[test]
    fn contents_fit_their_type() {
        for (bytes, ok) in [
            (&[BOOLEAN, 1, 0xff][..], true),
            (&[BOOLEAN, 0], false),
            (&[BOOLEAN, 2, 0, 0], false),
            (&[INTEGER, 1, 0], true),
            (&[INTEGER, 0], false),
            (&[BIT_STRING, 1, 0], true),
            (&[BIT_STRING, 2, 7, 0x80], true),
            (&[BIT_STRING, 0], false),
            (&[BIT_STRING, 1, 1], true),
            (&[BIT_STRING, 2, 8, 0], false),
            (&[OCTET_STRING, 0], true),
        ] {
            assert_eq!(read(bytes).is_ok(), ok, "{bytes:02x?}");
        }
        assert!(
            matches!(read(&[INTEGER, 0]), Err(Error::Bad(Bad(2)))),
            "at the contents"
        );
    }

    #[test]
    fn finish_wants_nothing_left() {
        let bytes = [INTEGER, 1, 0, INTEGER, 1, 0];
        let mut budget = 10;
        let mut r = Reader::new(&bytes, 0..bytes.len(), &mut budget);
        r.next().expect("the first");
        assert!(matches!(r.finish(), Err(Error::Bad(Bad(3)))));
        r.next().expect("the second");
        assert!(r.finish().is_ok());
    }

    #[test]
    fn lengths_are_strict_der() {
        assert_eq!(read(&[0x30, 0x00]).map(|t| t.content), Ok(2..2));
        assert_eq!(
            read(&[0x04, 0x81, 0x80]).err(),
            Some(Error::Bad(Bad(1))),
            "past the end: bad at its length"
        );
        assert_eq!(
            read(&[0x04, 0x81, 0x05, 1, 2, 3, 4, 5]).err(),
            Some(Error::Bad(Bad(1))),
            "short form fits"
        );
        assert_eq!(
            read(&[0x30, 0x80, 0, 0]).err(),
            Some(Error::Bad(Bad(1))),
            "indefinite length"
        );
        assert_eq!(
            read(&[0x04, 0x82, 0x00, 0x80]).err(),
            Some(Error::Bad(Bad(2))),
            "leading zero length byte"
        );
        assert_eq!(
            read(&[0x1f, 0x01, 0x00]).err(),
            Some(Error::Bad(Bad(0))),
            "high tag number"
        );
        assert_eq!(read(&[0x30]).err(), Some(Error::Bad(Bad(1))), "no length");
        let mut long = vec![0x04, 0x81, 0x80];
        long.extend([7u8; 0x80]);
        assert_eq!(read(&long).map(|t| t.content), Ok(3..131));
    }

    #[test]
    fn the_budget_counts_elements() {
        let bytes = [0x05, 0x00, 0x05, 0x00];
        let mut budget = 1;
        let mut r = Reader::new(&bytes, 0..4, &mut budget);
        assert!(r.next().is_ok());
        assert_eq!(r.next().err(), Some(Error::Spent(Spent)));
    }

    #[test]
    fn oids_decode_canonically() {
        // 1.2.840.113549.1.1.11 (sha256WithRSAEncryption) and 2.5.29.19.
        assert_eq!(
            oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b]).as_deref(),
            Some("1.2.840.113549.1.1.11")
        );
        assert_eq!(oid(&[0x55, 0x1d, 0x13]).as_deref(), Some("2.5.29.19"));
        // The first byte 40 is 1.0, not 0.40 (X.690 §8.19.4).
        assert_eq!(oid(&[0x28, 0x00]).as_deref(), Some("1.0.0"));
        assert_eq!(oid(&[0x27]).as_deref(), Some("0.39"));
        assert_eq!(oid(&[0x2a, 0x80, 0x01]), None, "a leading 0x80 byte");
        assert_eq!(oid(&[0x2a, 0x86]), None, "a sub-identifier that does not end");
        assert_eq!(oid(&[]), None);
        assert_eq!(oid(&[0x2a; 65]), None, "over 64 bytes");
    }

    /// Arcs at and past one 10^9 limb and past 64 bits (audit GA-27), each
    /// encoded by X.690 §8.19 from a `u128`.
    #[test]
    fn oid_arcs_of_any_size_decode() {
        let encode = |subs: &[u128]| {
            let mut out = Vec::new();
            for &n in subs {
                let mut groups = vec![u8::try_from(n & 0x7f).expect("seven bits")];
                let mut v = n >> 7;
                while v > 0 {
                    groups.push(u8::try_from(v & 0x7f).expect("seven bits") | 0x80);
                    v >>= 7;
                }
                out.extend(groups.iter().rev());
            }
            out
        };
        for (subs, want) in [
            (vec![79], "1.39"),
            (vec![80], "2.0"),
            (vec![42, 999_999_999], "1.2.999999999"),
            (vec![42, 1_000_000_000], "1.2.1000000000"),
            (vec![42, 1_000_000_001], "1.2.1000000001"),
            (vec![1_000_000_050], "2.999999970"),
            (vec![105, u128::from(u64::MAX) + 1], "2.25.18446744073709551616"),
            (
                vec![105, 329_800_735_698_586_629_295_641_978_511_506_172_918],
                "2.25.329800735698586629295641978511506172918",
            ),
        ] {
            assert_eq!(oid(&encode(&subs)).as_deref(), Some(want), "{subs:?}");
        }
    }

    #[test]
    fn integer_sizes() {
        assert_eq!(unsigned_bits(&[0x00, 0x80, 0x00]), 16);
        assert_eq!(unsigned_bits(&[0x01, 0x00]), 9);
        assert_eq!(unsigned_bits(&[0x00]), 0);
    }
}
