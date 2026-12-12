//! Name equality as OpenSSL's `X509_NAME_cmp` decides it (x_name.c at
//! fc9cc249, `x509_name_canon` and `asn1_string_canon`): two names are equal
//! when their canonical forms are. RFC 5280 §7.1 asks for the same kind of
//! matching. In the canonical form:
//! - each RDN is a SET, so the order of its attributes does not count;
//! - an attribute keeps its type OID;
//! - a string value (UTF8String, BMPString, UniversalString, PrintableString,
//!   T61String, IA5String, VisibleString) becomes UTF-8, without leading or
//!   trailing whitespace, each run of whitespace one space, ASCII letters in
//!   lower case; any other value stays as written.
//!
//! A name this cannot read, or a string OpenSSL cannot convert to UTF-8,
//! falls back to byte equality.

use core::ops::Range;

use crate::der::{self, Reader};

const SET: u8 = 0x31;

/// Whether the names at `a` and `b` (each a whole Name SEQUENCE) are equal.
pub(crate) fn equal(der: &[u8], a: &Range<usize>, b: &Range<usize>) -> bool {
    let bytes = |r: &Range<usize>| der.get(r.clone());
    if bytes(a) == bytes(b) {
        return true;
    }
    match (canonical(der, a.clone()), canonical(der, b.clone())) {
        (Some(x), Some(y)) => x == y,
        _ => false,
    }
}

/// The RDNs, each its attributes' canonical encodings, sorted. An RDN with
/// no attributes is left out, as OpenSSL's entry list has none of it.
fn canonical(der: &[u8], name: Range<usize>) -> Option<Vec<Vec<Vec<u8>>>> {
    // Every element takes at least two bytes, so this never runs out first.
    let mut budget = u64::try_from(name.len()).ok()?;
    let mut r = Reader::new(der, name, &mut budget);
    let seq = r.expect(der::SEQUENCE).ok()?;
    r.finish().ok()?;
    let mut rdns = r.inside(&seq);
    let mut out = Vec::new();
    while !rdns.is_empty() {
        let set = rdns.expect(SET).ok()?;
        let mut entries = rdns.inside(&set);
        let mut rdn = Vec::new();
        while !entries.is_empty() {
            let atv = entries.expect(der::SEQUENCE).ok()?;
            let mut a = entries.inside(&atv);
            let oid = a.expect(der::OID).ok()?;
            let value = a.next().ok()?;
            a.finish().ok()?;
            let mut e = der.get(oid.whole)?.to_vec();
            match text(value.tag, der.get(value.content.clone())?) {
                Text::Utf8(s) => {
                    e.push(0x0c);
                    e.extend(fold(&s));
                }
                Text::Other => e.extend(der.get(value.whole)?),
                Text::Unconvertible => return None,
            }
            rdn.push(e);
        }
        if !rdn.is_empty() {
            rdn.sort();
            out.push(rdn);
        }
    }
    Some(out)
}

enum Text {
    Utf8(Vec<u8>),
    /// Not one of the string types OpenSSL makes canonical.
    Other,
    /// A string OpenSSL's `ASN1_STRING_to_UTF8` refuses.
    Unconvertible,
}

/// A string value as UTF-8 (`ASN1_STRING_to_UTF8`): one-byte strings are
/// read as Latin-1, BMPString as UCS-2 and UniversalString as UCS-4, both
/// big-endian, and surrogates are refused.
fn text(tag: u8, v: &[u8]) -> Text {
    let units = |n: usize| -> Text {
        if !v.len().is_multiple_of(n) {
            return Text::Unconvertible;
        }
        let mut s = String::new();
        for c in v.chunks_exact(n) {
            let u = c.iter().fold(0u32, |acc, &b| (acc << 8) | u32::from(b));
            match char::from_u32(u) {
                Some(ch) => s.push(ch),
                None => return Text::Unconvertible,
            }
        }
        Text::Utf8(s.into_bytes())
    };
    match tag {
        0x0c => core::str::from_utf8(v).map_or(Text::Unconvertible, |s| Text::Utf8(s.as_bytes().to_vec())),
        0x13 | 0x14 | 0x16 | 0x1a => units(1),
        0x1e => units(2),
        0x1c => units(4),
        _ => Text::Other,
    }
}

/// `asn1_string_canon`'s folding, byte by byte over UTF-8: whitespace is
/// ASCII's (tab, LF, VT, FF, CR, space); non-ASCII bytes are copied.
fn fold(s: &[u8]) -> Vec<u8> {
    let space = |b: &u8| matches!(b, 0x09..=0x0d | 0x20);
    let start = s.iter().position(|b| !space(b)).unwrap_or(s.len());
    let end = s.iter().rposition(|b| !space(b)).map_or(start, |i| i + 1);
    let mut out = Vec::with_capacity(end - start);
    let mut in_space = false;
    for b in s.get(start..end).unwrap_or_default() {
        if space(b) {
            if !in_space {
                out.push(b' ');
            }
            in_space = true;
        } else {
            out.push(b.to_ascii_lowercase());
            in_space = false;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One attribute: its type's OID content, the value's tag, the value.
    type Attribute<'a> = (&'a [u8], u8, &'a [u8]);

    /// A Name, each RDN a SET of attributes.
    fn name(rdns: &[&[Attribute<'_>]]) -> Vec<u8> {
        let tlv = |tag: u8, body: &[u8]| {
            let mut v = vec![tag, u8::try_from(body.len()).expect("short")];
            v.extend_from_slice(body);
            v
        };
        let mut seq = Vec::new();
        for rdn in rdns {
            let mut set = Vec::new();
            for (oid, tag, value) in *rdn {
                let mut atv = tlv(der::OID, oid);
                atv.extend(tlv(*tag, value));
                set.extend(tlv(der::SEQUENCE, &atv));
            }
            seq.extend(tlv(SET, &set));
        }
        tlv(der::SEQUENCE, &seq)
    }

    fn eq(a: &[u8], b: &[u8]) -> bool {
        let mut der = a.to_vec();
        der.extend_from_slice(b);
        equal(&der, &(0..a.len()), &(a.len()..der.len()))
    }

    const CN: &[u8] = &[0x55, 0x04, 0x03];
    const O: &[u8] = &[0x55, 0x04, 0x0a];
    const UTF8: u8 = 0x0c;
    const PRINTABLE: u8 = 0x13;
    const BMP: u8 = 0x1e;
    const OCTETS: u8 = 0x04;

    /// BMPString and UniversalString are big-endian code units, as
    /// `ASN1_STRING_to_UTF8` reads them (GA-31: a CJK character and UCS-4
    /// were untested).
    #[test]
    fn wide_strings_are_read_as_code_units() {
        const UNIVERSAL: u8 = 0x1c;
        let zhong = "\u{4e2d}".as_bytes();
        assert!(eq(
            &name(&[&[(CN, BMP, &[0x4e, 0x2d])]]),
            &name(&[&[(CN, UTF8, zhong)]])
        ));
        assert!(!eq(
            &name(&[&[(CN, BMP, &[0x4e, 0x2d])]]),
            &name(&[&[(CN, UTF8, b"-")]])
        ));
        assert!(eq(
            &name(&[&[(CN, UNIVERSAL, &[0, 0, 0, b'A', 0, 0, 0x4e, 0x2d])]]),
            &name(&[&[(CN, UTF8, "a\u{4e2d}".as_bytes())]])
        ));
    }

    #[test]
    fn names_compare_as_openssl_canonicalises_them() {
        let a = name(&[&[(O, UTF8, b"MY Company1")], &[(CN, UTF8, b"x")]]);
        assert!(
            eq(&a, &name(&[&[(O, UTF8, b"My Company1")], &[(CN, UTF8, b"x")]])),
            "case"
        );
        assert!(
            eq(
                &a,
                &name(&[&[(O, PRINTABLE, b" my \t company1 ")], &[(CN, UTF8, b"X")]])
            ),
            "type, spaces"
        );
        assert!(
            eq(
                &a,
                &name(&[&[(O, BMP, b"\0M\0Y\0 \0C\0o\0m\0p\0a\0n\0y\x001")], &[(CN, UTF8, b"x")]])
            ),
            "BMPString"
        );
        assert!(
            !eq(&a, &name(&[&[(O, UTF8, b"MY Company2")], &[(CN, UTF8, b"x")]])),
            "another value"
        );
        assert!(
            !eq(&a, &name(&[&[(CN, UTF8, b"MY Company1")], &[(CN, UTF8, b"x")]])),
            "another type"
        );
        assert!(
            !eq(&a, &name(&[&[(CN, UTF8, b"x")], &[(O, UTF8, b"MY Company1")]])),
            "RDN order counts"
        );
        assert!(
            !eq(&a, &name(&[&[(O, UTF8, b"MYCompany1")], &[(CN, UTF8, b"x")]])),
            "a space is kept"
        );
        assert!(!eq(&a, &name(&[&[(O, UTF8, b"MY Company1")]])), "an RDN fewer");
        let both = name(&[&[(O, UTF8, b"a"), (CN, UTF8, b"b")]]);
        assert!(
            eq(&both, &name(&[&[(CN, UTF8, b"B"), (O, UTF8, b"A")]])),
            "a SET's order does not count"
        );
        // Only ASCII folds; other values are compared as written.
        assert!(!eq(
            &name(&[&[(O, UTF8, "É".as_bytes())]]),
            &name(&[&[(O, UTF8, "é".as_bytes())]])
        ));
        assert!(!eq(&name(&[&[(O, OCTETS, b"A")]]), &name(&[&[(O, OCTETS, b"a")]])));
        // An odd-length BMPString cannot be converted: bytes only.
        assert!(!eq(&name(&[&[(O, BMP, b"\0A\0")]]), &name(&[&[(O, BMP, b"\0a\0")]])));
        assert!(eq(&name(&[]), &name(&[&[]])), "an empty RDN is no RDN");
    }
}
