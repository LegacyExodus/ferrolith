//! PKCS #7 / CMS `SignedData` bundles (RFC 2315 §9.1, RFC 5652 §5.1): the
//! certificates they carry (QUEUE B-01c).
//!
//! `ContentInfo ::= SEQUENCE { contentType OID, content [0] EXPLICIT … }`.
//! For `signedData` (1.2.840.113549.1.7.2) the content is `SEQUENCE {
//! version, digestAlgorithms SET, encapContentInfo SEQUENCE, certificates
//! [0] IMPLICIT SET OPTIONAL, crls [1] IMPLICIT SET OPTIONAL, signerInfos SET
//! }`. PKCS #7's `signedAndEnvelopedData` (…7.4, RFC 2315 §11) is the same
//! with `recipientInfos SET` first and an `encryptedContentInfo`.
//!
//! OpenSSL writes CMS, and some PKCS #7, in BER with indefinite lengths
//! (X.690 §8.1.3.6), so the container is walked as BER: every element costs
//! budget and the walk never recurses. Each certificate is then read as
//! strict DER by `cert::read` (RFC 5280 §4.1). The other
//! `CertificateChoices` (`[0]` to `[3]`: attribute and other certificates)
//! are not X.509 public-key certificates and are passed over.

use crate::der::{Bad, Error, INTEGER, OID, SEQUENCE, Spent};
use std::ops::Range;

/// The `signedData` OID, with its header.
const SIGNED_DATA: [u8; 11] = [0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
/// The `signedAndEnvelopedData` OID, with its header.
const SIGNED_AND_ENVELOPED: [u8; 11] = [0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x04];
const SET: u8 = 0x31;
const CONTEXT_0: u8 = 0xa0;
const CONTEXT_1: u8 = 0xa1;

/// One element's header: its tag, where its content starts, and where it
/// ends (`None` for an indefinite length).
#[derive(Clone, Copy, Debug)]
struct Head {
    tag: u8,
    content: usize,
    end: Option<usize>,
}

fn bad(at: usize) -> Error {
    Error::Bad(Bad(at))
}

/// The header at `at`, within `limit`. An indefinite length is allowed for a
/// constructed element only. Tag 0 (end-of-contents), primitive or
/// constructed, is refused (X.690 §8.1.5). A high tag number (`0x1f`, then
/// up to 4 bytes) is read, since `encapContentInfo`'s content is ANY (the
/// #98 review); its `tag` is its first byte.
fn head(b: &[u8], at: usize, limit: usize) -> Result<Head, Error> {
    if at >= limit {
        return Err(bad(at));
    }
    let tag = *b.get(at).ok_or(bad(at))?;
    if tag & 0xdf == 0 {
        return Err(bad(at));
    }
    let mut len_at = at + 1;
    if tag & 0x1f == 0x1f {
        let more = b.get(len_at..limit.min(len_at + 4)).unwrap_or_default();
        let n = more.iter().position(|&x| x & 0x80 == 0).ok_or(bad(at))?;
        len_at += n + 1;
    }
    let first = *b.get(len_at).ok_or(bad(at))?;
    let (content, len) = match first {
        0..=0x7f => (len_at + 1, Some(usize::from(first))),
        0x80 if tag & 0x20 != 0 => (len_at + 1, None),
        0x81..=0x84 => {
            let n = usize::from(first & 0x7f);
            let digits = b.get(len_at + 1..len_at + 1 + n).ok_or(bad(at))?;
            let len = digits.iter().fold(0usize, |a, &d| (a << 8) | usize::from(d));
            (len_at + 1 + n, Some(len))
        }
        _ => return Err(bad(at)),
    };
    if content > limit {
        return Err(bad(at));
    }
    let end = match len {
        Some(l) => Some(content.checked_add(l).filter(|&e| e <= limit).ok_or(bad(at))?),
        None => None,
    };
    Ok(Head { tag, content, end })
}

/// Whether two end-of-contents octets sit at `at`, within `limit`.
fn eoc(b: &[u8], at: usize, limit: usize) -> bool {
    at + 2 <= limit && b.get(at..at + 2) == Some(&[0, 0][..])
}

/// Where the element at `at` ends. Nested indefinite lengths are counted,
/// not recursed into.
fn end_of(b: &[u8], at: usize, limit: usize, budget: &mut u64) -> Result<usize, Error> {
    let mut open = 0usize;
    let mut pos = at;
    loop {
        *budget = budget.checked_sub(1).ok_or(Error::Spent(Spent))?;
        if open > 0 && eoc(b, pos, limit) {
            pos += 2;
            open -= 1;
        } else {
            let h = head(b, pos, limit)?;
            match h.end {
                Some(e) => pos = e,
                None => {
                    open += 1;
                    pos = h.content;
                }
            }
        }
        if open == 0 {
            return Ok(pos);
        }
    }
}

/// The children of a constructed element, one after another.
struct Children {
    pos: usize,
    end: Option<usize>,
    limit: usize,
}

impl Children {
    fn of(h: &Head, limit: usize) -> Self {
        Self {
            pos: h.content,
            end: h.end,
            limit: h.end.unwrap_or(limit),
        }
    }

    /// The next child (its start, header and end), or `None` past the last.
    /// An indefinite parent ends at its end-of-contents octets.
    fn next(&mut self, b: &[u8], budget: &mut u64) -> Result<Option<(usize, Head, usize)>, Error> {
        match self.end {
            Some(e) if self.pos == e => return Ok(None),
            None if eoc(b, self.pos, self.limit) => {
                self.pos += 2;
                self.end = Some(self.pos);
                return Ok(None);
            }
            _ => {}
        }
        let at = self.pos;
        let h = head(b, at, self.limit)?;
        let end = end_of(b, at, self.limit, budget)?;
        self.pos = end;
        Ok(Some((at, h, end)))
    }

    /// The next child, which must have `tag`.
    fn expect(&mut self, b: &[u8], tag: u8, budget: &mut u64) -> Result<(usize, Head, usize), Error> {
        let at = self.pos;
        match self.next(b, budget)? {
            Some(c) if c.1.tag == tag => Ok(c),
            Some((at, ..)) => Err(bad(at)),
            None => Err(bad(at)),
        }
    }

    /// Where the parent ends, once nothing is left in it.
    fn finish(&mut self, b: &[u8], budget: &mut u64) -> Result<usize, Error> {
        match self.next(b, budget)? {
            Some((at, ..)) => Err(bad(at)),
            None => Ok(self.pos),
        }
    }
}

/// Whether `bytes` opens as a ContentInfo whose content type carries
/// certificates: a SEQUENCE whose first element is the `signedData` or
/// `signedAndEnvelopedData` OID. Only the leading headers are read, so a cut
/// bundle is accepted, then listed.
pub(crate) fn starts_like_signed_data(bytes: &[u8]) -> bool {
    let at = match bytes.get(..2) {
        Some(&[SEQUENCE, n @ 0..=0x80]) if n != 0 => 2,
        Some(&[SEQUENCE, n @ 0x81..=0x84]) => 2 + usize::from(n & 0x7f),
        _ => return false,
    };
    // The OID's length may be long in BER (`06 81 09`; the #98 review).
    let value = match bytes.get(at..at + 2) {
        Some(&[OID, 9]) => at + 2,
        Some(&[OID, n @ 0x81..=0x84]) => {
            let digits = bytes.get(at + 2..at + 2 + usize::from(n & 0x7f)).unwrap_or_default();
            if digits
                .iter()
                .fold(0usize, |a, &d| a.saturating_mul(256) | usize::from(d))
                != 9
            {
                return false;
            }
            at + 2 + digits.len()
        }
        _ => return false,
    };
    let oid = bytes.get(value..value + 9);
    oid == Some(&SIGNED_DATA[2..]) || oid == Some(&SIGNED_AND_ENVELOPED[2..])
}

/// What a bundle holds.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Bundle {
    /// Each certificate's range, in order.
    pub(crate) certificates: Vec<Range<usize>>,
    /// Where the ContentInfo ends.
    pub(crate) end: usize,
}

/// The ContentInfo at `range` of `b`: `None` when its content type is not
/// `signedData` (enveloped or plain data: no certificate list), else its
/// certificates.
pub(crate) fn read(b: &[u8], range: Range<usize>, budget: &mut u64) -> Result<Option<Bundle>, Error> {
    // A read costs budget before anything is parsed (the #98 review).
    *budget = budget.checked_sub(1).ok_or(Error::Spent(Spent))?;
    let limit = range.end.min(b.len());
    let top = head(b, range.start, limit)?;
    if top.tag != SEQUENCE {
        return Err(bad(range.start));
    }
    let mut info = Children::of(&top, limit);
    let (_, kind, _) = info.expect(b, OID, budget)?;
    // The OID's value, whatever form its length takes (BER; the #98 review).
    let oid = kind.end.and_then(|e| b.get(kind.content..e));
    let enveloped = match oid {
        Some(o) if o == &SIGNED_DATA[2..] => false,
        Some(o) if o == &SIGNED_AND_ENVELOPED[2..] => true,
        _ => return Ok(None),
    };
    // Each element is bounded by its parent's end (the #98 review).
    let (_, wrap, _) = info.expect(b, CONTEXT_0, budget)?;
    let mut w = Children::of(&wrap, info.limit);
    let (_, signed, _) = w.expect(b, SEQUENCE, budget)?;
    let mut s = Children::of(&signed, w.limit);
    s.expect(b, INTEGER, budget)?; // version
    if enveloped {
        s.expect(b, SET, budget)?; // recipientInfos
    }
    s.expect(b, SET, budget)?; // digestAlgorithms
    s.expect(b, SEQUENCE, budget)?; // encapContentInfo or encryptedContentInfo
    let mut certificates = Vec::new();
    let mut next = s.next(b, budget)?;
    if let Some((_, h, _)) = next.filter(|c| c.1.tag == CONTEXT_0) {
        let mut set = Children::of(&h, s.limit);
        while let Some((at, c, end)) = set.next(b, budget)? {
            if c.tag == SEQUENCE {
                certificates.push(at..end);
            }
        }
        next = s.next(b, budget)?;
    }
    if next.is_some_and(|c| c.1.tag == CONTEXT_1) {
        next = s.next(b, budget)?; // crls
    }
    match next {
        Some((_, h, _)) if h.tag == SET => {} // signerInfos
        Some((at, ..)) => return Err(bad(at)),
        None => return Err(bad(s.pos)),
    }
    s.finish(b, budget)?;
    w.finish(b, budget)?;
    let end = info.finish(b, budget)?;
    Ok(Some(Bundle { certificates, end }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        match content.len() {
            n @ 0..=0x7f => out.push(u8::try_from(n).expect("short")),
            n => {
                out.push(0x82);
                out.extend(u16::try_from(n).expect("fits").to_be_bytes());
            }
        }
        out.extend(content);
        out
    }

    /// `[tag] 0x80 … 00 00`: an indefinite length.
    fn ber(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag, 0x80];
        out.extend(content);
        out.extend([0, 0]);
        out
    }

    fn cert(n: u8) -> Vec<u8> {
        tlv(SEQUENCE, &tlv(INTEGER, &[n]))
    }

    /// A DER or BER element writer.
    type Wrap = fn(u8, &[u8]) -> Vec<u8>;

    fn signed(certs: Option<Vec<u8>>, crls: bool, wrap: Wrap) -> Vec<u8> {
        signed_as(&SIGNED_DATA, certs, crls, wrap)
    }

    fn signed_as(kind: &[u8], certs: Option<Vec<u8>>, crls: bool, wrap: Wrap) -> Vec<u8> {
        let mut sd = tlv(INTEGER, &[1]);
        if kind == SIGNED_AND_ENVELOPED {
            sd.extend(tlv(SET, &[])); // recipientInfos
        }
        sd.extend(tlv(SET, &[]));
        sd.extend(wrap(
            SEQUENCE,
            &tlv(OID, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01]),
        ));
        if let Some(c) = certs {
            sd.extend(wrap(CONTEXT_0, &c));
        }
        if crls {
            sd.extend(tlv(CONTEXT_1, &[]));
        }
        sd.extend(tlv(SET, &[]));
        let mut info = kind.to_vec();
        info.extend(wrap(CONTEXT_0, &wrap(SEQUENCE, &sd)));
        wrap(SEQUENCE, &info)
    }

    fn certs_of(b: &[u8]) -> Result<Option<Vec<Vec<u8>>>, Error> {
        let mut budget = 1_000;
        Ok(read(b, 0..b.len(), &mut budget)?.map(|x| {
            assert_eq!(x.end, b.len(), "the ContentInfo ends where the bytes do");
            x.certificates.iter().map(|r| b[r.clone()].to_vec()).collect()
        }))
    }

    /// DER and BER bundles give the same certificates, in order; other
    /// certificate choices are passed over.
    #[test]
    fn certificates_are_found_in_der_and_ber() {
        let mut set = cert(1);
        set.extend(tlv(0xa1, &[5])); // a v1 attribute certificate
        set.extend(cert(2));
        let wraps: [Wrap; 2] = [tlv, ber];
        for wrap in wraps {
            let b = signed(Some(set.clone()), true, wrap);
            assert!(starts_like_signed_data(&b));
            assert_eq!(certs_of(&b), Ok(Some(vec![cert(1), cert(2)])));
        }
        assert_eq!(certs_of(&signed(None, false, tlv)), Ok(Some(vec![])), "no certificates");
        // signedAndEnvelopedData: recipientInfos first, then as signedData.
        let both = signed_as(&SIGNED_AND_ENVELOPED, Some(cert(3)), false, tlv);
        assert!(starts_like_signed_data(&both));
        assert_eq!(certs_of(&both), Ok(Some(vec![cert(3)])));
        let mut as_signed = both.clone();
        let i = at_oid_end(&as_signed);
        as_signed[i] = 0x02; // the same body called signedData
        assert!(certs_of(&as_signed).is_err(), "signedData has no recipientInfos");
    }

    /// Another content type is not a bundle; a cut or padded one is broken.
    #[test]
    fn other_content_and_broken_bundles() {
        let enveloped = tlv(
            SEQUENCE,
            &[
                tlv(OID, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x03]),
                tlv(CONTEXT_0, &[]),
            ]
            .concat(),
        );
        assert_eq!(certs_of(&enveloped), Ok(None));
        assert!(!starts_like_signed_data(&enveloped));
        let good = signed(Some(cert(1)), false, ber);
        let cut = &good[..good.len() - 1];
        assert!(certs_of(cut).is_err(), "a missing end-of-contents octet");
        assert!(starts_like_signed_data(cut));
        let mut no_signers = signed(Some(cert(1)), false, tlv);
        let n = no_signers.len();
        no_signers.truncate(n - 2); // drop signerInfos, the lengths now overrun
        assert!(certs_of(&no_signers).is_err());
        let mut extra = signed(Some(cert(1)), false, ber);
        let at = extra.len() - 6; // inside the SignedData, before its end
        extra.splice(at..at, tlv(INTEGER, &[0]));
        assert!(certs_of(&extra).is_err(), "an element after signerInfos");
        // signerInfos is not optional: the same bundle with every length right.
        let mut sd = tlv(INTEGER, &[1]);
        sd.extend(tlv(SET, &[]));
        sd.extend(tlv(
            SEQUENCE,
            &tlv(OID, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01]),
        ));
        sd.extend(tlv(CONTEXT_0, &cert(1)));
        let mut info = SIGNED_DATA.to_vec();
        info.extend(tlv(CONTEXT_0, &tlv(SEQUENCE, &sd)));
        assert!(certs_of(&tlv(SEQUENCE, &info)).is_err(), "no signerInfos");
        sd.extend(tlv(INTEGER, &[0]));
        let mut info = SIGNED_DATA.to_vec();
        info.extend(tlv(CONTEXT_0, &tlv(SEQUENCE, &sd)));
        assert!(certs_of(&tlv(SEQUENCE, &info)).is_err(), "signerInfos must be a SET");
    }

    /// Headers: tag 0 (an end-of-contents where an element must be), an
    /// indefinite length on a primitive, and a length past the limit are refused.
    #[test]
    fn headers_follow_x690() {
        let ok = |b: &[u8], limit| head(b, 0, limit).is_ok();
        assert!(ok(&[0x30, 0x80, 0, 0], 4), "constructed, indefinite");
        assert!(!ok(&[0x04, 0x80, 0, 0], 4), "primitive, indefinite (X.690 8.1.3.2)");
        assert!(ok(&[0x02, 0x01, 0x05], 3));
        assert!(!ok(&[0x00, 0x01, 0x05], 3), "tag 0");
        assert!(!ok(&[0x1f, 0x01, 0x05], 3), "a high tag number");
        assert!(!ok(&[0x02, 0x02, 0x05, 0x06], 3), "past the limit, inside the bytes");
        assert!(!ok(&[0x02, 0x81, 0x01, 0x05], 3), "past the limit, long form");
    }

    /// The last byte of the content type OID.
    fn at_oid_end(b: &[u8]) -> usize {
        b.windows(SIGNED_DATA.len() - 1)
            .position(|w| w == &SIGNED_DATA[..10])
            .expect("the OID")
            + 10
    }

    /// Every element costs budget; nested indefinite lengths do not recurse.
    #[test]
    fn deep_ber_spends_the_budget() {
        let depth = 200_000;
        let mut b = [0x30, 0x80].repeat(depth);
        b.extend([0, 0].repeat(depth));
        let mut budget = 1_000_000;
        assert_eq!(end_of(&b, 0, b.len(), &mut budget), Ok(b.len()));
        let mut small = 1_000;
        assert_eq!(end_of(&b, 0, b.len(), &mut small), Err(Error::Spent(Spent)));
    }

    /// The #98 review: BER that OpenSSL reads. A high tag number inside the
    /// content (ANY), and the signedData OID with a long length, are read;
    /// a constructed tag 0 is refused; a read costs budget before parsing.
    #[test]
    fn ber_forms_openssl_reads() {
        // encapContentInfo holding [31] (9f 1f) as its content.
        let mut sd = tlv(INTEGER, &[1]);
        sd.extend(tlv(SET, &[]));
        let mut encap = tlv(OID, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01]);
        encap.extend(ber(CONTEXT_0, &[0x9f, 0x1f, 0x01, 0x41]));
        sd.extend(ber(SEQUENCE, &encap));
        sd.extend(tlv(CONTEXT_0, &cert(7)));
        sd.extend(tlv(SET, &[]));
        let mut info = SIGNED_DATA.to_vec();
        info.extend(ber(CONTEXT_0, &ber(SEQUENCE, &sd)));
        assert_eq!(certs_of(&ber(SEQUENCE, &info)), Ok(Some(vec![cert(7)])));
        // A constructed tag 0 is not a tag, even where any tag is read (the
        // certificate set).
        let mut sd = tlv(INTEGER, &[1]);
        sd.extend(tlv(SET, &[]));
        sd.extend(tlv(
            SEQUENCE,
            &tlv(OID, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01]),
        ));
        let mut set = cert(5);
        set.extend([0x20, 0x00]);
        sd.extend(tlv(CONTEXT_0, &set));
        sd.extend(tlv(SET, &[]));
        let mut zero = SIGNED_DATA.to_vec();
        zero.extend(tlv(CONTEXT_0, &tlv(SEQUENCE, &sd)));
        assert!(certs_of(&tlv(SEQUENCE, &zero)).is_err());
        // `06 81 09`: the same OID, its length in long form.
        let der = signed(Some(cert(3)), false, tlv);
        let mut long = vec![SEQUENCE, 0x82, 0, 0, OID, 0x81, 0x09];
        long.extend(&SIGNED_DATA[2..]);
        long.extend(&der[2 + SIGNED_DATA.len()..]);
        let n = u16::try_from(long.len() - 4).expect("fits").to_be_bytes();
        long[2..4].copy_from_slice(&n);
        assert!(starts_like_signed_data(&long));
        assert_eq!(certs_of(&long), Ok(Some(vec![cert(3)])));
        // The read's own cost comes first, before a broken first byte.
        assert_eq!(read(&der, 0..der.len(), &mut 0), Err(Error::Spent(Spent)));
        assert_eq!(read(&[0], 0..1, &mut 0), Err(Error::Spent(Spent)));
    }
}
