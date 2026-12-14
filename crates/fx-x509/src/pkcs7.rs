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
/// constructed element only; tag 0 (end-of-contents) and high tag numbers
/// (none in CMS) are refused.
fn head(b: &[u8], at: usize, limit: usize) -> Result<Head, Error> {
    if at >= limit {
        return Err(bad(at));
    }
    let tag = *b.get(at).ok_or(bad(at))?;
    if tag == 0 || tag & 0x1f == 0x1f {
        return Err(bad(at));
    }
    let first = *b.get(at + 1).ok_or(bad(at))?;
    let (content, len) = match first {
        0..=0x7f => (at + 2, Some(usize::from(first))),
        0x80 if tag & 0x20 != 0 => (at + 2, None),
        0x81..=0x84 => {
            let n = usize::from(first & 0x7f);
            let digits = b.get(at + 2..at + 2 + n).ok_or(bad(at))?;
            let len = digits.iter().fold(0usize, |a, &d| (a << 8) | usize::from(d));
            (at + 2 + n, Some(len))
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
    let oid = bytes.get(at..at + SIGNED_DATA.len());
    oid == Some(&SIGNED_DATA[..]) || oid == Some(&SIGNED_AND_ENVELOPED[..])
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
    let limit = range.end.min(b.len());
    let top = head(b, range.start, limit)?;
    if top.tag != SEQUENCE {
        return Err(bad(range.start));
    }
    let mut info = Children::of(&top, limit);
    let (at, kind, _) = info.expect(b, OID, budget)?;
    let oid = b
        .get(at..at + SIGNED_DATA.len())
        .filter(|_| kind.end == Some(at + SIGNED_DATA.len()));
    let enveloped = match oid {
        Some(o) if o == SIGNED_DATA => false,
        Some(o) if o == SIGNED_AND_ENVELOPED => true,
        _ => return Ok(None),
    };
    let (_, wrap, _) = info.expect(b, CONTEXT_0, budget)?;
    let mut w = Children::of(&wrap, limit);
    let (_, signed, _) = w.expect(b, SEQUENCE, budget)?;
    let mut s = Children::of(&signed, limit);
    s.expect(b, INTEGER, budget)?; // version
    if enveloped {
        s.expect(b, SET, budget)?; // recipientInfos
    }
    s.expect(b, SET, budget)?; // digestAlgorithms
    s.expect(b, SEQUENCE, budget)?; // encapContentInfo or encryptedContentInfo
    let mut certificates = Vec::new();
    let mut next = s.next(b, budget)?;
    if let Some((_, h, _)) = next.filter(|c| c.1.tag == CONTEXT_0) {
        let mut set = Children::of(&h, limit);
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
}
