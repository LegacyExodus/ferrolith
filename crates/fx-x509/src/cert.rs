//! The parts of an X.509 certificate this crate reads (RFC 5280 §4.1),
//! walked in its fixed order with the bounded DER reader.

use crate::der::{
    self, BIT_STRING, BOOLEAN, Error, GENERALIZED_TIME, INTEGER, OCTET_STRING, OID, Reader, SEQUENCE, Tlv, UTC_TIME,
};
use std::collections::BTreeSet;
use std::ops::Range;

/// An AlgorithmIdentifier (RFC 5280 §4.1.1.2): its OID and its parameters.
#[derive(Clone, Debug)]
pub(crate) struct Alg {
    pub(crate) oid: String,
    pub(crate) params: Option<Tlv>,
}

/// What a certificate says, as ranges into the DER bytes it came from.
#[derive(Clone, Debug)]
pub(crate) struct Cert {
    /// The whole certificate: the bytes its fingerprint covers.
    pub(crate) der: Range<usize>,
    /// `signatureAlgorithm`, outside `tbsCertificate`.
    pub(crate) signature: Alg,
    pub(crate) key_alg: Alg,
    /// The subjectPublicKey BIT STRING's bits, after its unused-bits octet.
    pub(crate) key: Range<usize>,
    /// `notBefore` and `notAfter` as `YYYY-MM-DDTHH:MM:SSZ`, or `None` when
    /// RFC 5280 §4.1.2.5 does not allow how they are written.
    pub(crate) not_before: Option<String>,
    pub(crate) not_after: Option<String>,
    pub(crate) issuer: Range<usize>,
    /// serialNumber's content octets.
    pub(crate) serial: Range<usize>,
    pub(crate) subject: Range<usize>,
    /// basicConstraints: `cA` and `pathLenConstraint`.
    pub(crate) basic_constraints: Option<(bool, Option<u32>)>,
    /// keyUsage bits, bit 0 (digitalSignature) as the highest of 9.
    pub(crate) key_usage: Option<u16>,
    /// `id-pe-mtcCertificationAuthority-SHA256` is present (ADR-0006 §5).
    pub(crate) mtc_authority: bool,
    /// subjectKeyIdentifier (RFC 5280 §4.2.1.2).
    pub(crate) subject_key_id: Option<SubjectKeyId>,
    /// authorityKeyIdentifier (RFC 5280 §4.2.1.1).
    pub(crate) authority_key_id: Option<AuthorityKeyId>,
    /// The X.509 version, 1 to 3; `None` for another value (RFC 5280 §4.1.2.1).
    pub(crate) version: Option<u8>,
}

/// `SubjectKeyIdentifier ::= KeyIdentifier` (RFC 5280 §4.2.1.2), an OCTET STRING.
#[derive(Clone, Debug)]
pub(crate) enum SubjectKeyId {
    /// keyIdentifier's octets.
    Read(Range<usize>),
    /// Present but not readable: OpenSSL marks such a certificate invalid.
    Malformed,
}

/// `AuthorityKeyIdentifier ::= SEQUENCE { keyIdentifier [0], authorityCertIssuer [1], authorityCertSerialNumber [2] }`
/// (RFC 5280 §4.2.1.1), as ranges into the DER.
#[derive(Clone, Debug)]
pub(crate) enum AuthorityKeyId {
    Read {
        /// keyIdentifier's octets.
        key_id: Option<Range<usize>>,
        /// The first directoryName of authorityCertIssuer: the whole Name.
        issuer: Option<Range<usize>>,
        /// authorityCertSerialNumber's content octets.
        serial: Option<Range<usize>>,
    },
    /// Present but not readable: OpenSSL marks such a certificate invalid.
    Malformed,
}

const BASIC_CONSTRAINTS: &str = "2.5.29.19";
const KEY_USAGE: &str = "2.5.29.15";
const MTC_AUTHORITY: &str = "1.3.6.1.5.5.7.1.38";
const SUBJECT_KEY_ID: &str = "2.5.29.14";
const AUTHORITY_KEY_ID: &str = "2.5.29.35";

/// Reads the certificate at `range` of `bytes`. Every SEQUENCE is read in
/// full and in order, as OpenSSL's decoder reads it; OpenSSL refuses one with
/// more in it. A certificate OpenSSL marks invalid is refused too: a repeated
/// extension (RFC 5280 §4.2; `ossl_x509v3_cache_extensions`), or inner and
/// outer signature algorithms that differ (§4.1.1.2; `ossl_x509_verify_ex`).
pub(crate) fn read(bytes: &[u8], range: Range<usize>, budget: &mut u64) -> Result<Cert, Error> {
    let mut top = Reader::new(bytes, range, budget);
    let outer = top.expect(SEQUENCE)?;
    let mut cert = top.inside(&outer);
    let tbs = cert.expect(SEQUENCE)?;
    let (key_alg, key, not_before, not_after, issuer, serial, subject, ext, inner_sig, version) = {
        let mut t = cert.inside(&tbs);
        // version [0] EXPLICIT Version DEFAULT v1, where v1(0), v2(1), v3(2)
        // (RFC 5280 §4.1.2.1). OpenSSL reads any INTEGER here; `t_x509.c`
        // names only these three.
        let version = match t.optional(0xa0)? {
            None => Some(1),
            Some(v) => {
                let mut inner = t.inside(&v);
                let n = inner.expect(INTEGER)?;
                inner.finish()?;
                match bytes.get(n.content.clone()) {
                    Some([0]) => Some(1),
                    Some([1]) => Some(2),
                    Some([2]) => Some(3),
                    _ => None,
                }
            }
        };
        let serial = t.expect(INTEGER)?.content;
        let inner_sig = t.expect(SEQUENCE)?.whole; // signature (the inner copy)
        let issuer = t.expect(SEQUENCE)?;
        let validity = t.expect(SEQUENCE)?;
        let (not_before, not_after) = {
            let mut v = t.inside(&validity);
            let a = v.next()?;
            let b = v.next()?;
            v.finish()?;
            (time(bytes, &a), time(bytes, &b))
        };
        let subject = t.expect(SEQUENCE)?;
        let spki = t.expect(SEQUENCE)?;
        let (key_alg, key) = {
            let mut s = t.inside(&spki);
            let alg_tlv = s.expect(SEQUENCE)?;
            let alg = algorithm(&mut s, &alg_tlv, bytes)?;
            let bits = s.expect(BIT_STRING)?;
            s.finish()?;
            (alg, bits.content.start.saturating_add(1)..bits.content.end)
        };
        t.optional(0x81)?; // issuerUniqueID [1]
        t.optional(0x82)?; // subjectUniqueID [2]
        let ext = t.optional(0xa3)?;
        // An element out of place would hide the extensions after it (GA-23).
        t.finish()?;
        (
            key_alg,
            key,
            not_before,
            not_after,
            issuer.whole,
            serial,
            subject.whole,
            ext,
            inner_sig,
            version,
        )
    };
    let sig_tlv = cert.expect(SEQUENCE)?;
    if bytes.get(inner_sig) != bytes.get(sig_tlv.whole.clone()) {
        return Err(Error::Bad(der::Bad(sig_tlv.whole.start)));
    }
    let signature = algorithm(&mut cert, &sig_tlv, bytes)?;
    cert.expect(BIT_STRING)?;
    cert.finish()?;

    let mut out = Cert {
        der: outer.whole,
        signature,
        key_alg,
        key,
        not_before,
        not_after,
        issuer,
        serial,
        subject,
        basic_constraints: None,
        key_usage: None,
        mtc_authority: false,
        subject_key_id: None,
        authority_key_id: None,
        version,
    };
    if let Some(ext) = ext {
        let mut wrapper = cert.inside(&ext);
        let list = wrapper.expect(SEQUENCE)?;
        wrapper.finish()?;
        let mut exts = wrapper.inside(&list);
        let mut seen: BTreeSet<&[u8]> = BTreeSet::new();
        while !exts.is_empty() {
            let e = exts.expect(SEQUENCE)?;
            let mut f = exts.inside(&e);
            let id = f.expect(OID)?;
            f.optional(BOOLEAN)?; // critical
            let value = f.expect(OCTET_STRING)?;
            f.finish()?;
            let content = bytes.get(id.content.clone()).unwrap_or_default();
            if !seen.insert(content) {
                return Err(Error::Bad(der::Bad(e.whole.start)));
            }
            match der::oid(content).as_deref() {
                Some(BASIC_CONSTRAINTS) => out.basic_constraints = Some(basic_constraints(&mut f, &value, bytes)?),
                Some(KEY_USAGE) => out.key_usage = Some(key_usage(&mut f, &value, bytes)?),
                Some(MTC_AUTHORITY) => out.mtc_authority = true,
                // Read only to tell a self-signed certificate (lib.rs): a
                // malformed key identifier never makes the certificate
                // unreadable, but a spent budget still stops the read (R12).
                Some(SUBJECT_KEY_ID) => {
                    out.subject_key_id = Some(match octets(&mut f, &value) {
                        Ok(id) => SubjectKeyId::Read(id),
                        Err(Error::Bad(_)) => SubjectKeyId::Malformed,
                        Err(spent @ Error::Spent(_)) => return Err(spent),
                    });
                }
                Some(AUTHORITY_KEY_ID) => {
                    out.authority_key_id = Some(match authority_key_id(&mut f, &value) {
                        Ok(a) => a,
                        Err(Error::Bad(_)) => AuthorityKeyId::Malformed,
                        Err(spent @ Error::Spent(_)) => return Err(spent),
                    });
                }
                Some(_) | None => {}
            }
        }
    }
    Ok(out)
}

/// An AlgorithmIdentifier's OID and optional parameters.
pub(crate) fn algorithm(r: &mut Reader<'_, '_>, t: &Tlv, bytes: &[u8]) -> Result<Alg, Error> {
    let mut a = r.inside(t);
    let id = a.expect(OID)?;
    let oid =
        der::oid(bytes.get(id.content.clone()).unwrap_or_default()).ok_or(Error::Bad(der::Bad(id.whole.start)))?;
    let params = if a.is_empty() { None } else { Some(a.next()?) };
    a.finish()?;
    Ok(Alg { oid, params })
}

/// `BasicConstraints ::= SEQUENCE { cA BOOLEAN DEFAULT FALSE, pathLenConstraint INTEGER OPTIONAL }`.
fn basic_constraints(r: &mut Reader<'_, '_>, value: &Tlv, bytes: &[u8]) -> Result<(bool, Option<u32>), Error> {
    let mut v = r.inside(value);
    let seq = v.expect(SEQUENCE)?;
    let mut s = v.inside(&seq);
    let ca = match s.optional(BOOLEAN)? {
        Some(b) => bytes.get(b.content.clone()).is_some_and(|c| c.iter().any(|&x| x != 0)),
        None => false,
    };
    let path_len = match s.optional(INTEGER)? {
        Some(n) => {
            let c = bytes.get(n.content.clone()).unwrap_or_default();
            if c.first().is_some_and(|&b| b & 0x80 != 0) || c.len() > 5 {
                None // negative or too large: not a usable bound
            } else {
                c.iter()
                    .try_fold(0u32, |acc, &d| acc.checked_mul(256)?.checked_add(u32::from(d)))
            }
        }
        None => None,
    };
    s.finish()?;
    Ok((ca, path_len))
}

/// `SubjectKeyIdentifier ::= KeyIdentifier`, an OCTET STRING inside the extension's value.
fn octets(r: &mut Reader<'_, '_>, value: &Tlv) -> Result<Range<usize>, Error> {
    let mut v = r.inside(value);
    let id = v.expect(OCTET_STRING)?;
    Ok(id.content)
}

/// An AuthorityKeyIdentifier's three optional fields. Of the issuer's
/// GeneralNames only the first directoryName (`[4]`, a Name) counts, as in
/// OpenSSL's `X509_check_akid`. Anything after the three fields is malformed.
fn authority_key_id(r: &mut Reader<'_, '_>, value: &Tlv) -> Result<AuthorityKeyId, Error> {
    const KEY_ID: u8 = 0x80;
    const ISSUER: u8 = 0xa1;
    const SERIAL: u8 = 0x82;
    const DIRECTORY_NAME: u8 = 0xa4;
    let mut v = r.inside(value);
    let seq = v.expect(SEQUENCE)?;
    let mut s = v.inside(&seq);
    let key_id = s.optional(KEY_ID)?.map(|t| t.content);
    let issuer = match s.optional(ISSUER)? {
        Some(names) => {
            let mut g = s.inside(&names);
            let mut first = None;
            while !g.is_empty() {
                let name = g.next()?;
                if first.is_none() && name.tag == DIRECTORY_NAME {
                    let mut d = g.inside(&name);
                    first = Some(d.expect(SEQUENCE)?.whole);
                }
            }
            first
        }
        None => None,
    };
    let serial = s.optional(SERIAL)?.map(|t| t.content);
    if !s.is_empty() {
        return Err(Error::Bad(der::Bad(seq.content.end)));
    }
    Ok(AuthorityKeyId::Read { key_id, issuer, serial })
}

/// `KeyUsage ::= BIT STRING`: the first nine named bits, digitalSignature
/// first. The bits the first octet marks unused are cleared, as OpenSSL
/// clears them (`ossl_c2i_ASN1_BIT_STRING`); the reader has checked that
/// count is 0 to 7.
pub(crate) fn key_usage(r: &mut Reader<'_, '_>, value: &Tlv, bytes: &[u8]) -> Result<u16, Error> {
    let mut v = r.inside(value);
    let bits = v.expect(BIT_STRING)?;
    let c = bytes.get(bits.content.clone()).unwrap_or_default();
    let unused = u32::from(c.first().copied().unwrap_or(0));
    let data = c.get(1..).unwrap_or_default();
    let octet = |i: usize| {
        let b = data.get(i).copied().unwrap_or(0);
        if i + 1 == data.len() {
            b & 0xffu8.checked_shl(unused).unwrap_or(0)
        } else {
            b
        }
    };
    Ok((u16::from(octet(0)) << 1) | (u16::from(octet(1)) >> 7))
}

/// RFC 5280 §4.1.2.5: UTCTime `YYMMDDHHMMSSZ` (years 50-99 are 19xx) or
/// GeneralizedTime `YYYYMMDDHHMMSSZ`, both in UTC with seconds and nothing
/// more. Anything else is `None`; `fx_core::Timestamp` checks the calendar.
fn time(bytes: &[u8], t: &Tlv) -> Option<String> {
    let c = std::str::from_utf8(bytes.get(t.content.clone())?).ok()?;
    if !c.bytes().take(c.len().saturating_sub(1)).all(|b| b.is_ascii_digit()) || !c.ends_with('Z') {
        return None;
    }
    let full = match (t.tag, c.len()) {
        (UTC_TIME, 13) => {
            let yy: u32 = c.get(..2)?.parse().ok()?;
            format!("{}{}", if yy >= 50 { "19" } else { "20" }, c)
        }
        (GENERALIZED_TIME, 15) => c.to_owned(),
        _ => return None,
    };
    let d = |r: Range<usize>| full.get(r);
    Some(format!(
        "{}-{}-{}T{}:{}:{}Z",
        d(0..4)?,
        d(4..6)?,
        d(6..8)?,
        d(8..10)?,
        d(10..12)?,
        d(12..14)?
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut v = vec![tag, u8::try_from(content.len()).expect("short")];
        v.extend_from_slice(content);
        v
    }

    fn akid(content: &[u8]) -> (Vec<u8>, Result<AuthorityKeyId, Error>) {
        let bytes = tlv(OCTET_STRING, &tlv(SEQUENCE, content));
        let mut budget = 64;
        let mut r = Reader::new(&bytes, 0..bytes.len(), &mut budget);
        let value = r.expect(OCTET_STRING).expect("an OCTET STRING");
        let got = authority_key_id(&mut r, &value);
        (bytes, got)
    }

    fn path_len(n: &[u8]) -> Option<u32> {
        let bytes = tlv(
            OCTET_STRING,
            &tlv(SEQUENCE, &[tlv(BOOLEAN, &[0xff]), tlv(INTEGER, n)].concat()),
        );
        let mut budget = 64;
        let mut r = Reader::new(&bytes, 0..bytes.len(), &mut budget);
        let value = r.expect(OCTET_STRING).expect("an OCTET STRING");
        let (ca, len) = basic_constraints(&mut r, &value, &bytes).expect("well formed");
        assert!(ca);
        len
    }

    /// pathLenConstraint as an unsigned bound: negative, over five bytes, or
    /// over `u32` is no bound (GA-31).
    #[test]
    fn path_lengths_are_bounds_only_when_they_fit() {
        assert_eq!(path_len(&[0]), Some(0));
        assert_eq!(path_len(&[0x80]), None, "negative");
        assert_eq!(
            path_len(&[0, 0xff, 0xff, 0xff, 0xff]),
            Some(u32::MAX),
            "five bytes, a sign byte first"
        );
        assert_eq!(path_len(&[1, 0, 0, 0, 0]), None, "over u32");
        assert_eq!(path_len(&[0, 0, 0, 0, 0, 1]), None, "six bytes");
    }

    /// UTCTime and GeneralizedTime: digits, then `Z` (GA-31).
    #[test]
    fn times_are_digits_then_z() {
        let at = |tag: u8, text: &str| {
            let bytes = tlv(tag, text.as_bytes());
            time(
                &bytes,
                &Tlv {
                    tag,
                    content: 2..bytes.len(),
                    whole: 0..bytes.len(),
                },
            )
        };
        assert_eq!(at(UTC_TIME, "240101000000Z").as_deref(), Some("2024-01-01T00:00:00Z"));
        assert_eq!(at(UTC_TIME, "990101000000Z").as_deref(), Some("1999-01-01T00:00:00Z"));
        assert_eq!(
            at(GENERALIZED_TIME, "20500101000000Z").as_deref(),
            Some("2050-01-01T00:00:00Z")
        );
        assert_eq!(at(UTC_TIME, "2401010000a0Z"), None, "a letter, then Z");
        assert_eq!(at(UTC_TIME, "240101000000+"), None, "no Z");
    }

    /// keyIdentifier, the first directoryName after other GeneralNames, and
    /// the serial number; anything after them is malformed.
    #[test]
    fn authority_key_identifiers_are_read_as_openssl_reads_them() {
        let name = tlv(SEQUENCE, &tlv(0x31, &[]));
        let names = [tlv(0x82, b"a.b"), tlv(0xa4, &name), tlv(0xa4, &tlv(SEQUENCE, &[]))].concat();
        let full = [tlv(0x80, &[0xab, 0xcd]), tlv(0xa1, &names), tlv(0x82, &[7])].concat();
        let (bytes, got) = akid(&full);
        let Ok(AuthorityKeyId::Read { key_id, issuer, serial }) = got else {
            panic!("read")
        };
        let at = |r: Option<Range<usize>>| r.and_then(|r| bytes.get(r)).map(<[u8]>::to_vec);
        assert_eq!(at(key_id), Some(vec![0xab, 0xcd]));
        assert_eq!(at(issuer), Some(name), "the first directoryName, whole");
        assert_eq!(at(serial), Some(vec![7]));

        let (_, got) = akid(&[]);
        assert!(matches!(
            got,
            Ok(AuthorityKeyId::Read {
                key_id: None,
                issuer: None,
                serial: None
            })
        ));
        let (_, got) = akid(&[full.as_slice(), &tlv(0x83, &[1])].concat());
        assert!(matches!(got, Err(Error::Bad(_))), "a fourth field");
        let (_, got) = akid(&[tlv(0x82, &[7]), tlv(0x80, &[1])].concat());
        assert!(matches!(got, Err(Error::Bad(_))), "fields out of order");
    }

    fn usage(bits: &[u8]) -> Result<u16, Error> {
        let bytes = tlv(OCTET_STRING, &tlv(BIT_STRING, bits));
        let mut budget = 8;
        let mut r = Reader::new(&bytes, 0..bytes.len(), &mut budget);
        let value = r.expect(OCTET_STRING).expect("an OCTET STRING");
        key_usage(&mut r, &value, &bytes)
    }

    /// Each of the nine named bits alone, written as short as DER writes it,
    /// and the bits the first octet marks unused cleared (audit GA-28).
    #[test]
    fn every_key_usage_bit_is_its_own() {
        for bit in 0..9u32 {
            let want = 1u16 << (8 - bit);
            let octets: Vec<u8> = if bit < 8 {
                vec![u8::try_from(7 - bit).expect("fits"), 0x80 >> bit]
            } else {
                vec![7, 0, 0x80]
            };
            assert_eq!(usage(&octets).ok(), Some(want), "bit {bit}");
        }
        assert_eq!(usage(&[0]).ok(), Some(0), "no bits");
        assert_eq!(usage(&[1, 0xff]).ok(), Some(0xfe << 1), "the last bit unused");
        assert_eq!(usage(&[7, 0xff]).ok(), Some(0x80 << 1), "only the first bit used");
        assert_eq!(usage(&[7, 0xff, 0xff]).ok(), Some(0x1ff), "the first octet is whole");
        assert_eq!(
            usage(&[0, 0, 0xff]).ok(),
            Some(1),
            "only decipherOnly read from the second"
        );
        assert!(usage(&[8, 0xff]).is_err(), "more than 7 unused");
    }

    fn t(tag: u8, s: &str) -> Option<String> {
        let mut bytes = vec![tag, u8::try_from(s.len()).expect("short")];
        bytes.extend_from_slice(s.as_bytes());
        time(
            &bytes,
            &Tlv {
                tag,
                content: 2..bytes.len(),
                whole: 0..bytes.len(),
            },
        )
    }

    #[test]
    fn times_follow_rfc_5280() {
        assert_eq!(t(UTC_TIME, "491231235959Z").as_deref(), Some("2049-12-31T23:59:59Z"));
        assert_eq!(t(UTC_TIME, "500101000000Z").as_deref(), Some("1950-01-01T00:00:00Z"));
        assert_eq!(
            t(GENERALIZED_TIME, "99991231235959Z").as_deref(),
            Some("9999-12-31T23:59:59Z")
        );
        assert_eq!(t(UTC_TIME, "4912312359Z"), None, "no seconds");
        assert_eq!(t(GENERALIZED_TIME, "20301231235959.5Z"), None, "fractional seconds");
        assert_eq!(t(UTC_TIME, "491231235959+0100"), None, "an offset");
        assert_eq!(
            t(GENERALIZED_TIME, "491231235959Z"),
            None,
            "a UTCTime body under the wrong tag"
        );
    }
}
