//! The parts of an X.509 certificate this crate reads (RFC 5280 §4.1),
//! walked in its fixed order with the bounded DER reader.

use crate::der::{
    self, BIT_STRING, BOOLEAN, Error, GENERALIZED_TIME, INTEGER, OCTET_STRING, OID, Reader, SEQUENCE, Tlv, UTC_TIME,
};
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
    pub(crate) subject: Range<usize>,
    /// basicConstraints: `cA` and `pathLenConstraint`.
    pub(crate) basic_constraints: Option<(bool, Option<u32>)>,
    /// keyUsage bits, bit 0 (digitalSignature) as the highest of 9.
    pub(crate) key_usage: Option<u16>,
    /// `id-pe-mtcCertificationAuthority-SHA256` is present (ADR-0006 §5).
    pub(crate) mtc_authority: bool,
}

const BASIC_CONSTRAINTS: &str = "2.5.29.19";
const KEY_USAGE: &str = "2.5.29.15";
const MTC_AUTHORITY: &str = "1.3.6.1.5.5.7.1.38";

/// Reads the certificate at `range` of `bytes`.
pub(crate) fn read(bytes: &[u8], range: Range<usize>, budget: &mut u64) -> Result<Cert, Error> {
    let mut top = Reader::new(bytes, range, budget);
    let outer = top.expect(SEQUENCE)?;
    let mut cert = top.inside(&outer);
    let tbs = cert.expect(SEQUENCE)?;
    let (key_alg, key, not_before, not_after, issuer, subject, ext) = {
        let mut t = cert.inside(&tbs);
        t.optional(0xa0)?; // version [0] EXPLICIT
        t.expect(INTEGER)?; // serialNumber
        t.expect(SEQUENCE)?; // signature (the inner copy)
        let issuer = t.expect(SEQUENCE)?;
        let validity = t.expect(SEQUENCE)?;
        let (not_before, not_after) = {
            let mut v = t.inside(&validity);
            let a = v.next()?;
            let b = v.next()?;
            (time(bytes, &a), time(bytes, &b))
        };
        let subject = t.expect(SEQUENCE)?;
        let spki = t.expect(SEQUENCE)?;
        let (key_alg, key) = {
            let mut s = t.inside(&spki);
            let alg_tlv = s.expect(SEQUENCE)?;
            let alg = algorithm(&mut s, &alg_tlv, bytes)?;
            let bits = s.expect(BIT_STRING)?;
            (alg, bits.content.start.saturating_add(1)..bits.content.end)
        };
        t.optional(0x81)?; // issuerUniqueID [1]
        t.optional(0x82)?; // subjectUniqueID [2]
        let ext = t.optional(0xa3)?;
        (key_alg, key, not_before, not_after, issuer.whole, subject.whole, ext)
    };
    let sig_tlv = cert.expect(SEQUENCE)?;
    let signature = algorithm(&mut cert, &sig_tlv, bytes)?;
    cert.expect(BIT_STRING)?;

    let mut out = Cert {
        der: outer.whole,
        signature,
        key_alg,
        key,
        not_before,
        not_after,
        issuer,
        subject,
        basic_constraints: None,
        key_usage: None,
        mtc_authority: false,
    };
    if let Some(ext) = ext {
        let mut wrapper = cert.inside(&ext);
        let list = wrapper.expect(SEQUENCE)?;
        let mut exts = wrapper.inside(&list);
        while !exts.is_empty() {
            let e = exts.expect(SEQUENCE)?;
            let mut f = exts.inside(&e);
            let id = f.expect(OID)?;
            f.optional(BOOLEAN)?; // critical
            let value = f.expect(OCTET_STRING)?;
            let content = bytes.get(id.content.clone()).unwrap_or_default();
            match der::oid(content).as_deref() {
                Some(BASIC_CONSTRAINTS) => out.basic_constraints = Some(basic_constraints(&mut f, &value, bytes)?),
                Some(KEY_USAGE) => out.key_usage = Some(key_usage(&mut f, &value, bytes)?),
                Some(MTC_AUTHORITY) => out.mtc_authority = true,
                Some(_) | None => {}
            }
        }
    }
    Ok(out)
}

/// An AlgorithmIdentifier's OID and optional parameters.
fn algorithm(r: &mut Reader<'_, '_>, t: &Tlv, bytes: &[u8]) -> Result<Alg, Error> {
    let mut a = r.inside(t);
    let id = a.expect(OID)?;
    let oid =
        der::oid(bytes.get(id.content.clone()).unwrap_or_default()).ok_or(Error::Bad(der::Bad(id.whole.start)))?;
    let params = if a.is_empty() { None } else { Some(a.next()?) };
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
    Ok((ca, path_len))
}

/// `KeyUsage ::= BIT STRING`: the first nine named bits, digitalSignature first.
fn key_usage(r: &mut Reader<'_, '_>, value: &Tlv, bytes: &[u8]) -> Result<u16, Error> {
    let mut v = r.inside(value);
    let bits = v.expect(BIT_STRING)?;
    let c = bytes.get(bits.content.clone()).unwrap_or_default();
    let first = u16::from(c.get(1).copied().unwrap_or(0));
    let second = u16::from(c.get(2).copied().unwrap_or(0));
    Ok((first << 1) | (second >> 7))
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
