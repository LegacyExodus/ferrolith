//! Keys and certificate requests (QUEUE B-01b): the `x509-key` extractor.
//!
//! | Format | PEM label | Read |
//! |---|---|---|
//! | SubjectPublicKeyInfo (RFC 5280 §4.1.2.7) | `PUBLIC KEY` | the key, as a certificate's subject key |
//! | PKCS #1 (RFC 8017 App. A.1) | `RSA PUBLIC KEY`, `RSA PRIVATE KEY` | the modulus's size |
//! | PKCS #8 (RFC 5958) | `PRIVATE KEY` | the key by its OID; an RSA modulus; an ML-DSA or ML-KEM key's encoding |
//! | PKCS #8 encrypted (RFC 5958 §3, RFC 8018) | `ENCRYPTED PRIVATE KEY` | the scheme: cipher, KDF and hash; the key is `encrypted` |
//! | SEC 1 (RFC 5915) | `EC PRIVATE KEY` | the curve |
//! | OpenSSL's DSA (`DSAPrivateKey`) | `DSA PRIVATE KEY` | p's size |
//! | PKCS #10 (RFC 2986) | `CERTIFICATE REQUEST`, `NEW CERTIFICATE REQUEST` | the key, the requested keyUsage, the signature |
//! | OpenSSH (`ssh.rs`) | `OPENSSH PRIVATE KEY`; public key lines | the key; the cipher and KDF |
//!
//! A PEM block is read as its label's format first, then as the others (Go's
//! `crypto/tls` loads a PKCS #8 key under `RSA PRIVATE KEY`). A binary file
//! named like a key (`KEY_DER_NAMES`) that starts like one
//! (`starts_like_a_key`) is read as each DER format in turn; the first that
//! reads whole is the one.
//!
//! **Secrets (ADR-0007 §3, Q-T5).** A private key's facts sit at its BEGIN
//! line, or a DER file's first element header: never at the key's bytes, so
//! no record holds a digest of them. A public key's and a request's facts
//! cover the whole block. A public key line's facts cover the type and the
//! base64, never the comment (often `user@host`).

use crate::cert::{self, Alg};
use crate::der::{self, BIT_STRING, INTEGER, OCTET_STRING, OID, Reader, SEQUENCE, Tlv};
use crate::{KeyOf, Writer, known, oids, pem, ssh, text};
use fx_core::{
    ByteRange, Confidence, Digest256, ExtractError, FactSink, LimitKind, Limits, ParamValue, Resolved, Role,
    UnresolvedReason,
};
use std::ops::Range;

/// The labels this extractor reads (RFC 7468 §§ 7, 10-13; OpenSSL `pem.h`).
pub(crate) const LABELS: [&str; 10] = [
    "PUBLIC KEY",
    "RSA PUBLIC KEY",
    "PRIVATE KEY",
    "ENCRYPTED PRIVATE KEY",
    "RSA PRIVATE KEY",
    "EC PRIVATE KEY",
    "DSA PRIVATE KEY",
    "OPENSSH PRIVATE KEY",
    "CERTIFICATE REQUEST",
    "NEW CERTIFICATE REQUEST",
];

/// Binary files read as DER keys or requests.
pub(crate) const KEY_DER_NAMES: [&str; 8] = [".der", ".key", ".pk8", ".p8", ".pkcs8", ".csr", ".req", ".p10"];

const RSA: &str = "1.2.840.113549.1.1.1";
const EC: &str = "1.2.840.10045.2.1";
const DSA: &str = "1.2.840.10040.4.1";
const EXTENSION_REQUEST: &str = "1.2.840.113549.1.9.14";
const KEY_USAGE: &str = "2.5.29.15";

/// A DER format, as `key-format` names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Format {
    Spki,
    Pkcs1Public,
    Pkcs8,
    Pkcs8Encrypted,
    Pkcs1,
    Sec1,
    Dsa,
    Csr,
    Openssh,
}

impl Format {
    fn name(self) -> &'static str {
        match self {
            Format::Spki => "spki",
            Format::Pkcs1Public | Format::Pkcs1 => "pkcs1",
            Format::Pkcs8 => "pkcs8",
            Format::Pkcs8Encrypted => "pkcs8-encrypted",
            Format::Sec1 => "sec1",
            Format::Dsa => "openssl-dsa",
            Format::Csr => "pkcs10",
            Format::Openssh => "openssh",
        }
    }

    /// Whether the format holds a secret, so its facts sit off its bytes.
    fn private(self) -> bool {
        !matches!(self, Format::Spki | Format::Pkcs1Public | Format::Csr)
    }

    fn of_label(label: &[u8]) -> Option<Format> {
        Some(match label {
            b"PUBLIC KEY" => Format::Spki,
            b"RSA PUBLIC KEY" => Format::Pkcs1Public,
            b"PRIVATE KEY" => Format::Pkcs8,
            b"ENCRYPTED PRIVATE KEY" => Format::Pkcs8Encrypted,
            b"RSA PRIVATE KEY" => Format::Pkcs1,
            b"EC PRIVATE KEY" => Format::Sec1,
            b"DSA PRIVATE KEY" => Format::Dsa,
            b"OPENSSH PRIVATE KEY" => Format::Openssh,
            b"CERTIFICATE REQUEST" | b"NEW CERTIFICATE REQUEST" => Format::Csr,
            _ => return None,
        })
    }
}

/// The DER formats a binary file may be, in the order they are tried.
/// A bare PKCS #1 public key is two INTEGERs, as PKCS #3 DH parameters are:
/// `starts_like_a_key` tells them apart by the second (see there).
const DER_FORMATS: [Format; 8] = [
    Format::Csr,
    Format::Spki,
    Format::Pkcs8Encrypted,
    Format::Pkcs8,
    Format::Pkcs1,
    Format::Sec1,
    Format::Dsa,
    Format::Pkcs1Public,
];

/// What one DER key or request says, as ranges into its bytes.
#[derive(Clone, Debug)]
pub(crate) enum Parsed {
    /// SubjectPublicKeyInfo: the algorithm and the key's bits.
    Spki {
        alg: Alg,
        key: Range<usize>,
    },
    /// An RSA key read from PKCS #1: the modulus's size.
    Rsa {
        bits: Option<u64>,
    },
    /// PKCS #8: the algorithm and the privateKey octets.
    Pkcs8 {
        alg: Alg,
        private: Range<usize>,
    },
    /// The encryption scheme of an encrypted PKCS #8 key.
    Encrypted {
        scheme: Alg,
    },
    /// SEC 1: the parameters, when the key holds them.
    Sec1 {
        params: Option<Tlv>,
    },
    /// OpenSSL's DSA private key: p's size.
    Dsa {
        bits: Option<u64>,
    },
    Csr(Csr),
}

/// A certification request (RFC 2986 §4).
#[derive(Clone, Debug)]
pub(crate) struct Csr {
    der: Range<usize>,
    key_alg: Alg,
    key: Range<usize>,
    signature: Alg,
    key_usage: Option<u16>,
}

/// Reads `range` of `der` as `format`, whole: one element, every part in order.
pub(crate) fn read(
    format: Format,
    der: &[u8],
    range: Range<usize>,
    budget: &mut u64,
) -> Result<(Parsed, Tlv), der::Error> {
    let mut top = Reader::new(der, range, budget);
    let outer = top.expect(SEQUENCE)?;
    top.finish()?;
    let mut r = top.inside(&outer);
    let parsed = match format {
        Format::Spki => {
            let a = r.expect(SEQUENCE)?;
            let alg = cert::algorithm(&mut r, &a, der)?;
            let bits = r.expect(BIT_STRING)?;
            Parsed::Spki {
                alg,
                key: bits.content.start.saturating_add(1)..bits.content.end,
            }
        }
        Format::Pkcs1Public => {
            let n = r.expect(INTEGER)?;
            r.expect(INTEGER)?;
            Parsed::Rsa {
                bits: crate::positive_bits(der.get(n.content).unwrap_or_default()),
            }
        }
        Format::Pkcs8 => {
            // OneAsymmetricKey: version 0 (v1) or 1 (v2), with [1] publicKey only in v2.
            let v = r.expect(INTEGER)?;
            let a = r.expect(SEQUENCE)?;
            let alg = cert::algorithm(&mut r, &a, der)?;
            let private = r.expect(OCTET_STRING)?.content;
            r.optional(0xa0)?; // attributes
            match der.get(v.content.clone()) {
                Some([0]) => {}
                Some([1]) => {
                    r.optional(0x81)?;
                }
                _ => return Err(der::Error::Bad(der::Bad(v.whole.start))),
            }
            Parsed::Pkcs8 { alg, private }
        }
        Format::Pkcs8Encrypted => {
            let a = r.expect(SEQUENCE)?;
            let scheme = cert::algorithm(&mut r, &a, der)?;
            r.expect(OCTET_STRING)?;
            Parsed::Encrypted { scheme }
        }
        Format::Pkcs1 => {
            // RSAPrivateKey: version, n, e, d, p, q, dp, dq, qinv, then
            // otherPrimeInfos for version 1 (multi-prime), only there
            // (RFC 8017 A.1.2).
            let v = r.expect(INTEGER)?;
            let multi = match der.get(v.content.clone()) {
                Some([0]) => false,
                Some([1]) => true,
                _ => return Err(der::Error::Bad(der::Bad(v.whole.start))),
            };
            let n = r.expect(INTEGER)?;
            for _ in 0..7 {
                r.expect(INTEGER)?;
            }
            if multi {
                r.expect(SEQUENCE)?;
            }
            r.finish()?;
            Parsed::Rsa {
                bits: crate::positive_bits(der.get(n.content).unwrap_or_default()),
            }
        }
        Format::Sec1 => {
            let v = r.expect(INTEGER)?;
            if der.get(v.content.clone()) != Some(&[1][..]) {
                return Err(der::Error::Bad(der::Bad(v.whole.start)));
            }
            r.expect(OCTET_STRING)?;
            let params = match r.optional(0xa0)? {
                Some(p) => {
                    let mut inner = r.inside(&p);
                    let t = inner.next()?;
                    inner.finish()?;
                    Some(t)
                }
                None => None,
            };
            r.optional(0xa1)?; // publicKey
            Parsed::Sec1 { params }
        }
        Format::Dsa => {
            let v = r.expect(INTEGER)?;
            if der.get(v.content.clone()) != Some(&[0][..]) {
                return Err(der::Error::Bad(der::Bad(v.whole.start)));
            }
            let p = r.expect(INTEGER)?;
            for _ in 0..4 {
                r.expect(INTEGER)?; // q, g, y, x
            }
            Parsed::Dsa {
                bits: crate::positive_bits(der.get(p.content).unwrap_or_default()),
            }
        }
        Format::Csr => {
            let info = r.expect(SEQUENCE)?;
            let (key_alg, key, key_usage) = {
                let mut i = r.inside(&info);
                let v = i.expect(INTEGER)?;
                if der.get(v.content.clone()) != Some(&[0][..]) {
                    // Version 1 is the only one (RFC 2986 §4.1).
                    return Err(der::Error::Bad(der::Bad(v.whole.start)));
                }
                i.expect(SEQUENCE)?; // subject: never read (personal data)
                let spki = i.expect(SEQUENCE)?;
                let (key_alg, key) = {
                    let mut s = i.inside(&spki);
                    let a = s.expect(SEQUENCE)?;
                    let alg = cert::algorithm(&mut s, &a, der)?;
                    let bits = s.expect(BIT_STRING)?;
                    s.finish()?;
                    (alg, bits.content.start.saturating_add(1)..bits.content.end)
                };
                let attrs = i.optional(0xa0)?;
                i.finish()?;
                let key_usage = match attrs {
                    Some(a) => requested_key_usage(&mut i, &a, der)?,
                    None => None,
                };
                (key_alg, key, key_usage)
            };
            let s = r.expect(SEQUENCE)?;
            let signature = cert::algorithm(&mut r, &s, der)?;
            r.expect(BIT_STRING)?;
            Parsed::Csr(Csr {
                der: outer.whole.clone(),
                key_alg,
                key,
                signature,
                key_usage,
            })
        }
        Format::Openssh => return Err(der::Error::Bad(der::Bad(outer.whole.start))),
    };
    r.finish()?;
    Ok((parsed, outer))
}

/// keyUsage from a request's `extensionRequest` attribute (RFC 2985 §5.4.2).
fn requested_key_usage(r: &mut Reader<'_, '_>, attrs: &Tlv, der: &[u8]) -> Result<Option<u16>, der::Error> {
    let mut a = r.inside(attrs);
    let mut out = None;
    while !a.is_empty() {
        let attr = a.expect(SEQUENCE)?;
        let mut f = a.inside(&attr);
        let id = f.expect(OID)?;
        let values = f.expect(0x31)?;
        f.finish()?;
        if der::oid(der.get(id.content).unwrap_or_default()).as_deref() != Some(EXTENSION_REQUEST) {
            continue;
        }
        let mut v = f.inside(&values);
        let list = v.expect(SEQUENCE)?;
        v.finish()?;
        let mut exts = v.inside(&list);
        while !exts.is_empty() {
            let e = exts.expect(SEQUENCE)?;
            let mut x = exts.inside(&e);
            let eid = x.expect(OID)?;
            x.optional(der::BOOLEAN)?;
            let value = x.expect(OCTET_STRING)?;
            x.finish()?;
            if der::oid(der.get(eid.content).unwrap_or_default()).as_deref() == Some(KEY_USAGE) {
                out = Some(cert::key_usage(&mut x, &value, der)?);
            }
        }
    }
    Ok(out)
}

/// An ML-DSA or ML-KEM private key's encoding (RFC 9881 §6, RFC 9935 §6):
/// `seed [0]`, `expandedKey`, or `both`, each of its parameter set's size.
fn ml_encoding(der: &[u8], private: &Range<usize>, id: &str) -> Resolved<ParamValue> {
    // Seed, expanded private key and public key sizes (FIPS 204 Table 2,
    // FIPS 203 Table 3).
    let (seed, expanded, public) = match id {
        "ml-dsa-44" => (32, 2560, 1312),
        "ml-dsa-65" => (32, 4032, 1952),
        "ml-dsa-87" => (32, 4896, 2592),
        "ml-kem-512" => (64, 1632, 800),
        "ml-kem-768" => (64, 2400, 1184),
        "ml-kem-1024" => (64, 3168, 1568),
        _ => return Resolved::unknown(UnresolvedReason::UnsupportedSyntax),
    };
    // Pre-standard encodings OpenSSL still reads (its `input_formats`): the
    // raw seed or expanded key with no inner tag. A DER form is never exactly
    // these sizes, so the length alone tells them.
    match private.len() {
        n if n == seed => return text("bare-seed"),
        n if n == expanded => return text("bare-priv"),
        _ => {}
    }
    let mut budget = 8;
    let mut r = Reader::new(der, private.clone(), &mut budget);
    let mut read = || -> Result<&'static str, der::Error> {
        let t = r.next()?;
        r.finish()?;
        let len = t.content.len();
        let name = match t.tag {
            0x80 if len == seed => "seed",
            OCTET_STRING if len == expanded => "expanded",
            // OQS's form: the expanded key, then the public key.
            OCTET_STRING if len == expanded + public => "oqskeypair",
            SEQUENCE => {
                let mut b = r.inside(&t);
                let s = b.expect(OCTET_STRING)?;
                let e = b.expect(OCTET_STRING)?;
                b.finish()?;
                if s.content.len() != seed || e.content.len() != expanded {
                    return Err(der::Error::Bad(der::Bad(t.whole.start)));
                }
                "both"
            }
            _ => return Err(der::Error::Bad(der::Bad(t.whole.start))),
        };
        Ok(name)
    };
    match read() {
        Ok(name) => text(name),
        Err(_) => Resolved::unknown(UnresolvedReason::ParseError),
    }
}

/// One use of a key file's encryption: algorithm, role and parameters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Use {
    pub(crate) alg: Result<&'static str, (UnresolvedReason, &'static str, String)>,
    pub(crate) role: Role,
    pub(crate) mode: Option<&'static str>,
    pub(crate) hash: Option<Result<&'static str, String>>,
    pub(crate) key_bits: Option<u64>,
}

impl Use {
    fn of(alg: &'static str, role: Role) -> Use {
        Use {
            alg: Ok(alg),
            role,
            mode: None,
            hash: None,
            key_bits: None,
        }
    }

    fn cipher(alg: &'static str, mode: Option<&'static str>, key_bits: Option<u64>) -> Use {
        Use {
            mode,
            key_bits,
            ..Use::of(alg, Role::SymmetricEncryption)
        }
    }

    fn unknown(reason: UnresolvedReason, key: &'static str, value: &str, role: Role) -> Use {
        Use {
            alg: Err((reason, key, value.to_owned())),
            ..Use::of("", role)
        }
    }
}

const PBES2: &str = "1.2.840.113549.1.5.13";
const PBKDF2: &str = "1.2.840.113549.1.5.12";
const SCRYPT: &str = "1.3.6.1.4.1.11591.4.11";

/// A cipher OID as RFC 8018 App. B.2 and NIST's CSOR arc name it.
fn cipher_oid(oid: &str) -> Option<Use> {
    let aes = |id, mode| Some(Use::cipher(id, Some(mode), None));
    match oid {
        "1.3.14.3.2.7" => Some(Use::cipher("des", Some("cbc"), None)),
        "1.2.840.113549.3.7" => Some(Use::cipher("3des", Some("cbc"), None)),
        "1.2.840.113549.3.2" => Some(Use::cipher("rc2", Some("cbc"), None)),
        _ => {
            let arc = oid.strip_prefix("2.16.840.1.101.3.4.1.")?.parse::<u32>().ok()?;
            let id = match arc / 20 {
                0 => "aes-128",
                1 => "aes-192",
                2 => "aes-256",
                _ => return None,
            };
            match arc % 20 {
                1 => aes(id, "ecb"),
                2 => aes(id, "cbc"),
                3 => aes(id, "ofb"),
                4 => aes(id, "cfb"),
                6 => aes(id, "gcm"),
                7 => aes(id, "ccm"),
                _ => None,
            }
        }
    }
}

/// PBKDF2's PRF (RFC 8018 App. B.1.2; SHA-3 from NIST's CSOR arc).
fn prf_hash(oid: &str) -> Option<&'static str> {
    Some(match oid {
        "1.2.840.113549.2.7" => "sha-1",
        "1.2.840.113549.2.8" => "sha-224",
        "1.2.840.113549.2.9" => "sha-256",
        "1.2.840.113549.2.10" => "sha-384",
        "1.2.840.113549.2.11" => "sha-512",
        "2.16.840.1.101.3.4.2.13" => "sha3-224",
        "2.16.840.1.101.3.4.2.14" => "sha3-256",
        "2.16.840.1.101.3.4.2.15" => "sha3-384",
        "2.16.840.1.101.3.4.2.16" => "sha3-512",
        _ => return None,
    })
}

/// The uses an encrypted key's scheme makes (RFC 8018 §6 PBES1 and §6.2
/// PBES2; RFC 7292 App. C, PKCS #12's PBE). PBES1 and PKCS #12 derive the key
/// with a hash: that hash is a use of its own, role `hash`.
pub(crate) fn scheme(der: &[u8], alg: &Alg) -> Vec<Use> {
    let pbe = |c: Use, h: Result<&'static str, &'static str>| {
        let hash = match h {
            Ok(id) => Use::of(id, Role::Hash),
            Err(name) => Use::unknown(UnresolvedReason::UnsupportedSyntax, "name", name, Role::Hash),
        };
        vec![c, hash]
    };
    let des = || Use::cipher("des", Some("cbc"), None);
    let rc2 = |bits| Use::cipher("rc2", Some("cbc"), Some(bits));
    match alg.oid.as_str() {
        PBES2 => pbes2(der, alg.params.as_ref()).unwrap_or_else(|| {
            vec![Use::unknown(
                UnresolvedReason::ParseError,
                "name",
                "pbes2-params",
                Role::SymmetricEncryption,
            )]
        }),
        "1.2.840.113549.1.5.1" => pbe(des(), Err("md2")),
        "1.2.840.113549.1.5.4" => pbe(rc2(64), Err("md2")),
        "1.2.840.113549.1.5.3" => pbe(des(), Ok("md5")),
        "1.2.840.113549.1.5.6" => pbe(rc2(64), Ok("md5")),
        "1.2.840.113549.1.5.10" => pbe(des(), Ok("sha-1")),
        "1.2.840.113549.1.5.11" => pbe(rc2(64), Ok("sha-1")),
        "1.2.840.113549.1.12.1.1" => pbe(Use::cipher("rc4", None, Some(128)), Ok("sha-1")),
        "1.2.840.113549.1.12.1.2" => pbe(Use::cipher("rc4", None, Some(40)), Ok("sha-1")),
        "1.2.840.113549.1.12.1.3" | "1.2.840.113549.1.12.1.4" => {
            pbe(Use::cipher("3des", Some("cbc"), None), Ok("sha-1"))
        }
        "1.2.840.113549.1.12.1.5" => pbe(rc2(128), Ok("sha-1")),
        "1.2.840.113549.1.12.1.6" => pbe(rc2(40), Ok("sha-1")),
        other => vec![Use::unknown(
            UnresolvedReason::UnknownOid,
            "oid",
            other,
            Role::SymmetricEncryption,
        )],
    }
}

/// `PBES2-params ::= SEQUENCE { keyDerivationFunc, encryptionScheme }`.
fn pbes2(der: &[u8], params: Option<&Tlv>) -> Option<Vec<Use>> {
    let p = params.filter(|p| p.tag == SEQUENCE)?;
    let mut budget = 32;
    let mut r = Reader::new(der, p.content.clone(), &mut budget);
    let k = r.expect(SEQUENCE).ok()?;
    let kdf = cert::algorithm(&mut r, &k, der).ok()?;
    let e = r.expect(SEQUENCE).ok()?;
    let enc = cert::algorithm(&mut r, &e, der).ok()?;
    r.finish().ok()?;
    let mut out = Vec::new();
    match kdf.oid.as_str() {
        PBKDF2 => {
            // { salt, iterationCount, keyLength OPTIONAL, prf DEFAULT hmacWithSHA1 }
            let kp = kdf.params.as_ref().filter(|t| t.tag == SEQUENCE)?;
            let mut b = 16;
            let mut q = Reader::new(der, kp.content.clone(), &mut b);
            q.next().ok()?;
            q.expect(INTEGER).ok()?;
            q.optional(INTEGER).ok()?;
            let prf = match q.optional(SEQUENCE).ok()? {
                Some(t) => {
                    let a = cert::algorithm(&mut q, &t, der).ok()?;
                    prf_hash(&a.oid).ok_or(a.oid)
                }
                None => Ok("sha-1"),
            };
            q.finish().ok()?;
            out.push(Use {
                hash: Some(prf),
                ..Use::of("pbkdf2", Role::Kdf)
            });
        }
        SCRYPT => out.push(Use::of("scrypt", Role::Kdf)),
        other => out.push(Use::unknown(UnresolvedReason::UnknownOid, "oid", other, Role::Kdf)),
    }
    out.push(
        cipher_oid(&enc.oid)
            .unwrap_or_else(|| Use::unknown(UnresolvedReason::UnknownOid, "oid", &enc.oid, Role::SymmetricEncryption)),
    );
    Some(out)
}

/// A legacy PEM `DEK-Info` cipher (OpenSSL's EVP names, RFC 1423).
pub(crate) fn dek_cipher(name: &str) -> Use {
    let l = name.to_ascii_lowercase();
    let aes = l.strip_prefix("aes-").and_then(|r| r.split_once('-'));
    let known = match (l.as_str(), aes) {
        (_, Some((size, mode))) if matches!(mode, "cbc" | "cfb" | "ofb" | "ctr" | "ecb") => match size {
            "128" => Some(("aes-128", mode)),
            "192" => Some(("aes-192", mode)),
            "256" => Some(("aes-256", mode)),
            _ => None,
        },
        ("des-ede3-cbc" | "des-ede-cbc", _) => Some(("3des", "cbc")),
        ("des-cbc", _) => Some(("des", "cbc")),
        ("rc2-cbc", _) => Some(("rc2", "cbc")),
        ("bf-cbc", _) => Some(("blowfish", "cbc")),
        _ => None,
    };
    match known {
        // The mode is one of the literals above, so it is 'static.
        Some((id, mode)) => Use::cipher(id, MODES.iter().copied().find(|m| *m == mode), None),
        None => Use::unknown(
            UnresolvedReason::UnsupportedSyntax,
            "name",
            name,
            Role::SymmetricEncryption,
        ),
    }
}

const MODES: [&str; 5] = ["cbc", "cfb", "ofb", "ctr", "ecb"];

/// Whether a DER file starts like a key or a request, and not like a
/// certificate. The SEQUENCE's first element is either
/// - a version, INTEGER 0 or 1: PKCS #8, PKCS #1, SEC 1, OpenSSL DSA;
/// - or a SEQUENCE that opens with an OID (SPKI, encrypted PKCS #8) or with
///   version 0 (a request's CertificationRequestInfo);
/// - or exactly two INTEGERs whose second is odd and at least 17: a PKCS #1
///   public key's n and e (65537 in practice). PKCS #3 DH parameters are p
///   and g, and g is 2 or 5 (RFC 2631 §2.2 and OpenSSL's generator choice),
///   so they do not match.
///
/// X9.42 DH parameters (p, g, q), OCSP requests and CRLs do not match.
/// Only the leading headers are read, so a truncated key is accepted and
/// then listed.
pub(crate) fn starts_like_a_key(bytes: &[u8]) -> bool {
    /// The content start of the element at `at`, with its tag.
    fn head(bytes: &[u8], at: usize) -> Option<(u8, usize)> {
        let tag = *bytes.get(at)?;
        let start = match *bytes.get(at + 1)? {
            0..=0x7f => at + 2,
            n @ 0x81..=0x84 => at + 2 + usize::from(n & 0x7f),
            _ => return None,
        };
        Some((tag, start))
    }
    /// The end of the element at `at`, from its length.
    fn end(bytes: &[u8], at: usize) -> Option<usize> {
        let (_, start) = head(bytes, at)?;
        let len = match *bytes.get(at + 1)? {
            n @ 0..=0x7f => usize::from(n),
            _ => bytes
                .get(at + 2..start)?
                .iter()
                .fold(0usize, |a, &b| a.saturating_mul(256).saturating_add(usize::from(b))),
        };
        start.checked_add(len)
    }
    let rsa_public = |top: usize| -> Option<bool> {
        let n_end = end(bytes, top)?;
        let (tag, e_start) = head(bytes, n_end)?;
        let e = bytes.get(e_start..end(bytes, n_end)?)?;
        // DER INTEGERs are signed: a first byte of 0x80 or more is negative.
        let odd = e.first().is_some_and(|&b| b < 0x80) && e.last().is_some_and(|b| b & 1 == 1);
        let big = e.iter().skip_while(|&&b| b == 0).count() > 1 || e.last().is_some_and(|&b| b >= 17);
        Some(tag == INTEGER && odd && big && end(bytes, n_end)? == end(bytes, 0)?)
    };
    let version = |at: usize, most: u8| {
        bytes
            .get(at..at + 3)
            .is_some_and(|v| v[0] == INTEGER && v[1] == 1 && v[2] <= most)
    };
    if crate::starts_like_a_certificate(bytes) {
        return false;
    }
    match head(bytes, 0) {
        Some((SEQUENCE, top)) => match head(bytes, top) {
            Some((INTEGER, _)) => version(top, 1) || rsa_public(top) == Some(true),
            Some((SEQUENCE, inner)) => bytes.get(inner) == Some(&OID) || version(inner, 0),
            _ => false,
        },
        _ => false,
    }
}

/// Whether a PEM body carries RFC 1421 headers saying it is encrypted, and
/// its `DEK-Info` cipher.
fn legacy_encryption(body: &[u8]) -> Option<String> {
    let at = pem::find(body, b"Proc-Type:")?;
    let line_end = |from: usize| {
        body.get(from..)
            .and_then(|r| r.iter().position(|&b| b == b'\n' || b == b'\\'))
            .map_or(body.len(), |n| from + n)
    };
    let proc = body.get(at..line_end(at))?;
    pem::find(proc, b"ENCRYPTED")?;
    let dek = pem::find(body, b"DEK-Info:").map(|d| d + "DEK-Info:".len());
    Some(match dek {
        Some(d) => {
            let v = body.get(d..line_end(d)).unwrap_or_default();
            let v = v.split(|&b| b == b',').next().unwrap_or_default();
            String::from_utf8_lossy(v.trim_ascii()).into_owned()
        }
        None => String::new(),
    })
}

fn to_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

fn range(r: &Range<usize>) -> Result<ByteRange, ExtractError> {
    Ok(ByteRange::new(to_u64(r.start), to_u64(r.end))?)
}

/// Reads every key, request and public key line of the file.
pub(crate) fn extract(sink: &mut FactSink<'_>, limits: &Limits) -> Result<(), ExtractError> {
    let bytes = sink.file().bytes();
    if u64::try_from(bytes.len()).map_or(true, |n| n > limits.max_bytes) {
        return Err(ExtractError::LimitExceeded(LimitKind::Bytes));
    }
    let mut budget = limits.max_nodes;
    let max = usize::try_from(limits.max_bytes).unwrap_or(usize::MAX);
    let mut first_bad: Option<usize> = None;
    let mut note = |at: usize| {
        first_bad = Some(first_bad.map_or(at, |b| b.min(at)));
    };
    let spent = || ExtractError::LimitExceeded(LimitKind::Nodes);
    if sink.file().is_text() {
        let (blocks, open) = pem::blocks_with(bytes, &LABELS);
        for b in blocks {
            // Every block costs budget, so a file of broken blocks is bounded too.
            budget = budget.checked_sub(1).ok_or_else(spent)?;
            let Some(format) = bytes.get(b.label.clone()).and_then(Format::of_label) else {
                continue;
            };
            let header = b.whole.start..b.body.start;
            let at = if format.private() {
                header.clone()
            } else {
                b.whole.clone()
            };
            let body = bytes.get(b.body.clone()).unwrap_or_default();
            if let Some(cipher) = legacy_encryption(body) {
                // An encrypted body holds a private key whatever the label
                // says: the span stops at the header (Q-T5, #97 review).
                legacy_encrypted(sink, format, &cipher, range(&header)?)?;
                continue;
            }
            let Some(der) = pem::base64(body, max) else {
                note(b.whole.start);
                continue;
            };
            let ok = if format == Format::Openssh {
                match ssh::private(&der, &mut budget) {
                    Ok(p) => {
                        openssh_private(sink, &p, range(&at)?)?;
                        true
                    }
                    Err(der::Error::Spent(_)) => return Err(spent()),
                    Err(der::Error::Bad(_)) => false,
                }
            } else {
                // The label's own format first, then the others, as Go's
                // crypto/tls does (parsePrivateKey tries PKCS #1, PKCS #8 and
                // SEC 1 whatever the label): a PKCS #8 key under "RSA PRIVATE
                // KEY" is still a key. Its `key-format` is what it holds.
                let mut found = None;
                for f in std::iter::once(format).chain(DER_FORMATS.into_iter().filter(|&f| f != format)) {
                    match read(f, &der, 0..der.len(), &mut budget) {
                        Ok((parsed, _)) => {
                            found = Some((f, parsed));
                            break;
                        }
                        Err(der::Error::Spent(_)) => return Err(spent()),
                        Err(der::Error::Bad(_)) => {}
                    }
                }
                match found {
                    Some((f, parsed)) => {
                        let at = if format.private() || f.private() {
                            b.whole.start..b.body.start
                        } else {
                            b.whole.clone()
                        };
                        emit(sink, &der, f, &parsed, range(&at)?)?
                    }
                    None => false,
                }
            };
            if !ok {
                note(b.whole.start);
            }
        }
        if let Some(at) = open {
            note(at);
        }
        for line in ssh::public_lines(bytes, max, &mut budget).ok_or_else(spent)? {
            match ssh::key(&line.blob, &line.named) {
                Some(k) => {
                    let w = writer(Format::Openssh, range(&line.at)?);
                    ssh_key(sink, &w, "public-key", Ok(k))?;
                }
                None => note(line.at.start),
            }
        }
    } else {
        let mut found = None;
        for format in DER_FORMATS {
            let mut b = budget;
            match read(format, bytes, 0..bytes.len(), &mut b) {
                Ok((parsed, outer)) => {
                    found = Some((format, parsed, outer));
                    break;
                }
                Err(der::Error::Spent(_)) => return Err(spent()),
                Err(der::Error::Bad(_)) => {}
            }
        }
        match found {
            Some((format, parsed, outer)) => {
                let at = if format.private() {
                    outer.whole.start..outer.content.start
                } else {
                    outer.whole
                };
                if !emit(sink, bytes, format, &parsed, range(&at)?)? {
                    note(0);
                }
            }
            None => note(0),
        }
    }
    match first_bad {
        Some(at) => Err(ExtractError::Malformed { at: to_u64(at) }),
        None => Ok(()),
    }
}

fn writer(format: Format, range: ByteRange) -> Writer {
    Writer {
        range,
        base: vec![("key-format", format.name().to_owned())],
        field: "key-field",
        step: "key",
    }
}

/// Writes a parsed key's or request's facts at `at`. Returns false when part
/// of it could not be read (a PKCS #8 RSA key whose inner key is broken): its
/// use is still written, and the file is listed `malformed`.
fn emit(sink: &mut FactSink<'_>, der: &[u8], format: Format, p: &Parsed, at: ByteRange) -> Result<bool, ExtractError> {
    let synthetic = |oid: &str, params: Option<Tlv>| Alg {
        oid: oid.to_owned(),
        params,
    };
    let field = if format.private() { "private-key" } else { "public-key" };
    let w = writer(format, at);
    match p {
        Parsed::Spki { alg, key } => {
            let bits = match oids::key(&alg.oid) {
                Some(oids::Key::Rsa(_)) => crate::rsa_modulus_bits(der, key),
                Some(_) | None => None,
            };
            let k = KeyOf {
                alg,
                bits,
                key_usage: None,
            };
            crate::key_use(sink, &w, field, der, &k, &[])?;
        }
        Parsed::Rsa { bits } => {
            let alg = synthetic(RSA, None);
            crate::key_use(
                sink,
                &w,
                field,
                der,
                &KeyOf {
                    alg: &alg,
                    bits: *bits,
                    key_usage: None,
                },
                &[],
            )?;
        }
        Parsed::Dsa { bits } => {
            let alg = synthetic(DSA, None);
            crate::key_use(
                sink,
                &w,
                field,
                der,
                &KeyOf {
                    alg: &alg,
                    bits: *bits,
                    key_usage: None,
                },
                &[],
            )?;
        }
        Parsed::Sec1 { params } => {
            let alg = synthetic(EC, params.clone());
            crate::key_use(
                sink,
                &w,
                field,
                der,
                &KeyOf {
                    alg: &alg,
                    bits: None,
                    key_usage: None,
                },
                &[],
            )?;
        }
        Parsed::Pkcs8 { alg, private } => {
            let kind = oids::key(&alg.oid);
            let mut whole = true;
            let mut bits = None;
            let mut more = Vec::new();
            match kind {
                Some(oids::Key::Rsa(_)) => {
                    let mut b = 64;
                    match read(Format::Pkcs1, der, private.clone(), &mut b) {
                        Ok((Parsed::Rsa { bits: n }, _)) => bits = n,
                        Ok(_) | Err(_) => whole = false,
                    }
                }
                Some(oids::Key::Fixed(id)) if id.starts_with("ml-dsa-") || id.starts_with("ml-kem-") => {
                    let enc = ml_encoding(der, private, id);
                    whole = enc.value.is_some();
                    more.push(("private-key-encoding", enc));
                }
                Some(oids::Key::Ec | oids::Key::EcDh) => {
                    // The inner ECPrivateKey may name its curve again (RFC 5915
                    // §3). Two different curves: which one is the key's is not
                    // known (OpenSSL takes the inner one, pyca refuses both).
                    let mut b = 64;
                    let same = |p: &Option<Tlv>| match (p, &alg.params) {
                        (Some(i), Some(o)) => der.get(i.whole.clone()) == der.get(o.whole.clone()),
                        _ => true,
                    };
                    match read(Format::Sec1, der, private.clone(), &mut b) {
                        Ok((Parsed::Sec1 { params }, _)) if same(&params) => {}
                        Ok((Parsed::Sec1 { .. }, _)) => {
                            w.used(
                                sink,
                                field,
                                Err((UnresolvedReason::Ambiguous, "name", "ec-curve")),
                                Resolved::unknown(UnresolvedReason::Ambiguous),
                                None,
                            )?;
                            return Ok(false);
                        }
                        Ok(_) | Err(_) => whole = false,
                    }
                }
                Some(_) | None => {}
            }
            crate::key_use(
                sink,
                &w,
                field,
                der,
                &KeyOf {
                    alg,
                    bits,
                    key_usage: None,
                },
                &more,
            )?;
            return Ok(whole);
        }
        Parsed::Encrypted { scheme: s } => {
            // The key's algorithm is inside the ciphertext.
            w.used(
                sink,
                field,
                Err((UnresolvedReason::Encrypted, "name", "private-key")),
                Resolved::unknown(UnresolvedReason::Encrypted),
                None,
            )?;
            for u in scheme(der, s) {
                encryption_use(sink, &w, &u)?;
            }
        }
        Parsed::Csr(c) => csr(sink, der, c, at)?,
    }
    Ok(true)
}

/// A use of a key file's encryption, `key-field = encryption`.
fn encryption_use(sink: &mut FactSink<'_>, w: &Writer, u: &Use) -> Result<(), ExtractError> {
    let mut more = Vec::new();
    if let Some(m) = u.mode {
        more.push(("mode", text(m)));
    }
    if let Some(bits) = u.key_bits {
        more.push(("key-bits", known(ParamValue::Int(bits))));
    }
    match &u.hash {
        Some(Ok(h)) => more.push(("hash", text(h))),
        Some(Err(oid)) => {
            more.push(("hash", Resolved::unknown(UnresolvedReason::UnknownOid)));
            more.push(("hash-oid", text(oid)));
        }
        None => {}
    }
    let alg = match &u.alg {
        Ok(id) => Ok(*id),
        Err((reason, key, value)) => Err((*reason, *key, value.as_str())),
    };
    w.used_with(sink, "encryption", alg, known(u.role), Confidence::Proven, more)
}

/// An RSA, DSA or EC key under legacy PEM encryption (RFC 1421 headers): the
/// label names the key, `DEK-Info` the cipher, and OpenSSL derives the key
/// with one round of MD5 (`EVP_BytesToKey` in `PEM_do_header`).
fn legacy_encrypted(sink: &mut FactSink<'_>, format: Format, cipher: &str, at: ByteRange) -> Result<(), ExtractError> {
    let w = writer(format, at);
    let inferred_signing = || {
        Resolved::known(Role::DigitalSignature, fx_core::Via::Structure, Confidence::Inferred)
            .expect("an inferred value is a valid resolution")
    };
    match format {
        Format::Pkcs1 => w.used(sink, "private-key", Ok("rsa"), inferred_signing(), None)?,
        Format::Dsa => w.used(sink, "private-key", Ok("dsa"), inferred_signing(), None)?,
        // The curve is inside the ciphertext, and with it the algorithm.
        Format::Spki
        | Format::Pkcs1Public
        | Format::Pkcs8
        | Format::Pkcs8Encrypted
        | Format::Sec1
        | Format::Csr
        | Format::Openssh => w.used(
            sink,
            "private-key",
            Err((UnresolvedReason::Encrypted, "name", "private-key")),
            Resolved::unknown(UnresolvedReason::Encrypted),
            None,
        )?,
    }
    encryption_use(sink, &w, &dek_cipher(cipher))?;
    encryption_use(sink, &w, &Use::of("md5", Role::Hash))
}

/// One OpenSSH key's use: SSH keys sign (RFC 4252 §7, RFC 4253 §6.6).
fn ssh_key(
    sink: &mut FactSink<'_>,
    w: &Writer,
    field: &str,
    k: Result<ssh::SshKey, String>,
) -> Result<(), ExtractError> {
    let signing = known(Role::DigitalSignature);
    match k {
        Ok(ssh::SshKey { id: Ok(id), bits }) => w.used(sink, field, Ok(id), signing, bits),
        Ok(ssh::SshKey { id: Err(name), .. }) | Err(name) => w.used(
            sink,
            field,
            Err((UnresolvedReason::UnsupportedSyntax, "name", &name)),
            signing,
            None,
        ),
    }
}

fn openssh_private(sink: &mut FactSink<'_>, p: &ssh::Private, at: ByteRange) -> Result<(), ExtractError> {
    let w = writer(Format::Openssh, at);
    for k in &p.keys {
        ssh_key(sink, &w, "private-key", k.clone())?;
    }
    if p.cipher != "none" {
        let u = match ssh::cipher(&p.cipher) {
            Some((id, mode)) => Use::cipher(id, mode, None),
            None => Use::unknown(
                UnresolvedReason::UnsupportedSyntax,
                "name",
                &p.cipher,
                Role::SymmetricEncryption,
            ),
        };
        encryption_use(sink, &w, &u)?;
    }
    match p.kdf.as_str() {
        "none" => Ok(()),
        "bcrypt" => encryption_use(sink, &w, &Use::of("bcrypt", Role::Kdf)),
        other => encryption_use(
            sink,
            &w,
            &Use::unknown(UnresolvedReason::UnsupportedSyntax, "name", other, Role::Kdf),
        ),
    }
}

/// A request's facts: its key (with the keyUsage it asks for) and its
/// signature, joined on `csr-sha256`. PKCS #10 §3 has the request signed
/// with its own key, so a signature of the key's kind carries that key's
/// curve or size, `inferred`: the signature is not verified.
fn csr(sink: &mut FactSink<'_>, der: &[u8], c: &Csr, at: ByteRange) -> Result<(), ExtractError> {
    let w = Writer {
        range: at,
        base: vec![(
            "csr-sha256",
            Digest256::of(der.get(c.der.clone()).unwrap_or_default()).to_hex(),
        )],
        field: "csr-field",
        step: "csr",
    };
    let kind = oids::key(&c.key_alg.oid);
    let bits = match kind {
        Some(oids::Key::Rsa(_)) => crate::rsa_modulus_bits(der, &c.key),
        Some(oids::Key::Dsa) => c
            .key_alg
            .params
            .as_ref()
            .and_then(|p| crate::first_integer_bits(der, p)),
        Some(_) | None => None,
    };
    let k = KeyOf {
        alg: &c.key_alg,
        bits,
        key_usage: c.key_usage,
    };
    crate::key_use(sink, &w, "subject-public-key", der, &k, &[])?;
    let own_kind = crate::signed_by_its_own_kind(der, &c.key_alg, &c.signature.oid);
    let own = |signer: &str| -> Option<(String, Option<u64>)> {
        if !own_kind {
            return None;
        }
        match (signer, kind?) {
            ("ecdsa", oids::Key::Ec) => match crate::ec_curve(der, c.key_alg.params.as_ref()) {
                crate::EcCurve::Registry(curve) => Some((format!("ecdsa-{curve}"), None)),
                crate::EcCurve::Other | crate::EcCurve::UnknownOid(_) | crate::EcCurve::Unreadable => None,
            },
            // DSA is broken at every size: an inferred size would only
            // weaken a proven finding, as for certificates (#97 review).
            ("rsa", oids::Key::Rsa(_)) => bits.map(|b| (signer.to_owned(), Some(b))),
            _ => None,
        }
    };
    crate::signature_with(sink, &w, der, &c.signature, own)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_scheme_id_is_registered() {
        let mut uses = Vec::new();
        for oid in [
            "1.2.840.113549.1.5.1",
            "1.2.840.113549.1.5.3",
            "1.2.840.113549.1.5.4",
            "1.2.840.113549.1.5.6",
            "1.2.840.113549.1.5.10",
            "1.2.840.113549.1.5.11",
            "1.2.840.113549.1.12.1.1",
            "1.2.840.113549.1.12.1.2",
            "1.2.840.113549.1.12.1.3",
            "1.2.840.113549.1.12.1.4",
            "1.2.840.113549.1.12.1.5",
            "1.2.840.113549.1.12.1.6",
        ] {
            let alg = Alg {
                oid: oid.to_owned(),
                params: None,
            };
            let got = scheme(&[], &alg);
            assert_eq!(got.len(), 2, "{oid}: a cipher and a hash");
            uses.extend(got);
        }
        for arc in [1, 2, 3, 4, 6, 7, 21, 22, 26, 41, 42, 46] {
            uses.push(cipher_oid(&format!("2.16.840.1.101.3.4.1.{arc}")).expect("an AES OID"));
        }
        for oid in ["1.3.14.3.2.7", "1.2.840.113549.3.7", "1.2.840.113549.3.2"] {
            uses.push(cipher_oid(oid).expect("mapped"));
        }
        for name in [
            "AES-128-CBC",
            "aes-256-cfb",
            "DES-EDE3-CBC",
            "DES-CBC",
            "BF-CBC",
            "RC2-CBC",
        ] {
            uses.push(dek_cipher(name));
        }
        for u in &uses {
            if let Ok(id) = u.alg {
                let a = fx_core::AlgorithmId::new(id).unwrap_or_else(|_| panic!("{id}"));
                assert!(a.info().roles.contains(&u.role), "{id} cannot play {:?}", u.role);
            }
        }
        for oid in (7..=11).map(|n| format!("1.2.840.113549.2.{n}")) {
            let h = prf_hash(&oid).expect("an HMAC PRF");
            assert!(fx_core::AlgorithmId::new(h).is_ok(), "{h}");
        }
        assert_eq!(
            cipher_oid("2.16.840.1.101.3.4.1.5"),
            None,
            "a key wrap is not a PBES2 cipher"
        );
        assert_eq!(cipher_oid("2.16.840.1.101.3.4.1.62"), None);
        assert!(dek_cipher("CAMELLIA-256-CBC").alg.is_err());
        assert_eq!(dek_cipher("AES-256-CBC").mode, Some("cbc"));
    }

    /// PBKDF2 with no PRF is HMAC-SHA-1 (RFC 8018 App. A.2).
    #[test]
    fn pbkdf2_defaults_to_sha_1() {
        let oid = |o: &[u8]| tlv(OID, o);
        let pbkdf2 = oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c]);
        let aes256cbc = oid(&[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a]);
        let kdf = |prf: &[u8]| {
            let p = tlv(
                SEQUENCE,
                &[tlv(OCTET_STRING, &[1; 8]), tlv(INTEGER, &[8]), prf.to_vec()].concat(),
            );
            tlv(SEQUENCE, &[pbkdf2.clone(), p].concat())
        };
        let enc = tlv(SEQUENCE, &[aes256cbc, tlv(OCTET_STRING, &[0; 16])].concat());
        let hash_of = |prf: &[u8]| {
            let params = tlv(SEQUENCE, &[kdf(prf), enc.clone()].concat());
            let t = Tlv {
                tag: SEQUENCE,
                content: 2..params.len(),
                whole: 0..params.len(),
            };
            let got = pbes2(&params, Some(&t)).expect("reads");
            got.into_iter().find_map(|u| u.hash)
        };
        assert_eq!(hash_of(&[]), Some(Ok("sha-1")));
        let sha512 = tlv(
            SEQUENCE,
            &[oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x0b]), tlv(0x05, &[])].concat(),
        );
        assert_eq!(hash_of(&sha512), Some(Ok("sha-512")));
    }

    #[test]
    fn legacy_headers_are_read() {
        let body = b"\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0011\n\nAAAA\n";
        assert_eq!(legacy_encryption(body).as_deref(), Some("AES-128-CBC"));
        let escaped = b"\\nProc-Type: 4,ENCRYPTED\\nDEK-Info: DES-EDE3-CBC,00\\n\\nAAAA";
        assert_eq!(legacy_encryption(escaped).as_deref(), Some("DES-EDE3-CBC"));
        assert_eq!(legacy_encryption(b"\nProc-Type: 4,MIC-ONLY\n\nAAAA"), None);
        assert_eq!(legacy_encryption(b"\nMIIBOgIBAAJBAK\n"), None);
    }

    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let n = content.len();
        if n < 0x80 {
            out.push(u8::try_from(n).expect("short"));
        } else {
            let bytes = u16::try_from(n).expect("small").to_be_bytes();
            out.push(0x82);
            out.extend(bytes);
        }
        out.extend_from_slice(content);
        out
    }

    #[test]
    fn ml_encodings_need_their_sizes() {
        let enc = |inner: Vec<u8>, id: &str| {
            let v = ml_encoding(&inner, &(0..inner.len()), id);
            v.value.map(|p| match p {
                ParamValue::Text(t) => t.as_str().to_owned(),
                ParamValue::Int(_) => String::new(),
            })
        };
        assert_eq!(enc(tlv(0x80, &[1; 32]), "ml-dsa-65").as_deref(), Some("seed"));
        assert_eq!(enc(tlv(0x80, &[1; 64]), "ml-kem-768").as_deref(), Some("seed"));
        assert_eq!(enc(tlv(0x80, &[1; 64]), "ml-dsa-65"), None, "an ML-KEM seed's size");
        assert_eq!(
            enc(tlv(OCTET_STRING, &[1; 4032]), "ml-dsa-65").as_deref(),
            Some("expanded")
        );
        assert_eq!(enc(tlv(OCTET_STRING, &[1; 4032]), "ml-dsa-44"), None);
        let mut both = tlv(OCTET_STRING, &[1; 32]);
        both.extend(tlv(OCTET_STRING, &[2; 2560]));
        assert_eq!(enc(tlv(SEQUENCE, &both), "ml-dsa-44").as_deref(), Some("both"));
        assert_eq!(enc(tlv(SEQUENCE, &both), "ml-dsa-87"), None);
        let mut extra = tlv(0x80, &[1; 32]);
        extra.push(0);
        assert_eq!(enc(extra, "ml-dsa-65"), None, "bytes after");
        // Pre-standard: raw bytes, or OQS's key pair.
        assert_eq!(enc(vec![1; 32], "ml-dsa-87").as_deref(), Some("bare-seed"));
        assert_eq!(enc(vec![1; 64], "ml-kem-512").as_deref(), Some("bare-seed"));
        assert_eq!(enc(vec![1; 4896], "ml-dsa-87").as_deref(), Some("bare-priv"));
        assert_eq!(enc(vec![1; 4895], "ml-dsa-87"), None);
        assert_eq!(
            enc(tlv(OCTET_STRING, &[1; 1632 + 800]), "ml-kem-512").as_deref(),
            Some("oqskeypair")
        );
        assert_eq!(enc(tlv(OCTET_STRING, &[1; 1632 + 799]), "ml-kem-512"), None);
    }

    /// The #97 review: RSAPrivateKey is version 0, or 1 with
    /// otherPrimeInfos (RFC 8017 A.1.2); a request is version 0 (RFC 2986).
    #[test]
    fn versions_are_checked() {
        let ints = |v: u8| {
            [vec![tlv(INTEGER, &[v])], vec![tlv(INTEGER, &[0x41]); 8]]
                .concat()
                .concat()
        };
        let key = |v: u8, more: &[u8]| tlv(SEQUENCE, &[ints(v), more.to_vec()].concat());
        let others = tlv(SEQUENCE, &tlv(SEQUENCE, &[0x02, 0x01, 0x03]));
        let ok = |der: Vec<u8>| read(Format::Pkcs1, &der, 0..der.len(), &mut 100).is_ok();
        assert!(ok(key(0, &[])));
        assert!(ok(key(1, &others)));
        assert!(!ok(key(1, &[])), "version 1 needs otherPrimeInfos");
        assert!(!ok(key(0, &others)), "version 0 has none");
        assert!(!ok(key(2, &[])), "no version 2");
        let csr = include_bytes!("../../../probes/keys/pos/csr-rsa-der/req.der").to_vec();
        let at = csr.windows(3).position(|w| w == [INTEGER, 1, 0]).expect("the version");
        let ok = |der: &[u8]| read(Format::Csr, der, 0..der.len(), &mut 1000).is_ok();
        assert!(ok(&csr));
        let mut v1 = csr.clone();
        v1[at + 2] = 1;
        assert!(!ok(&v1), "a request is version 0");
    }

    #[test]
    fn der_files_start_like_keys() {
        assert!(starts_like_a_key(&tlv(SEQUENCE, &tlv(INTEGER, &[0]))));
        assert!(starts_like_a_key(&tlv(SEQUENCE, &tlv(INTEGER, &[1]))));
        assert!(starts_like_a_key(&tlv(SEQUENCE, &tlv(SEQUENCE, &tlv(OID, &[0x2a])))));
        let request = |v: u8| {
            tlv(
                SEQUENCE,
                &tlv(SEQUENCE, &[tlv(INTEGER, &[v]), tlv(SEQUENCE, &tlv(0x31, &[]))].concat()),
            )
        };
        assert!(starts_like_a_key(&request(0)));
        assert!(
            !starts_like_a_key(&request(1)),
            "a request is version 0 (RFC 2986 §4.1)"
        );
        // DH parameters: p first. A CRL's version is 1; an OCSP request's
        // TBSRequest opens with its request list.
        let two = |g: &[u8]| tlv(SEQUENCE, &[tlv(INTEGER, &[0xc5; 2]), tlv(INTEGER, g)].concat());
        assert!(!starts_like_a_key(&two(&[2])));
        assert!(!starts_like_a_key(&two(&[5])));
        assert!(starts_like_a_key(&two(&[1, 0, 1])), "RSA n and e = 65537");
        assert!(starts_like_a_key(&two(&[17])));
        assert!(!starts_like_a_key(&two(&[1, 0, 0])), "e is odd");
        assert!(!starts_like_a_key(&two(&[0xff])), "a negative e (the #97 review)");
        assert!(!starts_like_a_key(&two(&[0x81, 0, 1])), "a negative e");
        let mut three = two(&[1, 0, 1]);
        three.extend(tlv(INTEGER, &[3]));
        three[1] += 3;
        assert!(!starts_like_a_key(&three), "X9.42 parameters: p, g, q");
        assert!(!starts_like_a_key(&tlv(SEQUENCE, &tlv(INTEGER, &[2]))));
        assert!(!starts_like_a_key(&tlv(SEQUENCE, &tlv(SEQUENCE, &tlv(INTEGER, &[1])))));
        assert!(!starts_like_a_key(&tlv(SEQUENCE, &tlv(SEQUENCE, &tlv(SEQUENCE, &[])))));
        // PKCS #7 opens with an OID; OCSP responses with an ENUMERATED.
        assert!(!starts_like_a_key(&tlv(SEQUENCE, &tlv(OID, &[0x2a]))));
        assert!(!starts_like_a_key(&tlv(SEQUENCE, &tlv(0x0a, &[0]))));
        assert!(!starts_like_a_key(&[0x04, 0x00]));
    }

    #[test]
    fn formats_read_whole_and_in_order() {
        let mut budget = 100;
        let rsa_pub = tlv(
            SEQUENCE,
            &[tlv(INTEGER, &[0x00, 0xc1, 0x01]), tlv(INTEGER, &[3])].concat(),
        );
        let (p, _) = read(Format::Pkcs1Public, &rsa_pub, 0..rsa_pub.len(), &mut budget).expect("reads");
        assert!(matches!(p, Parsed::Rsa { bits: Some(16) }));
        let mut longer = rsa_pub.clone();
        longer.push(0);
        assert!(
            read(Format::Pkcs1Public, &longer, 0..longer.len(), &mut budget).is_err(),
            "bytes after"
        );
        let three = tlv(
            SEQUENCE,
            &[tlv(INTEGER, &[1]), tlv(INTEGER, &[3]), tlv(INTEGER, &[3])].concat(),
        );
        assert!(read(Format::Pkcs1Public, &three, 0..three.len(), &mut budget).is_err());
        let sec1_v2 = tlv(SEQUENCE, &[tlv(INTEGER, &[2]), tlv(OCTET_STRING, &[1])].concat());
        assert!(
            read(Format::Sec1, &sec1_v2, 0..sec1_v2.len(), &mut budget).is_err(),
            "SEC 1 is version 1"
        );
        // PKCS #8 is version 0, or 1 with an optional [1] publicKey (RFC 5958 §2).
        let alg = tlv(SEQUENCE, &tlv(OID, &[0x2b, 0x65, 0x70]));
        let p8 = |v: u8, tail: &[u8]| {
            tlv(
                SEQUENCE,
                &[
                    tlv(INTEGER, &[v]),
                    alg.clone(),
                    tlv(OCTET_STRING, &[4, 0]),
                    tail.to_vec(),
                ]
                .concat(),
            )
        };
        for (v, tail, ok) in [
            (0, &[][..], true),
            (1, &[0x81, 1, 0][..], true),
            (2, &[][..], false),
            (0, &[0x81, 1, 0][..], false),
        ] {
            let d = p8(v, tail);
            assert_eq!(
                read(Format::Pkcs8, &d, 0..d.len(), &mut budget).is_ok(),
                ok,
                "version {v}, {tail:?}"
            );
        }
        let mut none = 0;
        assert_eq!(
            read(Format::Pkcs1Public, &rsa_pub, 0..rsa_pub.len(), &mut none).err(),
            Some(der::Error::Spent(der::Spent))
        );
    }
}
