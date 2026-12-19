//! Object identifiers to registry ids (ADR-0008).
//!
//! Each OID below was checked on 2026-12-04 against OpenSSL 3.5.9's own
//! registry (`openssl list -public-key-algorithms`, `-signature-algorithms`,
//! and `openssl asn1parse -genstr OID:<oid>`, which names an OID it knows;
//! saved in `ferrolith-workbench/evidence/2026-12-04-b01/`), and against
//! their RFCs: RFC 8017 App. C and RFC 4055 (RSA), RFC 3279 and RFC 5758
//! (DSA, ECDSA), RFC 5480 (curves), RFC 5639 (Brainpool), RFC 8410 (EdDSA,
//! X25519), FIPS 204, 205 and 203 via NIST's CSOR arcs (ML-DSA, SLH-DSA,
//! ML-KEM). Added for audit GA-27 (A-52), checked against their RFCs and
//! `openssl x509 -text`: id-RSAES-OAEP (RFC 4055 §1.2), id-ecDH and
//! id-ecMQV (RFC 5480 §2.1.2), RSASSA-PSS and ECDSA with SHAKE (RFC 8692 §3),
//! HSS, XMSS and XMSS^MT (RFC 9802 §4), MD4 and RIPEMD-160 (objects.txt).
//! The two MTC OIDs are from draft-ietf-plants-merkle-tree-certs-09
//! (ADR-0006 §5, assumption A-6); OpenSSL does not know them.

/// What a subjectPublicKeyInfo algorithm OID names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Key {
    /// An RSAPublicKey: the size is the modulus. The OID may limit what the
    /// key does (RFC 4055 §1.2, RFC 8692 §4.2).
    Rsa(RsaUse),
    /// id-ecPublicKey: the curve is in the parameters.
    Ec,
    /// id-ecDH: an EC key for key agreement only (RFC 5480 §2.1.2).
    EcDh,
    /// id-dsa: the size is p, in the parameters.
    Dsa,
    /// dhpublicnumber: the size is p, in the parameters.
    Dh,
    /// An algorithm whose id fixes everything.
    Fixed(&'static str),
}

/// What an RSA key's OID lets it do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RsaUse {
    /// rsaEncryption and id-ea-rsa: anything keyUsage says.
    Any,
    /// id-RSASSA-PSS and the RSASSA-PSS SHAKE OIDs: signatures only.
    Sign,
    /// id-RSAES-OAEP: key transport (keyEncipherment) or encryption
    /// (dataEncipherment) only.
    Transport,
}

pub(crate) fn key(oid: &str) -> Option<Key> {
    Some(match oid {
        // X.500's id-ea-rsa (2.5.8.1.1) holds an RSAPublicKey too: OpenSSL
        // names it "rsa" (objects.txt) and reads the key as RSA.
        "1.2.840.113549.1.1.1" | "2.5.8.1.1" => Key::Rsa(RsaUse::Any),
        "1.2.840.113549.1.1.10" | "1.3.6.1.5.5.7.6.30" | "1.3.6.1.5.5.7.6.31" => Key::Rsa(RsaUse::Sign),
        "1.2.840.113549.1.1.7" => Key::Rsa(RsaUse::Transport),
        // id-ecMQV (1.3.132.1.13) stays unknown: the registry names no MQV.
        "1.3.132.1.12" => Key::EcDh,
        // OIW's dsaEncryption-old: OpenSSL aliases it to DSA (crypto/dsa/dsa_ameth.c).
        "1.2.840.10040.4.1" | "1.3.14.3.2.12" => Key::Dsa,
        "1.2.840.10045.2.1" => Key::Ec,
        "1.2.840.10046.2.1" => Key::Dh,
        // PKCS #3 dhKeyAgreement, OpenSSL's "DH" keys: p first, as X9.42's.
        "1.2.840.113549.1.3.1" => Key::Dh,
        other => Key::Fixed(fixed(other)?),
    })
}

/// Algorithms whose OID alone names them, as keys and as signatures.
/// Whether the registry lets `id` sign.
fn signs(id: &str) -> bool {
    fx_core::AlgorithmId::new(id).is_ok_and(|a| a.info().roles.contains(&fx_core::Role::DigitalSignature))
}

fn fixed(oid: &str) -> Option<&'static str> {
    Some(match oid {
        "1.3.101.110" => "x25519",
        "1.3.101.111" => "x448",
        "1.3.101.112" => "ed25519",
        "1.3.101.113" => "ed448",
        "2.16.840.1.101.3.4.3.17" => "ml-dsa-44",
        "2.16.840.1.101.3.4.3.18" => "ml-dsa-65",
        "2.16.840.1.101.3.4.3.19" => "ml-dsa-87",
        "2.16.840.1.101.3.4.3.20" => "slh-dsa-sha2-128s",
        "2.16.840.1.101.3.4.3.21" => "slh-dsa-sha2-128f",
        "2.16.840.1.101.3.4.3.22" => "slh-dsa-sha2-192s",
        "2.16.840.1.101.3.4.3.23" => "slh-dsa-sha2-192f",
        "2.16.840.1.101.3.4.3.24" => "slh-dsa-sha2-256s",
        "2.16.840.1.101.3.4.3.25" => "slh-dsa-sha2-256f",
        "2.16.840.1.101.3.4.3.26" => "slh-dsa-shake-128s",
        "2.16.840.1.101.3.4.3.27" => "slh-dsa-shake-128f",
        "2.16.840.1.101.3.4.3.28" => "slh-dsa-shake-192s",
        "2.16.840.1.101.3.4.3.29" => "slh-dsa-shake-192f",
        "2.16.840.1.101.3.4.3.30" => "slh-dsa-shake-256s",
        "2.16.840.1.101.3.4.3.31" => "slh-dsa-shake-256f",
        "2.16.840.1.101.3.4.4.1" => "ml-kem-512",
        "2.16.840.1.101.3.4.4.2" => "ml-kem-768",
        "2.16.840.1.101.3.4.4.3" => "ml-kem-1024",
        // RFC 9802 §4: one OID for the key and the signature, which is over
        // the whole message. A single-tree LMS key is HSS with one level.
        "1.2.840.113549.1.9.16.3.17" => "hss",
        "1.3.6.1.5.5.7.6.34" => "xmss",
        "1.3.6.1.5.5.7.6.35" => "xmss-mt",
        _ => return None,
    })
}

/// A named curve's registry suffix: `ecdsa-<suffix>` or `ecdh-<suffix>`.
pub(crate) fn curve(oid: &str) -> Option<&'static str> {
    Some(match oid {
        "1.2.840.10045.3.1.7" => "p256",
        "1.3.132.0.34" => "p384",
        "1.3.132.0.35" => "p521",
        "1.3.132.0.10" => "secp256k1",
        "1.3.36.3.3.2.8.1.1.7" => "brainpoolp256r1",
        "1.3.36.3.3.2.8.1.1.11" => "brainpoolp384r1",
        "1.3.36.3.3.2.8.1.1.13" => "brainpoolp512r1",
        _ => return None,
    })
}

/// The hash in a signature algorithm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Hash {
    /// The algorithm hashes internally (EdDSA, ML-DSA, SLH-DSA): no hash fact.
    Internal,
    /// A registered hash.
    Known(&'static str),
    /// A hash with no registry id, by name (`md2`).
    Unregistered(&'static str),
    /// RSASSA-PSS: in the parameters (RFC 4055 §3.1; SHA-1 when absent).
    FromPssParams,
}

/// What a signatureAlgorithm OID names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Signature {
    Known(&'static str, Hash),
    /// `id-alg-mtcProof`: a Merkle Tree Certificate (ADR-0006 §5).
    MtcProof,
}

pub(crate) const MTC_PROOF: &str = "1.3.6.1.5.5.7.6.67";

/// Signature AlgorithmIdentifiers: every one that OpenSSL's
/// crypto/objects/obj_xref.txt (fc9cc249) pairs with an RSA, DSA or ECDSA key
/// (PKCS #1 `pkcs1 2` to `16`, ANSI X9.62 and X9.57, OIW, NIST's `sigAlgs`
/// 2.16.840.1.101.3.4.3.1 to 16; 17 on are the algorithms [`fixed`] names).
/// GOST and SM2 signatures are left out: the registry names neither.
pub(crate) fn signature(oid: &str) -> Option<Signature> {
    use Hash::{FromPssParams, Internal, Known, Unregistered};
    let s = |alg, hash| Signature::Known(alg, hash);
    Some(match oid {
        "1.2.840.113549.1.1.2" => s("rsa", Unregistered("md2")),
        "1.2.840.113549.1.1.3" => s("rsa", Known("md4")),
        "1.2.840.113549.1.1.4" => s("rsa", Known("md5")),
        "1.2.840.113549.1.1.5" => s("rsa", Known("sha-1")),
        "1.2.840.113549.1.1.14" => s("rsa", Known("sha-224")),
        "1.2.840.113549.1.1.11" => s("rsa", Known("sha-256")),
        "1.2.840.113549.1.1.12" => s("rsa", Known("sha-384")),
        "1.2.840.113549.1.1.13" => s("rsa", Known("sha-512")),
        "1.2.840.113549.1.1.15" => s("rsa", Known("sha-512/224")),
        "1.2.840.113549.1.1.16" => s("rsa", Known("sha-512/256")),
        "1.2.840.113549.1.1.10" => s("rsa", FromPssParams),
        "1.2.840.10045.4.1" => s("ecdsa", Known("sha-1")),
        // The hash is the key's recommended one, or in the parameters: not read.
        "1.2.840.10045.4.2" => s("ecdsa", Unregistered("ecdsa-with-recommended")),
        "1.2.840.10045.4.3" => s("ecdsa", Unregistered("ecdsa-with-specified")),
        "1.2.840.10045.4.3.1" => s("ecdsa", Known("sha-224")),
        "1.2.840.10045.4.3.2" => s("ecdsa", Known("sha-256")),
        "1.2.840.10045.4.3.3" => s("ecdsa", Known("sha-384")),
        "1.2.840.10045.4.3.4" => s("ecdsa", Known("sha-512")),
        "1.2.840.10040.4.3" => s("dsa", Known("sha-1")),
        // OIW and older arcs, as obj_xref.txt pairs them with a hash and a key.
        "1.3.14.3.2.3" => s("rsa", Known("md5")),
        "1.3.14.3.2.15" => s("rsa", Unregistered("sha-0")),
        "1.3.14.3.2.29" => s("rsa", Known("sha-1")),
        "1.3.14.3.2.13" => s("dsa", Unregistered("sha-0")),
        "1.3.14.3.2.27" => s("dsa", Known("sha-1")),
        "1.3.36.3.3.1.2" => s("rsa", Known("ripemd-160")),
        "2.5.8.3.100" => s("rsa", Unregistered("mdc2")),
        "2.16.840.1.101.3.4.3.1" => s("dsa", Known("sha-224")),
        "2.16.840.1.101.3.4.3.2" => s("dsa", Known("sha-256")),
        "2.16.840.1.101.3.4.3.3" => s("dsa", Known("sha-384")),
        "2.16.840.1.101.3.4.3.4" => s("dsa", Known("sha-512")),
        "2.16.840.1.101.3.4.3.5" => s("dsa", Known("sha3-224")),
        "2.16.840.1.101.3.4.3.6" => s("dsa", Known("sha3-256")),
        "2.16.840.1.101.3.4.3.7" => s("dsa", Known("sha3-384")),
        "2.16.840.1.101.3.4.3.8" => s("dsa", Known("sha3-512")),
        "2.16.840.1.101.3.4.3.9" => s("ecdsa", Known("sha3-224")),
        "2.16.840.1.101.3.4.3.10" => s("ecdsa", Known("sha3-256")),
        "2.16.840.1.101.3.4.3.11" => s("ecdsa", Known("sha3-384")),
        "2.16.840.1.101.3.4.3.12" => s("ecdsa", Known("sha3-512")),
        "2.16.840.1.101.3.4.3.13" => s("rsa", Known("sha3-224")),
        "2.16.840.1.101.3.4.3.14" => s("rsa", Known("sha3-256")),
        "2.16.840.1.101.3.4.3.15" => s("rsa", Known("sha3-384")),
        "2.16.840.1.101.3.4.3.16" => s("rsa", Known("sha3-512")),
        // RFC 8692 §3: the hash and the PSS parameters are fixed by the OID.
        "1.3.6.1.5.5.7.6.30" => s("rsa", Known("shake128")),
        "1.3.6.1.5.5.7.6.31" => s("rsa", Known("shake256")),
        "1.3.6.1.5.5.7.6.32" => s("ecdsa", Known("shake128")),
        "1.3.6.1.5.5.7.6.33" => s("ecdsa", Known("shake256")),
        MTC_PROOF => Signature::MtcProof,
        // Only an algorithm that signs: an X25519 or ML-KEM OID here is
        // unknown, not a signature (audit GA-15).
        other => s(fixed(other).filter(|id| signs(id))?, Internal),
    })
}

/// A hash AlgorithmIdentifier's OID (RFC 4055 §2.1, RFC 3279 §2.2.1, and
/// NIST's `nist_hashalgs` arc 2.16.840.1.101.3.4.2 to 12 in objects.txt).
pub(crate) fn hash(oid: &str) -> Option<&'static str> {
    Some(match oid {
        "1.3.14.3.2.26" => "sha-1",
        "2.16.840.1.101.3.4.2.4" => "sha-224",
        "2.16.840.1.101.3.4.2.1" => "sha-256",
        "2.16.840.1.101.3.4.2.2" => "sha-384",
        "2.16.840.1.101.3.4.2.3" => "sha-512",
        "2.16.840.1.101.3.4.2.5" => "sha-512/224",
        "2.16.840.1.101.3.4.2.6" => "sha-512/256",
        "2.16.840.1.101.3.4.2.7" => "sha3-224",
        "2.16.840.1.101.3.4.2.8" => "sha3-256",
        "2.16.840.1.101.3.4.2.9" => "sha3-384",
        "2.16.840.1.101.3.4.2.10" => "sha3-512",
        "2.16.840.1.101.3.4.2.11" => "shake128",
        "2.16.840.1.101.3.4.2.12" => "shake256",
        "1.2.840.113549.2.5" => "md5",
        "1.2.840.113549.2.4" => "md4",
        "1.3.36.3.2.1" => "ripemd-160",
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    /// Every named curve as OpenSSL 3.5.9 encodes it (`openssl ecparam -name
    /// <curve> -outform DER`), read by our decoder (GA-31: five arms lived).
    #[test]
    fn named_curves_are_openssls() {
        for (der, id) in [
            ("06082a8648ce3d030107", "p256"),
            ("06052b81040022", "p384"),
            ("06052b81040023", "p521"),
            ("06052b8104000a", "secp256k1"),
            ("06092b2403030208010107", "brainpoolp256r1"),
            ("06092b240303020801010b", "brainpoolp384r1"),
            ("06092b240303020801010d", "brainpoolp512r1"),
        ] {
            let bytes: Vec<u8> = (0..der.len() / 2)
                .map(|i| u8::from_str_radix(&der[2 * i..2 * i + 2], 16).expect("hex"))
                .collect();
            let dotted = crate::der::oid(&bytes[2..]).expect("canonical");
            assert_eq!(curve(&dotted), Some(id), "{der}");
        }
    }

    use super::*;
    use fx_core::AlgorithmId;

    /// A fixed OID is a signature algorithm only when its algorithm signs:
    /// X25519, X448 and ML-KEM are not (audit GA-15).
    #[test]
    fn only_algorithms_that_sign_are_signatures() {
        let oids = ["1.3.101.110", "1.3.101.111", "1.3.101.112", "1.3.101.113"]
            .map(str::to_owned)
            .into_iter()
            .chain((17..=31).map(|n| format!("2.16.840.1.101.3.4.3.{n}")))
            .chain((1..=3).map(|n| format!("2.16.840.1.101.3.4.4.{n}")))
            .chain(["1.2.840.113549.1.9.16.3.17", "1.3.6.1.5.5.7.6.34", "1.3.6.1.5.5.7.6.35"].map(str::to_owned));
        let mut signing = Vec::new();
        for oid in oids {
            let id = fixed(&oid).expect("mapped");
            if signature(&oid).is_some() {
                signing.push(id);
            }
            assert_eq!(signature(&oid).is_some(), signs(id), "{oid} {id}");
        }
        assert_eq!(
            signing.len(),
            2 + 15 + 3,
            "Ed25519, Ed448, ML-DSA, SLH-DSA, HSS, XMSS and XMSS^MT"
        );
    }

    /// Every id these tables name is registered (ADR-0008).
    #[test]
    fn every_mapped_id_is_registered() {
        let mut ids: Vec<String> = Vec::new();
        for c in [
            "p256",
            "p384",
            "p521",
            "secp256k1",
            "brainpoolp256r1",
            "brainpoolp384r1",
            "brainpoolp512r1",
        ] {
            ids.push(format!("ecdsa-{c}"));
            ids.push(format!("ecdh-{c}"));
        }
        for oid in (17..=31)
            .map(|n| format!("2.16.840.1.101.3.4.3.{n}"))
            .chain((1..=3).map(|n| format!("2.16.840.1.101.3.4.4.{n}")))
        {
            ids.push(fixed(&oid).expect("mapped").to_owned());
        }
        for h in (1..=12).map(|n| format!("2.16.840.1.101.3.4.2.{n}")).chain(
            [
                "1.3.14.3.2.26",
                "1.2.840.113549.2.5",
                "1.2.840.113549.2.4",
                "1.3.36.3.2.1",
            ]
            .map(String::from),
        ) {
            ids.push(hash(&h).expect("mapped").to_owned());
        }
        for sig in (1..=16)
            .map(|n| format!("2.16.840.1.101.3.4.3.{n}"))
            .chain([2, 3, 4, 5, 11, 12, 13, 14, 15, 16].map(|n| format!("1.2.840.113549.1.1.{n}")))
            .chain(
                [
                    "1.3.14.3.2.3",
                    "1.3.14.3.2.15",
                    "1.3.14.3.2.29",
                    "1.3.14.3.2.13",
                    "1.3.14.3.2.27",
                    "1.3.36.3.3.1.2",
                    "2.5.8.3.100",
                    "1.2.840.10045.4.2",
                    "1.2.840.10045.4.3",
                ]
                .map(String::from),
            )
            .chain(
                [
                    "1.2.840.10045.4.1",
                    "1.2.840.10045.4.3.1",
                    "1.2.840.10045.4.3.4",
                    "1.2.840.10040.4.3",
                    "1.3.6.1.5.5.7.6.30",
                    "1.3.6.1.5.5.7.6.31",
                    "1.3.6.1.5.5.7.6.32",
                    "1.3.6.1.5.5.7.6.33",
                ]
                .map(String::from),
            )
        {
            match signature(&sig) {
                Some(Signature::Known(alg, hash)) => {
                    ids.push(alg.to_owned());
                    match hash {
                        Hash::Known(h) => ids.push(h.to_owned()),
                        Hash::Unregistered(_) | Hash::FromPssParams | Hash::Internal => {}
                    }
                }
                Some(Signature::MtcProof) | None => panic!("{sig} is not a signature this table names"),
            }
        }
        ids.extend(
            [
                "rsa", "ecdsa", "ecdh", "dsa", "dh", "x25519", "x448", "ed25519", "ed448",
            ]
            .map(String::from),
        );
        for id in ids {
            assert!(AlgorithmId::new(&id).is_ok(), "{id} is not registered");
        }
    }

    /// OpenSSL's obj_xref.txt pairs (signature, hash, key) for the arcs before
    /// NIST's, as `openssl list -objects` gives their OIDs (3.5.9).
    #[test]
    fn older_signatures_follow_openssl_xref() {
        for (oid, family, hash) in [
            ("1.2.840.113549.1.1.3", "rsa", Some("md4")),
            ("1.3.14.3.2.3", "rsa", Some("md5")),
            ("1.3.14.3.2.15", "rsa", None), // SHA-0: no registry id
            ("1.3.14.3.2.29", "rsa", Some("sha-1")),
            ("1.3.14.3.2.13", "dsa", None),
            ("1.3.14.3.2.27", "dsa", Some("sha-1")),
            ("1.3.36.3.3.1.2", "rsa", Some("ripemd-160")),
            ("2.5.8.3.100", "rsa", None), // MDC-2: no registry id
            ("1.2.840.10045.4.2", "ecdsa", None),
            ("1.2.840.10045.4.3", "ecdsa", None),
        ] {
            match signature(oid) {
                Some(Signature::Known(alg, h)) => {
                    assert_eq!(alg, family, "{oid}");
                    match (h, hash) {
                        (Hash::Known(got), Some(want)) => assert_eq!(got, want, "{oid}"),
                        (Hash::Unregistered(_), None) => {}
                        (Hash::Known(_) | Hash::Unregistered(_) | Hash::FromPssParams | Hash::Internal, _) => {
                            panic!("{oid}: hash {hash:?}")
                        }
                    }
                }
                Some(Signature::MtcProof) | None => panic!("{oid} is not named"),
            }
        }
        assert!(matches!(key("1.3.14.3.2.12"), Some(Key::Dsa)), "OIW dsaEncryption-old");
    }

    /// RFC 8692 §3's four SHAKE signatures, and the hash OIDs added for
    /// GA-27 (objects.txt: md4 `rsadsi 2 4`, ripemd160 `1 3 36 3 2 1`; md2
    /// has no registry id).
    #[test]
    fn shake_signatures_and_older_hashes_follow_their_sources() {
        for (n, family, shake) in [
            (30, "rsa", "shake128"),
            (31, "rsa", "shake256"),
            (32, "ecdsa", "shake128"),
            (33, "ecdsa", "shake256"),
        ] {
            let oid = format!("1.3.6.1.5.5.7.6.{n}");
            assert_eq!(
                signature(&oid),
                Some(Signature::Known(family, Hash::Known(shake))),
                "{oid}"
            );
        }
        assert_eq!(hash("1.2.840.113549.2.4"), Some("md4"));
        assert_eq!(hash("1.3.36.3.2.1"), Some("ripemd-160"));
        assert_eq!(hash("1.2.840.113549.2.2"), None, "md2");
    }

    /// RSA key OIDs and what each lets the key do (RFC 4055 §1.2, RFC 8692
    /// §4.2); id-ecDH is an EC key for agreement, id-ecMQV is not named
    /// (RFC 5480 §2.1.2).
    #[test]
    fn key_oids_say_what_the_key_may_do() {
        for (oid, want) in [
            ("1.2.840.113549.1.1.1", Some(Key::Rsa(RsaUse::Any))),
            ("2.5.8.1.1", Some(Key::Rsa(RsaUse::Any))),
            ("1.2.840.113549.1.1.10", Some(Key::Rsa(RsaUse::Sign))),
            ("1.3.6.1.5.5.7.6.30", Some(Key::Rsa(RsaUse::Sign))),
            ("1.3.6.1.5.5.7.6.31", Some(Key::Rsa(RsaUse::Sign))),
            ("1.2.840.113549.1.1.7", Some(Key::Rsa(RsaUse::Transport))),
            ("1.3.132.1.12", Some(Key::EcDh)),
            ("1.3.132.1.13", None),
            ("1.3.6.1.5.5.7.6.32", None),
        ] {
            assert_eq!(key(oid), want, "{oid}");
        }
    }

    /// NIST's signature arc, by family: DSA 1 to 8, ECDSA 9 to 12, RSA 13 to
    /// 16, each with SHA-2 (224, 256, 384, 512) then SHA-3 in that order
    /// (objects.txt, `sigAlgs`). The arc has no gaps a certificate can fall into.
    #[test]
    fn the_nist_signature_arc_is_whole() {
        let sizes = ["224", "256", "384", "512"];
        for n in 1..=16_usize {
            let (family, hash) = match n {
                1..=4 => ("dsa", format!("sha-{}", sizes[n - 1])),
                5..=8 => ("dsa", format!("sha3-{}", sizes[n - 5])),
                9..=12 => ("ecdsa", format!("sha3-{}", sizes[n - 9])),
                _ => ("rsa", format!("sha3-{}", sizes[n - 13])),
            };
            let oid = format!("2.16.840.1.101.3.4.3.{n}");
            match signature(&oid) {
                Some(Signature::Known(alg, Hash::Known(h))) => {
                    assert_eq!((alg, h), (family, hash.as_str()), "{oid}");
                }
                Some(Signature::Known(_, Hash::Unregistered(_) | Hash::FromPssParams | Hash::Internal))
                | Some(Signature::MtcProof)
                | None => panic!("{oid} is not {family} with {hash}"),
            }
        }
    }
}
