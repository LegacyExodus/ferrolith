//! Object identifiers to registry ids (ADR-0008).
//!
//! Each OID below was checked on 2026-12-04 against OpenSSL 3.5.9's own
//! registry (`openssl list -public-key-algorithms`, `-signature-algorithms`,
//! and `openssl asn1parse -genstr OID:<oid>`, which names an OID it knows;
//! saved in `ferrolith-workbench/evidence/2026-12-04-b01/`), and against
//! their RFCs: RFC 8017 App. C and RFC 4055 (RSA), RFC 3279 and RFC 5758
//! (DSA, ECDSA), RFC 5480 (curves), RFC 5639 (Brainpool), RFC 8410 (EdDSA,
//! X25519), FIPS 204, 205 and 203 via NIST's CSOR arcs (ML-DSA, SLH-DSA,
//! ML-KEM). The two MTC OIDs are from draft-ietf-plants-merkle-tree-certs-09
//! (ADR-0006 §5, assumption A-6); OpenSSL does not know them.

/// What a subjectPublicKeyInfo algorithm OID names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Key {
    /// rsaEncryption, id-RSASSA-PSS or id-ea-rsa: the size is the modulus.
    Rsa,
    /// id-ecPublicKey: the curve is in the parameters.
    Ec,
    /// id-dsa: the size is p, in the parameters.
    Dsa,
    /// dhpublicnumber: the size is p, in the parameters.
    Dh,
    /// An algorithm whose id fixes everything.
    Fixed(&'static str),
}

pub(crate) fn key(oid: &str) -> Option<Key> {
    Some(match oid {
        // X.500's id-ea-rsa (2.5.8.1.1) holds an RSAPublicKey too: OpenSSL
        // names it "rsa" (objects.txt) and reads the key as RSA.
        "1.2.840.113549.1.1.1" | "1.2.840.113549.1.1.10" | "2.5.8.1.1" => Key::Rsa,
        "1.2.840.10045.2.1" => Key::Ec,
        "1.2.840.10040.4.1" => Key::Dsa,
        "1.2.840.10046.2.1" => Key::Dh,
        other => Key::Fixed(fixed(other)?),
    })
}

/// Algorithms whose OID alone names them, as keys and as signatures.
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

pub(crate) fn signature(oid: &str) -> Option<Signature> {
    use Hash::{FromPssParams, Internal, Known, Unregistered};
    let s = |alg, hash| Signature::Known(alg, hash);
    Some(match oid {
        "1.2.840.113549.1.1.2" => s("rsa", Unregistered("md2")),
        "1.2.840.113549.1.1.4" => s("rsa", Known("md5")),
        "1.2.840.113549.1.1.5" => s("rsa", Known("sha-1")),
        "1.2.840.113549.1.1.14" => s("rsa", Known("sha-224")),
        "1.2.840.113549.1.1.11" => s("rsa", Known("sha-256")),
        "1.2.840.113549.1.1.12" => s("rsa", Known("sha-384")),
        "1.2.840.113549.1.1.13" => s("rsa", Known("sha-512")),
        "1.2.840.113549.1.1.10" => s("rsa", FromPssParams),
        "1.2.840.10045.4.1" => s("ecdsa", Known("sha-1")),
        "1.2.840.10045.4.3.1" => s("ecdsa", Known("sha-224")),
        "1.2.840.10045.4.3.2" => s("ecdsa", Known("sha-256")),
        "1.2.840.10045.4.3.3" => s("ecdsa", Known("sha-384")),
        "1.2.840.10045.4.3.4" => s("ecdsa", Known("sha-512")),
        "1.2.840.10040.4.3" => s("dsa", Known("sha-1")),
        "2.16.840.1.101.3.4.3.1" => s("dsa", Known("sha-224")),
        "2.16.840.1.101.3.4.3.2" => s("dsa", Known("sha-256")),
        MTC_PROOF => Signature::MtcProof,
        other => s(fixed(other)?, Internal),
    })
}

/// A hash AlgorithmIdentifier's OID (RFC 4055 §2.1, RFC 3279 §2.2.1).
pub(crate) fn hash(oid: &str) -> Option<&'static str> {
    Some(match oid {
        "1.3.14.3.2.26" => "sha-1",
        "2.16.840.1.101.3.4.2.4" => "sha-224",
        "2.16.840.1.101.3.4.2.1" => "sha-256",
        "2.16.840.1.101.3.4.2.2" => "sha-384",
        "2.16.840.1.101.3.4.2.3" => "sha-512",
        "1.2.840.113549.2.5" => "md5",
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use fx_core::AlgorithmId;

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
        for h in [
            "1.3.14.3.2.26",
            "2.16.840.1.101.3.4.2.4",
            "2.16.840.1.101.3.4.2.1",
            "2.16.840.1.101.3.4.2.2",
            "2.16.840.1.101.3.4.2.3",
            "1.2.840.113549.2.5",
        ] {
            ids.push(hash(h).expect("mapped").to_owned());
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
}
