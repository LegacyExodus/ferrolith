//! Hostile and broken certificates (R12): budgets stop with budget errors,
//! broken input is malformed at its byte with every other certificate still
//! read, and no input panics or gives two answers.

use fx_core::{
    Confidence, ExtractError, Extractor, Fact, FactSink, FileInput, LimitKind, Limits, ParamName, ParamValue,
    PathClass, Payload, RelPath, Resolved,
};
use fx_x509::X509Cert;
use proptest::prelude::*;

const LIMITS: Limits = Limits {
    max_bytes: 1 << 20,
    max_depth: 64,
    max_nodes: 100_000,
};

fn probe(rel: &str) -> Vec<u8> {
    std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../probes/x509/pos")
            .join(rel),
    )
    .expect("the probe exists")
}

fn run(rel: &str, raw: &[u8], limits: &Limits) -> Result<Vec<Fact>, ExtractError> {
    let path = RelPath::new(rel).expect("a valid path");
    // `.der` inputs are read as the binary files they are, whatever bytes a
    // cut leaves; everything else as text.
    let file = if rel.ends_with(".der") {
        FileInput::binary(&path, PathClass::Prod, raw)
    } else {
        FileInput::text(&path, PathClass::Prod, raw)
    };
    let mut sink = FactSink::new(&file);
    let out = X509Cert
        .extract(&mut sink, limits)
        .and_then(|()| sink.finish().map_err(ExtractError::from));
    checked(rel, out)
}

/// A contract error is an extractor bug, never an answer a test may accept:
/// every helper refuses it, so every test and proptest fails on one (GA-31).
fn checked(rel: &str, out: Result<Vec<Fact>, ExtractError>) -> Result<Vec<Fact>, ExtractError> {
    assert!(!matches!(out, Err(ExtractError::Contract(_))), "{rel}: {out:?}");
    out
}

fn kinds(facts: &[Fact]) -> (usize, usize) {
    let certs = facts
        .iter()
        .filter(|f| matches!(f.payload, Payload::Certificate(_)))
        .count();
    (certs, facts.len() - certs)
}

#[test]
fn budgets_stop_exactly() {
    let der = probe("der-file/root.der");
    let len = u64::try_from(der.len()).expect("fits");
    assert_eq!(
        run(
            "a.der",
            &der,
            &Limits {
                max_bytes: len - 1,
                ..LIMITS
            }
        ),
        Err(ExtractError::LimitExceeded(LimitKind::Bytes))
    );
    assert!(
        run(
            "a.der",
            &der,
            &Limits {
                max_bytes: len,
                ..LIMITS
            }
        )
        .is_ok()
    );
    // Count the elements the reader needs, then allow one fewer.
    let mut need = 1;
    while run(
        "a.der",
        &der,
        &Limits {
            max_nodes: need,
            ..LIMITS
        },
    )
    .is_err()
    {
        need += 1;
        assert!(need < 1000, "a certificate needs a bounded number of elements");
    }
    assert_eq!(
        run(
            "a.der",
            &der,
            &Limits {
                max_nodes: need - 1,
                ..LIMITS
            }
        ),
        Err(ExtractError::LimitExceeded(LimitKind::Nodes))
    );
}

#[test]
fn a_broken_block_is_listed_and_the_others_are_read() {
    let good = String::from_utf8(probe("ec-p384-leaf/leaf.crt")).expect("PEM is text");
    let broken = "-----BEGIN CERTIFICATE-----\nnot*base64\n-----END CERTIFICATE-----\n";
    let text = format!("{broken}{good}");
    assert_eq!(
        run("a.pem", text.as_bytes(), &LIMITS),
        Err(ExtractError::Malformed { at: 0 })
    );
    // The good certificate's facts were pushed before the stop.
    let path = RelPath::new("a.pem").expect("valid");
    let file = FileInput::text(&path, PathClass::Prod, text.as_bytes());
    let mut sink = FactSink::new(&file);
    assert!(X509Cert.extract(&mut sink, &LIMITS).is_err());
    assert_eq!(kinds(&sink.finish().expect("valid drafts")), (1, 3));
    // Valid base64 whose bytes are not DER (01 02 03): listed too.
    let not_der = format!("-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n{good}");
    assert_eq!(
        run("a.pem", not_der.as_bytes(), &LIMITS),
        Err(ExtractError::Malformed { at: 0 })
    );
    // A stray BEGIN before a broken block: listed at the first in the file,
    // though the broken block is found first.
    let stray = format!("-----BEGIN CERTIFICATE-----\n{broken}{good}");
    assert_eq!(
        run("a.pem", stray.as_bytes(), &LIMITS),
        Err(ExtractError::Malformed { at: 0 })
    );
    // A BEGIN with no END after a good block.
    let open = format!("{good}-----BEGIN CERTIFICATE-----\nAAAA\n");
    assert_eq!(
        run("a.pem", open.as_bytes(), &LIMITS),
        Err(ExtractError::Malformed {
            at: u64::try_from(good.len()).expect("fits")
        })
    );
}

/// Agreed in the #28 review: validity RFC 5280 does not allow gives no
/// `certificate` fact, keeps the uses, and lists the file `malformed`.
#[test]
fn unreadable_validity_keeps_the_uses_and_lists_the_file() {
    let mut der = probe("der-file/root.der");
    let at = der
        .windows(13)
        .position(|w| w == b"240101000000Z")
        .expect("notBefore as UTCTime");
    der[at..at + 13].copy_from_slice(b"2401010000+01"); // an offset, no seconds: RFC 5280 forbids both
    let path = RelPath::new("a.der").expect("valid");
    let file = FileInput::binary(&path, PathClass::Prod, &der);
    let mut sink = FactSink::new(&file);
    assert_eq!(
        X509Cert.extract(&mut sink, &LIMITS),
        Err(ExtractError::Malformed { at: 0 })
    );
    assert_eq!(kinds(&sink.finish().expect("valid drafts")), (0, 3));
}

#[test]
fn broken_der_is_malformed_never_a_panic() {
    let der = probe("der-file/root.der");
    for cut in [1, 2, 4, 10, der.len() / 2, der.len() - 1] {
        assert!(
            matches!(run("a.der", &der[..cut], &LIMITS), Err(ExtractError::Malformed { .. })),
            "cut at {cut}"
        );
    }
    // An absurd length.
    let huge = [0x30, 0x84, 0xff, 0xff, 0xff, 0xff, 0x00];
    assert!(matches!(
        run("a.der", &huge, &LIMITS),
        Err(ExtractError::Malformed { .. })
    ));
    // A deep nest of definite-length SEQUENCEs, every length right, so the
    // reader walks the nest instead of refusing the first header (GA-31).
    let deep = nested_sequences(100_000);
    assert_eq!(deep.len(), 483_407, "100,000 headers around an empty SEQUENCE");
    match run("a.der", &deep, &LIMITS) {
        Err(ExtractError::Malformed { at }) => assert!(at > 1, "refused at {at}, inside the nest"),
        other => panic!("{other:?}"),
    }
}

/// `depth` SEQUENCEs, each holding the next, around an empty one: built
/// back to front so each header knows the length it wraps.
fn nested_sequences(depth: usize) -> Vec<u8> {
    let mut rev = vec![0x00, 0x30];
    for _ in 0..depth {
        let len = rev.len();
        let bytes: Vec<u8> = len.to_be_bytes().into_iter().skip_while(|b| *b == 0).collect();
        if len < 0x80 {
            rev.push(u8::try_from(len).expect("short form"));
        } else {
            rev.extend(bytes.iter().rev());
            rev.push(0x80 | u8::try_from(bytes.len()).expect("a few bytes"));
        }
        rev.push(0x30);
    }
    rev.reverse();
    rev
}

/// A certificate from `tests/data/hostile`, made by OpenSSL 3.5.9 and edited
/// as DER by the workbench's `gen-x509-hostile-a46.mjs`, which prints what
/// OpenSSL says of each file: the oracle for these tests (audit A-46).
fn hostile(name: &str) -> Result<Vec<Fact>, ExtractError> {
    let raw = std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/data/hostile")
            .join(name),
    )
    .expect("the file exists");
    run(name, &raw, &LIMITS)
}

fn param(params: &std::collections::BTreeMap<ParamName, Resolved<ParamValue>>, key: &str) -> Option<String> {
    let (_, v) = params.iter().find(|(k, _)| k.as_str() == key)?;
    v.value.as_ref().map(|v| match v {
        ParamValue::Text(t) => t.as_str().to_owned(),
        ParamValue::Int(n) => n.to_string(),
    })
}

/// One line per use, sorted: the field, the algorithm or `?reason`, the role or
/// `?`, then the `oid`, `curve` and `key-bits` parameters when present.
fn uses(facts: &[Fact]) -> Vec<String> {
    let mut lines: Vec<String> = facts
        .iter()
        .filter_map(|f| {
            let Payload::CryptoUse(u) = &f.payload else {
                return None;
            };
            let algorithm = match (&u.algorithm.value, f.confidence) {
                (Some(a), _) => a.as_str().to_owned(),
                (None, Confidence::Unresolved { reason }) => format!("?{}", reason.as_str()),
                (None, Confidence::Proven | Confidence::Inferred | Confidence::Candidate | Confidence::Observed) => {
                    "?".to_owned()
                }
            };
            let mut line = vec![
                param(&u.params, "cert-field").unwrap_or_default(),
                algorithm,
                u.role.value.map_or("?", |r| r.as_str()).to_owned(),
            ];
            for key in ["oid", "curve", "key-bits"] {
                line.extend(param(&u.params, key).map(|v| format!("{key}={v}")));
            }
            Some(line.join(" "))
        })
        .collect();
    lines.sort();
    lines
}

fn ok_uses(name: &str) -> Vec<String> {
    uses(&hostile(name).unwrap_or_else(|e| panic!("{name}: {e:?}")))
}

/// GA-15: keyUsage may name a role the key cannot play, and the signature
/// algorithm may be a key-agreement OID. OpenSSL reads all of these. The
/// role or algorithm is then unresolved; it was a contract error that
/// stopped the bundle, hiding every certificate after it.
#[test]
fn a_role_the_key_cannot_play_is_unresolved_and_the_bundle_goes_on() {
    assert_eq!(
        ok_uses("ku-ed25519-keyenc.der"),
        ["signature ed25519 digital-signature", "subject-public-key ed25519 ?"]
    );
    assert_eq!(
        ok_uses("ku-ec-dataenc.der"),
        [
            "signature ecdsa-p256 digital-signature",
            "signature sha-256 hash",
            "subject-public-key ecdsa-p256 ?"
        ]
    );
    let bundle = hostile("bundle-ku.pem").expect("both read");
    assert_eq!(kinds(&bundle), (2, 5), "the Ed25519 certificate, then the RSA one");
    assert_eq!(
        ok_uses("sig-x25519.der"),
        [
            "signature ?unknown-oid digital-signature oid=1.3.101.110",
            "subject-public-key ed25519 ?"
        ]
    );
}

/// GA-10: RSASSA-PSS parameters are required on a signature (RFC 4055
/// §3.1); OpenSSL prints absent or NULL ones as invalid, and an empty
/// SEQUENCE as SHA-1. An EC field type that is neither prime nor
/// characteristic-two: OpenSSL cannot read the key.
#[test]
fn pss_without_parameters_and_unknown_fields_are_unresolved() {
    let key = "subject-public-key rsa digital-signature key-bits=2048";
    for name in ["pss-absent.der", "pss-null.der"] {
        assert_eq!(
            ok_uses(name),
            ["signature ?parse-error hash", "signature rsa digital-signature", key],
            "{name}"
        );
    }
    assert_eq!(
        ok_uses("pss-empty-params.der"),
        ["signature rsa digital-signature", "signature sha-1 hash", key]
    );
    assert_eq!(
        ok_uses("ec-field-unknown.der"),
        [
            "signature ecdsa digital-signature",
            "signature sha-256 hash",
            "subject-public-key ?unsupported-syntax digital-signature"
        ]
    );
}

/// GA-23: OpenSSL refuses a certificate with an element more in any SEQUENCE
/// the reader walks, or one out of order; it marks invalid one with an
/// extension twice, signature algorithms that differ, a basicConstraints
/// with more in it, an empty INTEGER or more than 7 unused bits.
#[test]
fn a_certificate_openssl_refuses_is_malformed() {
    assert_eq!(
        ok_uses("rsa-ca.der"),
        [
            "signature rsa digital-signature",
            "signature sha-384 hash",
            "subject-public-key rsa digital-signature key-bits=2048"
        ],
        "the certificate the others are edited from"
    );
    for name in [
        "tbs-trailing.der",
        "tbs-before-extensions.der",
        "cert-trailing.der",
        "validity-third.der",
        "spki-trailing.der",
        "alg-three.der",
        "ext-wrapper-two.der",
        "ext-four-fields.der",
        "bc-three.der",
        "ext-duplicate.der",
        "sig-mismatch.der",
        "pathlen-empty.der",
        "ku-unused-eight.der",
    ] {
        assert!(
            matches!(hostile(name), Err(ExtractError::Malformed { .. })),
            "{name}: {:?}",
            hostile(name).map(|f| uses(&f))
        );
    }
    // Refused, listed, and the good certificate after it still read.
    let raw = std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/hostile/bundle-bad-then-good.pem"),
    )
    .expect("the file exists");
    let path = RelPath::new("a.pem").expect("valid");
    let file = FileInput::text(&path, PathClass::Prod, &raw);
    let mut sink = FactSink::new(&file);
    assert_eq!(
        X509Cert.extract(&mut sink, &LIMITS),
        Err(ExtractError::Malformed { at: 0 })
    );
    assert_eq!(kinds(&sink.finish().expect("valid drafts")), (1, 2));
}

/// GA-28: keyUsage bits the BIT STRING marks unused are not read (OpenSSL
/// clears them), and a negative modulus or DSA prime is no key size
/// (OpenSSL prints its size as if it were positive).
#[test]
fn unused_bits_and_a_negative_modulus_are_not_read() {
    let key_encipherment = [
        "signature rsa digital-signature",
        "signature sha-256 hash",
        "subject-public-key rsa key-establishment key-bits=2048",
    ];
    assert_eq!(ok_uses("ku-keyenc.der"), key_encipherment);
    // 05 24: keyEncipherment, and keyCertSign in an unused bit.
    assert_eq!(ok_uses("ku-unused-bits-set.der"), key_encipherment);
    assert_eq!(
        ok_uses("rsa-negative-modulus.der")[2],
        "subject-public-key rsa key-establishment"
    );
    assert_eq!(
        ok_uses("dsa.der"),
        [
            "signature dsa digital-signature",
            "signature sha-256 hash",
            "subject-public-key dsa digital-signature key-bits=2048"
        ]
    );
    assert_eq!(
        ok_uses("dsa-negative-p.der")[2],
        "subject-public-key dsa digital-signature"
    );
}

/// GA-27: OIDs of algorithms the registry holds, each checked in its RFC
/// (RFC 5480 §2.1.2, RFC 4055 §4.1, RFC 8692 §3, RFC 9802 §4) and read by
/// OpenSSL 3.5.9 (`gen-x509-oids-a52.mjs` prints its verdicts).
#[test]
fn registry_algorithms_are_read_by_every_oid_their_rfcs_give() {
    // id-ecDH restricts an EC key to key agreement; it cannot sign, so the
    // certificate's ECDSA signature keeps the generic id.
    assert_eq!(
        ok_uses("oid-ecdh.der"),
        [
            "signature ecdsa digital-signature",
            "signature sha-256 hash",
            "subject-public-key ecdh-p256 key-establishment"
        ]
    );
    // id-ecMQV: the registry names no MQV, so the key is unresolved, kept.
    assert_eq!(
        ok_uses("oid-ecmqv.der")[2],
        "subject-public-key ?unknown-oid ? oid=1.3.132.1.13"
    );
    // id-RSAES-OAEP: key transport or encryption only (RFC 4055 §1.2);
    // id-RSASSA-PSS: signatures only. keyUsage naming another role is
    // unresolved, as GA-15 has it for Ed25519.
    for (name, want) in [
        ("oid-oaep-keyenc.der", "rsa key-establishment key-bits=2048"),
        ("oid-oaep-bare.der", "rsa key-establishment key-bits=3072"),
        ("oid-oaep-dataenc.der", "rsa asymmetric-encryption key-bits=2048"),
        ("oid-oaep-sign.der", "rsa ? key-bits=2048"),
        ("oid-pss-keyenc.der", "rsa ? key-bits=2048"),
    ] {
        assert_eq!(ok_uses(name)[2], format!("subject-public-key {want}"), "{name}");
    }
    // id-ecDH is for agreement whatever keyUsage says, as dhpublicnumber is.
    assert_eq!(
        ok_uses("oid-ecdh-sign.der")[2],
        "subject-public-key ecdh-p256 key-establishment"
    );
    assert_eq!(
        ok_uses("oid-pss-shake256.der"),
        [
            "signature rsa digital-signature",
            "signature shake256 hash",
            "subject-public-key rsa digital-signature key-bits=3072"
        ]
    );
    for (name, hash) in [
        ("oid-ecdsa-shake128.der", "shake128"),
        ("oid-ecdsa-shake256.der", "shake256"),
    ] {
        assert_eq!(
            ok_uses(name),
            [
                "signature ecdsa-p256 digital-signature".to_owned(),
                format!("signature {hash} hash"),
                "subject-public-key ecdsa-p256 digital-signature".to_owned()
            ],
            "{name}"
        );
    }
    for (name, id) in [
        ("oid-hss.der", "hss"),
        ("oid-xmss.der", "xmss"),
        ("oid-xmss-mt.der", "xmss-mt"),
    ] {
        assert_eq!(
            ok_uses(name),
            [
                format!("signature {id} digital-signature"),
                format!("subject-public-key {id} digital-signature")
            ],
            "{name}"
        );
    }
}

/// GA-27: an OID arc may be any size (ITU-T X.667's `2.25.<UUID>` is 128
/// bits); OpenSSL prints both of these. An unknown key algorithm is
/// unresolved and the certificate is read.
#[test]
fn an_oid_arc_of_any_size_is_read() {
    for (name, oid) in [
        ("oid-uuid-key.der", "2.25.329800735698586629295641978511506172918"),
        (
            "oid-arc-200-bits.der",
            "2.25.1606938044258990275541962092341162602522202993782792835301376",
        ),
    ] {
        assert_eq!(
            ok_uses(name),
            [
                "signature ed25519 digital-signature".to_owned(),
                format!("subject-public-key ?unknown-oid ? oid={oid}")
            ],
            "{name}"
        );
    }
}

/// An explicitly encoded v1 or v2 (`[0] INTEGER 0` or `1`): OpenSSL 3.5.9's
/// `x509 -text` prints `Version: 1 (0x0)` and `2 (0x1)` for these edits of
/// the DER probe (GA-31: both arms lived).
#[test]
fn explicit_v1_and_v2_versions_are_read() {
    let der = probe("der-file/root.der");
    let at = der
        .windows(5)
        .position(|w| w == [0xa0, 3, 2, 1, 2])
        .expect("an explicit v3");
    for (byte, version) in [(0u8, 1u8), (1, 2), (2, 3)] {
        let mut d = der.clone();
        d[at + 4] = byte;
        let facts = run("a.der", &d, &LIMITS).expect("reads");
        let got = facts.iter().find_map(|f| match &f.payload {
            Payload::Certificate(c) => Some(c.version),
            Payload::CryptoUse(_) | Payload::Dependency(_) | Payload::ProtocolSetting(_) => None,
        });
        assert_eq!(got, Some(Some(version)), "INTEGER {byte}");
    }
}

/// Explicit P-256 parameters under a SET tag, not a SEQUENCE: OpenSSL 3.5.9
/// cannot load the key (`X509_PUBKEY_get0: decode error`), and the curve is
/// not read (GA-31). Made by `gen-x509-hostile-a59.mjs`.
#[test]
fn explicit_curve_parameters_need_their_sequence_tag() {
    let facts = hostile("ec-explicit-params-as-set.pem").expect("reads");
    let key = facts
        .iter()
        .find_map(|f| match &f.payload {
            Payload::CryptoUse(u) if param(&u.params, "cert-field").as_deref() == Some("subject-public-key") => {
                Some(u.algorithm.value.as_ref().map(|a| a.as_str().to_owned()))
            }
            Payload::Certificate(_) | Payload::CryptoUse(_) | Payload::Dependency(_) | Payload::ProtocolSetting(_) => {
                None
            }
        })
        .expect("a subject key use");
    assert_ne!(key.as_deref(), Some("ecdsa-p256"));
}

/// GA-14, GA-24 (schema 1.2): the version and OpenSSL's likely-self-signed
/// test, as OpenSSL 3.5.9 decides them (`oracle-x509-a49.mjs`: `x509 -text`,
/// and `verify` with an empty store, where error 18 means EXFLAG_SS). The
/// rollover CA is self-issued but signed by its old key, and the mismatch
/// certificate's signature cannot be its own key's: neither is self-signed.
/// OpenSSL made both (`gen-x509-roots-a49.mjs`).
#[test]
fn self_signed_is_openssls_test_not_equal_names() {
    let cert = |name: &str| {
        let facts = hostile(name).expect("reads");
        let mut certs = facts.iter().filter_map(|f| match &f.payload {
            Payload::Certificate(c) => Some((
                c.self_issued,
                c.version,
                c.self_signed,
                c.basic_constraints.map(|b| b.ca),
            )),
            Payload::CryptoUse(_) | Payload::Dependency(_) | Payload::ProtocolSetting(_) => None,
        });
        let one = certs.next().expect("a certificate");
        assert!(certs.next().is_none(), "{name}: one certificate");
        one
    };
    assert_eq!(cert("root-rollover.der"), (true, Some(3), Some(false), Some(true)));
    assert_eq!(cert("root-v3-no-bc.der"), (true, Some(3), Some(true), None));
    // Equal names, no key identifiers, but an RSA signature over an EC key.
    assert_eq!(cert("root-sig-mismatch.der"), (true, Some(3), Some(false), None));
    // OpenSSL's SM2 key signs SM2-with-SM3, and nothing else does.
    assert_eq!(cert("root-sm2.der"), (true, Some(3), Some(true), Some(true)));
    assert_eq!(cert("root-sm2-under-ecdsa.der"), (true, Some(3), Some(false), None));
    assert_eq!(cert("root-p256-under-sm2.der"), (true, Some(3), Some(false), None));
    // "MY Company" issued "My  company": equal as OpenSSL compares names.
    assert_eq!(cert("root-name-case.der"), (true, Some(3), Some(true), Some(true)));
}

/// GA-13: an EC key on a named curve the registry does not hold is the
/// generic `ecdsa` or `ecdh`, with the curve's OID, so `a1-flag-curves`
/// judges it (ADR-0009 §2: a generic id is never compliant). An SM2 key is
/// not ECDSA (its signatures are SM2-with-SM3), so it stays unresolved.
/// OpenSSL 3.5.9 made each certificate (`gen-x509-curves-a50.mjs`).
#[test]
fn a_curve_the_registry_lacks_is_a_generic_id_with_its_oid() {
    assert_eq!(
        ok_uses("curve-secp224r1.der"),
        [
            "signature ecdsa digital-signature",
            "signature sha-256 hash",
            "subject-public-key ecdsa digital-signature curve=1.3.132.0.33"
        ]
    );
    assert_eq!(
        ok_uses("curve-prime192v1-agree.der")[2],
        "subject-public-key ecdh key-establishment curve=1.2.840.10045.3.1.1"
    );
    assert_eq!(
        ok_uses("curve-sect283k1.der")[2],
        "subject-public-key ecdsa digital-signature curve=1.3.132.0.16"
    );
    assert_eq!(
        ok_uses("curve-sm2.der"),
        [
            "signature ?unknown-oid digital-signature oid=1.2.156.10197.1.501",
            "subject-public-key ?unknown-oid digital-signature oid=1.2.156.10197.1.301"
        ]
    );
}

/// A PKCS #7 bundle walked as BER (B-01c): nested indefinite lengths cost
/// budget and never recurse; a broken certificate in a bundle is listed and
/// the others are still read.
#[test]
fn bundles_spend_the_budget_and_keep_their_good_certificates() {
    let depth = 200_000;
    let mut der = vec![
        0x30, 0x80, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02,
    ];
    der.extend([0xa0, 0x80].repeat(depth));
    der.extend([0, 0].repeat(depth + 1));
    assert_eq!(
        run("deep.der", &der, &LIMITS),
        Err(ExtractError::LimitExceeded(LimitKind::Nodes))
    );
    let roomy = Limits {
        max_bytes: 1 << 20,
        max_depth: 64,
        max_nodes: 10_000_000,
    };
    assert_eq!(
        run("deep.der", &der, &roomy),
        Err(ExtractError::Malformed { at: 0 }),
        "no SignedData inside"
    );
    let mut p7b = probe("p7b-der/chain.p7b");
    assert_eq!(kinds(&run("chain.der", &p7b, &LIMITS).expect("reads")), (2, 6));
    // The leaf: [0] certificates opens at 41, the leaf at 45, its TBSCertificate at 49.
    assert_eq!(
        (&p7b[41..43], &p7b[45..47], p7b[49]),
        (&[0xa0, 0x82][..], &[0x30, 0x82][..], 0x30)
    );
    p7b[49] = 0x31;
    let path = RelPath::new("chain.der").expect("a valid path");
    let file = FileInput::binary(&path, PathClass::Prod, &p7b);
    let mut sink = FactSink::new(&file);
    assert_eq!(
        X509Cert.extract(&mut sink, &LIMITS),
        Err(ExtractError::Malformed { at: 0 })
    );
    assert_eq!(
        kinds(&sink.finish().expect("valid facts")),
        (1, 3),
        "the root is still read"
    );
    // A byte after the bundle: both certificates read, the file listed.
    let mut tail = probe("p7b-der/chain.p7b");
    tail.push(0);
    let path = RelPath::new("chain.der").expect("a valid path");
    let file = FileInput::binary(&path, PathClass::Prod, &tail);
    let mut sink = FactSink::new(&file);
    assert_eq!(
        X509Cert.extract(&mut sink, &LIMITS),
        Err(ExtractError::Malformed { at: 0 })
    );
    assert_eq!(kinds(&sink.finish().expect("valid facts")), (2, 6));
}

/// Every certificate of a PEM bundle sits at the whole block, BEGIN to END
/// line, as a certificate block does (B-01c).
#[test]
fn pem_bundle_facts_span_the_block() {
    let raw = probe("p7b-pem/chain.pem");
    let end = raw.len() - usize::from(raw.ends_with(b"\n"));
    assert!(raw[..end].ends_with(b"-----END PKCS7-----"));
    let facts = run("chain.pem", &raw, &LIMITS).expect("reads");
    assert_eq!(facts.len(), 8);
    for f in &facts {
        assert_eq!((f.span.start, f.span.end), (0, u64::try_from(end).expect("fits")));
    }
}

proptest! {
    #[test]
    fn arbitrary_bytes_never_panic(raw in proptest::collection::vec(any::<u8>(), 0..512), pem in any::<bool>()) {
        let (rel, raw) = if pem {
            let mut text = b"-----BEGIN CERTIFICATE-----\n".to_vec();
            text.extend(raw.iter().map(|b| b'A' + b % 26));
            text.extend_from_slice(b"\n-----END CERTIFICATE-----\n");
            ("a.pem", text)
        } else {
            let mut der = vec![0x30, 0x82];
            der.extend(raw);
            ("a.der", der)
        };
        let first = run(rel, &raw, &LIMITS);
        prop_assert_eq!(run(rel, &raw, &LIMITS), first);
    }

    #[test]
    fn mutated_certificates_never_panic(at in any::<usize>(), byte in any::<u8>(), cut in any::<bool>()) {
        let mut der = probe("der-file/root.der");
        let i = at % der.len();
        if cut { der.truncate(i.max(2)) } else { der[i] = byte }
        let first = run("a.der", &der, &LIMITS);
        prop_assert_eq!(run("a.der", &der, &LIMITS), first);
    }
    #[test]
    fn mutated_bundles_never_panic(at in any::<usize>(), byte in any::<u8>(), cut in any::<bool>(), ber in any::<bool>()) {
        let mut der = probe(if ber { "cms-ber-signed/signed.cms" } else { "p7b-der/chain.p7b" });
        let i = at % der.len();
        if cut { der.truncate(i.max(2)) } else { der[i] = byte }
        let first = run("a.der", &der, &LIMITS);
        prop_assert_eq!(run("a.der", &der, &LIMITS), first);
    }
}

/// The #97 review: every PEM block costs budget, read or not, so a file of
/// broken blocks cannot run past `max_nodes`.
#[test]
fn every_pem_block_spends_the_budget() {
    let small = Limits {
        max_nodes: 10_000,
        ..LIMITS
    };
    let broken = "-----BEGIN CERTIFICATE-----\n!\n-----END CERTIFICATE-----\n";
    assert!(matches!(
        run("one.pem", broken.as_bytes(), &small),
        Err(ExtractError::Malformed { .. })
    ));
    let many = broken.repeat(10_001);
    assert_eq!(
        run("many.pem", many.as_bytes(), &small).map(|f| f.len()),
        Err(ExtractError::LimitExceeded(LimitKind::Nodes))
    );
}

/// The #97 review: a DER request whose subject is 128 bytes or more (a long
/// length) is not a certificate, even named like one.
#[test]
fn a_request_with_a_long_subject_is_not_a_certificate() {
    let request = std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../probes/keys/pos/csr-long-subject-der/req.csr"),
    )
    .expect("the probe exists");
    let path = RelPath::new("req.der").expect("a valid path");
    assert!(!X509Cert.accepts(&FileInput::binary(&path, PathClass::Prod, &request)));
}
