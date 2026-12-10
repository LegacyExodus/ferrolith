//! Hostile and broken certificates (R12): budgets stop with budget errors,
//! broken input is malformed at its byte with every other certificate still
//! read, and no input panics or gives two answers.

use fx_core::{ExtractError, Extractor, Fact, FactSink, FileInput, LimitKind, Limits, PathClass, Payload, RelPath};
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
    X509Cert.extract(&mut sink, limits)?;
    Ok(sink.finish()?)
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
    // An absurd length and a deep nest of SEQUENCEs.
    let huge = [0x30, 0x84, 0xff, 0xff, 0xff, 0xff, 0x00];
    assert!(matches!(
        run("a.der", &huge, &LIMITS),
        Err(ExtractError::Malformed { .. })
    ));
    let mut deep = Vec::new();
    for _ in 0..100_000 {
        deep.extend([0x30, 0x80]);
    }
    assert!(matches!(
        run("a.der", &deep, &LIMITS),
        Err(ExtractError::Malformed { .. })
    ));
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
}
