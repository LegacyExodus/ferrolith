//! Hostile and broken configuration files (R12, ARCHITECTURE §8): every
//! budget stops with a budget error, broken input is malformed at its byte,
//! and no input panics or gives two answers.

use fx_config::NginxConf;
use fx_core::{ExtractError, Extractor, Fact, FactSink, FileInput, LimitKind, Limits, PathClass, RelPath};
use proptest::prelude::*;

const LIMITS: Limits = Limits {
    max_bytes: 1 << 20,
    max_depth: 64,
    max_nodes: 10_000,
};

fn nginx(raw: &[u8], limits: &Limits) -> Result<Vec<Fact>, ExtractError> {
    let path = RelPath::new("nginx.conf").expect("a valid path");
    let file = FileInput::text(&path, PathClass::Prod, raw);
    let mut sink = FactSink::new(&file);
    NginxConf.extract(&mut sink, limits)?;
    Ok(sink.finish()?)
}

#[test]
fn byte_depth_and_node_budgets_stop_exactly() {
    let raw = b"ssl_ecdh_curve X25519;";
    let tight = Limits {
        max_bytes: 21,
        ..LIMITS
    };
    assert_eq!(nginx(raw, &tight), Err(ExtractError::LimitExceeded(LimitKind::Bytes)));
    assert!(
        nginx(
            raw,
            &Limits {
                max_bytes: 22,
                ..LIMITS
            }
        )
        .is_ok()
    );

    let nested = |n: usize| format!("{}ssl_ecdh_curve X25519;{}", "a {".repeat(n), "}".repeat(n));
    let ten = Limits {
        max_depth: 10,
        ..LIMITS
    };
    assert_eq!(nginx(nested(10).as_bytes(), &ten).map(|f| f.len()), Ok(1));
    assert_eq!(
        nginx(nested(11).as_bytes(), &ten),
        Err(ExtractError::LimitExceeded(LimitKind::Depth))
    );
    // Far deeper than any stack would allow if the reader recursed.
    let deep = "a {".repeat(200_000);
    assert_eq!(
        nginx(deep.as_bytes(), &LIMITS),
        Err(ExtractError::LimitExceeded(LimitKind::Depth))
    );

    // Each value is a node: a list of three groups is three (GA-08).
    let list = b"ssl_ecdh_curve X25519:x448:P-256;";
    assert_eq!(nginx(list, &Limits { max_nodes: 3, ..LIMITS }).map(|f| f.len()), Ok(3));
    assert_eq!(
        nginx(list, &Limits { max_nodes: 2, ..LIMITS }),
        Err(ExtractError::LimitExceeded(LimitKind::Nodes))
    );
    let statements = "ssl_ecdh_curve X25519;\n".repeat(3);
    let three = Limits { max_nodes: 3, ..LIMITS };
    assert_eq!(nginx(statements.as_bytes(), &three).map(|f| f.len()), Ok(3));
    assert_eq!(
        nginx(statements.as_bytes(), &Limits { max_nodes: 2, ..LIMITS }),
        Err(ExtractError::LimitExceeded(LimitKind::Nodes))
    );
}

#[test]
fn broken_text_is_malformed_at_its_byte() {
    let mut raw = b"ssl_ecdh_curve X25519;\n# \xff\n".to_vec();
    assert_eq!(
        nginx(&raw, &LIMITS),
        Err(ExtractError::Malformed { at: 25 }),
        "invalid UTF-8"
    );
    raw = b"server { ssl_ecdh_curve X25519;".to_vec();
    assert_eq!(
        nginx(&raw, &LIMITS),
        Err(ExtractError::Malformed { at: 7 }),
        "an unclosed block"
    );
    raw = b"ssl_ciphers \"HIGH".to_vec();
    assert_eq!(
        nginx(&raw, &LIMITS),
        Err(ExtractError::Malformed { at: 12 }),
        "an unclosed quote"
    );
}

#[test]
fn odd_but_valid_text_is_read() {
    // A NUL byte in a value and a very long word: listed, without the name
    // the contract cannot hold.
    let long = "x".repeat(200_000);
    for raw in [
        "ssl_ecdh_curve X25519\u{0}x;".to_owned(),
        format!("ssl_ecdh_curve {long};"),
    ] {
        let facts = nginx(raw.as_bytes(), &LIMITS).expect("reads");
        assert_eq!(facts.len(), 1, "{}", &raw[..raw.len().min(40)]);
    }
    // nginx keeps an escape it does not know, so OpenSSL sees two elements:
    // `X25519\` (unknown, listed) and `prime256v1`.
    let facts = nginx(b"ssl_ecdh_curve \"X25519\\:prime256v1\";", &LIMITS).expect("reads");
    assert_eq!(facts.len(), 2);
    // An escaped quote is unescaped; the facts then span the whole token.
    let facts = nginx(b"ssl_ecdh_curve \"x25519:\\\"x448\";", &LIMITS).expect("reads");
    assert_eq!(facts.len(), 2);
}

fn seeds() -> Vec<Vec<u8>> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../probes/config/pos");
    let mut out = Vec::new();
    for dir in std::fs::read_dir(root).expect("probes") {
        for f in std::fs::read_dir(dir.expect("entry").path()).expect("probe") {
            let p = f.expect("entry").path();
            if p.file_name().is_some_and(|n| n != "expect.toml") {
                out.push(std::fs::read(p).expect("read"));
            }
        }
    }
    out.sort();
    out
}

fn twice(raw: &[u8]) {
    let first = nginx(raw, &LIMITS);
    assert_eq!(nginx(raw, &LIMITS), first, "the same answer twice");
}

proptest! {
    #[test]
    fn arbitrary_bytes_never_panic(raw in proptest::collection::vec(any::<u8>(), 0..512)) {
        twice(&raw);
    }

    #[test]
    fn structural_noise_never_panics(raw in "[{};#\"'\\\\$ \\na-z_:/*?-]{0,200}") {
        twice(raw.as_bytes());
    }

    #[test]
    fn mutated_probes_never_panic(
        seed in 0usize..64,
        at in any::<usize>(),
        byte in any::<u8>(),
        cut in any::<bool>(),
    ) {
        let seeds = seeds();
        let mut raw = seeds[seed % seeds.len()].clone();
        if !raw.is_empty() {
            let i = at % raw.len();
            if cut { raw.truncate(i) } else { raw[i] = byte }
        }
        twice(&raw);
    }
}

// ---------- Apache httpd ----------

fn apache(raw: &[u8], limits: &Limits) -> Result<Vec<Fact>, ExtractError> {
    let path = RelPath::new("httpd.conf").expect("a valid path");
    let file = FileInput::text(&path, PathClass::Prod, raw);
    let mut sink = FactSink::new(&file);
    fx_config::ApacheConf.extract(&mut sink, limits)?;
    Ok(sink.finish()?)
}

#[test]
fn apache_budgets_and_broken_text() {
    let nested = |n: usize| {
        format!(
            "{}SSLOpenSSLConfCmd Groups x25519\n{}",
            "<If a>\n".repeat(n),
            "</If>\n".repeat(n)
        )
    };
    let ten = Limits {
        max_depth: 10,
        ..LIMITS
    };
    assert_eq!(apache(nested(10).as_bytes(), &ten).map(|f| f.len()), Ok(1));
    assert_eq!(
        apache(nested(11).as_bytes(), &ten),
        Err(ExtractError::LimitExceeded(LimitKind::Depth))
    );
    assert_eq!(
        apache("<If a>\n".repeat(100_000).as_bytes(), &LIMITS),
        Err(ExtractError::LimitExceeded(LimitKind::Depth))
    );
    let list = b"SSLOpenSSLConfCmd Groups X25519:x448\n";
    assert_eq!(apache(list, &Limits { max_nodes: 3, ..LIMITS }).map(|f| f.len()), Ok(2));
    assert_eq!(
        apache(list, &Limits { max_nodes: 2, ..LIMITS }),
        Err(ExtractError::LimitExceeded(LimitKind::Nodes))
    );
    let lines = "SSLProtocol TLSv1.2\n".repeat(3);
    assert_eq!(
        apache(lines.as_bytes(), &Limits { max_nodes: 3, ..LIMITS }).map(|f| f.len()),
        Ok(3)
    );
    assert_eq!(
        apache(lines.as_bytes(), &Limits { max_nodes: 2, ..LIMITS }),
        Err(ExtractError::LimitExceeded(LimitKind::Nodes))
    );
    assert_eq!(
        apache(b"</If>\n", &LIMITS),
        Err(ExtractError::Malformed { at: 0 }),
        "a close with no open"
    );
    assert_eq!(
        apache(b"<If a>\n", &LIMITS),
        Err(ExtractError::Malformed { at: 7 }),
        "a section never closed"
    );
    assert_eq!(
        apache(b"SSLCipherSuite \"HIGH\n", &LIMITS),
        Err(ExtractError::Malformed { at: 15 }),
        "an unclosed quote"
    );
    // A continuation at the end of the file is a line of its own.
    assert_eq!(apache(b"SSLProtocol TLSv1.2 \\", &LIMITS).map(|f| f.len()), Ok(1));
}

proptest! {
    #[test]
    fn apache_arbitrary_bytes_never_panic(raw in proptest::collection::vec(any::<u8>(), 0..512)) {
        let first = apache(&raw, &LIMITS);
        prop_assert_eq!(apache(&raw, &LIMITS), first);
    }

    #[test]
    fn apache_structural_noise_never_panics(raw in "[<>/\"'\\$ {}\nSLa-z:#]{0,200}") {
        let first = apache(raw.as_bytes(), &LIMITS);
        prop_assert_eq!(apache(raw.as_bytes(), &LIMITS), first);
    }
}

// ---------- HAProxy ----------

fn haproxy(raw: &[u8], limits: &Limits) -> Result<Vec<Fact>, ExtractError> {
    let path = RelPath::new("haproxy.cfg").expect("a valid path");
    let file = FileInput::text(&path, PathClass::Prod, raw);
    let mut sink = FactSink::new(&file);
    fx_config::HaproxyCfg.extract(&mut sink, limits)?;
    Ok(sink.finish()?)
}

#[test]
fn haproxy_budgets_and_broken_text() {
    let list = b"ssl-default-bind-curves X25519/x448:P-256\n";
    assert_eq!(
        haproxy(list, &Limits { max_nodes: 3, ..LIMITS }).map(|f| f.len()),
        Ok(3)
    );
    assert_eq!(
        haproxy(list, &Limits { max_nodes: 2, ..LIMITS }),
        Err(ExtractError::LimitExceeded(LimitKind::Nodes))
    );
    let lines = "ssl-default-bind-curves X25519\n".repeat(3);
    assert_eq!(
        haproxy(lines.as_bytes(), &Limits { max_nodes: 3, ..LIMITS }).map(|f| f.len()),
        Ok(3)
    );
    assert_eq!(
        haproxy(lines.as_bytes(), &Limits { max_nodes: 2, ..LIMITS }),
        Err(ExtractError::LimitExceeded(LimitKind::Nodes))
    );
    assert_eq!(
        haproxy(b"ssl-default-bind-curves \"X25519\n", &LIMITS),
        Err(ExtractError::Malformed { at: 24 }),
        "an unclosed quote"
    );
    // Quotes and escapes join a word; its facts then span the whole word.
    let facts = haproxy(b"ssl-default-bind-curves 'X25519':x448\n", &LIMITS).expect("reads");
    assert_eq!(facts.len(), 2);
    // A # inside a word starts a comment, as HAProxy reads it.
    let facts = haproxy(b"ssl-default-bind-curves X25519#:x448\n", &LIMITS).expect("reads");
    assert_eq!(facts.len(), 1);
}

proptest! {
    #[test]
    fn haproxy_arbitrary_bytes_never_panic(raw in proptest::collection::vec(any::<u8>(), 0..512)) {
        let first = haproxy(&raw, &LIMITS);
        prop_assert_eq!(haproxy(&raw, &LIMITS), first);
    }

    #[test]
    fn haproxy_structural_noise_never_panics(raw in "(ssl-default-bind-curves |bind |curves |ciphersuites |[\"'\\\\#$ \\na-zX0-9:])*") {
        let first = haproxy(raw.as_bytes(), &LIMITS);
        prop_assert_eq!(haproxy(raw.as_bytes(), &LIMITS), first);
    }
}
