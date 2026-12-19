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
    let out = NginxConf
        .extract(&mut sink, limits)
        .and_then(|()| sink.finish().map_err(ExtractError::from));
    checked("nginx.conf", out)
}

/// A contract error is an extractor bug, never an answer a test may accept:
/// every helper refuses it, so every test and proptest fails on one (GA-31).
fn checked(rel: &str, out: Result<Vec<Fact>, ExtractError>) -> Result<Vec<Fact>, ExtractError> {
    assert!(!matches!(out, Err(ExtractError::Contract(_))), "{rel}: {out:?}");
    out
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
    let out = fx_config::ApacheConf
        .extract(&mut sink, limits)
        .and_then(|()| sink.finish().map_err(ExtractError::from));
    checked("httpd.conf", out)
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
    fn apache_structural_noise_never_panics(raw in "[<>/\"'\\\\$ {}\nSLa-z:#]{0,200}") {
        let first = apache(raw.as_bytes(), &LIMITS);
        prop_assert_eq!(apache(raw.as_bytes(), &LIMITS), first);
    }
}

// ---------- HAProxy ----------

fn haproxy(raw: &[u8], limits: &Limits) -> Result<Vec<Fact>, ExtractError> {
    let path = RelPath::new("haproxy.cfg").expect("a valid path");
    let file = FileInput::text(&path, PathClass::Prod, raw);
    let mut sink = FactSink::new(&file);
    let out = fx_config::HaproxyCfg
        .extract(&mut sink, limits)
        .and_then(|()| sink.finish().map_err(ExtractError::from));
    checked("haproxy.cfg", out)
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

// ---------- A-51: directive parsing, quoting, BOM and accepts (GA-18, GA-25) ----------

fn setting_of(f: &Fact) -> Option<(fx_core::Setting, Vec<fx_core::ProtocolVersion>)> {
    match &f.payload {
        fx_core::Payload::ProtocolSetting(s) => Some((s.setting, s.versions.clone())),
        fx_core::Payload::CryptoUse(_) | fx_core::Payload::Dependency(_) | fx_core::Payload::Certificate(_) => None,
    }
}

fn algo_of(f: &Fact) -> Option<&str> {
    match &f.payload {
        fx_core::Payload::CryptoUse(c) => c.algorithm.value.as_ref().map(|a| a.as_str()),
        fx_core::Payload::ProtocolSetting(_) | fx_core::Payload::Dependency(_) | fx_core::Payload::Certificate(_) => {
            None
        }
    }
}

fn unresolved_of(f: &Fact) -> Option<fx_core::UnresolvedReason> {
    match f.confidence {
        fx_core::Confidence::Unresolved { reason } => Some(reason),
        fx_core::Confidence::Proven
        | fx_core::Confidence::Inferred
        | fx_core::Confidence::Candidate
        | fx_core::Confidence::Observed => None,
    }
}

#[test]
fn a51_bom_all_extractors() {
    let n_path = RelPath::new("nginx.conf").expect("path");
    let n_raw = b"\xef\xbb\xbf# TLS config\nssl_protocols TLSv1;\nssl_ecdh_curve X25519;\n";
    let n_file = FileInput::text(&n_path, PathClass::Prod, n_raw);
    assert!(NginxConf.accepts(&n_file));
    let nf = nginx(n_raw, &LIMITS).expect("nginx BOM parses");
    assert_eq!(nf.len(), 2, "both directives read after BOM");
    assert!(
        nf.iter()
            .any(|f| setting_of(f) == Some((fx_core::Setting::Versions, vec![fx_core::ProtocolVersion::Tls10]))),
        "ssl_protocols TLSv1 extracted"
    );
    assert!(nf.iter().any(|f| algo_of(f) == Some("x25519")));

    // BOM directly before a directive on line 1.
    let n_line1 = b"\xef\xbb\xbfssl_protocols TLSv1;\n";
    assert!(NginxConf.accepts(&FileInput::text(&n_path, PathClass::Prod, n_line1)));
    let nf1 = nginx(n_line1, &LIMITS).expect("nginx line-1 BOM");
    assert_eq!(nf1.len(), 1);
    assert_eq!(nf1[0].span.lines.map(|l| l.start.line), Some(1));

    let a_path = RelPath::new("httpd.conf").expect("path");
    let a_raw = b"\xef\xbb\xbfSSLProtocol TLSv1.0\n";
    assert!(fx_config::ApacheConf.accepts(&FileInput::text(&a_path, PathClass::Prod, a_raw)));
    let af = apache(a_raw, &LIMITS).expect("apache BOM parses");
    assert_eq!(af.len(), 1);
    assert_eq!(
        setting_of(&af[0]),
        Some((fx_core::Setting::Versions, vec![fx_core::ProtocolVersion::Tls10]))
    );
    assert_eq!(af[0].span.lines.map(|l| l.start.line), Some(1));

    let h_path = RelPath::new("haproxy.cfg").expect("path");
    let h_raw = b"\xef\xbb\xbfssl-default-bind-curves X25519\n";
    assert!(fx_config::HaproxyCfg.accepts(&FileInput::text(&h_path, PathClass::Prod, h_raw)));
    let hf = haproxy(h_raw, &LIMITS).expect("haproxy BOM parses");
    assert_eq!(hf.len(), 1);
    assert_eq!(algo_of(&hf[0]), Some("x25519"));
    assert_eq!(hf[0].span.lines.map(|l| l.start.line), Some(1));
}

#[test]
fn a51_nginx_accepts_ignores_semicolon_in_comment() {
    let path = RelPath::new("httpd.conf").expect("path");
    let raw = b"# legacy note; ssl on\nSSLProtocol TLSv1.3\n";
    let file = FileInput::text(&path, PathClass::Prod, raw);
    assert!(!NginxConf.accepts(&file), "comment must not trigger nginx");
    assert!(fx_config::ApacheConf.accepts(&file), "apache must accept it");

    // A `#` inside a quoted argument (even after whitespace) does not hide a following directive.
    let n_path = RelPath::new("nginx.conf").expect("path");
    let quoted_hash = b"return 200 \"a # b\"; ssl_protocols TLSv1;\n";
    assert!(NginxConf.accepts(&FileInput::text(&n_path, PathClass::Prod, quoted_hash)));
}

#[test]
fn a51_nginx_paren_after_closing_quote() {
    let raw = b"server {\n    if ($scheme != \"https\") { return 301 https://$host$request_uri; }\n    ssl_protocols TLSv1;\n    ssl_ecdh_curve X25519;\n}\n";
    let facts = nginx(raw, &LIMITS).expect("if ($scheme != \"https\") parses");
    assert_eq!(facts.len(), 2);
    assert!(
        facts
            .iter()
            .any(|f| setting_of(f) == Some((fx_core::Setting::Versions, vec![fx_core::ProtocolVersion::Tls10]))),
        "ssl_protocols TLSv1 extracted"
    );
    assert!(facts.iter().any(|f| algo_of(f) == Some("x25519")));
}

#[test]
fn a51_apache_accepts_rejects_key_equals_value() {
    let path = RelPath::new("stunnel.conf").expect("path");
    let raw = b"sslVersion = TLSv1.2\n";
    let file = FileInput::text(&path, PathClass::Prod, raw);
    assert!(
        !fx_config::ApacheConf.accepts(&file),
        "stunnel key = value must not be accepted"
    );
    assert!(!NginxConf.accepts(&file));

    let empty_arg = b"SSLProtocol   \n";
    let p2 = RelPath::new("httpd.conf").expect("path");
    assert!(!fx_config::ApacheConf.accepts(&FileInput::text(&p2, PathClass::Prod, empty_arg)));
}

#[test]
fn a51_apache_minus_all_protocols() {
    let f12 = apache(b"SSLProtocol -all +TLSv1.2\n", &LIMITS).expect("parses");
    assert_eq!(
        setting_of(&f12[0]),
        Some((fx_core::Setting::Versions, vec![fx_core::ProtocolVersion::Tls12]))
    );
    let f13 = apache(b"SSLProtocol -all +TLSv1.3\n", &LIMITS).expect("parses");
    assert_eq!(
        setting_of(&f13[0]),
        Some((fx_core::Setting::Versions, vec![fx_core::ProtocolVersion::Tls13]))
    );
    let f_edit = apache(b"SSLProtocol -all +TLSv1.2 +TLSv1.3 -TLSv1.2\n", &LIMITS).expect("parses");
    assert_eq!(
        setting_of(&f_edit[0]),
        Some((fx_core::Setting::Versions, vec![fx_core::ProtocolVersion::Tls13]))
    );
    let f_reset = apache(b"SSLProtocol all -all +TLSv1.2\n", &LIMITS).expect("parses");
    assert_eq!(
        setting_of(&f_reset[0]),
        Some((fx_core::Setting::Versions, vec![fx_core::ProtocolVersion::Tls12]))
    );
    let f_reall = apache(b"SSLProtocol -all +all -TLSv1\n", &LIMITS).expect("parses");
    assert_eq!(
        setting_of(&f_reall[0]),
        Some((
            fx_core::Setting::DisabledVersions,
            vec![fx_core::ProtocolVersion::Tls10]
        ))
    );
    let f_empty = apache(b"SSLProtocol -all\n", &LIMITS).expect("parses");
    assert_eq!(
        unresolved_of(&f_empty[0]),
        Some(fx_core::UnresolvedReason::UnsupportedSyntax)
    );
    let f_var = apache(b"SSLProtocol -all ${PROTO}\n", &LIMITS).expect("parses");
    assert_eq!(
        unresolved_of(&f_var[0]),
        Some(fx_core::UnresolvedReason::ConfigIndirection)
    );
}

#[test]
fn a51_apache_continuation_and_backslash_escapes() {
    let cont = apache(b"SSLOpenSSLConfCmd Groups X25519MLKEM768:\\\nX25519\n", &LIMITS).expect("parses");
    assert_eq!(cont.len(), 2);
    assert!(cont.iter().any(|f| algo_of(f) == Some("x25519mlkem768")));
    assert!(cont.iter().any(|f| algo_of(f) == Some("x25519")));

    let bslash = apache(b"SetEnv WIN_ROOT \"C:\\\\\"\nSSLProtocol TLSv1.0\n", &LIMITS).expect("parses");
    assert_eq!(bslash.len(), 1);
    assert_eq!(
        setting_of(&bslash[0]),
        Some((fx_core::Setting::Versions, vec![fx_core::ProtocolVersion::Tls10]))
    );

    let combo = apache(b"SetEnv QUOTED \"a\\\\\\\"b\"\nSSLProtocol TLSv1.2\n", &LIMITS).expect("parses");
    assert_eq!(combo.len(), 1);
    assert_eq!(
        setting_of(&combo[0]),
        Some((fx_core::Setting::Versions, vec![fx_core::ProtocolVersion::Tls12]))
    );
}

#[test]
fn a51_openssl_protocol_plus_and_minus() {
    let f1 = nginx(
        b"server {\n    ssl_conf_command Protocol \"-ALL, +TLSv1.2\";\n}\n",
        &LIMITS,
    )
    .expect("parses");
    assert_eq!(
        setting_of(&f1[0]),
        Some((fx_core::Setting::Versions, vec![fx_core::ProtocolVersion::Tls12]))
    );
    let f2 = nginx(
        b"server {\n    ssl_conf_command Protocol \"-ALL, +TLSv1.2, +TLSv1.3, -TLSv1.2\";\n}\n",
        &LIMITS,
    )
    .expect("parses");
    assert_eq!(
        setting_of(&f2[0]),
        Some((fx_core::Setting::Versions, vec![fx_core::ProtocolVersion::Tls13]))
    );
    let f3 = nginx(
        b"server {\n    ssl_conf_command Protocol \"ALL, -TLSv1, -TLSv1.1\";\n}\n",
        &LIMITS,
    )
    .expect("parses");
    assert_eq!(
        setting_of(&f3[0]),
        Some((
            fx_core::Setting::DisabledVersions,
            vec![fx_core::ProtocolVersion::Tls10, fx_core::ProtocolVersion::Tls11]
        ))
    );
    let f4 = nginx(
        b"server {\n    ssl_conf_command Protocol \"-ALL, +ALL, -TLSv1\";\n}\n",
        &LIMITS,
    )
    .expect("parses");
    assert_eq!(
        setting_of(&f4[0]),
        Some((
            fx_core::Setting::DisabledVersions,
            vec![fx_core::ProtocolVersion::Tls10]
        ))
    );
    let f5 = nginx(b"server {\n    ssl_conf_command Protocol \"+TLSv1.3\";\n}\n", &LIMITS).expect("parses");
    assert_eq!(
        unresolved_of(&f5[0]),
        Some(fx_core::UnresolvedReason::UnsupportedSyntax)
    );
}

#[test]
fn a51_haproxy_escaped_quote_server_template_and_option_values() {
    let esc = b"frontend https\n    log-format \"{\\\"host\\\":\\\"%H\\\"}\"\n    bind :443 ssl curves X25519 ssl-min-ver TLSv1.0\n";
    let f_esc = haproxy(esc, &LIMITS).expect("escaped quotes parse");
    assert_eq!(f_esc.len(), 2);
    assert!(f_esc.iter().any(|f| algo_of(f) == Some("x25519")));
    assert!(
        f_esc
            .iter()
            .any(|f| setting_of(f) == Some((fx_core::Setting::MinVersion, vec![fx_core::ProtocolVersion::Tls10])))
    );

    // Double-quoted trailing `\\` closes cleanly; single-quoted `\` is literal.
    let q_edge = b"frontend https\n    log-format \"C:\\\\\"\n    log-format 'a\\'\n    bind :443 ssl curves X25519\n";
    let f_edge = haproxy(q_edge, &LIMITS).expect("quoting edge cases parse");
    assert_eq!(f_edge.len(), 1);
    assert_eq!(algo_of(&f_edge[0]), Some("x25519"));

    // server-template is accepted and parsed like server (3 positional args).
    let tmpl = b"backend app\n    server-template s 1-5 app.internal:443 ssl curves X25519 ssl-min-ver TLSv1.0\n";
    let h_path = RelPath::new("haproxy.cfg").expect("path");
    assert!(fx_config::HaproxyCfg.accepts(&FileInput::text(&h_path, PathClass::Prod, tmpl)));
    let f_tmpl = haproxy(tmpl, &LIMITS).expect("server-template parses");
    assert_eq!(f_tmpl.len(), 2);
    assert!(f_tmpl.iter().any(|f| algo_of(f) == Some("x25519")));
    assert!(
        f_tmpl
            .iter()
            .any(|f| setting_of(f) == Some((fx_core::Setting::MinVersion, vec![fx_core::ProtocolVersion::Tls10])))
    );

    // `bind :443 name curves ssl-min-ver TLSv1.0`: `curves` is `name`'s value, not a TLS option.
    let name_curves = b"frontend https\n    bind :443 name curves ssl-min-ver TLSv1.0\n";
    assert!(fx_config::HaproxyCfg.accepts(&FileInput::text(&h_path, PathClass::Prod, name_curves)));
    let f_nc = haproxy(name_curves, &LIMITS).expect("bind name curves parses");
    assert_eq!(f_nc.len(), 1, "only ssl-min-ver, not curves");
    assert_eq!(
        setting_of(&f_nc[0]),
        Some((fx_core::Setting::MinVersion, vec![fx_core::ProtocolVersion::Tls10]))
    );

    // Non-TLS option values or positional names that look like TLS keywords do not trigger accepts.
    let only_name = b"frontend https\n    bind :443 name curves\n";
    assert!(!fx_config::HaproxyCfg.accepts(&FileInput::text(&h_path, PathClass::Prod, only_name)));
    let srv_named = b"backend app\n    server curves 10.0.0.1:80\n";
    assert!(!fx_config::HaproxyCfg.accepts(&FileInput::text(&h_path, PathClass::Prod, srv_named)));
    assert_eq!(haproxy(srv_named, &LIMITS).expect("parses").len(), 0);
}

// ---------- OpenSSL (B-02b) ----------

fn openssl(raw: &[u8], limits: &Limits) -> Result<Vec<Fact>, ExtractError> {
    let path = RelPath::new("openssl.cnf").expect("a valid path");
    let file = FileInput::text(&path, PathClass::Prod, raw);
    let mut sink = FactSink::new(&file);
    let out = fx_config::OpensslConf
        .extract(&mut sink, limits)
        .and_then(|()| sink.finish().map_err(ExtractError::from));
    checked("openssl.cnf", out)
}

#[test]
fn openssl_budgets_bom_and_broken_text() {
    // BOM on line 1 does not break accepts or shift line numbers.
    let bom = b"\xef\xbb\xbfopenssl_conf = init\n[init]\nssl_conf = ssl\n[ssl]\nsystem_default = def\n[def]\nMinProtocol = TLSv1.2\n";
    let p = RelPath::new("openssl.cnf").expect("path");
    assert!(fx_config::OpensslConf.accepts(&FileInput::text(&p, PathClass::Prod, bom)));
    let bf = openssl(bom, &LIMITS).expect("BOM parses");
    assert_eq!(bf.len(), 1);
    assert_eq!(bf[0].span.lines.map(|l| l.start.line), Some(7));

    // Byte budget.
    assert_eq!(
        openssl(
            bom,
            &Limits {
                max_bytes: 10,
                ..LIMITS
            }
        ),
        Err(ExtractError::LimitExceeded(LimitKind::Bytes))
    );

    // Node budget stops on many lines and on long value lists.
    let list = b"openssl_conf = i\n[i]\nssl_conf = s\n[s]\nd = c\n[c]\nGroups = X25519:x448:P-256:P-384\n";
    assert_eq!(
        openssl(list, &Limits { max_nodes: 8, ..LIMITS }),
        Err(ExtractError::LimitExceeded(LimitKind::Nodes))
    );
    assert_eq!(
        openssl(
            list,
            &Limits {
                max_nodes: 20,
                ..LIMITS
            }
        )
        .map(|f| f.len()),
        Ok(4)
    );

    // Variable expansion bomb exceeding MAX_CONF_VALUE_LENGTH (65,536) stops with LimitExceeded(Bytes).
    let mut bomb = String::from("a = ");
    bomb.push_str(&"x".repeat(1024));
    bomb.push('\n');
    bomb.push_str("b = $a$a$a$a$a$a$a$a\n");
    bomb.push_str("c = $b$b$b$b$b$b$b$b$b\n");
    assert_eq!(
        openssl(bomb.as_bytes(), &LIMITS),
        Err(ExtractError::LimitExceeded(LimitKind::Bytes))
    );

    // Per-file decoded-bytes bomb: each individual value stays under 65,536 bytes
    // (32 KiB), but referencing it across many lines exceeds `limits.max_bytes`
    // (PR #95 finding 1).
    let mut wide_bomb = String::from("a0 = xxxxxxxx\n");
    for n in 1..=12 {
        wide_bomb.push_str(&format!("a{n} = $a{prev}$a{prev}\n", prev = n - 1));
    }
    for k in 0..200 {
        wide_bomb.push_str(&format!("b{k} = $a12\n"));
    }
    assert!(wide_bomb.len() < 4_096, "small raw file");
    assert_eq!(
        openssl(wide_bomb.as_bytes(), &LIMITS),
        Err(ExtractError::LimitExceeded(LimitKind::Bytes)),
        "total decoded bytes capped at limits.max_bytes"
    );

    // Latin-1 (non-UTF-8) comment is accepted and extracted, matching OpenSSL's
    // byte-oriented reader (PR #95 finding 3).
    let mut latin1 = b"# Copyright J\xf6rg\n".to_vec();
    latin1.extend_from_slice(
        b"openssl_conf = init\n[init]\nssl_conf = ssl\n[ssl]\nsystem_default = def\n[def]\nCiphersuites = TLS_AES_128_GCM_SHA256\n",
    );
    assert!(
        fx_config::OpensslConf.accepts(&FileInput::text(&p, PathClass::Prod, &latin1)),
        "non-UTF-8 .cnf must not be silently skipped"
    );
    let lf = openssl(&latin1, &LIMITS).expect("Latin-1 comment parses");
    assert_eq!(lf.len(), 2);
    assert!(lf.iter().any(|f| algo_of(f) == Some("aes-128")));
    assert!(lf.iter().any(|f| algo_of(f) == Some("sha-256")));

    // Unclosed quote reads to end of line, matching OpenSSL `str_copy`
    // (`crypto/conf/conf_def.c:651-664`, PR #95 finding 4).
    let unclosed = b"openssl_conf = init\n[init]\nssl_conf = ssl\n[ssl]\nsystem_default = def\n[def]\nCiphersuites = \"TLS_AES_128_GCM_SHA256\n";
    let uf = openssl(unclosed, &LIMITS).expect("unclosed quote reads to EOL");
    assert_eq!(uf.len(), 2);
    assert!(uf.iter().any(|f| algo_of(f) == Some("aes-128")));

    // Duplicate exact key in one section replaces the earlier entry and moves
    // to the end (`_CONF_add_string`, `crypto/conf/conf_api.c:62-67`).
    let dup = b"openssl_conf = init\n[init]\nssl_conf = ssl\n[ssl]\nsystem_default = def\n[def]\nMinProtocol = TLSv1.0\nMinProtocol = TLSv1.3\n";
    let dupf = openssl(dup, &LIMITS).expect("duplicate key overwrites");
    assert_eq!(dupf.len(), 1, "overwritten key must not emit its old value");
    assert_eq!(
        setting_of(&dupf[0]),
        Some((fx_core::Setting::MinVersion, vec![fx_core::ProtocolVersion::Tls13]))
    );

    // Dotted module name `ssl_conf.x = ssl` (`module_find`, `conf_mod.c:362-379`,
    // PR #95 finding 5).
    let dotted = b"openssl_conf = init\n[init]\nssl_conf.x = ssl\n[ssl]\nsystem_default = def\n[def]\nCiphersuites = TLS_AES_128_GCM_SHA256\n";
    assert!(fx_config::OpensslConf.accepts(&FileInput::text(&p, PathClass::Prod, dotted)));
    let df = openssl(dotted, &LIMITS).expect("dotted module name parses");
    assert_eq!(df.len(), 2);
    assert!(df.iter().any(|f| algo_of(f) == Some("aes-128")));

    // `ECDSA+SHA256` / `ecdsa_secp256r1_sha256` binds P-256 in TLS 1.3 only
    // (RFC 8446 §4.2.3 vs RFC 8422): Inferred when TLS 1.2 is not excluded,
    // Proven when MinProtocol = TLSv1.3 (PR #95 finding 6).
    let sig_12 = b"openssl_conf = init\n[init]\nssl_conf = ssl\n[ssl]\nsystem_default = def\n[def]\nSignatureAlgorithms = ECDSA+SHA256\n";
    let f12 = openssl(sig_12, &LIMITS).expect("sigalgs without TLS 1.3 bound");
    let ec12 = f12
        .iter()
        .find(|f| algo_of(f) == Some("ecdsa-p256"))
        .expect("ecdsa-p256");
    let h12 = f12.iter().find(|f| algo_of(f) == Some("sha-256")).expect("sha-256");
    assert_eq!(ec12.confidence, fx_core::Confidence::Inferred);
    assert_eq!(h12.confidence, fx_core::Confidence::Proven);

    let sig_13 = b"openssl_conf = init\n[init]\nssl_conf = ssl\n[ssl]\nsystem_default = def\n[def]\nMinProtocol = TLSv1.3\nSignatureAlgorithms = ECDSA+SHA256\n";
    let f13 = openssl(sig_13, &LIMITS).expect("sigalgs with MinProtocol = TLSv1.3");
    let ec13 = f13
        .iter()
        .find(|f| algo_of(f) == Some("ecdsa-p256"))
        .expect("ecdsa-p256");
    assert_eq!(ec13.confidence, fx_core::Confidence::Proven);

    // Malformed syntax: missing `]`, missing `=`, unclosed `${`, bad `.pragma`.
    assert_eq!(openssl(b"[unclosed\n", &LIMITS), Err(ExtractError::Malformed { at: 0 }));
    assert_eq!(
        openssl(b"no_equals_here\n", &LIMITS),
        Err(ExtractError::Malformed { at: 14 })
    );
    assert_eq!(
        openssl(b"k = ${unclosed\n", &LIMITS),
        Err(ExtractError::Malformed { at: 4 })
    );
    assert_eq!(
        openssl(b".pragma dollarid:maybe\n", &LIMITS),
        Err(ExtractError::Malformed { at: 8 })
    );
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a complexity test times the reader; the engine never reads a clock (D4)"
)]
fn openssl_many_keys_in_one_section_is_not_quadratic() {
    // 512 KiB of unique keys in one section must finish in n-log-n time, not
    // quadratic (PR #95 finding 2).
    let mut many_keys = String::with_capacity(550_000);
    for k in 0..48_663 {
        many_keys.push_str(&format!("k{k} = x\n"));
    }
    let started = std::time::Instant::now();
    let many_limits = Limits {
        max_bytes: 1 << 20,
        max_depth: 64,
        max_nodes: 100_000,
    };
    assert_eq!(openssl(many_keys.as_bytes(), &many_limits).map(|f| f.len()), Ok(0));
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "48,663 keys in one section took {:?}",
        started.elapsed()
    );
}

proptest! {
    #[test]
    fn openssl_arbitrary_bytes_never_panic(raw in proptest::collection::vec(any::<u8>(), 0..512)) {
        let first = openssl(&raw, &LIMITS);
        prop_assert_eq!(openssl(&raw, &LIMITS), first);
    }

    #[test]
    fn openssl_structural_noise_never_panics(raw in "[\\[\\]=:#\"'`\\\\${}() \\n.a-zA-Z0-9_+-]{0,200}") {
        let first = openssl(raw.as_bytes(), &LIMITS);
        prop_assert_eq!(openssl(raw.as_bytes(), &LIMITS), first);
    }
}

// ---------- strongSwan (B-02d) ----------

fn strongswan(name: &str, raw: &[u8], limits: &Limits) -> Result<Vec<Fact>, ExtractError> {
    let path = RelPath::new(name).expect("a valid path");
    let file = FileInput::text(&path, PathClass::Prod, raw);
    let mut sink = FactSink::new(&file);
    fx_config::StrongswanConf.extract(&mut sink, limits)?;
    let out = sink.finish()?;
    checked(name, Ok(out))
}

#[test]
fn strongswan_latin1_quoting_unknown_keywords_and_budgets() {
    // 1. Check #1: Latin-1 bytes in comments, unrelated values, and proposal tokens never abort the file.
    let swan_latin1 = b"# Andr\xe9's tunnel\nconnections {\n  rw {\n    local {\n      id = jos\xe9\n    }\n    proposals = aes256gcm16-prfsha384-mlkem768\n  }\n}\n";
    let sf = strongswan("swanctl.conf", swan_latin1, &LIMITS).expect("swanctl latin1");
    assert!(sf.iter().any(|f| algo_of(f) == Some("ml-kem-768")));
    assert!(sf.iter().any(|f| algo_of(f) == Some("aes-256")));

    let ipsec_latin1 = b"# Andr\xe9's tunnel\nconn rw\n\tleftid=jos\xe9\n\tike=aes256-sha256-mlkem1024!\n";
    let ipf = strongswan("ipsec.conf", ipsec_latin1, &LIMITS).expect("ipsec latin1");
    assert!(ipf.iter().any(|f| algo_of(f) == Some("ml-kem-1024")));

    let bad_tok = b"connections {\n  rw {\n    proposals = aes256-bad\xe9-x25519\n  }\n}\n";
    let btf = strongswan("swanctl.conf", bad_tok, &LIMITS).expect("latin1 inside proposal");
    assert!(btf.iter().any(|f| algo_of(f) == Some("aes-256")));
    assert!(btf.iter().any(|f| algo_of(f) == Some("x25519")));
    assert!(
        btf.iter()
            .any(|f| unresolved_of(f) == Some(fx_core::UnresolvedReason::UnsupportedSyntax))
    );

    // 2. Check #2: quoting forms matching Flex/Bison (`settings_lexer.l`, `src/starter/parser/lexer.l`).
    // Multi-part space-joined values, line continuations, `#` inside quotes, single quotes as literal.
    let multi = b"connections {\n  q {\n    proposals = \"aes256gcm16-\\\nprfsha384\" \"-x25519\"\n    children {\n      c {\n        esp_proposals = 'aes256'-mlkem768\n      }\n    }\n  }\n}\n";
    let mf = strongswan("swanctl.conf", multi, &LIMITS).expect("swanctl quoting");
    assert!(mf.iter().any(|f| algo_of(f) == Some("aes-256")));
    assert!(mf.iter().any(|f| algo_of(f) == Some("x25519")));
    // Single quote is NOT a quote delimiter in strongSwan (`'aes256'` is an unknown transform, never silently stripped).
    assert!(
        mf.iter()
            .any(|f| unresolved_of(f) == Some(fx_core::UnresolvedReason::UnsupportedSyntax))
    );
    assert!(mf.iter().any(|f| algo_of(f) == Some("ml-kem-768")));

    // `swanctl.conf` rejects quoted keys (`settings_lexer.l:97-100`).
    assert!(matches!(
        strongswan("swanctl.conf", b"\"proposals\" = aes256-sha256-x25519\n", &LIMITS),
        Err(ExtractError::Malformed { at: 0 })
    ));
    // `ipsec.conf` accepts quoted keys (`parser.y:159`, `lexer.l:81-84`).
    let qkey = strongswan(
        "ipsec.conf",
        b"conn a\n\t\"ike\"=\"aes256-sha256-mlkem768!\"\n",
        &LIMITS,
    )
    .expect("ipsec quoted keyword");
    assert!(qkey.iter().any(|f| algo_of(f) == Some("ml-kem-768")));
    // Unclosed quotes and trailing backslashes in quotes return Malformed at the opening quote.
    assert_eq!(
        strongswan("swanctl.conf", b"proposals = \"aes256\n", &LIMITS),
        Err(ExtractError::Malformed { at: 12 })
    );
    assert_eq!(
        strongswan("ipsec.conf", b"conn a\n\tike=\"aes256\\", &LIMITS),
        Err(ExtractError::Malformed { at: 12 })
    );
    // Quoted and escaped `include` targets emit ConfigIndirection.
    let inc_s = strongswan(
        "swanctl.conf",
        b"include \"conf.d/*.conf\"\ninclude a\\ b.conf\n",
        &LIMITS,
    )
    .expect("swanctl includes");
    assert_eq!(inc_s.len(), 2);
    assert!(
        inc_s
            .iter()
            .all(|f| unresolved_of(f) == Some(fx_core::UnresolvedReason::ConfigIndirection))
    );
    let inc_i = strongswan("ipsec.conf", b"include \"ipsec.d/*.conf\"\n", &LIMITS).expect("ipsec include");
    assert_eq!(inc_i.len(), 1);
    assert_eq!(
        unresolved_of(&inc_i[0]),
        Some(fx_core::UnresolvedReason::ConfigIndirection)
    );
    // `include = foo` is a setting (unknown keyword -> unsupported-syntax), NOT an include (`settings_lexer.l:92`).
    let inc_eq = strongswan("swanctl.conf", b"include = foo\n", &LIMITS).expect("include setting");
    assert_eq!(inc_eq.len(), 1);
    assert_eq!(
        unresolved_of(&inc_eq[0]),
        Some(fx_core::UnresolvedReason::UnsupportedSyntax)
    );

    // 3. Check #3: unknown keywords are listed, never silently ignored.
    let unk_s = strongswan(
        "swanctl.conf",
        b"connections {\n  a {\n    vendor_pq_mode = hybrid\n    mobike = yes\n  }\n}\n",
        &LIMITS,
    )
    .expect("unknown swanctl key");
    assert_eq!(unk_s.len(), 1);
    assert_eq!(
        unresolved_of(&unk_s[0]),
        Some(fx_core::UnresolvedReason::UnsupportedSyntax)
    );
    let unk_i = strongswan(
        "ipsec.conf",
        b"conn a\n\tvendor_kex=mlkem768\n\tmobike=yes\n\tno_equals_line\n",
        &LIMITS,
    )
    .expect("unknown ipsec key");
    assert_eq!(unk_i.len(), 2);
    assert!(
        unk_i
            .iter()
            .all(|f| unresolved_of(f) == Some(fx_core::UnresolvedReason::UnsupportedSyntax))
    );

    // 4. UTF-8 BOM (top-level include and section), deduplication within one proposal, empty proposals, strict `!` vs non-strict `default`.
    let bom_inc = b"\xef\xbb\xbfinclude conf.d/*.conf\n";
    let bif = strongswan("swanctl.conf", bom_inc, &LIMITS).expect("BOM include");
    assert_eq!(bif.len(), 1);
    assert_eq!(
        unresolved_of(&bif[0]),
        Some(fx_core::UnresolvedReason::ConfigIndirection)
    );
    let bom = b"\xef\xbb\xbfconnections { a { proposals = aes256-aes256-sha256-x25519 } }\n";
    let bf = strongswan("swanctl.conf", bom, &LIMITS).expect("BOM");
    assert_eq!(bf.iter().filter(|f| algo_of(f) == Some("aes-256")).count(), 1);

    let empty_prop = strongswan("swanctl.conf", b"connections { a { proposals = } }\n", &LIMITS).expect("empty");
    assert_eq!(empty_prop.len(), 1);
    assert_eq!(
        unresolved_of(&empty_prop[0]),
        Some(fx_core::UnresolvedReason::UnsupportedSyntax)
    );

    let strict = strongswan("ipsec.conf", b"conn a\n\tike=aes256-sha256-x25519!\n", &LIMITS).expect("strict");
    assert!(strict.iter().all(|f| unresolved_of(f).is_none()));
    let non_strict = strongswan("ipsec.conf", b"conn a\n\tike=aes256-sha256-x25519\n", &LIMITS).expect("non-strict");
    assert!(
        non_strict
            .iter()
            .any(|f| unresolved_of(f) == Some(fx_core::UnresolvedReason::ConfigIndirection))
    );

    // 5. Budgets: max_bytes, max_depth, max_nodes.
    assert_eq!(
        strongswan("swanctl.conf", bom, &Limits { max_bytes: 8, ..LIMITS }),
        Err(ExtractError::LimitExceeded(LimitKind::Bytes))
    );
    let deep = format!("{}a = 1{}", "s { ".repeat(10), " }".repeat(10));
    assert_eq!(
        strongswan("swanctl.conf", deep.as_bytes(), &Limits { max_depth: 5, ..LIMITS }),
        Err(ExtractError::LimitExceeded(LimitKind::Depth))
    );
    let long_list =
        b"connections { a { proposals = aes128-sha256-modp2048, aes192-sha384-modp3072, aes256-sha512-modp4096 } }\n";
    assert_eq!(
        strongswan("swanctl.conf", long_list, &Limits { max_nodes: 5, ..LIMITS }),
        Err(ExtractError::LimitExceeded(LimitKind::Nodes))
    );

    // 6. Binary refusal & single-extractor exclusivity.
    let bin_path = RelPath::new("swanctl.conf").expect("path");
    assert!(!fx_config::StrongswanConf.accepts(&FileInput::binary(
        &bin_path,
        PathClass::Prod,
        b"\x00proposals = aes256\n"
    )));
    for rel in [
        "etc/swanctl/swanctl.conf",
        "etc/swanctl/conf.d/base.conf",
        "etc/ipsec.conf",
    ] {
        let p = RelPath::new(rel).expect("path");
        let fi = FileInput::text(&p, PathClass::Prod, b"proposals = aes256\n");
        let acceptors: Vec<_> = fx_config::EXTRACTORS
            .iter()
            .filter(|x| x.accepts(&fi))
            .map(|x| x.id())
            .collect();
        assert_eq!(acceptors.len(), 1, "{rel}: {acceptors:?}");
        assert_eq!(acceptors[0].as_str(), "config-strongswan");
    }
}

#[test]
fn strongswan_review107_second_equals_auth_constraints_and_ipsec_default() {
    // 1. Unquoted second `=` in `ipsec.conf` is a syntax error (`parser.y:192-207`,
    //    `lexer.l:81-89`): never emit partial proven facts or trailing `default`.
    let bad_eq = b"conn bad\n\tike=aes128=sha1-modp1024!\n";
    let f = strongswan("ipsec.conf", bad_eq, &LIMITS).expect("ipsec second equals");
    assert_eq!(f.len(), 1, "expected single unsupported-syntax fact, got: {f:?}");
    assert_eq!(unresolved_of(&f[0]), Some(fx_core::UnresolvedReason::UnsupportedSyntax));
    assert!(f.iter().all(|fact| algo_of(fact).is_none()));

    // Non-algorithm keyword with an unquoted second `=` is also listed `unsupported-syntax`.
    let bad_non_algo_eq = b"conn bad\n\tleftid=CN=x\n";
    let f2 = strongswan("ipsec.conf", bad_non_algo_eq, &LIMITS).expect("ipsec non-algo second equals");
    assert_eq!(f2.len(), 1, "expected unsupported-syntax for leftid=CN=x, got: {f2:?}");
    assert_eq!(
        unresolved_of(&f2[0]),
        Some(fx_core::UnresolvedReason::UnsupportedSyntax)
    );

    // Quoted `=` inside a double-quoted value IS valid (`lexer.l:81-84`, `127-157`).
    let quoted_eq = b"conn ok\n\tleftid=\"CN=moon\"\n\tike=aes256-sha256-x25519!\n";
    let fq = strongswan("ipsec.conf", quoted_eq, &LIMITS).expect("ipsec quoted equals");
    assert!(fq.iter().all(|fact| unresolved_of(fact).is_none()));
    assert!(fq.iter().any(|fact| algo_of(fact) == Some("x25519")));

    // 2. Signature constraints on `auth` / `leftauth*` / `rightauth*` / `authby`
    //    are listed `unsupported-syntax`, never ignored in silence.
    let swan_auth = b"connections {\n  a {\n    local {\n      auth = rsa-2048-sha1\n    }\n    remote {\n      auth = rsa/pss-sha512\n    }\n    remote2 {\n      auth = pubkey-sha384-sha256\n    }\n    remote3 {\n      auth = eap-tls:ecdsa-384-sha384\n    }\n    remote4 {\n      auth = pubkey\n    }\n    remote5 {\n      auth = psk\n    }\n    remote6 {\n      auth = eap-tls\n    }\n    remote7 {\n      auth = xauth-radius\n    }\n  }\n}\n";
    let saf = strongswan("swanctl.conf", swan_auth, &LIMITS).expect("swanctl auth constraints");
    assert_eq!(saf.len(), 4, "expected 4 constrained auth facts, got: {saf:?}");
    assert!(
        saf.iter()
            .all(|fact| unresolved_of(fact) == Some(fx_core::UnresolvedReason::UnsupportedSyntax))
    );

    let ipsec_auth = b"conn a\n\tleftauth=rsa-sha1\n\trightauth=pubkey-sha256\n\tleftauth2=eap-tls:rsa-2048-sha256\n\trightauth2=xauth\n\tauthby=rsasig-sha256\nconn plain\n\tleftauth=pubkey\n\trightauth=any\n\tleftauth2=eap-mschapv2\n\trightauth2=psk\n\tauthby=rsasig\nconn plain2\n\tauthby=secret\n\tleftauth=never\n";
    let iaf = strongswan("ipsec.conf", ipsec_auth, &LIMITS).expect("ipsec auth constraints");
    assert_eq!(
        iaf.len(),
        4,
        "expected 4 constrained ipsec auth/authby facts, got: {iaf:?}"
    );
    assert!(
        iaf.iter()
            .all(|fact| unresolved_of(fact) == Some(fx_core::UnresolvedReason::UnsupportedSyntax))
    );

    // 3. `ipsec.conf` has no `default` proposal keyword (`stroke_config.c:140-193`);
    //    `ike=default!` is `unsupported-syntax`, while `swanctl.conf` `proposals = default`
    //    stays `config-indirection` (`vici_config.c:599`).
    let ipsec_def = strongswan("ipsec.conf", b"conn a\n\tike=default!\n", &LIMITS).expect("ipsec default");
    assert_eq!(ipsec_def.len(), 1);
    assert_eq!(
        unresolved_of(&ipsec_def[0]),
        Some(fx_core::UnresolvedReason::UnsupportedSyntax)
    );
    let swan_def =
        strongswan("swanctl.conf", b"connections { a { proposals = default } }\n", &LIMITS).expect("swanctl default");
    assert_eq!(swan_def.len(), 1);
    assert_eq!(
        unresolved_of(&swan_def[0]),
        Some(fx_core::UnresolvedReason::ConfigIndirection)
    );
}

// ---------- OpenSSH (B-02c) ----------

fn ssh(raw: &[u8], limits: &Limits) -> Result<Vec<Fact>, ExtractError> {
    let path = RelPath::new("sshd_config").expect("a valid path");
    let file = FileInput::text(&path, PathClass::Prod, raw);
    let mut sink = FactSink::new(&file);
    let out = fx_config::SshConf
        .extract(&mut sink, limits)
        .and_then(|()| sink.finish().map_err(ExtractError::from));
    checked("sshd_config", out)
}

#[test]
fn ssh_budgets_bom_quotes_dedup_and_list_edits() {
    // BOM on line 1 does not break line numbering, and facts carry UsageContext::Ssh.
    let bom = b"\xef\xbb\xbfCiphers aes256-gcm@openssh.com\n";
    let bf = ssh(bom, &LIMITS).expect("BOM parses");
    assert_eq!(bf.len(), 1);
    assert_eq!(bf[0].span.lines.map(|l| l.start.line), Some(1));
    assert_eq!(bf[0].context.value, Some(fx_core::UsageContext::Ssh));
    assert_eq!(algo_of(&bf[0]), Some("aes-256"));
    // Mode parameter is populated for ciphers with a mode.
    if let fx_core::Payload::CryptoUse(c) = &bf[0].payload {
        let mode = c
            .params
            .iter()
            .find(|(k, _)| k.as_str() == "mode")
            .and_then(|(_, v)| match &v.value {
                Some(fx_core::ParamValue::Text(t)) => Some(t.as_str()),
                _ => None,
            });
        assert_eq!(mode, Some("gcm"));
    }

    // Byte budget.
    assert_eq!(
        ssh(bom, &Limits { max_bytes: 8, ..LIMITS }),
        Err(ExtractError::LimitExceeded(LimitKind::Bytes))
    );

    // Node budget stops on long comma-separated algorithm lists and on many lines.
    let long_list = b"Ciphers aes128-ctr,aes192-ctr,aes256-ctr,3des-cbc,none\n";
    assert_eq!(
        ssh(long_list, &Limits { max_nodes: 3, ..LIMITS }),
        Err(ExtractError::LimitExceeded(LimitKind::Nodes))
    );
    let many_includes = b"Include a.conf b.conf c.conf d.conf\n";
    assert_eq!(
        ssh(many_includes, &Limits { max_nodes: 3, ..LIMITS }),
        Err(ExtractError::LimitExceeded(LimitKind::Nodes))
    );
    assert_eq!(ssh(many_includes, &LIMITS).expect("includes").len(), 4);

    // Unclosed quote and invalid UTF-8 return Malformed.
    assert_eq!(
        ssh(b"Ciphers \"aes256-ctr\n", &LIMITS),
        Err(ExtractError::Malformed { at: 8 })
    );
    assert_eq!(
        ssh(b"Ciphers 'aes256-ctr\n", &LIMITS),
        Err(ExtractError::Malformed { at: 8 })
    );
    // Non-UTF-8 byte in a cipher element is listed unsupported-syntax rather than aborting the file (#103 review).
    let non_utf8 = ssh(b"Ciphers \xff\n", &LIMITS).expect("non-UTF-8 element listed");
    assert_eq!(non_utf8.len(), 1);
    assert_eq!(
        unresolved_of(&non_utf8[0]),
        Some(fx_core::UnresolvedReason::UnsupportedSyntax)
    );

    // Case-sensitive deduplication and case-sensitive wire algorithm names.
    let dedup = ssh(b"Ciphers aes256-ctr,aes256-ctr,AES256-CTR\n", &LIMITS).expect("dedup");
    assert_eq!(dedup.len(), 2, "duplicate collapsed, uppercase unresolved");
    assert!(dedup.iter().any(|f| algo_of(f) == Some("aes-256")));
    assert!(
        dedup
            .iter()
            .any(|f| unresolved_of(f) == Some(fx_core::UnresolvedReason::UnsupportedSyntax))
    );

    // `-list` never emits removed weak algorithms as used.
    let minus = ssh(b"MACs -hmac-sha1,hmac-md5*\n", &LIMITS).expect("minus");
    assert_eq!(minus.len(), 1);
    assert_eq!(
        unresolved_of(&minus[0]),
        Some(fx_core::UnresolvedReason::ConfigIndirection)
    );
    assert!(minus.iter().all(|f| algo_of(f).is_none()));

    // Binary files named sshd_config are refused by accepts.
    let bin_path = RelPath::new("sshd_config").expect("path");
    assert!(!fx_config::SshConf.accepts(&FileInput::binary(
        &bin_path,
        PathClass::Prod,
        b"\x00Ciphers aes256-ctr\n"
    )));

    // Comment lines do not spend max_nodes.
    let mut commented = "# comment line\n".repeat(10);
    commented.push_str("Ciphers aes256-ctr\n");
    assert_eq!(
        ssh(commented.as_bytes(), &Limits { max_nodes: 2, ..LIMITS })
            .expect("comments do not spend budget")
            .len(),
        1
    );

    // Negated entries (including negated wildcards), empty prefixes, missing arguments, and bare commas are listed unsupported-syntax.
    for bad in [
        &b"KexAlgorithms !curve25519-sha256\n"[..],
        &b"KexAlgorithms !ecdh-*\n"[..],
        &b"Ciphers +\n"[..],
        &b"Ciphers -\n"[..],
        &b"Ciphers ^\n"[..],
        &b"Ciphers\n"[..],
        &b"Ciphers ,\n"[..],
        &b"FingerprintHash\n"[..],
        &b"FingerprintHash blake99\n"[..],
        &b"RequiredRSASize\n"[..],
        &b"Cipher 3des\n"[..],
    ] {
        let f = ssh(bad, &LIMITS).expect("listed, not crash");
        assert_eq!(f.len(), 1, "{:?}", std::str::from_utf8(bad));
        assert_eq!(
            unresolved_of(&f[0]),
            Some(fx_core::UnresolvedReason::UnsupportedSyntax),
            "{:?}",
            std::str::from_utf8(bad)
        );
    }

    // Drop-in path `etc/ssh/sshd_config.d/99-hardening.conf` is accepted by SshConf only.
    let dropin = RelPath::new("etc/ssh/sshd_config.d/99-hardening.conf").expect("path");
    let dropin_bytes = b"KexAlgorithms curve25519-sha256\n";
    let fi = FileInput::text(&dropin, PathClass::Prod, dropin_bytes);
    let acceptors: Vec<_> = fx_config::EXTRACTORS
        .iter()
        .filter(|x| x.accepts(&fi))
        .map(|x| x.id())
        .collect();
    assert_eq!(acceptors.len(), 1);
    assert_eq!(acceptors[0].as_str(), "config-ssh");
}

#[test]
fn ssh_review_fixes_quoted_keywords_latin1_and_unknown_keywords() {
    // 1. Quoted keywords (`misc.c:511-521`, `strdelim_internal`): leading and mid-keyword quotes.
    let q1 = ssh(b"\"Ciphers\" 3des-cbc\n", &LIMITS).expect("quoted keyword");
    assert_eq!(q1.len(), 1);
    assert_eq!(algo_of(&q1[0]), Some("3des"));

    let q2 = ssh(b"Ci\"phers\" 3des-cbc\n", &LIMITS).expect("mid-quoted keyword");
    assert_eq!(q2.len(), 1);
    assert_eq!(algo_of(&q2[0]), Some("3des"));

    // After a closing quote, `strdelim_internal` skips whitespace only, not `=` (`ssh -G` rejects `"Ciphers"=3des-cbc`).
    let q3 = ssh(b"\"Ciphers\"=3des-cbc\n", &LIMITS).expect("quoted keyword with equals");
    assert_eq!(q3.len(), 1);
    assert_eq!(
        unresolved_of(&q3[0]),
        Some(fx_core::UnresolvedReason::UnsupportedSyntax)
    );

    // Unreadable keywords (empty quotes, unclosed quote, leading `=`) are listed, never silent.
    for bad_kw in [
        &b"\"\" 3des-cbc\n"[..],
        &b"\"Ciphers 3des-cbc\n"[..],
        &b"=3des-cbc\n"[..],
    ] {
        let f = ssh(bad_kw, &LIMITS).expect("listed unreadable keyword");
        assert_eq!(f.len(), 1, "{:?}", std::str::from_utf8(bad_kw));
        assert_eq!(
            unresolved_of(&f[0]),
            Some(fx_core::UnresolvedReason::UnsupportedSyntax),
            "{:?}",
            std::str::from_utf8(bad_kw)
        );
    }

    // 2. Latin-1 bytes in comments or non-algorithm directives must not drop valid directives.
    let latin1 = b"# Andr\xe9's host\nCiphers 3des-cbc\nUser jos\xe9\n";
    let l1 = ssh(latin1, &LIMITS).expect("latin1 in comments and User");
    assert_eq!(l1.len(), 1);
    assert_eq!(algo_of(&l1[0]), Some("3des"));

    let latin1_in_val = ssh(b"Ciphers aes128-ctr,bad\xe9\n", &LIMITS).expect("latin1 in list element");
    assert_eq!(latin1_in_val.len(), 2);
    assert!(latin1_in_val.iter().any(|f| algo_of(f) == Some("aes-128")));
    assert!(
        latin1_in_val
            .iter()
            .any(|f| unresolved_of(f) == Some(fx_core::UnresolvedReason::UnsupportedSyntax))
    );

    // 3. Unknown / vendor-patched keywords (e.g. Debian `gssapi.patch` `GSSAPIKexAlgorithms`) are listed, never silent.
    let gss = ssh(
        b"GSSAPIKexAlgorithms gss-group1-sha1-,gss-group14-sha1-\nPort 22\n",
        &LIMITS,
    )
    .expect("unknown keyword listed");
    assert_eq!(gss.len(), 1);
    assert_eq!(
        unresolved_of(&gss[0]),
        Some(fx_core::UnresolvedReason::UnsupportedSyntax)
    );
    let fx_core::Payload::CryptoUse(ref cu) = gss[0].payload else {
        panic!("expected crypto-use");
    };
    assert_eq!(cu.symbol.as_ref().map(|s| s.as_str()), Some("GSSAPIKexAlgorithms"));

    // 4. Extra words after the first argument on a crypto directive are listed, never silently dropped.
    let extra = ssh(b"Ciphers aes128-ctr, 3des-cbc\n", &LIMITS).expect("extra word listed");
    assert_eq!(extra.len(), 2);
    assert!(extra.iter().any(|f| algo_of(f) == Some("aes-128")));
    assert!(
        extra
            .iter()
            .any(|f| unresolved_of(f) == Some(fx_core::UnresolvedReason::UnsupportedSyntax))
    );
}

proptest! {
    #[test]
    fn strongswan_swanctl_arbitrary_bytes_never_panic(raw in proptest::collection::vec(any::<u8>(), 0..512)) {
        let first = strongswan("swanctl.conf", &raw, &LIMITS);
        prop_assert_eq!(strongswan("swanctl.conf", &raw, &LIMITS), first);
    }

    #[test]
    fn strongswan_ipsec_arbitrary_bytes_never_panic(raw in proptest::collection::vec(any::<u8>(), 0..512)) {
        let first = strongswan("ipsec.conf", &raw, &LIMITS);
        prop_assert_eq!(strongswan("ipsec.conf", &raw, &LIMITS), first);
    }

    #[test]
    fn strongswan_structural_noise_never_panics(raw in "[\\{\\}=:,#\"'\\\\!@ \\t\\n\\r.a-zA-Z0-9_-]{0,200}") {
        let f1 = strongswan("swanctl.conf", raw.as_bytes(), &LIMITS);
        prop_assert_eq!(strongswan("swanctl.conf", raw.as_bytes(), &LIMITS), f1);
        let f2 = strongswan("ipsec.conf", raw.as_bytes(), &LIMITS);
        prop_assert_eq!(strongswan("ipsec.conf", raw.as_bytes(), &LIMITS), f2);
    }

    #[test]
    fn ssh_arbitrary_bytes_never_panic(raw in proptest::collection::vec(any::<u8>(), 0..512)) {
        let first = ssh(&raw, &LIMITS);
        prop_assert_eq!(ssh(&raw, &LIMITS), first);
    }

    #[test]
    fn ssh_structural_noise_never_panics(raw in "[=,+#^!*?\"'\\\\ \\t\\n\\r-a-zA-Z0-9_@.-]{0,200}") {
        let first = ssh(raw.as_bytes(), &LIMITS);
        prop_assert_eq!(ssh(raw.as_bytes(), &LIMITS), first);
    }

    #[test]
    fn java_security_arbitrary_bytes_never_panic(raw in proptest::collection::vec(any::<u8>(), 0..512)) {
        let first = java_security("java.security", &raw, &LIMITS);
        prop_assert_eq!(java_security("java.security", &raw, &LIMITS), first);
    }

    #[test]
    fn java_security_structural_noise_never_panics(raw in "[=:,#!\"'\\\\ \\t\\x0c\\n\\r.a-zA-Z0-9_-]{0,200}") {
        let first = java_security("java.security", raw.as_bytes(), &LIMITS);
        prop_assert_eq!(java_security("java.security", raw.as_bytes(), &LIMITS), first);
    }

    #[test]
    fn spring_ssl_properties_arbitrary_bytes_never_panic(raw in proptest::collection::vec(any::<u8>(), 0..512)) {
        let first = spring_ssl("application.properties", &raw, &LIMITS);
        prop_assert_eq!(spring_ssl("application.properties", &raw, &LIMITS), first);
    }

    #[test]
    fn spring_ssl_yaml_arbitrary_bytes_never_panic(raw in proptest::collection::vec(any::<u8>(), 0..512)) {
        let first = spring_ssl("application.yml", &raw, &LIMITS);
        prop_assert_eq!(spring_ssl("application.yml", &raw, &LIMITS), first);
    }

    #[test]
    fn kubernetes_yaml_arbitrary_bytes_never_panic(raw in proptest::collection::vec(any::<u8>(), 0..512)) {
        let first = kubernetes("manifest.yaml", &raw, &LIMITS);
        prop_assert_eq!(kubernetes("manifest.yaml", &raw, &LIMITS), first);
    }
}

fn kubernetes(rel: &str, raw: &[u8], limits: &Limits) -> Result<Vec<Fact>, ExtractError> {
    let path = RelPath::new(rel).expect("a valid path");
    let file = FileInput::text(&path, PathClass::Prod, raw);
    let mut sink = FactSink::new(&file);
    let out = fx_config::KubernetesTlsConf
        .extract(&mut sink, limits)
        .and_then(|()| sink.finish().map_err(ExtractError::from));
    checked(rel, out)
}

#[test]
fn kubernetes_hostile_yaml_budgets_and_helm_listing() {
    for bad in [
        &b"apiVersion: v1\nkind: ConfigMap\ndata: &a\n  ssl-protocols: TLSv1.2\n"[..],
        &b"apiVersion: v1\nkind: ConfigMap\ndata: *a\n"[..],
        &b"apiVersion: v1\nkind: ConfigMap\ndata:\n  ssl-protocols: !!str TLSv1.2\n"[..],
        &b"apiVersion: v1\nkind: ConfigMap\ndata:\n  ssl-protocols: TLSv1.2\n  ssl-protocols: TLSv1.3\n"[..],
    ] {
        assert!(
            matches!(kubernetes("cm.yaml", bad, &LIMITS), Err(ExtractError::Malformed { .. })),
            "hostile K8s YAML must be rejected"
        );
    }
    let deep = format!("{}{}", "[".repeat(100), "]".repeat(100));
    assert_eq!(
        kubernetes("deep.yaml", deep.as_bytes(), &LIMITS),
        Err(ExtractError::LimitExceeded(LimitKind::Depth))
    );
    let raw = b"apiVersion: v1\nkind: ConfigMap\ndata:\n  ssl-ecdh-curve: \"X25519:secp256r1:secp384r1\"\n";
    assert_eq!(
        kubernetes(
            "cm.yaml",
            raw,
            &Limits {
                max_bytes: 10,
                ..LIMITS
            }
        ),
        Err(ExtractError::LimitExceeded(LimitKind::Bytes))
    );
    assert_eq!(
        kubernetes("cm.yaml", raw, &Limits { max_nodes: 5, ..LIMITS }),
        Err(ExtractError::LimitExceeded(LimitKind::Nodes))
    );
    // Helm template with invalid YAML syntax is listed, never fails as malformed.
    let helm = b"{{- if .Values.enabled }}\napiVersion: v1\nkind: ConfigMap\ndata:\n  ssl-protocols: {{ .Values.p }}\n{{- end }}\n";
    let hf = kubernetes("templates/cm.yaml", helm, &LIMITS).expect("helm listed");
    assert_eq!(hf.len(), 1);
}

fn spring_ssl(rel: &str, raw: &[u8], limits: &Limits) -> Result<Vec<Fact>, ExtractError> {
    let path = RelPath::new(rel).expect("a valid path");
    let file = FileInput::text(&path, PathClass::Prod, raw);
    let mut sink = FactSink::new(&file);
    let out = fx_config::SpringBootSslConf
        .extract(&mut sink, limits)
        .and_then(|()| sink.finish().map_err(ExtractError::from));
    checked(rel, out)
}

#[test]
fn spring_ssl_hostile_yaml_anchors_depth_budgets_and_latin1() {
    // Hostile YAML: anchors, aliases, tags, duplicate keys refused as Malformed.
    for bad in [
        &b"server:\n  ssl: &a\n    protocol: TLSv1.3\n"[..],
        &b"server:\n  ssl: *a\n"[..],
        &b"server:\n  ssl:\n    enabled-protocols:\n      - *a\n"[..],
        &b"server:\n  ssl:\n    protocol: !!str TLSv1.3\n"[..],
        &b"server:\n  ssl:\n    protocol: TLSv1.2\n    protocol: TLSv1.3\n"[..],
    ] {
        assert!(
            matches!(
                spring_ssl("application.yml", bad, &LIMITS),
                Err(ExtractError::Malformed { .. })
            ),
            "hostile YAML must be rejected: {:?}",
            std::str::from_utf8(bad)
        );
    }

    // Deep YAML nesting hits LimitKind::Depth without stack overflow.
    let deep = format!("{}{}", "[".repeat(100), "]".repeat(100));
    assert_eq!(
        spring_ssl("application.yml", deep.as_bytes(), &LIMITS),
        Err(ExtractError::LimitExceeded(LimitKind::Depth))
    );

    // Byte & node budgets on properties and YAML.
    let raw = b"server.ssl.enabled-protocols=TLSv1.2,TLSv1.3\n";
    assert_eq!(
        spring_ssl(
            "application.properties",
            raw,
            &Limits {
                max_bytes: 10,
                ..LIMITS
            }
        ),
        Err(ExtractError::LimitExceeded(LimitKind::Bytes))
    );
    assert_eq!(
        spring_ssl("application.properties", raw, &Limits { max_nodes: 1, ..LIMITS }),
        Err(ExtractError::LimitExceeded(LimitKind::Nodes))
    );

    // Latin-1 byte in .properties comment does not drop SSL directives.
    let latin1 = b"# caf\xe9\nserver.ssl.protocol=TLSv1.2\n";
    let facts = spring_ssl("application.properties", latin1, &LIMITS).expect("latin1 parses");
    assert_eq!(facts.len(), 1);

    // Multi-document `#---` keeps indexed profile arrays separate across documents.
    let multi = b"server.ssl.enabled-protocols[0]=TLSv1.1\n#---\nserver.ssl.enabled-protocols[0]=TLSv1.3\n";
    let mfacts = spring_ssl("application.properties", multi, &LIMITS).expect("multi-doc parses");
    assert_eq!(mfacts.len(), 2, "each #--- document keeps its own indexed array");
}

fn java_security(rel: &str, raw: &[u8], limits: &Limits) -> Result<Vec<Fact>, ExtractError> {
    let path = RelPath::new(rel).expect("a valid path");
    let file = FileInput::text(&path, PathClass::Prod, raw);
    let mut sink = FactSink::new(&file);
    let out = fx_config::JavaSecurityConf
        .extract(&mut sink, limits)
        .and_then(|()| sink.finish().map_err(ExtractError::from));
    checked(rel, out)
}

#[test]
fn java_security_budgets_latin1_escapes_and_disabled_invariants() {
    let raw = b"jdk.tls.namedGroups=\"X25519, secp256r1, secp384r1\"\n";
    assert_eq!(
        java_security(
            "java.security",
            raw,
            &Limits {
                max_bytes: 10,
                ..LIMITS
            }
        ),
        Err(ExtractError::LimitExceeded(LimitKind::Bytes))
    );
    assert_eq!(
        java_security("java.security", raw, &Limits { max_nodes: 2, ..LIMITS }),
        Err(ExtractError::LimitExceeded(LimitKind::Nodes))
    );
    assert_eq!(
        java_security("java.security", raw, &Limits { max_nodes: 3, ..LIMITS })
            .expect("exact node budget")
            .len(),
        3
    );

    // Malformed \u escape fails at its backslash byte.
    assert_eq!(
        java_security("java.security", b"keystore.type=\\u12ZZ\n", &LIMITS),
        Err(ExtractError::Malformed { at: 14 })
    );

    // Latin-1 byte in comment and value does not drop valid entries.
    let latin1 = b"# caf\xe9\njdk.tls.namedGroups=X25519\nvendor.note=jos\xe9\n";
    let facts = java_security("java.security", latin1, &LIMITS).expect("latin1 parses");
    assert_eq!(facts.len(), 2);

    // BOM is stripped without breaking key dispatch.
    let bom = b"\xEF\xBB\xBFjdk.tls.namedGroups=X25519MLKEM768\n";
    let bom_facts = java_security("java.security", bom, &LIMITS).expect("bom parses");
    assert_eq!(bom_facts.len(), 1);

    // Huge continuation line and many entries stay linear.
    let mut long_list = String::from("jdk.tls.namedGroups=");
    for i in 0..4_000 {
        if i > 0 {
            long_list.push(',');
        }
        long_list.push_str(&format!("g{i}"));
    }
    long_list.push('\n');
    let big = java_security(
        "java.security",
        long_list.as_bytes(),
        &Limits {
            max_nodes: 10_000,
            ..LIMITS
        },
    )
    .expect("4000 groups parse in linear time");
    assert_eq!(big.len(), 4_000);
}
