//! Runs every probe in `probes/{java,python,go}/` (HARNESS §2).
//!
//! A probe is a folder holding one source file and `expect.toml`, which
//! lists the facts it must give, no more and no fewer, every field stated.
//! A folder under `pos/` must give at least one fact; one under `neg/` none.

use fx_core::{
    Confidence, ExtractError, Extractor, Fact, FactSink, FileInput, Limits, ParamValue, PathClass, Payload, RelPath,
    Via,
};
use fx_lang_tree::{GoSource, JavaSource, PythonSource};
use serde::Deserialize;
use std::path::{Path, PathBuf};

const LIMITS: Limits = Limits {
    max_bytes: 4 << 20,
    max_depth: 64,
    max_nodes: 1_000_000,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Expect {
    #[serde(default = "yes")]
    accepts: bool,
    /// It has a syntax error, and is listed so.
    #[serde(default)]
    malformed: bool,
    facts: Vec<Want>,
}

fn yes() -> bool {
    true
}

/// One fact, every field stated (absent means absent).
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
struct Want {
    line: u64,
    symbol: String,
    confidence: String,
    #[serde(default)]
    algorithm: Option<String>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    hash: Option<String>,
    #[serde(default)]
    key_bits: Option<u64>,
    #[serde(default)]
    curve: Option<String>,
    #[serde(default)]
    padding: Option<String>,
    /// Parameters taken from a library default, by name, sorted.
    #[serde(default)]
    assumed: Vec<String>,
    /// Parameters the bytes do not fix, by name, sorted.
    #[serde(default)]
    unknown: Vec<String>,
    #[serde(default)]
    provider: String,
    /// Of a `protocol-setting` fact.
    #[serde(default)]
    setting: Option<String>,
    #[serde(default)]
    versions: Vec<String>,
    #[serde(default)]
    items: Vec<String>,
    /// Of a `crypto-use` fact; a setting is always of TLS here.
    #[serde(default)]
    context: Option<String>,
}

fn run(reader: &dyn Extractor, rel: &str, raw: &[u8], limits: &Limits) -> Option<(Vec<Fact>, Option<ExtractError>)> {
    let path = RelPath::new(rel).expect("a valid probe path");
    let file = FileInput::text(&path, PathClass::Prod, raw);
    if !reader.accepts(&file) {
        return None;
    }
    let mut sink = FactSink::new(&file);
    let stopped = reader.extract(&mut sink, limits).err();
    Some((sink.finish().expect("valid facts"), stopped))
}

fn want(f: &Fact) -> Want {
    let (confidence, reason) = match f.confidence {
        Confidence::Proven => ("proven", None),
        Confidence::Inferred => ("inferred", None),
        Confidence::Candidate => ("candidate", None),
        Confidence::Unresolved { reason } => ("unresolved", Some(reason.as_str().to_owned())),
        Confidence::Observed => ("observed", None),
    };
    let base = Want {
        line: f.span.lines.map_or(0, |l| l.start.line),
        confidence: confidence.to_owned(),
        reason,
        ..Want::default()
    };
    let c = match &f.payload {
        Payload::CryptoUse(c) => c,
        Payload::ProtocolSetting(p) => {
            return Want {
                symbol: p.symbol.as_str().to_owned(),
                setting: Some(p.setting.as_str().to_owned()),
                versions: p.versions.iter().map(|v| v.as_str().to_owned()).collect(),
                items: p.items.iter().map(|i| i.as_str().to_owned()).collect(),
                ..base
            };
        }
        Payload::Dependency(_) | Payload::Certificate(_) => panic!("not a fact of this crate"),
    };
    let get = |key: &str| c.params.iter().find(|(k, _)| k.as_str() == key).map(|(_, v)| v);
    let text = |key: &str| match get(key).and_then(|v| v.value.clone()) {
        Some(ParamValue::Text(t)) => Some(t.as_str().to_owned()),
        Some(ParamValue::Int(_)) | None => None,
    };
    let int = |key: &str| match get(key).and_then(|v| v.value.clone()) {
        Some(ParamValue::Int(n)) => Some(n),
        Some(ParamValue::Text(_)) | None => None,
    };
    let names = |keep: &dyn Fn(&fx_core::Resolved<ParamValue>) -> bool| {
        let mut names: Vec<String> = c
            .params
            .iter()
            .filter(|(_, v)| keep(v))
            .map(|(k, _)| k.as_str().to_owned())
            .collect();
        names.sort();
        names
    };
    Want {
        symbol: c.symbol.as_ref().map(|s| s.as_str().to_owned()).unwrap_or_default(),
        algorithm: c.algorithm.value.as_ref().map(|a| a.as_str().to_owned()),
        role: c.role.value.map(|r| r.as_str().to_owned()),
        name: text("name"),
        mode: text("mode"),
        hash: text("hash"),
        key_bits: int("key-bits"),
        curve: text("curve"),
        padding: text("padding"),
        assumed: names(&|v| v.via == Some(Via::LibraryDefault)),
        unknown: names(&|v| v.value.is_none()),
        provider: c
            .provider
            .value
            .as_ref()
            .map(|p| p.as_str().to_owned())
            .unwrap_or_default(),
        context: f.context.value.map(|c| c.as_str().to_owned()),
        ..base
    }
}

fn probe_dirs(language: &str) -> Vec<PathBuf> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../probes")
        .join(language);
    let mut dirs = Vec::new();
    for side in ["pos", "neg"] {
        for e in std::fs::read_dir(root.join(side)).expect("probes/<language>/<side> exists") {
            dirs.push(e.expect("an entry").path());
        }
    }
    dirs.sort();
    assert!(dirs.len() >= 15, "the probes are missing");
    dirs
}

fn source_file(dir: &Path) -> (String, Vec<u8>) {
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .expect("a probe folder")
        .map(|e| e.expect("an entry").path())
        .filter(|p| p.file_name().is_some_and(|n| n != "expect.toml"))
        .collect();
    assert_eq!(files.len(), 1, "{}: one source file", dir.display());
    let file = files.remove(0);
    let name = file
        .file_name()
        .and_then(|n| n.to_str())
        .expect("a UTF-8 name")
        .to_owned();
    (name, std::fs::read(&file).expect("read the probe"))
}

#[test]
fn every_probe_gives_exactly_its_facts() {
    let languages: [(&str, &dyn Extractor); 3] = [("java", &JavaSource), ("python", &PythonSource), ("go", &GoSource)];
    let mut wrong = Vec::new();
    for (reader, dir) in languages
        .iter()
        .flat_map(|(l, r)| probe_dirs(l).into_iter().map(move |d| (*r, d)))
    {
        let expect: Expect = toml::from_str(&std::fs::read_to_string(dir.join("expect.toml")).expect("expect.toml"))
            .unwrap_or_else(|e| panic!("{}: {e}", dir.display()));
        let (rel, raw) = source_file(&dir);
        let name = dir.display();
        let Some((facts, stopped)) = run(reader, &rel, &raw, &LIMITS) else {
            assert!(!expect.accepts, "{name}: the extractor does not accept it");
            assert!(expect.facts.is_empty(), "{name}");
            continue;
        };
        assert!(expect.accepts, "{name}: accepted, but the probe says it must not be");
        match (&stopped, expect.malformed) {
            (None, false) | (Some(ExtractError::Malformed { .. }), true) => {}
            (other, _) => panic!(
                "{name}: stopped with {other:?}, malformed expected: {}",
                expect.malformed
            ),
        }
        let got: Vec<Want> = facts.iter().map(want).collect();
        for g in got.iter().filter(|g| !expect.facts.contains(g)) {
            wrong.push(format!("{name}: not expected: {g:?}"));
        }
        for w in expect.facts.iter().filter(|w| !got.contains(w)) {
            wrong.push(format!("{name}: missing: {w:?}"));
        }
        assert!(
            got.len() == expect.facts.len() || !wrong.is_empty(),
            "{name}: a fact twice"
        );
        let positive = dir.parent().and_then(Path::file_name).is_some_and(|s| s == "pos");
        assert_eq!(positive, !got.is_empty(), "{name}: pos gives facts, neg none");
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Each budget stops the file and says which; what was read before stays.
#[test]
fn budgets_stop_the_file() {
    let java = format!(
        "import java.security.MessageDigest;\nclass A {{ void f() {{\n{}}} }}\n",
        "    MessageDigest.getInstance(\"MD5\");\n".repeat(200)
    );
    stop(&JavaSource, "A.java", java);
    stop(
        &PythonSource,
        "a.py",
        format!("import hashlib\n{}", "hashlib.md5()\n".repeat(200)),
    );
    let go = "md5.New()\n".repeat(200);
    stop(
        &GoSource,
        "a.go",
        format!("package p\nimport \"crypto/md5\"\nfunc f() {{\n{go}}}\n"),
    );
}

fn stop(reader: &dyn Extractor, name: &str, src: String) {
    let all = run(reader, name, src.as_bytes(), &LIMITS).expect("accepted");
    assert_eq!((all.0.len(), all.1), (200, None));

    let few = Limits {
        max_nodes: 600,
        ..LIMITS
    };
    let (facts, stopped) = run(reader, name, src.as_bytes(), &few).expect("accepted");
    assert!(matches!(
        stopped,
        Some(ExtractError::LimitExceeded(fx_core::LimitKind::Nodes))
    ));
    assert!(facts.len() < 200);
    // A declaration further down could change which class a call is on.
    assert!(!facts.is_empty());
    assert!(facts.iter().all(|f| match &f.payload {
        Payload::CryptoUse(c) => c.provider.confidence == Confidence::Inferred,
        Payload::Dependency(_) | Payload::Certificate(_) | Payload::ProtocolSetting(_) => false,
    }));

    let small = Limits {
        max_bytes: 100,
        ..LIMITS
    };
    let (facts, stopped) = run(reader, name, src.as_bytes(), &small).expect("accepted");
    assert!(facts.is_empty());
    assert!(matches!(
        stopped,
        Some(ExtractError::LimitExceeded(fx_core::LimitKind::Bytes))
    ));
    let big = src + &" ".repeat(usize::try_from(fx_lang_tree::MAX_BYTES).expect("fits"));
    let (_, stopped) = run(reader, name, big.as_bytes(), &LIMITS).expect("accepted");
    assert!(matches!(
        stopped,
        Some(ExtractError::LimitExceeded(fx_core::LimitKind::Bytes))
    ));
}

#[test]
fn not_utf8_is_malformed() {
    let mut src = b"import java.security.MessageDigest; class A { // ".to_vec();
    let at = src.len();
    src.extend_from_slice(b"\xff\n Object x = MessageDigest.getInstance(\"MD5\"); }");
    let (facts, stopped) = run(&JavaSource, "A.java", &src, &LIMITS).expect("accepted");
    assert!(facts.is_empty());
    assert_eq!(
        stopped,
        Some(ExtractError::Malformed {
            at: u64::try_from(at).expect("fits")
        })
    );
}

/// The gate keeps most files from the parser; it must not keep one that the
/// reader would find something in.
#[test]
fn java_is_parsed_for_each_thing_it_is_read_for() {
    for (code, parsed) in [
        ("java.security.MessageDigest.getInstance(a)", true),
        ("javax.crypto.Cipher . getInstance(a)", true),
        ("javax.net.ssl.SSLContext.getInstance(a)", true),
        ("new org.bouncycastle.crypto.digests.MD5Digest()", true),
        ("io.jsonwebtoken.SignatureAlgorithm.RS256", true),
        ("com.nimbusds.jose.JWSAlgorithm.RS256", true),
        ("com.auth0.jwt.algorithms.Algorithm.HMAC256(a)", true),
        ("new SSLParameters(a, b)", true),
        ("a.setEnabledProtocols(b)", true),
        ("a.setEnabledCipherSuites(b)", true),
        ("a.setProtocols(b)", true),
        ("a.setCipherSuites(b)", true),
        ("a.setNamedGroups(b)", true),
        ("System.setProperty(\"https.protocols\", a)", true),
        ("System.setProperty(\"https.cipherSuites\", a)", true),
        ("System.setProperty(\"jdk.tls.client.protocols\", a)", true),
        ("Calendar.getInstance()", false),
        ("new javax.crypto.spec.SecretKeySpec(a, b)", false),
        ("new javax.net.ssl.HttpsURLConnection()", false),
    ] {
        assert_eq!(
            run(&JavaSource, "A.java", code.as_bytes(), &LIMITS).is_some(),
            parsed,
            "{code}"
        );
    }
}
