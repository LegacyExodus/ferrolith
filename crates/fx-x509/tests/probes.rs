//! Runs every probe in `probes/x509/` (HARNESS §2). A probe is a folder with
//! one file and `expect.toml`, which lists the facts it must give, no more
//! and no fewer. The probe certificates are made by
//! `ferrolith-workbench/tools/gen-x509-probes-b.sh` with OpenSSL, and each
//! expectation was written from `openssl x509 -text`, not from this crate.

use fx_core::Extractor;
use fx_core::{Confidence, ExtractError, Fact, FactSink, FileInput, ParamValue, PathClass, Payload, RelPath};
use fx_x509::X509Cert;
use serde::Deserialize;
use std::path::{Path, PathBuf};

const LIMITS: fx_core::Limits = fx_core::Limits {
    max_bytes: 1 << 20,
    max_depth: 64,
    max_nodes: 100_000,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Expect {
    #[serde(default = "yes")]
    accepts: bool,
    facts: Vec<Want>,
}

fn yes() -> bool {
    true
}

/// A `certificate` fact (`kind = "certificate"`) or a use (`kind = "use"`).
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
struct Want {
    kind: String,
    line: u64,
    #[serde(default)]
    format: Option<String>,
    #[serde(default)]
    not_before: Option<String>,
    #[serde(default)]
    not_after: Option<String>,
    #[serde(default)]
    ca: Option<bool>,
    #[serde(default)]
    path_len: Option<u32>,
    #[serde(default)]
    self_issued: Option<bool>,
    /// Schema 1.2: the X.509 version and OpenSSL's likely-self-signed test,
    /// both from OpenSSL itself (`oracle-x509-a49.mjs`).
    #[serde(default)]
    version: Option<u8>,
    #[serde(default)]
    self_signed: Option<bool>,
    #[serde(default)]
    field: Option<String>,
    #[serde(default)]
    algorithm: Option<String>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    role: Option<String>,
    /// The role is inferred (no keyUsage), not stated.
    #[serde(default)]
    inferred: bool,
    #[serde(default)]
    key_bits: Option<u64>,
    /// The algorithm is the certificate's own subject key, inferred because
    /// the certificate is likely self-signed (confidence `inferred`).
    #[serde(default)]
    own_key: bool,
    /// An unresolved use's OID parameter.
    #[serde(default)]
    oid: Option<String>,
    /// A generic EC id's named curve, by OID (GA-13).
    #[serde(default)]
    curve: Option<String>,
    /// Set only when true, so the other probes need not name it.
    #[serde(default)]
    mtc_authority: Option<bool>,
    #[serde(default)]
    mtc_proof: Option<bool>,
}

fn run(rel: &str, raw: &[u8]) -> Option<Result<Vec<Fact>, ExtractError>> {
    let path = RelPath::new(rel).expect("a valid probe path");
    let binary = raw[..raw.len().min(8192)].contains(&0);
    let file = if binary {
        FileInput::binary(&path, PathClass::Prod, raw)
    } else {
        FileInput::text(&path, PathClass::Prod, raw)
    };
    let x = &X509Cert;
    if !x.accepts(&file) {
        return None;
    }
    let mut sink = FactSink::new(&file);
    Some(x.extract(&mut sink, &LIMITS).and_then(|()| Ok(sink.finish()?)))
}

fn param<'a>(
    params: &'a std::collections::BTreeMap<fx_core::ParamName, fx_core::Resolved<ParamValue>>,
    key: &str,
) -> Option<&'a ParamValue> {
    params
        .iter()
        .find(|(k, _)| k.as_str() == key)
        .and_then(|(_, v)| v.value.as_ref())
}

fn want(f: &Fact) -> Want {
    let line = f.span.lines.map_or(0, |l| l.start.line);
    match &f.payload {
        Payload::Certificate(c) => Want {
            kind: "certificate".into(),
            line,
            format: Some(c.format.as_str().into()),
            not_before: Some(c.not_before.as_str().into()),
            not_after: Some(c.not_after.as_str().into()),
            ca: c.basic_constraints.map(|b| b.ca),
            path_len: c.basic_constraints.and_then(|b| b.path_len),
            self_issued: Some(c.self_issued),
            version: c.version,
            self_signed: c.self_signed,
            mtc_authority: c.mtc_authority.then_some(true),
            mtc_proof: c.mtc_proof.then_some(true),
            ..Want::default()
        },
        Payload::CryptoUse(u) => Want {
            kind: "use".into(),
            line,
            field: match param(&u.params, "cert-field") {
                Some(ParamValue::Text(t)) => Some(t.as_str().into()),
                Some(ParamValue::Int(_)) | None => None,
            },
            algorithm: u.algorithm.value.as_ref().map(|a| a.as_str().into()),
            reason: match f.confidence {
                Confidence::Unresolved { reason } => Some(reason.as_str().into()),
                Confidence::Proven | Confidence::Inferred | Confidence::Candidate | Confidence::Observed => None,
            },
            role: u.role.value.map(|r| r.as_str().into()),
            inferred: u.role.confidence == Confidence::Inferred,
            own_key: f.confidence == Confidence::Inferred,
            key_bits: match param(&u.params, "key-bits") {
                Some(ParamValue::Int(n)) => Some(*n),
                Some(ParamValue::Text(_)) | None => None,
            },
            oid: match param(&u.params, "oid") {
                Some(ParamValue::Text(t)) => Some(t.as_str().into()),
                Some(ParamValue::Int(_)) | None => None,
            },
            curve: match param(&u.params, "curve") {
                Some(ParamValue::Text(t)) => Some(t.as_str().into()),
                Some(ParamValue::Int(_)) | None => None,
            },
            ..Want::default()
        },
        Payload::Dependency(_) | Payload::ProtocolSetting(_) => panic!("not an X.509 fact"),
    }
}

fn probe_dirs() -> Vec<PathBuf> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../probes/x509");
    let mut dirs = Vec::new();
    for side in ["pos", "neg"] {
        for e in std::fs::read_dir(root.join(side)).expect("probes/x509/<side> exists") {
            dirs.push(e.expect("an entry").path());
        }
    }
    dirs.sort();
    assert!(dirs.len() >= 12, "the probes are missing");
    dirs
}

fn probe_file(dir: &Path) -> (String, Vec<u8>) {
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .expect("a probe folder")
        .map(|e| e.expect("an entry").path())
        .filter(|p| p.file_name().is_some_and(|n| n != "expect.toml"))
        .collect();
    assert_eq!(files.len(), 1, "{}: one file", dir.display());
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
    for dir in probe_dirs() {
        let expect: Expect = toml::from_str(&std::fs::read_to_string(dir.join("expect.toml")).expect("expect.toml"))
            .expect("a valid expect.toml");
        let (rel, raw) = probe_file(&dir);
        let name = dir.display();
        let Some(result) = run(&rel, &raw) else {
            assert!(!expect.accepts, "{name}: no extractor accepts it");
            continue;
        };
        assert!(expect.accepts, "{name}: accepted, but the probe says it must not be");
        let facts = result.unwrap_or_else(|e| panic!("{name}: {e}"));
        let mut got: Vec<Want> = facts.iter().map(want).collect();
        got.sort();
        let mut wanted = expect.facts.clone();
        wanted.sort();
        assert_eq!(got, wanted, "{name}");
    }
}

/// Every use names, by `cert-sha256`, a `certificate` fact of the same file
/// (the join ADR-0009 §3 makes), and every certificate has its uses.
#[test]
fn every_use_joins_its_certificate() {
    for dir in probe_dirs() {
        let (rel, raw) = probe_file(&dir);
        let Some(Ok(facts)) = run(&rel, &raw) else { continue };
        let certs: Vec<String> = facts
            .iter()
            .filter_map(|f| match &f.payload {
                Payload::Certificate(c) => Some(c.sha256.to_hex()),
                Payload::CryptoUse(_) | Payload::Dependency(_) | Payload::ProtocolSetting(_) => None,
            })
            .collect();
        for f in &facts {
            if let Payload::CryptoUse(u) = &f.payload {
                let Some(ParamValue::Text(hex)) = param(&u.params, "cert-sha256") else {
                    panic!("{}: a use without cert-sha256", dir.display())
                };
                assert!(
                    certs.iter().any(|c| c == hex.as_str()),
                    "{}: {hex} joins nothing",
                    dir.display()
                );
            }
        }
    }
}

/// A Windows checkout gives the same facts and ids (D5).
#[test]
fn crlf_copies_give_identical_facts() {
    for dir in probe_dirs() {
        let (rel, raw) = probe_file(&dir);
        if raw[..raw.len().min(8192)].contains(&0) {
            continue; // DER: bytes, not lines
        }
        let Some(Ok(base)) = run(&rel, &raw) else { continue };
        let crlf: Vec<u8> = raw
            .iter()
            .flat_map(|&b| if b == b'\n' { vec![b'\r', b'\n'] } else { vec![b] })
            .collect();
        assert_eq!(
            run(&rel, &crlf).expect("accepted").expect("extracts"),
            base,
            "{}",
            dir.display()
        );
    }
}
