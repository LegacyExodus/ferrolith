//! Runs every probe in `probes/keys/` through `x509-key` (HARNESS §2). A
//! probe is a folder with one file and `expect.toml`, which lists the facts
//! it must give, no more and no fewer. The files are made by
//! `ferrolith-workbench/tools/gen-keys-b01b.sh` with OpenSSL 3.5.9 and
//! `ssh-keygen`, and each expectation was written from their own output
//! (`openssl pkey -text`, `req -text`, `asn1parse`, `ssh-keygen -l`), saved
//! in `ferrolith-workbench/evidence/2026-12-14-b01b/`.

use fx_core::{
    Confidence, ExtractError, Extractor, Fact, FactSink, FileInput, ParamValue, PathClass, Payload, RelPath,
};
use fx_x509::X509Key;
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
    /// The file is listed `malformed` at this byte, after its facts.
    #[serde(default)]
    malformed: Option<u64>,
    facts: Vec<Want>,
}

fn yes() -> bool {
    true
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
struct Want {
    /// 0 for a binary file.
    line: u64,
    /// `key-format`, or `pkcs10` for a request.
    format: String,
    /// `key-field` or `csr-field`.
    field: String,
    #[serde(default)]
    algorithm: Option<String>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    role: Option<String>,
    /// The role is inferred (nothing states it).
    #[serde(default)]
    inferred: bool,
    /// The algorithm is inferred: a request's signature, tied to its own key.
    #[serde(default)]
    own_key: bool,
    #[serde(default)]
    key_bits: Option<u64>,
    #[serde(default)]
    curve: Option<String>,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    hash: Option<String>,
    /// An ML-DSA or ML-KEM private key's encoding.
    #[serde(default)]
    encoding: Option<String>,
    /// The name or OID an unresolved use carries.
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    oid: Option<String>,
}

fn run(rel: &str, raw: &[u8]) -> Option<(Vec<Fact>, Option<ExtractError>)> {
    let path = RelPath::new(rel).expect("a valid probe path");
    let binary = raw[..raw.len().min(8192)].contains(&0);
    let file = if binary {
        FileInput::binary(&path, PathClass::Prod, raw)
    } else {
        FileInput::text(&path, PathClass::Prod, raw)
    };
    if !X509Key.accepts(&file) {
        return None;
    }
    let mut sink = FactSink::new(&file);
    let stopped = X509Key.extract(&mut sink, &LIMITS).err();
    Some((sink.finish().expect("valid facts"), stopped))
}

fn text(
    params: &std::collections::BTreeMap<fx_core::ParamName, fx_core::Resolved<ParamValue>>,
    key: &str,
) -> Option<String> {
    params
        .iter()
        .find(|(k, _)| k.as_str() == key)
        .and_then(|(_, v)| match &v.value {
            Some(ParamValue::Text(t)) => Some(t.as_str().to_owned()),
            Some(ParamValue::Int(n)) => Some(n.to_string()),
            None => None,
        })
}

fn want(f: &Fact) -> Want {
    let Payload::CryptoUse(u) = &f.payload else {
        panic!("x509-key writes only uses")
    };
    let p = &u.params;
    let csr = text(p, "csr-sha256").is_some();
    Want {
        line: f.span.lines.map_or(0, |l| l.start.line),
        format: if csr {
            "pkcs10".into()
        } else {
            text(p, "key-format").expect("key-format")
        },
        field: text(p, if csr { "csr-field" } else { "key-field" }).expect("a field"),
        algorithm: u.algorithm.value.as_ref().map(|a| a.as_str().into()),
        reason: match f.confidence {
            Confidence::Unresolved { reason } => Some(reason.as_str().into()),
            Confidence::Proven | Confidence::Inferred | Confidence::Candidate | Confidence::Observed => None,
        },
        role: u.role.value.map(|r| r.as_str().into()),
        inferred: u.role.confidence == Confidence::Inferred,
        own_key: f.confidence == Confidence::Inferred,
        key_bits: text(p, "key-bits").map(|b| b.parse().expect("an integer")),
        curve: text(p, "curve"),
        mode: text(p, "mode"),
        hash: text(p, "hash"),
        encoding: text(p, "private-key-encoding"),
        name: text(p, "name"),
        oid: text(p, "oid"),
    }
}

fn probe_dirs() -> Vec<PathBuf> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../probes/keys");
    let mut dirs = Vec::new();
    for side in ["pos", "neg"] {
        for e in std::fs::read_dir(root.join(side)).expect("probes/keys/<side> exists") {
            dirs.push(e.expect("an entry").path());
        }
    }
    dirs.sort();
    assert!(dirs.len() >= 30, "the probes are missing");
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
        let Some((facts, stopped)) = run(&rel, &raw) else {
            assert!(!expect.accepts, "{name}: not accepted");
            continue;
        };
        assert!(expect.accepts, "{name}: accepted, but the probe says it must not be");
        let at = match stopped {
            None => None,
            Some(ExtractError::Malformed { at }) => Some(at),
            Some(e) => panic!("{name}: {e}"),
        };
        assert_eq!(at, expect.malformed, "{name}: malformed");
        let mut got: Vec<Want> = facts.iter().map(want).collect();
        got.sort();
        let mut wanted = expect.facts.clone();
        wanted.sort();
        assert_eq!(got, wanted, "{name}");
    }
}

/// No fact of a private key covers its key bytes (ADR-0007 §3, Q-T5): each
/// sits on the BEGIN line, or on a DER file's first header.
#[test]
fn private_key_facts_never_cover_the_key() {
    for dir in probe_dirs() {
        let (rel, raw) = probe_file(&dir);
        let Some((facts, _)) = run(&rel, &raw) else { continue };
        for f in &facts {
            let Payload::CryptoUse(u) = &f.payload else { continue };
            let private = text(&u.params, "key-field").is_some_and(|k| k != "public-key")
                && text(&u.params, "csr-sha256").is_none();
            if !private {
                continue;
            }
            let covered = raw
                .get(usize::try_from(f.span.start).expect("fits")..usize::try_from(f.span.end).expect("fits"))
                .expect("in the file");
            // One BEGIN line, or a DER header (a tag and at most 4 length bytes + 1).
            let begin_line =
                covered.starts_with(b"-----BEGIN ") && covered.ends_with(b"-----") && !covered.contains(&b'\n');
            let ok = begin_line || covered.len() <= 6;
            assert!(
                ok,
                "{}: a private key fact covers {} bytes",
                dir.display(),
                covered.len()
            );
        }
    }
}

/// A Windows checkout gives the same facts and ids (D5).
#[test]
fn crlf_copies_give_identical_facts() {
    for dir in probe_dirs() {
        let (rel, raw) = probe_file(&dir);
        if raw[..raw.len().min(8192)].contains(&0) {
            continue;
        }
        let Some(base) = run(&rel, &raw) else { continue };
        let crlf: Vec<u8> = raw
            .iter()
            .flat_map(|&b| if b == b'\n' { vec![b'\r', b'\n'] } else { vec![b] })
            .collect();
        let got = run(&rel, &crlf).expect("accepted");
        assert_eq!(got.0, base.0, "{}", dir.display());
    }
}
