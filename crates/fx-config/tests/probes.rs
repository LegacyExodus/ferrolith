//! Runs every probe in `probes/config/` (HARNESS §2).
//!
//! A probe is a folder holding one configuration file and `expect.toml`,
//! which lists the facts it must give, no more and no fewer. A folder under
//! `pos/` must give at least one fact; one under `neg/` none.

use fx_config::EXTRACTORS;
use fx_core::{
    Confidence, ExtractError, Extractor, Fact, FactSink, FileInput, Limits, ParamValue, PathClass, Payload, RelPath,
};
use serde::Deserialize;
use std::path::{Path, PathBuf};

const LIMITS: Limits = Limits {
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

/// One fact: a registry `algorithm`, the `reason` it is listed unresolved,
/// or a protocol `setting` with its `values` (versions or selector tokens).
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
struct Want {
    #[serde(default)]
    setting: Option<String>,
    #[serde(default)]
    values: Option<Vec<String>>,
    #[serde(default)]
    algorithm: Option<String>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    symbol: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    position: Option<u64>,
    /// The role, compared only for a fact whose algorithm is unresolved: a
    /// group-list member (`key-establishment`) or a listed directive (none).
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    key_bits: Option<u64>,
    line: u64,
}

fn run(rel: &str, raw: &[u8]) -> Option<Result<Vec<Fact>, ExtractError>> {
    let path = RelPath::new(rel).expect("a valid probe path");
    let file = FileInput::text(&path, PathClass::Prod, raw);
    let accepting: Vec<&dyn Extractor> = EXTRACTORS.iter().copied().filter(|x| x.accepts(&file)).collect();
    assert!(accepting.len() <= 1, "{rel}: more than one extractor accepts it");
    let x = accepting.first()?;
    let mut sink = FactSink::new(&file);
    Some(x.extract(&mut sink, &LIMITS).and_then(|()| Ok(sink.finish()?)))
}

/// What a fact says, in the probe's terms. `symbol` is compared only when
/// the probe names one.
fn want(f: &Fact, symbol_too: bool) -> Want {
    let line = f.span.lines.map_or(0, |l| l.start.line);
    let c = match &f.payload {
        Payload::CryptoUse(c) => c,
        Payload::ProtocolSetting(s) => {
            let values = s
                .versions
                .iter()
                .map(|v| v.as_str().to_owned())
                .chain(s.items.iter().map(|i| i.as_str().to_owned()))
                .collect();
            return Want {
                setting: Some(s.setting.as_str().to_owned()),
                values: Some(values),
                algorithm: None,
                reason: None,
                symbol: symbol_too.then(|| s.symbol.as_str().to_owned()),
                name: None,
                position: None,
                role: None,
                key_bits: None,
                line,
            };
        }
        Payload::Dependency(_) | Payload::Certificate(_) => panic!("not a configuration fact"),
    };
    let text = |key: &str| match c
        .params
        .iter()
        .find(|(k, _)| k.as_str() == key)
        .and_then(|(_, v)| v.value.clone())
    {
        Some(ParamValue::Text(t)) => Some(t.as_str().to_owned()),
        Some(ParamValue::Int(_)) | None => None,
    };
    let int = |key: &str| {
        c.params
            .iter()
            .find(|(k, _)| k.as_str() == key)
            .and_then(|(_, v)| match v.value {
                Some(ParamValue::Int(n)) => Some(n),
                Some(ParamValue::Text(_)) | None => None,
            })
    };
    let role = if c.algorithm.value.is_none() {
        c.role.value.map(|r| r.as_str().to_owned())
    } else {
        None
    };
    let position = c
        .params
        .iter()
        .find(|(k, _)| k.as_str() == "position")
        .and_then(|(_, v)| match v.value {
            Some(ParamValue::Int(n)) => Some(n),
            Some(ParamValue::Text(_)) | None => None,
        });
    let reason = match f.confidence {
        Confidence::Unresolved { reason } => Some(reason.as_str().to_owned()),
        Confidence::Proven | Confidence::Inferred | Confidence::Candidate | Confidence::Observed => None,
    };
    Want {
        setting: None,
        values: None,
        algorithm: c.algorithm.value.as_ref().map(|a| a.as_str().to_owned()),
        reason,
        symbol: symbol_too
            .then(|| c.symbol.as_ref().map(|s| s.as_str().to_owned()))
            .flatten(),
        name: text("name"),
        position,
        role,
        key_bits: int("key-bits"),
        line,
    }
}

fn probe_dirs() -> Vec<PathBuf> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../probes/config");
    let mut dirs = Vec::new();
    for side in ["pos", "neg"] {
        for e in std::fs::read_dir(root.join(side)).expect("probes/config/<side> exists") {
            dirs.push(e.expect("an entry").path());
        }
    }
    dirs.sort();
    assert!(dirs.len() >= 9, "the probes are missing");
    dirs
}

/// The probe's configuration file: its path relative to the probe, and bytes.
fn config_file(dir: &Path) -> (String, Vec<u8>) {
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .expect("a probe folder")
        .map(|e| e.expect("an entry").path())
        .filter(|p| p.file_name().is_some_and(|n| n != "expect.toml"))
        .collect();
    assert_eq!(files.len(), 1, "{}: one configuration file", dir.display());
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
        let (rel, raw) = config_file(&dir);
        let name = dir.display();
        let Some(result) = run(&rel, &raw) else {
            assert!(!expect.accepts, "{name}: no extractor accepts it");
            assert!(expect.facts.is_empty(), "{name}");
            continue;
        };
        assert!(expect.accepts, "{name}: accepted, but the probe says it must not be");
        let facts = result.unwrap_or_else(|e| panic!("{name}: {e}"));
        let mut got: Vec<Want> = facts
            .iter()
            .map(|f| {
                let w = want(f, false);
                let named = expect.facts.iter().any(|e| e.symbol.is_some() && e.line == w.line);
                if named { want(f, true) } else { w }
            })
            .collect();
        got.sort();
        let mut wanted = expect.facts.clone();
        wanted.sort();
        assert_eq!(got, wanted, "{name}");
        let positive = dir.parent().is_some_and(|p| p.ends_with("pos"));
        assert_eq!(positive, !facts.is_empty(), "{name}: pos/ gives facts, neg/ none");
    }
}

/// A Windows checkout gives the same facts and ids (D5).
#[test]
fn crlf_copies_give_identical_facts() {
    for dir in probe_dirs() {
        let (rel, raw) = config_file(&dir);
        let Some(Ok(base)) = run(&rel, &raw) else {
            continue;
        };
        let crlf: Vec<u8> = raw
            .iter()
            .flat_map(|&b| if b == b'\n' { vec![b'\r', b'\n'] } else { vec![b] })
            .collect();
        let again = run(&rel, &crlf).expect("accepted").expect("extracts");
        assert_eq!(again, base, "{}", dir.display());
    }
}

/// A-61: RFC 9150 integrity-only TLS 1.3 suites emit `null-cipher` with role
/// `symmetric-encryption` and no `mode` parameter alongside the key-schedule
/// hash, so downstream assessment sees no encryption.
#[test]
fn a61_integrity_only_suites_emit_null_cipher_with_no_mode() {
    use fx_core::Role;
    let raw =
        b"server {\n    ssl_conf_command Ciphersuites TLS_SHA256_SHA256:TLS_SHA384_SHA384:TLS_AES_256_GCM_SHA384;\n}\n";
    let facts = run("site.conf", raw).expect("accepted").expect("extracts");
    let mut uses: Vec<_> = facts
        .iter()
        .map(|f| {
            let Payload::CryptoUse(c) = &f.payload else {
                panic!("expected CryptoUse");
            };
            let alg = c.algorithm.value.as_ref().map(|a| a.as_str()).expect("resolved");
            let role = c.role.value.expect("role");
            let pos = c
                .params
                .iter()
                .find(|(k, _)| k.as_str() == "position")
                .and_then(|(_, v)| match v.value {
                    Some(ParamValue::Int(n)) => Some(n),
                    Some(ParamValue::Text(_)) | None => None,
                });
            let mode = c
                .params
                .iter()
                .find(|(k, _)| k.as_str() == "mode")
                .and_then(|(_, v)| match &v.value {
                    Some(ParamValue::Text(t)) => Some(t.as_str()),
                    Some(ParamValue::Int(_)) | None => None,
                });
            assert_eq!(f.confidence, Confidence::Proven);
            (pos, alg, role, mode)
        })
        .collect();
    uses.sort();
    assert_eq!(
        uses,
        [
            (Some(1), "null-cipher", Role::SymmetricEncryption, None),
            (Some(1), "sha-256", Role::Hash, None),
            (Some(2), "null-cipher", Role::SymmetricEncryption, None),
            (Some(2), "sha-384", Role::Hash, None),
            (Some(3), "aes-256", Role::SymmetricEncryption, Some("gcm")),
            (Some(3), "sha-384", Role::Hash, None),
        ]
    );
}
