//! Runs every probe in `probes/js/` (HARNESS §2).
//!
//! A probe is a folder holding one source file and `expect.toml`, which
//! lists the facts it must give, no more and no fewer, every field stated.
//! A folder under `pos/` must give at least one fact; one under `neg/` none.
//! Each file runs on the stack the extractor asks for, as in the pipeline.

use fx_core::{
    Confidence, ExtractError, Extractor, Fact, FactSink, FileInput, Limits, ParamValue, PathClass, Payload, RelPath,
};
use fx_lang_js::JsSource;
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
    /// The fallback parser read it (`parser-fallback`).
    #[serde(default)]
    fallback: bool,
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
    /// Parameters the bytes do not fix, by name, sorted.
    #[serde(default)]
    unknown: Vec<String>,
    provider: String,
}

fn run(rel: &str, raw: &[u8]) -> Option<(Vec<Fact>, Option<ExtractError>)> {
    let path = RelPath::new(rel).expect("a valid probe path");
    let file = FileInput::text(&path, PathClass::Prod, raw);
    if !JsSource.accepts(&file) {
        return None;
    }
    let stack = usize::try_from(JsSource.stack_bytes(&file)).expect("fits") + (2 << 20);
    std::thread::scope(|s| {
        std::thread::Builder::new()
            .stack_size(stack)
            .spawn_scoped(s, || {
                let mut sink = FactSink::new(&file);
                let stopped = JsSource.extract(&mut sink, &LIMITS).err();
                Some((sink.finish().expect("valid facts"), stopped))
            })
            .expect("a thread")
            .join()
            .expect("no panic")
    })
}

fn want(f: &Fact) -> Want {
    let Payload::CryptoUse(c) = &f.payload else {
        panic!("not a crypto-use fact");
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
    let confidence = match f.confidence {
        Confidence::Proven => "proven",
        Confidence::Inferred => "inferred",
        Confidence::Candidate => "candidate",
        Confidence::Unresolved { .. } => "unresolved",
        Confidence::Observed => "observed",
    };
    let reason = match f.confidence {
        Confidence::Unresolved { reason } => Some(reason.as_str().to_owned()),
        Confidence::Proven | Confidence::Inferred | Confidence::Candidate | Confidence::Observed => None,
    };
    let mut unknown: Vec<String> = c
        .params
        .iter()
        .filter(|(_, v)| v.value.is_none())
        .map(|(k, _)| k.as_str().to_owned())
        .collect();
    unknown.sort();
    Want {
        line: f.span.lines.map_or(0, |l| l.start.line),
        symbol: c.symbol.as_ref().map(|s| s.as_str().to_owned()).unwrap_or_default(),
        confidence: confidence.to_owned(),
        algorithm: c.algorithm.value.as_ref().map(|a| a.as_str().to_owned()),
        reason,
        role: c.role.value.map(|r| r.as_str().to_owned()),
        name: text("name"),
        mode: text("mode"),
        hash: text("hash"),
        key_bits: int("key-bits"),
        curve: text("curve"),
        padding: text("padding"),
        unknown,
        provider: c
            .provider
            .value
            .as_ref()
            .map(|p| p.as_str().to_owned())
            .unwrap_or_default(),
    }
}

fn probe_dirs() -> Vec<PathBuf> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../probes/js");
    let mut dirs = Vec::new();
    for side in ["pos", "neg"] {
        for e in std::fs::read_dir(root.join(side)).expect("probes/js/<side> exists") {
            dirs.push(e.expect("an entry").path());
        }
    }
    dirs.sort();
    assert!(dirs.len() >= 12, "the probes are missing");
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
    for dir in probe_dirs() {
        let expect: Expect = toml::from_str(&std::fs::read_to_string(dir.join("expect.toml")).expect("expect.toml"))
            .unwrap_or_else(|e| panic!("{}: {e}", dir.display()));
        let (rel, raw) = source_file(&dir);
        let name = dir.display();
        let Some((facts, stopped)) = run(&rel, &raw) else {
            assert!(!expect.accepts, "{name}: the extractor does not accept it");
            assert!(expect.facts.is_empty(), "{name}");
            continue;
        };
        assert!(expect.accepts, "{name}: accepted, but the probe says it must not be");
        match (&stopped, expect.fallback) {
            (None, false) | (Some(ExtractError::Fallback), true) => {}
            (other, _) => panic!("{name}: stopped with {other:?}, fallback expected: {}", expect.fallback),
        }
        let mut got: Vec<Want> = facts.iter().map(want).collect();
        let mut wanted = expect.facts.clone();
        got.sort();
        wanted.sort();
        assert_eq!(got, wanted, "{name}");
        let positive = dir.parent().and_then(Path::file_name).is_some_and(|s| s == "pos");
        assert_eq!(positive, !got.is_empty(), "{name}: pos gives facts, neg none");
    }
}
