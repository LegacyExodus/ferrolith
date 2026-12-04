//! Runs every probe in `probes/deps/` (HARNESS §2).
//!
//! A probe is a folder holding one lockfile (at any depth) and `expect.toml`,
//! which lists the facts it must give, no more and no fewer. A folder under
//! `pos/` must give at least one fact; one under `neg/` none.

use fx_core::{
    Confidence, ExtractError, Extractor, Fact, FactSink, FileInput, Limits, PathClass, Payload, RelPath,
    UnresolvedReason,
};
use fx_deps::EXTRACTORS;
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
    facts: Vec<Want>,
}

fn yes() -> bool {
    true
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
struct Want {
    ecosystem: String,
    name: String,
    version: String,
    line: u64,
    #[serde(default = "proven")]
    confidence: String,
}

fn proven() -> String {
    "proven".to_owned()
}

/// Runs the extractors that accept the file; `None` when none does.
fn run(rel: &str, raw: &[u8]) -> Option<Result<Vec<Fact>, ExtractError>> {
    let path = RelPath::new(rel).expect("a valid probe path");
    let file = FileInput::text(&path, PathClass::Prod, raw);
    let accepting: Vec<&dyn Extractor> = EXTRACTORS.iter().copied().filter(|x| x.accepts(&file)).collect();
    assert!(accepting.len() <= 1, "{rel}: more than one extractor accepts it");
    let x = accepting.first()?;
    let mut sink = FactSink::new(&file);
    Some(x.extract(&mut sink, &LIMITS).and_then(|()| Ok(sink.finish()?)))
}

fn wants(facts: &[Fact]) -> Vec<Want> {
    let mut out: Vec<Want> = facts
        .iter()
        .map(|f| {
            let Payload::Dependency(d) = &f.payload else {
                panic!("not a dependency fact: {f:?}");
            };
            let confidence = match f.confidence {
                Confidence::Proven => "proven",
                Confidence::Inferred => "inferred",
                Confidence::Candidate | Confidence::Unresolved { .. } | Confidence::Observed => {
                    panic!("a dependency fact is proven or inferred: {f:?}")
                }
            };
            assert_eq!(
                f.context.confidence,
                Confidence::Unresolved {
                    reason: UnresolvedReason::NoContextSignal
                }
            );
            assert!(!f.derivation.is_empty(), "every fact says how it was read");
            Want {
                ecosystem: d.ecosystem.as_str().to_owned(),
                name: d.name.as_str().to_owned(),
                version: d.version.as_str().to_owned(),
                line: f.span.lines.expect("a text span").start.line,
                confidence: confidence.to_owned(),
            }
        })
        .collect();
    out.sort();
    out
}

fn probe_dirs() -> Vec<PathBuf> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../probes/deps");
    let mut dirs = Vec::new();
    for side in ["pos", "neg"] {
        for entry in std::fs::read_dir(root.join(side)).expect("probes/deps/{pos,neg} exist") {
            dirs.push(entry.expect("a probe folder").path());
        }
    }
    dirs.sort();
    dirs
}

/// The one file in a probe folder besides `expect.toml`, relative to the folder.
fn lockfile(dir: &Path) -> (String, Vec<u8>) {
    let mut found = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for entry in std::fs::read_dir(&d).expect("a readable probe folder") {
            let p = entry.expect("a probe file").path();
            if p.is_dir() {
                stack.push(p);
            } else if p != dir.join("expect.toml") {
                found.push(p);
            }
        }
    }
    assert_eq!(found.len(), 1, "{}: one lockfile per probe", dir.display());
    let p = &found[0];
    let rel = p
        .strip_prefix(dir)
        .expect("inside the probe")
        .to_str()
        .expect("a UTF-8 probe path")
        .replace('\\', "/");
    let raw = std::fs::read(p).expect("a readable probe file");
    assert!(
        raw.split(|&b| b == b'\n').count() <= 30,
        "{}: probes are fewer than 30 lines",
        p.display()
    );
    (rel, raw)
}

#[test]
fn every_probe_gives_exactly_its_expected_facts() {
    let dirs = probe_dirs();
    assert!(dirs.len() >= 41, "probes/deps went missing");
    for dir in &dirs {
        let name = dir.display();
        let expect: Expect = toml::from_str(&std::fs::read_to_string(dir.join("expect.toml")).unwrap()).unwrap();
        let positive = dir.parent().unwrap().ends_with("pos");
        assert_eq!(
            positive,
            !expect.facts.is_empty(),
            "{name}: pos probes find, neg probes do not"
        );
        let (rel, raw) = lockfile(dir);
        let Some(result) = run(&rel, &raw) else {
            assert!(!expect.accepts, "{name}: no extractor accepts {rel}");
            continue;
        };
        assert!(expect.accepts, "{name}: {rel} must not be read");
        let facts = result.unwrap_or_else(|e| panic!("{name}: {e}"));
        let mut want = expect.facts.clone();
        want.sort();
        assert_eq!(wants(&facts), want, "{name}");
    }
}

/// A Windows checkout (CRLF) and a byte order mark give the same facts and
/// the same ids (D5): spans live in the LF view, after the mark.
#[test]
fn crlf_and_bom_copies_give_identical_ids() {
    for dir in probe_dirs() {
        let (rel, raw) = lockfile(&dir);
        let Some(Ok(base)) = run(&rel, &raw) else {
            continue;
        };
        let crlf: Vec<u8> = raw
            .iter()
            .flat_map(|&b| if b == b'\n' { vec![b'\r', b'\n'] } else { vec![b] })
            .collect();
        let crlf_facts = run(&rel, &crlf).unwrap().unwrap();
        assert_eq!(crlf_facts, base, "{}: CRLF", dir.display());

        let mut bom = b"\xEF\xBB\xBF".to_vec();
        bom.extend_from_slice(&raw);
        let bom_facts = run(&rel, &bom).unwrap().unwrap();
        assert_eq!(wants(&bom_facts), wants(&base), "{}: BOM", dir.display());
        for (a, b) in bom_facts.iter().zip(&base) {
            assert_eq!(a.span.start, b.span.start + 3, "{}: BOM offsets", dir.display());
            assert_eq!(
                (a.id, &a.span.digest),
                (b.id, &b.span.digest),
                "{}: BOM ids",
                dir.display()
            );
        }
    }
}

#[test]
fn extraction_is_deterministic() {
    for dir in probe_dirs() {
        let (rel, raw) = lockfile(&dir);
        if let Some(first) = run(&rel, &raw) {
            assert_eq!(run(&rel, &raw).unwrap(), first, "{}", dir.display());
        }
    }
}
