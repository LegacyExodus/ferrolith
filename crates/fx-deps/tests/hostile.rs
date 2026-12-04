//! Hostile and broken lockfiles (R12, ARCHITECTURE §8): every budget stops
//! with a budget error, broken input is malformed at the right byte, and no
//! input panics.

use fx_core::{ExtractError, Extractor, Fact, FactSink, FileInput, LimitKind, Limits, PathClass, Payload, RelPath};
use fx_deps::{CargoLock, NpmLock, PARSER_DEPTH_CEILING};
use proptest::prelude::*;

const LIMITS: Limits = Limits {
    max_bytes: 1 << 20,
    max_depth: 64,
    max_nodes: 10_000,
};

fn extract(x: &dyn Extractor, rel: &str, raw: &[u8], limits: &Limits) -> Result<Vec<Fact>, ExtractError> {
    let path = RelPath::new(rel).expect("a valid test path");
    let file = FileInput::text(&path, PathClass::Prod, raw);
    assert!(x.accepts(&file), "{rel}");
    let mut sink = FactSink::new(&file);
    x.extract(&mut sink, limits)?;
    Ok(sink.finish()?)
}

fn npm(raw: &str) -> Result<Vec<Fact>, ExtractError> {
    extract(&NpmLock, "package-lock.json", raw.as_bytes(), &LIMITS)
}

fn cargo(raw: &str) -> Result<Vec<Fact>, ExtractError> {
    extract(&CargoLock, "Cargo.lock", raw.as_bytes(), &LIMITS)
}

/// (name, version, covered text) of each fact.
fn seen(raw: &str, facts: &[Fact]) -> Vec<(String, String, String)> {
    let mut out: Vec<_> = facts
        .iter()
        .map(|f| {
            let Payload::Dependency(d) = &f.payload else { panic!() };
            let covered = &raw.as_bytes()
                [usize::try_from(f.span.start).expect("fits")..usize::try_from(f.span.end).expect("fits")];
            (
                d.name.to_string(),
                d.version.to_string(),
                String::from_utf8(covered.to_vec()).expect("spans cover whole characters"),
            )
        })
        .collect();
    out.sort();
    out
}

fn at(raw: &str, needle: &str) -> u64 {
    u64::try_from(raw.find(needle).expect("the needle is in the input")).expect("fits")
}

// ---------- what the spans cover ----------

#[test]
fn npm_span_is_the_key_text_and_cargo_span_is_the_version_text() {
    let raw = r#"{"packages":{"node_modules/jose":{"version":"5.2.0"}}}"#;
    assert_eq!(
        seen(raw, &npm(raw).unwrap()),
        [("jose".into(), "5.2.0".into(), "node_modules/jose".into())]
    );
    let raw = "[[package]]\nname = \"ring\"\nversion = \"0.17.8\"\nsource = \"registry+x\"\n";
    assert_eq!(
        seen(raw, &cargo(raw).unwrap()),
        [("ring".into(), "0.17.8".into(), "0.17.8".into())]
    );
    // Literal strings in TOML too.
    let raw = "[[package]]\nname = 'ring'\nversion = '0.17.8'\nsource = 'registry+x'\n";
    assert_eq!(seen(raw, &cargo(raw).unwrap())[0].2, "0.17.8");
}

#[test]
fn escaped_keys_and_values_are_decoded_and_spanned_as_written() {
    let raw = r#"{"packages":{"node_modules/jose":{"version":"5.2.0"}}}"#;
    assert_eq!(
        seen(raw, &npm(raw).unwrap()),
        [("jose".into(), "5.2.0".into(), r"node_modules/jose".into())]
    );
}

// ---------- v1 corners ----------

#[test]
fn v1_scoped_alias_and_git_versions() {
    let raw = r#"{"dependencies":{
        "x":{"version":"npm:@peculiar/x509@1.9.7"},
        "y":{"version":"github:user/repo#0123abc"}
    }}"#;
    let got: Vec<_> = seen(raw, &npm(raw).unwrap())
        .into_iter()
        .map(|(n, v, _)| (n, v))
        .collect();
    assert_eq!(
        got,
        [
            ("@peculiar/x509".into(), "1.9.7".into()),
            ("y".into(), "github:user/repo#0123abc".into())
        ]
    );
}

#[test]
fn v1_local_file_dependency_still_has_its_own_dependencies_read() {
    let raw = r#"{"dependencies":{"local":{"version":"file:../local","dependencies":{"jose":{"version":"5.2.0"}}}}}"#;
    let got: Vec<_> = seen(raw, &npm(raw).unwrap()).into_iter().map(|(n, ..)| n).collect();
    assert_eq!(got, ["jose"]);
}

#[test]
fn repeated_fields_keep_the_last_value_and_false_links_are_read() {
    let raw = r#"{"packages":{"node_modules/a":{"version":"1"}},"packages":{"node_modules/b":{"version":"2"}}}"#;
    let got: Vec<_> = seen(raw, &npm(raw).unwrap()).into_iter().map(|(n, ..)| n).collect();
    assert_eq!(got, ["b"]);
    let raw = r#"{"packages":{"node_modules/a":{"version":"1","version":"2","link":false}}}"#;
    let got: Vec<_> = seen(raw, &npm(raw).unwrap()).into_iter().map(|(_, v, _)| v).collect();
    assert_eq!(got, ["2"]);
}

#[test]
fn an_empty_or_sectionless_lockfile_gives_nothing() {
    assert_eq!(npm("{}").unwrap(), []);
    assert_eq!(npm(r#"{"packages":null}"#).unwrap(), []);
    assert_eq!(cargo("version = 4\n").unwrap(), []);
    assert_eq!(cargo("").unwrap(), []);
}

// ---------- budgets ----------

#[test]
fn byte_budget() {
    let raw = r#"{"packages":{}}"#;
    let tight = Limits {
        max_bytes: 14,
        ..LIMITS
    };
    let exact = Limits {
        max_bytes: 15,
        ..LIMITS
    };
    let e = extract(&NpmLock, "package-lock.json", raw.as_bytes(), &tight);
    assert_eq!(e, Err(ExtractError::LimitExceeded(LimitKind::Bytes)));
    assert!(extract(&NpmLock, "package-lock.json", raw.as_bytes(), &exact).is_ok());
    let e = extract(&CargoLock, "Cargo.lock", b"version = 4\n", &tight.clone());
    assert!(e.is_ok(), "12 bytes fit in 14");
    let e = extract(&CargoLock, "Cargo.lock", &[b'#'; 15], &tight);
    assert_eq!(e, Err(ExtractError::LimitExceeded(LimitKind::Bytes)));
}

#[test]
fn depth_budget_and_ceiling() {
    let deep = |n: usize| format!(r#"{{"x":{}{}}}"#, "[".repeat(n), "]".repeat(n));
    // The caller's budget.
    let limits = Limits {
        max_depth: 10,
        ..LIMITS
    };
    let raw = deep(9); // 1 object + 9 arrays = 10 levels
    assert!(extract(&NpmLock, "package-lock.json", raw.as_bytes(), &limits).is_ok());
    let raw = deep(10);
    let e = extract(&NpmLock, "package-lock.json", raw.as_bytes(), &limits);
    assert_eq!(e, Err(ExtractError::LimitExceeded(LimitKind::Depth)));
    // The ceiling holds even when the budget is larger, and well before the
    // JSON parser's own recursion limit (128) turns into a "malformed" error.
    let generous = Limits {
        max_depth: 10_000,
        ..LIMITS
    };
    let raw = deep(usize::try_from(PARSER_DEPTH_CEILING).unwrap());
    let e = extract(&NpmLock, "package-lock.json", raw.as_bytes(), &generous);
    assert_eq!(e, Err(ExtractError::LimitExceeded(LimitKind::Depth)));
    let raw = deep(200_000);
    let e = extract(&NpmLock, "package-lock.json", raw.as_bytes(), &generous);
    assert_eq!(e, Err(ExtractError::LimitExceeded(LimitKind::Depth)));
    let raw = format!("x = {}{}\n", "[".repeat(200_000), "]".repeat(200_000));
    let e = extract(&CargoLock, "Cargo.lock", raw.as_bytes(), &generous);
    assert_eq!(e, Err(ExtractError::LimitExceeded(LimitKind::Depth)));
}

#[test]
fn deep_v1_nesting_inside_the_budget_is_read_at_every_level() {
    let mut raw = String::from(r#"{"version":"1.0.0"}"#);
    for _ in 0..20 {
        raw = format!(r#"{{"version":"1.0.0","dependencies":{{"a":{raw}}}}}"#);
    }
    let raw = format!(r#"{{"dependencies":{{"a":{raw}}}}}"#);
    assert_eq!(npm(&raw).unwrap().len(), 21);
}

#[test]
fn node_budget_counts_entries() {
    let raw = r#"{"packages":{"":{},"node_modules/a":{"version":"1"},"node_modules/b":{"version":"2"}}}"#;
    let three = Limits { max_nodes: 3, ..LIMITS };
    let two = Limits { max_nodes: 2, ..LIMITS };
    assert_eq!(
        extract(&NpmLock, "package-lock.json", raw.as_bytes(), &three)
            .unwrap()
            .len(),
        2
    );
    let e = extract(&NpmLock, "package-lock.json", raw.as_bytes(), &two);
    assert_eq!(e, Err(ExtractError::LimitExceeded(LimitKind::Nodes)));

    // v1 counts nested entries too.
    let raw = r#"{"dependencies":{"a":{"version":"1","dependencies":{"b":{"version":"2"}}}}}"#;
    assert_eq!(
        extract(&NpmLock, "package-lock.json", raw.as_bytes(), &two)
            .unwrap()
            .len(),
        2
    );
    let one = Limits { max_nodes: 1, ..LIMITS };
    let e = extract(&NpmLock, "package-lock.json", raw.as_bytes(), &one);
    assert_eq!(e, Err(ExtractError::LimitExceeded(LimitKind::Nodes)));

    let raw = "[[package]]\nname='a'\nversion='1'\nsource='s'\n[[package]]\nname='b'\nversion='2'\n";
    let e = extract(&CargoLock, "Cargo.lock", raw.as_bytes(), &one);
    assert_eq!(e, Err(ExtractError::LimitExceeded(LimitKind::Nodes)));
    assert_eq!(
        extract(&CargoLock, "Cargo.lock", raw.as_bytes(), &two).unwrap().len(),
        1
    );
}

// ---------- malformed, at the right byte ----------

#[test]
fn invalid_utf8_is_malformed_at_the_first_bad_byte() {
    let raw = b"{\"packages\":{\"\xFF\":{}}}";
    let e = extract(&NpmLock, "package-lock.json", raw, &LIMITS);
    assert_eq!(e, Err(ExtractError::Malformed { at: 14 }));
    let e = extract(&CargoLock, "Cargo.lock", b"name = \"\xC3\"", &LIMITS);
    assert_eq!(e, Err(ExtractError::Malformed { at: 8 }));
}

#[test]
fn broken_entries_are_malformed_where_they_break() {
    // A version that is not a string.
    let raw = r#"{"packages":{"node_modules/a":{"version":1}}}"#;
    assert_eq!(npm(raw), Err(ExtractError::Malformed { at: at(raw, "1}") }));
    // A real entry without a version.
    let raw = r#"{"packages":{"node_modules/a":{"resolved":"x"}}}"#;
    assert_eq!(
        npm(raw),
        Err(ExtractError::Malformed {
            at: at(raw, "\"node_modules/a")
        })
    );
    // A key that is not a package folder.
    let raw = r#"{"packages":{"node_modules/a/b":{"version":"1"}}}"#;
    assert_eq!(
        npm(raw),
        Err(ExtractError::Malformed {
            at: at(raw, "\"node_modules/a/b")
        })
    );
    // A version the contract refuses (whitespace).
    let raw = r#"{"packages":{"node_modules/a":{"version":"1 2"}}}"#;
    assert_eq!(
        npm(raw),
        Err(ExtractError::Malformed {
            at: at(raw, "\"node_modules/a")
        })
    );
    // An entry that is not an object.
    let raw = r#"{"packages":{"node_modules/a":"1.0.0"}}"#;
    assert!(matches!(npm(raw), Err(ExtractError::Malformed { .. })));
    // A v1 alias without a version.
    let raw = r#"{"dependencies":{"a":{"version":"npm:jose"}}}"#;
    assert_eq!(
        npm(raw),
        Err(ExtractError::Malformed {
            at: at(raw, "npm:jose")
        })
    );
    // Arrays are never read by position, at the top or in an entry.
    assert_eq!(npm("[]"), Err(ExtractError::Malformed { at: 0 }));
    let raw = r#"[{"node_modules/a":{"version":"1"}}]"#;
    assert!(matches!(npm(raw), Err(ExtractError::Malformed { .. })));
    let raw = r#"{"packages":{"node_modules/a":[null,"1.0.0"]}}"#;
    assert_eq!(npm(raw), Err(ExtractError::Malformed { at: at(raw, "[null") }));
    // A link flag that is not a boolean.
    let raw = r#"{"packages":{"node_modules/a":{"link":"yes","version":"1"}}}"#;
    assert_eq!(npm(raw), Err(ExtractError::Malformed { at: at(raw, "\"yes") }));
    // Truncated: the error is inside the text.
    let raw = r#"{"packages":{"node_modules/a":{"version":"1.0"#;
    let Err(ExtractError::Malformed { at }) = npm(raw) else {
        panic!()
    };
    assert!(at <= u64::try_from(raw.len()).unwrap());
}

#[test]
fn broken_cargo_lock_is_malformed() {
    let raw = "[[package]]\nname = \"a\"\nversion = \n";
    let Err(ExtractError::Malformed { at }) = cargo(raw) else {
        panic!()
    };
    assert!((20..=u64::try_from(raw.len()).unwrap()).contains(&at), "{at}");
    // A package without a version.
    assert!(matches!(
        cargo("[[package]]\nname = \"a\"\nsource = \"s\"\n"),
        Err(ExtractError::Malformed { .. })
    ));
    // `package` that is not an array of tables.
    assert!(matches!(cargo("package = 5\n"), Err(ExtractError::Malformed { .. })));
}

#[test]
fn hidden_and_manifest_files_are_not_accepted() {
    let check = |rel: &str| {
        let path = RelPath::new(rel).unwrap();
        let file = FileInput::text(&path, PathClass::Prod, b"{}");
        (NpmLock.accepts(&file), CargoLock.accepts(&file))
    };
    assert_eq!(check("node_modules/.package-lock.json"), (false, false));
    assert_eq!(check("package.json"), (false, false));
    assert_eq!(check("Cargo.toml"), (false, false));
    assert_eq!(check("a/package-lock.json.bak"), (false, false));
    assert_eq!(check("not-package-lock.json"), (false, false));
    assert_eq!(check("cargo.lock"), (false, false));
    assert_eq!(check("deep/dir/package-lock.json"), (true, false));
    assert_eq!(check("deep/dir/Cargo.lock"), (false, true));
    // Binary files are never read as lockfiles.
    let path = RelPath::new("package-lock.json").unwrap();
    assert!(!NpmLock.accepts(&FileInput::binary(&path, PathClass::Prod, b"{}")));
}

// ---------- no input panics ----------

fn probe_seeds() -> Vec<Vec<u8>> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../probes/deps/pos");
    let mut seeds = Vec::new();
    for dir in std::fs::read_dir(root).expect("probes/deps/pos exists") {
        for f in std::fs::read_dir(dir.expect("a probe folder").path()).expect("a readable probe folder") {
            let p = f.expect("a probe file").path();
            if p.file_name().expect("a file name") != "expect.toml" {
                seeds.push(std::fs::read(p).expect("a readable probe file"));
            }
        }
    }
    seeds.sort();
    seeds
}

fn both(raw: &[u8]) {
    let all: [(&dyn Extractor, &str); 2] = [(&NpmLock, "package-lock.json"), (&CargoLock, "Cargo.lock")];
    for (x, rel) in all {
        let first = extract(x, rel, raw, &LIMITS);
        assert_eq!(extract(x, rel, raw, &LIMITS), first, "deterministic");
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn arbitrary_bytes_never_panic(raw in proptest::collection::vec(any::<u8>(), 0..512)) {
        both(&raw);
    }

    #[test]
    fn mutated_probes_never_panic(
        seed in 0..16_usize,
        edits in proptest::collection::vec((any::<usize>(), any::<u8>()), 1..8),
    ) {
        let seeds = probe_seeds();
        let mut raw = seeds[seed % seeds.len()].clone();
        for (at, byte) in edits {
            let i = at % raw.len();
            raw[i] = byte;
        }
        both(&raw);
    }

    #[test]
    fn structural_bytes_never_panic(raw in "[{}\\[\\]\":,a-z0-9 \\\\n@/._-]{0,200}") {
        both(raw.as_bytes());
    }
}
