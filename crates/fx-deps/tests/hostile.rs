//! Hostile and broken lockfiles (R12, ARCHITECTURE §8): every budget stops
//! with a budget error, broken input is malformed at the right byte, and no
//! input panics.

use fx_core::Confidence;
use fx_core::{ExtractError, Extractor, Fact, FactSink, FileInput, LimitKind, Limits, PathClass, Payload, RelPath};
use fx_deps::{CargoLock, EXTRACTORS, GoMod, NpmLock, PARSER_DEPTH_CEILING, PnpmLock, Requirements, YarnLock};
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
    let out = x
        .extract(&mut sink, limits)
        .and_then(|()| sink.finish().map_err(ExtractError::from));
    checked(rel, out)
}

/// A contract error is an extractor bug, never an answer a test may accept:
/// every helper refuses it, so every test and proptest fails on one (GA-31).
fn checked(rel: &str, out: Result<Vec<Fact>, ExtractError>) -> Result<Vec<Fact>, ExtractError> {
    assert!(!matches!(out, Err(ExtractError::Contract(_))), "{rel}: {out:?}");
    out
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
    // \/ and \u0065 in the key, \u0030 in the version (GA-31: the test held none).
    let raw = r#"{"packages":{"node_modules\/jos\u0065":{"version":"5.2.\u0030"}}}"#;
    assert_eq!(
        seen(raw, &npm(raw).unwrap()),
        [("jose".into(), "5.2.0".into(), r"node_modules\/jos\u0065".into())]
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
fn each_file_is_accepted_by_its_extractor_only() {
    let check = |rel: &str| -> Vec<String> {
        let path = RelPath::new(rel).unwrap();
        let file = FileInput::text(&path, PathClass::Prod, b"{}");
        EXTRACTORS
            .iter()
            .filter(|x| x.accepts(&file))
            .map(|x| x.id().to_string())
            .collect()
    };
    let none: [&str; 0] = [];
    for rel in [
        "node_modules/.package-lock.json",
        "package.json",
        "Cargo.toml",
        "a/package-lock.json.bak",
        "not-package-lock.json",
        "cargo.lock",
        "go.sum",
        "go.work",
        "go.mod.bak",
        "pyproject.toml",
        "Pipfile",
        "poetry.toml",
        "requirements.in",
        "pylock.a.b.toml",
        "notes.txt",
        "docs/requirements.md",
    ] {
        assert_eq!(check(rel), none, "{rel}");
    }
    for (rel, id) in [
        ("deep/dir/package-lock.json", "deps-npm"),
        ("deep/dir/Cargo.lock", "deps-cargo"),
        ("svc/go.mod", "deps-go"),
        ("poetry.lock", "deps-poetry"),
        ("a/uv.lock", "deps-uv"),
        ("pylock.toml", "deps-pylock"),
        ("pylock.dev.toml", "deps-pylock"),
        ("Pipfile.lock", "deps-pipfile"),
        ("requirements/dev.txt", "deps-requirements"),
        ("dev-requirements.txt", "deps-requirements"),
    ] {
        assert_eq!(check(rel), [id], "{rel}");
    }
    for (x, rel) in EXTRACTORS.iter().zip(NAMES) {
        assert_eq!(check(rel), [x.id().to_string()], "{rel}");
    }
    // Binary files are never read as lockfiles.
    for (x, rel) in EXTRACTORS.iter().zip(NAMES) {
        let path = RelPath::new(rel).unwrap();
        assert!(!x.accepts(&FileInput::binary(&path, PathClass::Prod, b"{}")), "{rel}");
    }
}

// ---------- Go ----------

fn go(raw: &str) -> Result<Vec<Fact>, ExtractError> {
    extract(&GoMod, "go.mod", raw.as_bytes(), &LIMITS)
}

/// The extractor of `NAMES` that reads `rel`.
fn by_name(rel: &str, raw: &str) -> Result<Vec<Fact>, ExtractError> {
    let i = NAMES.iter().position(|n| *n == rel).expect("a known file name");
    extract(EXTRACTORS[i], rel, raw.as_bytes(), &LIMITS)
}

fn malformed_at(raw: &str, needle: &str) -> Result<Vec<Fact>, ExtractError> {
    Err(ExtractError::Malformed { at: at(raw, needle) })
}

#[test]
fn go_tokens_quotes_comments_and_spans() {
    let raw = "module m // c\ngo 1.21\nrequire \"example.com/a\" \"v1.0.0\" // indirect\n";
    assert_eq!(
        seen(raw, &go(raw).unwrap()),
        [("example.com/a".into(), "v1.0.0".into(), "example.com/a".into())]
    );
    // Blocks, unknown directives and blocks, blank and comment lines.
    let raw = "go 1.22\ntoolchain go1.22.1\ngodebug (\n\tdefault=go1.21\n)\n\n// x\nrequire (\n\ta v1\n\t// b v2\n)\n";
    let got: Vec<_> = seen(raw, &go(raw).unwrap()).into_iter().map(|(n, ..)| n).collect();
    assert_eq!(got, ["a"]);
    // Escapes are decoded as Go decodes them; the span is the token as written.
    let raw = "go 1.22\nrequire \"ex\\\\ample.com/a\" v1\n";
    assert_eq!(seen(raw, &go(raw).unwrap())[0].0, "ex\\ample.com/a");
    let raw = "go 1.22\nrequire \"ex\\u0061mple.com/a\" v1\n";
    assert_eq!(
        seen(raw, &go(raw).unwrap()),
        [("example.com/a".into(), "v1".into(), "ex\\u0061mple.com/a".into())]
    );
    // A quoted verb is an unknown directive to Go, not a require.
    assert_eq!(go("go 1.22\n\"require\" a v1\n").unwrap(), []);
}

#[test]
fn go_confidence_follows_the_go_directive() {
    let confidence = |raw: &str| go(raw).unwrap()[0].confidence;
    assert_eq!(confidence("go 1.17\nrequire a v1\n"), Confidence::Proven);
    assert_eq!(confidence("go 1.21.0\nrequire a v1\n"), Confidence::Proven);
    assert_eq!(confidence("require a v1\ngo 1.16\n"), Confidence::Inferred);
    assert_eq!(
        confidence("require a v1\n"),
        Confidence::Inferred,
        "no go line reads as 1.16"
    );
}

#[test]
fn go_replacements() {
    let raw = "go 1.22\nrequire (\n a v1.0.0\n b v1.0.0\n c v1.0.0\n)\n\
               replace a => x.org/a v2.0.0\n\
               replace b v1.0.0 => ../b\n\
               replace c v0.9.0 => y.org/c v9.0.0\n";
    let got: Vec<_> = seen(raw, &go(raw).unwrap())
        .into_iter()
        .map(|(n, v, s)| format!("{n} {v} {s}"))
        .collect();
    // a is replaced by a module; b by a folder (first-party); c's replace is for another version.
    assert_eq!(got, ["c v1.0.0 c", "x.org/a v2.0.0 a"]);
}

#[test]
fn broken_go_mod_is_malformed_where_it_breaks() {
    let raw = "go 1.22\nrequire (\n a v1\n";
    assert_eq!(go(raw), malformed_at(raw, "require ("), "an unclosed block");
    let raw = "go 1.22\nrequire \"a v1\n";
    assert_eq!(go(raw), malformed_at(raw, "\"a"), "an unclosed quote");
    let raw = "go 1.22\nrequire a `v1\n";
    assert_eq!(go(raw), malformed_at(raw, "`v1"), "an unclosed raw string");
    let raw = "go 1.22\nrequire \"a\\q\" v1\n";
    assert_eq!(go(raw), malformed_at(raw, "\"a"), "an escape Go refuses");
    let raw = "go 1.22\nrequire \"a\\n\" v1\n";
    assert!(
        matches!(go(raw), Err(ExtractError::Malformed { .. })),
        "a control character in a path"
    );
    // Go refuses a raw string or a quote inside a bare word as an argument.
    let raw = "go 1.22\nrequire a `v1`\n";
    assert_eq!(go(raw), malformed_at(raw, "require"), "a raw string");
    let raw = "go 1.22\nrequire ex'ample.com/a v1\n";
    assert_eq!(go(raw), malformed_at(raw, "require"), "a quote in a bare word");
    let raw = "go 1.22\n)\n";
    assert_eq!(go(raw), malformed_at(raw, ")"), "a block close outside a block");
    let raw = "go 1.22\ngo 1.23\n";
    assert_eq!(go(raw), malformed_at(raw, "go 1.23"), "a second go line");
    let raw = "go one\n";
    assert_eq!(go(raw), malformed_at(raw, "go one"), "a go version that is not one");
    let raw = "require a v1 extra\n";
    assert_eq!(go(raw), malformed_at(raw, "require"), "three words");
    let raw = "require a\n";
    assert_eq!(go(raw), malformed_at(raw, "require"), "no version");
    let raw = "replace a => b\n";
    assert_eq!(
        go(raw),
        malformed_at(raw, "replace"),
        "a one-word target that is not a folder"
    );
    let raw = "replace a b\n";
    assert_eq!(go(raw), malformed_at(raw, "replace"), "no arrow");
    let raw = "replace a => x v1\nreplace a => y v2\n";
    assert_eq!(
        go(raw),
        malformed_at(raw, "replace a => y"),
        "conflicting replacements, which the go command refuses"
    );
    let raw = "replace a => ./a\nreplace a => ./b\n";
    assert_eq!(go(raw), malformed_at(raw, "replace a => ./b"), "two folders");
    // The same replacement twice is accepted, as Go accepts it; so are a
    // version-specific replace and a wildcard one.
    let raw = "require a v1\nreplace a => x v2\nreplace a => x v2\n";
    assert_eq!(seen(raw, &go(raw).unwrap())[0].0, "x");
    assert!(go("replace a => ./a\nreplace a => ./a\n").is_ok());
    assert!(go("replace a => x v1\nreplace a v1 => y v2\n").is_ok());
    // A require that names an invalid version for the contract.
    let raw = "require a \"v 1\"\n";
    assert!(matches!(go(raw), Err(ExtractError::Malformed { .. })));
}

#[test]
fn go_node_budget_counts_directives() {
    let raw = "module m\ngo 1.22\nrequire a v1\n";
    let three = Limits { max_nodes: 3, ..LIMITS };
    let two = Limits { max_nodes: 2, ..LIMITS };
    assert_eq!(extract(&GoMod, "go.mod", raw.as_bytes(), &three).unwrap().len(), 1);
    let e = extract(&GoMod, "go.mod", raw.as_bytes(), &two);
    assert_eq!(e, Err(ExtractError::LimitExceeded(LimitKind::Nodes)));
}

// ---------- Python ----------

#[test]
fn python_spans_are_the_version_text() {
    let raw = "[[package]]\nname = \"cryptography\"\nversion = \"42.0.5\"\nsource = { registry = \"x\" }\n";
    assert_eq!(
        seen(raw, &by_name("uv.lock", raw).unwrap()),
        [("cryptography".into(), "42.0.5".into(), "42.0.5".into())]
    );
    let raw = "{\"default\":{\"pyjwt\":{\"version\":\"==2.8.0\"},\"x\":{\"version\":\"===1.0\"}}}";
    assert_eq!(
        seen(raw, &by_name("Pipfile.lock", raw).unwrap()),
        [
            ("pyjwt".into(), "2.8.0".into(), "2.8.0".into()),
            ("x".into(), "1.0".into(), "1.0".into())
        ]
    );
    // An escaped version maps to the whole string: its text is not the file's.
    let raw = "{\"default\":{\"a\":{\"version\":\"\\u003d=1.0\"}}}";
    assert_eq!(seen(raw, &by_name("Pipfile.lock", raw).unwrap())[0].2, "\\u003d=1.0");
}

#[test]
fn requirements_continuations_and_comments() {
    let req = |raw: &str| seen(raw, &by_name("requirements.txt", raw).unwrap());
    // The version continues on the next line: the span crosses the join.
    let raw = "a==1.\\\n0\n";
    assert_eq!(req(raw), [("a".into(), "1.0".into(), "1.\\\n0".into())]);
    // A continuation at the end of the file.
    assert_eq!(req("b==2 \\")[0].1, "2");
    // A comment line ends a continuation and is never continued itself.
    let raw = "# c \\\nc==3\n";
    assert_eq!(req(raw), [("c".into(), "3".into(), "3".into())]);
    let raw = "d==4 \\\n# hashes follow\n";
    assert_eq!(req(raw), [("d".into(), "4".into(), "4".into())]);
    // CRLF line ends.
    assert_eq!(req("e==5\r\nf==6\r\n").len(), 2);
}

#[test]
fn broken_python_locks_are_malformed_where_they_break() {
    let poetry = |raw: &str| by_name("poetry.lock", raw);
    let uv = |raw: &str| by_name("uv.lock", raw);
    let pipfile = |raw: &str| by_name("Pipfile.lock", raw);
    // Never read by position: an array where a table belongs.
    let raw = "package = [[\"a\", \"1\"]]\n";
    assert_eq!(uv(raw), malformed_at(raw, "[\"a\""));
    let raw = "package = 5\n";
    assert_eq!(poetry(raw), malformed_at(raw, "5"));
    // Poetry: an unknown source type; a package without a version.
    let raw = "[[package]]\nname = \"a\"\nversion = \"1\"\n[package.source]\ntype = \"hg\"\n";
    assert_eq!(poetry(raw), malformed_at(raw, "\"hg\""));
    let raw = "[[package]]\nname = \"a\"\n";
    assert!(matches!(poetry(raw), Err(ExtractError::Malformed { .. })));
    // uv: no source, two sources, an unknown source, a registry package without a version.
    let raw = "[[package]]\nname = \"a\"\nversion = \"1\"\n";
    assert!(matches!(uv(raw), Err(ExtractError::Malformed { .. })));
    let raw = "[[package]]\nname = \"a\"\nversion = \"1\"\nsource = { registry = \"x\", git = \"y\" }\n";
    assert_eq!(uv(raw), malformed_at(raw, "{ registry"));
    let raw = "[[package]]\nname = \"a\"\nversion = \"1\"\nsource = { svn = \"x\" }\n";
    assert_eq!(uv(raw), malformed_at(raw, "svn"));
    let raw = "[[package]]\nname = \"a\"\nsource = { registry = \"x\" }\n";
    assert!(matches!(uv(raw), Err(ExtractError::Malformed { .. })));
    // A git package without a version is skipped (Q-E11), not malformed.
    assert_eq!(uv("[[package]]\nname = \"a\"\nsource = { git = \"x\" }\n").unwrap(), []);
    assert_eq!(
        by_name(
            "pylock.toml",
            "[[packages]]\nname = \"a\"\n[packages.vcs]\ntype = \"git\"\n"
        )
        .unwrap(),
        []
    );
    // A name that is not a string; a repeated key (TOML forbids it).
    let raw = "[[package]]\nname = 1\nversion = \"1\"\n";
    assert_eq!(poetry(raw), malformed_at(raw, "1\nversion"));
    let raw = "[[package]]\nname = \"a\"\nname = \"b\"\nversion = \"1\"\n";
    assert!(matches!(poetry(raw), Err(ExtractError::Malformed { .. })));
    // Pipfile: no exact version; no version and no VCS or file; a category that is not an object.
    let raw = "{\"default\":{\"a\":{\"version\":\">=1\"}}}";
    assert_eq!(pipfile(raw), malformed_at(raw, "\">=1"));
    let raw = "{\"default\":{\"a\":{\"hashes\":[]}}}";
    assert_eq!(pipfile(raw), malformed_at(raw, "\"a\""));
    let raw = "{\"default\":[]}";
    assert_eq!(pipfile(raw), malformed_at(raw, "[]"));
    assert_eq!(pipfile("[]"), Err(ExtractError::Malformed { at: 0 }));
    // A git entry without a version is skipped (Q-E11).
    assert_eq!(pipfile("{\"default\":{\"a\":{\"git\":\"https://x\"}}}").unwrap(), []);
    // A folder is skipped, editable or not; an editable git checkout with a
    // version is someone else's code, so it is reported.
    assert_eq!(
        pipfile("{\"default\":{\"a\":{\"path\":\"./a\",\"version\":\"==1\"}}}").unwrap(),
        []
    );
    let raw = "{\"default\":{\"a\":{\"editable\":true,\"git\":\"https://x\",\"ref\":\"0abc\",\"version\":\"==1.0\"}}}";
    assert_eq!(seen(raw, &pipfile(raw).unwrap())[0].1, "1.0");
}

#[test]
fn python_budgets() {
    let one = Limits { max_nodes: 1, ..LIMITS };
    let two = Limits { max_nodes: 2, ..LIMITS };
    let raw = "[[package]]\nname='a'\nversion='1'\n[[package]]\nname='b'\nversion='2'\n";
    let e = extract(EXTRACTORS[3], "poetry.lock", raw.as_bytes(), &one);
    assert_eq!(e, Err(ExtractError::LimitExceeded(LimitKind::Nodes)));
    assert_eq!(
        extract(EXTRACTORS[3], "poetry.lock", raw.as_bytes(), &two)
            .unwrap()
            .len(),
        2
    );
    // Pipfile counts categories and entries.
    let raw = r#"{"default":{"a":{"version":"==1"}}}"#;
    let e = extract(EXTRACTORS[6], "Pipfile.lock", raw.as_bytes(), &one);
    assert_eq!(e, Err(ExtractError::LimitExceeded(LimitKind::Nodes)));
    assert_eq!(
        extract(EXTRACTORS[6], "Pipfile.lock", raw.as_bytes(), &two)
            .unwrap()
            .len(),
        1
    );
    // requirements counts lines that are not blank.
    let raw = "a==1\n\n# c\n";
    let e = extract(EXTRACTORS[7], "requirements.txt", raw.as_bytes(), &one);
    assert_eq!(e, Err(ExtractError::LimitExceeded(LimitKind::Nodes)));
    assert_eq!(
        extract(EXTRACTORS[7], "requirements.txt", raw.as_bytes(), &two)
            .unwrap()
            .len(),
        1
    );
    // Depth: TOML and JSON nesting stop as a budget error, far below the parsers' own limits.
    let generous = Limits {
        max_depth: 10_000,
        ..LIMITS
    };
    let toml = format!("x = {}{}\n", "[".repeat(200_000), "]".repeat(200_000));
    let json = format!("{{\"x\":{}{}}}", "[".repeat(200_000), "]".repeat(200_000));
    for (i, raw) in [(3, &toml), (4, &toml), (5, &toml), (6, &json)] {
        let e = extract(EXTRACTORS[i], NAMES[i], raw.as_bytes(), &generous);
        assert_eq!(e, Err(ExtractError::LimitExceeded(LimitKind::Depth)), "{}", NAMES[i]);
    }
    // Bytes, before anything is read.
    let tight = Limits { max_bytes: 3, ..LIMITS };
    for (x, rel) in EXTRACTORS.iter().zip(NAMES) {
        let e = extract(*x, rel, b"abcd", &tight);
        assert_eq!(e, Err(ExtractError::LimitExceeded(LimitKind::Bytes)), "{rel}");
    }
}

/// AB-04: dotted keys and table headers nest tables as brackets do, and
/// the budget counts them too. The `toml` parser bounds a key path and the
/// bracket nesting separately (80 each), not their sum, so without this
/// count a deep file passed the budget or came out `malformed`.
#[test]
fn toml_depth_counts_dotted_keys_and_headers() {
    let ten = Limits {
        max_depth: 10,
        ..LIMITS
    };
    let path = |n: usize| vec!["a"; n].join(".");
    let depth = Err(ExtractError::LimitExceeded(LimitKind::Depth));
    for i in [1, 3, 4, 5] {
        let x = |raw: String| extract(EXTRACTORS[i], NAMES[i], raw.as_bytes(), &ten).map(|f| f.len());
        let name = NAMES[i];
        // A header of n segments is n tables deep.
        assert_eq!(
            x(format!(
                "[{}]
x = 1
",
                path(10)
            )),
            Ok(0),
            "{name}: header at the budget"
        );
        assert_eq!(
            x(format!(
                "[{}]
x = 1
",
                path(11)
            )),
            depth,
            "{name}: header over it"
        );
        // A key of n segments opens n - 1 tables.
        assert_eq!(
            x(format!(
                "{} = 1
",
                path(11)
            )),
            Ok(0),
            "{name}: key at the budget"
        );
        assert_eq!(
            x(format!(
                "{} = 1
",
                path(12)
            )),
            depth,
            "{name}: key over it"
        );
        // A header's depth carries over to the keys under it.
        assert_eq!(
            x(format!(
                "[{}]
{} = 1
",
                path(5),
                path(6)
            )),
            Ok(0),
            "{name}: header + key"
        );
        assert_eq!(
            x(format!(
                "[{}]
{} = 1
",
                path(5),
                path(7)
            )),
            depth,
            "{name}: header + key over"
        );
        // Inside an inline table: its brace plus its key's dots.
        assert_eq!(
            x(format!(
                "x = {{ {} = 1 }}
",
                path(10)
            )),
            Ok(0),
            "{name}: inline at the budget"
        );
        assert_eq!(
            x(format!(
                "x = {{ {} = 1 }}
",
                path(11)
            )),
            depth,
            "{name}: inline over it"
        );
        // Each inline table's keys count on their own, and dots in values never count.
        let many = vec!["{ a.a.a = 1 }"; 50].join(", ");
        assert_eq!(
            x(format!(
                "x = [{many}]
y = [{}]
",
                vec!["1.5"; 50].join(", ")
            )),
            Ok(0),
            "{name}: siblings"
        );
        // Sibling dotted keys are siblings, not nesting: 20 of them in one
        // table, under a header, and in one inline table, each 2 levels deep.
        let siblings = |sep: &str| (0..20).map(|k| format!("k{k}.a = 1")).collect::<Vec<_>>().join(sep);
        assert_eq!(x(format!("{}\n", siblings("\n"))), Ok(0), "{name}: top-level siblings");
        assert_eq!(
            x(format!("[t]\n{}\n", siblings("\n"))),
            Ok(0),
            "{name}: siblings under a header"
        );
        assert_eq!(
            x(format!("x = {{ {} }}\n", siblings(", "))),
            Ok(0),
            "{name}: siblings in an inline table"
        );
        // Far past the parser's own key limit: still a budget error.
        let generous = Limits {
            max_depth: 10_000,
            ..LIMITS
        };
        let deep = format!(
            "[{}]
x = 1
",
            path(100_000)
        );
        assert_eq!(
            extract(EXTRACTORS[i], name, deep.as_bytes(), &generous).map(|f| f.len()),
            depth,
            "{name}: ceiling"
        );
    }
}

// ---------- A-53: audit regressions (GA-09, GA-22) ----------

#[test]
fn a53_go_empty_blocks_and_strict_go_version() {
    // Empty one-line blocks are empty, not a module named `(`.
    assert_eq!(go("module example.com/app\ngo 1.22\nrequire ()\n").unwrap(), []);
    assert_eq!(
        go("module example.com/app\ngo 1.22\nreplace ()\nexclude ()\nrequire example.com/a v1.0.0\n")
            .unwrap()
            .len(),
        1
    );
    // Non-empty single-line parenthesized replace is not parsed as replacing module `(`.
    let raw = "module example.com/app\ngo 1.22\nrequire example.com/a v1.0.0\nreplace ( example.com/a => ./local )\n";
    assert_eq!(go(raw), malformed_at(raw, "replace ("));
    // Unquoted `(` cannot open a block as its own verb.
    assert!(matches!(go("( ()\n"), Err(ExtractError::Malformed { .. })));
    // Strict go version grammar (GoVersionRE in golang.org/x/mod/modfile/rule.go).
    for bad in [
        "go +1.21garbage\nrequire example.com/a v1.0.0\n",
        "go +1.21\n",
        "go 01.21\n",
        "go 1.02\n",
        "go 1.21garbage\n",
        "go 1.21rc\n",
        "go 1.21.0.1\n",
        "go 1.21RC1\n",
    ] {
        assert!(matches!(go(bad), Err(ExtractError::Malformed { .. })), "{bad:?}");
    }
    // Valid Go versions still parse.
    for ok in ["go 1.0\n", "go 1.21\n", "go 1.21.0\n", "go 1.24rc1\n", "go 1.24beta2\n"] {
        assert!(go(ok).is_ok(), "{ok:?}");
    }
}

#[test]
fn a53_pipfile_exact_pep440_only() {
    let pipfile = |raw: &str| by_name("Pipfile.lock", raw);
    for raw in [
        r#"{"default":{"a":{"version":"====1.0"}}}"#,
        r#"{"default":{"b":{"version":"==1.2.*"}}}"#,
        r#"{"default":{"c":{"version":"==1.0,!=1.1"}}}"#,
        r#"{"default":{"d":{"version":"==TBD"}}}"#,
    ] {
        assert!(matches!(pipfile(raw), Err(ExtractError::Malformed { .. })), "{raw}");
    }
    let ok = r#"{"default":{"a":{"version":"==v1.2.0rc1.post1.dev2+abc.1"},"b":{"version":"===1!2.0-1"},"e":{"version":"===latest"}}}"#;
    let got: Vec<_> = seen(ok, &pipfile(ok).unwrap())
        .into_iter()
        .map(|(n, v, _)| (n, v))
        .collect();
    assert_eq!(
        got,
        [
            ("a".into(), "v1.2.0rc1.post1.dev2+abc.1".into()),
            ("b".into(), "1!2.0-1".into()),
            ("e".into(), "latest".into()),
        ]
    );
}

#[test]
fn a53_requirements_pep440_extras_and_nested_dirs() {
    let bad =
        "cryptography==TBD\npyjwt==latest\nopenssl[bad! @ $]==1.2.3\na[x,]==1.0\nb[,x]==1.0\nc[-x]==1.0\ne[x-]==1.0\n";
    assert_eq!(by_name("requirements.txt", bad).unwrap(), []);
    let good = "a[x, y]==1.0\nb[]==2.0a1\nc[x.y_z-1]==1!2.0.post1.dev0+local.1\nd===TBD\ne===1.0-legacy\n";
    let got: Vec<_> = seen(good, &by_name("requirements.txt", good).unwrap())
        .into_iter()
        .map(|(n, v, _)| (n, v))
        .collect();
    assert_eq!(
        got,
        [
            ("a".into(), "1.0".into()),
            ("b".into(), "2.0a1".into()),
            ("c".into(), "1!2.0.post1.dev0+local.1".into()),
            ("d".into(), "TBD".into()),
            ("e".into(), "1.0-legacy".into()),
        ]
    );
    // Nested subdirectories under requirements/ are accepted.
    let nested = extract(
        &Requirements,
        "requirements/prod/base.txt",
        b"cryptography==42.0.5\n",
        &LIMITS,
    )
    .unwrap();
    assert_eq!(nested.len(), 1);
    let deep = extract(
        &Requirements,
        "svc/requirements/prod/linux/base.txt",
        b"cryptography==42.0.5\n",
        &LIMITS,
    )
    .unwrap();
    assert_eq!(deep.len(), 1);
}

#[test]
fn a53_uv_url_with_subdirectory() {
    let uv = |raw: &str| by_name("uv.lock", raw);
    let raw = "version = 1\n\n[[package]]\nname = \"subpkg\"\nversion = \"1.0.0\"\nsource = { url = \"https://example.com/mono.tar.gz\", subdirectory = \"packages/subpkg\" }\n\n[[package]]\nname = \"cryptography\"\nversion = \"42.0.5\"\nsource = { registry = \"https://pypi.org/simple\" }\n";
    let got: Vec<_> = seen(raw, &uv(raw).unwrap())
        .into_iter()
        .map(|(n, v, _)| (n, v))
        .collect();
    assert_eq!(
        got,
        [
            ("cryptography".into(), "42.0.5".into()),
            ("subpkg".into(), "1.0.0".into())
        ]
    );
    // Reversed key order is valid TOML too.
    let rev = "[[package]]\nname = \"subpkg\"\nversion = \"1.0.0\"\nsource = { subdirectory = \"sub\", url = \"https://example.com/a.tar.gz\" }\n";
    assert_eq!(uv(rev).unwrap().len(), 1);
    // Only `url` takes `subdirectory`, and it must be a string.
    let bad_kind =
        "[[package]]\nname = \"a\"\nversion = \"1.0\"\nsource = { registry = \"x\", subdirectory = \"sub\" }\n";
    assert!(matches!(uv(bad_kind), Err(ExtractError::Malformed { .. })));
    let bad_type = "[[package]]\nname = \"a\"\nversion = \"1.0\"\nsource = { url = \"x\", subdirectory = 123 }\n";
    assert!(matches!(uv(bad_type), Err(ExtractError::Malformed { .. })));
}

#[test]
fn a53_npm_optional_peer_stub_and_v1_alias_at() {
    // Uninstalled optional peer dependency has no version and is skipped, not malformed.
    let raw = r#"{"lockfileVersion":3,"packages":{"node_modules/a":{"peer":true,"optional":true},"node_modules/jose":{"version":"5.2.0"}}}"#;
    let got: Vec<_> = seen(raw, &npm(raw).unwrap())
        .into_iter()
        .map(|(n, v, _)| (n, v))
        .collect();
    assert_eq!(got, [("jose".into(), "5.2.0".into())]);
    // Installed optional peer (with version) is still reported.
    let installed =
        r#"{"lockfileVersion":3,"packages":{"node_modules/a":{"version":"1.0.0","peer":true,"optional":true}}}"#;
    assert_eq!(npm(installed).unwrap().len(), 1);
    // Missing version without both peer:true and optional:true stays malformed.
    assert!(matches!(
        npm(r#"{"lockfileVersion":3,"packages":{"node_modules/a":{"optional":true}}}"#),
        Err(ExtractError::Malformed { .. })
    ));
    assert!(matches!(
        npm(r#"{"lockfileVersion":3,"packages":{"node_modules/a":{"peer":true}}}"#),
        Err(ExtractError::Malformed { .. })
    ));
    // v1 alias with `@` in git URL splits at the first `@` after any scope.
    let v1 = r#"{"lockfileVersion":1,"dependencies":{"x":{"version":"npm:@scope/pkg@git+ssh://git@github.com/org/repo.git#abc"},"y":{"version":"npm:pkg@git+ssh://git@github.com/org/repo.git#def"}}}"#;
    let got: Vec<_> = seen(v1, &npm(v1).unwrap())
        .into_iter()
        .map(|(n, v, _)| (n, v))
        .collect();
    assert_eq!(
        got,
        [
            ("@scope/pkg".into(), "git+ssh://git@github.com/org/repo.git#abc".into()),
            ("pkg".into(), "git+ssh://git@github.com/org/repo.git#def".into()),
        ]
    );
    // Invalid alias names are malformed.
    assert!(matches!(
        npm(r#"{"lockfileVersion":1,"dependencies":{"x":{"version":"npm:@@1.0.0"}}}"#),
        Err(ExtractError::Malformed { .. })
    ));
}

#[test]
fn a53_cargo_rejects_positional_package_array() {
    let raw =
        "version = 3\npackage = [[\"ring\", \"0.17.8\", \"registry+https://github.com/rust-lang/crates.io-index\"]]\n";
    assert_eq!(cargo(raw), malformed_at(raw, "[\"ring\""));
    let bad_src = "[[package]]\nname = \"ring\"\nversion = \"0.17.8\"\nsource = 123\n";
    assert_eq!(cargo(bad_src), malformed_at(bad_src, "123"));
}

#[test]
fn a53_toml_four_five_quotes_and_ceiling_under_80() {
    // 4- and 5-quote multiline closings (TOML 1.0.0) do not desync the depth scan.
    let brackets = "[".repeat(70);
    for lit in [r#""""a"""""#, r#""""a""""""#, "'''a''''", "'''a'''''"] {
        let raw = format!(
            "version = 3\nmeta = [{lit}, \"{brackets}\"]\n\n[[package]]\nname = \"ring\"\nversion = \"0.17.8\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n"
        );
        let got: Vec<_> = seen(&raw, &cargo(&raw).unwrap())
            .into_iter()
            .map(|(n, v, _)| (n, v))
            .collect();
        assert_eq!(got, [("ring".into(), "0.17.8".into())], "{lit}");
    }
    // Depth 85 after 4-quote closing (basic and literal) hits LimitExceeded(Depth), never Malformed.
    for open_lit in ["\"\"\"a\"\"\"\"", "'''a''''"] {
        let deep_after = format!("version = 3\nx = [{open_lit}, {}1{}]\n", "[".repeat(85), "]".repeat(85));
        assert_eq!(
            cargo(&deep_after),
            Err(ExtractError::LimitExceeded(LimitKind::Depth)),
            "{open_lit}"
        );
    }
    // Ceiling is strictly below toml's internal limit (80), even with a generous budget.
    let generous = Limits {
        max_depth: 10_000,
        ..LIMITS
    };
    const { assert!(PARSER_DEPTH_CEILING < 80) };
    let mid = format!("x = {}1{}\n", "[".repeat(75), "]".repeat(75));
    assert_eq!(
        extract(&CargoLock, "Cargo.lock", mid.as_bytes(), &generous),
        Err(ExtractError::LimitExceeded(LimitKind::Depth))
    );
}

// ---------- no input panics ----------

fn probe_seeds() -> Vec<Vec<u8>> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../probes/deps/pos");
    let mut seeds = Vec::new();
    let mut stack = vec![root];
    while let Some(dir) = stack.pop() {
        for f in std::fs::read_dir(dir).expect("a readable probe folder") {
            let p = f.expect("a probe file").path();
            if p.is_dir() {
                stack.push(p);
            } else if p.file_name().expect("a file name") != "expect.toml" {
                seeds.push(std::fs::read(p).expect("a readable probe file"));
            }
        }
    }
    seeds.sort();
    seeds
}

// ---------- pnpm and yarn (B-04b) ----------

fn pnpm(raw: &str) -> Result<Vec<Fact>, ExtractError> {
    extract(&PnpmLock, "pnpm-lock.yaml", raw.as_bytes(), &LIMITS)
}

fn yarn(raw: &str) -> Result<Vec<Fact>, ExtractError> {
    extract(&YarnLock, "yarn.lock", raw.as_bytes(), &LIMITS)
}

fn broken_at(out: Result<Vec<Fact>, ExtractError>) -> u64 {
    match out {
        Err(ExtractError::Malformed { at }) => at,
        other => panic!("not malformed: {other:?}"),
    }
}

const PNPM_HEAD: &str = "lockfileVersion: '9.0'\npackages:\n";

#[test]
fn pnpm_spans_are_the_package_key_and_yaml_features_are_never_followed() {
    let raw = "lockfileVersion: '9.0'\npackages:\n  '@s/a@1.0.0':\n    resolution: {integrity: x}\n  b@2.0.0(c@1.0.0):\n    resolution: {integrity: y}\n";
    assert_eq!(
        seen(raw, &pnpm(raw).expect("reads")),
        vec![
            ("@s/a".into(), "1.0.0".into(), "@s/a@1.0.0".into()),
            ("b".into(), "2.0.0".into(), "b@2.0.0(c@1.0.0)".into()),
        ]
    );
    // An anchor, an alias, a tag, a key twice, a mapping as a key.
    for (bad, needle) in [
        ("  a@1.0.0: &x {resolution: {integrity: x}}\n", "&x"),
        ("  a@1.0.0: {resolution: {integrity: x}}\n  b@1.0.0: *x\n", "*x"),
        ("  a@1.0.0: !!map {resolution: {integrity: x}}\n", "!!map"),
        ("  a@1.0.0: {}\n  a@1.0.0: {}\n", "a@1.0.0: {}\n  a"),
        ("  ? {a: 1}\n  : {}\n", "{a: 1}"),
    ] {
        let raw = format!("{PNPM_HEAD}{bad}");
        let mut want = at(&raw, needle);
        if needle.starts_with("a@1.0.0: {}") {
            want += u64::try_from("a@1.0.0: {}\n  ".len()).expect("fits");
        }
        assert_eq!(broken_at(pnpm(&raw)), want, "{bad:?}");
    }
}

#[test]
fn pnpm_broken_entries_are_malformed_where_they_break() {
    // No lockfileVersion: not a lockfile pnpm wrote.
    assert_eq!(broken_at(pnpm("packages:\n  a@1.0.0: {}\n")), 0);
    // An entry that is not a mapping, a key with no version, a name that is no npm name.
    for (entry, needle) in [
        ("  a@1.0.0: x\n", "x\n"),
        ("  a: {}\n", "a: {}"),
        ("  '@s@1.0.0': {}\n", "@s@1.0.0"),
        ("  a@1.0.0: {version: [1]}\n", "[1]"),
    ] {
        let raw = format!("{PNPM_HEAD}{entry}");
        assert_eq!(broken_at(pnpm(&raw)), at(&raw, needle), "{entry:?}");
    }
    // The entry's own name and version win over its key; a key with a
    // protocol and no version field names no version (Q-E11); a name that is
    // not npm's shape is malformed.
    let raw = format!(
        "{PNPM_HEAD}  a@1.0.0:\n    name: b\n    version: 2.0.0\n  c@https://x.test/c.tgz:\n    resolution: {{tarball: https://x.test/c.tgz}}\n"
    );
    assert_eq!(
        seen(&raw, &pnpm(&raw).expect("reads")),
        vec![("b".into(), "2.0.0".into(), "a@1.0.0".into())]
    );
    for key in ["a/b@1.0.0", "'@/b@1.0.0'", "'@s/@1.0.0'"] {
        let raw = format!("{PNPM_HEAD}  {key}: {{}}\n");
        assert_eq!(broken_at(pnpm(&raw)), at(&raw, key.trim_matches('\'')), "{key}");
    }
    // packages that is not a mapping.
    assert_eq!(broken_at(pnpm("lockfileVersion: '9.0'\npackages: [a]\n")), 33);
    // Empty documents and an empty packages give nothing.
    assert_eq!(pnpm("").expect("reads"), vec![]);
    assert_eq!(pnpm("lockfileVersion: '9.0'\npackages:\n").expect("reads"), vec![]);
}

#[test]
fn pnpm_and_berry_budgets() {
    let deep = format!("{PNPM_HEAD}  a@1.0.0: {}{}\n", "{b: ".repeat(70), "}".repeat(70));
    assert_eq!(pnpm(&deep), Err(ExtractError::LimitExceeded(LimitKind::Depth)));
    let ceiling = Limits {
        max_depth: 1_000,
        ..LIMITS
    };
    assert_eq!(
        extract(&PnpmLock, "pnpm-lock.yaml", deep.as_bytes(), &ceiling),
        Err(ExtractError::LimitExceeded(LimitKind::Depth)),
        "the ceiling holds whatever the budget says"
    );
    let _ = PARSER_DEPTH_CEILING;
    let small = Limits { max_nodes: 7, ..LIMITS };
    let raw = format!("{PNPM_HEAD}  a@1.0.0: {{}}\n");
    // Root map, 2 keys, the version, packages map, a key, its value: 7 nodes.
    assert_eq!(
        extract(&PnpmLock, "pnpm-lock.yaml", raw.as_bytes(), &small).map(|f| f.len()),
        Ok(1)
    );
    let smaller = Limits { max_nodes: 6, ..LIMITS };
    assert_eq!(
        extract(&PnpmLock, "pnpm-lock.yaml", raw.as_bytes(), &smaller),
        Err(ExtractError::LimitExceeded(LimitKind::Nodes))
    );
    let bytes = Limits {
        max_bytes: 10,
        ..LIMITS
    };
    assert_eq!(
        extract(&YarnLock, "yarn.lock", b"a@1:\n  version \"1\"\n", &bytes),
        Err(ExtractError::LimitExceeded(LimitKind::Bytes))
    );
    let berry = "__metadata:\n  version: 8\na@npm:1:\n  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n";
    assert_eq!(yarn(berry).map(|f| f.len()), Ok(1));
    let lines = Limits { max_nodes: 2, ..LIMITS };
    assert_eq!(
        extract(
            &YarnLock,
            "yarn.lock",
            b"a@1:\n  version \"1\"\nb@1:\n  version \"1\"\n",
            &lines
        ),
        Err(ExtractError::LimitExceeded(LimitKind::Nodes)),
        "every v1 line that is not blank or a comment counts"
    );
}

#[test]
fn yarn_v1_spans_are_the_entry_header() {
    let raw =
        "# yarn lockfile v1\n\n\"@s/a@^1\", \"@s/a@^1.1\":\n  version \"1.2.0\"\n\nb@npm:c@^2:\n  version \"2.0.0\"\n";
    assert_eq!(
        seen(raw, &yarn(raw).expect("reads")),
        vec![
            ("@s/a".into(), "1.2.0".into(), "\"@s/a@^1\", \"@s/a@^1.1\"".into()),
            ("c".into(), "2.0.0".into(), "b@npm:c@^2".into()),
        ]
    );
}

/// The #99 re-review: an `npm:` alias with no `@range` is a package name or a
/// range of the entry's own name, never a range reported as a name.
#[test]
fn yarn_v1_npm_ranges_are_not_package_names() {
    for range in [
        "^1.0.0",
        "~1.2.3",
        ">=1.0.0",
        "*",
        ">=1.0.0 <2.0.0",
        "^1 || ^2",
        "1",
        "1.2",
        "v1.2.3",
        "1.x",
        "1.2.X",
        "1.2.3",
        "1.2.3-rc.1",
        "1.2.3+build",
    ] {
        let raw = format!("# yarn lockfile v1\n\n\"same@npm:{range}\":\n  version \"1.9.9\"\n");
        let got = seen(&raw, &yarn(&raw).expect("reads"));
        assert_eq!(got.len(), 1, "{range}");
        assert_eq!((got[0].0.as_str(), got[0].1.as_str()), ("same", "1.9.9"), "{range}");
    }
    for name in [
        "jose",
        "@peculiar/x509",
        "JSONStream",
        "7zip-min",
        "2-thenable",
        "lodash.merge",
        "my_pkg",
    ] {
        let raw = format!("# yarn lockfile v1\n\n\"same@npm:{name}\":\n  version \"1.9.9\"\n");
        let got = seen(&raw, &yarn(&raw).expect("reads"));
        assert_eq!(got.len(), 1, "{name}");
        assert_eq!((got[0].0.as_str(), got[0].1.as_str()), (name, "1.9.9"), "{name}");
    }
}

/// The #99 review: blanks a hand edit leaves, which yarn 1 trims.
#[test]
fn yarn_v1_hand_edited_blanks_are_read() {
    let raw = "# yarn lockfile v1\n\njose@^5.0.0:  \n  version   \"5.9.6\"\n";
    assert_eq!(
        seen(raw, &yarn(raw).expect("reads")),
        vec![("jose".into(), "5.9.6".into(), "jose@^5.0.0".into())]
    );
}

#[test]
fn yarn_broken_entries_are_malformed_where_they_break() {
    for (raw, needle) in [
        ("a@1:\n  resolved \"x\"\n", "a@1"),                           // no version
        ("a@1:\n  version \"1\"\n  version \"2\"\n", "  version \"2"), // a version twice
        ("\"a@1:\n  version \"1\"\n", "\"a@1"),                        // an open quote
        ("a@1\n  version \"1\"\n", "a@1"),                             // a header with no colon
        ("  version \"1\"\na@1:\n", "  version"),                      // a field before any entry
        ("    a \"1\"\na@1:\n", "    a"),                              // a block line before any entry
        ("a@1:\n\tversion \"1\"\n", "\tversion"),                      // a tab
        ("a@1:\n  version 1 2\n", "  version"),                        // a value with a space
        ("@s@1:\n  version \"1\"\n", "@s@1"),                          // no npm name
    ] {
        assert_eq!(broken_at(yarn(raw)), at(raw, needle), "{raw:?}");
    }
    // Berry: a second document, an entry without resolution or version, an anchor.
    let meta = "__metadata:\n  version: 8\n";
    for (rest, needle) in [
        ("---\nb: 1\n", "b: 1"),
        ("a@npm:1:\n  version: 1.0.0\n", "a@npm:1"),
        ("a@npm:1:\n  resolution: \"a@npm:1.0.0\"\n", "a@npm:1"),
        ("a@npm:1: &x\n  version: 1.0.0\n", "&x"),
    ] {
        let raw = format!("{meta}{rest}");
        assert_eq!(broken_at(yarn(&raw)), at(&raw, needle), "{rest:?}");
    }
}

/// A file name each extractor of [`EXTRACTORS`] accepts, in the same order.
const NAMES: [&str; 10] = [
    "package-lock.json",
    "Cargo.lock",
    "go.mod",
    "poetry.lock",
    "uv.lock",
    "pylock.toml",
    "Pipfile.lock",
    "requirements.txt",
    "pnpm-lock.yaml",
    "yarn.lock",
];

/// Every extractor reads `raw` twice, with the same answer.
fn every(raw: &[u8]) {
    assert_eq!(EXTRACTORS.len(), NAMES.len());
    for (x, rel) in EXTRACTORS.iter().zip(NAMES) {
        let first = extract(*x, rel, raw, &LIMITS);
        assert_eq!(extract(*x, rel, raw, &LIMITS), first, "deterministic");
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn arbitrary_bytes_never_panic(raw in proptest::collection::vec(any::<u8>(), 0..512)) {
        every(&raw);
    }

    #[test]
    fn mutated_probes_never_panic(
        seed in 0..64_usize,
        edits in proptest::collection::vec((any::<usize>(), any::<u8>()), 1..8),
    ) {
        let seeds = probe_seeds();
        let mut raw = seeds[seed % seeds.len()].clone();
        for (at, byte) in edits {
            let i = at % raw.len();
            raw[i] = byte;
        }
        every(&raw);
    }

    #[test]
    fn structural_bytes_never_panic(raw in "[{}\\[\\]\":,a-z0-9 \\\\n@/._-]{0,200}") {
        every(raw.as_bytes());
    }
}
