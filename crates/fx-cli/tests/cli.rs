//! `fx scan`, `fx explain`, `fx schema` and the exit codes, on the config
//! probes (QUEUE A-11: the report digest is reproducible).

use fx_cli::{
    CBOM_FILE, CliError, FINDINGS_JSON_FILE, MANIFEST_FILE, SARIF_FILE, ScanOptions, explain, scan, schema, verify,
};
use fx_core::{Date, Digest256, FindingsDocument};
use serde_json::Value;
use std::collections::BTreeMap;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};

fn probes() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../probes/config/pos")
}

/// A fresh folder for one test.
fn temp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("fx-cli-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create a temp folder");
    dir
}

fn opts(threads: usize) -> ScanOptions {
    ScanOptions {
        threads: NonZeroUsize::new(threads).expect("above 0"),
        as_of: Date::new("2026-12-11").expect("a date"),
    }
}

fn manifest(out: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(out.join(MANIFEST_FILE)).expect("manifest.json")).expect("JSON")
}

fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).expect("create");
    for e in std::fs::read_dir(from).expect("read") {
        let e = e.expect("an entry");
        let target = to.join(e.file_name());
        if e.file_type().expect("a type").is_dir() {
            copy_tree(&e.path(), &target);
        } else {
            std::fs::copy(e.path(), target).expect("copy");
        }
    }
}

#[test]
fn the_report_digest_is_the_same_at_one_and_four_threads() {
    let t = temp("threads");
    let (a, b) = (t.join("one"), t.join("four"));
    let one = scan(&probes(), &a, &opts(1)).expect("scan, 1 thread");
    let four = scan(&probes(), &b, &opts(4)).expect("scan, 4 threads");
    assert!(
        one.assessment.counts.facts > 0 && !one.assessment.findings.is_empty(),
        "the probes give facts and findings"
    );
    assert_eq!(one.report_digest, four.report_digest);
    for f in ["facts.ndjson", "skipped.ndjson", "findings.ndjson", "inventory.csv"] {
        assert_eq!(
            std::fs::read(a.join(f)).expect("a"),
            std::fs::read(b.join(f)).expect("b"),
            "{f}"
        );
    }
    let (ma, mb) = (manifest(&a), manifest(&b));
    assert_eq!(ma["digested"], mb["digested"]);
    // The canonical form has sorted keys: serde_json without `preserve_order`.
    let keys: Vec<&String> = ma["digested"].as_object().expect("an object").keys().collect();
    assert!(keys.is_sorted() && keys.len() > 5, "{keys:?}");
    // Every extractor and its version, pinned so a change is made on purpose
    // and reviewed: the manifest records them (GA-31: `version -> 0` lived).
    let extractors: Vec<(&str, u64)> = ma["digested"]["extractors"]
        .as_array()
        .expect("extractors")
        .iter()
        .map(|x| (x["id"].as_str().expect("id"), x["version"].as_u64().expect("version")))
        .collect();
    assert_eq!(
        extractors,
        [
            ("deps-npm", 3),
            ("deps-cargo", 3),
            ("deps-go", 3),
            ("deps-poetry", 3),
            ("deps-uv", 3),
            ("deps-pylock", 3),
            ("deps-pipfile", 3),
            ("deps-requirements", 3),
            ("deps-pnpm", 4),
            ("deps-yarn", 4),
            ("config-nginx", 3),
            ("config-apache", 3),
            ("config-haproxy", 3),
            ("config-openssl", 3),
            ("config-ssh", 3),
            ("config-strongswan", 2),
            ("config-java-security", 2),
            ("config-spring-ssl", 2),
            ("config-kubernetes", 2),
            ("x509-cert", 5),
            ("x509-key", 5),
            ("lang-js", 3),
            ("lang-java", 2),
            ("lang-python", 2),
            ("lang-go", 2),
        ]
    );
    assert_ne!(
        ma["environment"], mb["environment"],
        "the thread count is recorded, outside the digest"
    );
    // The digest is the SHA-256 of the compact `digested` object, as stated.
    let canonical = serde_json::to_string(&ma["digested"]).expect("compact");
    assert_eq!(ma["report_digest"], Digest256::of(canonical.as_bytes()).to_hex());
    assert_eq!(ma["report_digest"], one.report_digest);
    // Each output's hash in the manifest is the file's.
    for o in ma["digested"]["outputs"].as_array().expect("outputs") {
        let file = a.join(o["file"].as_str().expect("a name"));
        assert_eq!(o["sha256"], Digest256::of(&std::fs::read(file).expect("read")).to_hex());
    }
    let _ = std::fs::remove_dir_all(t);
}

#[test]
fn the_report_digest_changes_when_an_input_or_the_date_changes() {
    let t = temp("inputs");
    let root = t.join("repo");
    copy_tree(&probes().join("nginx-listed"), &root);
    let first = scan(&root, &t.join("a"), &opts(2)).expect("scan").report_digest;
    assert_eq!(first, scan(&root, &t.join("b"), &opts(2)).expect("scan").report_digest);
    let later = ScanOptions {
        as_of: Date::new("2031-01-01").expect("a date"),
        ..opts(2)
    };
    assert_ne!(
        first,
        scan(&root, &t.join("c"), &later).expect("scan").report_digest,
        "as_of"
    );
    let conf = std::fs::read_dir(&root)
        .expect("read")
        .map(|e| e.expect("an entry").path())
        .find(|p| p.is_file())
        .expect("a file");
    let mut bytes = std::fs::read(&conf).expect("read");
    bytes.extend_from_slice(b"\n# a comment changes the bytes, so the facts' spans and digests\n");
    std::fs::write(&conf, bytes).expect("write");
    assert_ne!(
        first,
        scan(&root, &t.join("d"), &opts(2)).expect("scan").report_digest,
        "an input"
    );
    let _ = std::fs::remove_dir_all(t);
}

#[test]
fn an_output_folder_inside_the_scanned_tree_is_refused_before_anything_is_written() {
    let t = temp("inside");
    let root = t.join("repo");
    copy_tree(&probes().join("nginx-listed"), &root);
    let out = root.join("reports").join("fx");
    let err = scan(&root, &out, &opts(1)).expect_err("inside the tree");
    assert!(matches!(err, CliError::OutputFolder(_)), "{err}");
    assert!(!root.join("reports").exists(), "nothing created inside the tree");
    // The tree itself, through a relative `..` path, is refused too.
    let err = scan(&root, &root.join("..").join("repo"), &opts(1)).expect_err("the tree");
    assert!(matches!(err, CliError::OutputFolder(_)), "{err}");
    let _ = std::fs::remove_dir_all(t);
}

#[test]
fn explain_prints_the_pack_records_and_schema_the_bundle() {
    let text = explain("tls-pq-off")
        .expect("packs")
        .expect("records that tls-pq-off tests");
    let records: Value = serde_json::from_str(&text).expect("JSON");
    let records = records.as_array().expect("a list");
    assert!(!records.is_empty());
    assert!(
        records
            .iter()
            .all(|r| r["tests"].as_array().expect("tests").iter().any(|t| t == "tls-pq-off"))
    );
    let clause = records[0]["id"].as_str().expect("an id");
    let one: Value = serde_json::from_str(&explain(clause).expect("packs").expect("the clause")).expect("JSON");
    assert_eq!(one[0]["id"], clause);
    assert_eq!(explain("no-such-rule").expect("packs"), None);
    let bundle: Value = serde_json::from_str(schema()).expect("the schema is JSON");
    assert!(bundle["$defs"]["Fact"].is_object() && bundle["$defs"]["Finding"].is_object());
}

#[test]
#[expect(
    clippy::disallowed_types,
    reason = "runs the fx binary itself, never a scanned target or a tool (R11)"
)]
fn exit_codes() {
    use std::process::Command;
    let t = temp("exit");
    let fx = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_fx"))
            .args(args)
            .output()
            .expect("run fx")
    };
    let probes = probes();
    let p = probes.to_str().expect("a UTF-8 path");
    let gate = scan(&probes, &t.join("lib"), &opts(1))
        .expect("scan")
        .non_compliant_in_production();
    assert!(
        gate > 0,
        "the probes hold non-compliant production findings, so the gate can fail"
    );
    let out = |name: &str| t.join(name).to_str().expect("a UTF-8 path").to_owned();
    let failed = fx(&[
        "scan",
        p,
        "--out",
        &out("a"),
        "--as-of",
        "2026-12-11",
        "--fail-on",
        "non-compliant",
    ]);
    assert_eq!(
        failed.status.code(),
        Some(2),
        "{}",
        String::from_utf8_lossy(&failed.stderr)
    );
    let stderr = String::from_utf8_lossy(&failed.stderr);
    assert!(
        stderr.contains(&format!(
            "policy failed: {gate} non-compliant findings in production code"
        )),
        "{stderr}"
    );
    let stdout = String::from_utf8_lossy(&failed.stdout);
    assert!(
        stdout.contains("Non-compliant in production code") && !stdout.contains('\u{1b}'),
        "{stdout}"
    );
    // For agents: one JSON document on stdout, and the same policy result.
    let doc = fx(&[
        "--format",
        "json",
        "scan",
        p,
        "--out",
        &out("j"),
        "--as-of",
        "2026-12-11",
        "--fail-on",
        "non-compliant",
    ]);
    assert_eq!(doc.status.code(), Some(2));
    let v: Value = serde_json::from_slice(&doc.stdout).expect("stdout is one JSON document");
    assert_eq!(v["policy"]["failed"], true);
    assert_eq!(v["policy"]["non_compliant_in_production"], gate);
    assert_eq!(v["report_digest"], manifest(&t.join("j"))["report_digest"]);
    let by_rule: u64 = v["rules"]
        .as_array()
        .expect("rules")
        .iter()
        .map(|r| r["non_compliant"].as_u64().expect("a count"))
        .sum();
    assert_eq!(by_rule, v["findings"]["non_compliant"].as_u64().expect("a count"));
    // Verify: intact, then with --expect, then after a one-byte change.
    let j = t.join("j");
    let jp = j.to_str().expect("a UTF-8 path");
    let digest = v["report_digest"].as_str().expect("a digest");
    assert_eq!(fx(&["verify", jp]).status.code(), Some(0));
    assert_eq!(fx(&["verify", jp, "--expect", digest]).status.code(), Some(0));
    assert_eq!(
        fx(&["verify", jp, "--expect", &digest.to_ascii_uppercase()])
            .status
            .code(),
        Some(0)
    );
    assert_eq!(fx(&["verify", jp, "--expect", &"0".repeat(64)]).status.code(), Some(1));
    let findings = j.join("findings.ndjson");
    let mut bytes = std::fs::read(&findings).expect("read");
    bytes[10] ^= 1;
    std::fs::write(&findings, bytes).expect("write");
    let tampered = fx(&["verify", jp]);
    assert_eq!(tampered.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&tampered.stderr).contains("findings.ndjson: changed since the scan"));
    let rules: Value = serde_json::from_slice(&fx(&["--format", "json", "rules"]).stdout).expect("JSON");
    let rules = rules.as_array().expect("a list");
    let runs = rules.iter().filter(|r| r["implemented"] == true).count();
    assert_eq!(
        runs,
        fx_assess::IMPLEMENTED.len(),
        "every implemented rule is tested by a pack clause"
    );
    assert!(
        rules
            .iter()
            .all(|r| r["implemented"] == true || r["waiting_on"].is_string()),
        "a rule that does not run says why"
    );
    assert_eq!(
        fx(&["scan", p, "--out", &out("b"), "--as-of", "2026-12-11"])
            .status
            .code(),
        Some(0)
    );
    let again = fx(&["scan", p, "--out", &out("b"), "--as-of", "2026-12-11"]);
    assert_eq!(
        again.status.code(),
        Some(1),
        "an earlier scan's outputs are never overwritten"
    );
    // Not even one file: a stray manifest.json alone stops the scan before any work.
    std::fs::create_dir_all(t.join("e")).expect("create");
    std::fs::write(t.join("e").join("manifest.json"), b"keep").expect("write");
    let stray = fx(&["scan", p, "--out", &out("e"), "--as-of", "2026-12-11"]);
    assert_eq!(stray.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&stray.stderr).contains("already exists"));
    assert_eq!(std::fs::read(t.join("e").join("manifest.json")).expect("read"), b"keep");
    assert!(!t.join("e").join("facts.ndjson").exists(), "refused before any work");
    assert_eq!(
        fx(&["scan", p, "--out", &out("c")]).status.code(),
        Some(1),
        "no --as-of"
    );
    assert_eq!(
        fx(&["scan", p, "--out", &out("d"), "--as-of", "2026-13-40"])
            .status
            .code(),
        Some(1)
    );
    assert_eq!(fx(&["explain", "no-such-rule"]).status.code(), Some(1));
    // In JSON mode an error is a JSON document on stdout too (GA-30).
    let e = fx(&["--format", "json", "explain", "no-such-rule"]);
    assert_eq!(e.status.code(), Some(1));
    let v: Value = serde_json::from_slice(&e.stdout).expect("stdout is one JSON document");
    assert_eq!(v["error"]["kind"], "run");
    assert!(
        v["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("no-such-rule"))
    );
    // `--threads` takes digits only (GA-35).
    for bad in ["+4", "-4", " 4", "4 ", "0", "1025", ""] {
        let r = fx(&["scan", p, "--out", &out("t"), "--as-of", "2026-12-11", "--threads", bad]);
        assert_eq!(r.status.code(), Some(1), "--threads {bad:?}");
    }
    assert!(!t.join("t").exists());
    let missing = fx(&[
        "scan",
        &out("no-such-folder"),
        "--out",
        &out("m"),
        "--as-of",
        "2026-12-11",
    ]);
    assert_eq!(missing.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&missing.stderr).contains("folder to scan"));
    assert!(!t.join("m").exists());
    assert_eq!(fx(&["explain", "tls-pq-off"]).status.code(), Some(0));
    assert_eq!(fx(&["schema"]).status.code(), Some(0));
    assert_eq!(fx(&["--version"]).status.code(), Some(0));
    let _ = std::fs::remove_dir_all(t);
}

#[test]
fn verify_finds_every_kind_of_change() {
    let t = temp("verify");
    let out = t.join("o");
    let s = scan(&probes(), &out, &opts(2)).expect("scan");
    let v = verify(&out, Some(&s.report_digest)).expect("verify");
    assert!(v.problems.is_empty(), "{:?}", v.problems);
    assert_eq!((v.outputs, v.report_digest.as_str()), (7, s.report_digest.as_str()));

    // findings.json (ADR-0010) reads back strictly and agrees with the scan.
    let doc: FindingsDocument =
        serde_json::from_slice(&std::fs::read(out.join(FINDINGS_JSON_FILE)).expect("read")).expect("strict read");
    assert_eq!(doc.check(), Ok(()));
    assert_eq!(doc.findings, s.assessment.findings);
    assert_eq!(doc.counts.facts, s.assessment.counts.facts);
    assert_eq!(
        doc.counts
            .rules
            .iter()
            .map(|(r, c)| (r.clone(), c.judged))
            .collect::<BTreeMap<_, _>>(),
        s.assessment.counts.judged
    );
    assert_eq!(doc.as_of.as_str(), "2026-12-11");

    // The CBOM and SARIF (A-09): one result per finding, in order; one
    // occurrence per fact the CBOM lists.
    let read =
        |name: &str| -> Value { serde_json::from_slice(&std::fs::read(out.join(name)).expect("read")).expect("json") };
    let sarif = read(SARIF_FILE);
    let results = sarif["runs"][0]["results"].as_array().expect("results");
    let fingerprints: Vec<&str> = results
        .iter()
        .map(|r| r["partialFingerprints"][fx_report::FINGERPRINT].as_str().expect("id"))
        .collect();
    let ids: Vec<String> = s.assessment.findings.iter().map(|f| f.id.to_string()).collect();
    assert_eq!(fingerprints, ids);
    let cbom = read(CBOM_FILE);
    assert_eq!(cbom["specVersion"], "1.7");
    let occurrences: usize = cbom["components"]
        .as_array()
        .expect("components")
        .iter()
        .map(|c| c["evidence"]["occurrences"].as_array().map_or(0, Vec::len))
        .sum();
    // Each crypto use, certificate and dependency once; each version a
    // versions, min-version or max-version setting names once; nothing else.
    let facts_text = std::fs::read_to_string(out.join("facts.ndjson")).expect("facts");
    let want: usize = facts_text
        .lines()
        .map(|line| {
            let p = &serde_json::from_str::<Value>(line).expect("fact")["payload"];
            match (p["kind"].as_str(), p["setting"].as_str()) {
                (Some("crypto-use" | "certificate" | "dependency"), _) => 1,
                (Some("protocol-setting"), Some("versions" | "min-version" | "max-version")) => {
                    p["versions"].as_array().map_or(0, Vec::len)
                }
                _ => 0,
            }
        })
        .sum();
    assert!(want > 0, "the fixture has facts the CBOM lists");
    assert_eq!(occurrences, want);

    // Every output is in the manifest: a change to any one is found.
    for name in [
        "facts.ndjson",
        "skipped.ndjson",
        "findings.ndjson",
        FINDINGS_JSON_FILE,
        "inventory.csv",
        CBOM_FILE,
        SARIF_FILE,
    ] {
        let path = out.join(name);
        let bytes = std::fs::read(&path).expect("read");
        std::fs::write(&path, [&bytes[..], b" "].concat()).expect("write");
        let v = verify(&out, None).expect("verify");
        assert!(
            v.problems
                .iter()
                .any(|p| p.starts_with(&format!("{name}: changed since the scan"))),
            "{name}: {:?}",
            v.problems
        );
        std::fs::write(&path, &bytes).expect("write");
    }

    // A version 2 manifest lists five outputs: refused, never misread.
    let path = out.join(MANIFEST_FILE);
    let original = std::fs::read_to_string(&path).expect("read");
    assert_eq!(original.matches("\"manifest_version\": 3,").count(), 1);
    std::fs::write(
        &path,
        original.replace("\"manifest_version\": 3,", "\"manifest_version\": 2,"),
    )
    .expect("write");
    let e = verify(&out, None).expect_err("version 1");
    assert!(e.to_string().contains("manifest_version is 2, not 3"), "{e}");
    std::fs::write(&path, &original).expect("write");

    // A changed manifest field changes the digest its contents give.
    let path = out.join(MANIFEST_FILE);
    let original = std::fs::read_to_string(&path).expect("read");
    std::fs::write(
        &path,
        original.replace("\"as_of\": \"2026-12-11\"", "\"as_of\": \"2026-12-12\""),
    )
    .expect("write");
    let v = verify(&out, None).expect("verify");
    assert!(
        v.problems
            .iter()
            .any(|p| p.starts_with("report digest: the manifest says")),
        "{:?}",
        v.problems
    );

    // A manifest rewritten consistently passes alone, but not against the recorded digest.
    let mut m: Value = serde_json::from_str(&original).expect("JSON");
    m["digested"]["as_of"] = Value::from("2026-12-12");
    m["report_digest"] =
        Value::from(Digest256::of(serde_json::to_string(&m["digested"]).expect("compact").as_bytes()).to_hex());
    // In the form `scan` writes: pretty, ending in a newline.
    std::fs::write(&path, serde_json::to_string_pretty(&m).expect("pretty") + "\n").expect("write");
    assert!(verify(&out, None).expect("verify").problems.is_empty());
    let v = verify(&out, Some(&s.report_digest)).expect("verify");
    assert!(
        v.problems.iter().any(|p| p.starts_with("report digest: expected")),
        "{:?}",
        v.problems
    );

    // An output listed under another name, or missing, is reported, and only
    // the seven known outputs are ever opened.
    std::fs::write(
        &path,
        original.replace("\"file\": \"inventory.csv\"", "\"file\": \"../../secret\""),
    )
    .expect("write");
    let v = verify(&out, None).expect("verify");
    assert!(
        v.problems
            .iter()
            .any(|p| p == "inventory.csv: not listed in the manifest"),
        "{:?}",
        v.problems
    );
    std::fs::write(&path, &original).expect("write");
    std::fs::remove_file(out.join("skipped.ndjson")).expect("remove");
    let v = verify(&out, None).expect("verify");
    assert!(
        v.problems.iter().any(|p| p.starts_with("skipped.ndjson:")),
        "{:?}",
        v.problems
    );
    let _ = std::fs::remove_dir_all(t);
}

/// A-43 (audit GA-03, GA-04, GA-35): `verify` reads only regular files,
/// never through a link, and only a manifest in the form `scan` writes.
#[test]
fn verify_reads_only_what_scan_wrote() {
    let t = temp("verify-strict");
    let out = t.join("out");
    let digest = scan(&probes(), &out, &opts(1)).expect("scan").report_digest;
    assert!(verify(&out, Some(&digest)).expect("verify").problems.is_empty());
    let manifest_path = out.join(MANIFEST_FILE);
    let text = std::fs::read_to_string(&manifest_path).expect("read");
    let problems = |text: &str, expect: Option<&str>| {
        std::fs::write(&manifest_path, text).expect("write");
        verify(&out, expect).expect("verify").problems
    };

    // A forged `counts` before the real one: serde_json keeps the last, so
    // the digest matches, while a first-key reader sees the forgery.
    let real = "    \"counts\": {";
    assert_eq!(text.matches(real).count(), 1);
    let forged = text.replacen(real, &format!("    \"counts\": {{ \"findings\": 0 }},\n{real}"), 1);
    let p = problems(&forged, Some(&digest));
    assert_eq!(p.len(), 1, "{p:?}");
    assert!(p[0].contains("not in the form fx writes"), "{p:?}");

    // A stripped `digested` with its digest recomputed: consistent, but not
    // what `scan` writes. An extra key at the top likewise.
    let mut m: Value = serde_json::from_str(&text).expect("JSON");
    m["digested"].as_object_mut().expect("object").remove("engine");
    let stripped = serde_json::to_string(&m["digested"]).expect("JSON");
    m["report_digest"] = Value::from(Digest256::of(stripped.as_bytes()).to_hex());
    let p = problems(&(serde_json::to_string_pretty(&m).expect("JSON") + "\n"), None);
    assert!(p.iter().any(|x| x.starts_with("digested: holds the keys")), "{p:?}");
    let mut m: Value = serde_json::from_str(&text).expect("JSON");
    m["note"] = Value::from("extra");
    let p = problems(&(serde_json::to_string_pretty(&m).expect("JSON") + "\n"), None);
    assert!(
        p.iter().any(|x| x.starts_with("manifest.json: holds the keys")),
        "{p:?}"
    );

    // Too large, cut inside a character: the size error, not a UTF-8 one.
    let mut big = "a".repeat(16 << 20);
    big.push('é');
    std::fs::write(&manifest_path, big).expect("write");
    let err = verify(&out, None).expect_err("too large");
    assert!(err.to_string().contains("larger than 16 MiB"), "{err}");
    std::fs::write(&manifest_path, &text).expect("write");
    assert!(verify(&out, Some(&digest)).expect("verify").problems.is_empty());

    // The manifest itself swapped for a link: never followed.
    std::fs::rename(&manifest_path, t.join("manifest-kept")).expect("move");
    let linked = {
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(t.join("manifest-kept"), &manifest_path).is_ok()
        }
        #[cfg(windows)]
        {
            std::os::windows::fs::symlink_file(t.join("manifest-kept"), &manifest_path).is_ok()
        }
    };
    if linked {
        let err = verify(&out, None).expect_err("a link");
        assert!(err.to_string().starts_with("manifest.json: "), "{err}");
        std::fs::remove_file(&manifest_path).expect("remove the link");
    }
    std::fs::rename(t.join("manifest-kept"), &manifest_path).expect("move back");

    // An output swapped for a folder is refused, not read.
    let findings = out.join("findings.ndjson");
    std::fs::rename(&findings, t.join("kept")).expect("move");
    std::fs::create_dir(&findings).expect("folder");
    let p = verify(&out, None).expect("verify").problems;
    assert!(p.iter().any(|x| x.starts_with("findings.ndjson: read back:")), "{p:?}");
    std::fs::remove_dir(&findings).expect("remove");
    std::fs::rename(t.join("kept"), &findings).expect("move back");

    // An output swapped for a link to a file outside: the open never follows
    // it, so the file's hash and size are never shown.
    let secret = t.join("secret.txt");
    std::fs::write(&secret, b"not for verify").expect("write");
    let secret_sha = Digest256::of(b"not for verify").to_hex();
    let facts_file = out.join("facts.ndjson");
    std::fs::rename(&facts_file, t.join("facts-kept")).expect("move");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&secret, &facts_file).expect("link");
    #[cfg(windows)]
    if std::os::windows::fs::symlink_file(&secret, &facts_file).is_err() {
        eprintln!("skipped: this account cannot create symbolic links");
        let _ = std::fs::remove_dir_all(t);
        return;
    }
    let p = verify(&out, None).expect("verify").problems;
    assert!(p.iter().any(|x| x.starts_with("facts.ndjson: read back:")), "{p:?}");
    assert!(
        p.iter().all(|x| !x.contains(&secret_sha) && !x.contains("14 bytes")),
        "{p:?}"
    );
    let _ = std::fs::remove_dir_all(t);
}

/// A-43 (audit GA-05, GA-30): the folder to scan is checked first, and the
/// output folder is checked without trailing separators and, on Unix, by
/// file identity.
#[test]
fn a_bad_folder_to_scan_or_a_linked_output_folder_is_refused() {
    let t = temp("out-rules");
    std::fs::write(t.join("a-file"), b"x").expect("write");
    for root in [t.join("missing"), t.join("a-file")] {
        let out = t.join("never");
        let err = scan(&root, &out, &opts(1)).expect_err("not a folder");
        assert!(matches!(err, CliError::InputFolder(_)), "{err}");
        assert!(!out.exists(), "refused before --out is created");
    }

    // The root spelled in another case: refused where the file system
    // ignores case, allowed where it does not.
    let repo = t.join("Repo");
    std::fs::create_dir_all(&repo).expect("create");
    std::fs::write(repo.join("nginx.conf"), b"ssl_protocols TLSv1.3;\n").expect("write");
    let other = t.join("REPO");
    let r = scan(&repo, &other.join("out"), &opts(1));
    if std::fs::metadata(&other).is_ok_and(|m| m.is_dir()) && !other.join("out").exists() {
        assert!(matches!(r, Err(CliError::OutputFolder(_))), "{r:?}");
    } else {
        assert!(r.is_ok(), "{r:?}");
    }

    // `link/`: the trailing separator does not hide the link.
    let target = t.join("target");
    std::fs::create_dir_all(&target).expect("create");
    let link = t.join("link");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&target, &link).expect("link");
    #[cfg(windows)]
    if std::os::windows::fs::symlink_dir(&target, &link).is_err() {
        eprintln!("skipped: this account cannot create symbolic links");
        let _ = std::fs::remove_dir_all(t);
        return;
    }
    for out in [
        link.clone(),
        PathBuf::from(format!("{}{}", link.display(), std::path::MAIN_SEPARATOR)),
    ] {
        let err = scan(&repo, &out, &opts(1)).expect_err("a link");
        assert!(err.to_string().contains("is a symbolic link"), "{err}");
    }
    assert!(
        std::fs::read_dir(&target).expect("list").next().is_none(),
        "nothing written"
    );
    let _ = std::fs::remove_dir_all(t);
}

/// A-42 (audit GA-01, GA-02): `tls-pq-off` judges each directive's group
/// list on its own. Run through the real extractor, so the directive spans
/// it writes are what the assessment groups by.
#[test]
fn tls_pq_off_judges_each_server_block_through_the_extractor() {
    let t = temp("pq-lists");
    let root = t.join("repo");
    std::fs::create_dir_all(&root).expect("create");
    let conf = "server {\n    ssl_ecdh_curve X25519MLKEM768:X25519;\n}\nserver {\n    ssl_ecdh_curve secp384r1;\n}\nserver {\n    ssl_ecdh_curve X25519Kyber768Draft00:X25519;\n}\nserver {\n    ssl_ecdh_curve X25519MLKEM768/X25519;\n}\n";
    std::fs::write(root.join("nginx.conf"), conf).expect("write");
    scan(&root, &t.join("out"), &opts(1)).expect("scan");
    let findings = std::fs::read_to_string(t.join("out").join("findings.ndjson")).expect("findings");
    let mut got: Vec<(u64, String, usize)> = findings
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).expect("JSON"))
        .filter(|f| f["rule"] == "tls-pq-off")
        .map(|f| {
            let line = f["span"]["lines"]["start"]["line"].as_u64().expect("a line");
            let facts = f["evidence"]["facts"].as_array().expect("facts").len();
            (line, f["compliance"].as_str().expect("text").to_owned(), facts)
        })
        .collect();
    got.sort();
    // One tuple with X25519 beside the hybrid is interim; the split list is
    // compliant (A-35, ADR-0009 §3).
    let want = [
        (2, "interim", 2),
        (5, "non-compliant", 1),
        (8, "non-compliant", 2),
        (11, "compliant", 2),
    ];
    assert_eq!(got, want.map(|(l, c, n)| (l, c.to_owned(), n)));
    let _ = std::fs::remove_dir_all(t);
}
