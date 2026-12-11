//! `fx scan`, `fx explain`, `fx schema` and the exit codes, on the config
//! probes (QUEUE A-11: the report digest is reproducible).

use fx_cli::{CliError, MANIFEST_FILE, ScanOptions, explain, scan, schema, verify};
use fx_core::{Date, Digest256};
use serde_json::Value;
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
    assert_eq!((v.outputs, v.report_digest.as_str()), (4, s.report_digest.as_str()));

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
    std::fs::write(&path, serde_json::to_string_pretty(&m).expect("pretty")).expect("write");
    assert!(verify(&out, None).expect("verify").problems.is_empty());
    let v = verify(&out, Some(&s.report_digest)).expect("verify");
    assert!(
        v.problems.iter().any(|p| p.starts_with("report digest: expected")),
        "{:?}",
        v.problems
    );

    // An output listed under another name, or missing, is reported, and only
    // the four known outputs are ever opened.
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

/// A-42 (audit GA-01, GA-02): `tls-pq-off` judges each directive's group
/// list on its own. Run through the real extractor, so the directive spans
/// it writes are what the assessment groups by.
#[test]
fn tls_pq_off_judges_each_server_block_through_the_extractor() {
    let t = temp("pq-lists");
    let root = t.join("repo");
    std::fs::create_dir_all(&root).expect("create");
    let conf = "server {\n    ssl_ecdh_curve X25519MLKEM768:X25519;\n}\nserver {\n    ssl_ecdh_curve secp384r1;\n}\nserver {\n    ssl_ecdh_curve X25519Kyber768Draft00:X25519;\n}\n";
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
    let want = [(2, "compliant", 2), (5, "non-compliant", 1), (8, "non-compliant", 2)];
    assert_eq!(got, want.map(|(l, c, n)| (l, c.to_owned(), n)));
    let _ = std::fs::remove_dir_all(t);
}
