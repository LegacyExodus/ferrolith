//! The pipeline's contract (ADR-0002, ADR-0003 D2 and D9, QUEUE A-06):
//! - any thread count, batch size, run size and fan-in gives the same bytes;
//! - those bytes are what a plain sequential loop over the plan gives;
//! - facts are sorted by id and pass `Fact::check`; the ledger is sorted;
//! - a stopped extractor keeps its facts and leaves a `partial` record;
//! - two different facts with one id fail the run; equal ones are kept once;
//! - nothing is overwritten, and a failed run leaves no output behind.

mod common;

use fx_core::{
    ByteRange, Confidence, Dependency, Digest256, DraftStep, Ecosystem, ExtractError, Extractor, ExtractorId, Fact,
    FactDraft, FactSink, FileInput, LimitKind, Limits, Outcome, PackageName, PackageVersion, Payload, Resolved,
    SkipReason, SkipRecord, StepId, UnresolvedReason,
};
use fx_intake::{Config, Plan, plan};
use fx_pipeline::{
    FACTS_FILE, Ledger, Options, PipelineError, RUNS_DIR, SKIPPED_FILE, Summary, run, run_with_progress,
};
use proptest::prelude::*;
use std::fs;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

const LIMITS: Limits = Limits {
    max_bytes: 1 << 20,
    max_depth: 100,
    max_nodes: 100_000,
};

/// Intake cap for these trees: one file above it is listed `too-large`.
const MAX_FILE: u64 = 128 * 1024;

/// A scratch directory, removed on drop. No `tempfile` dependency (R28).
struct Scratch(PathBuf);

impl Scratch {
    fn new(test: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("fx-pipeline-{}-{test}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("tree")).expect("create scratch dir");
        Self(dir)
    }

    fn tree(&self) -> PathBuf {
        self.0.join("tree")
    }

    fn write(&self, rel: &str, bytes: &[u8]) {
        let p = self.tree().join(rel);
        fs::create_dir_all(p.parent().expect("has a parent")).expect("create parent");
        fs::write(p, bytes).expect("write file");
    }

    /// A fresh, empty output folder outside the tree.
    fn out(&self) -> PathBuf {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = self.0.join(format!("out-{}", NEXT.fetch_add(1, Ordering::Relaxed)));
        fs::create_dir_all(&dir).expect("create out dir");
        dir
    }

    fn plan(&self) -> Plan {
        let config = Config {
            max_file_bytes: MAX_FILE,
            ..Config::default()
        };
        plan(&self.tree(), &config).expect("plan")
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A test extractor: one `dependency` fact per non-empty line of files whose
/// path ends with `suffix`. A line `STOP-MALFORMED` or `STOP-LIMIT` stops it
/// there; a line `BREAK` pushes two different drafts at one range, which
/// the sink refuses; a line `PANIC` panics, as a parser bug on hostile input would.
struct Lines {
    id: &'static str,
    suffix: &'static str,
    confidence: Confidence,
}

static LINES: Lines = Lines {
    id: "test-lines",
    suffix: ".lines",
    confidence: Confidence::Proven,
};

impl Extractor for Lines {
    fn id(&self) -> ExtractorId {
        ExtractorId::new(self.id).expect("a valid extractor id")
    }

    fn version(&self) -> u32 {
        1
    }

    fn accepts(&self, file: &FileInput<'_>) -> bool {
        file.is_text() && file.path().as_str().ends_with(self.suffix)
    }

    fn extract(&self, sink: &mut FactSink<'_>, _limits: &Limits) -> Result<(), ExtractError> {
        let text = sink.file().bytes();
        let mut start = 0usize;
        for line in text.split(|&b| b == b'\n') {
            let end = start + line.len();
            let range = ByteRange::new(offset(start), offset(end))?;
            match line {
                b"" => {}
                b"STOP-MALFORMED" => {
                    return Err(ExtractError::Malformed { at: offset(start) });
                }
                b"STOP-LIMIT" => return Err(ExtractError::LimitExceeded(LimitKind::Nodes)),
                b"PANIC" => panic!("the test extractor panics on purpose"),
                b"BREAK" => {
                    sink.push(self.draft(range, "break", Confidence::Proven))?;
                    sink.push(self.draft(range, "break", Confidence::Inferred))?;
                }
                _ => sink.push(self.draft(
                    range,
                    std::str::from_utf8(line).expect("test lines are UTF-8"),
                    self.confidence,
                ))?,
            }
            start = end + 1;
        }
        Ok(())
    }
}

fn offset(n: usize) -> u64 {
    u64::try_from(n).expect("an offset fits in u64")
}

impl Lines {
    fn draft(&self, range: ByteRange, version: &str, confidence: Confidence) -> FactDraft {
        FactDraft {
            range,
            payload: Payload::Dependency(Dependency {
                ecosystem: Ecosystem::Npm,
                name: PackageName::new("line").expect("a valid name"),
                version: PackageVersion::new(version).expect("a valid version"),
            }),
            context: Resolved::unknown(UnresolvedReason::NoContextSignal),
            confidence,
            derivation: vec![DraftStep {
                step: StepId::new("test.line").expect("a valid step id"),
                range: Some(range),
            }],
        }
    }
}

/// The real lockfile extractors plus [`LINES`].
fn extractors() -> Vec<&'static dyn Extractor> {
    let mut all = fx_deps::EXTRACTORS.to_vec();
    all.push(&LINES);
    all
}

fn probes_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../probes/deps")
}

fn copy_tree(from: &Path, to: &str, s: &Scratch) {
    for entry in fs::read_dir(from).expect("list probes") {
        let entry = entry.expect("entry");
        let name = entry.file_name().into_string().expect("utf-8 name");
        let rel = format!("{to}/{name}");
        if entry.file_type().expect("type").is_dir() {
            copy_tree(&entry.path(), &rel, s);
        } else {
            s.write(&rel, &fs::read(entry.path()).expect("read probe"));
        }
    }
}

/// A tree with every kind of outcome: the lockfile probes four times (real
/// facts), a broken lockfile, 40 files of 50 lines, each stop kind, a file
/// over the intake cap, plain text, and an empty file.
fn corpus(test: &str) -> Scratch {
    let s = Scratch::new(test);
    for copy in 0..4 {
        copy_tree(&probes_dir(), &format!("probes-{copy}"), &s);
    }
    for i in 0..40 {
        let body: String = (0..50).map(|j| format!("v{i}.{j}\n")).collect();
        s.write(&format!("lines/f{i:02}.lines"), body.as_bytes());
    }
    s.write("stops/malformed.lines", b"a1\na2\nSTOP-MALFORMED\na3\n");
    s.write("stops/limit.lines", b"b1\nSTOP-LIMIT\n");
    s.write("stops/broken.lines", b"c1\nBREAK\n");
    s.write("stops/crlf.lines", b"d1\r\nd2\r\n");
    s.write("stops/panic.lines", b"p1\nPANIC\n");
    s.write("stops/nfd-cafe\u{301}.lines", b"e1\nSTOP-LIMIT\n");
    s.write("big/huge.lines", &b"x\n".repeat(80 * 1024));
    s.write("broken/package-lock.json", b"{\"lockfileVersion\": 3, \"packages\": [");
    s.write("docs/readme.md", b"Nothing to extract here.\n");
    s.write("docs/empty.lines", b"");
    s
}

fn scan(s: &Scratch, p: &Plan, extractors: &[&dyn Extractor], options: &Options) -> (Summary, Vec<u8>, Vec<u8>) {
    let out = s.out();
    let summary = run(p, extractors, options, &out).expect("run");
    let facts = fs::read(out.join(FACTS_FILE)).expect("read facts");
    let skipped = fs::read(out.join(SKIPPED_FILE)).expect("read ledger");
    (summary, facts, skipped)
}

fn options(threads: usize, batch_bytes: usize, run_bytes: usize, fan_in: usize) -> Options {
    Options {
        batch_bytes,
        run_bytes,
        fan_in,
        ..Options::new(NonZeroUsize::new(threads).expect("at least one thread"), LIMITS)
    }
}

/// The reference output for this tree (tests/common).
fn sequential(p: &Plan, extractors: &[&dyn Extractor]) -> (Vec<u8>, Vec<u8>) {
    common::sequential(p, extractors, &LIMITS)
}

fn lines(bytes: &[u8]) -> Vec<&[u8]> {
    bytes.split(|&b| b == b'\n').filter(|l| !l.is_empty()).collect()
}

fn records(skipped: &[u8]) -> Vec<SkipRecord> {
    lines(skipped)
        .into_iter()
        .map(|l| serde_json::from_slice(l).expect("a skip record"))
        .collect()
}

#[test]
fn same_bytes_for_any_thread_count_and_buffer_size() {
    let s = corpus("matrix");
    let p = s.plan();
    let all = extractors();
    let (want_facts, want_skipped) = sequential(&p, &all);

    // The comparison must not be vacuous: real facts, every kind of record.
    let facts = lines(&want_facts).len();
    let skips = records(&want_skipped);
    assert!(facts > 2_000, "{facts} facts");
    for (reason, extractor) in [
        (SkipReason::TooLarge, None),
        (SkipReason::Malformed, Some("test-lines")),
        (SkipReason::LimitExceeded, Some("test-lines")),
        (SkipReason::ContractViolation, Some("test-lines")),
        (SkipReason::Malformed, Some("deps-npm")),
    ] {
        assert!(
            skips
                .iter()
                .any(|r| r.reason == reason && r.extractor.as_ref().map(|e| e.as_str()) == extractor),
            "no {reason} record for {extractor:?}"
        );
    }

    let mut inputs = None;
    for (threads, batch, run_bytes, fan_in) in [
        (1, 1 << 20, 64 << 20, 64),
        (2, 1 << 20, 64 << 20, 64),
        (4, 512, 4096, 3),
        (8, 1, 1, 2),
        (16, 64, 1024, 2),
        (3, 4096, 2048, 5),
        // A fan-in under 2 is read as 2: once from a proptest seed.
        (1, 732, 1, 0),
        (2, 1, 1, 1),
    ] {
        let o = options(threads, batch, run_bytes, fan_in);
        let (summary, got_facts, got_skipped) = scan(&s, &p, &all, &o);
        assert!(got_facts == want_facts, "facts differ: {o:?}");
        assert!(got_skipped == want_skipped, "ledger differs: {o:?}");
        assert_eq!(summary.facts, u64::try_from(facts).unwrap(), "{o:?}");
        assert_eq!(summary.skipped, u64::try_from(skips.len()).unwrap(), "{o:?}");
        let n = |keep: &dyn Fn(&SkipRecord) -> bool| u64::try_from(skips.iter().filter(|r| keep(r)).count()).unwrap();
        let ledger = Ledger {
            skipped: n(&|r| r.outcome == Outcome::Skipped),
            partial: n(&|r| r.outcome == Outcome::Partial),
            notices: n(&|r| r.outcome == Outcome::Scanned),
            contract_violations: n(&|r| r.reason == SkipReason::ContractViolation),
        };
        assert_eq!(summary.ledger, ledger, "{o:?}");
        assert!(ledger.skipped > 0 && ledger.partial > ledger.contract_violations && ledger.contract_violations > 0);
        assert_eq!(summary.planned, u64::try_from(p.files().len()).unwrap());
        assert!(summary.read > 0 && summary.read <= summary.planned);
        assert_eq!(
            *inputs.get_or_insert(summary.inputs),
            summary.inputs,
            "inputs digest: {o:?}"
        );
        if run_bytes < 4096 {
            // Tiny runs: many runs, so the merge needs more than one pass.
            assert!(
                summary.runs > u64::try_from(fan_in).unwrap() * 2,
                "{summary:?} for {o:?}"
            );
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 24, ..ProptestConfig::default() })]

    #[test]
    fn any_options_give_the_sequential_bytes(
        threads in 1usize..=12,
        batch in 1usize..=8192,
        run_bytes in 1usize..=65_536,
        fan_in in 0usize..=9,
    ) {
        let s = corpus("proptest");
        let p = s.plan();
        let (want_facts, want_skipped) = sequential(&p, &extractors());
        let (_, got_facts, got_skipped) = scan(&s, &p, &extractors(), &options(threads, batch, run_bytes, fan_in));
        prop_assert!(got_facts == want_facts);
        prop_assert!(got_skipped == want_skipped);
    }
}

#[test]
fn facts_are_sorted_and_valid_and_the_ledger_is_sorted() {
    let s = corpus("sorted");
    let p = s.plan();
    let (_, facts, skipped) = scan(&s, &p, &extractors(), &options(4, 256, 2048, 2));
    let mut last = None;
    for line in lines(&facts) {
        let fact: Fact = serde_json::from_slice(line).expect("a fact");
        fact.check().expect("a valid fact");
        assert!(last < Some(fact.id), "ids strictly increase");
        last = Some(fact.id);
    }
    let skips = records(&skipped);
    for r in &skips {
        r.check().expect("a valid record");
    }
    assert!(skips.windows(2).all(|w| w[0] < w[1]), "ledger sorted, no duplicates");
}

#[test]
fn a_stopped_extractor_keeps_its_facts_and_is_listed() {
    let s = corpus("partial");
    let p = s.plan();
    let (_, facts, skipped) = scan(&s, &p, &[&LINES], &options(2, 1, 1, 2));
    let versions_in = |path: &str| -> Vec<String> {
        lines(&facts)
            .into_iter()
            .map(|l| serde_json::from_slice::<Fact>(l).unwrap())
            .filter(|f| f.file.as_str() == path)
            .map(|f| {
                let Payload::Dependency(d) = f.payload else {
                    panic!("only dependency facts here");
                };
                d.version.as_str().to_owned()
            })
            .collect()
    };
    let mut before_stop = versions_in("stops/malformed.lines");
    before_stop.sort();
    assert_eq!(before_stop, ["a1", "a2"], "facts before the stop are kept, none after");
    assert_eq!(versions_in("stops/limit.lines"), ["b1"]);
    assert!(
        versions_in("stops/broken.lines").is_empty(),
        "a refused sink keeps nothing"
    );
    assert_eq!(
        versions_in("stops/crlf.lines").len(),
        2,
        "CRLF is read through the LF view"
    );
    assert!(
        versions_in("stops/panic.lines").is_empty(),
        "a panic keeps nothing from that file and extractor"
    );
    // An NFD name: the fact uses the NFC path, the ledger the name on disk (D14).
    assert_eq!(versions_in("stops/nfd-caf\u{e9}.lines"), ["e1"]);

    let ledger: Vec<(String, SkipReason)> = records(&skipped)
        .into_iter()
        .filter(|r| r.path.starts_with("stops/"))
        .map(|r| {
            assert_eq!(r.extractor.as_ref().map(|e| e.as_str()), Some("test-lines"));
            (r.path, r.reason)
        })
        .collect();
    assert_eq!(
        ledger,
        [
            ("stops/broken.lines".to_owned(), SkipReason::ContractViolation),
            ("stops/limit.lines".to_owned(), SkipReason::LimitExceeded),
            ("stops/malformed.lines".to_owned(), SkipReason::Malformed),
            ("stops/nfd-cafe\u{301}.lines".to_owned(), SkipReason::LimitExceeded),
            ("stops/panic.lines".to_owned(), SkipReason::ContractViolation),
        ]
    );
}

#[test]
fn equal_facts_from_two_extractors_are_kept_once_different_ones_fail() {
    static A: Lines = Lines {
        id: "test-a",
        suffix: ".twin",
        confidence: Confidence::Proven,
    };
    static SAME: Lines = Lines {
        id: "test-same",
        suffix: ".twin",
        confidence: Confidence::Proven,
    };
    static OTHER: Lines = Lines {
        id: "test-other",
        suffix: ".twin",
        confidence: Confidence::Inferred,
    };
    let s = Scratch::new("twins");
    for i in 0..30 {
        s.write(&format!("t{i:02}.twin"), format!("x{i}\ny{i}\n").as_bytes());
    }
    let p = s.plan();
    for o in [options(1, 1 << 20, 64 << 20, 64), options(4, 1, 1, 2)] {
        let (summary, facts, _) = scan(&s, &p, &[&A, &SAME], &o);
        assert_eq!(summary.facts, 60, "each fact once: {o:?}");
        assert_eq!((facts.clone(), Vec::new()), sequential(&p, &[&A]), "{o:?}");

        let out = s.out();
        let err = run(&p, &[&A, &OTHER], &o, &out).expect_err("one id, two facts");
        assert!(matches!(err, PipelineError::Collision(_)), "{err}");
        assert_eq!(
            entries(&out),
            Vec::<String>::new(),
            "a failed run leaves nothing: {o:?}"
        );
    }
}

fn entries(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .expect("list")
        .map(|e| e.expect("entry").file_name().into_string().expect("utf-8"))
        .collect();
    names.sort();
    names
}

#[test]
fn only_the_two_outputs_remain_and_nothing_is_overwritten() {
    let s = corpus("outputs");
    let p = s.plan();
    let o = options(4, 64, 512, 2);

    let out = s.out();
    run(&p, &extractors(), &o, &out).expect("run");
    assert_eq!(entries(&out), [FACTS_FILE, SKIPPED_FILE], "the runs folder is gone");

    // Each output name, already taken: the run refuses, touches nothing
    // that was there, and removes what it had created.
    for taken in [FACTS_FILE, SKIPPED_FILE, RUNS_DIR] {
        let out = s.out();
        if taken == RUNS_DIR {
            fs::create_dir(out.join(taken)).expect("make the folder");
        } else {
            fs::write(out.join(taken), b"keep").expect("write the file");
        }
        let err = run(&p, &extractors(), &o, &out).expect_err("refuses to overwrite");
        match &err {
            PipelineError::Output { path, error } => {
                assert!(path.ends_with(taken), "{err}");
                assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists, "{err}");
            }
            PipelineError::Threads(_) | PipelineError::Contract(_) | PipelineError::Collision(_) => {
                panic!("unexpected {err}")
            }
        }
        assert_eq!(entries(&out), [taken], "only what was there before");
        if taken != RUNS_DIR {
            assert_eq!(fs::read(out.join(taken)).expect("still there"), b"keep");
        }
    }
}

#[test]
fn an_empty_tree_gives_empty_outputs() {
    let s = Scratch::new("empty");
    let p = s.plan();
    let (summary, facts, skipped) = scan(&s, &p, &extractors(), &options(3, 1, 1, 2));
    assert_eq!(
        (
            summary.planned,
            summary.read,
            summary.facts,
            summary.skipped,
            summary.runs
        ),
        (0, 0, 0, 0, 0)
    );
    assert_eq!(summary.ledger, Ledger::default());
    // The empty list's digest: SHA-256 of no bytes.
    assert_eq!(
        summary.inputs.to_hex(),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert!(facts.is_empty() && skipped.is_empty());
}

/// AB-02: an extractor stops on a file whose name on disk is longer than a
/// ledger record allows (2,184 NFC characters, 4,344 on disk). The run ends
/// normally and lists the file once, by its cut and marked name.
#[cfg(windows)]
#[test]
fn a_stop_on_a_long_nfd_path_is_listed_and_the_run_goes_on() {
    let s = Scratch::new("long-nfd");
    let rel = vec!["e\u{301}".repeat(120); 18].join("/");
    s.write(&format!("{rel}/x.lines"), b"x1\nSTOP-MALFORMED\n");
    s.write("short.lines", b"s1\n");
    let p = s.plan();
    let (summary, _, skipped) = scan(&s, &p, &[&LINES], &options(2, 1, 1, 2));
    assert_eq!((summary.read, summary.facts), (2, 2));
    let ledger = records(&skipped);
    assert_eq!(ledger.len(), 1);
    assert_eq!(ledger[0].reason, SkipReason::Malformed);
    let digest = Digest256::of(format!("{rel}/x.lines").as_bytes()).to_hex();
    assert!(ledger[0].path.ends_with(&digest), "{}", ledger[0].path);
}

#[test]
fn the_inputs_digest_is_the_sha256sum_list_of_the_files_read() {
    let s = Scratch::new("inputs");
    // Written out of order, one in a folder, one text file with CRLF (digested
    // over the LF text view, D5), and one binary file (digested raw).
    s.write("b.txt", b"second\r\n");
    s.write("a/z.txt", b"first\n");
    s.write("a.txt", b"");
    s.write("c.bin", b"\x00\r\n");
    let p = s.plan();
    let (summary, _, _) = scan(&s, &p, &extractors(), &options(4, 1, 1, 2));
    let line = |bytes: &[u8], path: &str| format!("{}  {path}\n", Digest256::of(bytes).to_hex());
    let list =
        line(b"", "a.txt") + &line(b"first\n", "a/z.txt") + &line(b"second\n", "b.txt") + &line(b"\x00\r\n", "c.bin");
    assert_eq!(summary.read, 4);
    assert_eq!(summary.inputs, Digest256::of(list.as_bytes()));
}

#[test]
fn progress_counts_every_planned_file_once() {
    let s = Scratch::new("progress");
    for i in 0..40 {
        s.write(&format!("d{}/f{i}.txt", i % 3), format!("file {i}\n").as_bytes());
    }
    let p = s.plan();
    let done = std::sync::atomic::AtomicU64::new(0);
    let summary = run_with_progress(&p, &extractors(), &options(4, 1, 1, 2), &s.out(), &done).expect("run");
    assert_eq!(done.into_inner(), summary.planned);
    assert_eq!(summary.planned, 40);
}

#[test]
fn a56_lf_and_crlf_trees_give_one_inputs_digest_while_binary_stays_raw() {
    let lf = Scratch::new("a56-lf");
    lf.write("nginx.conf", b"server {\n    ssl_protocols TLSv1.2;\n}\n");
    lf.write("cert.bin", b"\x00\r\nbinary");
    let crlf = Scratch::new("a56-crlf");
    crlf.write("nginx.conf", b"server {\r\n    ssl_protocols TLSv1.2;\r\n}\r\n");
    crlf.write("cert.bin", b"\x00\r\nbinary");
    let bin_lf = Scratch::new("a56-bin-lf");
    bin_lf.write("nginx.conf", b"server {\n    ssl_protocols TLSv1.2;\n}\n");
    bin_lf.write("cert.bin", b"\x00\nbinary");

    let o = options(2, 1 << 20, 64 << 20, 64);
    let (s_lf, f_lf, sk_lf) = scan(&lf, &lf.plan(), &extractors(), &o);
    let (s_crlf, f_crlf, sk_crlf) = scan(&crlf, &crlf.plan(), &extractors(), &o);
    let (s_bin_lf, _, _) = scan(&bin_lf, &bin_lf.plan(), &extractors(), &o);

    assert_eq!(f_lf, f_crlf);
    assert_eq!(sk_lf, sk_crlf);
    assert_eq!(s_lf.inputs, s_crlf.inputs, "LF and CRLF text checkouts give one digest");
    assert_ne!(
        s_lf.inputs, s_bin_lf.inputs,
        "binary files are hashed raw, never CRLF-normalized"
    );
}

/// A-54 (audit GA-17): UTF-16 BOM files land in `skipped.ndjson` with
/// `reason = unsupported-encoding` and `outcome = skipped`, are not counted as
/// read, and produce no facts.
#[test]
fn a54_utf16_bom_files_land_in_skipped_ndjson() {
    let s = Scratch::new("a54-utf16");
    let le: Vec<u8> = [0xFFu8, 0xFE]
        .into_iter()
        .chain("cryptography==42.0.0\n".encode_utf16().flat_map(u16::to_le_bytes))
        .collect();
    let be: Vec<u8> = [0xFEu8, 0xFF]
        .into_iter()
        .chain(
            "-----BEGIN CERTIFICATE-----\n"
                .encode_utf16()
                .flat_map(u16::to_be_bytes),
        )
        .collect();
    s.write("requirements.txt", &le);
    s.write("cert.pem", &be);
    s.write("ok.lines", b"one\n");

    let p = s.plan();
    let (summary, facts, skipped) = scan(&s, &p, &[&LINES], &options(2, 1, 1, 2));
    assert_eq!(summary.planned, 3);
    assert_eq!(summary.read, 1);
    assert_eq!(summary.facts, 1);
    assert_eq!(summary.skipped, 2);
    assert_eq!(summary.ledger.skipped, 2);
    assert!(!facts.is_empty());
    let ledger = records(&skipped);
    let got: Vec<(&str, Outcome, SkipReason, bool)> = ledger
        .iter()
        .map(|r| (r.path.as_str(), r.outcome, r.reason, r.extractor.is_none()))
        .collect();
    assert_eq!(
        got,
        [
            ("cert.pem", Outcome::Skipped, SkipReason::UnsupportedEncoding, true),
            (
                "requirements.txt",
                Outcome::Skipped,
                SkipReason::UnsupportedEncoding,
                true
            ),
        ]
    );
}
