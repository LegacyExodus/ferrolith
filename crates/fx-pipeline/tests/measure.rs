//! Measures the pipeline on a real tree (QUEUE A-06). Not run in CI.
//!
//! Set `FX_PIPELINE_ROOT` to the tree and `FX_PIPELINE_OUT` to an empty
//! folder outside it. Optionally set `FX_PIPELINE_THREADS` to a comma list
//! (default: 1 and every core) and `FX_PIPELINE_ORACLE=1` to also compare
//! with the plain sequential reference, which holds every fact in memory.
//! Then run
//! `cargo test -p fx-pipeline --release --test measure -- --ignored --nocapture`.
//!
//! Every thread count must give the same two files, byte for byte; the
//! digests printed are what the crate README records.

mod common;

use fx_core::{Digest256, Limits, sha256};
use fx_intake::{Config, plan};
use fx_pipeline::{FACTS_FILE, Options, SKIPPED_FILE, run};
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::time::Instant;

/// The defaults the pipeline is expected to use: intake's 4 MiB file cap.
const LIMITS: Limits = Limits {
    max_bytes: 4 << 20,
    max_depth: 64,
    max_nodes: 1_000_000,
};

fn hex(bytes: &[u8]) -> String {
    Digest256::from_bytes(sha256(bytes)).to_hex()
}

#[test]
#[ignore = "measurement; needs FX_PIPELINE_ROOT and FX_PIPELINE_OUT"]
#[expect(
    clippy::disallowed_methods,
    reason = "a manual measurement reads where to run and times the run; it never feeds an output (D4, D6)"
)]
fn measure_real_tree() {
    let root = PathBuf::from(std::env::var_os("FX_PIPELINE_ROOT").expect("set FX_PIPELINE_ROOT"));
    let out = PathBuf::from(std::env::var_os("FX_PIPELINE_OUT").expect("set FX_PIPELINE_OUT"));
    let cores = std::thread::available_parallelism().map_or(1, NonZeroUsize::get);
    let threads: Vec<usize> = std::env::var_os("FX_PIPELINE_THREADS").map_or(vec![1, cores], |list| {
        list.to_str()
            .expect("a UTF-8 list")
            .split(',')
            .map(|n| n.trim().parse().expect("a thread count"))
            .collect()
    });
    let oracle = std::env::var_os("FX_PIPELINE_ORACLE").is_some();

    let started = Instant::now();
    let p = plan(&root, &Config::default()).expect("plan");
    println!(
        "plan\t{} files to read\t{} records\t{} ms",
        p.files().len(),
        p.skipped().len(),
        started.elapsed().as_millis()
    );

    let mut digests = Vec::new();
    for (i, t) in threads.into_iter().enumerate() {
        // The pipeline never overwrites, so each run gets its own folder.
        let dir = out.join(format!("run-{i}-threads-{t}"));
        std::fs::create_dir_all(&dir).expect("create the output folder");
        let options = Options::new(NonZeroUsize::new(t).expect("at least one thread"), LIMITS);
        let started = Instant::now();
        let summary = run(&p, fx_deps::EXTRACTORS, &options, &dir).expect("run");
        let ms = started.elapsed().as_millis();
        let facts = std::fs::read(dir.join(FACTS_FILE)).expect("read facts");
        let skipped = std::fs::read(dir.join(SKIPPED_FILE)).expect("read ledger");
        println!(
            "threads {t}\t{ms} ms\tplanned {}\tread {}\tfacts {}\tskipped {}\truns {}",
            summary.planned, summary.read, summary.facts, summary.skipped, summary.runs
        );
        println!(
            "  facts.ndjson {} bytes, sha256 {}\n  skipped.ndjson {} bytes, sha256 {}",
            facts.len(),
            hex(&facts),
            skipped.len(),
            hex(&skipped)
        );
        digests.push((hex(&facts), hex(&skipped)));
    }
    assert!(digests.windows(2).all(|w| w[0] == w[1]), "thread counts disagree");

    if oracle {
        let started = Instant::now();
        let (facts, skipped) = common::sequential(&p, fx_deps::EXTRACTORS, &LIMITS);
        println!(
            "oracle\t{} ms\tfacts sha256 {}\tskipped sha256 {}",
            started.elapsed().as_millis(),
            hex(&facts),
            hex(&skipped)
        );
        let first = digests.first().expect("at least one run");
        assert_eq!(
            (hex(&facts), hex(&skipped)),
            *first,
            "the pipeline differs from the oracle"
        );
    }
}
