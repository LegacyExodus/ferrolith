//! Measures the lockfile extractors on real lockfiles (QUEUE B-04, B-04c, Q-E9).
//!
//! Set `FX_DEPS_FILES` to a file listing one lockfile path per line, and
//! optionally `FX_DEPS_DUMP` to a path for one line per fact
//! (`path TAB ecosystem TAB name TAB version TAB confidence`), then run
//! `cargo test -p fx-deps --release --test measure -- --ignored --nocapture`.
//!
//! The dump is what a second, independent implementation is compared
//! against; see the crate README.

use fx_core::{Confidence, ExtractError, FactSink, FileInput, Limits, PathClass, Payload, RelPath};
use fx_deps::EXTRACTORS;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::time::Duration;

/// The defaults the pipeline is expected to use: intake's 4 MiB file cap.
const LIMITS: Limits = Limits {
    max_bytes: 4 << 20,
    max_depth: 64,
    max_nodes: 1_000_000,
};

#[test]
#[ignore = "measurement; needs FX_DEPS_FILES"]
#[expect(
    clippy::disallowed_methods,
    reason = "a manual measurement reads its file list and times extraction; it never feeds an output (D4)"
)]
fn measure_real_lockfiles() {
    let list = std::env::var_os("FX_DEPS_FILES").expect("set FX_DEPS_FILES");
    let list = std::fs::read_to_string(list).expect("read the file list");
    let mut dump = String::new();
    let mut per: BTreeMap<String, (u32, u64, usize, Duration)> = BTreeMap::new();
    let mut errors: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut slowest = (Duration::ZERO, String::new(), 0_usize);
    for path in list.lines().filter(|l| !l.is_empty()) {
        let raw = std::fs::read(path).expect("read a lockfile");
        // The extractors look at the file name and its folder only; the path
        // is reported as listed.
        let mut parts = path.rsplit(['/', '\\']);
        let name = parts.next().unwrap();
        let rel = match parts.next() {
            Some(folder) if !folder.is_empty() && !folder.ends_with(':') => format!("{folder}/{name}"),
            Some(_) | None => name.to_owned(),
        };
        let rel = RelPath::new(&rel).unwrap();
        let file = FileInput::text(&rel, PathClass::Prod, &raw);
        let Some(x) = EXTRACTORS.iter().find(|x| x.accepts(&file)) else {
            panic!("{path}: no extractor accepts it");
        };
        let mut sink = FactSink::new(&file);
        let clock = std::time::Instant::now();
        let result: Result<_, ExtractError> = x.extract(&mut sink, &LIMITS).and_then(|()| Ok(sink.finish()?));
        let took = clock.elapsed();
        let row = per.entry(x.id().to_string()).or_default();
        row.0 += 1;
        row.1 += u64::try_from(raw.len()).unwrap();
        row.3 += took;
        if took > slowest.0 {
            slowest = (took, path.to_owned(), raw.len());
        }
        match result {
            Ok(facts) => {
                row.2 += facts.len();
                for f in &facts {
                    let Payload::Dependency(d) = &f.payload else { panic!() };
                    let confidence = match f.confidence {
                        Confidence::Proven => "proven",
                        Confidence::Inferred => "inferred",
                        Confidence::Candidate | Confidence::Unresolved { .. } | Confidence::Observed => {
                            panic!("{path}: a dependency fact is proven or inferred")
                        }
                    };
                    writeln!(dump, "{path}\t{}\t{}\t{}\t{confidence}", d.ecosystem, d.name, d.version).unwrap();
                }
            }
            Err(e) => errors.entry(e.to_string()).or_default().push(path.to_owned()),
        }
    }
    for (id, (files, bytes, facts, took)) in &per {
        println!("{id}: {files} files, {bytes} bytes, {facts} facts, {took:?}");
    }
    println!("slowest: {:?} for {} bytes ({})", slowest.0, slowest.2, slowest.1);
    for (e, paths) in &errors {
        println!("error {e}: {} files, first {}", paths.len(), paths[0]);
    }
    #[expect(clippy::disallowed_methods, reason = "where to write the measurement dump")]
    if let Some(out) = std::env::var_os("FX_DEPS_DUMP") {
        std::fs::write(out, dump).expect("write the dump");
    }
}
