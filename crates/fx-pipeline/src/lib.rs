//! The pipeline, stages 2 to 4 (ARCHITECTURE §2, ADR-0002, QUEUE A-06).
//!
//! ```text
//! Plan ──► N workers ──► bounded channel ──► writer ──► sorted runs ──► k-way merge ──► facts.ndjson
//!          (rayon)       (2N batches)        (1 thread)  (on disk)                        skipped.ndjson
//! ```
//!
//! [`run`] reads every file of an intake [`Plan`], hands it to every
//! extractor that accepts it, and writes two files:
//! - `facts.ndjson`: every fact, one JSON object per line, sorted by
//!   [`FactId`];
//! - `skipped.ndjson`: every [`SkipRecord`], sorted:
//!   the plan's own records, files that could not be read, and files an
//!   extractor stopped on (`partial`: the facts it found first are kept;
//!   an extractor that panicked on a file keeps none there, and the scan
//!   goes on).
//!
//! **Same bytes for any thread count** (D2, D9). Fact ids are unique, so the
//! output is the sorted set of facts, and each file's facts are a pure
//! function of its bytes (the [`Extractor`] contract). Threads, batch and run
//! sizes and the merge fan-in change speed and memory only. Two facts with
//! one id and the same bytes (two extractors saying the same thing) are
//! written once; with different bytes they are an error, never a silent
//! choice.
//!
//! **Bounded memory** (R15). Each worker holds one file and one batch of
//! facts; at most `2 × threads` batches wait in the channel; the writer
//! holds at most [`Options::run_bytes`] before it writes a sorted run to
//! disk; the merge holds one record per run. Nothing grows with the number
//! of files except the plan's path list and the skip ledger.
//!
//! **No deadlock by construction.** Workers block only on the channel; the
//! writer drains it on its own thread, outside the pool, and never waits on
//! a worker.

mod merge;
mod work;

use fx_core::{Digest256, Extractor, FactId, Limits, Outcome, SkipReason, SkipRecord};
use fx_intake::Plan;
use rayon::prelude::*;
use std::io::Write;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU64;
use std::sync::mpsc;
use std::{fmt, fs, io};

/// The facts file in the output folder.
pub const FACTS_FILE: &str = "facts.ndjson";
/// The skip ledger in the output folder.
pub const SKIPPED_FILE: &str = "skipped.ndjson";
/// The folder for sorted runs, inside the output folder; removed at the end.
pub const RUNS_DIR: &str = "runs.tmp";

/// Files a worker takes from the plan at a time. Small enough to spread
/// uneven files over the workers, large enough to keep the channel quiet.
const CHUNK_FILES: usize = 16;

/// How to run. None of these change the output, only speed and memory (D9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Options {
    /// Worker threads. Never zero: rayon would then read the thread count
    /// from the environment (D6).
    pub threads: NonZeroUsize,
    /// Budgets for each extractor on each file (R12).
    pub limits: Limits,
    /// A worker sends its batch once its facts reach this many bytes.
    pub batch_bytes: usize,
    /// The writer writes a sorted run once its batches reach this many bytes.
    pub run_bytes: usize,
    /// Most runs merged at once; more runs are merged in passes. Values
    /// under 2 are read as 2.
    pub fan_in: usize,
}

impl Options {
    /// `threads` workers with `limits`; 1 MiB batches, 64 MiB runs, fan-in 64.
    pub fn new(threads: NonZeroUsize, limits: Limits) -> Self {
        Self {
            threads,
            limits,
            batch_bytes: 1 << 20,
            run_bytes: 64 << 20,
            fan_in: 64,
        }
    }
}

/// The skip ledger's records by outcome. They add up to
/// [`Summary::skipped`], the ledger's lines.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Ledger {
    /// Files not scanned at all.
    pub skipped: u64,
    /// Files scanned until an extractor stopped; the facts found before the
    /// stop are kept.
    pub partial: u64,
    /// Notices about files scanned in full (names that differ only by case).
    pub notices: u64,
    /// Of `partial`, an extractor that broke the contract: a bug in the
    /// engine, never a property of the input.
    pub contract_violations: u64,
}

impl Ledger {
    fn of(records: &[SkipRecord]) -> Self {
        let mut l = Self::default();
        for r in records {
            let slot = match r.outcome {
                Outcome::Skipped => &mut l.skipped,
                Outcome::Partial => &mut l.partial,
                Outcome::Scanned => &mut l.notices,
            };
            *slot = slot.saturating_add(1);
            if r.reason == SkipReason::ContractViolation {
                l.contract_violations = l.contract_violations.saturating_add(1);
            }
        }
        l
    }
}

/// What a run did. Each count has its denominator (R4): `read` of `planned`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Summary {
    /// Files the plan listed for reading.
    pub planned: u64,
    /// Files read and offered to the extractors; the rest are in the ledger.
    pub read: u64,
    /// Lines of `facts.ndjson`.
    pub facts: u64,
    /// Lines of `skipped.ndjson`.
    pub skipped: u64,
    /// The same lines by outcome.
    pub ledger: Ledger,
    /// Sorted runs written to disk, merge passes included.
    pub runs: u64,
    /// The files read, as one digest: the SHA-256 of their list sorted by
    /// path, one line each in `sha256sum` form, `<hex>  <path>\n`, where
    /// `<hex>` is the SHA-256 of the view extractors read (the LF view for
    /// text files, raw bytes for binary files, ADR-0003 D5) and `<path>` its
    /// relative `/` path (D6, D14). Any change to a file read, or to which
    /// files were read, changes it; thread count, order and checkout line
    /// endings do not.
    pub inputs: Digest256,
}

/// Why a run failed. The output folder then holds no `facts.ndjson` or
/// `skipped.ndjson` from this run.
#[derive(Debug)]
pub enum PipelineError {
    /// An output file or the runs folder could not be created, written or read.
    Output {
        /// Which.
        path: PathBuf,
        /// What the operating system said.
        error: io::Error,
    },
    /// The worker threads could not be started.
    Threads(String),
    /// A fact could not be serialized, or a ledger record broke the contract: a bug.
    Contract(String),
    /// Two different facts have one id: an extractor bug or a hash collision (ADR-0007).
    Collision(FactId),
}

impl fmt::Display for PipelineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PipelineError::Output { path, error } => write!(f, "{}: {error}", path.display()),
            PipelineError::Threads(e) => write!(f, "cannot start the worker threads: {e}"),
            PipelineError::Contract(e) => write!(f, "contract violation: {e}"),
            PipelineError::Collision(id) => write!(f, "two different facts have the id {id}"),
        }
    }
}

impl std::error::Error for PipelineError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            PipelineError::Output { error, .. } => Some(error),
            PipelineError::Threads(_) | PipelineError::Contract(_) | PipelineError::Collision(_) => None,
        }
    }
}

/// Maps an I/O error on `path` to [`PipelineError::Output`].
pub(crate) fn output_error(path: &Path) -> impl Fn(io::Error) -> PipelineError + '_ {
    move |error| PipelineError::Output {
        path: path.to_path_buf(),
        error,
    }
}

/// Runs `extractors` over every file of `plan` and writes `facts.ndjson` and
/// `skipped.ndjson` into `out`, an existing folder outside the target.
///
/// Refuses to overwrite: if either file or [`RUNS_DIR`] already exists in
/// `out`, nothing is scanned and nothing there is touched.
pub fn run(
    plan: &Plan,
    extractors: &[&dyn Extractor],
    options: &Options,
    out: &Path,
) -> Result<Summary, PipelineError> {
    run_with_progress(plan, extractors, options, out, &AtomicU64::new(0))
}

/// As [`run`], adding 1 to `files_done` as each planned file is finished,
/// read or skipped, so a caller can show progress from another thread. The
/// count is never part of an output.
pub fn run_with_progress(
    plan: &Plan,
    extractors: &[&dyn Extractor],
    options: &Options,
    out: &Path,
    files_done: &AtomicU64,
) -> Result<Summary, PipelineError> {
    let mut output = Output::create(out)?;
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(options.threads.get())
        .stack_size(work::WORKER_STACK)
        .build()
        .map_err(|e| PipelineError::Threads(e.to_string()))?;
    let work = work::Work {
        plan,
        extractors,
        limits: options.limits,
        batch_bytes: options.batch_bytes,
        done: files_done,
    };
    let mut runs = merge::Runs::new(output.runs.clone());
    let (tx, rx) = mpsc::sync_channel(options.threads.get().saturating_mul(2));

    let (worked, written) = std::thread::scope(|scope| {
        let writer = {
            let runs = &mut runs;
            let run_bytes = options.run_bytes;
            scope.spawn(move || merge::spill(rx, runs, run_bytes))
        };
        let worked = pool.install(|| {
            plan.files()
                .par_chunks(CHUNK_FILES)
                .try_for_each(|chunk| work.chunk(chunk, &tx))
        });
        // Closing the channel ends the writer's loop.
        drop(tx);
        let written = writer.join().unwrap_or_else(|panic| std::panic::resume_unwind(panic));
        (worked, written)
    });
    // The writer's error comes first: when it stops, workers only see a
    // closed channel.
    let mut spilled = written?;
    match worked {
        Ok(()) => {}
        Err(Some(e)) => return Err(e),
        // The writer ended without an error, so it outlived every sender and
        // no worker can have found the channel closed. If one did, facts
        // were lost: fail rather than write a shorter file.
        Err(None) => return Err(PipelineError::Contract("the writer stopped before the workers".into())),
    }

    let facts = merge::finish(
        spilled.runs,
        &mut runs,
        options.fan_in,
        output.take_facts(),
        &output.facts,
    )?;
    spilled.skips.extend_from_slice(plan.skipped());
    spilled.skips.sort();
    drop_notices_for_skipped(&mut spilled.skips);
    write_skips(&spilled.skips, output.take_skipped(), &output.skipped)?;
    output.done = true;

    spilled.inputs.sort();
    let mut list = String::new();
    for (path, digest) in &spilled.inputs {
        list.push_str(&digest.to_hex());
        list.push_str("  ");
        list.push_str(path.as_str());
        list.push('\n');
    }
    Ok(Summary {
        inputs: Digest256::of(list.as_bytes()),
        planned: count(plan.files().len()),
        read: spilled.read,
        facts,
        skipped: count(spilled.skips.len()),
        ledger: Ledger::of(&spilled.skips),
        runs: runs.written(),
    })
}

fn count(n: usize) -> u64 {
    // usize is at most 64 bits on every target Rust supports.
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// Removes any `case-collision` (`Outcome::Scanned`) notice for a path that
/// also has an `Outcome::Skipped` record (e.g. a planned file that grew past
/// the byte cap or vanished during `Plan::read`, audit GA-29).
fn drop_notices_for_skipped(skips: &mut Vec<SkipRecord>) {
    let skipped_paths: std::collections::BTreeSet<String> = skips
        .iter()
        .filter(|r| r.outcome == Outcome::Skipped)
        .map(|r| r.path.as_str().to_owned())
        .collect();
    if skipped_paths.is_empty() {
        return;
    }
    skips.retain(|r| !(r.reason == SkipReason::CaseCollision && skipped_paths.contains(r.path.as_str())));
}

fn write_skips(skips: &[SkipRecord], file: fs::File, path: &Path) -> Result<(), PipelineError> {
    let mut w = io::BufWriter::new(file);
    for record in skips {
        serde_json::to_writer(&mut w, record).map_err(|e| {
            if e.is_io() {
                output_error(path)(io::Error::from(e))
            } else {
                PipelineError::Contract(e.to_string())
            }
        })?;
        w.write_all(b"\n").map_err(output_error(path))?;
    }
    w.flush().map_err(output_error(path))
}

/// The output folder's files. Creates them without overwriting. On drop it
/// removes the runs folder, and the two files too unless the run succeeded;
/// it never removes a file it did not create.
struct Output {
    facts: PathBuf,
    skipped: PathBuf,
    runs: PathBuf,
    facts_file: Option<fs::File>,
    skipped_file: Option<fs::File>,
    created: Vec<PathBuf>,
    done: bool,
}

impl Output {
    fn create(out: &Path) -> Result<Self, PipelineError> {
        let mut o = Self {
            facts: out.join(FACTS_FILE),
            skipped: out.join(SKIPPED_FILE),
            runs: out.join(RUNS_DIR),
            facts_file: None,
            skipped_file: None,
            created: Vec::new(),
            done: false,
        };
        o.facts_file = Some(o.create_file(o.facts.clone())?);
        o.skipped_file = Some(o.create_file(o.skipped.clone())?);
        fs::create_dir(&o.runs).map_err(output_error(&o.runs))?;
        o.created.push(o.runs.clone());
        Ok(o)
    }

    fn create_file(&mut self, path: PathBuf) -> Result<fs::File, PipelineError> {
        let file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(output_error(&path))?;
        self.created.push(path);
        Ok(file)
    }

    fn take_facts(&mut self) -> fs::File {
        self.facts_file.take().expect("the facts file is taken once")
    }

    fn take_skipped(&mut self) -> fs::File {
        self.skipped_file.take().expect("the skip ledger is taken once")
    }
}

impl Drop for Output {
    fn drop(&mut self) {
        self.facts_file = None;
        self.skipped_file = None;
        // Best effort: a cleanup failure must not hide the run's own result.
        if self.created.contains(&self.runs) {
            let _ = fs::remove_dir_all(&self.runs);
        }
        if !self.done {
            for path in [&self.facts, &self.skipped] {
                if self.created.contains(path) {
                    let _ = fs::remove_file(path);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fx_core::SkipReason;

    #[test]
    fn a55_write_skips_reports_io_errors_as_output_not_contract() {
        let dir = std::env::temp_dir().join(format!("fx-pipeline-a55-io-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create dir");
        let path = dir.join("readonly.ndjson");
        fs::write(&path, b"").expect("create file");
        // Open read-only so writing > 8 KiB forces BufWriter to flush inside
        // `serde_json::to_writer` and fail with an OS I/O error.
        let ro = fs::File::open(&path).expect("open read-only");
        let skips: Vec<SkipRecord> = (0..300)
            .map(|i| SkipRecord::new(format!("dir/file-{i:04}.txt"), SkipReason::TooLarge, None).expect("record"))
            .collect();
        let err = write_skips(&skips, ro, &path).expect_err("read-only handle must fail");
        let _ = fs::remove_dir_all(&dir);
        assert!(
            matches!(err, PipelineError::Output { .. }),
            "expected PipelineError::Output, got {err:?}"
        );
    }

    #[test]
    fn a55_drop_notices_for_skipped_keeps_partial_and_drops_skipped() {
        use fx_core::ExtractorId;
        let mut skips = vec![
            SkipRecord::new("A.txt", SkipReason::CaseCollision, None).expect("notice"),
            SkipRecord::new("A.txt", SkipReason::TooLarge, None).expect("skip"),
            SkipRecord::new("a.txt", SkipReason::CaseCollision, None).expect("notice"),
            SkipRecord::new(
                "a.txt",
                SkipReason::Malformed,
                Some(ExtractorId::new("deps-npm").expect("id")),
            )
            .expect("partial"),
        ];
        skips.sort();
        drop_notices_for_skipped(&mut skips);
        let got: Vec<(&str, SkipReason)> = skips.iter().map(|r| (r.path.as_str(), r.reason)).collect();
        assert_eq!(
            got,
            [
                ("A.txt", SkipReason::TooLarge),
                ("a.txt", SkipReason::Malformed),
                ("a.txt", SkipReason::CaseCollision),
            ]
        );
    }
}
