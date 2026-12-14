//! Stage 2: a worker reads its files, runs the extractors and sends sorted
//! batches of serialized facts to the writer.

use crate::PipelineError;
use fx_core::{
    Digest256, ExtractError, Extractor, FactId, FactSink, FileInput, Limits, RelPath, SkipReason, SkipRecord,
};
use fx_intake::{Plan, PlannedFile};
use std::panic::{self, AssertUnwindSafe};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::SyncSender;

/// Every worker's stack. Set, not inherited: the default follows
/// `RUST_MIN_STACK`, and the environment must not change what a scan does (D6).
pub(crate) const WORKER_STACK: usize = 64 << 20;

/// Files whose extractor needs at most this much stack run on the worker.
const INLINE_STACK: u64 = (WORKER_STACK as u64) - STACK_MARGIN;

/// Room for the frames above an extractor: the worker loop, the sink.
const STACK_MARGIN: u64 = 1 << 20;

/// One worker's facts, serialized, plus its ledger records and read count.
#[derive(Default)]
pub(crate) struct Batch {
    /// The facts' JSON, back to back.
    pub(crate) lines: Vec<u8>,
    /// Each fact's id and where its JSON sits in `lines`; sorted by id once sent.
    pub(crate) index: Vec<(FactId, usize, usize)>,
    /// Files not read, and files an extractor stopped on.
    pub(crate) skips: Vec<SkipRecord>,
    /// Files read.
    pub(crate) read: u64,
    /// Each file read and the SHA-256 of the view extractors read (LF view for
    /// text files, raw bytes for binary files, ADR-0003 D5).
    pub(crate) inputs: Vec<(RelPath, Digest256)>,
}

impl Batch {
    fn is_empty(&self) -> bool {
        self.index.is_empty() && self.skips.is_empty() && self.read == 0
    }

    fn push(&mut self, fact: &fx_core::Fact) -> Result<(), PipelineError> {
        let start = self.lines.len();
        serde_json::to_writer(&mut self.lines, fact).map_err(|e| PipelineError::Contract(e.to_string()))?;
        self.index.push((fact.id, start, self.lines.len()));
        Ok(())
    }

    /// The JSON of the fact at `i` of the index.
    pub(crate) fn line(&self, i: usize) -> Option<(FactId, &[u8])> {
        let &(id, start, end) = self.index.get(i)?;
        Some((id, self.lines.get(start..end)?))
    }
}

/// What every worker shares.
pub(crate) struct Work<'a> {
    pub(crate) plan: &'a Plan,
    pub(crate) extractors: &'a [&'a dyn Extractor],
    pub(crate) limits: Limits,
    pub(crate) batch_bytes: usize,
    /// Files finished, read or skipped: progress for a caller, never output.
    pub(crate) done: &'a AtomicU64,
}

/// `Err(None)`: the writer has stopped, and its own error says why.
pub(crate) type Sent = Result<(), Option<PipelineError>>;

impl Work<'_> {
    /// Reads and extracts `files`, sending a batch whenever it is full and at the end.
    pub(crate) fn chunk(&self, files: &[PlannedFile], tx: &SyncSender<Batch>) -> Sent {
        let mut batch = Batch::default();
        for planned in files {
            match self.plan.read(planned) {
                Ok(job) => {
                    batch.read = batch.read.saturating_add(1);
                    let input = job.input();
                    // D5 (audit GA-21): hash the view extractors read (LF view
                    // for text, raw bytes for binary) so LF and CRLF checkouts
                    // produce one report digest.
                    batch
                        .inputs
                        .push((planned.path().clone(), Digest256::of(input.bytes())));
                    self.file(planned, &input, &mut batch).map_err(Some)?;
                }
                Err(record) => batch.skips.push(record),
            }
            self.done.fetch_add(1, Ordering::Relaxed);
            if batch.lines.len() >= self.batch_bytes {
                send(tx, std::mem::take(&mut batch))?;
            }
        }
        if batch.is_empty() { Ok(()) } else { send(tx, batch) }
    }

    /// Every extractor that accepts the file, in turn. A stopped extractor
    /// keeps the facts it pushed and leaves a `partial` record (R12). Like
    /// intake's records, it names the file as it is named on disk; facts use
    /// the NFC path (D14).
    ///
    /// A panic in `accepts` or `extract` is a broken contract confined to
    /// this file and extractor: its drafts are dropped and the file is listed
    /// `contract-violation`, so one hostile file cannot end the scan. A pure
    /// extractor panics on the same bytes on every run, so the output stays
    /// the same for any thread count.
    fn file(&self, planned: &PlannedFile, input: &FileInput<'_>, batch: &mut Batch) -> Result<(), PipelineError> {
        for extractor in self.extractors {
            let limits = self.limits;
            // Whether it reads the file, and the stack it states for it
            // (ADR-0012): one call each. A panic here is the extractor's bug,
            // listed like a panic in `extract`, never read as "no stack needed".
            let need = match panic::catch_unwind(AssertUnwindSafe(|| {
                extractor.accepts(input).then(|| extractor.stack_bytes(input))
            })) {
                Ok(None) => continue,
                Ok(Some(need)) => Ok(need),
                Err(e) => Err(e),
            };
            let run = || {
                panic::catch_unwind(AssertUnwindSafe(|| {
                    let mut sink = FactSink::new(input);
                    let stopped = extractor.extract(&mut sink, &limits).err();
                    Some((sink.finish(), stopped))
                }))
            };
            // More than a worker has: a thread of that size, for this file
            // only. Same facts either way (D9). If the system refuses the
            // thread, the scan stops: a record would depend on the machine.
            let ran = match need {
                Err(e) => Err(e),
                Ok(need) if need <= INLINE_STACK => run(),
                Ok(need) => {
                    let refused = |what: String| {
                        PipelineError::Threads(format!(
                            "{what}; {} asks for a {need}-byte stack to parse {} (ADR-0012). Free memory or use fewer --threads",
                            extractor.id(),
                            planned.on_disk()
                        ))
                    };
                    let size = usize::try_from(need.saturating_add(STACK_MARGIN))
                        .map_err(|_| refused("the stack does not fit this platform's address space".into()))?;
                    std::thread::scope(|scope| {
                        std::thread::Builder::new()
                            .stack_size(size)
                            .spawn_scoped(scope, run)
                            .map_err(|e| refused(format!("the system refused a thread: {e}")))?
                            .join()
                            .map_err(|_| PipelineError::Contract("a parse thread ended without a result".into()))
                    })?
                }
            };
            let reason = match ran {
                Ok(None) => continue,
                Ok(Some((Ok(facts), stopped))) => {
                    for fact in &facts {
                        batch.push(fact)?;
                    }
                    stopped.map(reason_for)
                }
                // The drafts break the contract, or the extractor panicked:
                // none of them is a fact.
                Ok(Some((Err(_), _))) | Err(_) => Some(SkipReason::ContractViolation),
            };
            if let Some(reason) = reason {
                let record = SkipRecord::new(fx_intake::ledger_path(planned.on_disk()), reason, Some(extractor.id()))
                    .map_err(|e| PipelineError::Contract(e.to_string()))?;
                batch.skips.push(record);
            }
        }
        Ok(())
    }
}

fn reason_for(e: ExtractError) -> SkipReason {
    match e {
        ExtractError::LimitExceeded(_) => SkipReason::LimitExceeded,
        ExtractError::Malformed { .. } => SkipReason::Malformed,
        ExtractError::Contract(_) => SkipReason::ContractViolation,
        ExtractError::Fallback => SkipReason::ParserFallback,
    }
}

/// Sorts the batch by id (the writer merges sorted batches) and sends it.
fn send(tx: &SyncSender<Batch>, mut batch: Batch) -> Sent {
    batch.index.sort_unstable_by_key(|&(id, _, _)| id);
    tx.send(batch).map_err(|_| None)
}
