//! The reference the pipeline is compared with: one thread, no batches, no
//! disk, every fact in memory, then sorted. It restates the pipeline's
//! contract in the plainest code, so a bug in the pipeline cannot hide in it.

use fx_core::{ExtractError, Extractor, Fact, FactSink, Limits, SkipReason, SkipRecord};
use fx_intake::Plan;

/// `facts.ndjson` and `skipped.ndjson` as the pipeline must write them.
pub fn sequential(p: &Plan, extractors: &[&dyn Extractor], limits: &Limits) -> (Vec<u8>, Vec<u8>) {
    let mut facts: Vec<Fact> = Vec::new();
    let mut skips: Vec<SkipRecord> = p.skipped().to_vec();
    for file in p.files() {
        let job = match p.read(file) {
            Ok(job) => job,
            Err(record) => {
                skips.push(record);
                continue;
            }
        };
        let input = job.input();
        for extractor in extractors {
            // A panic drops that extractor's drafts for the file and lists it.
            let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                if !extractor.accepts(&input) {
                    return None;
                }
                let mut sink = FactSink::new(&input);
                let stopped = extractor.extract(&mut sink, limits);
                Some((sink.finish(), stopped))
            }));
            let (finished, stopped) = match ran {
                Ok(None) => continue,
                Ok(Some((found, stopped))) => (found.map_err(|_| ()), stopped),
                Err(_) => (Err(()), Ok(())),
            };
            let reason = match finished {
                Ok(found) => {
                    facts.extend(found);
                    stopped.err().map(|e| match e {
                        ExtractError::LimitExceeded(_) => SkipReason::LimitExceeded,
                        ExtractError::Malformed { .. } => SkipReason::Malformed,
                        ExtractError::Contract(_) => SkipReason::ContractViolation,
                        ExtractError::Fallback => SkipReason::ParserFallback,
                    })
                }
                Err(_) => Some(SkipReason::ContractViolation),
            };
            if let Some(reason) = reason {
                // Ledger paths are names as on disk; facts use NFC (fx-intake README).
                skips.push(
                    SkipRecord::new(fx_intake::ledger_path(file.on_disk()), reason, Some(extractor.id()))
                        .expect("a valid record"),
                );
            }
        }
    }
    facts.sort_by_key(|f| f.id);
    facts.dedup();
    skips.sort();
    (ndjson(&facts), ndjson(&skips))
}

fn ndjson<T: serde::Serialize>(records: &[T]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for r in records {
        serde_json::to_writer(&mut bytes, r).expect("serialize");
        bytes.push(b'\n');
    }
    bytes
}
