//! Stages 3 and 4: the writer turns sorted batches into sorted runs on disk,
//! and a k-way merge turns the runs into `facts.ndjson`.
//!
//! A run is a sequence of records `id (16 bytes) · length (u32, little
//! endian) · JSON`, sorted by id. Runs are private to one scan and removed
//! with the runs folder.

use crate::work::Batch;
use crate::{PipelineError, output_error};
use fx_core::FactId;
use std::cmp::Reverse;
use std::collections::{BinaryHeap, VecDeque};
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};
use std::path::PathBuf;
use std::sync::mpsc::Receiver;

/// Names runs in the runs folder and counts them.
pub(crate) struct Runs {
    dir: PathBuf,
    written: u64,
}

impl Runs {
    pub(crate) fn new(dir: PathBuf) -> Self {
        Self { dir, written: 0 }
    }

    /// Runs written so far, merge passes included.
    pub(crate) fn written(&self) -> u64 {
        self.written
    }

    fn create(&mut self) -> Result<RunWriter, PipelineError> {
        let path = self.dir.join(format!("{:08}.run", self.written));
        self.written = self.written.saturating_add(1);
        RunWriter::create(path)
    }
}

/// What the writer collected: the runs in the order written, the ledger
/// records and the read count.
pub(crate) struct Spilled {
    pub(crate) runs: VecDeque<PathBuf>,
    pub(crate) skips: Vec<fx_core::SkipRecord>,
    pub(crate) read: u64,
    pub(crate) inputs: Vec<(fx_core::RelPath, fx_core::Digest256)>,
}

/// The writer's loop: keeps batches until they hold `run_bytes`, then merges
/// them into one sorted run on disk. Returns when every sender is gone.
pub(crate) fn spill(rx: Receiver<Batch>, runs: &mut Runs, run_bytes: usize) -> Result<Spilled, PipelineError> {
    let mut out = Spilled {
        runs: VecDeque::new(),
        skips: Vec::new(),
        read: 0,
        inputs: Vec::new(),
    };
    let mut pending: Vec<Batch> = Vec::new();
    let mut bytes: usize = 0;
    for mut batch in rx {
        out.read = out.read.saturating_add(batch.read);
        out.skips.append(&mut batch.skips);
        out.inputs.append(&mut batch.inputs);
        if batch.index.is_empty() {
            continue;
        }
        bytes = bytes.saturating_add(batch.lines.len());
        pending.push(batch);
        if bytes >= run_bytes {
            out.runs.push_back(write_run(&mut pending, runs)?);
            bytes = 0;
        }
    }
    if !pending.is_empty() {
        out.runs.push_back(write_run(&mut pending, runs)?);
    }
    Ok(out)
}

fn write_run(pending: &mut Vec<Batch>, runs: &mut Runs) -> Result<PathBuf, PipelineError> {
    let mut w = runs.create()?;
    let mut sources: Vec<BatchSource<'_>> = pending.iter().map(|batch| BatchSource { batch, at: 0 }).collect();
    merge(&mut sources, |id, line| w.write(id, line))?;
    drop(sources);
    let path = w.finish()?;
    pending.clear();
    Ok(path)
}

/// Merges `runs` into `facts` in passes of at most `fan_in` runs, removing
/// each run once merged. Returns how many facts were written.
///
/// Equal ids are next to each other in the merged order: one copy is kept
/// when their JSON is equal, and the run fails when it differs.
pub(crate) fn finish(
    mut queue: VecDeque<PathBuf>,
    runs: &mut Runs,
    fan_in: usize,
    facts: File,
    facts_path: &std::path::Path,
) -> Result<u64, PipelineError> {
    let fan_in = fan_in.max(2);
    while queue.len() > fan_in {
        let group: Vec<PathBuf> = queue.drain(..fan_in).collect();
        let mut w = runs.create()?;
        let mut sources = open(&group)?;
        merge(&mut sources, |id, line| w.write(id, line))?;
        drop(sources);
        queue.push_back(w.finish()?);
        remove(&group);
    }

    let group: Vec<PathBuf> = queue.into_iter().collect();
    let mut sources = open(&group)?;
    let mut out = BufWriter::new(facts);
    let mut last: Option<(FactId, Vec<u8>)> = None;
    let mut written: u64 = 0;
    merge(&mut sources, |id, line| {
        match &mut last {
            Some((last_id, last_line)) if *last_id == id => {
                return if last_line.as_slice() == line {
                    Ok(())
                } else {
                    Err(PipelineError::Collision(id))
                };
            }
            Some((last_id, last_line)) => {
                *last_id = id;
                last_line.clear();
                last_line.extend_from_slice(line);
            }
            None => last = Some((id, line.to_vec())),
        }
        out.write_all(line)
            .and_then(|()| out.write_all(b"\n"))
            .map_err(output_error(facts_path))?;
        written = written.saturating_add(1);
        Ok(())
    })?;
    out.flush().map_err(output_error(facts_path))?;
    drop(sources);
    remove(&group);
    Ok(written)
}

fn open(paths: &[PathBuf]) -> Result<Vec<RunReader>, PipelineError> {
    paths.iter().cloned().map(RunReader::open).collect()
}

/// Removes merged runs to free disk early. Best effort: on Windows a virus
/// scanner may hold a just-closed file for a moment, and a leftover run must
/// not fail a scan whose facts are already written. The runs folder is
/// removed at the end either way.
fn remove(paths: &[PathBuf]) {
    for path in paths {
        let _ = fs::remove_file(path);
    }
}

/// A sorted stream of `(id, JSON)` records.
pub(crate) trait Source {
    /// The current record, or `None` at the end.
    fn head(&self) -> Option<(FactId, &[u8])>;
    /// Moves to the next record.
    fn advance(&mut self) -> Result<(), PipelineError>;
}

/// The k-way merge: emits every record of `sources` in id order. Among equal
/// ids the source listed first goes first.
pub(crate) fn merge<S: Source>(
    sources: &mut [S],
    mut emit: impl FnMut(FactId, &[u8]) -> Result<(), PipelineError>,
) -> Result<(), PipelineError> {
    let mut heap = BinaryHeap::with_capacity(sources.len());
    for (i, source) in sources.iter().enumerate() {
        if let Some((id, _)) = source.head() {
            heap.push(Reverse((id, i)));
        }
    }
    while let Some(Reverse((_, i))) = heap.pop() {
        let source = sources.get_mut(i).expect("the heap holds indexes of sources");
        if let Some((id, line)) = source.head() {
            emit(id, line)?;
        }
        source.advance()?;
        if let Some((id, _)) = source.head() {
            heap.push(Reverse((id, i)));
        }
    }
    Ok(())
}

/// A sorted batch in memory.
struct BatchSource<'a> {
    batch: &'a Batch,
    at: usize,
}

impl Source for BatchSource<'_> {
    fn head(&self) -> Option<(FactId, &[u8])> {
        self.batch.line(self.at)
    }

    fn advance(&mut self) -> Result<(), PipelineError> {
        self.at = self.at.saturating_add(1);
        Ok(())
    }
}

/// Largest serialized fact line allowed in a `.run` file (16 MiB). Bounds
/// allocation in [`RunReader`] so a corrupt or truncated `.run` header cannot
/// request gigabytes of RAM (audit GA-29).
const MAX_RECORD_BYTES: usize = 16 * 1024 * 1024;

/// Writes one run.
struct RunWriter {
    path: PathBuf,
    w: BufWriter<File>,
}

impl RunWriter {
    fn create(path: PathBuf) -> Result<Self, PipelineError> {
        let file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(output_error(&path))?;
        Ok(Self {
            path,
            w: BufWriter::new(file),
        })
    }

    fn write(&mut self, id: FactId, line: &[u8]) -> Result<(), PipelineError> {
        if line.len() > MAX_RECORD_BYTES {
            return Err(PipelineError::Contract(format!(
                "fact {id} exceeds maximum run record size ({MAX_RECORD_BYTES} bytes)"
            )));
        }
        let len = u32::try_from(line.len())
            .map_err(|_| PipelineError::Contract(format!("fact {id} is over 4 GiB of JSON")))?;
        self.w
            .write_all(id.as_bytes())
            .and_then(|()| self.w.write_all(&len.to_le_bytes()))
            .and_then(|()| self.w.write_all(line))
            .map_err(output_error(&self.path))
    }

    fn finish(mut self) -> Result<PathBuf, PipelineError> {
        self.w.flush().map_err(output_error(&self.path))?;
        Ok(self.path)
    }
}

/// Reads one run back, one record at a time.
struct RunReader {
    path: PathBuf,
    r: BufReader<File>,
    id: Option<FactId>,
    line: Vec<u8>,
}

impl RunReader {
    fn open(path: PathBuf) -> Result<Self, PipelineError> {
        let file = File::open(&path).map_err(output_error(&path))?;
        let mut reader = Self {
            path,
            r: BufReader::new(file),
            id: None,
            line: Vec::new(),
        };
        reader.advance()?;
        Ok(reader)
    }

    fn next_record(&mut self) -> io::Result<Option<FactId>> {
        // The end of the file at a record boundary ends the run; anywhere
        // else it is an error.
        if self.r.fill_buf()?.is_empty() {
            return Ok(None);
        }
        let mut id = [0u8; 16];
        let mut len = [0u8; 4];
        self.r.read_exact(&mut id)?;
        self.r.read_exact(&mut len)?;
        let len = usize::try_from(u32::from_le_bytes(len)).map_err(io::Error::other)?;
        if len > MAX_RECORD_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("run record length {len} exceeds maximum {MAX_RECORD_BYTES}"),
            ));
        }
        self.line.clear();
        let read = self
            .r
            .by_ref()
            .take(u64::try_from(len).unwrap_or(u64::MAX))
            .read_to_end(&mut self.line)?;
        if read != len {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "truncated run record"));
        }
        Ok(Some(FactId::from_bytes(id)))
    }
}

impl Source for RunReader {
    fn head(&self) -> Option<(FactId, &[u8])> {
        self.id.map(|id| (id, self.line.as_slice()))
    }

    fn advance(&mut self) -> Result<(), PipelineError> {
        self.id = self.next_record().map_err(output_error(&self.path))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u8) -> FactId {
        FactId::from_bytes([n; 16])
    }

    struct Scratch(PathBuf);

    impl Scratch {
        fn new(test: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("fx-pipeline-unit-{}-{test}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).expect("create scratch dir");
            Self(dir)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn write_run(runs: &mut Runs, records: &[(u8, &str)]) -> PathBuf {
        let mut w = runs.create().expect("create run");
        for &(n, line) in records {
            w.write(id(n), line.as_bytes()).expect("write record");
        }
        w.finish().expect("finish run")
    }

    fn read_all(path: PathBuf) -> Vec<(FactId, Vec<u8>)> {
        let mut r = RunReader::open(path).expect("open run");
        let mut all = Vec::new();
        while let Some((id, line)) = r.head() {
            all.push((id, line.to_vec()));
            r.advance().expect("advance");
        }
        all
    }

    #[test]
    fn a_run_reads_back_what_was_written() {
        let s = Scratch::new("round-trip");
        let mut runs = Runs::new(s.0.clone());
        let path = write_run(&mut runs, &[(1, "{\"a\":1}"), (2, ""), (3, "{\"c\":\"\\n\"}")]);
        let back = read_all(path);
        assert_eq!(
            back,
            vec![
                (id(1), b"{\"a\":1}".to_vec()),
                (id(2), Vec::new()),
                (id(3), b"{\"c\":\"\\n\"}".to_vec())
            ]
        );
        assert_eq!(runs.written(), 1);
    }

    #[test]
    fn a55_run_reader_rejects_oversized_record_length() {
        let s = Scratch::new("a55-oversized-len");
        let path = s.0.join("corrupt.run");
        let mut raw = Vec::new();
        raw.extend_from_slice(&[1u8; 16]);
        // Claim 64 MiB (well past any valid Fact JSON line, yet safe to catch
        // before allocating — on unpatched code this would allocate 64 MiB and
        // hit UnexpectedEof instead of InvalidData).
        raw.extend_from_slice(&(64u32 * 1024 * 1024).to_le_bytes());
        fs::write(&path, &raw).expect("write corrupt run");
        let err = match RunReader::open(path) {
            Ok(_) => panic!("oversized record length must be refused"),
            Err(e) => e,
        };
        let PipelineError::Output { error, .. } = err else {
            panic!("expected PipelineError::Output, got {err:?}");
        };
        assert_eq!(
            error.kind(),
            io::ErrorKind::InvalidData,
            "expected InvalidData before allocation, got {error:?}"
        );
        // Writer also enforces MAX_RECORD_BYTES as a contract error.
        let mut runs = Runs::new(s.0.clone());
        let mut w = runs.create().expect("create run");
        let huge = vec![b'a'; MAX_RECORD_BYTES + 1];
        assert!(matches!(w.write(id(1), &huge), Err(PipelineError::Contract(_))));
    }

    #[test]
    fn a_truncated_run_is_an_error_not_a_short_run() {
        let s = Scratch::new("truncated");
        let mut runs = Runs::new(s.0.clone());
        let path = write_run(&mut runs, &[(1, "{\"a\":1}"), (2, "{\"b\":2}")]);
        let bytes = fs::read(&path).expect("read run");
        // Every cut that leaves part of the last record: inside its id, its
        // length or its JSON. Cutting the whole record leaves a valid run.
        let last = 16 + 4 + "{\"b\":2}".len();
        for cut in 1..last {
            fs::write(&path, &bytes[..bytes.len() - cut]).expect("cut run");
            let result = RunReader::open(path.clone()).and_then(|mut r| {
                while r.head().is_some() {
                    r.advance()?;
                }
                Ok(())
            });
            assert!(
                matches!(result, Err(PipelineError::Output { .. })),
                "cut {cut}: {result:?}"
            );
        }
        fs::write(&path, &bytes[..bytes.len() - last]).expect("cut the last record");
        assert_eq!(read_all(path), vec![(id(1), b"{\"a\":1}".to_vec())]);
    }

    #[test]
    fn merge_orders_by_id_and_keeps_equal_ids_in_source_order() {
        let s = Scratch::new("merge");
        let mut runs = Runs::new(s.0.clone());
        let a = write_run(&mut runs, &[(1, "a1"), (4, "a4"), (9, "a9")]);
        let b = write_run(&mut runs, &[(2, "b2"), (4, "b4")]);
        let c = write_run(&mut runs, &[]);
        let d = write_run(&mut runs, &[(0, "d0"), (10, "d10")]);
        let mut sources = open(&[a, b, c, d]).expect("open runs");
        let mut seen = Vec::new();
        merge(&mut sources, |id, line| {
            seen.push((id.as_bytes()[0], String::from_utf8(line.to_vec()).expect("utf-8")));
            Ok(())
        })
        .expect("merge");
        let seen: Vec<(u8, &str)> = seen.iter().map(|(n, l)| (*n, l.as_str())).collect();
        assert_eq!(
            seen,
            [
                (0, "d0"),
                (1, "a1"),
                (2, "b2"),
                (4, "a4"),
                (4, "b4"),
                (9, "a9"),
                (10, "d10")
            ]
        );
    }
}
