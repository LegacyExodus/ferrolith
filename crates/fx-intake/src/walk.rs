//! Phase 1: one walk of the tree. Nothing is followed and nothing is read.
//!
//! Every non-root directory is opened without following links before and after
//! `fs::read_dir`, and its file identity is checked against both the identity
//! recorded when its parent listed it and its own pre-listing identity (audit
//! GA-06). The pre-listing handle stays open across `read_dir`, child identity
//! checks, and the second check so the OS cannot recycle the inode or file
//! index during the listing.
//!
//! When the caller allows more than one worker thread ([`plan_with_threads`]),
//! subdirectories — and on Windows, batches of per-file identity opens in large
//! directories — are walked in parallel with `std::thread::scope`, then `files`
//! and `skipped` are sorted at the end so the resulting [`Plan`] is
//! byte-for-byte identical at every thread count (D3, QUEUE A-62).
//!
//! Primary sources:
//! - POSIX `open(2)` (`O_NOFOLLOW`, `O_DIRECTORY`) and `stat(2)` (`st_dev`, `st_ino`).
//! - Win32 `CreateFileW` (`FILE_FLAG_BACKUP_SEMANTICS = 0x0200_0000`,
//!   `FILE_FLAG_OPEN_REPARSE_POINT = 0x0020_0000`) and `GetFileInformationByHandle`
//!   (`dwVolumeSerialNumber`, `nFileIndexHigh`/`nFileIndexLow`, via `winapi-util`,
//!   since std's `windows_by_handle` is unstable:
//!   <https://github.com/rust-lang/rust/issues/63010>).

use crate::{Config, IntakeError, Plan, PlannedFile, join, record, root_is_dir};
use fx_core::{RelPath, SkipReason, SkipRecord};
use std::fs::{self, DirEntry, File, OpenOptions};
use std::io;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
#[cfg(windows)]
use std::sync::Arc;
#[cfg(windows)]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex};
use unicode_normalization::UnicodeNormalization;

/// File or directory identity: `(dev, ino)` on Unix, `(volume_serial_number,
/// file_index)` on Windows, `None` elsewhere.
pub(crate) type FileId = Option<(u64, u64)>;

/// Version-control metadata: listed once, never entered or read. A file
/// counts too (a submodule's or worktree's `.git`).
const VCS: &[&str] = &[".git", ".hg", ".svn", ".bzr"];

/// Maximum parallel walk workers; bounded so open directory handles stay tiny.
const MAX_WALK_WORKERS: usize = 16;

/// On Windows, directories with more regular files than this split their
/// per-file identity opens into parallel chunks while holding `before_file`
/// open (avoids single-folder stragglers such as Node.js's 5,309-file
/// `test/parallel/`).
const DEFAULT_FILE_CHUNK_SIZE: usize = 64;

#[cfg(windows)]
const FILE_ATTRIBUTE_DIRECTORY: u64 = 0x10;
#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u64 = 0x0400;

/// A directory waiting to be listed.
struct Dir {
    disk: PathBuf,
    /// NFC path; empty for the root.
    rel: String,
    /// The path as named on disk; empty for the root.
    raw: String,
    depth: u32,
    /// Whether a sibling in its parent directory differed only by case (D13).
    /// Emitted as a notice only once the directory is actually listed, never
    /// beside an `unreadable` or `changed-during-scan` skip (audit GA-29).
    case_collision: bool,
    /// Identity recorded when the parent listed this directory; `None` for the
    /// root (which the user named and may be a link) and on platforms without
    /// file identities.
    identity: FileId,
}

/// An entry whose name can be a [`RelPath`] segment.
struct Entry {
    entry: DirEntry,
    nfc: String,
    rel: RelPath,
    raw: String,
    case_collision: bool,
}

/// A regular file awaiting its Windows file identity in a parallel chunk.
#[cfg(windows)]
struct PendingFile {
    disk: PathBuf,
    rel: RelPath,
    raw: String,
    size: u64,
    case_collision: bool,
}

/// Holds a directory's pre-listing handle open while worker threads resolve
/// its regular files' identities in parallel chunks. The last chunk to finish
/// runs the post-listing identity check while `before` is still open, and
/// commits or discards the whole directory's results.
#[cfg(windows)]
struct PendingDir {
    disk: PathBuf,
    raw: String,
    case_collision: bool,
    before: Option<(File, FileId)>,
    remaining: AtomicUsize,
    results: Mutex<DirResults>,
}

#[derive(Default)]
struct DirResults {
    files: Vec<PlannedFile>,
    skipped: Vec<SkipRecord>,
    subdirs: Vec<Dir>,
}

/// Points inside [`process_dir`] and chunk finalization where deterministic
/// tests inject concurrent swaps or panics. Zero-cost in production because
/// the hook-less path passes a no-op closure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WalkHook {
    /// Before `process_dir` opens a non-root directory.
    BeforeOpen,
    /// After the pre-listing identity check, before `fs::read_dir`.
    BeforeReadDir,
    /// After `fs::read_dir` (and child identity reads) complete, before the
    /// post-listing identity check.
    AfterReadDir,
}

/// Why listing a directory did not produce entries.
enum ListError {
    /// The root itself failed: fatal to intake.
    Root(io::Error),
    /// A non-root directory was unreadable or changed during the scan.
    Skip(SkipReason),
}

enum Task {
    Dir(Dir),
    #[cfg(windows)]
    FileChunk {
        parent: Arc<PendingDir>,
        files: Vec<PendingFile>,
    },
}

struct QueueState {
    tasks: Vec<Task>,
    in_flight: usize,
    aborted: bool,
}

struct WorkQueue {
    state: Mutex<QueueState>,
    ready: Condvar,
}

impl WorkQueue {
    fn new(initial: Vec<Task>) -> Self {
        let in_flight = initial.len();
        Self {
            state: Mutex::new(QueueState {
                tasks: initial,
                in_flight,
                aborted: false,
            }),
            ready: Condvar::new(),
        }
    }

    fn push_many(&self, tasks: impl IntoIterator<Item = Task>) {
        let mut s = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if s.aborted {
            return;
        }
        let before = s.tasks.len();
        s.tasks.extend(tasks);
        let added = s.tasks.len() - before;
        if added > 0 {
            s.in_flight += added;
            if added == 1 {
                self.ready.notify_one();
            } else {
                self.ready.notify_all();
            }
        }
    }

    /// Pops the next task, or returns `None` once all work completes or aborts.
    fn pop(&self) -> Option<Task> {
        let mut s = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            if s.aborted {
                return None;
            }
            if let Some(task) = s.tasks.pop() {
                return Some(task);
            }
            if s.in_flight == 0 {
                return None;
            }
            s = self.ready.wait(s).unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }

    fn finish_one(&self) {
        let mut s = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        s.in_flight = s.in_flight.saturating_sub(1);
        if s.in_flight == 0 {
            self.ready.notify_all();
        }
    }

    /// Aborts the queue on a worker panic so waiting workers wake and exit
    /// immediately rather than hanging on the condvar.
    fn abort(&self) {
        let mut s = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        s.aborted = true;
        s.tasks.clear();
        self.ready.notify_all();
    }
}

/// Ensures every popped task either decrements `in_flight` on normal exit or
/// aborts the queue if the worker unwinds from a panic.
struct TaskGuard<'a> {
    queue: &'a WorkQueue,
    completed: bool,
}

impl<'a> TaskGuard<'a> {
    fn new(queue: &'a WorkQueue) -> Self {
        Self {
            queue,
            completed: false,
        }
    }

    fn complete(mut self) {
        self.completed = true;
    }
}

impl Drop for TaskGuard<'_> {
    fn drop(&mut self) {
        if self.completed {
            self.queue.finish_one();
        } else {
            self.queue.abort();
        }
    }
}

/// Walks `root` using up to 16 worker threads (bounded by
/// `available_parallelism`) and returns the sorted plan. `root` itself may be
/// a link (the user named it); nothing inside it is followed.
pub fn plan(root: &Path, config: &Config) -> Result<Plan, IntakeError> {
    let default = std::thread::available_parallelism().unwrap_or(NonZeroUsize::MIN);
    plan_with_threads(root, config, default)
}

/// Walks `root` with at most `threads` worker threads (clamped to 16).
/// When `threads` is `1`, runs serially on the calling thread without spawning
/// workers.
pub fn plan_with_threads(root: &Path, config: &Config, threads: NonZeroUsize) -> Result<Plan, IntakeError> {
    let workers = threads.get().min(MAX_WALK_WORKERS);
    if workers <= 1 {
        return plan_with_hook(root, config, |_, _| {});
    }
    plan_parallel_with_hook(root, config, workers, DEFAULT_FILE_CHUNK_SIZE, &|_, _| {})
}

fn plan_parallel_with_hook(
    root: &Path,
    config: &Config,
    workers: usize,
    chunk_size: usize,
    hook: &(impl Fn(WalkHook, &str) + Sync),
) -> Result<Plan, IntakeError> {
    #[cfg(not(windows))]
    let _ = chunk_size;

    root_is_dir(root)?;
    let root_dir = Dir {
        disk: root.to_path_buf(),
        rel: String::new(),
        raw: String::new(),
        depth: 0,
        case_collision: false,
        identity: None,
    };

    let mut files = Vec::new();
    let mut skipped = Vec::new();
    let mut initial_tasks = Vec::new();

    let chunk_opt = Some(chunk_size.max(1));
    match process_dir(root_dir, config, chunk_opt, hook) {
        Ok(DirOutcome::Done(res)) => {
            files.extend(res.files);
            skipped.extend(res.skipped);
            initial_tasks.extend(res.subdirs.into_iter().map(Task::Dir));
        }
        #[cfg(windows)]
        Ok(DirOutcome::Chunked(chunks)) => {
            initial_tasks.extend(chunks);
        }
        Err(ListError::Root(e)) => return Err(IntakeError::Root(e)),
        Err(ListError::Skip(reason)) => skipped.push(record("", reason)),
    }

    if !initial_tasks.is_empty() {
        let queue = WorkQueue::new(initial_tasks);
        let shared = Mutex::new((files, skipped));
        std::thread::scope(|s| {
            for _ in 0..workers {
                s.spawn(|| {
                    let mut local_files = Vec::new();
                    let mut local_skipped = Vec::new();
                    while let Some(task) = queue.pop() {
                        let guard = TaskGuard::new(&queue);
                        match task {
                            Task::Dir(dir) => {
                                let raw = dir.raw.clone();
                                match process_dir(dir, config, chunk_opt, hook) {
                                    Ok(DirOutcome::Done(res)) => {
                                        local_files.extend(res.files);
                                        local_skipped.extend(res.skipped);
                                        queue.push_many(res.subdirs.into_iter().map(Task::Dir));
                                    }
                                    #[cfg(windows)]
                                    Ok(DirOutcome::Chunked(chunks)) => {
                                        queue.push_many(chunks);
                                    }
                                    Err(ListError::Skip(reason)) => local_skipped.push(record(&raw, reason)),
                                    Err(ListError::Root(_)) => {
                                        // Only depth 0 returns ListError::Root, handled above.
                                        local_skipped.push(record(&raw, SkipReason::Unreadable));
                                    }
                                }
                            }
                            #[cfg(windows)]
                            Task::FileChunk {
                                parent,
                                files: chunk_files,
                            } => {
                                if let Some(subdirs) =
                                    run_file_chunk(parent, chunk_files, &mut local_files, &mut local_skipped, hook)
                                {
                                    queue.push_many(subdirs.into_iter().map(Task::Dir));
                                }
                            }
                        }
                        guard.complete();
                    }
                    if !local_files.is_empty() || !local_skipped.is_empty() {
                        let mut g = shared.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                        g.0.extend(local_files);
                        g.1.extend(local_skipped);
                    }
                });
            }
        });
        let (f, sk) = shared.into_inner().unwrap_or_else(std::sync::PoisonError::into_inner);
        files = f;
        skipped = sk;
    }

    Ok(finalize_plan(root, config, files, skipped))
}

/// Processes one parallel Windows file-identity chunk. When this is the last
/// chunk for `parent`, runs the post-listing identity check while
/// `parent.before` is still open and returns any child directories to enqueue
/// if the check passes.
#[cfg(windows)]
fn run_file_chunk(
    parent: Arc<PendingDir>,
    chunk_files: Vec<PendingFile>,
    local_files: &mut Vec<PlannedFile>,
    local_skipped: &mut Vec<SkipRecord>,
    hook: &(impl Fn(WalkHook, &str) + Sync),
) -> Option<Vec<Dir>> {
    let mut chunk_planned = Vec::with_capacity(chunk_files.len());
    let mut chunk_skipped = Vec::new();
    for pf in chunk_files {
        match file_identity_at_path(&pf.disk) {
            Ok(identity) => {
                if pf.case_collision {
                    chunk_skipped.push(record(&pf.raw, SkipReason::CaseCollision));
                }
                chunk_planned.push(PlannedFile {
                    raw: (pf.raw != pf.rel.as_str()).then_some(pf.raw),
                    path: pf.rel,
                    size: pf.size,
                    identity,
                });
            }
            Err(reason) => chunk_skipped.push(record(&pf.raw, reason)),
        }
    }
    {
        let mut guard = parent.results.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.files.extend(chunk_planned);
        guard.skipped.extend(chunk_skipped);
    }
    if parent.remaining.fetch_sub(1, Ordering::AcqRel) == 1 {
        // Last chunk for this directory: verify `after_id == before_id`
        // while `parent.before` is still open.
        let verified = match &parent.before {
            Some((_, before_id)) => {
                hook(WalkHook::AfterReadDir, &parent.raw);
                verify_after_open(&parent.disk, *before_id).is_ok()
            }
            None => true,
        };
        let subdirs = if verified {
            let mut guard = parent.results.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if parent.case_collision {
                local_skipped.push(record(&parent.raw, SkipReason::CaseCollision));
            }
            local_files.extend(std::mem::take(&mut guard.files));
            local_skipped.extend(std::mem::take(&mut guard.skipped));
            Some(std::mem::take(&mut guard.subdirs))
        } else {
            local_skipped.push(record(&parent.raw, SkipReason::ChangedDuringScan));
            None
        };
        drop(parent);
        subdirs
    } else {
        None
    }
}

fn plan_with_hook(root: &Path, config: &Config, hook: impl Fn(WalkHook, &str)) -> Result<Plan, IntakeError> {
    root_is_dir(root)?;
    let mut files = Vec::new();
    let mut skipped = Vec::new();
    let mut stack = vec![Dir {
        disk: root.to_path_buf(),
        rel: String::new(),
        raw: String::new(),
        depth: 0,
        case_collision: false,
        identity: None,
    }];
    // An explicit stack, not recursion: a deep tree cannot overflow it.
    while let Some(dir) = stack.pop() {
        let raw = dir.raw.clone();
        match process_dir(dir, config, None, &hook) {
            Ok(DirOutcome::Done(res)) => {
                files.extend(res.files);
                skipped.extend(res.skipped);
                stack.extend(res.subdirs);
            }
            #[cfg(windows)]
            Ok(DirOutcome::Chunked(_)) => unreachable!("serial mode never chunks"),
            Err(ListError::Root(e)) => return Err(IntakeError::Root(e)),
            Err(ListError::Skip(reason)) => skipped.push(record(&raw, reason)),
        }
    }
    Ok(finalize_plan(root, config, files, skipped))
}

fn finalize_plan(root: &Path, config: &Config, mut files: Vec<PlannedFile>, mut skipped: Vec<SkipRecord>) -> Plan {
    // D3: byte order of the NFC path, whatever order the OS listed.
    files.sort_by(|a, b| a.path.cmp(&b.path));
    debug_assert!(files.windows(2).all(|w| w[0].path < w[1].path), "one file per path");
    skipped.sort();
    skipped.dedup();
    Plan {
        root: root.to_path_buf(),
        config: *config,
        files,
        skipped,
    }
}

enum DirOutcome {
    Done(DirResults),
    #[cfg(windows)]
    Chunked(Vec<Task>),
}

/// Lists and visits one directory.
///
/// For every non-root directory (`dir.depth > 0`), opens the directory without
/// following links before and after `fs::read_dir` (and child identity reads),
/// checking its identity against `dir.identity` and itself, discarding all
/// entries and child skip records if the directory changed during the listing
/// (audit GA-06).
fn process_dir(
    dir: Dir,
    config: &Config,
    chunk_size: Option<usize>,
    hook: &impl Fn(WalkHook, &str),
) -> Result<DirOutcome, ListError> {
    #[cfg(not(windows))]
    let _ = chunk_size;

    let before = if dir.depth > 0 {
        hook(WalkHook::BeforeOpen, &dir.raw);
        let (file, is_dir, id) =
            open_dir_no_follow(&dir.disk).map_err(|_| ListError::Skip(after_failed_dir_open(&dir.disk)))?;
        if !is_dir {
            return Err(ListError::Skip(SkipReason::ChangedDuringScan));
        }
        if id != dir.identity {
            return Err(ListError::Skip(SkipReason::ChangedDuringScan));
        }
        hook(WalkHook::BeforeReadDir, &dir.raw);
        Some((file, id))
    } else {
        None
    };

    let read_dir = match fs::read_dir(&dir.disk) {
        Ok(rd) => rd,
        Err(e) if dir.depth == 0 => return Err(ListError::Root(e)),
        Err(_) => return Err(ListError::Skip(after_failed_dir_open(&dir.disk))),
    };

    let mut entries = Vec::new();
    let mut dir_skipped = Vec::new();
    for item in read_dir {
        let entry = match item {
            Ok(entry) => entry,
            Err(e) if dir.depth == 0 => return Err(ListError::Root(e)),
            Err(_) => {
                dir_skipped.push(record(&dir.raw, SkipReason::Unreadable));
                continue;
            }
        };
        let os_name = entry.file_name();
        let Some(name) = os_name.to_str() else {
            let lossy = join(&dir.raw, &os_name.to_string_lossy());
            dir_skipped.push(record(&lossy, SkipReason::UnrepresentablePath));
            continue;
        };
        let raw = join(&dir.raw, name);
        let nfc: String = if name.is_ascii() {
            name.to_owned()
        } else {
            name.nfc().collect()
        };
        match RelPath::new(&join(&dir.rel, &nfc)) {
            Ok(rel) => entries.push(Entry {
                entry,
                nfc,
                rel,
                raw,
                case_collision: false,
            }),
            Err(_) => dir_skipped.push(record(&raw, SkipReason::UnrepresentablePath)),
        }
    }

    let kept = if entries.len() <= 1 {
        entries
    } else {
        // D14: sort by NFC name; equal neighbours collide.
        entries.sort_by(|a, b| a.nfc.cmp(&b.nfc));
        let n = entries.len();
        let same = |i: usize, j: usize| entries[i].nfc == entries[j].nfc;
        let collides: Vec<bool> = (0..n)
            .map(|i| (i > 0 && same(i - 1, i)) || (i + 1 < n && same(i, i + 1)))
            .collect();
        let mut kept = Vec::with_capacity(n);
        for (e, collides) in entries.into_iter().zip(collides) {
            if collides {
                dir_skipped.push(record(&e.raw, SkipReason::NormalizationCollision));
            } else {
                kept.push(e);
            }
        }

        // D13: mark names equal but for case; notices are emitted only for
        // entries that are actually scanned or entered, never beside a skip
        // (audit GA-29).
        let noted = case_collision_flags(&kept);
        for (e, collided) in kept.iter_mut().zip(noted) {
            e.case_collision = collided;
        }
        kept
    };

    #[cfg(windows)]
    let chunk_limit = chunk_size.filter(|&lim| kept.len() > lim);
    #[cfg(windows)]
    let mut pending_files = Vec::new();

    let mut results = DirResults {
        files: Vec::new(),
        skipped: dir_skipped,
        subdirs: Vec::new(),
    };

    for e in kept {
        let ft = match e.entry.file_type() {
            Ok(ft) => ft,
            Err(err) => {
                results.skipped.push(record(&e.raw, gone_or_unreadable(&err)));
                continue;
            }
        };
        let vcs = VCS.iter().any(|v| e.nfc.eq_ignore_ascii_case(v));
        // On Windows, `is_symlink` covers junctions and other name surrogates.
        if ft.is_symlink() {
            results.skipped.push(record(&e.raw, SkipReason::Symlink));
        } else if vcs && (ft.is_dir() || ft.is_file()) {
            results.skipped.push(record(&e.raw, SkipReason::VcsMetadata));
        } else if ft.is_dir() {
            if dir.depth >= config.max_depth {
                results.skipped.push(record(&e.raw, SkipReason::TooDeep));
            } else {
                let disk = e.entry.path();
                match dir_identity_at(&e.entry, &disk) {
                    Ok(id) => results.subdirs.push(Dir {
                        disk,
                        rel: e.rel.as_str().to_owned(),
                        raw: e.raw,
                        depth: dir.depth + 1,
                        case_collision: e.case_collision,
                        identity: id,
                    }),
                    Err(reason) => results.skipped.push(record(&e.raw, reason)),
                }
            }
        } else if ft.is_file() {
            // `DirEntry::metadata` does not follow links.
            match e.entry.metadata() {
                Err(err) => results.skipped.push(record(&e.raw, gone_or_unreadable(&err))),
                Ok(md) if !md.is_file() => results.skipped.push(record(&e.raw, SkipReason::ChangedDuringScan)),
                Ok(md) if md.len() > config.max_file_bytes => {
                    results.skipped.push(record(&e.raw, SkipReason::TooLarge))
                }
                Ok(md) => {
                    #[cfg(windows)]
                    if chunk_limit.is_some() {
                        pending_files.push(PendingFile {
                            disk: e.entry.path(),
                            rel: e.rel,
                            raw: e.raw,
                            size: md.len(),
                            case_collision: e.case_collision,
                        });
                        continue;
                    }
                    match file_identity_at(&e.entry, &md) {
                        Ok(identity) => {
                            if e.case_collision {
                                // Every ledger path is the name on disk (SkipRecord::path), notices too.
                                results.skipped.push(record(&e.raw, SkipReason::CaseCollision));
                            }
                            results.files.push(PlannedFile {
                                raw: (e.raw != e.rel.as_str()).then_some(e.raw),
                                path: e.rel,
                                size: md.len(),
                                identity,
                            });
                        }
                        Err(reason) => results.skipped.push(record(&e.raw, reason)),
                    }
                }
            }
        } else {
            results.skipped.push(record(&e.raw, SkipReason::NotRegularFile));
        }
    }

    #[cfg(windows)]
    if let Some(lim) = chunk_limit
        && !pending_files.is_empty()
    {
        let chunk_count = pending_files.len().div_ceil(lim);
        let parent = Arc::new(PendingDir {
            disk: dir.disk,
            raw: dir.raw,
            case_collision: dir.case_collision,
            before,
            remaining: AtomicUsize::new(chunk_count),
            results: Mutex::new(results),
        });
        let mut tasks = Vec::with_capacity(chunk_count);
        let mut iter = pending_files.into_iter();
        loop {
            let chunk: Vec<PendingFile> = iter.by_ref().take(lim).collect();
            if chunk.is_empty() {
                break;
            }
            tasks.push(Task::FileChunk {
                parent: Arc::clone(&parent),
                files: chunk,
            });
        }
        return Ok(DirOutcome::Chunked(tasks));
    }

    if let Some((before_file, before_id)) = before {
        hook(WalkHook::AfterReadDir, &dir.raw);
        verify_after_open(&dir.disk, before_id)?;
        // Keep `before_file` open until after `after_id == before_id` so the OS
        // cannot recycle the inode or file index during the listing.
        drop(before_file);
    }

    if dir.case_collision {
        results.skipped.push(record(&dir.raw, SkipReason::CaseCollision));
    }
    Ok(DirOutcome::Done(results))
}

fn verify_after_open(disk: &Path, before_id: FileId) -> Result<(), ListError> {
    let (_after_file, after_is_dir, after_id) =
        open_dir_no_follow(disk).map_err(|_| ListError::Skip(SkipReason::ChangedDuringScan))?;
    if !after_is_dir {
        return Err(ListError::Skip(SkipReason::ChangedDuringScan));
    }
    if after_id != before_id {
        return Err(ListError::Skip(SkipReason::ChangedDuringScan));
    }
    Ok(())
}

/// Which NFC names collide when Unicode case-folded (D13).
fn case_collision_flags(entries: &[Entry]) -> Vec<bool> {
    case_collision_names(entries.iter().map(|e| e.nfc.as_str()))
}

fn case_collision_names<'a>(names: impl IntoIterator<Item = &'a str>) -> Vec<bool> {
    let mut folded: Vec<(String, usize)> = names
        .into_iter()
        .enumerate()
        .map(|(i, n)| (n.to_lowercase(), i))
        .collect();
    let mut noted = vec![false; folded.len()];
    folded.sort();
    for w in folded.windows(2) {
        if w[0].0 == w[1].0 {
            noted[w[0].1] = true;
            noted[w[1].1] = true;
        }
    }
    noted
}

/// A file that vanished changed during the scan; anything else is unreadable.
pub(crate) fn gone_or_unreadable(e: &io::Error) -> SkipReason {
    if e.kind() == io::ErrorKind::NotFound {
        SkipReason::ChangedDuringScan
    } else {
        SkipReason::Unreadable
    }
}

/// Why a directory open or listing failed: if the path is no longer a real
/// directory (gone, a link, a file), it changed during the scan; otherwise it
/// is unreadable.
fn after_failed_dir_open(path: &Path) -> SkipReason {
    match fs::symlink_metadata(path) {
        Ok(md) if !md.is_dir() => SkipReason::ChangedDuringScan,
        Ok(_) => SkipReason::Unreadable,
        Err(e) => gone_or_unreadable(&e),
    }
}

/// Why a regular-file open failed: if the path is no longer a regular file
/// (gone, a link, a directory), it changed during the scan; otherwise it is
/// unreadable.
pub(crate) fn after_failed_file_open(path: &Path) -> SkipReason {
    match fs::symlink_metadata(path) {
        Ok(md) if !md.is_file() => SkipReason::ChangedDuringScan,
        Ok(_) => SkipReason::Unreadable,
        Err(e) => gone_or_unreadable(&e),
    }
}

/// Opens `path` as a directory without following a link in the last component,
/// returning `(handle, is_dir, identity)` in one metadata syscall on Windows.
#[cfg(unix)]
fn open_dir_no_follow(path: &Path) -> io::Result<(File, bool, FileId)> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
        .open(path)?;
    let md = f.metadata()?;
    Ok((f, md.is_dir(), Some((md.dev(), md.ino()))))
}

#[cfg(windows)]
fn open_dir_no_follow(path: &Path) -> io::Result<(File, bool, FileId)> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    let f = OpenOptions::new()
        .access_mode(0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let info = winapi_util::file::information(&f)?;
    let attrs = info.file_attributes();
    let is_dir = if attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        f.metadata()?.is_dir()
    } else {
        attrs & FILE_ATTRIBUTE_DIRECTORY != 0
    };
    Ok((f, is_dir, info_identity(&info)))
}

#[cfg(not(any(unix, windows)))]
fn open_dir_no_follow(path: &Path) -> io::Result<(File, bool, FileId)> {
    let f = File::open(path)?;
    let md = f.metadata()?;
    Ok((f, md.is_dir(), None))
}

/// Reads the identity of a child directory seen during the walk.
#[cfg(unix)]
fn dir_identity_at(entry: &DirEntry, _disk: &Path) -> Result<FileId, SkipReason> {
    use std::os::unix::fs::MetadataExt;
    let md = entry.metadata().map_err(|e| gone_or_unreadable(&e))?;
    if !md.is_dir() {
        return Err(SkipReason::ChangedDuringScan);
    }
    Ok(Some((md.dev(), md.ino())))
}

#[cfg(windows)]
fn dir_identity_at(_entry: &DirEntry, disk: &Path) -> Result<FileId, SkipReason> {
    let (_f, is_dir, id) = open_dir_no_follow(disk).map_err(|_| after_failed_dir_open(disk))?;
    if !is_dir {
        return Err(SkipReason::ChangedDuringScan);
    }
    Ok(id)
}

#[cfg(not(any(unix, windows)))]
fn dir_identity_at(_entry: &DirEntry, _disk: &Path) -> Result<FileId, SkipReason> {
    Ok(None)
}

/// Reads the identity of a regular file seen during the walk.
#[cfg(unix)]
fn file_identity_at(_entry: &DirEntry, md: &fs::Metadata) -> Result<FileId, SkipReason> {
    use std::os::unix::fs::MetadataExt;
    Ok(Some((md.dev(), md.ino())))
}

#[cfg(windows)]
fn file_identity_at(entry: &DirEntry, _md: &fs::Metadata) -> Result<FileId, SkipReason> {
    file_identity_at_path(&entry.path())
}

#[cfg(windows)]
fn file_identity_at_path(disk: &Path) -> Result<FileId, SkipReason> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    let f = OpenOptions::new()
        .access_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(disk)
        .map_err(|_| after_failed_file_open(disk))?;
    let info = winapi_util::file::information(&f).map_err(|_| SkipReason::Unreadable)?;
    let attrs = info.file_attributes();
    let is_file = if attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        f.metadata().map_err(|_| SkipReason::Unreadable)?.is_file()
    } else {
        attrs & FILE_ATTRIBUTE_DIRECTORY == 0
    };
    if !is_file {
        return Err(SkipReason::ChangedDuringScan);
    }
    Ok(info_identity(&info))
}

#[cfg(not(any(unix, windows)))]
fn file_identity_at(_entry: &DirEntry, _md: &fs::Metadata) -> Result<FileId, SkipReason> {
    Ok(None)
}

/// Opens `path` for [`Plan::read`] without following a link in the last
/// component, returning `(handle, identity)` in a single metadata syscall on
/// Windows.
#[cfg(unix)]
pub(crate) fn open_file_for_read(path: &Path) -> Result<(File, FileId), SkipReason> {
    use std::os::unix::fs::MetadataExt;
    let (f, md) = crate::read::open_no_follow(path).map_err(|_| after_failed_file_open(path))?;
    if !md.is_file() {
        return Err(SkipReason::ChangedDuringScan);
    }
    Ok((f, Some((md.dev(), md.ino()))))
}

#[cfg(windows)]
pub(crate) fn open_file_for_read(path: &Path) -> Result<(File, FileId), SkipReason> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|_| after_failed_file_open(path))?;
    let info = winapi_util::file::information(&f).map_err(|_| SkipReason::Unreadable)?;
    let attrs = info.file_attributes();
    if attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        let md = f.metadata().map_err(|_| SkipReason::Unreadable)?;
        if !md.is_file() {
            return Err(SkipReason::ChangedDuringScan);
        }
        // Non-link reparse point (OneDrive placeholder / deduplicated file):
        // re-open normally so the filesystem filter serves its content.
        let f = File::open(path).map_err(|_| after_failed_file_open(path))?;
        let info = winapi_util::file::information(&f).map_err(|_| SkipReason::Unreadable)?;
        return Ok((f, info_identity(&info)));
    }
    if attrs & FILE_ATTRIBUTE_DIRECTORY != 0 {
        return Err(SkipReason::ChangedDuringScan);
    }
    Ok((f, info_identity(&info)))
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn open_file_for_read(path: &Path) -> Result<(File, FileId), SkipReason> {
    let (f, md) = crate::read::open_no_follow(path).map_err(|_| after_failed_file_open(path))?;
    if !md.is_file() {
        return Err(SkipReason::ChangedDuringScan);
    }
    Ok((f, None))
}

#[cfg(windows)]
fn info_identity(info: &winapi_util::file::Information) -> FileId {
    Some((info.volume_serial_number(), info.file_index()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Scratch(PathBuf);

    impl Scratch {
        fn new(name: &str) -> Self {
            static SEQ: AtomicUsize = AtomicUsize::new(0);
            let n = SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!("fx-intake-walk-{}-{n}-{name}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).expect("create scratch dir");
            Self(dir)
        }

        fn path(&self, rel: &str) -> PathBuf {
            self.0.join(rel)
        }

        fn write(&self, rel: &str, bytes: &[u8]) {
            let p = self.path(rel);
            fs::create_dir_all(p.parent().expect("parent")).expect("create parent");
            fs::write(p, bytes).expect("write");
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[cfg(any(unix, windows))]
    #[cfg_attr(
        windows,
        expect(
            clippy::disallowed_types,
            reason = "test fixture only: creates an NTFS junction via mklink /J without Administrator privileges (R11)"
        )
    )]
    fn link_dir(target: &Path, link: &Path) {
        #[cfg(unix)]
        std::os::unix::fs::symlink(target, link).expect("symlink dir");
        #[cfg(windows)]
        {
            let out = std::process::Command::new("cmd")
                .args(["/C", "mklink", "/J"])
                .arg(link)
                .arg(target)
                .output()
                .expect("run mklink /J");
            assert!(out.status.success(), "mklink /J failed: {out:?}");
        }
    }

    fn planned_paths(p: &Plan) -> Vec<&str> {
        p.files().iter().map(|f| f.path().as_str()).collect()
    }

    fn skip_pairs(p: &Plan) -> Vec<(&str, SkipReason)> {
        p.skipped().iter().map(|r| (r.path.as_str(), r.reason)).collect()
    }

    /// Runs a walk assertion in both serial mode (`plan_with_hook`) and
    /// parallel mode (`plan_parallel_with_hook` with `workers = 4, chunk_size = 2`)
    /// so every A-57 swap check covers the production parallel and chunked paths.
    fn run_serial_and_parallel(f: impl Fn(bool)) {
        f(false);
        f(true);
    }

    fn run_walk(
        root: &Path,
        config: &Config,
        parallel: bool,
        hook: &(impl Fn(WalkHook, &str) + Sync),
    ) -> Result<Plan, IntakeError> {
        if parallel {
            plan_parallel_with_hook(root, config, 4, 2, hook)
        } else {
            plan_with_hook(root, config, hook)
        }
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn a57_dir_swapped_for_link_before_open_is_caught() {
        run_serial_and_parallel(|parallel| {
            let s = Scratch::new("before-open-link");
            let outside = Scratch::new("before-open-outside");
            outside.write("sub/secret.rs", b"secret");
            s.write("ok.rs", b"ok");
            s.write("sub/in1.rs", b"in1");
            s.write("sub/in2.rs", b"in2");
            s.write("sub/in3.rs", b"in3");

            let p = run_walk(&s.0, &Config::default(), parallel, &|stage, raw| {
                if stage == WalkHook::BeforeOpen && raw == "sub" {
                    fs::rename(s.path("sub"), s.path("sub-old")).expect("rename");
                    link_dir(&outside.path("sub"), &s.path("sub"));
                }
            })
            .expect("plan");

            assert_eq!(planned_paths(&p), ["ok.rs"], "parallel={parallel}");
            assert_eq!(
                skip_pairs(&p),
                [("sub", SkipReason::ChangedDuringScan)],
                "parallel={parallel}"
            );
        });
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn a57_dir_moved_and_linked_to_same_identity_is_caught() {
        run_serial_and_parallel(|parallel| {
            let s = Scratch::new("same-id-link");
            s.write("ok.rs", b"ok");
            s.write("sub/in1.rs", b"in1");
            s.write("sub/in2.rs", b"in2");
            s.write("sub/in3.rs", b"in3");

            // Move `sub` to `sub-moved` (same volume, so same inode / file index!)
            // and replace `sub` with a link pointing to `sub-moved`. Following the
            // link would see the exact same identity; only no-follow catches it.
            let p = run_walk(&s.0, &Config::default(), parallel, &|stage, raw| {
                if stage == WalkHook::BeforeOpen && raw == "sub" {
                    fs::rename(s.path("sub"), s.path("sub-moved")).expect("rename");
                    link_dir(&s.path("sub-moved"), &s.path("sub"));
                }
            })
            .expect("plan");

            assert_eq!(planned_paths(&p), ["ok.rs"], "parallel={parallel}");
            assert_eq!(
                skip_pairs(&p),
                [("sub", SkipReason::ChangedDuringScan)],
                "parallel={parallel}"
            );
        });
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn a57_ancestor_swapped_for_link_before_open_is_caught() {
        run_serial_and_parallel(|parallel| {
            let s = Scratch::new("ancestor-link");
            let outside = Scratch::new("ancestor-outside");
            outside.write("a/b/secret.rs", b"secret");
            s.write("ok.rs", b"ok");
            s.write("a/b/in1.rs", b"in1");
            s.write("a/b/in2.rs", b"in2");
            s.write("a/b/in3.rs", b"in3");

            // When `a/b` is about to be opened, swap its parent `a` for a link to
            // `outside/a`. The last component `b` is still a real directory, so only
            // the `dir.identity` check catches the escape.
            let p = run_walk(&s.0, &Config::default(), parallel, &|stage, raw| {
                if stage == WalkHook::BeforeOpen && raw == "a/b" {
                    fs::rename(s.path("a"), s.path("a-old")).expect("rename");
                    link_dir(&outside.path("a"), &s.path("a"));
                }
            })
            .expect("plan");

            assert_eq!(planned_paths(&p), ["ok.rs"], "parallel={parallel}");
            assert_eq!(
                skip_pairs(&p),
                [("a/b", SkipReason::ChangedDuringScan)],
                "parallel={parallel}"
            );
        });
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn a57_dir_swapped_for_link_during_read_dir_is_caught() {
        run_serial_and_parallel(|parallel| {
            let s = Scratch::new("during-read-dir");
            let outside = Scratch::new("during-read-dir-outside");
            outside.write("sub/secret1.rs", b"secret1");
            outside.write("sub/secret2.rs", b"secret2");
            outside.write("sub/secret3.rs", b"secret3");
            outside.write("sub/too-big.bin", &[0u8; 32]);
            s.write("ok.rs", b"ok");
            s.write("sub/in1.rs", b"in1");
            s.write("sub/in2.rs", b"in2");
            s.write("sub/in3.rs", b"in3");

            // Swap happens AFTER the pre-listing check and BEFORE `fs::read_dir`,
            // so `read_dir` actually reads `outside/sub` (and in parallel mode
            // chunks its 3 files). The post-listing check must catch the swap and
            // discard every outside entry and skip record.
            let p = run_walk(
                &s.0,
                &Config {
                    max_file_bytes: 16,
                    max_depth: 64,
                },
                parallel,
                &|stage, raw| {
                    if stage == WalkHook::BeforeReadDir && raw == "sub" {
                        fs::rename(s.path("sub"), s.path("sub-old")).expect("rename");
                        link_dir(&outside.path("sub"), &s.path("sub"));
                    }
                },
            )
            .expect("plan");

            assert_eq!(planned_paths(&p), ["ok.rs"], "parallel={parallel}");
            assert_eq!(
                skip_pairs(&p),
                [("sub", SkipReason::ChangedDuringScan)],
                "parallel={parallel}"
            );
        });
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn a57_dir_swapped_for_other_real_dir_after_read_dir_is_caught() {
        run_serial_and_parallel(|parallel| {
            let s = Scratch::new("after-read-dir-real");
            s.write("ok.rs", b"ok");
            s.write("sub/in1.rs", b"in1");
            s.write("sub/in2.rs", b"in2");
            s.write("sub/in3.rs", b"in3");

            // Swap `sub` for a fresh real directory right before the post-listing
            // check (in parallel mode, inside the last `FileChunk`). Only
            // `after_id != before_id` catches it, and keeping `before` open
            // prevents inode/file-index reuse.
            let p = run_walk(&s.0, &Config::default(), parallel, &|stage, raw| {
                if stage == WalkHook::AfterReadDir && raw == "sub" {
                    fs::rename(s.path("sub"), s.path("sub-old")).expect("rename");
                    fs::create_dir(s.path("sub")).expect("mkdir replacement");
                }
            })
            .expect("plan");

            assert_eq!(planned_paths(&p), ["ok.rs"], "parallel={parallel}");
            assert_eq!(
                skip_pairs(&p),
                [("sub", SkipReason::ChangedDuringScan)],
                "parallel={parallel}"
            );
        });
    }

    #[test]
    fn a57_dir_swapped_for_file_or_deleted_before_open_is_changed() {
        run_serial_and_parallel(|parallel| {
            let s = Scratch::new("dir-to-file-or-gone");
            s.write("ok.rs", b"ok");
            s.write("to-file/in.rs", b"in");
            s.write("gone/in.rs", b"in");

            let p = run_walk(&s.0, &Config::default(), parallel, &|stage, raw| {
                if stage == WalkHook::BeforeOpen && raw == "to-file" {
                    fs::remove_dir_all(s.path("to-file")).expect("rm dir");
                    fs::write(s.path("to-file"), b"not a dir").expect("write file");
                }
                if stage == WalkHook::BeforeOpen && raw == "gone" {
                    fs::remove_dir_all(s.path("gone")).expect("rm dir");
                }
            })
            .expect("plan");

            assert_eq!(planned_paths(&p), ["ok.rs"], "parallel={parallel}");
            assert_eq!(
                skip_pairs(&p),
                [
                    ("gone", SkipReason::ChangedDuringScan),
                    ("to-file", SkipReason::ChangedDuringScan),
                ],
                "parallel={parallel}"
            );
        });
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn a57_dir_swapped_during_read_dir_discards_outside_list_skips() {
        run_serial_and_parallel(|parallel| {
            let s = Scratch::new("discard-skips");
            let outside = Scratch::new("discard-skips-outside");
            // U+0085 is a C1 control character: valid on NTFS/ext4/APFS, rejected by
            // RelPath::new inside `for item in read_dir`, so it records into `dir_skipped`
            // before the post-listing identity check runs.
            outside.write("sub/ctrl\u{85}.rs", b"1");
            outside.write("sub/s1.rs", b"1");
            outside.write("sub/s2.rs", b"2");
            outside.write("sub/s3.rs", b"3");
            s.write("ok.rs", b"ok");
            s.write("sub/in1.rs", b"in1");
            s.write("sub/in2.rs", b"in2");
            s.write("sub/in3.rs", b"in3");

            let p = run_walk(&s.0, &Config::default(), parallel, &|stage, raw| {
                if stage == WalkHook::BeforeReadDir && raw == "sub" {
                    fs::rename(s.path("sub"), s.path("sub-old")).expect("rename");
                    link_dir(&outside.path("sub"), &s.path("sub"));
                }
            })
            .expect("plan");

            assert_eq!(planned_paths(&p), ["ok.rs"], "parallel={parallel}");
            assert_eq!(
                skip_pairs(&p),
                [("sub", SkipReason::ChangedDuringScan)],
                "parallel={parallel}"
            );
        });
    }

    #[test]
    fn a62_parallel_walk_matches_serial_walk_byte_for_byte() {
        let s = Scratch::new("a62-par-vs-serial");
        // Exercise multi-level subdirs AND a >64-file flat directory (chunked path on Windows).
        for i in 0..140 {
            s.write(&format!("big/f{i:03}.txt"), b"hello");
        }
        for d in 0..8 {
            for f in 0..10 {
                s.write(&format!("tree/d{d}/sub/x{f}.rs"), b"fn f() {}");
            }
        }
        s.write("big/too-large.bin", &[0u8; 32]);
        s.write("tree/.git/config", b"vcs");

        let cfg = Config {
            max_file_bytes: 16,
            max_depth: 64,
        };
        let t1 = plan_with_threads(&s.0, &cfg, NonZeroUsize::new(1).expect("1")).expect("t1");
        let t4 = plan_with_threads(&s.0, &cfg, NonZeroUsize::new(4).expect("4")).expect("t4");
        let t16 = plan_with_threads(&s.0, &cfg, NonZeroUsize::new(16).expect("16")).expect("t16");

        assert_eq!(t4.files(), t1.files(), "4-worker plan matches 1-worker");
        assert_eq!(t4.skipped(), t1.skipped(), "4-worker skips match 1-worker");
        assert_eq!(t16.files(), t1.files(), "16-worker plan matches 1-worker");
        assert_eq!(t16.skipped(), t1.skipped(), "16-worker skips match 1-worker");
        assert_eq!(t16.files().len(), 220);
        assert_eq!(
            skip_pairs(&t16),
            [
                ("big/too-large.bin", SkipReason::TooLarge),
                ("tree/.git", SkipReason::VcsMetadata),
            ]
        );
    }

    #[test]
    fn a62_walker_panic_does_not_hang_other_workers() {
        let s = Scratch::new("a62-panic");
        for d in 0..6 {
            s.write(&format!("d{d}/a.rs"), b"a");
        }
        let res = std::panic::catch_unwind(|| {
            let _ = plan_parallel_with_hook(&s.0, &Config::default(), 4, 2, &|stage, raw| {
                if stage == WalkHook::BeforeOpen && raw == "d2" {
                    panic!("injected walker panic");
                }
            });
        });
        assert!(res.is_err(), "walker panic must propagate without hanging");
    }

    #[test]
    fn a62_unrepresentable_name_in_unswapped_dir_is_recorded() {
        let s = Scratch::new("a62-unrep");
        s.write("sub/ctrl\u{85}.rs", b"1");
        s.write("sub/ok.rs", b"2");
        let p = plan(&s.0, &Config::default()).expect("plan");
        assert_eq!(planned_paths(&p), ["sub/ok.rs"]);
        assert_eq!(skip_pairs(&p), [("sub/ctrl\u{85}.rs", SkipReason::UnrepresentablePath)]);
    }

    #[cfg(windows)]
    #[test]
    fn a62_open_dir_no_follow_reports_junction_as_not_dir() {
        let s = Scratch::new("a62-junc-not-dir");
        s.write("target/a.rs", b"x");
        link_dir(&s.path("target"), &s.path("junc"));
        let (_f, is_dir, _id) = open_dir_no_follow(&s.path("junc")).expect("open junction");
        assert!(!is_dir, "NTFS junction must not pass as a real directory");
    }

    #[cfg(windows)]
    #[test]
    fn a62_chunked_case_collision_notices_are_emitted() {
        // NTFS is case-insensitive, so exercise `run_file_chunk`'s file and
        // folder case-collision notice emission directly on a real scratch dir.
        let s = Scratch::new("a62-chunk-case");
        s.write("Sub/File.rs", b"x");
        let (before_file, is_dir, before_id) = open_dir_no_follow(&s.path("Sub")).expect("open Sub");
        assert!(is_dir);
        let parent = Arc::new(PendingDir {
            disk: s.path("Sub"),
            raw: "Sub".to_owned(),
            case_collision: true,
            before: Some((before_file, before_id)),
            remaining: AtomicUsize::new(1),
            results: Mutex::new(DirResults::default()),
        });
        let chunk = vec![PendingFile {
            disk: s.path("Sub/File.rs"),
            rel: RelPath::new("Sub/File.rs").expect("rel"),
            raw: "Sub/File.rs".to_owned(),
            size: 1,
            case_collision: true,
        }];
        let mut local_files = Vec::new();
        let mut local_skipped = Vec::new();
        let subdirs = run_file_chunk(parent, chunk, &mut local_files, &mut local_skipped, &|_, _| {});
        assert!(subdirs.is_some(), "unchanged folder must commit");
        assert_eq!(local_files.len(), 1);
        let mut got: Vec<(&str, SkipReason)> = local_skipped.iter().map(|r| (r.path.as_str(), r.reason)).collect();
        got.sort();
        assert_eq!(
            got,
            [
                ("Sub", SkipReason::CaseCollision),
                ("Sub/File.rs", SkipReason::CaseCollision),
            ]
        );
    }

    #[test]
    fn case_collision_names_marks_only_colliding_siblings() {
        assert_eq!(
            case_collision_names(["BIG.bin", "big.bin", "other.bin", "Caf\u{e9}.pem", "caf\u{e9}.pem"]),
            [true, true, false, true, true]
        );
    }
}
