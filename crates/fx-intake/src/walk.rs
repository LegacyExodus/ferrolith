//! Phase 1: one walk of the tree. Nothing is followed and nothing is read.
//!
//! Every non-root directory is opened without following links, and its file
//! identity is checked against the identity recorded when its parent listed it,
//! then again after it is listed (audit GA-06). The first handle stays open
//! across the listing and the second check, so the OS cannot recycle the inode
//! or file ID meanwhile.
//!
//! Each child's identity comes from the listing. On Unix it is each entry's
//! `lstat`. On Windows it is `FileIdExtdDirectoryInfo`, read through the
//! directory's open handle (`fx-winfs`, ADR-0011, QUEUE A-65), so no child is
//! opened. Where a Windows file system refuses that class, the walk falls back
//! to `fs::read_dir` and one no-follow open per child.
//!
//! When the caller allows more than one worker thread ([`plan_with_threads`]),
//! directories are walked in parallel with `std::thread::scope`, then `files`
//! and `skipped` are sorted, so the [`Plan`] is byte-for-byte identical at
//! every thread count (D3, QUEUE A-62).
//!
//! Primary sources:
//! - POSIX `open(2)` (`O_NOFOLLOW`, `O_DIRECTORY`) and `stat(2)` (`st_dev`, `st_ino`).
//! - Win32 `CreateFileW` (`FILE_FLAG_BACKUP_SEMANTICS = 0x0200_0000`,
//!   `FILE_FLAG_OPEN_REPARSE_POINT = 0x0020_0000`, `FILE_LIST_DIRECTORY = 0x1`);
//!   `GetFileInformationByHandleEx` (`FileIdInfo`, `FileIdExtdDirectoryInfo`)
//!   through `fx-winfs`; `GetFileInformationByHandle` through `winapi-util` as
//!   the fallback. std's `windows_by_handle` is unstable:
//!   <https://github.com/rust-lang/rust/issues/63010>.

use crate::{Config, IntakeError, Plan, PlannedFile, join, record, root_is_dir};
use fx_core::{RelPath, SkipReason, SkipRecord};
use std::ffi::OsString;
use std::fs::{self, DirEntry, File, OpenOptions};
use std::io;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::{Condvar, Mutex};
use unicode_normalization::UnicodeNormalization;

/// File or directory identity: `(dev, ino)` on Unix, `(volume serial number,
/// 128-bit file ID)` on Windows, `None` elsewhere.
pub(crate) type FileId = Option<(u64, u128)>;

/// Version-control metadata: listed once, never entered or read. A file
/// counts too (a submodule's or worktree's `.git`).
const VCS: &[&str] = &[".git", ".hg", ".svn", ".bzr"];

/// Maximum parallel walk workers; bounded so open directory handles stay tiny.
const MAX_WALK_WORKERS: usize = 16;

#[cfg(windows)]
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
#[cfg(windows)]
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
#[cfg(windows)]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
#[cfg(windows)]
const FILE_LIST_DIRECTORY: u32 = 0x1;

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

/// How the walk lists a directory and learns each child's identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Listing {
    /// On Windows, `FileIdExtdDirectoryInfo` through the directory's open
    /// handle: every child's identity without opening it (A-65), or
    /// [`Listing::ReadDir`] where the file system refuses the class. The same
    /// as `ReadDir` elsewhere.
    Ids,
    /// `fs::read_dir`; on Windows each child is then opened once, without
    /// following links, for its identity. Tests only: production reaches it
    /// through `Ids` when a file system refuses the ID listing.
    #[cfg(test)]
    ReadDir,
}

/// A directory's children as listed: each name and what the listing said about it.
type Children = Vec<(OsString, Seen)>;

/// What the listing said about one child.
enum Seen {
    /// From `fs::read_dir`: type, metadata and identity are read on demand.
    /// Boxed: a Windows `DirEntry` holds a whole `WIN32_FIND_DATAW`.
    ReadDir(Box<DirEntry>),
    /// From the Windows ID listing: all of it at once.
    #[cfg(windows)]
    Listed { kind: Kind, size: u64, identity: FileId },
}

/// A child's type, read as `std::fs::FileType` reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    /// A symbolic link, or on Windows any name-surrogate reparse point (junction).
    Link,
    Dir,
    File,
    /// A FIFO, socket or device.
    Other,
}

/// An entry whose name can be a [`RelPath`] segment.
struct Entry {
    /// The name as listed, for the path on disk.
    name: OsString,
    seen: Seen,
    nfc: String,
    rel: RelPath,
    raw: String,
    case_collision: bool,
}

#[derive(Default)]
struct DirResults {
    files: Vec<PlannedFile>,
    skipped: Vec<SkipRecord>,
    subdirs: Vec<Dir>,
}

/// Points inside [`process_dir`] where deterministic tests inject concurrent
/// swaps or panics. Zero-cost in production: the hook-less path passes a
/// no-op closure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WalkHook {
    /// Before `process_dir` opens a non-root directory.
    BeforeOpen,
    /// After the pre-listing identity check, before the listing.
    BeforeReadDir,
    /// After the listing and any child identity opens, before the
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

struct QueueState {
    tasks: Vec<Dir>,
    in_flight: usize,
    aborted: bool,
}

struct WorkQueue {
    state: Mutex<QueueState>,
    ready: Condvar,
}

impl WorkQueue {
    fn new(initial: Vec<Dir>) -> Self {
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

    fn push_many(&self, tasks: impl IntoIterator<Item = Dir>) {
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

    /// Pops the next directory, or returns `None` once all work completes or aborts.
    fn pop(&self) -> Option<Dir> {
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
        return plan_with_hook(root, config, Listing::Ids, |_, _| {});
    }
    plan_parallel_with_hook(root, config, workers, Listing::Ids, &|_, _| {})
}

fn plan_parallel_with_hook(
    root: &Path,
    config: &Config,
    workers: usize,
    listing: Listing,
    hook: &(impl Fn(WalkHook, &str) + Sync),
) -> Result<Plan, IntakeError> {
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
    let initial = match process_dir(root_dir, config, listing, hook) {
        Ok(res) => {
            files.extend(res.files);
            skipped.extend(res.skipped);
            res.subdirs
        }
        Err(ListError::Root(e)) => return Err(IntakeError::Root(e)),
        Err(ListError::Skip(reason)) => {
            skipped.push(record("", reason));
            Vec::new()
        }
    };

    if !initial.is_empty() {
        let queue = WorkQueue::new(initial);
        let shared = Mutex::new((files, skipped));
        std::thread::scope(|s| {
            for _ in 0..workers {
                s.spawn(|| {
                    let mut local_files = Vec::new();
                    let mut local_skipped = Vec::new();
                    while let Some(dir) = queue.pop() {
                        let guard = TaskGuard::new(&queue);
                        let raw = dir.raw.clone();
                        match process_dir(dir, config, listing, hook) {
                            Ok(res) => {
                                local_files.extend(res.files);
                                local_skipped.extend(res.skipped);
                                queue.push_many(res.subdirs);
                            }
                            Err(ListError::Skip(reason)) => local_skipped.push(record(&raw, reason)),
                            Err(ListError::Root(_)) => {
                                // Only depth 0 returns ListError::Root, handled above.
                                local_skipped.push(record(&raw, SkipReason::Unreadable));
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

fn plan_with_hook(
    root: &Path,
    config: &Config,
    listing: Listing,
    hook: impl Fn(WalkHook, &str),
) -> Result<Plan, IntakeError> {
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
        match process_dir(dir, config, listing, &hook) {
            Ok(res) => {
                files.extend(res.files);
                skipped.extend(res.skipped);
                stack.extend(res.subdirs);
            }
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

/// Lists and visits one directory.
///
/// For every non-root directory (`dir.depth > 0`), opens the directory without
/// following links before and after the listing (and any child identity
/// opens), checking its identity against `dir.identity` and itself; if it
/// changed, every entry and child skip record is discarded (audit GA-06).
fn process_dir(
    dir: Dir,
    config: &Config,
    listing: Listing,
    hook: &impl Fn(WalkHook, &str),
) -> Result<DirResults, ListError> {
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

    let (children, mut dir_skipped) = list(&dir, before.as_ref().map(|(f, _)| f), listing)?;

    let mut entries = Vec::new();
    for (os_name, seen) in children {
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
                name: os_name,
                seen,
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

    let mut results = DirResults {
        files: Vec::new(),
        skipped: dir_skipped,
        subdirs: Vec::new(),
    };

    for e in kept {
        let kind = match &e.seen {
            Seen::ReadDir(entry) => match entry.file_type() {
                // On Windows, `is_symlink` covers junctions and other name surrogates.
                Ok(ft) if ft.is_symlink() => Kind::Link,
                Ok(ft) if ft.is_dir() => Kind::Dir,
                Ok(ft) if ft.is_file() => Kind::File,
                Ok(_) => Kind::Other,
                Err(err) => {
                    results.skipped.push(record(&e.raw, gone_or_unreadable(&err)));
                    continue;
                }
            },
            #[cfg(windows)]
            Seen::Listed { kind, .. } => *kind,
        };
        let vcs = VCS.iter().any(|v| e.nfc.eq_ignore_ascii_case(v));
        match kind {
            Kind::Link => results.skipped.push(record(&e.raw, SkipReason::Symlink)),
            Kind::Dir | Kind::File if vcs => results.skipped.push(record(&e.raw, SkipReason::VcsMetadata)),
            Kind::Dir if dir.depth >= config.max_depth => results.skipped.push(record(&e.raw, SkipReason::TooDeep)),
            Kind::Dir => {
                let disk = dir.disk.join(&e.name);
                let identity = match &e.seen {
                    Seen::ReadDir(entry) => dir_identity_at(entry, &disk),
                    #[cfg(windows)]
                    Seen::Listed { identity, .. } => Ok(*identity),
                };
                match identity {
                    Ok(identity) => results.subdirs.push(Dir {
                        disk,
                        rel: e.rel.as_str().to_owned(),
                        raw: e.raw,
                        depth: dir.depth + 1,
                        case_collision: e.case_collision,
                        identity,
                    }),
                    Err(reason) => results.skipped.push(record(&e.raw, reason)),
                }
            }
            Kind::File => {
                let planned = match &e.seen {
                    Seen::ReadDir(entry) => read_dir_file(entry, config),
                    #[cfg(windows)]
                    Seen::Listed { size, identity, .. } => {
                        if *size > config.max_file_bytes {
                            Err(SkipReason::TooLarge)
                        } else {
                            Ok((*size, *identity))
                        }
                    }
                };
                match planned {
                    Ok((size, identity)) => {
                        if e.case_collision {
                            // Every ledger path is the name on disk (SkipRecord::path), notices too.
                            results.skipped.push(record(&e.raw, SkipReason::CaseCollision));
                        }
                        results.files.push(PlannedFile {
                            raw: (e.raw != e.rel.as_str()).then_some(e.raw),
                            path: e.rel,
                            size,
                            identity,
                        });
                    }
                    Err(reason) => results.skipped.push(record(&e.raw, reason)),
                }
            }
            Kind::Other => results.skipped.push(record(&e.raw, SkipReason::NotRegularFile)),
        }
    }

    if let Some((before_file, before_id)) = before {
        hook(WalkHook::AfterReadDir, &dir.raw);
        verify_after_open(&dir.disk, before_id)?;
        // Keep `before_file` open until after `after_id == before_id` so the OS
        // cannot recycle the inode or file ID during the listing.
        drop(before_file);
    }

    if dir.case_collision {
        results.skipped.push(record(&dir.raw, SkipReason::CaseCollision));
    }
    Ok(results)
}

/// Lists `dir`: each child's name and what the listing says about it, plus
/// the ledger records of entries the OS could not list. `handle` is the
/// directory's open no-follow handle; `None` for the root.
fn list(dir: &Dir, handle: Option<&File>, listing: Listing) -> Result<(Children, Vec<SkipRecord>), ListError> {
    #[cfg(windows)]
    if listing == Listing::Ids {
        let listed = list_with_ids(&dir.disk, handle).map_err(|e| {
            if dir.depth == 0 {
                ListError::Root(e)
            } else {
                ListError::Skip(after_failed_dir_open(&dir.disk))
            }
        })?;
        if let Some(children) = listed {
            return Ok((children, Vec::new()));
        }
    }
    #[cfg(not(windows))]
    let _ = (handle, listing);

    let read_dir = match fs::read_dir(&dir.disk) {
        Ok(rd) => rd,
        Err(e) if dir.depth == 0 => return Err(ListError::Root(e)),
        Err(_) => return Err(ListError::Skip(after_failed_dir_open(&dir.disk))),
    };
    let mut children = Vec::new();
    let mut skipped = Vec::new();
    for item in read_dir {
        match item {
            Ok(entry) => children.push((entry.file_name(), Seen::ReadDir(Box::new(entry)))),
            Err(e) if dir.depth == 0 => return Err(ListError::Root(e)),
            Err(_) => skipped.push(record(&dir.raw, SkipReason::Unreadable)),
        }
    }
    Ok((children, skipped))
}

/// Lists a directory through `handle` (the root is opened here, following a
/// link the user named) with every child's identity. `Ok(None)` when the file
/// system refuses the classes or lists without IDs: the caller falls back to
/// `fs::read_dir`.
#[cfg(windows)]
fn list_with_ids(disk: &Path, handle: Option<&File>) -> io::Result<Option<Children>> {
    use std::os::windows::fs::OpenOptionsExt;
    let opened;
    let h = if let Some(h) = handle {
        h
    } else {
        opened = OpenOptions::new()
            .access_mode(FILE_LIST_DIRECTORY)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(disk)?;
        &opened
    };
    let volume = match fx_winfs::file_id(h) {
        Ok(id) => id.volume,
        Err(e) if fx_winfs::is_refused(&e) => return Ok(None),
        Err(e) => return Err(e),
    };
    match fx_winfs::list(h) {
        Ok(listed) => Ok(children_from_ids(volume, listed)),
        Err(e) if fx_winfs::is_refused(&e) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Turns an ID listing into children; `None` if any child's ID is 0, which a
/// file system that lists without IDs reports (the walk then opens each child).
#[cfg(windows)]
fn children_from_ids(volume: u64, listed: Vec<fx_winfs::Listed>) -> Option<Children> {
    use std::os::windows::ffi::OsStringExt;
    if listed.iter().any(|l| l.file == 0) {
        return None;
    }
    Some(
        listed
            .into_iter()
            .map(|l| {
                let seen = Seen::Listed {
                    kind: kind_of(l.attributes, l.reparse_tag),
                    size: l.size,
                    identity: Some((volume, l.file)),
                };
                (OsString::from_wide(&l.name), seen)
            })
            .collect(),
    )
}

/// A listed child's type, as std's `FileType` reads it on Windows: a reparse
/// point whose tag is a name surrogate (symbolic link, junction, mount point)
/// is a link; any other reparse point (a OneDrive placeholder, a deduplicated
/// file) is the directory or file it holds.
#[cfg(windows)]
fn kind_of(attributes: u32, reparse_tag: u32) -> Kind {
    /// Bit 29 of a reparse tag: the reparse point names another file (`IsReparseTagNameSurrogate`).
    const NAME_SURROGATE: u32 = 0x2000_0000;
    if attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 && reparse_tag & NAME_SURROGATE != 0 {
        Kind::Link
    } else if attributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
        Kind::Dir
    } else {
        Kind::File
    }
}

/// A regular file seen by `fs::read_dir`: its size and identity, or why it is skipped.
fn read_dir_file(entry: &DirEntry, config: &Config) -> Result<(u64, FileId), SkipReason> {
    // `DirEntry::metadata` does not follow links.
    let md = entry.metadata().map_err(|e| gone_or_unreadable(&e))?;
    if !md.is_file() {
        return Err(SkipReason::ChangedDuringScan);
    }
    if md.len() > config.max_file_bytes {
        return Err(SkipReason::TooLarge);
    }
    Ok((md.len(), file_identity_at(entry, &md)?))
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
/// returning `(handle, is_dir, identity)`. On Windows the handle can also list
/// the directory (`FILE_LIST_DIRECTORY`).
#[cfg(unix)]
fn open_dir_no_follow(path: &Path) -> io::Result<(File, bool, FileId)> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
        .open(path)?;
    let md = f.metadata()?;
    Ok((f, md.is_dir(), Some((md.dev(), u128::from(md.ino())))))
}

#[cfg(windows)]
fn open_dir_no_follow(path: &Path) -> io::Result<(File, bool, FileId)> {
    use std::os::windows::fs::OpenOptionsExt;
    let f = OpenOptions::new()
        .access_mode(FILE_LIST_DIRECTORY)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    // std's `is_dir` is false for a junction or a directory symbolic link.
    let is_dir = f.metadata()?.is_dir();
    let id = handle_identity(&f)?;
    Ok((f, is_dir, id))
}

#[cfg(not(any(unix, windows)))]
fn open_dir_no_follow(path: &Path) -> io::Result<(File, bool, FileId)> {
    let f = File::open(path)?;
    let md = f.metadata()?;
    Ok((f, md.is_dir(), None))
}

/// Reads the identity of a child directory seen by `fs::read_dir`.
#[cfg(unix)]
fn dir_identity_at(entry: &DirEntry, _disk: &Path) -> Result<FileId, SkipReason> {
    use std::os::unix::fs::MetadataExt;
    let md = entry.metadata().map_err(|e| gone_or_unreadable(&e))?;
    if !md.is_dir() {
        return Err(SkipReason::ChangedDuringScan);
    }
    Ok(Some((md.dev(), u128::from(md.ino()))))
}

#[cfg(windows)]
fn dir_identity_at(_entry: &DirEntry, disk: &Path) -> Result<FileId, SkipReason> {
    #[cfg(test)]
    tests::CHILD_OPENS.set(tests::CHILD_OPENS.get() + 1);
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

/// Reads the identity of a regular file seen by `fs::read_dir`.
#[cfg(unix)]
fn file_identity_at(_entry: &DirEntry, md: &fs::Metadata) -> Result<FileId, SkipReason> {
    use std::os::unix::fs::MetadataExt;
    Ok(Some((md.dev(), u128::from(md.ino()))))
}

#[cfg(windows)]
fn file_identity_at(entry: &DirEntry, _md: &fs::Metadata) -> Result<FileId, SkipReason> {
    use std::os::windows::fs::OpenOptionsExt;
    #[cfg(test)]
    tests::CHILD_OPENS.set(tests::CHILD_OPENS.get() + 1);
    let disk = entry.path();
    let f = OpenOptions::new()
        .access_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&disk)
        .map_err(|_| after_failed_file_open(&disk))?;
    if !f.metadata().map_err(|_| SkipReason::Unreadable)?.is_file() {
        return Err(SkipReason::ChangedDuringScan);
    }
    handle_identity(&f).map_err(|_| SkipReason::Unreadable)
}

#[cfg(not(any(unix, windows)))]
fn file_identity_at(_entry: &DirEntry, _md: &fs::Metadata) -> Result<FileId, SkipReason> {
    Ok(None)
}

/// Opens `path` for [`Plan::read`] without following a link in the last
/// component, returning `(handle, identity)`.
#[cfg(unix)]
pub(crate) fn open_file_for_read(path: &Path) -> Result<(File, FileId), SkipReason> {
    use std::os::unix::fs::MetadataExt;
    let (f, md) = crate::read::open_no_follow(path).map_err(|_| after_failed_file_open(path))?;
    if !md.is_file() {
        return Err(SkipReason::ChangedDuringScan);
    }
    Ok((f, Some((md.dev(), u128::from(md.ino())))))
}

#[cfg(windows)]
pub(crate) fn open_file_for_read(path: &Path) -> Result<(File, FileId), SkipReason> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|_| after_failed_file_open(path))?;
    let md = f.metadata().map_err(|_| SkipReason::Unreadable)?;
    // std's `is_file` is false for a directory, a symbolic link or a junction.
    if !md.is_file() {
        return Err(SkipReason::ChangedDuringScan);
    }
    if md.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        // Non-link reparse point (OneDrive placeholder / deduplicated file):
        // re-open normally so the filesystem filter serves its content.
        let f = File::open(path).map_err(|_| after_failed_file_open(path))?;
        let id = handle_identity(&f).map_err(|_| SkipReason::Unreadable)?;
        return Ok((f, id));
    }
    let id = handle_identity(&f).map_err(|_| SkipReason::Unreadable)?;
    Ok((f, id))
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn open_file_for_read(path: &Path) -> Result<(File, FileId), SkipReason> {
    let (f, md) = crate::read::open_no_follow(path).map_err(|_| after_failed_file_open(path))?;
    if !md.is_file() {
        return Err(SkipReason::ChangedDuringScan);
    }
    Ok((f, None))
}

/// The identity of an open handle: `FileIdInfo` (128-bit, so unique on ReFS
/// too), or `GetFileInformationByHandle`'s 64-bit index where the file system
/// refuses `FileIdInfo`. A file system answers one way for every handle, so
/// the walk and the read always compare like with like; where `FileIdInfo` is
/// refused, the walk lists with `fs::read_dir` and opens each child.
#[cfg(windows)]
fn handle_identity(f: &File) -> io::Result<FileId> {
    match fx_winfs::file_id(f) {
        Ok(id) => Ok(Some((id.volume, id.file))),
        Err(e) if fx_winfs::is_refused(&e) => {
            let info = winapi_util::file::information(f)?;
            Ok(Some((info.volume_serial_number(), u128::from(info.file_index()))))
        }
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    thread_local! {
        /// Windows child opens for an identity on this thread (A-65).
        pub(super) static CHILD_OPENS: Cell<usize> = const { Cell::new(0) };
    }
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

    #[derive(Clone, Copy, Debug)]
    struct Mode {
        parallel: bool,
        listing: Listing,
    }

    /// Runs a walk assertion serially and on 4 workers, each with the ID
    /// listing (A-65) and with `fs::read_dir`, its fallback, so every A-57 swap
    /// check covers both listings on the production paths.
    fn run_every_mode(f: impl Fn(Mode)) {
        for parallel in [false, true] {
            for listing in [Listing::Ids, Listing::ReadDir] {
                f(Mode { parallel, listing });
            }
        }
    }

    fn run_walk(
        root: &Path,
        config: &Config,
        mode: Mode,
        hook: &(impl Fn(WalkHook, &str) + Sync),
    ) -> Result<Plan, IntakeError> {
        if mode.parallel {
            plan_parallel_with_hook(root, config, 4, mode.listing, hook)
        } else {
            plan_with_hook(root, config, mode.listing, hook)
        }
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn a57_dir_swapped_for_link_before_open_is_caught() {
        run_every_mode(|mode| {
            let s = Scratch::new("before-open-link");
            let outside = Scratch::new("before-open-outside");
            outside.write("sub/secret.rs", b"secret");
            s.write("ok.rs", b"ok");
            s.write("sub/in1.rs", b"in1");
            s.write("sub/in2.rs", b"in2");
            s.write("sub/in3.rs", b"in3");

            let p = run_walk(&s.0, &Config::default(), mode, &|stage, raw| {
                if stage == WalkHook::BeforeOpen && raw == "sub" {
                    fs::rename(s.path("sub"), s.path("sub-old")).expect("rename");
                    link_dir(&outside.path("sub"), &s.path("sub"));
                }
            })
            .expect("plan");

            assert_eq!(planned_paths(&p), ["ok.rs"], "{mode:?}");
            assert_eq!(skip_pairs(&p), [("sub", SkipReason::ChangedDuringScan)], "{mode:?}");
        });
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn a57_dir_moved_and_linked_to_same_identity_is_caught() {
        run_every_mode(|mode| {
            let s = Scratch::new("same-id-link");
            s.write("ok.rs", b"ok");
            s.write("sub/in1.rs", b"in1");
            s.write("sub/in2.rs", b"in2");
            s.write("sub/in3.rs", b"in3");

            // Move `sub` to `sub-moved` (same volume, so same inode / file index!)
            // and replace `sub` with a link pointing to `sub-moved`. Following the
            // link would see the exact same identity; only no-follow catches it.
            let p = run_walk(&s.0, &Config::default(), mode, &|stage, raw| {
                if stage == WalkHook::BeforeOpen && raw == "sub" {
                    fs::rename(s.path("sub"), s.path("sub-moved")).expect("rename");
                    link_dir(&s.path("sub-moved"), &s.path("sub"));
                }
            })
            .expect("plan");

            assert_eq!(planned_paths(&p), ["ok.rs"], "{mode:?}");
            assert_eq!(skip_pairs(&p), [("sub", SkipReason::ChangedDuringScan)], "{mode:?}");
        });
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn a57_ancestor_swapped_for_link_before_open_is_caught() {
        run_every_mode(|mode| {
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
            let p = run_walk(&s.0, &Config::default(), mode, &|stage, raw| {
                if stage == WalkHook::BeforeOpen && raw == "a/b" {
                    fs::rename(s.path("a"), s.path("a-old")).expect("rename");
                    link_dir(&outside.path("a"), &s.path("a"));
                }
            })
            .expect("plan");

            assert_eq!(planned_paths(&p), ["ok.rs"], "{mode:?}");
            assert_eq!(skip_pairs(&p), [("a/b", SkipReason::ChangedDuringScan)], "{mode:?}");
        });
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn a57_dir_swapped_for_link_during_read_dir_is_caught() {
        run_every_mode(|mode| {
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

            // Swap happens AFTER the pre-listing check and BEFORE the listing. With
            // `fs::read_dir` the listing reads `outside/sub`; the ID listing reads
            // the handle already open on the old `sub`. Either way the post-listing
            // check must catch the swap and discard every entry and skip record.
            let p = run_walk(
                &s.0,
                &Config {
                    max_file_bytes: 16,
                    max_depth: 64,
                },
                mode,
                &|stage, raw| {
                    if stage == WalkHook::BeforeReadDir && raw == "sub" {
                        fs::rename(s.path("sub"), s.path("sub-old")).expect("rename");
                        link_dir(&outside.path("sub"), &s.path("sub"));
                    }
                },
            )
            .expect("plan");

            assert_eq!(planned_paths(&p), ["ok.rs"], "{mode:?}");
            assert_eq!(skip_pairs(&p), [("sub", SkipReason::ChangedDuringScan)], "{mode:?}");
        });
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn a57_dir_swapped_for_other_real_dir_after_read_dir_is_caught() {
        run_every_mode(|mode| {
            let s = Scratch::new("after-read-dir-real");
            s.write("ok.rs", b"ok");
            s.write("sub/in1.rs", b"in1");
            s.write("sub/in2.rs", b"in2");
            s.write("sub/in3.rs", b"in3");

            // Swap `sub` for a fresh real directory right before the post-listing
            // check. Only `after_id != before_id` catches it, and keeping `before` open
            // prevents inode/file-index reuse.
            let p = run_walk(&s.0, &Config::default(), mode, &|stage, raw| {
                if stage == WalkHook::AfterReadDir && raw == "sub" {
                    fs::rename(s.path("sub"), s.path("sub-old")).expect("rename");
                    fs::create_dir(s.path("sub")).expect("mkdir replacement");
                }
            })
            .expect("plan");

            assert_eq!(planned_paths(&p), ["ok.rs"], "{mode:?}");
            assert_eq!(skip_pairs(&p), [("sub", SkipReason::ChangedDuringScan)], "{mode:?}");
        });
    }

    #[test]
    fn a57_dir_swapped_for_file_or_deleted_before_open_is_changed() {
        run_every_mode(|mode| {
            let s = Scratch::new("dir-to-file-or-gone");
            s.write("ok.rs", b"ok");
            s.write("to-file/in.rs", b"in");
            s.write("gone/in.rs", b"in");

            let p = run_walk(&s.0, &Config::default(), mode, &|stage, raw| {
                if stage == WalkHook::BeforeOpen && raw == "to-file" {
                    fs::remove_dir_all(s.path("to-file")).expect("rm dir");
                    fs::write(s.path("to-file"), b"not a dir").expect("write file");
                }
                if stage == WalkHook::BeforeOpen && raw == "gone" {
                    fs::remove_dir_all(s.path("gone")).expect("rm dir");
                }
            })
            .expect("plan");

            assert_eq!(planned_paths(&p), ["ok.rs"], "{mode:?}");
            assert_eq!(
                skip_pairs(&p),
                [
                    ("gone", SkipReason::ChangedDuringScan),
                    ("to-file", SkipReason::ChangedDuringScan),
                ],
                "{mode:?}"
            );
        });
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn a57_dir_swapped_during_read_dir_discards_outside_list_skips() {
        run_every_mode(|mode| {
            let s = Scratch::new("discard-skips");
            let outside = Scratch::new("discard-skips-outside");
            // U+0085 is a C1 control character: valid on NTFS/ext4/APFS, rejected by
            // RelPath::new while the listing is read, so it records into `dir_skipped`
            // before the post-listing identity check runs.
            outside.write("sub/ctrl\u{85}.rs", b"1");
            outside.write("sub/s1.rs", b"1");
            outside.write("sub/s2.rs", b"2");
            outside.write("sub/s3.rs", b"3");
            s.write("ok.rs", b"ok");
            s.write("sub/in1.rs", b"in1");
            s.write("sub/in2.rs", b"in2");
            s.write("sub/in3.rs", b"in3");

            let p = run_walk(&s.0, &Config::default(), mode, &|stage, raw| {
                if stage == WalkHook::BeforeReadDir && raw == "sub" {
                    fs::rename(s.path("sub"), s.path("sub-old")).expect("rename");
                    link_dir(&outside.path("sub"), &s.path("sub"));
                }
            })
            .expect("plan");

            assert_eq!(planned_paths(&p), ["ok.rs"], "{mode:?}");
            assert_eq!(skip_pairs(&p), [("sub", SkipReason::ChangedDuringScan)], "{mode:?}");
        });
    }

    #[test]
    fn a62_parallel_walk_matches_serial_walk_byte_for_byte() {
        let s = Scratch::new("a62-par-vs-serial");
        // Multi-level subdirs and a 140-file flat directory.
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
            let _ = plan_parallel_with_hook(&s.0, &Config::default(), 4, Listing::Ids, &|stage, raw| {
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

    /// Every kind of entry the walk meets, in one tree.
    fn mixed_tree(name: &str) -> Scratch {
        let s = Scratch::new(name);
        for i in 0..70 {
            s.write(&format!("big/f{i:02}.txt"), &vec![b'a'; i % 5]);
        }
        s.write("a/b/c/deep.rs", b"fn d() {}");
        s.write("a/b/c/d/e/too-deep.rs", b"x");
        s.write("a/too-large.bin", &[0u8; 32]);
        s.write("caf\u{e9}/\u{e9}t\u{e9}.rs", b"accents");
        s.write("x/.git/config", b"vcs");
        s.write("x/.svn", b"vcs file");
        s.write("x/ctrl\u{85}.rs", b"unrepresentable");
        #[cfg(any(unix, windows))]
        link_dir(&s.path("a"), &s.path("link-to-a"));
        s
    }

    fn mixed_config() -> Config {
        Config {
            max_file_bytes: 16,
            max_depth: 4,
        }
    }

    #[test]
    fn a65_id_listing_plans_exactly_what_read_dir_plans() {
        // The fallback opens each child and reads its identity from that handle;
        // the ID listing reads every identity from the directory. Equal plans,
        // identities included, mean the two agree on every file and directory.
        let s = mixed_tree("a65-equal");
        for parallel in [false, true] {
            let run = |listing| run_walk(&s.0, &mixed_config(), Mode { parallel, listing }, &|_, _| {}).expect("plan");
            let ids = run(Listing::Ids);
            let read_dir = run(Listing::ReadDir);
            assert_eq!(ids.files(), read_dir.files(), "parallel={parallel}");
            assert_eq!(ids.skipped(), read_dir.skipped(), "parallel={parallel}");
            assert!(
                ids.files()
                    .iter()
                    .all(|f| f.identity.is_some() || cfg!(not(any(unix, windows))))
            );
        }
        let p = plan(&s.0, &mixed_config()).expect("plan");
        assert_eq!(p.files().len(), 72, "{:?}", planned_paths(&p));
        let mut want = vec![
            ("a/b/c/d/e", SkipReason::TooDeep),
            ("a/too-large.bin", SkipReason::TooLarge),
            ("x/.git", SkipReason::VcsMetadata),
            ("x/.svn", SkipReason::VcsMetadata),
            ("x/ctrl\u{85}.rs", SkipReason::UnrepresentablePath),
        ];
        if cfg!(any(unix, windows)) {
            want.push(("link-to-a", SkipReason::Symlink));
            want.sort();
        }
        assert_eq!(skip_pairs(&p), want);
    }

    #[test]
    fn a65_every_planned_file_reads_back_as_planned() {
        // Plan::read compares the opened file's identity with the planned one,
        // so any disagreement between the listing and the open handle is a
        // changed-during-scan skip here.
        let s = mixed_tree("a65-read");
        let p = plan(&s.0, &mixed_config()).expect("plan");
        for f in p.files() {
            assert!(p.read(f).is_ok(), "{}", f.path().as_str());
        }
    }

    #[cfg(windows)]
    #[test]
    fn a65_the_id_listing_opens_no_child() {
        // The point of A-65: a serial walk with the ID listing opens only
        // directories; the fallback opens every file and directory it lists.
        let s = mixed_tree("a65-opens");
        let opens = |listing| {
            CHILD_OPENS.set(0);
            plan_with_hook(&s.0, &mixed_config(), listing, |_, _| {}).expect("plan");
            CHILD_OPENS.get()
        };
        assert_eq!(opens(Listing::Ids), 0);
        // 72 planned files, the directories a, a/b, a/b/c, a/b/c/d, big, caf\u{e9}, x;
        // a/too-large.bin is skipped on its size before any open.
        assert_eq!(opens(Listing::ReadDir), 72 + 7);
    }

    #[cfg(windows)]
    #[test]
    fn a65_kind_follows_std_file_type() {
        // (attributes, reparse tag): directory 0x10, reparse point 0x400.
        // Tags: symlink 0xA000_000C and mount point 0xA000_0003 are name
        // surrogates; the OneDrive cloud tag 0x9000_001A and dedup 0x8000_0013 are not.
        for (attributes, tag, want) in [
            (0x20, 0, Kind::File),
            (0x10, 0, Kind::Dir),
            (0x400, 0xA000_000C, Kind::Link),
            (0x410, 0xA000_000C, Kind::Link),
            (0x410, 0xA000_0003, Kind::Link),
            (0x420, 0x9000_001A, Kind::File),
            (0x410, 0x9000_001A, Kind::Dir),
            (0x400, 0x8000_0013, Kind::File),
            // A tag without the reparse attribute means nothing.
            (0x20, 0xA000_000C, Kind::File),
            (0x10, 0xA000_0003, Kind::Dir),
        ] {
            assert_eq!(kind_of(attributes, tag), want, "{attributes:#x} {tag:#x}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn a65_a_listing_without_ids_falls_back() {
        let listed = |file| fx_winfs::Listed {
            name: "a.rs".encode_utf16().collect(),
            attributes: 0x20,
            reparse_tag: 0,
            size: 3,
            file,
        };
        assert!(children_from_ids(7, vec![listed(5), listed(0)]).is_none());
        let kids = children_from_ids(7, vec![listed(5)]).expect("ids");
        assert_eq!(kids.len(), 1);
        assert_eq!(kids[0].0, "a.rs");
        let Seen::Listed { kind, size, identity } = &kids[0].1 else {
            panic!("listed");
        };
        assert_eq!((*kind, *size, *identity), (Kind::File, 3, Some((7, 5))));
    }

    #[test]
    fn case_collision_names_marks_only_colliding_siblings() {
        assert_eq!(
            case_collision_names(["BIG.bin", "big.bin", "other.bin", "Caf\u{e9}.pem", "caf\u{e9}.pem"]),
            [true, true, false, true, true]
        );
    }
}
