//! Intake (pipeline stage 1): the target directory becomes a byte-sorted list
//! of files to scan, and a ledger of everything not scanned, with reasons.
//!
//! Two phases, so memory holds the sorted path list plus one file at a time
//! (ARCHITECTURE §2):
//! 1. [`plan`] walks the tree once. Nothing is followed, nothing is read.
//! 2. [`Plan::read`] reads one planned file: opened without following links,
//!    checked to be the file that was planned, capped, digested, classified.
//!
//! Rules: D3 (byte order), D13 (case collisions), D14 (NFC names), D15
//! (links listed, never followed), R2 (labels, never filters), R12 (every skip
//! listed). No `.gitignore` handling: nothing is dropped silently.

mod class;
mod read;
mod walk;

pub use class::{HEAD_BYTES, classify};
pub use read::open_regular;
pub use walk::plan;

use fx_core::{Digest256, FileInput, PathClass, RelPath, SkipReason, SkipRecord};
use std::borrow::Cow;
use std::fmt;
use std::path::{Path, PathBuf};

/// Intake budgets: bytes and depth only, never time (D4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    /// Largest file read, in bytes. Larger files are listed `too-large`.
    pub max_file_bytes: u64,
    /// Deepest directory entered; the root is 0. Deeper ones are listed `too-deep`.
    pub max_depth: u32,
}

impl Default for Config {
    /// 4 MiB (ARCHITECTURE §6) and 64 levels (an estimate, `[E]`).
    fn default() -> Self {
        Self {
            max_file_bytes: 4 * 1024 * 1024,
            max_depth: 64,
        }
    }
}

/// Why intake could not start. Everything below the root becomes a
/// [`SkipRecord`] instead.
#[derive(Debug)]
pub enum IntakeError {
    /// The root could not be read.
    Root(std::io::Error),
    /// The root is not a directory.
    NotADirectory,
}

impl fmt::Display for IntakeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IntakeError::Root(e) => write!(f, "cannot read the target directory: {e}"),
            IntakeError::NotADirectory => f.write_str("the target is not a directory"),
        }
    }
}

impl std::error::Error for IntakeError {}

/// The result of the walk: files to read, in byte order of their paths, and
/// the skip records so far, sorted.
#[derive(Debug)]
pub struct Plan {
    root: PathBuf,
    config: Config,
    files: Vec<PlannedFile>,
    skipped: Vec<SkipRecord>,
}

impl Plan {
    /// Files to read, sorted by path bytes (D3), no two with one path.
    pub fn files(&self) -> &[PlannedFile] {
        &self.files
    }

    /// What the walk listed but will not read, plus case-collision notices.
    /// Sorted. The pipeline merges these with records from [`Plan::read`]
    /// and from extractors, and writes `skipped.ndjson` sorted.
    pub fn skipped(&self) -> &[SkipRecord] {
        &self.skipped
    }

    /// Reads every planned file in order, one at a time.
    pub fn jobs(&self) -> impl Iterator<Item = Result<FileJob, SkipRecord>> + '_ {
        self.files.iter().map(|f| self.read(f))
    }

    /// Where `file` is on disk: the root plus the names as the walk saw them.
    fn disk_path(&self, file: &PlannedFile) -> PathBuf {
        let mut p = self.root.clone();
        p.extend(file.on_disk().split('/'));
        p
    }
}

/// A file the walk found. Read it with [`Plan::read`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedFile {
    path: RelPath,
    /// The path as named on disk, when its NFC form differs (D14).
    raw: Option<String>,
    size: u64,
    /// Device and inode on Unix; volume serial number and file index on Windows;
    /// `None` elsewhere.
    identity: Option<(u64, u64)>,
}

impl PlannedFile {
    /// The path, NFC, `/`-separated: the one ids use.
    pub fn path(&self) -> &RelPath {
        &self.path
    }

    /// The size when planned. The read may see another size; it digests what it read.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// The path as named on disk.
    pub fn on_disk(&self) -> &str {
        self.raw.as_deref().unwrap_or(self.path.as_str())
    }
}

/// One file, read: the bytes, their digest and the path class. Its `Debug`
/// output never includes the bytes (R13).
pub struct FileJob {
    path: RelPath,
    class: PathClass,
    digest: Digest256,
    is_text: bool,
    bytes: Vec<u8>,
}

impl FileJob {
    /// The path.
    pub fn path(&self) -> &RelPath {
        &self.path
    }

    /// The path class.
    pub fn class(&self) -> PathClass {
        self.class
    }

    /// SHA-256 of the bytes as read (D5: raw bytes, not the LF view).
    pub fn digest(&self) -> Digest256 {
        self.digest
    }

    /// Text unless a NUL byte appears in the first 8 KiB.
    pub fn is_text(&self) -> bool {
        self.is_text
    }

    /// The bytes as read.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The input extractors receive.
    pub fn input(&self) -> FileInput<'_> {
        if self.is_text {
            FileInput::text(&self.path, self.class, &self.bytes)
        } else {
            FileInput::binary(&self.path, self.class, &self.bytes)
        }
    }
}

impl fmt::Debug for FileJob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileJob")
            .field("path", &self.path)
            .field("class", &self.class)
            .field("digest", &self.digest.to_hex())
            .field("is_text", &self.is_text)
            .field("len", &self.bytes.len())
            .finish()
    }
}

/// Ends a ledger path that was cut, before the SHA-256 of the whole name.
const CUT_MARK: &str = "\u{2026}sha256:";

/// The ledger path for a file named `on_disk`. Every ledger record built
/// from a name on disk takes its path from here, so none can break the
/// record's length limit.
///
/// A name of at most [`RelPath::MAX_CHARS`] characters is kept as it is. A
/// longer one (a decomposed name is longer on disk than its NFC path) is cut
/// at a character boundary and ends with `…sha256:` and the SHA-256 of the
/// whole name, so the record says it was cut and two long names that differ
/// late stay apart.
pub fn ledger_path(on_disk: &str) -> Cow<'_, str> {
    if on_disk.chars().count() <= RelPath::MAX_CHARS {
        return Cow::Borrowed(on_disk);
    }
    let digest = Digest256::of(on_disk.as_bytes()).to_hex();
    let keep = RelPath::MAX_CHARS.saturating_sub(CUT_MARK.chars().count() + digest.len());
    let mut cut: String = on_disk.chars().take(keep).collect();
    cut.push_str(CUT_MARK);
    cut.push_str(&digest);
    Cow::Owned(cut)
}

/// A ledger record for an intake reason.
fn record(path: &str, reason: SkipReason) -> SkipRecord {
    SkipRecord::new(ledger_path(path), reason, None)
        .expect("intake records have a non-empty path and a reason that names no extractor")
}

/// `parent/name`, or `name` at the root.
fn join(parent: &str, name: &str) -> String {
    if parent.is_empty() {
        name.to_owned()
    } else {
        format!("{parent}/{name}")
    }
}

/// Whether `path` names a directory, after following links: the user named it.
fn root_is_dir(root: &Path) -> Result<(), IntakeError> {
    let md = std::fs::metadata(root).map_err(IntakeError::Root)?;
    if md.is_dir() {
        Ok(())
    } else {
        Err(IntakeError::NotADirectory)
    }
}
