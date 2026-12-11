//! Phase 2: reading one planned file.

use crate::walk::{gone_or_unreadable, identity};
use crate::{FileJob, Plan, PlannedFile, classify, record};
use fx_core::{Digest256, SkipReason, SkipRecord};
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Read};
use std::path::Path;

/// How many leading bytes are searched for a NUL: one means binary.
const SNIFF_BYTES: usize = 8 * 1024;

impl Plan {
    /// Reads `file`, or says why not.
    ///
    /// - The open never follows a link in the last component (D15). On Unix
    ///   the opened file must also be the one the walk planned (device and
    ///   inode), so a directory above it swapped for a link is caught too.
    /// - Opening never blocks: a FIFO swapped in is refused, not waited on.
    /// - The byte budget is exact: a file that grew past it is `too-large`.
    ///   Otherwise the digest is over exactly the bytes read (no mmap).
    pub fn read(&self, file: &PlannedFile) -> Result<FileJob, SkipRecord> {
        let skip = |reason| record(file.on_disk(), reason);
        let disk = self.disk_path(file);
        let (f, md) = open_no_follow(&disk).map_err(|_| skip(after_failed_open(&disk)))?;
        if !md.is_file() || identity(&md) != file.identity {
            return Err(skip(SkipReason::ChangedDuringScan));
        }
        let cap = self.config.max_file_bytes;
        let hint = usize::try_from(file.size.min(cap)).unwrap_or(0);
        let mut bytes = Vec::with_capacity(hint.saturating_add(1));
        f.take(cap.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|_| skip(SkipReason::Unreadable))?;
        if u64::try_from(bytes.len()).map_or(true, |n| n > cap) {
            return Err(skip(SkipReason::TooLarge));
        }
        let is_text = !bytes[..bytes.len().min(SNIFF_BYTES)].contains(&0);
        let class = classify(file.path(), is_text.then_some(bytes.as_slice()));
        Ok(FileJob {
            path: file.path().clone(),
            class,
            digest: Digest256::of(&bytes),
            is_text,
            bytes,
        })
    }
}

/// Opens `path` for reading only if it is a regular file, the way
/// [`Plan::read`] does: a link in the last component is never followed, a
/// FIFO is never waited on, and a device or folder is refused. For callers
/// that read files they did not plan, such as `fx verify` (audit GA-03).
///
/// # Errors
///
/// The open's error, or `InvalidInput` when the path is not a regular file.
pub fn open_regular(path: &Path) -> io::Result<(File, Metadata)> {
    let (f, md) = open_no_follow(path)?;
    if md.is_file() {
        Ok((f, md))
    } else {
        Err(io::Error::new(io::ErrorKind::InvalidInput, "not a regular file"))
    }
}

/// Why an open failed: if the path is no longer a regular file (gone, a link,
/// a directory), it changed during the scan; otherwise it is unreadable.
fn after_failed_open(path: &Path) -> SkipReason {
    match fs::symlink_metadata(path) {
        Ok(md) if !md.is_file() => SkipReason::ChangedDuringScan,
        Ok(_) => SkipReason::Unreadable,
        Err(e) => gone_or_unreadable(&e),
    }
}

#[cfg(unix)]
fn open_no_follow(path: &Path) -> io::Result<(File, Metadata)> {
    use std::os::unix::fs::OpenOptionsExt;
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)?;
    let md = f.metadata()?;
    Ok((f, md))
}

#[cfg(windows)]
fn open_no_follow(path: &Path) -> io::Result<(File, Metadata)> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    // Opens a link itself, never its target; its metadata then says link.
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let md = f.metadata()?;
    if md.is_file() && md.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        // A reparse point that is not a link (`is_file` excludes links): a
        // OneDrive placeholder or a deduplicated file. Its content comes from
        // a file-system filter, so open it normally. Untested in CI.
        let f = File::open(path)?;
        let md = f.metadata()?;
        return Ok((f, md));
    }
    Ok((f, md))
}

#[cfg(not(any(unix, windows)))]
fn open_no_follow(path: &Path) -> io::Result<(File, Metadata)> {
    let f = File::open(path)?;
    let md = f.metadata()?;
    Ok((f, md))
}
