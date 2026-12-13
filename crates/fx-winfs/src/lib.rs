//! Ferrolith's one audited Windows call (ADR-0011).
//!
//! Intake checks every file it plans against the file it later reads (A-57).
//! On Windows the check needs each file's ID, and before A-65 the walk opened
//! every file once to read it. `GetFileInformationByHandleEx` returns the ID
//! of every child of a directory in a few calls on the directory's own handle,
//! and the ID of one open file:
//! - `list` (`FileIdExtdDirectoryInfo`): name, attributes, reparse tag, size
//!   and 128-bit file ID of each child, through the handle intake already
//!   holds open while it checks the directory.
//! - `file_id` (`FileIdInfo`): the volume serial number and 128-bit file ID
//!   of an open handle. 128 bits, because on ReFS the 64-bit index of
//!   `GetFileInformationByHandle` is not guaranteed unique.
//!
//! The call is the crate's only `unsafe` code (`src/sys.rs`). Everything it
//! returns is read here, in safe code that compiles and is tested on every
//! platform: [`parse_dir_info`] and [`parse_file_id`] check every offset and
//! length against the buffer and never panic. `list`, `file_id` and
//! `is_refused` exist on Windows only, so these docs name them without links,
//! which would not resolve elsewhere.
//!
//! Primary sources: Microsoft Learn, `GetFileInformationByHandleEx`,
//! `FILE_ID_EXTD_DIR_INFO`, `FILE_ID_INFO`, `FILE_INFO_BY_HANDLE_CLASS`;
//! `BY_HANDLE_FILE_INFORMATION` for the ReFS note. Offsets are checked against
//! `windows-sys` 0.61.2 by `tests/windows.rs`.

use std::fmt;

#[cfg(windows)]
mod sys;
#[cfg(windows)]
pub use sys::{file_id, is_refused, list};

/// Bytes of `FILE_ID_EXTD_DIR_INFO` before `FileName`.
pub const DIR_INFO_HEADER: usize = 88;
/// Offset of `NextEntryOffset`: bytes from this entry to the next, 0 on the last.
pub const OFF_NEXT: usize = 0;
/// Offset of `EndOfFile`: the file's size in bytes.
pub const OFF_END_OF_FILE: usize = 40;
/// Offset of `FileAttributes`.
pub const OFF_ATTRIBUTES: usize = 56;
/// Offset of `FileNameLength`, in bytes.
pub const OFF_NAME_LENGTH: usize = 60;
/// Offset of `ReparsePointTag`.
pub const OFF_REPARSE_TAG: usize = 68;
/// Offset of `FileId`, 16 bytes.
pub const OFF_FILE_ID: usize = 72;
/// Bytes of `FILE_ID_INFO`: `VolumeSerialNumber` (8), then `FileId` (16).
pub const FILE_ID_INFO_LEN: usize = 24;

/// A file's identity: its volume and its 128-bit ID on that volume.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FileId {
    /// `VolumeSerialNumber`.
    pub volume: u64,
    /// `FileId`, read as a little-endian integer.
    pub file: u128,
}

/// One child of a directory. `.` and `..` are never listed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listed {
    /// The name as stored: UTF-16 code units, which may hold unpaired surrogates.
    pub name: Vec<u16>,
    /// `FileAttributes`.
    pub attributes: u32,
    /// `ReparsePointTag`; meaningful only with `FILE_ATTRIBUTE_REPARSE_POINT`.
    pub reparse_tag: u32,
    /// `EndOfFile`.
    pub size: u64,
    /// `FileId`, read as a little-endian integer.
    pub file: u128,
}

/// A listing buffer that is not a well-formed chain of entries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BadBuffer {
    /// Offset of the entry at fault.
    pub at: usize,
    /// What was wrong with it.
    pub why: &'static str,
}

impl fmt::Display for BadBuffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "directory listing entry at byte {}: {}", self.at, self.why)
    }
}

impl std::error::Error for BadBuffer {}

fn bytes<const N: usize>(buf: &[u8], at: usize) -> Option<[u8; N]> {
    buf.get(at..at.checked_add(N)?)?.try_into().ok()
}

fn u32_at(buf: &[u8], at: usize) -> Option<u32> {
    bytes(buf, at).map(u32::from_le_bytes)
}

/// Appends each child in one `FILE_ID_EXTD_DIR_INFO` buffer to `out`.
///
/// The chain starts at byte 0 and ends at the entry whose `NextEntryOffset`
/// is 0. Each entry must fit in `buf` with its name, the name must be a
/// non-empty whole number of UTF-16 units, the next entry must start past this
/// one's name on an 8-byte boundary, and the size must not be negative.
/// Otherwise nothing past the fault is read, the fault is returned, and
/// `out` is left as it was: a chain is taken whole or not at all.
pub fn parse_dir_info(buf: &[u8], out: &mut Vec<Listed>) -> Result<(), BadBuffer> {
    let start = out.len();
    let read = read_chain(buf, out);
    if read.is_err() {
        out.truncate(start);
    }
    read
}

fn read_chain(buf: &[u8], out: &mut Vec<Listed>) -> Result<(), BadBuffer> {
    let mut at = 0usize;
    loop {
        let bad = |why| BadBuffer { at, why };
        let header_end = at
            .checked_add(DIR_INFO_HEADER)
            .filter(|&e| e <= buf.len())
            .ok_or(bad("header runs past the buffer"))?;
        let field = |off: usize| u32_at(buf, at + off).ok_or(bad("header runs past the buffer"));
        let next = usize::try_from(field(OFF_NEXT)?).map_err(|_| bad("next offset does not fit"))?;
        let name_len = usize::try_from(field(OFF_NAME_LENGTH)?).map_err(|_| bad("name length does not fit"))?;
        if name_len == 0 {
            return Err(bad("empty name"));
        }
        if name_len % 2 != 0 {
            return Err(bad("name length is not a whole number of UTF-16 units"));
        }
        let name_end = header_end
            .checked_add(name_len)
            .filter(|&e| e <= buf.len())
            .ok_or(bad("name runs past the buffer"))?;
        if next != 0 && (next < DIR_INFO_HEADER + name_len || next % 8 != 0) {
            return Err(bad("next entry overlaps this one or is misaligned"));
        }
        let size = bytes(buf, at + OFF_END_OF_FILE)
            .map(i64::from_le_bytes)
            .ok_or(bad("header runs past the buffer"))?;
        let size = u64::try_from(size).map_err(|_| bad("negative size"))?;
        let file = bytes(buf, at + OFF_FILE_ID)
            .map(u128::from_le_bytes)
            .ok_or(bad("header runs past the buffer"))?;
        let name: Vec<u16> = buf
            .get(header_end..name_end)
            .ok_or(bad("name runs past the buffer"))?
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        if name != [0x2E] && name != [0x2E, 0x2E] {
            out.push(Listed {
                name,
                attributes: field(OFF_ATTRIBUTES)?,
                reparse_tag: field(OFF_REPARSE_TAG)?,
                size,
                file,
            });
        }
        if next == 0 {
            return Ok(());
        }
        at = at.checked_add(next).ok_or(bad("next offset overflows"))?;
    }
}

/// Reads a `FILE_ID_INFO` buffer; `None` if it is shorter than 24 bytes.
pub fn parse_file_id(buf: &[u8]) -> Option<FileId> {
    Some(FileId {
        volume: bytes(buf, 0).map(u64::from_le_bytes)?,
        file: bytes(buf, 8).map(u128::from_le_bytes)?,
    })
}
