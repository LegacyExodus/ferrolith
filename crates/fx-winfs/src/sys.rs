//! The call itself: the only `unsafe` code in Ferrolith (ADR-0011).

use crate::{DIR_INFO_HEADER, FileId, Listed, parse_dir_info, parse_file_id};
use std::fs::File;
use std::io;
use std::os::windows::io::AsRawHandle;
use windows_sys::Win32::Storage::FileSystem::{
    FILE_INFO_BY_HANDLE_CLASS, FileIdExtdDirectoryInfo, FileIdExtdDirectoryRestartInfo, FileIdInfo,
    GetFileInformationByHandleEx,
};

/// 64 KiB per listing call, as `u64` words: `FILE_ID_EXTD_DIR_INFO` holds
/// 8-byte fields, so the buffer must be 8-byte aligned.
const LIST_WORDS: usize = 8 * 1024;

/// `ERROR_NO_MORE_FILES`: the listing is complete.
const ERROR_NO_MORE_FILES: i32 = 18;

/// Errors with which a file system says it does not offer these classes
/// (FAT, exFAT, some network redirectors): `ERROR_INVALID_FUNCTION`,
/// `ERROR_NOT_SUPPORTED`, `ERROR_INVALID_PARAMETER`,
/// `ERROR_CALL_NOT_IMPLEMENTED`, `ERROR_INVALID_LEVEL`.
const REFUSED: [i32; 5] = [1, 50, 87, 120, 124];

/// Asks for `class` of `handle` into `buf`.
#[expect(
    unsafe_code,
    reason = "ADR-0011: stable Rust has no safe way to read file IDs on Windows; this is the one call"
)]
fn query(handle: &File, class: FILE_INFO_BY_HANDLE_CLASS, buf: &mut [u64]) -> io::Result<()> {
    let len = u32::try_from(size_of_val(buf)).map_err(|_| io::Error::other("buffer over 4 GiB"))?;
    // SAFETY: `handle` is an open handle borrowed for the whole call, so it
    // cannot be closed or reused meanwhile. `buf` is writable, 8-byte aligned,
    // exactly `len` bytes long and outlives the call; the function writes at
    // most `len` bytes into it and keeps no pointer to it afterwards.
    let ok = unsafe { GetFileInformationByHandleEx(handle.as_raw_handle(), class, buf.as_mut_ptr().cast(), len) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn as_bytes(words: &[u64]) -> Vec<u8> {
    words.iter().flat_map(|w| w.to_ne_bytes()).collect()
}

/// The volume serial number and 128-bit file ID of an open handle (`FileIdInfo`).
pub fn file_id(handle: &File) -> io::Result<FileId> {
    let mut buf = [0u64; 3];
    query(handle, FileIdInfo, &mut buf)?;
    parse_file_id(&as_bytes(&buf)).ok_or_else(|| io::Error::other("FILE_ID_INFO shorter than 24 bytes"))
}

/// Every child of the directory open as `dir`, from its start
/// (`FileIdExtdDirectoryRestartInfo`, then `FileIdExtdDirectoryInfo` until
/// `ERROR_NO_MORE_FILES`). The handle needs `FILE_LIST_DIRECTORY` access.
/// A malformed buffer is `InvalidData`, never a partial listing.
pub fn list(dir: &File) -> io::Result<Vec<Listed>> {
    let mut buf = vec![0u64; LIST_WORDS];
    let mut out = Vec::new();
    let mut class = FileIdExtdDirectoryRestartInfo;
    loop {
        // A call that succeeds without writing would leave the last page
        // here; a cleared header reads as an empty name, so `InvalidData`.
        buf[..DIR_INFO_HEADER / 8].fill(0);
        match query(dir, class, &mut buf) {
            Ok(()) => {}
            Err(e) if e.raw_os_error() == Some(ERROR_NO_MORE_FILES) => return Ok(out),
            Err(e) => return Err(e),
        }
        parse_dir_info(&as_bytes(&buf), &mut out).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        class = FileIdExtdDirectoryInfo;
    }
}

/// Whether `e` says the file system does not offer these classes, so the
/// caller should fall back to one open per file.
pub fn is_refused(e: &io::Error) -> bool {
    e.raw_os_error().is_some_and(|c| REFUSED.contains(&c))
}
