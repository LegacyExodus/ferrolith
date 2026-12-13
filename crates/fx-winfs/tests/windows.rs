//! The call on a real NTFS directory, checked against `windows-sys`'s struct
//! layout, `std::fs::read_dir` and `GetFileInformationByHandle` (via
//! `winapi-util`), which are independent of this crate.
#![cfg(windows)]

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::os::windows::ffi::OsStringExt;
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use windows_sys::Win32::Storage::FileSystem::{FILE_ID_EXTD_DIR_INFO, FILE_ID_INFO};

const FILE_LIST_DIRECTORY: u32 = 0x1;
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("fx-winfs-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("scratch");
        Self(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn open_dir(p: &Path) -> File {
    OpenOptions::new()
        .access_mode(FILE_LIST_DIRECTORY)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(p)
        .expect("open dir")
}

#[test]
fn offsets_match_the_windows_sys_structs() {
    use std::mem::offset_of;
    assert_eq!(offset_of!(FILE_ID_EXTD_DIR_INFO, NextEntryOffset), fx_winfs::OFF_NEXT);
    assert_eq!(offset_of!(FILE_ID_EXTD_DIR_INFO, EndOfFile), fx_winfs::OFF_END_OF_FILE);
    assert_eq!(
        offset_of!(FILE_ID_EXTD_DIR_INFO, FileAttributes),
        fx_winfs::OFF_ATTRIBUTES
    );
    assert_eq!(
        offset_of!(FILE_ID_EXTD_DIR_INFO, FileNameLength),
        fx_winfs::OFF_NAME_LENGTH
    );
    assert_eq!(
        offset_of!(FILE_ID_EXTD_DIR_INFO, ReparsePointTag),
        fx_winfs::OFF_REPARSE_TAG
    );
    assert_eq!(offset_of!(FILE_ID_EXTD_DIR_INFO, FileId), fx_winfs::OFF_FILE_ID);
    assert_eq!(offset_of!(FILE_ID_EXTD_DIR_INFO, FileName), fx_winfs::DIR_INFO_HEADER);
    assert_eq!(offset_of!(FILE_ID_INFO, VolumeSerialNumber), 0);
    assert_eq!(offset_of!(FILE_ID_INFO, FileId), 8);
    assert_eq!(size_of::<FILE_ID_INFO>(), fx_winfs::FILE_ID_INFO_LEN);
}

#[test]
fn the_listing_agrees_with_read_dir_and_with_each_open_file() {
    let s = Scratch::new("agree");
    // Long names, so 3,000 entries take several 64 KiB calls.
    for i in 0..3000 {
        fs::write(
            s.0.join(format!("file-{i:05}-{}.txt", "x".repeat(60))),
            vec![b'a'; i % 7],
        )
        .expect("write");
    }
    fs::create_dir(s.0.join("sub")).expect("mkdir");
    fs::write(s.0.join("caf\u{e9}.rs"), b"x").expect("write");

    let listed = fx_winfs::list(&open_dir(&s.0)).expect("list");
    let volume = fx_winfs::file_id(&open_dir(&s.0)).expect("dir id").volume;

    let by_name: BTreeMap<OsString, &fx_winfs::Listed> =
        listed.iter().map(|l| (OsString::from_wide(&l.name), l)).collect();
    assert_eq!(by_name.len(), listed.len(), "no name twice");
    let mut std_names: Vec<OsString> = fs::read_dir(&s.0)
        .expect("read_dir")
        .map(|e| e.expect("entry").file_name())
        .collect();
    std_names.sort();
    assert_eq!(
        by_name.keys().cloned().collect::<Vec<_>>(),
        std_names,
        "same names as read_dir"
    );
    assert_eq!(listed.len(), 3002);

    for (name, l) in &by_name {
        let path = s.0.join(name);
        let md = fs::symlink_metadata(&path).expect("metadata");
        assert_eq!(l.attributes & 0x10 != 0, md.is_dir(), "{name:?}: directory bit");
        if md.is_file() {
            assert_eq!(l.size, md.len(), "{name:?}: size");
        }
        let f = OpenOptions::new()
            .access_mode(0)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(&path)
            .expect("open");
        let id = fx_winfs::file_id(&f).expect("file id");
        assert_eq!(id.volume, volume, "{name:?}: volume");
        assert_eq!(id.file, l.file, "{name:?}: listing id equals the open file's id");
        // NTFS: the 128-bit id is the 64-bit index, zero-extended.
        let info = winapi_util::file::information(&f).expect("info");
        assert_eq!(
            id.file,
            u128::from(info.file_index()),
            "{name:?}: matches GetFileInformationByHandle"
        );
        assert_eq!(
            id.volume & 0xFFFF_FFFF,
            info.volume_serial_number(),
            "{name:?}: volume serial"
        );
    }
}

#[test]
fn an_empty_directory_lists_nothing() {
    let s = Scratch::new("empty");
    assert_eq!(fx_winfs::list(&open_dir(&s.0)).expect("list"), []);
}

#[test]
fn a_handle_without_list_access_is_an_error_not_an_empty_listing() {
    let s = Scratch::new("no-access");
    fs::write(s.0.join("a"), b"a").expect("write");
    let f = OpenOptions::new()
        .access_mode(0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(&s.0)
        .expect("open");
    let e = fx_winfs::list(&f).expect_err("needs FILE_LIST_DIRECTORY");
    assert!(!fx_winfs::is_refused(&e), "access denied is not a refusal: {e}");
}

#[test]
fn listing_a_file_handle_is_an_error() {
    let s = Scratch::new("file");
    let p = s.0.join("a");
    fs::write(&p, b"a").expect("write");
    assert!(fx_winfs::list(&File::open(&p).expect("open")).is_err());
}

#[test]
fn refusals_are_the_unsupported_codes_only() {
    for code in [1, 50, 87, 120, 124] {
        assert!(fx_winfs::is_refused(&std::io::Error::from_raw_os_error(code)), "{code}");
    }
    for code in [2, 3, 5, 18, 32] {
        assert!(
            !fx_winfs::is_refused(&std::io::Error::from_raw_os_error(code)),
            "{code}"
        );
    }
}
