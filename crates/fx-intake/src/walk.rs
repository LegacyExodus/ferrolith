//! Phase 1: one walk of the tree. Nothing is followed and nothing is read.
//!
//! Every non-root directory is opened without following links before and after
//! `fs::read_dir`, and its file identity is checked against both the identity
//! recorded when its parent listed it and its own pre-listing identity (audit
//! GA-06). The pre-listing handle stays open across `read_dir` and the second
//! check so the OS cannot recycle the inode or file index during the listing.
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
use std::fs::{self, DirEntry, File, Metadata, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use unicode_normalization::UnicodeNormalization;

/// Version-control metadata: listed once, never entered or read. A file
/// counts too (a submodule's or worktree's `.git`).
const VCS: &[&str] = &[".git", ".hg", ".svn", ".bzr"];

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
    identity: Option<(u64, u64)>,
}

/// An entry whose name can be a [`RelPath`] segment.
struct Entry {
    entry: DirEntry,
    nfc: String,
    rel: RelPath,
    raw: String,
    case_collision: bool,
}

/// Points inside [`list`] where deterministic tests inject concurrent swaps.
/// Zero-cost in production because [`plan`] passes a no-op closure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WalkHook {
    /// Before `list` opens a non-root directory.
    BeforeOpen,
    /// After the pre-listing identity check, before `fs::read_dir`.
    BeforeReadDir,
    /// After `fs::read_dir` completes, before the post-listing identity check.
    AfterReadDir,
}

/// Why listing a directory did not produce entries.
enum ListError {
    /// The root itself failed: fatal to intake.
    Root(io::Error),
    /// A non-root directory was unreadable or changed during the scan.
    Skip(SkipReason),
}

/// Walks `root` and returns the sorted plan. `root` itself may be a link (the
/// user named it); nothing inside it is followed.
pub fn plan(root: &Path, config: &Config) -> Result<Plan, IntakeError> {
    plan_with_hook(root, config, |_, _| {})
}

fn plan_with_hook(root: &Path, config: &Config, mut hook: impl FnMut(WalkHook, &str)) -> Result<Plan, IntakeError> {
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
        let entries = match list(&dir, &mut skipped, &mut hook) {
            Ok(entries) => entries,
            Err(ListError::Root(e)) => return Err(IntakeError::Root(e)),
            Err(ListError::Skip(reason)) => {
                skipped.push(record(&dir.raw, reason));
                continue;
            }
        };
        if dir.case_collision {
            skipped.push(record(&dir.raw, SkipReason::CaseCollision));
        }
        for e in entries {
            visit(e, &dir, config, &mut files, &mut skipped, &mut stack);
        }
    }
    // D3: byte order of the NFC path, whatever order the OS listed.
    files.sort_by(|a, b| a.path.cmp(&b.path));
    debug_assert!(files.windows(2).all(|w| w[0].path < w[1].path), "one file per path");
    skipped.sort();
    skipped.dedup();
    Ok(Plan {
        root: root.to_path_buf(),
        config: *config,
        files,
        skipped,
    })
}

/// Lists one directory. Names that cannot be a path segment are listed
/// `unrepresentable-path`; names with one NFC form are all skipped (D14);
/// names equal but for case are kept and noted (D13).
///
/// For every non-root directory (`dir.depth > 0`), opens the directory without
/// following links before and after `fs::read_dir` and checks its identity
/// against `dir.identity` and itself, discarding all entries and child skip
/// records if the directory changed during the listing (audit GA-06).
fn list(
    dir: &Dir,
    skipped: &mut Vec<SkipRecord>,
    hook: &mut impl FnMut(WalkHook, &str),
) -> Result<Vec<Entry>, ListError> {
    let before = if dir.depth > 0 {
        hook(WalkHook::BeforeOpen, &dir.raw);
        let (file, md) =
            open_dir_no_follow(&dir.disk).map_err(|_| ListError::Skip(after_failed_dir_open(&dir.disk)))?;
        if !md.is_dir() {
            return Err(ListError::Skip(SkipReason::ChangedDuringScan));
        }
        let id = handle_identity(&file, &md).map_err(|_| ListError::Skip(SkipReason::Unreadable))?;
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
        let nfc: String = name.nfc().collect();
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

    if let Some((before_file, before_id)) = before {
        hook(WalkHook::AfterReadDir, &dir.raw);
        let (after_file, after_md) =
            open_dir_no_follow(&dir.disk).map_err(|_| ListError::Skip(SkipReason::ChangedDuringScan))?;
        if !after_md.is_dir() {
            return Err(ListError::Skip(SkipReason::ChangedDuringScan));
        }
        let after_id =
            handle_identity(&after_file, &after_md).map_err(|_| ListError::Skip(SkipReason::ChangedDuringScan))?;
        if after_id != before_id {
            return Err(ListError::Skip(SkipReason::ChangedDuringScan));
        }
        // Keep `before_file` open until after `after_id == before_id` so the OS
        // cannot recycle the inode or file index during the listing.
        drop(before_file);
    }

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
    skipped.extend(dir_skipped);
    Ok(kept)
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

/// Decides one entry: plan it, enter it, or list why not.
fn visit(
    e: Entry,
    dir: &Dir,
    config: &Config,
    files: &mut Vec<PlannedFile>,
    skipped: &mut Vec<SkipRecord>,
    stack: &mut Vec<Dir>,
) {
    let ft = match e.entry.file_type() {
        Ok(ft) => ft,
        Err(err) => return skipped.push(record(&e.raw, gone_or_unreadable(&err))),
    };
    let vcs = VCS.iter().any(|v| e.nfc.eq_ignore_ascii_case(v));
    // On Windows, `is_symlink` covers junctions and other name surrogates.
    if ft.is_symlink() {
        skipped.push(record(&e.raw, SkipReason::Symlink));
    } else if vcs && (ft.is_dir() || ft.is_file()) {
        skipped.push(record(&e.raw, SkipReason::VcsMetadata));
    } else if ft.is_dir() {
        if dir.depth >= config.max_depth {
            skipped.push(record(&e.raw, SkipReason::TooDeep));
        } else {
            let disk = e.entry.path();
            match dir_identity_at(&e.entry, &disk) {
                Ok(id) => stack.push(Dir {
                    disk,
                    rel: e.rel.as_str().to_owned(),
                    raw: e.raw,
                    depth: dir.depth + 1,
                    case_collision: e.case_collision,
                    identity: id,
                }),
                Err(reason) => skipped.push(record(&e.raw, reason)),
            }
        }
    } else if ft.is_file() {
        // `DirEntry::metadata` does not follow links.
        match e.entry.metadata() {
            Err(err) => skipped.push(record(&e.raw, gone_or_unreadable(&err))),
            Ok(md) if !md.is_file() => skipped.push(record(&e.raw, SkipReason::ChangedDuringScan)),
            Ok(md) if md.len() > config.max_file_bytes => skipped.push(record(&e.raw, SkipReason::TooLarge)),
            Ok(md) => match file_identity_at(&e.entry, &md) {
                Ok(identity) => {
                    if e.case_collision {
                        // Every ledger path is the name on disk (SkipRecord::path), notices too.
                        skipped.push(record(&e.raw, SkipReason::CaseCollision));
                    }
                    files.push(PlannedFile {
                        raw: (e.raw != e.rel.as_str()).then_some(e.raw),
                        path: e.rel,
                        size: md.len(),
                        identity,
                    });
                }
                Err(reason) => skipped.push(record(&e.raw, reason)),
            },
        }
    } else {
        skipped.push(record(&e.raw, SkipReason::NotRegularFile));
    }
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

/// Opens `path` as a directory without following a link in the last component.
#[cfg(unix)]
fn open_dir_no_follow(path: &Path) -> io::Result<(File, Metadata)> {
    use std::os::unix::fs::OpenOptionsExt;
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
        .open(path)?;
    let md = f.metadata()?;
    Ok((f, md))
}

#[cfg(windows)]
fn open_dir_no_follow(path: &Path) -> io::Result<(File, Metadata)> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    let f = OpenOptions::new()
        .access_mode(0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let md = f.metadata()?;
    Ok((f, md))
}

#[cfg(not(any(unix, windows)))]
fn open_dir_no_follow(path: &Path) -> io::Result<(File, Metadata)> {
    let f = File::open(path)?;
    let md = f.metadata()?;
    Ok((f, md))
}

/// Reads the identity of a child directory seen during [`visit`].
#[cfg(unix)]
fn dir_identity_at(entry: &DirEntry, _disk: &Path) -> Result<Option<(u64, u64)>, SkipReason> {
    use std::os::unix::fs::MetadataExt;
    let md = entry.metadata().map_err(|e| gone_or_unreadable(&e))?;
    if !md.is_dir() {
        return Err(SkipReason::ChangedDuringScan);
    }
    Ok(Some((md.dev(), md.ino())))
}

#[cfg(windows)]
fn dir_identity_at(_entry: &DirEntry, disk: &Path) -> Result<Option<(u64, u64)>, SkipReason> {
    let (f, md) = open_dir_no_follow(disk).map_err(|_| after_failed_dir_open(disk))?;
    if !md.is_dir() {
        return Err(SkipReason::ChangedDuringScan);
    }
    handle_identity(&f, &md).map_err(|_| SkipReason::Unreadable)
}

#[cfg(not(any(unix, windows)))]
fn dir_identity_at(_entry: &DirEntry, _disk: &Path) -> Result<Option<(u64, u64)>, SkipReason> {
    Ok(None)
}

/// Reads the identity of a regular file seen during [`visit`].
#[cfg(unix)]
fn file_identity_at(_entry: &DirEntry, md: &Metadata) -> Result<Option<(u64, u64)>, SkipReason> {
    use std::os::unix::fs::MetadataExt;
    Ok(Some((md.dev(), md.ino())))
}

#[cfg(windows)]
fn file_identity_at(entry: &DirEntry, _md: &Metadata) -> Result<Option<(u64, u64)>, SkipReason> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    let disk = entry.path();
    let f = OpenOptions::new()
        .access_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&disk)
        .map_err(|_| after_failed_file_open(&disk))?;
    let md = f.metadata().map_err(|_| SkipReason::Unreadable)?;
    if !md.is_file() {
        return Err(SkipReason::ChangedDuringScan);
    }
    handle_identity(&f, &md).map_err(|_| SkipReason::Unreadable)
}

#[cfg(not(any(unix, windows)))]
fn file_identity_at(_entry: &DirEntry, _md: &Metadata) -> Result<Option<(u64, u64)>, SkipReason> {
    Ok(None)
}

/// File or directory identity from an open handle: `(dev, ino)` on Unix,
/// `(volume_serial_number, file_index)` on Windows.
#[cfg(unix)]
pub(crate) fn handle_identity(_file: &File, md: &Metadata) -> io::Result<Option<(u64, u64)>> {
    use std::os::unix::fs::MetadataExt;
    Ok(Some((md.dev(), md.ino())))
}

#[cfg(windows)]
pub(crate) fn handle_identity(file: &File, _md: &Metadata) -> io::Result<Option<(u64, u64)>> {
    let info = winapi_util::file::information(file)?;
    Ok(Some((info.volume_serial_number(), info.file_index())))
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn handle_identity(_file: &File, _md: &Metadata) -> io::Result<Option<(u64, u64)>> {
    Ok(None)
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

    #[cfg(any(unix, windows))]
    #[test]
    fn a57_dir_swapped_for_link_before_open_is_caught() {
        let s = Scratch::new("before-open-link");
        let outside = Scratch::new("before-open-outside");
        outside.write("sub/secret.rs", b"secret");
        s.write("ok.rs", b"ok");
        s.write("sub/in.rs", b"in");

        let p = plan_with_hook(&s.0, &Config::default(), |stage, raw| {
            if stage == WalkHook::BeforeOpen && raw == "sub" {
                fs::rename(s.path("sub"), s.path("sub-old")).expect("rename");
                link_dir(&outside.path("sub"), &s.path("sub"));
            }
        })
        .expect("plan");

        assert_eq!(planned_paths(&p), ["ok.rs"]);
        assert_eq!(skip_pairs(&p), [("sub", SkipReason::ChangedDuringScan)]);
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn a57_dir_moved_and_linked_to_same_identity_is_caught() {
        let s = Scratch::new("same-id-link");
        s.write("ok.rs", b"ok");
        s.write("sub/in.rs", b"in");

        // Move `sub` to `sub-moved` (same volume, so same inode / file index!)
        // and replace `sub` with a link pointing to `sub-moved`. Following the
        // link would see the exact same identity; only no-follow catches it.
        let p = plan_with_hook(&s.0, &Config::default(), |stage, raw| {
            if stage == WalkHook::BeforeOpen && raw == "sub" {
                fs::rename(s.path("sub"), s.path("sub-moved")).expect("rename");
                link_dir(&s.path("sub-moved"), &s.path("sub"));
            }
        })
        .expect("plan");

        assert_eq!(planned_paths(&p), ["ok.rs"]);
        assert_eq!(skip_pairs(&p), [("sub", SkipReason::ChangedDuringScan)]);
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn a57_ancestor_swapped_for_link_before_open_is_caught() {
        let s = Scratch::new("ancestor-link");
        let outside = Scratch::new("ancestor-outside");
        outside.write("a/b/secret.rs", b"secret");
        s.write("ok.rs", b"ok");
        s.write("a/b/in.rs", b"in");

        // When `a/b` is about to be opened, swap its parent `a` for a link to
        // `outside/a`. The last component `b` is still a real directory, so only
        // the `dir.identity` check catches the escape.
        let p = plan_with_hook(&s.0, &Config::default(), |stage, raw| {
            if stage == WalkHook::BeforeOpen && raw == "a/b" {
                fs::rename(s.path("a"), s.path("a-old")).expect("rename");
                link_dir(&outside.path("a"), &s.path("a"));
            }
        })
        .expect("plan");

        assert_eq!(planned_paths(&p), ["ok.rs"]);
        assert_eq!(skip_pairs(&p), [("a/b", SkipReason::ChangedDuringScan)]);
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn a57_dir_swapped_for_link_during_read_dir_is_caught() {
        let s = Scratch::new("during-read-dir");
        let outside = Scratch::new("during-read-dir-outside");
        outside.write("sub/secret.rs", b"secret");
        outside.write("sub/too-big.bin", &[0u8; 32]);
        s.write("ok.rs", b"ok");
        s.write("sub/in.rs", b"in");

        // Swap happens AFTER the pre-listing check and BEFORE `fs::read_dir`,
        // so `read_dir` actually reads `outside/sub`. The post-listing check
        // must catch the swap and discard every outside entry and skip record.
        let p = plan_with_hook(
            &s.0,
            &Config {
                max_file_bytes: 16,
                max_depth: 64,
            },
            |stage, raw| {
                if stage == WalkHook::BeforeReadDir && raw == "sub" {
                    fs::rename(s.path("sub"), s.path("sub-old")).expect("rename");
                    link_dir(&outside.path("sub"), &s.path("sub"));
                }
            },
        )
        .expect("plan");

        assert_eq!(planned_paths(&p), ["ok.rs"]);
        assert_eq!(skip_pairs(&p), [("sub", SkipReason::ChangedDuringScan)]);
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn a57_dir_swapped_for_other_real_dir_after_read_dir_is_caught() {
        let s = Scratch::new("after-read-dir-real");
        s.write("ok.rs", b"ok");
        s.write("sub/in.rs", b"in");

        // Swap `sub` for a fresh real directory after `read_dir`. `after_md.is_dir()`
        // is still true; only `after_id != before_id` catches it, and keeping the
        // `before` handle open prevents inode/file-index reuse.
        let p = plan_with_hook(&s.0, &Config::default(), |stage, raw| {
            if stage == WalkHook::AfterReadDir && raw == "sub" {
                fs::rename(s.path("sub"), s.path("sub-old")).expect("rename");
                fs::create_dir(s.path("sub")).expect("mkdir replacement");
            }
        })
        .expect("plan");

        assert_eq!(planned_paths(&p), ["ok.rs"]);
        assert_eq!(skip_pairs(&p), [("sub", SkipReason::ChangedDuringScan)]);
    }

    #[test]
    fn a57_dir_swapped_for_file_or_deleted_before_open_is_changed() {
        let s = Scratch::new("dir-to-file-or-gone");
        s.write("ok.rs", b"ok");
        s.write("to-file/in.rs", b"in");
        s.write("gone/in.rs", b"in");

        let p = plan_with_hook(&s.0, &Config::default(), |stage, raw| {
            if stage == WalkHook::BeforeOpen && raw == "to-file" {
                fs::remove_dir_all(s.path("to-file")).expect("rm dir");
                fs::write(s.path("to-file"), b"not a dir").expect("write file");
            }
            if stage == WalkHook::BeforeOpen && raw == "gone" {
                fs::remove_dir_all(s.path("gone")).expect("rm dir");
            }
        })
        .expect("plan");

        assert_eq!(planned_paths(&p), ["ok.rs"]);
        assert_eq!(
            skip_pairs(&p),
            [
                ("gone", SkipReason::ChangedDuringScan),
                ("to-file", SkipReason::ChangedDuringScan),
            ]
        );
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn a57_dir_swapped_during_read_dir_discards_outside_list_skips() {
        let s = Scratch::new("discard-skips");
        let outside = Scratch::new("discard-skips-outside");
        // U+0085 is a C1 control character: valid on NTFS/ext4/APFS, rejected by
        // RelPath::new inside `for item in read_dir`, so it records into `dir_skipped`
        // before the post-listing identity check runs.
        outside.write("sub/ctrl\u{85}.rs", b"1");
        s.write("ok.rs", b"ok");
        s.write("sub/in.rs", b"in");

        let p = plan_with_hook(&s.0, &Config::default(), |stage, raw| {
            if stage == WalkHook::BeforeReadDir && raw == "sub" {
                fs::rename(s.path("sub"), s.path("sub-old")).expect("rename");
                link_dir(&outside.path("sub"), &s.path("sub"));
            }
        })
        .expect("plan");

        assert_eq!(planned_paths(&p), ["ok.rs"]);
        assert_eq!(skip_pairs(&p), [("sub", SkipReason::ChangedDuringScan)]);
    }

    #[test]
    fn case_collision_names_marks_only_colliding_siblings() {
        assert_eq!(
            case_collision_names(["BIG.bin", "big.bin", "other.bin", "Caf\u{e9}.pem", "caf\u{e9}.pem"]),
            [true, true, false, true, true]
        );
    }
}
