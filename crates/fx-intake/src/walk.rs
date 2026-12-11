//! Phase 1: one walk of the tree. Nothing is followed and nothing is read.

use crate::{Config, IntakeError, Plan, PlannedFile, join, record, root_is_dir};
use fx_core::{RelPath, SkipReason, SkipRecord};
use std::fs::{self, DirEntry, Metadata};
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
    /// beside an `unreadable` skip (audit GA-29).
    case_collision: bool,
}

/// An entry whose name can be a [`RelPath`] segment.
struct Entry {
    entry: DirEntry,
    nfc: String,
    rel: RelPath,
    raw: String,
    case_collision: bool,
}

/// Walks `root` and returns the sorted plan. `root` itself may be a link (the
/// user named it); nothing inside it is followed.
pub fn plan(root: &Path, config: &Config) -> Result<Plan, IntakeError> {
    root_is_dir(root)?;
    let mut files = Vec::new();
    let mut skipped = Vec::new();
    let mut stack = vec![Dir {
        disk: root.to_path_buf(),
        rel: String::new(),
        raw: String::new(),
        depth: 0,
        case_collision: false,
    }];
    // An explicit stack, not recursion: a deep tree cannot overflow it.
    while let Some(dir) = stack.pop() {
        let entries = match list(&dir, &mut skipped) {
            Ok(entries) => entries,
            Err(e) if dir.depth == 0 => return Err(IntakeError::Root(e)),
            Err(_) => {
                skipped.push(record(&dir.raw, SkipReason::Unreadable));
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
fn list(dir: &Dir, skipped: &mut Vec<SkipRecord>) -> io::Result<Vec<Entry>> {
    let mut entries = Vec::new();
    for item in fs::read_dir(&dir.disk)? {
        let entry = match item {
            Ok(entry) => entry,
            Err(e) if dir.depth == 0 => return Err(e),
            Err(_) => {
                skipped.push(record(&dir.raw, SkipReason::Unreadable));
                continue;
            }
        };
        let os_name = entry.file_name();
        let Some(name) = os_name.to_str() else {
            let lossy = join(&dir.raw, &os_name.to_string_lossy());
            skipped.push(record(&lossy, SkipReason::UnrepresentablePath));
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
            Err(_) => skipped.push(record(&raw, SkipReason::UnrepresentablePath)),
        }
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
            skipped.push(record(&e.raw, SkipReason::NormalizationCollision));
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
            stack.push(Dir {
                disk: e.entry.path(),
                rel: e.rel.as_str().to_owned(),
                raw: e.raw,
                depth: dir.depth + 1,
                case_collision: e.case_collision,
            });
        }
    } else if ft.is_file() {
        // `DirEntry::metadata` does not follow links.
        match e.entry.metadata() {
            Err(err) => skipped.push(record(&e.raw, gone_or_unreadable(&err))),
            Ok(md) if !md.is_file() => skipped.push(record(&e.raw, SkipReason::ChangedDuringScan)),
            Ok(md) if md.len() > config.max_file_bytes => skipped.push(record(&e.raw, SkipReason::TooLarge)),
            Ok(md) => {
                if e.case_collision {
                    // Every ledger path is the name on disk (SkipRecord::path), notices too.
                    skipped.push(record(&e.raw, SkipReason::CaseCollision));
                }
                files.push(PlannedFile {
                    raw: (e.raw != e.rel.as_str()).then_some(e.raw),
                    path: e.rel,
                    size: md.len(),
                    identity: identity(&md),
                });
            }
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

/// Device and inode: what the read checks it opened.
#[cfg(unix)]
pub(crate) fn identity(md: &Metadata) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    Some((md.dev(), md.ino()))
}

/// Stable Rust has no file identity on this platform yet; see the crate README.
#[cfg(not(unix))]
pub(crate) fn identity(_: &Metadata) -> Option<(u64, u64)> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn case_collision_names_marks_only_colliding_siblings() {
        assert_eq!(
            case_collision_names(["BIG.bin", "big.bin", "other.bin", "Caf\u{e9}.pem", "caf\u{e9}.pem"]),
            [true, true, false, true, true]
        );
    }
}
