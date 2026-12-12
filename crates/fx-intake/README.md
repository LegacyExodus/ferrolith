# fx-intake

Pipeline stage 1: the target directory becomes a byte-sorted list of files and a ledger of everything not scanned. Track A.

```rust
let plan = fx_intake::plan(root, &fx_intake::Config::default())?;
for job in plan.jobs() {
    match job {
        Ok(job) => { /* extractors read job.input() */ }
        Err(skip) => { /* goes to skipped.ndjson */ }
    }
}
// plan.skipped(): what the walk listed but will not read.
```

| Phase | What it does | Memory |
|---|---|---|
| `plan` | Walks the tree once with an explicit stack, without following links; opens each non-root folder without following links and checks its identity before and after listing it, then sorts | The sorted path list |
| `Plan::read` | Opens the file without following links and checks its identity (`(dev, ino)` on Unix, `(volume_serial_number, file_index)` on Windows) matches the planned file; reads it up to the byte budget, digests it with SHA-256 and classifies it | One file |

`Plan::read` takes `&self`, so the pipeline (A-06) can read on several threads if measurement says it helps.

`open_regular` opens a file the way `Plan::read` does (no link followed, no FIFO waited on) and refuses anything but a regular file. `fx verify` uses it for files it did not plan.

## What lands in the ledger

| Reason | When | Outcome |
|---|---|---|
| `symlink` | A symbolic link or junction; listed, never followed (D15) | skipped |
| `vcs-metadata` | `.git`, `.hg`, `.svn`, `.bzr`, directory or file; listed once | skipped |
| `not-regular-file` | A FIFO, socket or device | skipped |
| `too-large` | Above `max_file_bytes` when planned, or grown past it when read | skipped |
| `too-deep` | The first directory below `max_depth` | skipped |
| `unreadable` | The OS refused to list or open it | skipped |
| `unrepresentable-path` | A name that is not UTF-8, holds `\` or a control character, or makes the path too long (Q-E6) | skipped |
| `normalization-collision` | Sibling names with one NFC form: both skipped, never merged (D14) | skipped |
| `case-collision` | Sibling names equal but for case: both scanned, and both noted (D13) | scanned |
| `changed-during-scan` | Gone, or no longer the regular file or directory that was planned | skipped |

Ledger paths are names as they are on disk. Paths in facts are NFC. A name on disk can be longer than its NFC path (a decomposed name is), and longer than the 4,096 characters a record holds: `ledger_path` then cuts it at a character boundary and ends it with `…sha256:` and the SHA-256 of the whole name, so the record says it was cut and two long names stay apart. The pipeline's `partial` records use the same function.

## Path classes

`classify` uses the path and, for generated code, the first KiB of the file. The precedence is vendor > generated > test > example > docs > prod. Vendored code is a directory such as `vendor`, `third_party` or `node_modules` anywhere in the path, or a `deps` directory directly under the scanned root, where Node.js keeps its vendored libraries (Q-E35; a nested `deps` is often first-party code). Classes are labels, never filters (R2). The rule tables are in `src/class.rs`, with a test for each rule and for its near misses.

## Known limits

- **Windows file identities** come from `GetFileInformationByHandle` (`(volume_serial_number, file_index)`) via `winapi-util`, because stable Rust's `windows_by_handle` API is still unstable (`rust-lang/rust#63010`) and this workspace forbids `unsafe`. On file systems that do not report stable volume serials or file indices (for example some network shares), identity checks depend on what the volume returns.
- **Directory listing is check-list-check, not `openat`:** `std::fs::read_dir` takes a path rather than a directory handle, so the walk opens each non-root folder without following links, checks its identity against the parent listing, keeps that handle open across `read_dir` (preventing inode or file-index reuse), and re-opens and re-checks the identity after `read_dir`, discarding any outside entries if it changed. OS-level confinement (Linux `openat2`/sandbox, ADR-0004) comes later.
- **OneDrive and deduplicated files** are reparse points that are not links. They are reopened normally so the file system serves their content. CI does not test this path.
- **The plan holds every path:** about 100 bytes per file. At millions of files, spill the sorted list to disk (v0.3, ARCHITECTURE §6).
- **No `.gitignore` handling:** nothing is dropped silently (R2). A linear-time matcher comes later (ADR-0004).

## Tests

```sh
cargo test -p fx-intake
```

- `src/class.rs`: the class rules and their near misses.
- `src/walk.rs`: deterministic directory-swap tests during the walk (before open, ancestor swap, during `read_dir`, after `read_dir`, dir-to-file/deleted, and discarding outside skip records).
- `tests/hostile.rs`: the hostile-repo suite (HARNESS L9): byte order, budgets, VCS metadata, links, links and junctions swapped in after planning, link roots, collisions, odd names, special files, unreadable directories. It runs in `test` on Linux, Windows and macOS. Cases a file system cannot hold check what that file system does instead.
