# ADR-0011: One audited `unsafe` call, for Windows file IDs

- **Status:** Proposed with A-65. The owner approved the exception on 2026-12-13; accepted when Track B reviews the PR.
- **Context:**
  - **Intake checks each file it reads against the file it planned** (A-57, D15): same volume, same file ID. On Windows, before A-65, the walk opened every file once just to read its ID.
  - **That open is most of the walk's cost on Windows.** On Node.js (57,254 files, 16 threads, 7 interleaved rounds, one session, 2026-12-13), the median scan took:
    - main `b8deb39`: 9.91 s;
    - main with that open stubbed out: 6.72 s;
    - before #75, which added it: 7.85 s.
    - The stub's outputs equal main's. Log: workbench `runs/2026-12-13-a65-ab.log`.
  - **The 64-bit ID it read is not unique on ReFS,** as Microsoft documents for `BY_HANDLE_FILE_INFORMATION`. Windows 11's Dev Drive uses ReFS.
  - **Stable Rust cannot read a file ID** without a system call (`windows_by_handle`, rust-lang/rust#63010). `winapi-util` wraps only `GetFileInformationByHandle`, the 64-bit call.
  - **The workspace forbids `unsafe` code.** A `forbid` cannot be lifted inside a crate.

## Decision

1. **One call, in one crate.** `fx-winfs` calls `GetFileInformationByHandleEx` and nothing else unsafe. It uses two classes:
   - `FileIdExtdDirectoryInfo`: every child of a directory, with name, attributes, reparse tag, size and 128-bit ID;
   - `FileIdInfo`: the volume and 128-bit ID of one open handle.
2. **The unsafe code is one statement.** The function that holds it carries an `#[expect(unsafe_code)]` with its reason, and the statement a `SAFETY` comment. The kernel fills a buffer; safe code reads it.
3. **The reader is safe and portable.** `parse_dir_info` and `parse_file_id`:
   - check every offset and length against the buffer, and never panic;
   - compile and run their tests on every platform, property tests included.
   - Their offsets are checked against the `windows-sys` structs with `offset_of!`.
4. **The lint exception is narrow.** `fx-winfs` keeps the workspace lints, with `unsafe_code` set to `deny` instead of `forbid`. Cargo cannot inherit a table and change one entry, so the crate copies the table, and a test fails if the copy drifts. Every other crate still forbids `unsafe`.
5. **Bindings: `windows-sys` 0.61.2,** Microsoft's. It was already in `Cargo.lock` through `anstyle` and `winapi-util`, so no new crate enters the build.
6. **The walk reads IDs from the listing,** through the handle it already holds open to check the directory. So no child is opened, and each name and ID come from the same directory object.
7. **Fallback, never silent loss.** A file system may refuse these classes (FAT, exFAT, some network redirectors), or list without IDs (an ID of 0). There, intake falls back to what it did before A-65: `fs::read_dir`, one no-follow open per child, and `GetFileInformationByHandle`'s 64-bit index. The scan reads the same files either way.

## Consequences

- **A file ID is 128 bits on every platform** (`(u64, u128)`; Unix zero-extends `st_ino`).
- **The A-57 checks hold, and are tested with both listings.** Every swap test runs serially and in parallel, once with the ID listing and once with the fallback.
- **The listing and the per-file open must agree.** A test plans a mixed tree both ways and requires equal plans, identities included. Another reads back every planned file.
- **Measured (2026-12-13, local, one session, workbench `runs/2026-12-13-a65-final.log`):** Node.js at 16 threads, 7 interleaved rounds. Median 2.57 s, against 4.23 s for main and 2.75 s before #75. Outputs equal main's.
- **The chunked per-file opens of A-62 are gone.** They existed only to spread those opens across threads.
- **Not tested here:** the fallback on a file system that refuses the classes, since no FAT, exFAT or ReFS volume was available. The refusal codes are named in `fx-winfs` and tested as values only.
- **Adding any other `unsafe` code needs a new ADR.**
