# fx-winfs

Windows file IDs for intake, through Ferrolith's one audited `unsafe` call ([ADR-0011](../../docs/adr/0011-one-audited-unsafe-call.md)). Track A.

```rust
let dir = /* a directory handle opened with FILE_LIST_DIRECTORY */;
let volume = fx_winfs::file_id(&dir)?.volume;
for child in fx_winfs::list(&dir)? {
    // child.name (UTF-16), attributes, reparse_tag, size, file (128-bit ID)
}
```

| Item | What it does | Platforms |
|---|---|---|
| `list` | Every child of an open directory, from `FileIdExtdDirectoryInfo`; `.` and `..` dropped; a malformed buffer is `InvalidData`, never a partial listing | Windows |
| `file_id` | Volume serial number and 128-bit file ID of an open handle (`FileIdInfo`) | Windows |
| `is_refused` | Whether an error says the file system does not offer these classes, so the caller falls back | Windows |
| `parse_dir_info`, `parse_file_id` | Read the buffers in safe code; every offset and length checked, no panic | All |

- **The only `unsafe` code** is one statement in `src/sys.rs`, which hands the kernel a buffer of exact length.
- **Lints:** the workspace's, with `unsafe_code = "deny"` instead of `"forbid"`. `tests/lints.rs` fails if the copy drifts.
- **Bindings:** `windows-sys` 0.61.2 (Microsoft), already in `Cargo.lock` before this crate.

## Tests

- **`tests/parse.rs`, every platform:**
  - each field read from its offset;
  - each malformed entry refused where it is;
  - property tests: any well-formed chain reads back exactly, and arbitrary bytes never panic.
- **`tests/windows.rs`, Windows, on real NTFS directories:**
  - offsets equal the `windows-sys` structs (`offset_of!`);
  - 3,002 entries over several 64 KiB calls give the same names as `std::fs::read_dir`;
  - each listed ID equals the open file's `FileIdInfo` and `GetFileInformationByHandle`'s index (`winapi-util`);
  - a handle without list access is an error, not an empty listing.
- **The walk's own tests** in `fx-intake` run every A-57 swap check with this listing and with the fallback.

**Not tested:** FAT, exFAT, ReFS and network shares; none was available. ReFS IDs use all 128 bits, which this crate reads, but no run has seen one.
