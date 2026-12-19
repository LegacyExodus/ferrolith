# Mutation runs

Every test must be able to fail. This file records the cargo-mutants runs and every mutant left alive, with why it changes nothing.

## cargo-mutants, 2026-12-12 (A-59, audit GA-31)

cargo-mutants 27.1.0 on `main` at `1a600ec`, Windows, `-j 2`. After the A-59 tests, `--iterate` reran every mutant that had lived.

| Crate | Mutants | Caught | Timeouts | Unviable | Alive at first | Alive after A-59 |
|---|---|---|---|---|---|---|
| `fx-assess` | 132 | 106 | 0 | 12 | 14 | 3, all equivalent |
| `fx-x509` | 556 | 465 | 12 | 38 | 41 | 11: 10 equivalent, 1 caught by `fx-cli` |

A timeout is a mutant that made the tests loop (the PEM and base64 scans); cargo-mutants counts it as caught.

### Alive, and why each changes nothing

- **`fx-assess` `lib.rs:373` `<` to `<=` (`Index::add`):** two certificate facts with equal ids are the same fact, so replacing one with the other changes nothing.
- **`fx-assess` `lib.rs:661` `>` to `>=` (`emit`):** `worst` gives each compliance its own rank, so equal ranks mean the same compliance.
- **`fx-assess` `lib.rs:802` `<` to `<=` (`groups`):** a known group and an unknown member never share a position in one list; each extractor numbers a list's members once each.
- **`|` to `^` where the two sides share no bit (7):** `fx-x509` `lib.rs:358` (3) and `lib.rs:360` (keyUsage masks of single, distinct bits); `cert.rs:313` (`octet0 << 1` and `octet1 >> 7`); `der.rs:106` and `name.rs:90` (`acc << 8`, then one byte); `pem.rs:219` (`acc << 6`, then six bits).
- **`fx-x509` `lib.rs:718` `/` to `*` (`explicit_curve`):** the extra indices fall past the generator's hex and `filter_map` drops them, so the table is the same.
- **`fx-x509` `lib.rs:722` `+` to `*` (`explicit_curve`):** `y` starts one byte earlier, but only its last byte is read.
- **`fx-x509` `lib.rs:77` `version` to 0:** caught outside the crate. `fx-cli`'s `the_report_digest_is_the_same_at_one_and_four_threads` pins every extractor's id and version in the manifest.

### Hand mutants beside the run

- **`fx-intake` folder case notices (GA-29):** "notice before listing" and "flag dropped" both fail `case_colliding_folders_are_noted_only_once_listed`, on Linux (WSL Ubuntu 24.04). Case-insensitive Windows and macOS skip that test.

## cargo-mutants, 2026-12-19 (A-35)

cargo-mutants 27.1.0 `--in-diff` over the A-35 change to `fx-assess` (`e7e5a28`), Windows.

| Crate | Mutants | Caught | Timeouts | Unviable | Alive at first | Alive after hand checks |
|---|---|---|---|---|---|---|
| `fx-assess` | 41 | 35 | 0 | 1 | 5 | 2, both equivalent |

- **`lib.rs:998` `<` to `>` and `==` (`groups`, a generic id before the first unknown member):** caught by a test added afterwards, `tls_pq_off_judges_the_first_openssl_tuple` (generic id before and after an unknown member).
- **`lib.rs:159` deleting `judged` (`document_head`):** caught outside the crate. `fx-cli` fails `tls_pq_off_judges_each_server_block_through_the_extractor` and `verify_finds_every_kind_of_change`; clippy `-D warnings` refuses the unused binding too.
- Equivalent: **`lib.rs:998` `<` to `<=`** (the old `lib.rs:802` above) and **`lib.rs:491` `<` to `<=` (`Index::add`)** (the old `lib.rs:373` above).

## Not run yet

cargo-mutants has not run on `fx-core`, `fx-intake`, `fx-vocab`, `fx-deps`, `fx-config`, `fx-pipeline`, `fx-packs`, `fx-report` or `fx-cli`. Their READMEs list the hand-mutant runs of each row.
