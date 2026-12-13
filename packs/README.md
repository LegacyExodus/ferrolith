# Requirement packs

Each testable clause of a standard is one record (ADR-0005). The packs here are compiled into the binary by `crates/fx-packs`, which checks them and prints their digest in every report.

## Format (TOML, Q-E7)

```toml
[pack]
id = "nsa-pp-26-4956"         # lowercase, no '/'; the prefix of every record id
title = "…"
version = "0.1.0"             # MAJOR.MINOR.PATCH

[[record]]
id = "nsa-pp-26-4956/a1-inventory"
summary = "…"                 # paraphrased, never copied text
profiles = ["nss"]
tests = ["cnsa-alg-not-approved"]   # rule ids; may be empty
pack_version = "0.1.0"        # the pack version in which this record last changed
[record.source]
document = "…"
version = "…"
section = "Action 1"          # a section actually read
[record.applies_to]
algorithms = []               # registered ids (ADR-0008); empty means any
roles = []                    # empty means any
contexts = []                 # empty means any
```

Optional per record: `dates` (milestones), `reviewed_by`, and `applies_to.key_bits` (only with algorithms).

## Rules

- **Loading refuses** unknown fields, unregistered algorithms, a role none of the record's algorithms can play (by the registry), record ids outside the pack's prefix, duplicate ids, and a record `pack_version` later than the pack's version.
- **Changing a pack:** bump the pack `version` and the changed records' `pack_version`, note the change in `RULES-CHANGELOG.md`, then pin the new digest in `crates/fx-packs/tests/pinned.rs`. Never pin a new digest under a version already on `main`.
- **Adding a pack:** add the file to `BUILTIN` in `crates/fx-packs/src/lib.rs` and pin its digest.
- **Reviewers:** a pack in which any record lacks `reviewed_by` is reported as **unreviewed** (ADR-0005 rule 4). Only a named cryptographer reviewer may fill it in.
- **Rule ids** in `tests` must name a rule `fx-assess` implements, or one it lists in `WAITING` with the row that builds it (today `sup-pqc-unknown` and `pq-capable-but-classic-default`, B-05). A waiting rule writes no finding, and a test fails on any other unknown id.

## Profiles

| Profile | Meaning |
|---|---|
| `nist` | Federal systems under NIST's transition schedule (IR 8547, SP 800-131A Rev 2) |
| `nss` | National Security Systems, under NSA guidance (CNSA 2.0, PP-26-4956) |

## Packs

| File | Pack | Version | Records | Reviewed |
|---|---|---|---|---|
| `nist/ir-8547.toml` | NIST IR 8547 (final, October 2026): quantum-vulnerable public-key cryptography deprecated after 2030, disallowed after 2035; SHA-1 | 0.1.0 | 3 | no |
| `nist/sp-800-131a.toml` | NIST SP 800-131A Rev 2 (March 2019): keys under 112 bits, SHA-1 in signatures, TDEA | 0.1.0 | 3 | no |
| `nsa/pp-26-4956.toml` | NSA Cybersecurity Advisory PP-26-4956, six actions | 0.2.0 | 33 | no |

## Known gaps in the NIST packs

Each is stated in [docs/standards/nist-sp-800-131a.md](../docs/standards/nist-sp-800-131a.md); none is skipped silently.

- **ECDSA and ECDH under 224 bits** are disallowed (SP 800-131A Tables 2 and 4), but the registry has no curve that small yet (QUEUE A-50).
- **Whether brainpool, secp256k1, X25519 and X448 are approved today** is SP 800-186 and SP 800-56A territory, not read. The packs give them only IR 8547's 2031 and 2036 dates.
- **The SP 800-131A Rev 3 draft** (DSA generation disallowed at every size; SHA-224, SHA-512/224 and SHA3-224 disallowed after 2030; the 128-bit step for block ciphers in 2031) is not encoded until it is final.
- **Generation and verification** can't be told apart in a configuration or certificate; summaries name both statuses.
