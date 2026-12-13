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
| `nss` | National Security Systems, under NSA guidance (CNSA 2.0, PP-26-4956) |

## Packs

| File | Pack | Version | Records | Reviewed |
|---|---|---|---|---|
| `nsa/pp-26-4956.toml` | NSA Cybersecurity Advisory PP-26-4956, six actions | 0.2.0 | 33 | no |
