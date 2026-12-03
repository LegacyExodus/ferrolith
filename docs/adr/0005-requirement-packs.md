# ADR-0005: Requirements are data (packs)

- **Status:** Accepted for v0.1. Amended 2026-12-03: records are TOML, not YAML (Q-E7, decided by the owner).
- **Context:** Standards change (FIPS 206, SP 800-131A Rev. 3, JOSE PQ drafts, new NSA advisories). "According to NIST" must be traceable clause by clause. The NSA advisory forbids use for advertising or endorsement.

## Decision

1. Each testable clause is a TOML record (`[[record]]` in `packs/**.toml`) with:
   - `id`;
   - `source` (document, version, section);
   - `summary`, paraphrased, never copied;
   - `applies_to`;
   - `dates`;
   - `tests` (rule ids);
   - `profiles`;
   - `reviewed_by`;
   - `pack_version`.
2. v0.1 compiles packs into the binary and prints the pack digest in every report. v0.2 adds signed external packs for incident mode.
   - A record is an fx-core `PackRecord` without `schema_version`, so it can name only registered algorithms (ADR-0008) and valid enum values.
   - A record's `pack_version` is never later than its pack's version.
   - A test pins every built-in pack's version and digest, so a record cannot change without a new pack version.
3. A record cites only sections actually read. Unread clauses are not encoded, and the known-gaps ledger says so.
4. Packs without a named cryptographer reviewer are labelled **unreviewed** in every report.
5. v0.1 packs: NSA PP-26-4956 (six actions), CNSA 2.0 and 1.0 tables, NIST IR 8547 transition dates.

## Consequences

- Rule code stays stable while standards move.
- A standards owner must keep a dated change log (Ed2 rule S-1).
