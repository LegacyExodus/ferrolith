# ADR-0007: Ids, spans and the schema contract

- **Status:** Proposed in the contract-freeze PR. Accepted when both tracks approve it (R25).
- **Context:** ARCHITECTURE §4 sketched the ids as BLAKE3 hashes and left the exact recipe, the span rules and the schema policy open. Track B's extractors and Track A's merge, assess and report stages all depend on them. LegacyExodus shipped random ids once (ADR-0003). Changing an id recipe after users hold baselines breaks every diff (Q-W3). This ADR fixes the recipe before any extractor exists. The code is `crates/fx-core`.

## Decision

1. **Hash: SHA-256 (FIPS 180-4).** Ids are its first 128 bits, so 32 hex characters.
   - Anyone can recompute an id or a span digest with stock tools (`sha256sum`, OpenSSL, Node, Python). Replayable evidence is what we sell.
   - It is an approved hash, so a compliance buyer never asks why the evidence tool uses an unapproved one.
   - The RustCrypto `sha2` crate builds offline on our machines. BLAKE3's speed is not needed: we hash each fact, not the whole repository, for ids.
   - Whole-file and report digests are SHA-256 too, all 256 bits (Q-E5, decided 2026-12-04). The hash inside the signed evidence manifest is chosen with its signature (X13), after the CNSA 2.0 notes (W0-7b); CNSA 2.0 lists SHA-384 or SHA-512 for hashing **[K: confirm against the CNSA 2.0 table]**.

2. **Preimage format.** `id = SHA-256(domain ‖ 0x00 ‖ fields)[0..16]`. Each field is a tag (u16, big-endian), a length (u64, big-endian) and the bytes. A field whose value is absent is omitted, so a new optional field leaves existing ids unchanged.

   | Id | Domain | Fields |
   |---|---|---|
   | `FactId` | `ferrolith/fact-id/v1` | 1 kind; 2 path (NFC, UTF-8); 3 span digest (32 bytes); 4 payload values; 5 occurrence (u32) |
   | `FindingId` | `ferrolith/finding-id/v1` | 1 rule id; 2 the sorted fact ids, 16 bytes each, concatenated |

   **Payload values**, in the same field format:
   - `crypto-use`: 1 algorithm; 2 role; 3 one nested field per parameter, in name order (1 name; 2 integer as u64, or 3 text); 4 provider; 5 symbol.
   - `dependency`: 1 ecosystem; 2 name; 3 version.
   - `certificate` (1.1, Q-E8): 1 fingerprint (the 32 digest bytes, not hex); 2 format; 3 `not_before` and 4 `not_after` (the `YYYY-MM-DDTHH:MM:SSZ` text); 5 basic constraints, when present, as one nested field (1 `ca` as one byte, 0 or 1; 2 path length as u32, when present); 6 `self_issued`, 7 `mtc_proof` and 8 `mtc_authority`, one byte each, 0 or 1; 9 `version` (one byte, 1 to 3) and 10 `self_signed` (one byte, 0 or 1), each only when present (1.2).
   - `protocol-setting` (1.1, Q-E30): 1 protocol; 2 setting; 3 one field per version, in the order written; 4 one field per item, in the order written; 5 symbol.

   **Left out on purpose:**
   - **Byte offsets.** An edit elsewhere in the file keeps every id (Q-W3).
   - **Confidence, `via`, context, derivation.** Better resolution in a later engine version keeps the id.

   **Occurrence.** Facts in one file with the same kind, payload values and span digest are numbered 0, 1, 2… in byte order. Two identical calls are two facts, never one (R2).

   **Golden values.** These are pinned in `tests/determinism.rs` and checked by an independent Node.js implementation written from this ADR (`tests/golden/check-ids.js`). A change to them is a contract change.

3. **Spans.**
   - Text files are read through their **LF view**: every CRLF becomes LF, and nothing else changes (a lone CR stays).
   - Offsets are bytes in that view (u64). Lines and columns start at 1, and columns count characters (SARIF `unicodeCodePoints`).
   - Every span carries the SHA-256 of the bytes it covers, so a reviewer can check a span against the file. A fact's id can be recomputed from its own record (`Fact::check`).
   - Binary files (DER, PKCS#12) use raw bytes and have no lines.
   - **Secret material (Q-T5, decided 2026-12-12).** When a fact's span covers a secret (a hard-coded password, key or token literal), the extractor also gives the secret's byte range inside the span. The span digest, and so the id, is then the SHA-256 of the covered bytes with that range replaced by the 16 ASCII bytes `<ferrolith:mask>`, whatever its length. The record says the digest is masked and where the mask sits, so a reviewer recomputes it with stock tools. No record ever holds the secret's bytes or a digest of them. Golden values arrive with the first extractor that emits secret facts (`fx-lang-js`).
   - **Private keys (B-01b)** avoid the mask: a key file's facts sit on its BEGIN line (PEM) or its first element header (DER), never on the key bytes, so no record covers them.
   - Extractors give byte ranges only. `FactSink` adds the file, span, lines, path class, occurrence and id, so no extractor computes them differently.

4. **One encoding of "unknown".** Every resolved field is `{value, via, confidence}`. The value and `via` are `null` exactly when the confidence is `unresolved{reason}`.
   - This refines ADR-0006: an unknown usage context is an unresolved value with reason `no-context-signal`, not a tenth enum member.
   - Free-text reasons are not allowed; reasons are a closed list that grows additively.

5. **Paths.**
   - `RelPath` is relative, with `/` separators, in NFC, with no empty, `.` or `..` segments and no backslash or control characters.
   - Records must already be in NFC when read.
   - Intake reports names that differ only by case or normalization as collisions (D13, D14). Non-UTF-8 names are Q-E6.

6. **Schema policy.**
   - One bundle (`crates/fx-core/schemas/ferrolith.schema.json`, JSON Schema 2020-12) defines `Fact`, `Finding`, `PackRecord`, `SkipRecord` and, since 1.3, `FindingsDocument` ([ADR-0010](0010-findings-document.md)). `fx schema` will print it.
   - One `schema_version` is written into every record: `"1.5"` since B-02f (RFC 10042 SSH hybrid algorithm ids), `"1.4"` since B-07 (the skip reason `parser-fallback`), `"1.3"` since A-08b (the `findings.json` record), `"1.2"` since A-49, `"1.1"` since the `certificate` and `protocol-setting` kinds, `"1.0"` before.
   - Readers are strict: unknown fields are refused.
   - **Versions a reader takes (Q-E13, A-31):** every minor version of its own major, up to its own. It writes its own.
     - Old records read: a minor version only adds, so a `1.0` record is a valid `1.1` record. A fact keeps its id when a newer build rewrites it, because the id hashes the domain `ferrolith/fact-id/v1`, which names the major only.
     - Refused: a newer minor (it may hold kinds or fields this build does not know), another major, and anything that is not a canonical `MAJOR.MINOR` (a sign, spaces, leading zeros, a third part).
     - The JSON Schema bundle lists the same versions, and a test keeps the two in step.
     - The version is checked per record, not per kind or value. A record labelled `1.0` that holds a `1.1`-only kind, or a newer value of an existing enum (such as a skip reason added later), is read, since this build knows every field and value in it. No writer produces one. (Track B's review of #34.)
   - **Additive changes** (new optional fields omitted when absent, new enum values, new fact kinds) bump the minor version. Anything else bumps the major version and needs this ADR revised.
   - The schema is hand-written. Tests keep it and the types in step:
     - property tests validate generated records and round-trip them;
     - every vocabulary is compared value by value;
     - mutation tests show the schema and `fx-core` both refuse bad records;
     - the test validator refuses any schema keyword it does not implement, so it cannot pass a record by ignoring a rule.
   - CI's `schemas` job will add an independent validator.
   - `fx-core` also checks what no schema can express: NFC, real calendar dates, sorted and unique lists, `null` exactly when unresolved, and ids that match content.

7. **Contents of 1.0.**
   - Fact kinds are `crypto-use` and `dependency`. TLS group order is expressed as `crypto-use` with parameters (`key-bits`, `curve`, `position`…).
   - **1.1 adds the `certificate` kind (Q-E8, decided 2026-12-04).** A certificate gives one `certificate` fact (fingerprint, format, validity, basic constraints, self-issued, MTC marks) and one `crypto-use` fact per algorithm in it (the subject's public key and the issuer's signature), each with the parameters `cert-sha256` (the fingerprint in hex) and `cert-field` (`subject-public-key` or `signature`). Algorithm rules read the `crypto-use` facts as they read any other; rules about roots and validity join them to the `certificate` fact on the fingerprint. Subject and issuer names are left out: no rule needs them, and they can hold personal data.
   - **1.1 also adds the `protocol-setting` kind (Q-E30, decided 2026-12-04)** for what a configuration states that is not one algorithm: the TLS or IPsec versions it enables, a minimum or maximum version, and a cipher selector such as `HIGH:!aNULL`, which only an OpenSSL build expands. Versions are the set after the configuration's own rules are applied, or, for `disabled-versions`, the versions turned off relative to a default the configuration does not state; a selector keeps its tokens in order. Lists of single algorithms (groups, curves, TLS 1.3 suites, SSH algorithms) stay `crypto-use` facts with a `position` parameter. A directive that is recognized but cannot be resolved is a `crypto-use` with an unresolved algorithm and the directive as `symbol` (Q-E31).
   - `SkipRecord` is the line format of `skipped.ndjson` (R12). Each reason has exactly one outcome: `skipped`, `partial` (an extractor stopped, and its earlier facts are kept) or `scanned` (a notice, such as a case collision).
   - **1.2 (A-49, blind audit GA-14, GA-24, GA-17):**
     - a `certificate` fact may carry `version` (1 to 3; absent for any other value) and `self_signed` (OpenSSL's likely-self-signed test, `EXFLAG_SS`), so rules tell a root from a key rollover and see version 1 roots;
     - the skip reason `unsupported-encoding` (outcome `skipped`) and the algorithm id `null-cipher` exist;
     - `self_issued` compares names as OpenSSL's `X509_NAME_cmp` does (case-folded ASCII, whitespace collapsed), not byte for byte.
     - Both fields are optional, so a 1.1 record reads and keeps its id. fx-x509 writes both, so a certificate scanned by a 1.2 build gets a new id, once. No release had published 1.1 ids.
   - **1.4 (B-07, ADR-0012):** the skip reason `parser-fallback` (outcome `scanned`): a file read in full by a fallback parser, with less resolution. Additive: a 1.3 record reads and keeps its id.
   - The v0.2 finding fields (`waived`, `compensated`, `prerequisites`, `obstacle`) are deliberately absent until their features exist (R9). They will arrive as additive fields.

## Consequences

- One SHA-256 per fact and per derivation span: negligible next to parsing.
- Span digests add about 80 bytes per fact before compression.
- The merge stage, the MCP server and the v0.2 derivation checker can verify ids without the repository.
- **Q-T5, decided:** a digest over a short secret could be brute-forced, so secret facts use the masked digest of §3. Until an extractor emits secret facts, no record covers one.
- Building the contract found a serde limitation: unit variants of an internally tagged enum accept unknown fields even with `deny_unknown_fields`. `Confidence` and `Route` are read through strict wire structs, and regression tests cover both.
- **Rejected:**
  - BLAKE3, for the reasons in decision 1.
  - Canonical JSON from serde for ids. A crate feature such as `serde_json/preserve_order` could change every id silently.
  - Offsets in ids, which churn on every edit.
  - `schemars`, which is not available offline here. Code-first schemas would still need the same instance tests.
