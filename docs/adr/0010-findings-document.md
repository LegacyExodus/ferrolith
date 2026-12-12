# ADR-0010: `findings.json`, one document per scan

- **Status:** Proposed with A-08b. Accepted when both tracks approve it (R25): it adds a record to the schema bundle.
- **Context:**
  - `findings.ndjson` (A-08) holds one finding per line and nothing else. A reader cannot tell 3 findings out of 3 from 3 out of 7,000, or say which pack and date judged them (R4).
  - The counts that give findings their denominators (ADR-0009 §8) reach only `manifest.json`, and only some of them. The facts each rule judged were never counted: only the corpus test counted them, in its own code.
  - SARIF, the CBOM (A-09), finding diffs (A-12) and the read-only MCP server (A-14) all need one document to read.

## Decision

1. **One file, `findings.json`,** written by `fx scan` beside `findings.ndjson` and listed in `manifest.json` with its size and SHA-256, so the report digest covers it. It holds:
   - `schema_version`;
   - `as_of`, the date every verdict was judged at;
   - `packs`: each pack's `id`, `version`, `sha256` and `reviewed`, sorted by id;
   - `counts` (below);
   - `findings`: every finding, as in `findings.ndjson`, in id order.
2. **`counts`:**
   - **`facts`:** the facts read.
   - **`rules`:** one entry per rule the packs run, with:
     - **`judged`:** the denominator, meaning the facts in the rule's scope by ADR-0009 §3's "Judges" column, counted once per fact however many records name the rule. For `tls-pq-off`, the TLS group lists that name a group. For the certificate rules, only uses joined to their certificate;
     - **`findings`:** that rule's findings by compliance, then path class (R5). Empty cells are left out.
   - **`unsure`:** what made a finding's confidence `unresolved`: `unknown_key_size`, `generic_ids` and `open_group_lists`.
   - **`not_judged`:** what no rule judged, as counts: `unresolved_algorithms`, `unjoined_certificate_uses`, `signature_sizes_at_issuer`, `tls_files_without_groups` and `disabled_versions_not_judged`.
   - **`waiting`:** each rule the packs name that waits on another item, with that item (A-05b). Never silently left out.
3. **Checks that no schema can express.** `fx-core` refuses a document when:
   - its packs are not sorted by id with unique ids;
   - its findings are not in strictly increasing id order;
   - a finding's rule is not under `rules`, or a rule is both under `rules` and `waiting`;
   - the `findings` cells do not equal the counts recomputed from the findings.
4. **Bytes.**
   - Compact JSON with keys in the order above, then one newline.
   - Maps are sorted by key. So the same scan gives the same bytes on any OS and thread count (ADR-0003).
   - The writer streams the findings, so it never holds a second copy of them. A test checks its bytes against serializing the whole document.
5. **Schema 1.3.** A new record is an additive change (ADR-0007 §6): `FindingsDocument` and `PackRef` join the bundle, and every record now writes `"1.3"`. Fact and finding ids do not change, since their domains name the major only.

## Consequences

- `fx-assess` counts each rule's judged facts, as ADR-0009 §8 asked from the start.
- The corpus test's own scope count (`crates/fx-report/tests/corpus.rs`) is an independent check of those counts. It had drifted from §3 and now follows it again:
  - version 1 roots (A-49) and `self_signed` roots (GA-24);
  - group lists, not files (GA-01);
  - joined certificate uses only.
- `findings.ndjson` stays as it is, for line-oriented tools.
- `manifest.json` lists five outputs, so its `manifest_version` is 2. `fx verify` refuses a version 1 manifest rather than misreading it.
- **Rejected:**
  - Counts in the manifest only: the manifest describes a scan, and the findings document is what other tools read.
  - Pretty-printed JSON: larger, and no reader needs it.
  - Facts inside the document: `facts.ndjson` holds them, and the findings cite their ids.
