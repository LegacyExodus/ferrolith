# ADR-0002: Concurrency and memory model

- **Status:** Accepted for v0.1
- **Context:** LegacyExodus fixed scale after the fact. Ghost went from about 26 minutes and 10.2 GB to 1.85 GB only after five streaming PRs, and memory stayed linear in files. Ferrolith must be fast on org-scale repositories, on laptops with 16 GB.

## Decision

1. **Multi-threaded at file granularity** with `rayon`. Each file's extraction is a pure function of its bytes and path.
2. **Deterministic merge.** Workers send sorted batches through bounded channels (capacity 2N) to one shard writer. A k-way merge produces the final order. `--threads 1` equals `--threads N` byte for byte.
3. **No async runtime in the engine.** Only `fx-mcp` may use one, for I/O over stored facts.
4. **Memory bound = workers × per-worker cap**, independent of repository size.
   - `--memory-budget` (default 2 GiB) sets the worker count, never the results.
   - Files above their type's size cap are skipped deterministically with a reason.
5. **Facts live on disk** as sorted `zstd` NDJSON runs. Cross-file work reads per-file summaries only. The summary index spills to disk above a threshold (v0.3).
6. **No memory-mapping of target files.** Read into owned buffers and digest what was read.
7. Peak RSS is measured on the release binary by the OS, in CI.

## Consequences

- Cross-file analysis must be expressible over summaries. This limits some deep analyses until v0.3. That is accepted.
- Large single files may be skipped; the skip ledger makes that visible.
