# Ferrolith architecture

The base document. Decisions are recorded in [adr/](adr/); this page explains how the pieces fit. Read it before touching any crate.

---

## 1. Principles

1. **Facts first, judgments second.** Extractors produce facts about what the code does. Rules, applied from packs, turn facts into findings. Reports only render them.
2. **Unknown stays unknown.** Every fact and finding has a confidence state, and nothing is dropped for being uncertain (ADR-0001).
3. **Same input, same bytes.** Determinism is designed in, never patched in (ADR-0003).
4. **The target is hostile.** The scanner never executes target code, never uses the network and confines itself (ADR-0004).
5. **Bounded memory, parallel files.** Memory grows with the largest file, not the repository (ADR-0002).
6. **Requirements are data.** Standards live in versioned packs, not in code (ADR-0005).

---

## 2. Pipeline

```text
 target dir ──► 1 Intake ──► 2 Extract (N workers) ──► 3 Shard writer ──► 4 Merge ──► 5 Link ──► 6 Assess ──► 7 Report
               (1 thread)    (rayon pool, per file)    (bounded queue)   (k-way)    (summaries) (partitions)  (streaming)
```

| Stage | Threads | Input → output | Memory bound |
|---|---|---|---|
| 1 Intake | 1 | Directory → sorted `FileJob`s (relative path, bytes, content digest (Q-E5), path class, budget decision) | One file buffer at a time plus the sorted path list |
| 2 Extract | N | `FileJob` → sorted `Fact`s for that file; per-file arena freed after the file | N × per-worker cap |
| 3 Shard writer | 1 | Fact batches → sorted runs on disk (`zstd` NDJSON) | One batch per worker in flight (bounded channel, capacity 2N) |
| 4 Merge | 1 | Runs → `facts.ndjson.zst` sorted by `FactId` | One record per run |
| 5 Link | 1-N | Per-file **summaries** (exports, wrappers, constants, config keys) → cross-file facts (one-hop wrappers, config candidates) | Summaries only: KB per file |
| 6 Assess | N | Facts + packs → findings, partitioned by file, merged in sorted order | Per partition |
| 7 Report | 1 | Findings + facts → JSON, NDJSON, CBOM, SARIF, CSV, HTML, manifest | Streaming writers |

**Output folder** (outside the target by default; a symlinked output folder is refused):

```text
out/
  facts.ndjson.zst      findings.ndjson      findings.json
  cbom.cdx.json         results.sarif        inventory.csv
  report.html           manifest.json        skipped.ndjson
  stack.json            (stack profile, PLAN §10.4)
  cache/                (content-hash cache for incremental runs)
```

---

## 3. Crates

| Crate | Purpose | Track |
|---|---|---|
| `fx-core` | Ids, `Fact`, `Finding`, `Evidence`, `Derivation`, `Confidence`, `PathClass`, schemas | Shared (two-person review) |
| `fx-intake` | Walking, budgets, path classes, skip ledger, digests | A |
| `fx-winfs` | Windows file IDs: the one audited `unsafe` call (ADR-0011) | A |
| `fx-vocab` | Aho-Corasick prefilter: API names, OIDs, PEM headers, algorithm strings | A |
| `fx-x509` | Certificates (`x509-cert`); keys, CSRs and OpenSSH keys (`x509-key`) | B |
| `fx-config` | Server, SSH, VPN, Kubernetes, Java and Spring configs | B |
| `fx-deps` | Lockfiles and the readiness database | B |
| `fx-lang-js` | JS/TS on `oxc` behind a guard (size, opening brackets, a stack sized by both), tree-sitter as the fallback (ADR-0012) | B |
| `fx-lang-tree` | Other languages on tree-sitter: Java, then Python and Go (ADR-0012) | B |
| `fx-link` | Cross-file summaries and linking | A |
| `fx-packs` | Pack schema, loader, digest | A |
| `fx-assess` | Rules, compliance states, scores, views, routes | A |
| `fx-stack` | Stack profile from facts: languages, package managers, dependencies, runtimes (PLAN §10.4) | A |
| `fx-report` | All output formats | A |
| `fx-cli` | Command line (`clap`) | A |
| `fx-mcp` | Read-only MCP server (`rmcp` **[K]**); the only crate allowed an async runtime | A |
| `fx-bench` | Corpus runner, finding-diff, determinism and scale harness (dev only) | A |
| `fx-oracle` | Runtime capture adapters (v0.2) | B |

**Dependency direction:** `core` ← extractors ← `link` ← `assess` and `stack` ← `report` ← `cli`/`mcp`. Extractors never depend on each other. Only `fx-core` types cross crate boundaries.

---

## 4. Data model

```text
Fact {
  id: FactId,               // SHA-256/128 over kind, NFC path, span digest, payload values, occurrence (ADR-0007)
  kind: FactKind,           // crypto-use | dependency | certificate | protocol-setting (schema 1.1; 1.2 adds fields, A-49); new kinds are additive
  file: RelPath,            // '/' separators, NFC for ids (raw bytes kept for digests)
  span: Span,               // byte offsets in the LF view, line:col, SHA-256 of the covered bytes
  occurrence: u32,          // numbers identical uses in one file by position; never merged (R2)
  payload: ...,             // algorithm, parameters, role, provider (each with how it was resolved)
  context: Tls | Ssh | Jose | Saml | Ipsec | X509Pki | CodeSigning | Hpke | Custom,  // ADR-0006; unknown = unresolved value (ADR-0007)
  confidence: Proven | Inferred | Candidate | Unresolved{reason} | Observed,
  derivation: [Step],       // how this fact was established (X1)
  path_class: Prod | Test | Vendor | Generated | Example | Docs,
}

Finding {
  id: FindingId,            // SHA-256/128 over rule id and sorted fact ids: stable unless the rule changes
  rule: RuleId, requirement: [ClauseRef], facts: [FactId],
  compliance: NonCompliant | Interim | Compliant | NotApplicable,
  route: S | P | H | N | Unknown{reason},
  severity_by_profile: {...},  score_permille: u32,  // integers only (D7)
  waived: Option<Waiver>,      // v0.2
  compensated: Option<ControlRef>,   // v0.2, ADR-0006: stays visible, lower priority
  prerequisites: [PrereqId],         // v0.2, ADR-0006: actionable now versus blocked
  obstacle: Option<Obstacle>,        // hard cases: size-limit, hardware, no-standard...
}
```

Every record carries `schema_version`. The JSON Schema bundle is `crates/fx-core/schemas/ferrolith.schema.json`; `fx schema` prints it, and agents never guess fields. Ids, spans and the versioning policy: [ADR-0007](adr/0007-ids-spans-and-schemas.md).

---

## 5. Concurrency: multi-threaded, deterministic

**Decision (ADR-0002): multi-threaded at file granularity, with a deterministic merge. No async runtime in the engine.**

| Option | Why not, or why |
|---|---|
| Single-threaded | Simplest, but 10k files in under 60 s and org-scale scans need all cores |
| Async (tokio) in the engine | The work is CPU-bound parsing; async adds complexity and scheduling nondeterminism for no gain |
| Fine-grained parallelism inside a file | Hard to keep deterministic; files are already plenty of parallel work |
| **File-level data parallelism (rayon) + k-way merge** | **Chosen.** Each file is a pure function of its bytes; order is restored by sorting on stable keys |

**Rules:**
- **`--threads 1` must produce byte-identical output to `--threads N`.** It is a required CI check.
- Workers share no mutable state. Results flow through bounded channels to one writer.
- Default thread count: `min(physical cores, memory budget / per-worker cap)`.
- The MCP server (`fx-mcp`) may use an async runtime for I/O; it only reads stored facts.

---

## 6. Memory

**Decision (ADR-0002): memory grows with the number of workers and the largest allowed file, never with repository size.**

| Mechanism | Detail |
|---|---|
| Memory budget | `--memory-budget` (default 2 GiB). It sets the worker count, never the results (D9) |
| Per-worker cap | Largest file allowed per type × parser expansion. Source files default to 4 MiB, configs to 1 MiB, certificates to 256 KiB **[E: tune in week 2]**. Larger files are skipped with reason `too-large` (deterministic), or scanned by the prefilter only, and listed in `skipped.ndjson` |
| Arenas | Per-file arena (the `oxc` allocator, `Allocator::reset` after each file; ADR-0012) |
| Facts on disk | Facts stream to sorted shard runs; nothing holds all facts in memory |
| Summaries for cross-file work | Linking reads small per-file summaries, not full facts. At 1M files the summary index may reach hundreds of MB; it spills to sorted disk runs above a threshold (v0.3) |
| No memory-mapping of target files | Files can change during a scan (a TOCTOU risk and, on Unix, SIGBUS). Read into owned buffers; digest what was read |
| Allocator | System allocator by default; `mimalloc` optional for speed **[K]**. It never affects output |
| Measured | Peak RSS from the OS, on the release binary, in the scale gate. The harness never loads outputs into its own process (lesson M9) |

**Agent and team memory** (the other kind of memory): `STATUS.md` holds the hand-off, `docs/adr/` the decisions, `docs/QUESTIONS.md` the open questions, and `AGENTS.md` routes each task to the few docs it needs. That way an agent's context holds the right 5% of the docs, not all of them.

---

## 7. Determinism (D1-D15)

ADR-0003 has the full table. In brief:

| Id | Trap | Rule |
|---|---|---|
| D1 | Hash-map iteration order | `BTreeMap` or sorted vectors in outputs; `HashMap`/`HashSet` banned there by Clippy |
| D2 | Thread completion order | Shards and a k-way merge on stable keys |
| D3 | Directory listing order | Paths sorted by bytes first; property test on shuffled input |
| D4 | Wall-clock skips | Budgets in bytes, depth and nodes only; time limits fail the run loudly |
| D5 | CRLF and LF checkouts | Ids and line:col from the LF view; digests over raw bytes |
| D6 | Paths, hosts, times in facts | Relative `/` paths; no environment data in facts; the environment block is excluded from digests |
| D7 | Floating point | Integer per-mille scores |
| D8 | Locale and time zone | Byte-order sorting; no locale APIs |
| D9 | Adaptive behaviour | Resources change speed, never results |
| D10 | Toolchain drift | Pinned toolchain, `--locked`, reproducible builds |
| D11 | Silent pack changes | Pack digest in the report digest |
| D12 | AI text | Never in facts, findings or digests |
| D13 | Case-only path differences (Windows, macOS) | Reported as `case-collision`, never merged |
| D14 | Unicode file names (macOS NFD) | NFC for ids; raw bytes for digests |
| D15 | Symlinks differ across checkouts | Listed, never followed |

---

## 8. Security model (ADR-0004)

- **Threat:** the target repository is hostile. It may hold path tricks, parser bombs, symlink loops, huge files, configs that try to make tools run commands, and prompt-injection text aimed at agents.
- **No execution:** no subprocess, no git binary, no build tools, no network code in the engine. A CI check searches for process-spawning and network APIs outside an allow-list.
- **Confinement:** Linux Landlock (read-only target, write-only output) and seccomp (no network sockets, no `exec`) in v0.1 **[K]**. Windows and macOS confinement later.
- **Parsers:** fuzzed nightly, with bounded recursion, input size and node counts.
- **Secrets:** private keys and secrets are reported by location and fingerprint only.
- **Agents:** MCP tools are read-only in v0.1. Repository text is returned marked as untrusted data, and no tool executes or writes.
- **Supply chain:** `cargo-deny`, `cargo-audit`, `cargo-vet` (v0.2), pinned actions, reproducible and attested releases.

---

## 9. Requirement packs (ADR-0005)

TOML records (Q-E7), each an fx-core `PackRecord`, the same contract the JSON Schema describes. Each record holds:
- id;
- source document, version and section;
- a paraphrased summary (never copied text);
- applies-to matcher;
- dates;
- tests (rule ids);
- profiles;
- reviewer;
- pack version.

v0.1 compiles packs into the binary and prints their digest. v0.2 adds signed external packs, so an incident update needs no new binary.

---

## 10. Performance

- **Prefilter first.** Aho-Corasick over vocabulary skips most files cheaply, but only for language extractors. Certificates, configs and lockfiles are recognized by path and type.
- **Content-hash cache:** `(file digest, extractor version, pack digest) → facts`. Incremental runs re-extract only changed files.
- **Budgets are judged on CI runners only.** Local machines are noisy; use same-session A/B comparisons there.
