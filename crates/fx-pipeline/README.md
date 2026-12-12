# fx-pipeline

Pipeline stages 2 to 4 (ARCHITECTURE §2, ADR-0002): every file of an intake plan goes to every extractor that accepts it, on N threads, and the facts come out as one file sorted by id. The same bytes for any thread count. Track A.

```rust
let plan = fx_intake::plan(root, &fx_intake::Config::default())?;
let options = fx_pipeline::Options::new(threads, limits); // threads: NonZeroUsize
let summary = fx_pipeline::run(&plan, fx_deps::EXTRACTORS, &options, out_dir)?;
// out_dir/facts.ndjson and out_dir/skipped.ndjson, both sorted.
```

```text
Plan ──► N workers ──► bounded channel ──► writer ──► sorted runs ──► k-way merge ──► facts.ndjson
         (rayon)       (2N batches)        (1 thread)  (on disk)                        skipped.ndjson
```

| Stage | Threads | What it does | Memory |
|---|---|---|---|
| Workers | N (rayon) | Take 16 planned files at a time; read each (`Plan::read`), run every accepting extractor, serialize the facts; send a batch sorted by id when it reaches `batch_bytes` (1 MiB) and at the end of the chunk | One file and one batch each |
| Channel | | `sync_channel(2N)`: a full channel makes workers wait | 2N batches |
| Writer | 1 | Keeps batches until they hold `run_bytes` (64 MiB), then merges them into one sorted run on disk | `run_bytes` |
| Merge | 1 | Merges the runs into `facts.ndjson`, at most `fan_in` (64) at a time, in passes if there are more | One record per run |

## Why the output is the same for any thread count

- Each file's facts are a pure function of its bytes, path and the limits (the extractor contract).
- Fact ids are unique, and both output files are written sorted: facts by id, ledger records by their fields. The order the workers finish in never reaches the output.
- Two facts with one id and the same JSON (two extractors saying the same thing) are written once. With different JSON, the run fails with `Collision`: never a silent choice of one.
- Thread count, batch size, run size and fan-in change speed and memory only (D9).

The thread count is a `NonZeroUsize`: rayon reads `RAYON_NUM_THREADS` from the environment when given 0 ([`ThreadPoolBuilder::num_threads`](https://docs.rs/rayon/1.12.0/rayon/struct.ThreadPoolBuilder.html#method.num_threads)), and the environment must not reach a run (D6).

**No deadlock.** Workers wait only on the channel. The writer drains it on its own thread, outside the pool, and never waits on a worker, so the pool cannot run out of threads waiting on itself ([a write-up of that failure](https://dev.to/dimfeld/avoiding-deadlock-from-rayon-thread-pool-exhaustion-59l4)).

## The ledger

`skipped.ndjson` holds the plan's own records, files that could not be read, and one `partial` record for each extractor that stopped on a file, naming the extractor. A `case-collision` notice is dropped if the same path is skipped during `Plan::read`. Serializer I/O errors fail as `PipelineError::Output`, not `Contract`, and `.run` record lengths are capped at 16 MiB before allocation. Like intake's records, it names the file as it is named on disk, through `fx_intake::ledger_path` (a name over 4,096 characters is cut and marked); facts use the NFC path (D14).

| The extractor returned | Reason | Its facts |
|---|---|---|
| `LimitExceeded` | `limit-exceeded` | Kept: what it found before the budget ran out |
| `Malformed` | `malformed` | Kept |
| `Contract`, or drafts the sink refuses | `contract-violation` | Kept if the sink accepted them, none if it refused them |
| A panic, in `accepts` or `extract` | `contract-violation` | None from that extractor on that file; every other file and extractor is unaffected |

A panic is an extractor bug, but hostile input is the default (R12), so it is confined to the file it happened on rather than ending the scan. The panic message still goes to standard error. This needs unwinding panics: a build with `panic = "abort"` would end the scan instead.

## The output folder

`run` writes into an existing folder outside the target:

- It never overwrites. If `facts.ndjson`, `skipped.ndjson` or `runs.tmp` is already there, it stops before scanning and touches nothing.
- `runs.tmp` holds the sorted runs and is removed at the end, whether the run succeeds or fails.
- A failed run removes the two files it created, so no half-written output is ever left behind.
- Refusing a symlinked output folder is the CLI's job (A-11).

## Tests

| Test | Shows |
|---|---|
| `same_bytes_for_any_thread_count_and_buffer_size` | 1, 2, 3, 4, 8 and 16 threads with batch and run sizes from 1 byte up, and fan-ins from 0 (read as 2), give the reference bytes. The tree holds the lockfile probes four times, 2,000 more facts, every stop kind, a file over the intake cap and a broken lockfile |
| `any_options_give_the_sequential_bytes` | The same for 24 random option sets (proptest) |
| `facts_are_sorted_and_valid_and_the_ledger_is_sorted` | Ids strictly increase; every fact passes `Fact::check`; the ledger is sorted with no duplicates |
| `a_stopped_extractor_keeps_its_facts_and_is_listed` | Facts before a stop are kept and none after; a refused sink keeps nothing; one record per stop with the right reason |
| `equal_facts_from_two_extractors_are_kept_once_different_ones_fail` | Duplicates are kept once; a collision fails the run and leaves the folder empty |
| `only_the_two_outputs_remain_and_nothing_is_overwritten` | The runs folder is gone; each output name, if taken, stops the run and is left as it was |
| `an_empty_tree_gives_empty_outputs` | Empty files, zero counts |
| unit: `merge` | Runs read back what was written; a run cut anywhere inside its last record is an error, not a shorter run; merge order and ties |

The reference ([tests/common](tests/common/mod.rs)) is one thread, no batches and no disk: every fact in memory, then sorted.

**Mutation proof: 22 of 22 mutants fail the suite** (`ferrolith-workbench/tools/mutate-pipeline.mjs`), one per rule: unsorted batches, a lost last batch, run or merge pass, dropped ledger records or read counts, a ledger path in NFC instead of the name on disk, uncompared equal ids, collisions let through, a truncated run read as a short one, an unsorted ledger, overwritten outputs, a runs folder left behind, outputs kept after a failure, and cleanup removing a file the run did not create. The truncated-run mutant survived at first: the test cut the run only inside an id or the JSON, never inside the length field. The test now cuts at every byte of the last record.

## Measurements (2026-12-04)

Release build, on the owner's laptop (16 logical cores, 16 GB; it runs hot, so only same-session comparisons count). `fx_deps::EXTRACTORS` over the public corpus pinned in [corpus/manifest.toml](../../corpus/manifest.toml), with intake's default 4 MiB file cap. These are local measurements, not CI's: they move to `docs/numbers.json` with QUEUE A-27 (R6). Reproduce:

```bash
FX_PIPELINE_ROOT=<tree> FX_PIPELINE_OUT=<empty folder outside it> FX_PIPELINE_THREADS=1,16 FX_PIPELINE_ORACLE=1 \
  cargo test -p fx-pipeline --release --test measure -- --ignored --nocapture
```

**Same bytes.** Every run on a tree gives the same `facts.ndjson` and `skipped.ndjson`, equal to the sequential reference's. These digests were measured at schema 1.0. Every record carries `schema_version`, so under 1.1 both files' digests differ; the counts do not, because no extractor emits the new kinds yet:

| Tree | Files read | Facts | Ledger records | `facts.ndjson` SHA-256 | `skipped.ndjson` SHA-256 | Runs that agreed |
|---|---|---|---|---|---|---|
| deno `61c773e7` | 14,962 | 1,064 | 3 | `ebe5753f…eb5546` | `1b7f1259…cd367e` | 1, 2, 4, 8, 16 threads and the reference |
| kubernetes `f0132307` | 32,098 | 1,940 | 4 | `f0addfb2…0c715c` | `6970c8b7…d8bcc5` | 7 runs from 1 to 16 threads and the reference |
| All 26 corpus repositories | 252,359 | 17,008 | 58 | `a16e6852…d291c4` | `02d4c840…2af5e6` | 16, 1 and 16 threads and the reference |

The ledger records are correct results: each checkout's `.git` folder (vcs-metadata), 31 files over the 4 MiB cap (among them kubernetes' three `swagger.json`, and deno's bundled TypeScript compiler and an npm registry fixture) and one malformed lockfile, poetry's `tests/fixtures/invalid_lock/poetry.lock`, which is broken on purpose. The 17,008 facts are 7,167 Go, 4,512 Cargo, 3,270 npm, 2,059 PyPI and 2 inferred dependencies.

**Speed** on kubernetes (warm file cache, same session):

| Threads | 1 | 2 | 4 | 8 | 16 |
|---|---|---|---|---|---|
| Time | 3.19 s | 2.10 s | 1.23 s | 0.76 s | 0.78 s, 0.74 s |

The speed-up flattens at 8 threads, at about 4.3x. The sequential reference took 3.26 s. The work is opening, reading and hashing 32,098 mostly small files, which the operating system bounds, not the extractors.

**The first read is the cost.** The first, cold pass over kubernetes took 583 s on 1 thread, and over deno 225 s: Windows reads each file for the first time at about 15 to 18 ms. On the whole corpus, times moved with what the file cache still held (309 s on 16 threads cold, 2,821 s on 1 thread, then 170 s on 16), so they measure the disk, not the engine. A warm run of the whole corpus on 16 threads took 13.0 s, after a 4.2 s plan.

**Views** (the 2026-12-04 audit). On kubernetes, three alternating rounds against a throwaway build that skipped the LF view and line index for every file: 2.45, 2.39 and 2.43 s against 2.10, 2.10 and 2.08 s on 1 thread (about 14%), and 0.75, 0.76 and 0.84 s against 0.86, 0.78 and 0.80 s on 16 threads (no measurable difference). The 14% is an upper bound, because that build also skipped the lockfiles' extraction. Building views lazily is a shared-contract change, so it is QUEUE A-24, not part of this crate.

**Memory.** Peak working set, measured by the OS, on all 26 repositories (252,359 files read, 17,008 facts, a 19 MB `facts.ndjson`), 16 threads, no reference run in the process: **104 MiB**. The part that grows with the number of files is intake's sorted path list, which ADR-0002 accepts, plus the skip ledger. The pipeline's own buffers are capped by `run_bytes` (64 MiB), the channel and one file per worker.

## Not in this crate yet

- zstd compression of runs and facts (ADR-0002 §5): QUEUE A-23. `facts.ndjson` is plain NDJSON.
- The prefilter: no language extractor exists yet, so nothing is routed through it (R9). QUEUE A-25, with B-07.
- `--memory-budget` choosing the thread count: the CLI (A-11). The pipeline takes a thread count.
