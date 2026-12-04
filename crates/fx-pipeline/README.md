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

`skipped.ndjson` holds the plan's own records, files that could not be read, and one `partial` record for each extractor that stopped on a file, naming the extractor. Like intake's records, it names the file as it is named on disk; facts use the NFC path (D14).

| The extractor returned | Reason | Its facts |
|---|---|---|
| `LimitExceeded` | `limit-exceeded` | Kept: what it found before the budget ran out |
| `Malformed` | `malformed` | Kept |
| `Contract`, or drafts the sink refuses | `contract-violation` | Kept if the sink accepted them, none if it refused them |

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

Release build, on the owner's laptop (16 logical cores, 16 GB; it runs hot, so only same-session comparisons count). `fx_deps::EXTRACTORS` over real trees, with intake's default 4 MiB file cap. These are local measurements, not CI's: they move to `docs/numbers.json` with QUEUE A-27 (R6). Reproduce:

```bash
FX_PIPELINE_ROOT=<tree> FX_PIPELINE_OUT=<empty folder outside it> FX_PIPELINE_THREADS=1,16 FX_PIPELINE_ORACLE=1 \
  cargo test -p fx-pipeline --release --test measure -- --ignored --nocapture
```

**Same bytes.** On the LegacyExodus checkout (35,814 files read, 7,198 facts, 54 ledger records), every run gives `facts.ndjson` with SHA-256 `fe19c7fe…3c4afc` and `skipped.ndjson` with `671ef882…ea683`: 1, 2, 4, 8 and 16 threads, and the sequential reference.

**Speed** (warm file cache, same session; the first, cold run took 274 s, most of it the first read of each file):

| Threads | 1 | 2 | 4 | 8 | 16 |
|---|---|---|---|---|---|
| Time | 7.3 s, 7.3 s | 5.5 s | 3.7 s | 2.2 s | 2.2 s, 2.2 s |

The speed-up flattens at 8 threads, at 3.3x. The work is opening, reading and hashing 35,814 mostly small files, which the operating system bounds, not the extractors. A later warm run of the final code, with less else running, took 3.3 s on 1 thread and 1.0 s on 16: faster in absolute terms, the same ratio.

**Views** (the 2026-12-04 audit). A throwaway build that skipped the LF view and line index for every file ran 5.9 s and 5.4 s against 7.0 s and 5.8 s (1 thread), and 1.8 s and 1.9 s against 2.2 s and 2.0 s (16 threads). That is at most about 12%, and less in fact, because that build also skipped the lockfiles' extraction. Building views lazily is a shared-contract change, so it is QUEUE A-24, not part of this crate.

**At scale.** Same bytes from 16 threads, 1 thread, 16 threads again and the sequential reference on a tree of 177,157 files (a LegacyExodus worktree with its dependencies): 55,892 facts, a 67 MB `facts.ndjson` with SHA-256 `b61fe99c…67a265a9`, 339 ledger records. Warm: 27.6 s on 1 thread, 6.2 s on 16. Those two times overlapped a build on the same machine, so they show the order of magnitude only.

**Memory** (peak working set, measured by the OS, 16 threads, no reference run in the process):

| Tree | Files read | Facts | Sorted runs | Peak |
|---|---|---|---|---|
| LegacyExodus checkout | 35,814 | 7,198 | 1 | 36 MiB |
| All of the owner's projects | 784,020 | 84,223 (103 MB of JSON) | 2 | 258 MiB |

The part that grows with the number of files is intake's sorted path list, which ADR-0002 accepts, plus the skip ledger. The pipeline's own buffers are capped by `run_bytes` (64 MiB), the channel and one file per worker. The 784,020-file run took 14.6 minutes, almost all of it the first, cold read of each file.

## Not in this crate yet

- zstd compression of runs and facts (ADR-0002 §5): QUEUE A-23. `facts.ndjson` is plain NDJSON.
- The prefilter: no language extractor exists yet, so nothing is routed through it (R9). QUEUE A-25, with B-07.
- `--memory-budget` choosing the thread count: the CLI (A-11). The pipeline takes a thread count.
