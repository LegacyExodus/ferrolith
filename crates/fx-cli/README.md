# fx-cli

The `fx` command (QUEUE A-11, PLAN §10.1). Track A. It runs the same chain as the corpus assessment (A-32): intake, the pipeline with every shipped extractor, `fx-assess` with the built-in packs, then the reports.

```text
fx scan <dir> --out <dir> --as-of <YYYY-MM-DD> [--threads N] [--fail-on non-compliant|none] [--quiet]
fx explain <rule-id | clause-id>
fx packs
fx schema
```

Every command takes `--color auto|always|never`. Colour is for the terminal only: `anstream` strips it when stdout is a pipe or `NO_COLOR` is set, and no output file ever holds it.

## `fx scan`

Writes five files into `--out`:

| File | What it holds |
|---|---|
| `facts.ndjson`, `skipped.ndjson` | The pipeline's facts and skip ledger ([fx-pipeline](../fx-pipeline/README.md)) |
| `findings.ndjson`, `inventory.csv` | The reports ([fx-report](../fx-report/README.md)) |
| `manifest.json` | What decided the outputs, and the report digest |

**The manifest.** Its `digested` object holds the engine version, `as_of`, each pack's id, version, digest and review state (D11), each extractor's id and version, the budgets, the **inputs digest**, the counts, and each output's size and SHA-256. The **report digest** is the SHA-256 of `digested` written as compact JSON with sorted keys; a test recomputes it. The `environment` object (thread count, operating system) sits outside the digest, since resources change speed only (D9).

**The inputs digest** is the SHA-256 of the sorted list of files read, one line each in `sha256sum` form (`<hex>  <path>\n`, raw bytes, relative `/` paths). So the report digest changes when any file read changes, even one that gives no fact, and an auditor can rebuild the list with `sha256sum` and the skip ledger.

**Safety rules**, each checked by a test or a lint:
- the scanned tree is only read; nothing in it is run (R11: clippy refuses `std::process::Command` outside one test that runs `fx` itself);
- the output folder must lie outside the scanned tree and must not be a symbolic link, checked before anything is created ([cli.rs](tests/cli.rs));
- no output is ever overwritten: every file is created with `create_new`, and a folder holding any earlier output, even a stray `manifest.json`, is refused before any work starts;
- `--as-of` is required and never read from the clock (D6).
- `manifest.json` is written last: a folder without it holds an incomplete scan;
- text from outside the binary (file names from the scanned tree, paths, error messages) reaches the terminal with control characters and bidirectional overrides escaped as `\u{..}`, so a hostile file name cannot send escape sequences or reorder the panel ([ui.rs](src/ui.rs) tests);
- `--threads` is 1 to 1,024, and output files are hashed in a stream, so memory stays bounded.

**Exit codes:** 0 done; 1 an error, usage errors included (clap's own 2 is remapped); 2 the policy failed, which needs `--fail-on non-compliant` and at least one non-compliant finding in a production path (R5: test, vendor, example and docs code are reported, never gating).

**The panel** on stdout: the target, date and packs; files read of planned, skipped, time, facts, findings by verdict as a stacked bar, unresolved uses; one bar per rule; the five highest-scored non-compliant findings in production code; the policy result, the report digest and the output folder. The time is wall time, shown and never stored (D4); the throughput appears only from one second on. `--quiet` prints the report digest alone.

## Measurements, 2026-12-11

One machine (16 threads, 16 GB, Windows 11), one session, release build, the corpus already in the file cache. Not CI numbers.

| Repository | Files read | `fx scan`, 16 threads |
|---|---|---|
| nodejs/node | 57,254 | 1.88 s, 30,309 files a second; report digest `e716725c…` on two runs |

The corpus assessment binary, the same chain, measured the five largest repositories warm at 16 and 5 threads, twice each: Node.js 2.7 s and 3.7 to 3.9 s; Kubernetes 2.0 s and 2.2 to 2.9 s; Grafana 1.4 to 1.6 s and 2.0 s; VS Code 1.5 to 1.6 s and 2.4 to 2.5 s; Ghost 0.5 s and 0.7 s. Cold, with every file read from disk for the first time, the same Node.js run took 113 s: on this machine the first read, not the engine, dominates.

## Not done yet

- `findings.json` (A-08b), CycloneDX CBOM and SARIF (A-09), the HTML report (A-10): `fx scan` writes them when they land.
- Certificates: `fx-x509` joins the extractor list when B-01a merges.
- A list of the files read beside the inputs digest, and a progress line for long scans.
- The digest across the CI matrix (Linux, macOS, Windows; LF and CRLF checkouts) is the A-11 gate; today the tests check it across thread counts, runs and input changes on one OS per CI runner.
