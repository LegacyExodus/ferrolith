# fx-cli

The `fx` command (QUEUE A-11, PLAN §10.1). Track A. `fx scan` runs the same chain as the corpus assessment (A-32): intake, the pipeline with every shipped extractor (dependencies, configuration, certificates), `fx-assess` with the built-in packs, then the reports.

| Command | What it does |
|---|---|
| `fx scan <dir> --out <dir> --as-of <date>` | Scans a tree; writes facts, skip ledger, findings, inventory, a CBOM, a SARIF log and a manifest. `--fail-on non-compliant` turns findings into an exit code; `--threads N`; `--quiet` |
| `fx verify <out> [--expect <digest>]` | Checks a scan's output folder: every output against the manifest, the report digest against the manifest's contents, and, with `--expect`, against the digest recorded when the scan ran |
| `fx explain <rule or clause>` | The pack records a rule tests, or one clause, as JSON: the pack's own text, nothing written by hand or by a model |
| `fx rules` | Every rule the packs name, whether this build runs it (or the queue item it waits on), and the clauses it tests |
| `fx packs` | The built-in packs: version, records, review state, SHA-256 |
| `fx schema` | The JSON Schema bundle every output record follows |

Every command takes `--color auto|always|never` and `--format human|json`. With `--format json`, stdout holds one JSON document (a scan's summary, the verification, the rules or the packs, or `{"error": {"kind", "message", "help"}}` when a command fails) for agents and CI; it carries no wall time, so the same scan gives the same text.

## What a person sees

The conventions are Cargo's, so they are familiar to anyone who builds Rust:

- **stderr** holds progress and status: a live `Scanning 12,345 of 57,254 files` line while a scan runs (only on a terminal, redrawn in place and then cleared), then right-aligned verbs such as `Scanned`, `Read`, `Listed`, `Assessed`, `Passed` and `error:`. `Listed` counts the skip ledger by outcome: files not read, files read in part (an extractor stopped; its facts before the stop are kept) and notices. An extractor that broke its contract is an engine bug and gets its own `warning:` line;
- **stdout** holds the result, so `fx scan … > summary.txt` keeps the result alone: the findings by verdict, a table of rules, the non-compliant findings in production code grouped by file and line, the unresolved uses, the report digest and the output folder;
- **colour** comes from the terminal's own 16 colours, so it follows the user's theme, and it marks meaning only: red is non-compliant or an error, yellow interim or unreviewed, green compliant or done; zeros are dimmed. `anstream` strips it for pipes, `NO_COLOR` and `--color never`, and no output file ever holds it.

```text
     Scanned corpus/github-h5bp-server-configs-nginx
        Read 53 files in 0.06s
      Listed in skipped.ndjson: 1 file not read
    Assessed 9 facts against nist-ir-8547 0.1.0 (unreviewed), nist-sp-800-131a 0.1.0 (unreviewed), nsa-pp-26-4956 0.2.0 (unreviewed), as of 2026-12-11

Findings  10 non-compliant, 5 interim, 0 compliant

  Rule                   Non-compliant  Interim  Compliant
  alg-transition                     0        5          0
  cnsa-alg-not-approved              3        0          0
  tls-pq-off                         2        0          0
  tls-version-below-1.3              2        0          0
  weak-groups-offered                3        0          0

Non-compliant in production code  10 findings at 4 places
  h5bp/tls/policy_balanced.conf:20  cnsa-alg-not-approved, tls-pq-off, weak-groups-offered
  h5bp/tls/policy_strict.conf:47    cnsa-alg-not-approved, tls-pq-off, weak-groups-offered
  h5bp/tls/policy_balanced.conf:16  tls-version-below-1.3
  h5bp/tls/policy_strict.conf:43    tls-version-below-1.3

Report      7e01b7537c5f2bb63688e49dc392e4744cf2848d076b918cdadcdf7a70c332eb
Output      ../out/h5bp
error: policy failed: 10 non-compliant findings in production code
```

## `fx scan`

Writes eight files into `--out`:

| File | What it holds |
|---|---|
| `facts.ndjson`, `skipped.ndjson` | The pipeline's facts and skip ledger ([fx-pipeline](../fx-pipeline/README.md)) |
| `findings.ndjson`, `findings.json`, `inventory.csv` | The reports ([fx-report](../fx-report/README.md)); `findings.json` is the one document for other tools ([ADR-0010](../../docs/adr/0010-findings-document.md)) |
| `cbom.cdx.json`, `results.sarif` | The CycloneDX 1.7 CBOM and the SARIF 2.1.0 log ([fx-report](../fx-report/README.md#cbom-and-sarif-a-09)) |
| `manifest.json` | What decided the outputs, and the report digest; written last, so a folder without it holds an incomplete scan |

**The manifest.** Its `digested` object holds the engine version, `as_of`, each pack's id, version, digest and review state (D11), each extractor's id and version (a test pins each version to the digest of everything the extractor gives over `probes/`, so a change to its facts fails until the version grows; A-64), the budgets, the **inputs digest**, the counts, and each output's size and SHA-256. `manifest_version` is 3 since the CBOM and SARIF (2 since `findings.json`); `verify` refuses another version. The **report digest** is the SHA-256 of `digested` written as compact JSON with sorted keys; a test recomputes it. The `environment` object (thread count, operating system) sits outside the digest, since resources change speed only (D9).

**The inputs digest** is the SHA-256 of the sorted list of files read, one line each in `sha256sum` form (`<hex>  <path>\n`, relative `/` paths), where `<hex>` is the SHA-256 of the view extractors read (the LF-normalized text view for text files, raw bytes for binary files, ADR-0003 D5). So LF and CRLF checkouts give one report digest, while any semantic change to a file read changes it even if it gives no fact.

**Exit codes:** 0 done; 1 an error, usage errors included (clap's own 2 is remapped); 2 the policy failed, which needs `--fail-on non-compliant` and at least one non-compliant finding in a production path (R5: test, vendor, example and docs code are reported, never gating).

## Safety rules

Each is checked by a test or a lint:

- the scanned tree is only read; nothing in it is run (R11: clippy refuses `std::process::Command` outside one test that runs `fx` itself);
- the folder to scan must exist and be a folder, checked before the output folder is created;
- the output folder must lie outside the scanned tree and must not be a symbolic link, with or without a trailing separator, checked before anything is created. Containment is compared by file identity on Unix, so a case-insensitive mount cannot hide it. A link above the output folder is followed, and where it leads is checked;
- no output is ever overwritten: every file is created with `create_new`, and a folder holding any earlier output, even a stray `manifest.json`, is refused before any work starts;
- `--as-of` is required and never read from the clock (D6);
- text from outside the binary (file names from the scanned tree, paths, error messages) reaches the terminal with control characters, bidirectional controls and line separators escaped as `\u{..}`, so a hostile file name cannot send escape sequences or reorder what is shown;
- `verify` opens only `manifest.json` (at most 16 MiB, checked before decoding) and the four known outputs, whatever a tampered manifest lists. Each must be a regular file, opened without following a link, so a planted link or FIFO is refused, never read;
- `verify` accepts only a manifest in the form `scan` writes, with the keys it writes: a repeated key, which readers resolve differently, is refused;
- `--threads` is digits only, 1 to 1,024, and output files are hashed in a stream, so memory stays bounded.

**What `verify` proves.** Without `--expect`, that the folder is consistent: each output matches the manifest, and the manifest's report digest matches its contents. Someone who rewrites an output and the manifest together passes that check, so record the report digest where the folder cannot change it (a CI log, a ticket) and pass it as `--expect`; then any change is found ([cli.rs](tests/cli.rs), `verify_finds_every_kind_of_change`).

## Measurements, 2026-12-12

One machine (16 threads, 16 GB, Windows 11), one session, release build at `main` (`3dc0534`). Not CI numbers.

| Repository | Files read | `fx scan`, 16 threads |
|---|---|---|
| nodejs/node | 57,248 (17 listed as not read, 6 of them UTF-16) | 5.43 and 5.44 s warm, 118 s cold; 5,321 facts; 267 non-compliant findings, 61 of them in production paths at 24 places; report digest `35989ad3…` on all three runs |

- **Slower than before A-57:** in one session at 57,254 files (before A-54), the build before #75 read Node.js in 2.6 to 2.7 s, the build after it in 5.1 to 5.8 s. A-57 opens every planned file on Windows to read its file index; A-62 makes that cheaper.
- **Cold:** a first run, with the files not in the cache, took 118 s here and 137 s earlier the same day: on this machine the first read, not the engine, dominates.
- **What the findings show:** all 61 production findings are in Node's built-in copy of the Mozilla root store (`src/node_root_certs.h`): 40 on RSA, 15 on ECDSA P-256 and 6 on SHA-1, none of them a CNSA 2.0 algorithm. The OpenSSL copy under `deps/` is vendored code to intake ([fx-intake README](../fx-intake/README.md)), so its 41 findings count as vendored; 165 are in tests.

## Not done yet

- `findings.json` (A-08b), CycloneDX CBOM and SARIF (A-09): `fx scan` writes them when they land. The HTML report is part of the paid edition, not this repository.
- A list of the files read beside the inputs digest, so `verify --tree` can check the inputs too.
- The digest across the CI matrix (Linux, macOS, Windows; LF and CRLF checkouts) is the A-11 gate; today the tests check it across thread counts, runs and input changes on each OS's CI runner.
