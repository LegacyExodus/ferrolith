---
name: ferrolith-measure
description: Measure Ferrolith speed, memory, recall or precision so the number can be trusted - release build, same-session A/B, denominators, saved evidence, CI as the source of published numbers. Use before claiming anything is faster, more accurate or complete.
---

# Measure honestly

Lessons M2, M5, M9 and L7 (`docs/LESSONS.md`, `docs/HARNESS.md`) exist because LegacyExodus published numbers it could not stand behind.

## Rules

- **Every number has a denominator** and its unchecked share: "2,242 of 44,517 text files", never "5%" alone (R4).
- **Published numbers come from CI** (`docs/numbers.json`, R6). A local measurement can go in a PR body or a crate README only if it is labelled with the machine, the build and "indicative only".
- **Speed claims are same-session A/B** on the same machine:
  - use a release build;
  - alternate old and new at least twice (new, old, new, old);
  - report every run, not the best.

  The owner's PC is shared and runs hot, so a single run proves nothing.
- **Memory** is the OS's peak RSS of the release binary, measured from outside (M9). Never measure inside the test process.
- **Recall needs an independent oracle,** not the code under test.
  - Search what the engine skipped with different patterns, judge the hits by hand, and record both counts and verdicts.
  - A second implementation (for example a Node script) giving the same counts is strong evidence.
- **Save raw outputs.** Locally they go in `C:\Projects\ferrolith-workbench\evidence\<date>-<topic>\`. In the cloud, include them in the audit report.

## Tools that exist today

- **Prefilter pass rate, timing and recall audit**, on any tree:

  ```powershell
  $env:FX_VOCAB_CORPUS = "C:\path\to\tree"; cargo test -p fx-vocab --release --test recall -- --ignored --nocapture
  ```

  It prints:
  - the text files that pass;
  - first-hit terms;
  - the prefilter time;
  - every audit-pattern hit in a skipped file (`audit\t<pattern>\t<path>\t<context>`).

  Judge those hits by hand. The 2026-12-04 baseline is in `crates/fx-vocab/README.md`.
- **For a temporary timing probe** (for example around `job.input()`), patch the measurement test from a script. Run A/B, then restore the file. Never commit the probe.
- **Scale gate and finding-diff** come with A-12 and A-13. Until then there is no end-to-end speed number to publish.

## Corpora

- Public corpus repositories: QUEUE "Corpus candidates", pinned by commit.
- Large real trees: an npm `node_modules` (about 45k text files). On the owner's PC: `C:\Projects\legacyexodus-web\node_modules`.
- Never tune against `ferrolith-heldout` (R8).
