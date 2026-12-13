# ADR-0012: Source parsers: oxc for JS/TS behind a guard, tree-sitter for the rest

- **Status:** Proposed. The owner chose this option on 2026-12-13 (Q-E1); accepted when Track B reviews the PR.
- **Context:**
  - **Source code needs a parser.** Text search cannot tell code from comments and strings, nor follow `const { createCipheriv: c } = require("node:crypto")` (the LegacyExodus AUD-01 lesson). A language adds facts, never rules (PLAN §6).
  - **Q-E1 asked** whether `oxc` gives stable spans and a per-file arena we can free. A spike measured `oxc` 0.162.0, `tree-sitter` 0.27.2 and `ruff_python_parser` 0.0.24 on the 26-repository corpus. It ran on 2026-12-13, on Windows, in one session, single-threaded, with files preloaded. Results: workbench `notes/parser-spike-2026-12-13.md`; code: `spikes/parsers/`.
  - **The prefilter decides the load.** `fx-vocab` passes 16,285 of 139,652 source files (11.7%; 28.1% of the bytes).
  - **Speed on prefilter hits (MB/s, median of 5):**

    | Language | oxc | tree-sitter | ruff |
    |---|---|---|---|
    | JS/TS | 252 parse; 100 to 105 with `oxc_semantic` and a node walk | 7.8 with a walk | |
    | Python | | 7.0 to 7.4 | 74 to 78 |
    | Java | | 9.0 | |
    | Go | | 6.8 | |

  - **Spans are byte offsets in both parsers,** and the same bytes on every repeat.
    - oxc's only mismatches were Unicode-escaped identifiers, where it decodes the name (correctly).
    - tree-sitter's were zero-length error-recovery nodes.
  - **oxc rejects invalid code and returns no tree.** Of its 5,223 such files, tree-sitter also reports errors in 5,152 (V8 and test262 negative tests). 71 failed in oxc alone; the one prefilter hit among them is JSON data saved as `.js`. A top-level `return` (legal in CommonJS) is reported but still parsed.
  - **oxc and ruff overflow the stack on deep nesting.** That aborts the process, and Rust cannot catch it.
    - **oxc (2 MiB stack):** about 1,000 nested functions (1,000 to 3,000 across runs) or 3,000 brackets.
    - **ruff:** 3,000 brackets.
    - **tree-sitter** never failed up to 1,000,000 levels, in linear time.
    - **oxc time bomb:** 100,000 nested parentheses take 16 s.
  - **Real code is shallow.** Byte-scan bracket depth on JS/TS hits: p99.9 194, max 563. Only 2 of 68,236 JS/TS files exceed 1,000, both V8 stress tests.
  - **Dependencies:**
    - `oxc_parser` with `oxc_semantic`: 84 crates, 67 new to the build.
    - `tree-sitter` with four grammars: 25, including `cc` to compile its C.
    - `ruff_python_parser` fails `deny.toml`: `ruff_unicode_names2` is under Unicode-DFS-2016.

## Decision

1. **JS/TS: `oxc_parser` with `oxc_semantic`, behind a guard.**
   - oxc parses a file only if all three hold:
     - it is at most 256 KiB;
     - a byte scan finds bracket depth (`(`, `[`, `{`) of at most 1,000;
     - the parse runs on a worker thread with a 128 MiB stack.
   - In the spike, every tested shape passed inside that envelope (13 shapes, 32 to 256 KiB). At 64 MiB, assignment chains and TypeScript generics still overflowed.
   - `oxc_semantic` resolves scopes, bindings and aliases.
   - `.js` and `.cjs` files parse with `ParseOptions::allow_return_outside_function`.
2. **Fallback, never silent loss.** A file outside the guard, or one oxc returns no tree for, goes to `tree-sitter-javascript` or `tree-sitter-typescript`.
   - The run lists each such file with its reason.
   - Facts that need scope resolution stay `unresolved` there (ADR-0001), never guessed.
3. **Every other language: one tree-sitter extractor,** starting with Python, Java and Go.
   - A language is a grammar crate, a node-kind map and an API map (data).
   - Error recovery keeps a syntax error local. Zero-length (missing) nodes are skipped.
4. **No wall-clock parse budget.** A timeout would make results depend on machine speed (ADR-0003). The 4 MiB source cap, the guard and fuzzing bound the cost instead.
5. **Pinned exact versions.** An update is its own PR, with the span tests, the hostile suite and the corpus finding diff.
6. **Not chosen:**
   - ruff: licence, nesting crash, 0.0.x;
   - SWC and SWC Next: slower, or too young;
   - one engine for everything: about 13 times slower JS/TS and hand-written scope resolution. The owner weighed it and chose this ADR's split.

## Consequences

- **Dependencies:** both are MIT, from crates.io.
  - `oxc-project/oxc`: weekly 0.x releases.
  - `tree-sitter/tree-sitter`: grammars from the `tree-sitter` and `tree-sitter-grammars` orgs.
  - The B-07 PR states what each pulls in (`cargo tree`, `cargo deny`).
- **C enters the build.** tree-sitter's runtime and grammars are C, compiled through `cc`.
  - CI and the release binaries (A-18) need a C compiler on all three OSes.
  - Our crates still forbid `unsafe`; the C lives in dependencies, as in `windows-sys`.
- **The hostile suite becomes a test,** and the parsers join the nightly fuzz targets (HARNESS L8; ARCHITECTURE §8).
  - Shapes: nested functions, brackets, objects, parentheses, binary, unary, arrow, ternary, assignment, `new`, member and call chains, `typeof`, and TypeScript generics.
- **Grammar lag is real.** tree-sitter-go 0.25.0 rejects Go 1.26's `new(value)`: 106 of 5,202 Go hits have an error node.
  - A per-grammar parse-failure rate on the corpus is gated, so a new failure shows up.
- **Memory:**
  - On the corpus, parsers stayed under 70 MB above the loaded files.
  - Hostile nesting reached 520 MB for one 2 MB input (tree-sitter Java, 1,000,000 levels).
  - The per-worker cap (ARCHITECTURE §6) uses a measured parser expansion factor, set in B-07.
- **Not verified:**
  - spans and builds on Linux and macOS;
  - parallel throughput;
  - fuzzing beyond the hand-made shapes;
  - recall of crypto calls (no extractor yet).
