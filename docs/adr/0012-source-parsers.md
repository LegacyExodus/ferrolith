# ADR-0012: Source parsers: oxc for JS/TS behind a guard, tree-sitter for the rest

- **Status:** Proposed. The owner chose this option on 2026-12-13 (Q-E1); accepted when Track B reviews the PR.
- **Context:**
  - **Source code needs a parser.** Text search cannot tell code from comments and strings, nor follow `const { createCipheriv: c } = require("node:crypto")` (the LegacyExodus AUD-01 lesson). A language adds facts, never rules (PLAN §6).
  - **Q-E1 asked** whether `oxc` gives stable spans and a per-file arena we can free. A spike measured `oxc` 0.162.0, `tree-sitter` 0.27.2 and `ruff_python_parser` 0.0.24 on the 26-repository corpus. It ran on 2026-12-13, on Windows, in one session, single-threaded, with files preloaded. Results: workbench `notes/parser-spike-2026-12-13.md`; code: `spikes/parsers/`.
  - **The prefilter decides the load.** `fx-vocab` passes 16,285 of 139,652 source files (11.7%; 28.1% of the bytes).
  - **Speed on prefilter hits (MB/s, median of 5):**

    | Language | oxc | tree-sitter | ruff |
    |---|---|---|---|
    | JS/TS | 252 to 255 parse; 100 to 105 with `oxc_semantic` and a node walk | 7.8 with a walk | |
    | Python | | 7.0 to 7.4 | 74 to 78 |
    | Java | | 9.0 | |
    | Go | | 6.8 | |

  - **Spans are byte offsets in both parsers,** and the same bytes on every repeat.
    - oxc's only mismatches were Unicode-escaped identifiers, where it decodes the name (correctly).
    - tree-sitter JS/TS's were zero-length error-recovery nodes. tree-sitter Go had 1 or 2 per run, not inspected.
  - **oxc rejects invalid code and returns no tree.** Of its 5,223 such files, tree-sitter also reports errors in 5,152 (V8 and test262 negative tests). 71 failed in oxc alone; the one prefilter hit among them is JSON data saved as `.js`. A top-level `return` (legal in CommonJS) is reported but still parsed.
  - **oxc and ruff overflow the stack on deep nesting.** That aborts the process, and Rust cannot catch it.
    - **oxc (2 MiB stack):** about 1,000 nested functions (1,000 to 3,000 across runs) or 3,000 brackets.
    - **ruff:** 3,000 brackets.
    - **tree-sitter** never failed up to 1,000,000 levels, in linear time.
  - **oxc's stack use per source byte is constant for a shape.** It was measured over 31 shapes, as the largest input that parses on an 8 MiB stack, with `oxc_semantic` and a walk.
    - **Release builds,** bytes of stack per byte of source: TypeScript open generics `A<A<…` 658, labels `a:a:…` 528, generics 439, brackets 434. Every other shape is under 340.
    - **Debug builds:** up to 2,518 (parentheses), about 4 times more.
    - **Many shapes nest with no bracket at all:** labels, an open `<`, and `if`, `for`, `while` and `with` chains. So bracket depth does not bound recursion (found in the #94 review).
    - **On a stack of 1,536 bytes per source byte, every shape passed at 256 KiB** (384 MiB stack; peak 194 MB, open generics).
  - **Time:**
    - **Nested parentheses are quadratic in oxc:** 0.3 s at 32 KiB, 19.3 s at 256 KiB, 2 ms at depth 1,000.
    - **`oxc_semantic` is quadratic on nested `with`:** 1.6 s at 256 KiB.
    - Every other shape took under 0.25 s at 256 KiB.
  - **Real code is shallow.** Byte-scan bracket depth on JS/TS hits: p99.9 194, max 563. Only 2 of 68,236 JS/TS files exceed 1,000: a V8 stress test and Node's `test-util-inspect-regexp.js`.
  - **Size:** 43 of 4,776 JS/TS prefilter hits are over 256 KiB (38 of 109 MB), most of them dist builds, `.d.ts` files or tests.
  - **Dependencies:**
    - `oxc_parser` with `oxc_semantic`: 83 crate versions (82 names), 67 new to the build.
    - `tree-sitter` with four grammars: 25, including `cc` to compile its C.
    - `ruff_python_parser` fails `deny.toml`: `ruff_unicode_names2` is under Unicode-DFS-2016.

## Decision

1. **JS/TS: `oxc_parser` with `oxc_semantic`, behind a guard.**
   - oxc parses a file only if all three hold:
     - **Size:** it is at most 256 KiB.
     - **Openers:** it holds at most 8,000 bytes `(`, `[` or `{`, counted everywhere, comments and strings included. Nesting can never exceed that count, so no input can hide it (a depth scan was fooled by closers in a comment: the #96 review). This bounds the quadratic parenthesis case: 8,000 nested parentheses take about 0.2 s. Of 68,169 corpus JS/TS files up to 256 KiB, 4 hold more; of the 2,620 that name a crypto API, the most is 6,317.
     - **Stack:** the parse runs on a thread whose stack is at least *B* + *K* per source byte + *P* per opener.
       - *B*, a floor for what does not grow with the file: 4 MiB in release builds, 16 MiB in debug builds (the #94 review: *K* × size alone leaves a small file too little).
       - *K*, for nesting without brackets (labels, open generics, unary chains): 1,536 in release, 6,144 in debug; 2.3 times the worst measured in release (661, open generics).
       - *P*, for bracketed nesting: 3,072 in release, 40 KiB in debug; 2.1 times the worst measured per level in release (1,459, open TypeScript tuples, which the #94 review found in oxc's source).
       - The stack, not a token count, bounds recursion, so a shape nobody thought of is covered as long as its cost is under these.
   - **The bound is checked, not assumed.**
     - B-07's hostile test runs every shape at the largest input the guard admits (256 KiB, or 8,000 openers for a bracketed shape) on **half** the stack the extractor asks for, on all three OSes, in both profiles. A shape that costs more than half of *K* per byte plus *P* per opener overflows there, and the test names it.
     - The shapes are the spike's, one per recursive production of `oxc_parser` at the pinned version read from its source, and each bypass a review finds.
     - The fuzz target looks for more (Consequences).
   - **The stack is a reservation.** Only the pages a parse touches are committed. Its worst case, the whole reservation, is charged against `--memory-budget` before the parse (ARCHITECTURE §6).
   - `oxc_semantic` resolves scopes, bindings and aliases.
   - `.js` and `.cjs` files parse with `ParseOptions::allow_return_outside_function`.
2. **Fallback, never silent loss.** A file outside the guard, or one oxc returns no tree for, goes to `tree-sitter-javascript` or `tree-sitter-typescript`.
   - The run lists each such file with its reason.
   - Facts that need scope resolution stay `unresolved` there (ADR-0001), never guessed.
3. **Every other language: one tree-sitter extractor:** Java first, then Python and Go.
   - A language is a grammar crate, a node-kind map and an API map (data).
   - Error recovery keeps a syntax error local. Zero-length (missing) nodes are skipped.
4. **No wall-clock parse budget.** A timeout would make results depend on machine speed (ADR-0003). The size caps, the guard and the memory charge bound the cost instead. The worst measured time inside the guard is 1.6 s per file (nested `with`).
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
  - Shapes: the spike's 31 (`hostile_src`: expressions, statements, labels, JSX and TypeScript types), each at 256 KiB, plus one per recursive production of `oxc_parser`.
- **Grammar lag is real.** tree-sitter-go 0.25.0 rejects Go 1.26's `new(value)`: 106 of 5,202 Go hits have an error node.
  - A per-grammar parse-failure rate on the corpus is gated, so a new failure shows up.
  - tree-sitter-java 0.23.5 rejects a type annotation on an array (`byte @Nullable []`): 2 of 273 files parsed (B-07b).
  - tree-sitter-python 0.25.0 rejects a type parameter with a default (`class A[T = B]`, Python 3.13): 1 file of 22,591 (B-07c).
  - Go's `new(value)` is read since B-07d: a file it breaks is parsed again with the call renamed, and no valid Go file it opens in the corpus (31,140 files) fails.
- **Memory:**
  - On the corpus, parsers stayed under 70 MB above the loaded files.
  - **tree-sitter's hostile peak is up to 461 bytes per source byte** (Python brackets: 921 MB for a 2 MB file; peaks in decimal megabytes).
  - **JavaScript reached at most 376** over the 31 shapes at 1 MiB (commas: 394 MB for 1,047,933 bytes). TypeScript's grammar was not measured for memory.
  - **Each parse is charged its worst case against `--memory-budget` before it starts:**
    - oxc: its stack reservation, plus its arena;
    - tree-sitter: 512 bytes × size.
  - **Large files run alone.** At the 4 MiB source cap, the tree-sitter charge (2 GiB) is the whole default budget, so such a file runs alone. Results never change (D9). A file whose charge is over the budget is listed `too-large`.
  - 13 prefilter hits in the corpus are over 1 MiB, all generated code, dist builds or tests.
- **Not verified:**
  - spans, builds and stack cost per byte on Linux and macOS (B-07 measures them in CI);
  - that no production of `oxc_parser` costs more than half the reservation beyond the shapes B-07 measures; the fuzz target looks for more;
  - stack reservations of up to 411 MiB per parse at full parallelism, and the memory charge under `--memory-budget` (designed, not run);
  - `ParseOptions::allow_return_outside_function`: the spike used the defaults;
  - language features newer than the corpus;
  - parallel throughput;
  - fuzzing beyond the hand-made shapes;
  - recall of crypto calls (no extractor yet).
