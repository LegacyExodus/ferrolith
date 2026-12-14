# fx-lang-js

JavaScript and TypeScript source: calls to `node:crypto` and WebCrypto's `SubtleCrypto`, as `crypto-use` facts. QUEUE B-07, beta. Parsers chosen in [ADR-0012](../../docs/adr/0012-source-parsers.md).

## Files

`.js`, `.mjs`, `.cjs`, `.jsx`, `.ts`, `.mts`, `.cts`, `.tsx`, text, holding `crypto`, `subtle` or a distinctive Node function name (no case). A `.js` file is a module only if it uses module syntax; a `.cjs` file may `return` at top level.

## Two paths

| Path | When | Bindings | Confidence |
|---|---|---|---|
| `oxc` 0.162 + `oxc_semantic` | the guard admits the file and oxc returns a tree | resolved | `proven`; `inferred` when matched by name only |
| tree-sitter 0.27 (JS 0.25, TS 0.23) | otherwise | none | `inferred`; the file is listed `parser-fallback` (schema 1.4, outcome `scanned`) |

**The guard** (ADR-0012), all three:
- size at most 256 KiB;
- byte-scan bracket depth at most 1,000 (oxc's nested parentheses cost time quadratic in depth);
- a stack of `BASE_STACK` + `STACK_PER_BYTE` × size. The extractor states it (`Extractor::stack_bytes`); the pipeline runs the file on a thread that size. `extract` starts no thread.

## What resolves (oxc)

- `import` (named, renamed, default, namespace) and `require` of `crypto` or `node:crypto`, with `require` unbound; `import x = require()`; `await import()`.
- Destructuring, nested (`const { webcrypto: { subtle } } = …`).
- `const` aliases, and `let`/`var` never written again, up to 16 links.
- The WebCrypto global: unbound `crypto`, or `globalThis`, `window`, `self`, `global` `.crypto`.
- Argument values: strings, templates without substitutions, decimal integers, `null`/`undefined`, object literals (open when spread or computed), and `const` values (`via = constant`).

Matched by name, `inferred`:
- a distinctive Node name (`createHash`, `createCipheriv`, `generateKeyPairSync`, …) on an unresolved receiver or bare, unless it is a function or class declared in the file;
- a `SubtleCrypto` method on something named `subtle`;
- a Node function on the WebCrypto global.

## Facts

One `crypto-use` per algorithm a call states, at the argument that states it (the call when the function fixes it). Fields: the registry id, the role, `name` as written, and `mode`, `hash`, `key-bits`, `curve`, `padding` when the call states them. `context` is `no-context-signal`. Symbol: the function, or `subtle.<method>`. Provider: `node:crypto` or `webcrypto`.

- An EC key pair gives two `candidate` facts, ECDSA and ECDH.
- RSA key pairs have no role (`ambiguous`): the key may sign or encrypt.
- WebCrypto `length` sizes AES only in key generation (`generateKey`, `deriveKey`'s derived key); in AES-CTR it is the counter.
- Unresolved, never guessed: a parameter or computed value (`dynamic-value`), a name outside the registry (`unsupported-syntax`, with `name`), a key that decides (`sign(null, …)`, a digest-only `createSign`, `diffieHellman`, `encapsulate`).

## Budgets (R12)

`max_bytes` before parsing; `max_nodes` over the AST (oxc) or the walk (tree-sitter). `max_depth` does not apply: the guard bounds recursion. The fallback walks with a cursor and never recurses.

## Evidence

- `probes/js/`: 11 positive and 3 negative probes, every field of every fact stated (`tests/probes.rs`).
- Node.js (57,248 files, 2026-12-14): 4 files to the fallback, 0 contract violations; `fx scan` 5.6 s against 5.2 s for `main`, warm, 16 threads, one run each.
- `tests/hostile.rs`: 56 shapes (the spike's 41 for JS/TS, plus 15 recursive constructs without brackets) at the largest size the guard admits, on half the stack the extractor asks for. `measure` (ignored) re-runs each in a child process and bisects its smallest stack. Release, 2026-12-13: bracketed nesting costs at most 1,445 B per level (`ts-tuple-open`; the guard caps it at 1,000 levels, under `BASE_STACK` / 2), other recursion at most 661 B per source byte (`ts-gen-open`, under `STACK_PER_BYTE` / 2). The suite first failed on a 1 MiB base, which is why the base is 4 MiB.

## Not covered yet

- `tls`/`https` options (`ciphers`, `ecdhCurve`, `minVersion`), key objects (`createPrivateKey`), and npm libraries (`node-forge`, `jose`, `@noble/*`).
- Values from other files.
- Not verified: the hostile suite on Linux and macOS (CI runs it); a corpus finding diff checked by hand; mutation testing of this crate; the stack per byte of each shape in debug builds (the suite proves the bound, not the margin).
