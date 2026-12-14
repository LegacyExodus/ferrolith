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
- at most 8,000 opening brackets, counted everywhere: nesting never exceeds the count, so comments and strings cannot hide it (oxc's nested parentheses cost time quadratic in depth; 8,000 cost about 0.2 s);
- a stack of `BASE_STACK` + `STACK_PER_BYTE` × size + `STACK_PER_OPENER` × openers. The extractor states it (`Extractor::stack_bytes`); the pipeline runs the file on a thread that size. `extract` starts no thread.

A value is read through at most 256 constants and object properties per argument, so constants that repeat each other cannot grow without bound.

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

- `probes/js/`: 13 positive and 4 negative probes, every field of every fact stated (`tests/probes.rs`); `api-review`, `value-bomb` and `local-lookalikes` reproduce the #96 review's findings.
- Node.js (57,248 files, 2026-12-14): 3,154 facts through oxc, 3 through the fallback (4 files), 0 contract violations. `fx scan`, warm, 16 threads, against `main`: 5.6 s vs 5.2 s, and 8.7 s vs 7.6 s in a busier hour (+7 % to +15 %; one pair each).
- `tests/hostile.rs`: 58 shapes (the spike's 41 for JS/TS, 15 recursive constructs without brackets, the #96 review's 2 bypasses) at the largest size the guard admits, on half the stack the extractor asks for; passes in both profiles. `measure` (ignored) re-runs each in a child process and bisects its smallest stack. Release, 2026-12-14: bracketed nesting costs at most 1,459 B per level (`ts-tuple-open`, 8,000 levels), other recursion at most 661 B per source byte (`ts-gen-open`).

## Not covered yet

- `tls`/`https` options (`ciphers`, `ecdhCurve`, `minVersion`), key objects (`createPrivateKey`), and npm libraries (`node-forge`, `jose`, `@noble/*`).
- Values from other files, TypeScript `enum` members, and properties of a constant object (`ALGS.H`): a property can be written after the object is made.
- Node's hybrid KEMs (`MLKEM768-P256`, `MLKEM768-X25519`, `MLKEM1024-P384`) are listed by name: they are CFRG hybrid KEMs, not the TLS groups the registry's hybrid ids name.
- Not verified: the hostile suite on Linux and macOS (CI runs it); a corpus finding diff checked by hand; mutation testing of this crate; the stack per byte of each shape in debug builds (the suite proves the bound, not the margin).
