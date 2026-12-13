# fx-vocab

The crypto vocabulary and the prefilter (QUEUE A-02, ARCHITECTURE §10).

Language extractors are the expensive stage. Before running them, the pipeline asks `Prefilter::passes` whether a text file mentions any crypto term. A file that mentions none is not handed to language extractors; the run manifest counts it (A-06). Certificates, keystores, configs and lockfiles never go through the prefilter: they are routed by path and type.

## The rule: pass too much, never too little

A false pass costs time; a false skip is a silent miss (R2).

- **Case:** terms match regardless of ASCII case.
- **Boundaries:** only short names that are also common word fragments need one (`Boundary`):

  | Boundary | Counts when | Example terms | Counts | Does not count |
  |---|---|---|---|---|
  | `Anywhere` | always (terms of 4 bytes or more) | `crypt`, `cipher`, `secp`, `-----begin` | `bcrypt`, `SubtleCrypto` | — |
  | `Prefix` | it starts a word | `rsa`, `tls`, `jwt`, `md5` | `rsassa`, `sslmode`, `md5sum` | `universal`, `hassle` |
  | `Word` | it starts and ends a word | `des`, `dh`, `aes`, `cert` | `DES`, `dh_params`, `aes256`, `isRsa` | `description`, `width`, `aesthetic`, `certain` |

  - **Where a word starts:** after a character that is neither a letter nor a digit, at a camelCase hump (`getRSA`, `isRsa`), at an acronym-to-TitleCase boundary (`HTTPTlsConfig`, `EVPRsaKey`), or at a digit-to-uppercase boundary (`http2Tls`). A digit before a lowercase letter still sits inside a number, so `0x5c` is not the JOSE `x5c`.
  - **Where a word ends:** before a non-letter, or before a hump (`rsaKey`). Digits may follow (`aes256`).
  - **Not recognized:** lowercase run-ons such as `getrsakey` (assumption A-8).
  - **Accepted false passes:** all-caps words such as `DESIGN` or `CSRF_DESC`, where `DES` is followed by a capital. Treating them as misses would also lose all-caps run-ons such as `AESKW`. Others measured on real code: minified identifiers named `dh` or `Dh`, the HTML `<keygen>` element in renderer tag lists, and CSS class names containing `subtle`. Narrowing `dh` to upper case would cut about 0.7% of files but could miss `generateKeyPair('dh', …)`.
- **Registry:** every registered algorithm id (ADR-0008) is a term automatically. Ids of 3 bytes or fewer get `Word`.

## Measured (2026-12-03, Windows, release build)

| Tree | Text files | Pass | Prefilter time |
|---|---|---|---|
| An npm `node_modules` (809 MB) | 44,517 | 2,242 (5.0%) | 348 MB in 1.49 s |
| LegacyExodus engine source (TypeScript) | 156 | 26 (17%); 16 of them call `createHash` | 1 MB in 3 ms |

The machine is shared and runs hot, so the times are indicative only (L7).

## Recall audit (2026-12-04)

A skipped file is a possible silent miss, so the skips are audited with patterns the prefilter does **not** use: sign and verify calls, digest and hash calls, secure random, nonce and salt, ciphertext and plaintext, signer and verifier, PEM and DER, KDF, KEM and MAC, entropy, and lowercase run-ons (A-8). The hits were judged by hand, grouped by package, reading each one's context.

| Tree | Skipped files audited | Audit hits | Real crypto missed |
|---|---|---|---|
| The npm `node_modules` above | 42,275 | 421 | 0 |
| LegacyExodus engine source | 130 | 0 | 0 |

The 421 hits, by class:

- **nonce or salt (243):** Content-Security-Policy nonces passed to `<script>` and `<style>` (Next.js, React DOM, Base UI, Hono). The nonce itself is made elsewhere, in files that pass.
- **KDF, KEM or MAC (93):** the letters `MAC` inside base64 source-map mappings (Babel, Next.js).
- **sign or verify call (30):** `Math.sign(`.
- **hash call (18):** URL `hash` getters and a djb2 string hash.
- **entropy (14), ciphertext or plaintext (9), digest call (4), signer or verifier (10):** prose, CSS `plaintext`, ETag plumbing whose hash function comes from a caller that passes, PKCE type declarations whose implementation passes, and BLAKE3 internal wrappers whose package's other 49 files pass.
- **Lowercase run-ons:** none, so assumption A-8 held on both trees.

A Node script and the Rust audit in `tests/recall.rs` found the same counts in every class. This audit samples recall; the gate that proves it is differential: full extraction with and without the prefilter must give the same facts (QUEUE A-17, once the first extractor runs).

### Built-ins outside JS/TS (AB-03, 2026-12-04)

The audit above read one npm tree and one TypeScript project, so it could not see languages whose crypto lives in built-ins or in modules with plain names. A probe of 35 realistic files in 20 languages and configuration formats found 6 that passed nothing, and the recall test now holds 14 such files: Solidity `keccak256` and `ecrecover` (secp256k1 ECDSA); PHP `password_hash`, `password_verify` and `random_bytes`; Python `secrets` and `os.urandom`; Rust `OsRng`, `thread_rng` and `getrandom`; libsodium `randombytes_buf`; Swift `SecKey…`; Ruby `SecureRandom`. Each has a term, and each term has a near miss in `PLAIN` that must not pass.

## Changing the vocabulary

- **Adding a term is always safe:** it only passes more files. Add a line to `CRYPTO` in `tests/recall.rs` for the idiom it covers.
- **Removing a term or narrowing its boundary can hide crypto.** The PR must show, with the recall tests and the measurement below, that nothing is lost.
- `Anywhere` terms are at least 4 bytes; shorter ones need a boundary. `the_term_table_is_well_formed` checks this.

## Measuring

```powershell
$env:FX_VOCAB_CORPUS = "C:\path\to\tree"; cargo test -p fx-vocab --release -- --ignored --nocapture
```

This prints how many text files pass, which terms let them through, and every audit hit in a skipped file (`audit\t<pattern>\t<path>\t<context>`), to judge by hand.

## Not here yet

- Mapping spellings onto registry ids (`prime256v1` → a P-256 id, `RS256` → `rsa`, OIDs): QUEUE A-16, ADR-0008 §4.
- Checking every probe's positive file: done by `xtask probes` when it lands.
