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

  - **Where a word starts:** after a character that is neither a letter nor a digit, or at a camelCase hump (`getRSA`, `isRsa`). A digit before a term means it sits inside a number, so `0x5c` is not the JOSE `x5c`.
  - **Where a word ends:** before a non-letter, or before a hump (`rsaKey`). Digits may follow (`aes256`).
  - **Not recognized:** lowercase run-ons such as `getrsakey` (assumption A-8).
  - **Accepted false passes:** all-caps words such as `DESIGN` or `CSRF_DESC`, where `DES` is followed by a capital. Treating them as misses would also lose all-caps run-ons such as `AESKW`. Others measured on real code: minified identifiers named `dh` or `Dh`, the HTML `<keygen>` element in renderer tag lists, and CSS class names containing `subtle`. Narrowing `dh` to upper case would cut about 0.7% of files but could miss `generateKeyPair('dh', …)`.

## Measured (2026-12-03, Windows, release build)

| Tree | Text files | Pass | Prefilter time |
|---|---|---|---|
| An npm `node_modules` (809 MB) | 44,517 | 2,242 (5.0%) | 348 MB in 1.49 s |
| LegacyExodus engine source (TypeScript) | 156 | 26 (17%); 16 of them call `createHash` | 1 MB in 3 ms |

The machine is shared and runs hot, so the times are indicative only (L7).
- **Registry:** every registered algorithm id (ADR-0008) is a term automatically. Ids of 3 bytes or fewer get `Word`.

## Changing the vocabulary

- **Adding a term is always safe:** it only passes more files. Add a line to `CRYPTO` in `tests/recall.rs` for the idiom it covers.
- **Removing a term or narrowing its boundary can hide crypto.** The PR must show, with the recall tests and the measurement below, that nothing is lost.
- `Anywhere` terms are at least 4 bytes; shorter ones need a boundary. `the_term_table_is_well_formed` checks this.

## Measuring

```powershell
$env:FX_VOCAB_CORPUS = "C:\path\to\tree"; cargo test -p fx-vocab --release -- --ignored --nocapture
```

This prints how many text files pass and which terms let them through.

## Not here yet

- Mapping spellings onto registry ids (`prime256v1` → a P-256 id, `RS256` → `rsa`, OIDs): QUEUE A-16, ADR-0008 §4.
- Checking every probe's positive file: done by `xtask probes` when it lands.
