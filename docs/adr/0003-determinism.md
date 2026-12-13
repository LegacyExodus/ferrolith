# ADR-0003: Determinism

- **Status:** Accepted for v0.1
- **Context:** LegacyExodus's CLI once emitted random ids (fresh audit, November 2026). Its repository mixed CRLF and LF line endings. Buyers and auditors need the same report digest from the same inputs.

## Decision

Same inputs, engine version, packs and options give byte-identical facts, findings, CBOM, SARIF, CSV, HTML and report digest on any OS, thread count or checkout. The traps and their rules:

| Id | Trap | Rule | Check |
|---|---|---|---|
| D1 | Hash-map order | No `HashMap`/`HashSet` in output types (`clippy::disallowed_types`) | Clippy |
| D2 | Thread order | Shards plus k-way merge | 1 versus N threads |
| D3 | Listing order | Byte-sorted paths before work | Shuffled-input property test |
| D4 | Wall-clock skips | Byte, depth and node budgets only; time limits abort loudly | Throttled-runner test |
| D5 | CRLF versus LF | Ids, line:col and `inputs.sha256` from the text view extractors read (LF for text, raw bytes for binary) | Both checkouts in CI |
| D6 | Environment leakage | Relative `/` paths; no time, host or user in facts; environment block excluded from digest | Output grep and digest test |
| D7 | Floats | Integer per-mille scores; no floats in `fx-assess` | Lint |
| D8 | Locale and time zone | Byte-order sorting; no locale APIs | Mixed `LANG`/`TZ` test |
| D9 | Adaptive behaviour | Resources change speed only | Memory-capped runner |
| D10 | Toolchain | `rust-toolchain.toml`, `Cargo.lock`, `--locked`, reproducible builds | Two builds compared |
| D11 | Packs | Pack digest in the report digest | Digest test |
| D12 | AI text | Never in facts, findings or digests | Schema has no AI fields |
| D13 | Case-only path differences | `case-collision` reported, never merged | Fixture repo |
| D14 | Unicode names | NFC for ids, raw for digests | NFD fixture |
| D15 | Symlinks | Listed, never followed | Fixture repo |

## Consequences

- A required `determinism` CI matrix: 2 runs × {1, N threads} × {Linux, Windows, macOS} × {LF, CRLF}.
- Some conveniences (timestamps in facts, hash maps in outputs) are off-limits.
