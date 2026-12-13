# fx-core

The shared contract: every type that crosses a crate boundary.

| Module | What |
|---|---|
| `algo` | `ALGORITHMS`, the registry of algorithm ids: family, roles, Shor exposure ([ADR-0008](../../docs/adr/0008-algorithm-registry.md)) |
| `fact` | `Fact`, `Payload` (`crypto-use`, `dependency`, `certificate`, `protocol-setting`), `Resolved<T>`, `PathClass`, `UsageContext`, `Via`, `Role`, `Step` |
| `finding` | `Finding`, `Evidence`, `Compliance`, `Route`, `Severity` |
| `pack` | `PackRecord` and its parts (ADR-0005) |
| `document` | `FindingsDocument`, `findings.json` (schema 1.3): `as_of`, the packs (`PackRef`), the findings and their denominators (`DocumentCounts`); `DocumentHead` lets a writer stream the findings ([ADR-0010](../../docs/adr/0010-findings-document.md)) |
| `confidence` | `Confidence`, `UnresolvedReason` (ADR-0001) |
| `skip` | `SkipRecord`, `SkipReason`, `Outcome`: the `skipped.ndjson` ledger (R12) |
| `extract` | The `Extractor` trait, `FileInput`, `Limits`, `FactSink` |
| `hash`, `span`, `path`, `name` | Ids, spans in the LF view, relative paths, validated names (ADR-0007) |
| `schema` | The JSON Schema bundle, `schemas/ferrolith.schema.json` |

## Changing it

This crate is the contract between the two tracks. A change needs its own PR, reviewed by both people (R25), and:
- an additive change (a new optional field, enum value or fact kind) bumps the minor `SCHEMA_VERSION`;
- anything else bumps the major version and revises [ADR-0007](../../docs/adr/0007-ids-spans-and-schemas.md);
- the schema bundle changes in the same PR. The schema tests fail until it does.

If `golden_ids_do_not_drift` fails, ids changed. That breaks every user's baseline, so it is a contract decision, never a test to update quietly. Recompute the expected values independently with `node crates/fx-core/tests/golden/check-ids.js`.

## Tests

```sh
cargo test -p fx-core
```

- `tests/determinism.rs`: push order, CRLF versus LF, edits elsewhere, occurrences, duplicates, golden ids.
- `tests/schema.rs`: generated records validate and round-trip; vocabularies match the schema; bad records are refused by both the schema and `fx-core`.
