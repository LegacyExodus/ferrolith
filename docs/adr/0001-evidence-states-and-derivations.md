# ADR-0001: Evidence states and derivations

- **Status:** Accepted for v0.1 (owner and partner confirm at the contract freeze)
- **Context:** LegacyExodus audits found false "proven" facts in common code. On Ghost, all 20 of the engine's unreachable claims were false (AUD-05). Its oracle could not check 20.8% of the sites it claimed to cover (AUD-04).

## Decision

1. Every fact and finding carries one confidence state:

   | State | Meaning | May be used for |
   |---|---|---|
   | `proven` | Established by a rule whose positive and negative probes pass, with a complete derivation | Compliance verdicts, CI gates |
   | `inferred` | Likely, from a documented heuristic or an AI suggestion confirmed by a second, independent signal | Verdicts marked "inferred" |
   | `candidate` | One of several possibilities (for example config candidates) | Listed with all alternatives |
   | `unresolved` | Unknown, with a machine-readable reason | Shown in the known-gaps ledger |
   | `observed` | Seen at runtime by the oracle | Raises confidence; never hides a static fact |

2. Every `proven` finding carries a **derivation**: an ordered list of steps (rule step id, fact id, span) from source bytes to verdict. In v0.2 a small, independent checker re-verifies derivations without sharing engine code.
3. **Nothing is dropped for being uncertain.** Reachability, test-only paths and dead code are labels.
4. An unresolvable import or alias is `unresolved`, never "external" (AUD-01).

## Consequences

- Larger outputs (derivations); compressed NDJSON keeps them cheap.
- Every rule needs probe pairs before it can emit `proven`. This is enforced by the `probe-coverage` CI check.
