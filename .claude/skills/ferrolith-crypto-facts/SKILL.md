---
name: ferrolith-crypto-facts
description: Verify a cryptographic fact before Ferrolith relies on it - algorithm ids, OIDs, parameter sets, security levels, protocol names, deadlines and pack clauses - from primary sources only. Use for packs, the algorithm registry, spelling maps, readiness data and any [K] fact.
---

# Verify cryptographic facts

A wrong OID, security level or deadline becomes a wrong finding at every customer. Treat this as Blocker territory (`docs/PR-REVIEW.md` §4).

## Rules

- **Primary sources only.** Use the standard itself, the registry itself, or the issuing agency's own page. A blog, a vendor page or a model's memory can point you to a source but never prove a fact. Record the URL, the section, and the date you read it.
- **Never guess semantics.** If the source is ambiguous or not yet read, the engine emits `unresolved` with a reason, or the pack record stays "unreviewed" (R1, ADR-0001). Add the open point to `docs/QUESTIONS.md` with resolver CA (the cryptography advisor).
- **Quote at most one sentence.** Summarize in our own words.
- **Registered ids only** (ADR-0008, `fx_core::ALGORITHMS`). A new curve or parameter set gets a registry entry, with its source, in its own PR.
- **`[K]` marks** an unverified fact in the docs. Remove the mark only by citing the source in the same change.

## Where to look

| Fact | Primary source |
|---|---|
| ML-KEM, ML-DSA, SLH-DSA parameters, security categories and encodings | NIST FIPS 203, 204, 205 (csrc.nist.gov) |
| Stateful hash-based signatures (LMS, XMSS) | NIST SP 800-208; RFC 8554, RFC 8391 |
| Transition dates, deprecation and disallowance | NIST IR 8547; NIST SP 800-131A |
| Security strength of classical algorithms | NIST SP 800-57 Part 1 |
| CNSA 2.0 and 1.0 algorithms and timelines | NSA's CNSA 2.0 advisory and FAQ (media.defense.gov) |
| NSA PP-26-4956 actions and tables | The advisory PDF itself; pack records cite its sections |
| OIDs | The defining RFC or NIST's Computer Security Objects Register; check the arc digit by digit |
| TLS named groups and signature schemes (for example `X25519MLKEM768`) | IANA TLS Parameters registry, and the RFC or draft it cites |
| JOSE and COSE algorithm names | IANA JOSE and COSE registries; RFC 7518 |
| SSH key exchange and host-key names | IANA SSH Parameters; the OpenSSH release notes for defaults |
| X.509 structure and extensions | RFC 5280; the RFC that defines the extension |
| Library post-quantum support (readiness DB) | The library's own changelog or release notes, at a version and date |

## In the PR

List each fact with its source and section, and say whether any `[K]` mark was removed. For pack changes, `cargo test -p fx-packs` must pass. A changed record needs a new pack version: never pin a new digest under a version already on `main`.
