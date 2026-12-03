# ADR-0006: Usage context, prerequisites, hard cases and compensating controls

- **Status:** Accepted for the schema in v0.1; features phased as below
- **Context:** The same algorithm has a different migration path in each place it is used. An ECDSA signature in a JWT, in IPsec, in TLS or in SSH migrates differently. Many findings cannot be fixed by the team that owns them; they wait on a library, a standard or a vendor. Some uses have no routine path at all: size-limited fields, hardware, custom protocols. And a proxy that terminates PQ protects some traffic without changing the code. Cloudflare's internal discovery work (planning repo, `reports/CLOUDFLARE-QUANTUM-LEAP-READING-2026-12-03.md` §2.9) shows these four ideas matter in practice. Its LLM pipeline also shows the gap we fill: no ground truth and no reproducibility.

## Decision

1. **Usage context is a fact field from v0.1.**
   - `context` is one of: `tls`, `ssh`, `jose`, `saml`, `ipsec`, `x509-pki`, `code-signing`, `hpke`, `custom`, `unknown`.
   - Each value carries how it was resolved, the same as every other payload field (ADR-0001).
   - An extractor that cannot tell the context writes `unknown`. It never guesses.
2. **Prerequisites are data, not prose (v0.2).**
   - A finding may list `prerequisites: [PrereqId]`.
   - A prerequisite is a record joining a readiness-database entry (library or vendor, version, support state, source URL, checked date) or a standards gap (for example "no PQ SAML profile").
   - Reports group findings by prerequisite and split them into **actionable now** and **blocked**.
3. **Hard cases are rule outputs with an obstacle (v0.2-v0.3).**
   - A hard-case finding has `obstacle`, one of: `size-limit`, `hardware`, `specialized-construction`, `custom-protocol`, `no-standard` or `external-party`.
   - It also names the measured or declared limit where one exists, for example a 4 KiB cookie or a fixed column width.
   - Hard cases require code, config or design-doc evidence. A dependency name, unused code, examples, benchmarks or fixtures alone never create one (R2 still applies: such uses are labelled, not dropped).
4. **Compensating controls are declared, evidenced and visible (v0.2).**
   - `ferrolith.controls.toml` records each control: kind (`pq-proxy`, `pq-tunnel`, `pq-sase`), scope (hosts or paths), owner and evidence reference.
   - Findings inside the scope stay in every report, marked `compensated`, with lower priority. Removing the control restores them.
   - Controls never change compliance states that the requirement packs define on the code itself.
5. **Two config and certificate rules land in v0.1 because they are cheap and current:**
   - **PQ preferred versus advertised.** Group order in TLS configs (nginx `ssl_ecdh_curve`, OpenSSL `Groups`, Go `CurvePreferences`, Traefik `curvePreferences`). A hybrid group that is listed but not first is reported as `advertised-not-preferred`.
   - **MTC recognition.** `fx-x509` recognizes `id-alg-mtcProof` (1.3.6.1.5.5.7.6.67) and `id-pe-mtcCertificationAuthority-SHA256` (1.3.6.1.5.5.7.1.38) from draft-ietf-plants-merkle-tree-certs-09. The rule cites the draft version, and the OIDs are re-checked at each draft revision (assumption A-6).

## Consequences

- The fact schema gains one field (`context`) in v0.1. Prerequisites, obstacles and controls are additive in v0.2 under the same `schema_version` rules.
- The readiness database becomes a first-class input. Every claim needs a source and a check date, or it is `unknown`.
- Reports gain two views:
  - by prerequisite (for platform teams);
  - by system and actionable state (for product owners).
- Rejected: free-text "notes" for these concepts. Free text cannot be diffed, scored or checked by the finding-diff.
