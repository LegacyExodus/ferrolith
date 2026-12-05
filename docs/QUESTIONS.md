# Open questions

The living register. Each question has one resolver and a date it is needed by. The reasoning behind the first set is in the planning repo's critique (`reports/CRITIQUE-AND-HARD-QUESTIONS-2026-12-03.md` §4).

**Resolvers:**
- **O**: owner;
- **P**: partner (Track B);
- **CA**: cryptography advisor (to recruit);
- **DP**: design partners;
- **L**: counsel;
- **E**: engine evidence (probes, corpus, oracle, scale gate);
- **S**: the standards text itself.

**Status:**
- `open`
- `answered` (link the answer)
- `decided` (link the ADR or PR)
- `retired` (why)

**Adding one:** next free id in its group; one line; say why it blocks and who resolves it. Answers link to evidence, never to a model's opinion (R26).

---

## Owner decisions (block Week 0)

| Id | Question | Resolver | Needed by | Status |
|---|---|---|---|---|
| D-1 | LegacyExodus's role. It stays separate; Ferrolith reuses lessons and probe ideas, not code | O | Week 0 day 1 | **decided** 2026-12-03 |
| D-2 | Licence: Apache-2.0 for the engine; packs and the readiness DB under the same terms ([LICENSE](../LICENSE)) | O | Before the first commit to the new repo | **decided** 2026-12-03 |
| D-3 | Product and crate name (`ferrolith` free on crates.io? Trademark search, Q-L4) | O, L | Week 0 | **decided** 2026-12-03 as the working name; the trademark search (Q-L4) and the crates.io check remain |
| D-4 | Create private repo `raitaskeen/ferrolith` and seed it | O | Week 0 day 1 | **decided** 2026-12-03; done |
| D-5 | Website concept sign-off: realistic cryostat on porcelain white, stage-by-stage descent (planning repo `website/WEBSITE-PLAN.md`) | O | Before the website build | open |
| D-6 | Allow AI training crawlers on marketing and docs pages? (search and answer crawlers allowed either way) | O | Website v1 | open |
| D-7 | Domain and name check before the website build (with D-3, Q-L4) | O, L | Before the website build | open |
| D-8 | Owner named as author on guides (public personal data) | O | Website v1 | open |

## Accuracy and noise

| Id | Question | Resolver | Needed by | Status |
|---|---|---|---|---|
| Q-A1 | The algorithm comes from config, env or a flag. Do we know which one runs? | E, P | v0.1 candidates; v0.3 tracing | open |
| Q-A2 | Will SHA-1 in git ids, cache keys and ETags be flagged as a vulnerability? | E, P | v0.1 | open |
| Q-A3 | Do we see through in-house crypto wrappers? | E | v0.1 one hop; v0.3 deeper | open |
| Q-A4 | Does RSA used inside a dependency count? | P | v0.2 | open |
| Q-A5 | What false-positive rate should a customer expect? | E | v0.1 (first numbers week 2) | open |
| Q-A6 | Are generated, vendored and minified code reported? | E | v0.1 | open |
| Q-A7 | Our traffic is PQ at Cloudflare's edge (or another proxy). Does Ferrolith still flag the code? (compensating controls, X22) | E, O | v0.2 | open |
| Q-A8 | Which findings can my team fix now, and which wait on a library, vendor or standard? (prerequisites, X18) | E, P | v0.2 | open |

## Workflow and CI

| Id | Question | Resolver | Needed by | Status |
|---|---|---|---|---|
| Q-W1 | Can a finding be waived, with reason, owner and expiry, and is that audited? | O, E | v0.2 | open |
| Q-W2 | Will it flood PRs? (baseline, `--new-since`) | E | v0.2 | open |
| Q-W3 | Will upgrading Ferrolith create diff noise? (stable ids, rule changelog) | E | v0.1 ids; v0.2 changelog | open |
| Q-W4 | How fast on a monorepo and in CI? | E | v0.1 | open |
| Q-W5 | Windows and air-gapped CI? | E | v0.1 | open |
| Q-W6 | Does the CBOM import into Dependency-Track? | Track A | v0.2 | open |

## Cryptography and standards

| Id | Question | Resolver | Needed by | Status |
|---|---|---|---|---|
| Q-C1 | ML-KEM-768 or 1024; ML-DSA-65 or 87, per profile? | CA, S | Pack v0.1; reviewed by v0.2 | open |
| Q-C2 | Hybrid or pure post-quantum, per authority? Confirm CNSA 2.0's position on pure ML-KEM-1024 | CA, S | v0.1 | open |
| Q-C3 | JWT migration target while JOSE PQ work is unfinished (RFC 9964; composite-sigs draft) | CA, S | v0.2 | open |
| Q-C4 | SSH: which OpenSSH versions and KEX names satisfy which profile? | P, S | v0.1 | open |
| Q-C5 | HSM and KMS support for ML-DSA, per vendor | P, DP | v0.2 | open |
| Q-C6 | Are the risk-score formulas defensible to a cryptographer? | O, CA | v0.1 published | open |
| Q-C7 | Side channels and constant-time code: stated out of scope | O | v0.1 | open |
| Q-C8 | Public web servers: ML-DSA X.509 or Merkle Tree Certificates? Chrome is pursuing MTCs, not X.509 PQ certificates in its public root store | CA, S | Pack v0.1 note; v0.2 rule | open |
| Q-C9 | After PQ certificates are deployed, which verifiers still accept classical ones (downgrade surface, X11)? | E, CA | v0.2 | open |
| Q-C10 | Which PQ upgrades will break something (KeyUsage enforcement, large ClientHello, key encodings)? (X19) | E, P | v0.2 | open |
| Q-C11 | rustls ML-DSA status: "unstable" (Cloudflare matrix, June) or default (Phoronix on 0.23.44)? Check the rustls changelog | P | Readiness DB v0 | open |

## Trust, security and legal

| Id | Question | Resolver | Needed by | Status |
|---|---|---|---|---|
| Q-T1 | Proof the engine sends no code anywhere (network-deny test) | E | v0.1 | open |
| Q-T2 | Can a malicious repository attack the scanner? | E | v0.1 | open |
| Q-T3 | Will the report stand up in FedRAMP, PCI or SOC 2 audits? | DP, O | v0.3 | open |
| Q-T4 | When, if ever, may an AI agent patch cryptography? | O | v0.4+ | open |
| Q-T5 | Span digests and ids are computed over the covered bytes. Over a short, low-entropy secret (a hard-coded password or key literal) they can be brute-forced. Should facts about secret material use an omitted or keyed digest? (ADR-0007) | O, CA | Before any extractor emits secret facts (`fx-lang-js`, Track B day 10) | open |
| Q-L1 | Is Ferrolith export-controlled (EAR and others)? | L | Before a public alpha | open |
| Q-L2 | Wording that maps to NSA guidance without implying endorsement | L, O | Website v1 | open |
| Q-L3 | Liability for a wrong finding; E&O insurance | L | Before the first paid pilot | open |
| Q-L4 | Trademark search for the name | L | Weeks 0-2 | open |

## Business

| Id | Question | Resolver | Needed by | Status |
|---|---|---|---|---|
| Q-B1 | Who buys first, and at what price? (10 interviews, then 3 paid pilots) | O | Weeks 0-4 | open |
| Q-B2 | Why not IBM Quantum Safe or the free CBOMkit? Shown by benchmark, not claimed | E, O | v0.2 benchmark | open |
| Q-B3 | Selling to US federal suppliers from Pakistan: through which partners? | L, O | Before federal pitches | open |
| Q-B4 | Why pay when Cloudflare's discovery prompts are free? (answer: evidence, ground truth, reproducibility, traceability, offline; shown in the X23 benchmark) | O, E | v0.3 benchmark | open |
| Q-B5 | Should the open ground-truth benchmark (X23) be public from day one, and under which licence? | O, L | v0.3 | open |
| Q-B6 | Subscription: what is paid on top of the free Apache-2.0 engine (organization view, signed pack feed, waivers and audit exports, SSO, support)? Blocks A-21 (PLAN §10.3) | O, DP | v0.3 | open |
| Q-B7 | Where do uploads live (region, data residency), and is a self-hosted service offered to regulated buyers from the start? | O, DP, L | v0.3 | open |

## Engineering (added during the build)

| Id | Question | Resolver | Needed by | Status |
|---|---|---|---|---|
| Q-E1 | Does `oxc` give stable spans and a per-file arena we can free? **[K]** | P | Track B day 10 | open |
| Q-E2 | Does `rmcp` meet the read-only MCP needs without pulling async into engine crates? **[K]** | Track A | Track A day 13 | open |
| Q-E3 | Landlock and seccomp on GitHub's Ubuntu runners: available, or test in a container? **[K]** | Track A | Track A day 14 | open |
| Q-E4 | Per-file size caps (4 MiB source, 1 MiB config, 256 KiB cert): tuned against the corpus | E | Week 2 | open |
| Q-E5 | Whole-file and report digests: SHA-256 like ids, or SHA-384 to match CNSA 2.0's hash guidance? (ADR-0007 §1) | O, CA | `fx-intake` (Track A day 2) | **decided 2026-12-04 (the owner delegated it): SHA-256, the full 256 bits.** A whole-file or report digest is an identity that a reviewer recomputes with stock tools, like the ids (ADR-0007 §1), not a signature. IR 8547 gives SHA-256 128-bit collision strength, category 2, and schedules changes only for SHA-1 and the 112-bit hashes ([notes](standards/nist-ir-8547.md#5-symmetric-algorithms-413-tables-6-to-8), Table 8). Shipped in A-01 as `Digest256`. The hash inside the signed evidence manifest is chosen with its signature (X13, v0.2), after the CNSA 2.0 notes (W0-7b) |
| Q-E6 | File names that are not valid UTF-8: skip with reason `unrepresentable-path`, or a lossless escape in `RelPath`? | E, P | `fx-intake` (Track A day 2) | **decided 2026-12-04 (the owner delegated it): skip, listed `unrepresentable-path` with a lossy name,** as A-01 ships. Of 84,622 tracked paths in the 19 corpus repositories, none is invalid UTF-8 ([corpus census](../corpus/README.md#encoding-census-q-e6-q-e12)). A lossless escape would make ids that differ across operating systems, for no case measured. Revisit if a corpus or customer run lists one |
| Q-E7 | Packs are YAML (ADR-0005), but no YAML crate is available offline here. Choose one (a download needs the owner's OK), or write packs in TOML or JSON? | O | `fx-packs` (Track A day 3) | **decided 2026-12-03 by the owner: TOML.** The `toml` crate was already in the offline cache, so nothing was downloaded. ADR-0005 amended; shipped in A-03 |
| Q-E8 | Certificate facts: `crypto-use` with parameters (validity dates, CA flag, MTC extension), or a separate `certificate` fact kind? | P, Track A | Contract freeze, before `fx-x509` | **decided 2026-12-04 (the owner delegated it): both, joined by fingerprint, in schema 1.1 ([ADR-0007 §7](adr/0007-ids-spans-and-schemas.md)).** A certificate gives one `certificate` fact (the SHA-256 of its DER, format, `not_before`, `not_after`, basic constraints, self-issued, MTC marks) and one `crypto-use` fact per algorithm in it (the subject's key and the issuer's signature), each with the parameters `cert-sha256` and `cert-field`. Algorithm rules then read certificate algorithms like any other. Rules about the certificate itself need it as one record: the NSA pack's root rules (`a3-root-rsa-size`, `a3-root-ec-curve`) apply to roots only, and today match every `x509-pki` key; IR 8547 dates compare with `not_after`; CycloneDX 1.7 lists a certificate as its own asset, related to its algorithm assets. Validity as parameters would repeat on every algorithm of a certificate and could disagree. MTC marks follow ADR-0006. Subject and issuer names are left out: no rule needs them, and they can hold personal data. **Conventions (Track B's review, #28):** a signature names two algorithms (`sha256WithRSAEncryption` is RSA, role `digital-signature`, plus SHA-256, role `hash`), so it gives two `crypto-use` facts with `cert-field = signature`; a certificate whose validity cannot be read as RFC 5280 requires (fractional seconds, UTCTime without seconds, an offset) gets no `certificate` fact, keeps its `crypto-use` facts, and its file is listed `malformed` (partial) |
| Q-E9 | Lockfiles outgrow the caps: a large monorepo's `package-lock.json` is often several MB **[E]**, above both the 1 MiB config cap and intake's 4 MiB default. Give lockfiles their own cap, or stream-parse them? A skipped lockfile loses every dependency fact (listed `too-large`, never silent) | E, Track B | Before the npm lockfile extractor | **decided 2026-12-04 (the owner delegated it, after the evidence below): lockfiles get their own cap, 32 MiB, and never fall under the 1 MiB config cap; no streaming parser (A-30).** Evidence: of 216 lockfiles in the 26-repo corpus (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `Cargo.lock`, `poetry.lock`, `uv.lock`, `Pipfile.lock`, `go.sum` and others), the largest is 1,067,122 bytes and none is over 4 MiB, but three pnpm lockfiles (Ghost, Grafana, next-auth: 1,049,020 to 1,067,122 bytes) are just over 1 MiB, so the planned config cap would drop every dependency of those repositories. Of 599 lockfiles on the development machine the largest is 1.7 MB, read in 11 ms with linear parsing and no document tree ([fx-deps README](../crates/fx-deps/README.md#measurements-2026-12-04)). The cost of a cap set too low is every dependency fact of a repository; the cost of 32 MiB is one file's bytes per worker. No lockfile above 4 MiB has been seen, so A-30 must prove a synthetic 32 MiB lockfile within the scale gate's time and memory bounds before the cap ships |
| Q-E10 | pnpm and yarn Berry lockfiles are YAML, and no YAML crate is in the offline cache. Download one (a download needs the owner's OK; which crate, after a licence and maintenance check), or read the narrow lockfile subset with a small hand-written reader? `yarn.lock` v1 is its own text format either way | O, Track B | B-04b | **decided 2026-12-04 (the owner delegated it): `saphyr-parser` 0.4.1 under a map-only reader in `fx-deps`; the download is approved (the owner delegated it on 2026-12-04 evening).** Re-checked on crates.io that evening: `saphyr-parser` 0.4.1 is MIT OR Apache-2.0, 80,978 bytes, not yanked, about 11.3 million recent downloads (0.4.0 and 0.4.1 came out on 2026-11-21 and 2026-11-25, so `Cargo.lock` pins 0.4.1); `arraydeque` 0.5.1 is MIT/Apache-2.0, 17,671 bytes, not yanked, about 51.8 million recent downloads, unchanged since 2023. Earlier checks stand: `serde_yaml` is deprecated, `serde_yml` unsound (RUSTSEC-2025-0068), `yaml-rust` unmaintained (RUSTSEC-2024-0320), and neither chosen crate has an advisory. `cargo deny` and `osv-scanner` in CI check both again once they are locked. The reader treats anchors, aliases, tags, a second document and non-string keys as `malformed`, and caps depth and nodes (R12); `yarn.lock` v1 gets its own reader |
| Q-E11 | A package pinned without a version cannot be a `dependency` fact: the contract requires one. Real cases: a Pipfile `git` or `file` entry without `version`, a PEP 751 package without `version` (its VCS or folder source), uv `git`, `url` or `path` packages without one, and a requirements `name @ url` line. Report them with their source (a commit or URL) as the version, add an unresolved version to the contract, or keep skipping them? | P, Track B | B-05 (the readiness join) | **decided 2026-12-04 (the owner delegated it, after the evidence below): keep skipping them in v0.1, and reopen when one is seen that is third-party code.** Evidence: across the 216 corpus lockfiles and every `requirements*.txt`, `Pipfile` and `pylock*.toml`, there are 0 git, URL or archive pins of a third-party package. The only packages without a version are 7 Poetry `directory` and `file` packages and uv's own project (`editable` and `virtual` `.`), all first-party code inside the repository, which the scan reads as source anyway. An unresolved version would change the type of a required field, a major schema change, for cases the corpus does not have. Until then each case stays listed in the [fx-deps README](../crates/fx-deps/README.md#what-is-not-read-yet), and the B-06 corpus run counts them per file. **Reopen** if a git, URL or archive pin of a third-party package appears in the corpus or a customer scan: then the version becomes resolvable-or-unknown at the next major version |
| Q-E12 | UTF-16 text files are classed as binary today (QUEUE A-26). Transcode them to a UTF-8 view that spans and line:col point into, as the LF view does for CRLF; or keep them binary and listed? And detect UTF-16 by its byte order mark only, or also without one (by the pattern of NUL bytes, which can misread binary files)? | P, Track A | A-26 | **decided 2026-12-04 (the owner delegated it): decode a file that starts with a UTF-16 byte order mark and whose rest decodes as strict UTF-16 (no unpaired surrogate) with no U+0000; any other file stays binary, and one that starts with a mark or looks like UTF-16 is listed `undecoded-text`.** A-26 also leaves a UTF-8 mark out of the view and lists UTF-32 the same way. A mark alone is not enough: home-assistant's `problem.pcm` is audio that happens to start with `FE FF`. The corpus holds 11 UTF-16 text files with a mark and 2 without, all encoding test fixtures. Windows PowerShell's folder holds 80, all with a mark; `C:\Windows\INF` holds 813 with a mark and 8 without, all performance-counter tables, not source or configuration. All 904 text files with a mark pass the strict decode; the audio file fails it ([corpus census](../corpus/README.md#encoding-census-q-e6-q-e12)). A guess from NUL bytes alone would turn those tables, and any binary file that matches the pattern, into text facts; listing keeps the rare file without a mark visible (R2) |
| Q-E13 | Readers refuse any other `schema_version` (ADR-0007 §6), so since schema 1.1 a 1.0 file no longer reads: a minor bump breaks old baselines even when nothing in them changed. Should a reader accept every earlier minor of its major (a 1.0 record has no 1.1-only kind, so it reads as is), or should `fx` convert old files explicitly? | P, Track A | Before the first release that writes baselines (diff, Q-W3) | **decided 2026-12-04 (the owner delegated it, after the evidence below): a reader accepts every minor up to its own within its major, and writes its own; a newer minor or another major is refused (A-31).** Evidence: a minor version only adds (a new optional field or a new enum value: `crates/fx-core/src/lib.rs`, ADR-0007), so every 1.0 record is a valid 1.1 record; and fact ids hash the domain `ferrolith/fact-id/v1`, which names the major only, so a 1.0 fact keeps its id when a 1.1 build rewrites it. Refusing old minors would break every saved baseline at each additive release; accepting newer ones would let kinds this build does not know pass unread. Converting files by hand (`fx migrate`) is needed only across majors |
| Q-E14 | Severity and score weights for findings ([ADR-0009 §7](adr/0009-assessment.md)): which rules are high (`cnsa-alg-not-approved`, `weak-groups-offered`, `cert-alg-not-approved`, `root-base-below-3k-p384`, `tls-pq-off`) and which medium (`tls-version-below-1.3`, `hybrid-not-rfc10024`, `trust-anchor-stale`); and the per-mille factors of `score_permille`: compliance (non-compliant 1000, interim 500), confidence (proven and observed 1000, inferred 800, candidate 600, unresolved 400) and path class (production 1000, vendor 700, generated 500, test 300, example 200, docs 100). They live in one table, `crates/fx-assess/src/policy.rs`, so a change is one reviewed diff | O | Before the first report a customer reads (A-08) | **decided 2026-12-04 (the owner delegated it, after the evidence below): the table in `crates/fx-assess/src/policy.rs`, as proposed, for v0.1.** Evidence for the order: IR 8547 §4.1.2 makes quantum-resistant key establishment the urgent step, against "harvest now, decrypt later", and names TLS an early priority ([notes](standards/nist-ir-8547.md)), so `tls-pq-off` and `weak-groups-offered` are high; the NSA advisory lists the algorithm, root and certificate actions as immediate, so their rules are high too; TLS 1.3, the hybrid's form and stale anchors are configuration hygiene whose quantum exposure is indirect, so medium. The weights are policy, not measurements: re-weigh once the first corpus assessment shows how findings spread, or when a customer's triage disagrees. 57 of 57 mutants of `fx-assess` pin each weight (#31) |
| Q-E30 | A configuration states things that are not one registry algorithm: the protocol versions it allows (`ssl_protocols TLSv1 TLSv1.2`, `MinProtocol = TLSv1.2`), and a cipher string that selects a set (`HIGH:!aNULL`, `DEFAULT@SECLEVEL=2`), which only an OpenSSL build resolves. `crypto-use` needs an algorithm id or an unresolved one, and has no field for a version. How are they facts? | P, Track A | B-02a | **decided 2026-12-04 (the owner delegated it): Track B's proposed kind `protocol-setting`, narrowed, in schema 1.1 ([ADR-0007 §7](adr/0007-ids-spans-and-schemas.md)).** Fields: `protocol` (`tls` or `ipsec`); `setting` (`versions`, `disabled-versions`, `min-version`, `max-version` or `cipher-selector`); `versions`, the enabled set after the configuration's own rules (such as Apache's `+` and `-`), or for `disabled-versions` the versions turned off relative to a default the file does not state (HAProxy `no-tlsv10`, Apache `SSLProtocol -TLSv1` without `all`, OpenSSL `Protocol -TLSv1.1`; added on Track B's review, #28), from `ssl2` to `tls1.3`, `dtls1.0` to `dtls1.3`, `ikev1` and `ikev2`; `items`, a selector's tokens in order; and `symbol`, the directive. `fx-core` checks that each version belongs to the protocol and that exactly the right list is filled. The order written is part of the id, because a selector's order is its preference. **Left out of the proposal:** `ssh`, whose configurations name algorithms one by one (`Ciphers`, `KexAlgorithms`), and those stay `crypto-use` facts with a `position` parameter (X20), like TLS groups; and `value` as written, because the span and its digest already locate the text, and a selector can be longer than one 256-character token |
| Q-E31 | QUEUE B-02 says unknown directives are "listed, not ignored", but the skip ledger names files, not directives. How is a directive the extractor recognizes but cannot turn into a fact shown? | P, Track A | B-02a | **decided 2026-12-04 (the owner delegated it): as Track B proposed, with no contract change.** It becomes a `crypto-use` fact whose algorithm is unresolved (`unsupported-syntax`, or `config-indirection` when the value names a variable or an include), with the role unresolved and the directive as `symbol`, so a reviewer sees every one and `fx-assess` treats it as unknown, never as compliant (R2, R3). A cipher selector is a `protocol-setting` now (Q-E30), not an unresolved use. Directives outside TLS, SSH and IPsec are not cryptography and are not listed |
| Q-E32 | OpenSSL group lists can be split into tuples with `/` (B-02a records each group's `tuple`). Does the server take the first tuple the client supports and then follow the client's order inside it? Does a list without `/` count as one tuple (client order) or follow the server's order? The answer decides whether `tls-pq-off` judges the first group or the first tuple ([ADR-0009 §3](adr/0009-assessment.md)) | Track B (research), Track A | Before `tls-pq-off` reads `tuple` | open: answer from a primary source (OpenSSL documentation or source, with the version); until then `position` alone decides |
| Q-E33 | `trust-anchor-stale` is non-compliant when a CA certificate's `not_after` "is before `as_of`" ([ADR-0009 §3](adr/0009-assessment.md)). `as_of` is a date and `not_after` an instant. Is a CA certificate whose `not_after` falls on the `as_of` day (`2026-12-05T12:00:00Z` with `as_of = 2026-12-05`) stale? | Track A, P | Before `trust-anchor-stale` counts as proven at the boundary | **decided 2026-12-05 by the owner: as Track B proposed.** Compare UTC calendar days: a certificate is stale when the day of its `not_after` is before `as_of`; one still valid at any time on the `as_of` day is not stale (RFC 5280 §4.1.2.5: the validity period includes `notAfter`). `fx-assess` already compared this way; [ADR-0009 §3](adr/0009-assessment.md) now says so, and the probe pins the last second of the `as_of` day |
| Q-E34 | HAProxy's `tune.ssl.default-dh-param <n>` is a maximum, not a size ([`doc/configuration.txt`](https://github.com/haproxy/haproxy/blob/4a3984894dc5/doc/configuration.txt#L6018)): the DHE modulus "will try to match the size of the server's RSA (or DSA) key" up to `n`, and `n` is unused when the certificate file or `ssl-dh-param-file` holds DH parameters. The corpus has `2048` (2 files) and `1024` (1 file). How does B-02e write it? **Proposal:** a `dh` `crypto-use`, role key establishment, context `tls`, `key-bits` = `n`, confidence `inferred` (whether DHE runs depends on the ciphers and the certificate file). For `n` below a record's floor every size HAProxy may use is below it, so that finding is right. For `n` at or above it, the real size may still be smaller (a 2048-bit RSA key gives 2048-bit DH), and no finding is written. The README says so. The alternative, an upper-bound `key-bits`, changes the contract | P, Track A | B-02e | open |
