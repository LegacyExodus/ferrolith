# Analysis assumptions

Every assumption the engine makes about code, configs or standards is listed here with the probe that shows its effect (R7). An assumption without a probe is a bug. Changing one is a rule change: it goes in `RULES-CHANGELOG.md` and the finding-diff must explain its effect.

| Id | Assumption | Effect on findings | Probe | Since |
|---|---|---|---|---|
| A-1 | An algorithm name read from an environment variable, CLI argument or remote config cannot be known statically | `unresolved{reason: runtime-value}`; config files in the repo add `candidate` values (Q-A1) | `probes/QV-ALG-RUNTIME/` | v0.1 |
| A-2 | An import we cannot resolve (path alias, bare specifier without a lockfile entry) is unknown, not an external library | `unresolved{reason: import-unresolved}` (AUD-01) | `probes/QV-IMPORT-ALIAS/` | v0.1 |
| A-3 | A file's path class comes from its path and markers (test folders, `vendor/`, generated-file headers), never from whether it is reachable | Label only; nothing is dropped (R2) | `probes/PATHCLASS/` | v0.1 |
| A-4 | Lockfile versions are what ships; manifests without a lockfile give ranges | Ranges give `inferred` dependency facts with the range kept | `probes/DEP-RANGE/` | v0.1 |
| A-5 | Hash use is security-relevant unless a role rule shows otherwise (cache key, ETag, content id) | Non-security roles are a separate low class (Q-A2) | `probes/QV-HASH-ROLE/` | v0.1 |
| A-6 | A certificate whose signature algorithm is `id-alg-mtcProof` (1.3.6.1.5.5.7.6.67, MTC draft-09) is a Merkle Tree Certificate: the WebPKI post-quantum authentication path | Classified `x509-pki`, PQ-auth path; never "unknown algorithm". Re-check the OIDs at each draft revision | `probes/X509-MTC/` | v0.1 |
| A-7 | In a configured TLS group list, order expresses preference: a hybrid group listed after a classical group is advertised, not preferred | `advertised-not-preferred` (X20): `proven` where the stack honours server preference, otherwise `inferred` | `probes/TLS-GROUP-ORDER/` | v0.1 |
| A-8 | A short algorithm or protocol name (`rsa`, `des`, `dh`, `aes`, `tls`) in source text names crypto only at a word or camelCase boundary (`RSA`, `rsa_key`, `isRsa`, `rsaKey`), not inside a lowercase word (`universal`, `description`, `width`). Lowercase run-ons such as `getrsakey` are not recognized | The prefilter does not hand such a file to language extractors when no other crypto term appears in it; the manifest counts prefiltered files. Recall tests in `crates/fx-vocab/tests/recall.rs` | `probes/VOCAB-BOUNDARY/` | v0.1 |
| A-9 | In a lockfile, only packages installed from a registry or a git source are third-party. An npm entry outside a `node_modules` segment (the root project, a workspace folder), an npm link, a v1 `file:` version and a Cargo package without a `source` (a workspace member or path crate) are the project's own code | No `dependency` fact for them; their code is scanned as source. Rules and measurements in the [fx-deps README](../crates/fx-deps/README.md) | `probes/deps/neg/` | v0.1 |

None of these probes exists yet. Each is written with the first rule that relies on it, in v0.1; until then the assumption is a target, not a fact.
