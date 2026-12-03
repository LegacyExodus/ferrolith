# ADR-0008: One registry of algorithm ids

- **Status:** Proposed with the contract freeze (W0-11). It needs both reviewers (R25).
- **Context:** extractors (Track B) emit algorithm ids, and packs and rules (Track A) match them. With free-form ids, a fact saying `ecdsa-p-256` matches no rule written for `ecdsa-p256`. The result is a silent miss, the worst failure a scanner can have (R2). Neither the schema nor fx-core could catch it, because `AlgorithmId` accepted any lowercase string.

## Decision

1. **`fx_core::ALGORITHMS` is the registry.** Each entry has an id, a family, the roles the algorithm can play, and whether Shor's algorithm breaks it. `AlgorithmId` accepts only registered ids, so an unknown id cannot be built, read from JSON or written into a pack.
2. **What an id names.** An id names an algorithm at the grain where standards differ:
   - a curve: `ecdsa-p384`;
   - a parameter set: `ml-kem-1024`, `slh-dsa-sha2-128s`;
   - a hybrid, using IANA's TLS group name in lowercase: `x25519mlkem768`;
   - a symmetric key size: `aes-256`.

   Sizes that vary freely (RSA, DH and DSA moduli) and modes (AES-GCM, CBC) go in the fact's `params`; packs bound them with `key_bits`. Generic ids (`ecdsa`, `ml-kem`, `aes`) are for facts whose curve or parameter set is not resolved. A rule never treats a generic id as compliant.
3. **Roles are checked.** A crypto-use fact whose role the algorithm cannot play (ML-KEM as a signature, for example) is a contract error, so an extractor bug cannot pass as a finding.
4. **One list everywhere.** The schema's `AlgorithmId` enum is generated from the registry, and a test keeps the two equal. `fx-vocab` maps the spellings found in files (`prime256v1`, `secp384r1`, OIDs, `RSA-OAEP`) onto registered ids. It never mints ids of its own.
5. **Changing the list.** Adding an id is an additive contract change: a minor `SCHEMA_VERSION` bump in its own PR, reviewed by both. Removing or renaming an id is a major change. While the 1.0 contract is unmerged, this ADR is part of the freeze.
6. **Policy stays in packs.** Whether an algorithm is approved is pack data (ADR-0005), never a registry field. `shor_vulnerable` is a fact about the mathematics: classical public-key cryptography. It drives the quantum-exposure inventory before any pack is applied.

## Consequences

- A typo in an extractor or a pack fails a test or a scan loudly (listed as `contract-violation`), and never becomes a miss.
- New standards that add parameter sets (FN-DSA, HQC) need a registry PR first. That is deliberate.
- The first registry has 96 ids. Surface spellings and OIDs belong in `fx-vocab` (A-02).
