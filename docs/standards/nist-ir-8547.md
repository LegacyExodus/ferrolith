# NIST IR 8547 (final): Transition to Post-Quantum Cryptography Standards

| | |
|---|---|
| Document | NIST IR 8547, final, October 2026 (Moody, Perlner, Regenscheid, Robinson, Cooper). The initial public draft was 2024-11-12; the final was posted 2026-10-27 |
| URL | https://doi.org/10.6028/NIST.IR.8547 (resolves to `nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf`) |
| File read | 739,649 bytes, SHA-256 `3049cdfdd7c20417cf588a3d55ace6e8813982d1499502b7ef69e9593b2dc280`, retrieved 2026-12-04 |
| Read in full | §3.2 (hybrids), §4 (timeline), §4.1 (status terms, Tables 1 to 8, notes), §4.2 (application-specific guidance) |
| Not read | §1 to §3.1, the references, the appendix |

## 1. The timeline (§4)

- **2035** stays the target for finishing the federal migration (National Security Memorandum 10).
- **Quantum-vulnerable public-key cryptography is deprecated after 2030 and disallowed after 2035** under NIST standards and guidelines. The 2030 to 2035 window is for lower-risk and legacy-constrained systems.
- **Earlier federal deadlines**, which IR 8547 attributes to EO 14412 and OMB M-26-15 (neither read by us):
  - high value assets and high impact systems (a FIPS 199 objective rated high), and other systems with highly sensitive data, use post-quantum **key establishment by 2030-12-31** and post-quantum **signatures by 2031-12-31**;
  - agencies support **TLS 1.3 by 2030-01-02** (also EO 14306).
- The 2030 to 2035 window does not relax those earlier deadlines (§4, §4.1.1, §4.1.2).

**Confirmed (2026-12-13):** "after 2030" means from 2031-01-01, and "after 2035" from 2036-01-01. SP 800-131A Rev 2, which is in force, writes "Disallowed after 2023" for a row its text disallows "after December 31, 2023" (Table 1); see [nist-sp-800-131a.md](nist-sp-800-131a.md) §1. §4.1.1 here agrees: SP 800-57 had planned to disallow 112-bit public-key schemes on 2031-01-01.

## 2. Status terms (§4.1, from SP 800-131A)

| Term | Meaning |
|---|---|
| Acceptable | Approved, subject to its guidance |
| Deprecated | May be used, but the data owner must weigh the risk |
| Disallowed | No longer allowed for the purpose |
| Legacy use | Only to process data already protected: decrypt, verify |

NIST will revise SP 800-131A with detailed schedules (§4.1).

## 3. Quantum-vulnerable algorithms and their dates

**Signatures (Table 2), and key establishment (Table 4).** Every row reads "Deprecated after 2030, Disallowed after 2035".

| Family | Standard | Parameters in the table |
|---|---|---|
| ECDSA | FIPS 186 | ≥ 112 bits of classical security strength |
| EdDSA | FIPS 186 | ≥ 128 bits |
| RSA signatures | FIPS 186 | ≥ 112 bits |
| Finite-field DH and MQV | SP 800-56A | ≥ 112 bits |
| Elliptic-curve DH and MQV | SP 800-56A | ≥ 112 bits |
| RSA key establishment | SP 800-56B | ≥ 112 bits |

- The tables list only the strengths above. Weaker parameters are outside IR 8547's tables; their status is SP 800-131A's, which we have not read yet.
- NIST does not expect to standardize any new quantum-vulnerable signature or key-establishment scheme (§4.1.1, §4.1.2).
- Application-specific guidance (§4.2) may require quantum-resistant key establishment before 2035, against "harvest now, decrypt later" (§4.1.2).

## 4. Post-quantum algorithms

**Security categories (Table 1):** 1 = key search on AES-128; 2 = collision search on SHA-256; 3 = key search on AES-192; 4 = collision search on SHA3-384; 5 = key search on AES-256.

**Signatures (Table 3):**

| Family | Parameter set | Classical strength | Category |
|---|---|---|---|
| ML-DSA (FIPS 204) | ML-DSA-44 | 128 bits | 2 (1 if the RBG gives under 192 bits, note 2) |
| | ML-DSA-65 | 192 bits | 3 |
| | ML-DSA-87 | 256 bits | 5 |
| SLH-DSA (FIPS 205) | SLH-DSA-SHA2-128s/f, SLH-DSA-SHAKE-128s/f | 128 bits | 1 |
| | SLH-DSA-SHA2-192s/f, SLH-DSA-SHAKE-192s/f | 192 bits | 3 |
| | SLH-DSA-SHA2-256s/f, SLH-DSA-SHAKE-256s/f | 256 bits | 5 |
| LMS, HSS (SP 800-208) | with SHA-256/192 or SHAKE256/192 | 192 bits | 3 |
| | with SHA-256 or SHAKE256 | 256 bits | 5 |
| XMSS, XMSS^MT (SP 800-208) | with SHA-256/192 or SHAKE256/192 | 192 bits | 3 |
| | with SHA-256 or SHAKE256 | 256 bits | 5 |

- Pre-hash ML-DSA and SLH-DSA need a digest at least as strong (classically) as the parameter set (after Table 3).

**Key establishment (Table 5):** ML-KEM (FIPS 203): ML-KEM-512 (128 bits, category 1), ML-KEM-768 (192 bits, category 3), ML-KEM-1024 (256 bits, category 5).
- ML-KEM is the only approved post-quantum public-key key-establishment scheme today.
- **NIST recommends ML-KEM-768 as the default**; other sets where it is impractical or more security is needed.
- HQC was selected and becomes approved once published (§4.1.2).

## 5. Symmetric algorithms (§4.1.3, Tables 6 to 8)

- Approved symmetric primitives with at least 128 bits of classical security are believed to meet at least category 1.
- **A few 112-bit symmetric standards will be disallowed in 2030.** IR 8547 does not name them or give a day; SP 800-131A will.
  - **Reading:** the 112-bit collision rows of Table 8 are SHA-224, SHA-512/224 and SHA3-224. Whether "disallowed in 2030" covers every use of them, or only uses that rely on collision resistance, is for SP 800-131A. Until then a rule may flag them only as "scheduled for disallowance in 2030 (IR 8547 §4.1.3)". The Rev 3 draft (October 2024) disallows them after 2030 for applying protection; it is not final, so A-04 encodes nothing for them ([nist-sp-800-131a.md](nist-sp-800-131a.md) §5).
- **SHA-1** (Table 8, footnote 4): deprecated for all remaining uses; disallowed in FIPS-validated modules after 2030. Collision strength under 80 bits.
- **Table 6:** AES-128, AES-192, AES-256: categories 1, 3, 5.
- **Table 7:** Ascon-AEAD128 (SP 800-232): 128 bits, category 1.
- **Table 8** (collision strength / category; preimage strength / category):

| Hash or XOF | Collision | Preimage |
|---|---|---|
| SHA-1 | < 80 bits / < 1 | 160 / 1 |
| SHA-224, SHA-512/224, SHA3-224 | 112 / < 1 | 224 / 3 |
| SHA-256, SHA-512/256, SHA3-256 | 128 / 2 | 256 / 5 |
| SHA-384, SHA3-384 | 192 / 4 | 384 / 5 |
| SHA-512, SHA3-512 | 256 / 5 | 512 / 5 |
| SHAKE128 (output long enough) | 128 / 2 | 128 / 2 |
| SHAKE256 (output long enough) | 256 / 5 | 256 / 5 |
| Ascon-Hash256, Ascon-XOF128, Ascon-CXOF128 | 128 / 2 | 128 / 2 |

## 6. Hybrids (§3.2)

- Hybrids are allowed and usually expected to be temporary; they add complexity and cost (§3.2).
- Running classical and post-quantum algorithms side by side, one per session, is **not** a hybrid (§3.2).
- **Hybrid key establishment (§3.2.1):**
  - SP 800-56C's composite technique is allowed: a secret Z from an approved scheme is concatenated with a secret T from any other source, even a disallowed one, and fed to an approved KDF;
  - SP 800-56C will allow Z from FIPS 203 and either order (Z‖T or T‖Z; the protocol fixes the order, footnote 1);
  - an ML-KEM shared secret may be the Z.
- **Hybrid signatures (§3.2.2):** dual signatures, all of which must verify. NIST guidance accepts them if at least one component is NIST-approved.
- FIPS 140 validation will accommodate hybrid key establishment and dual signatures when combined with an approved scheme (§3.2).

## 7. Application-specific guidance (§4.2)

- Application standards (for example FIPS 201-3 for PIV, SP 800-52 for TLS) may set earlier transitions than the algorithm standards. Key establishment in interactive protocols (TLS, IKE) comes first.
- TLS is an early priority. The next SP 800-52 revision will cover quantum-resistant key establishment in TLS, including hybrids.
- PIV and similar trust infrastructure need long lead times. §4.2 continues past where we stopped reading.

## What Ferrolith takes from it

| Use | Where |
|---|---|
| Records with dates: quantum-vulnerable signatures and key establishment (§3 above), SHA-1, the 112-bit symmetric schedule | QUEUE A-04 (`packs/`). The date Reading is confirmed (§1); the 224-bit hashes wait for SP 800-131A Rev 3 (§5) |
| ML-KEM-768 as NIST's default, ML-KEM-512 allowed but below it | A-04 records; findings must not call ML-KEM-512 "disallowed" |
| A hybrid with an approved component is acceptable; running algorithms side by side is not a hybrid | A-05 rules for hybrid groups (RFC 10024) and dual signatures |
| The federal deadlines (2030-12-31 key establishment, 2031-12-31 signatures, 2030-01-02 TLS 1.3) | A profile for federal high-impact systems, sourced to OMB M-26-15. **Read the memo itself first**; we only have IR 8547's summary |
| Registry gaps: the Ascon family (Tables 7 and 8) is not in `fx-core`'s registry | QUEUE A-28 (a shared-contract PR) |
