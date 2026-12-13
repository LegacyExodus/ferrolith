# NIST SP 800-131A Rev 2 (in force), with SP 800-57 Pt 1 Rev 5 and the Rev 3 draft

| | |
|---|---|
| In force | **SP 800-131A Rev 2**, March 2019 (Barker, Roginsky). https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-131Ar2.pdf. File read: 686,214 bytes, SHA-256 `5c81a1095e0eee35ce0e627b8cc672c1c2239367b0de9bb53d7271c9ab9d7d27`, retrieved 2026-12-13 |
| Key sizes | **SP 800-57 Part 1 Rev 5**, May 2020. https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-57pt1r5.pdf. File read: 1,688,080 bytes, SHA-256 `cc32391022c1382ac7c91490f6bcc8838e0f889925270da23ef4e800e2ecb7ad`, retrieved 2026-12-13 |
| Draft, not in force | **SP 800-131A Rev 3 initial public draft**, October 2024. https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-131Ar3.ipd.pdf. File read: 927,584 bytes, SHA-256 `5ffdb907e0e2375901151579422a370b655e131223a2588ea418c5df1dea6e7f`, retrieved 2026-12-13. On 2026-12-13 NIST's key-management page said the final "is currently being reviewed internally" |
| Read | Rev 2: Tables 1, 2, 4, 5 and 8 with their notes. SP 800-57: §5.6.1.1 and Table 2. Rev 3 ipd: the summary of changes, Table 3 (signatures) and its notes, and every line that names 2030 |
| Not read | Rev 2: Tables 3, 6, 7 and 9 in detail (RNG, key wrap, KDF, MAC); the appendix. SP 800-57: everything outside §5.6.1. Rev 3 ipd: everything outside the parts above |

## 1. Dates: what "after YEAR" means

- Rev 2 writes a status pair as "Deprecated through 2023 / Disallowed after 2023", and its text says the same row is disallowed "after December 31, 2023" (Table 1, three-key TDEA).
- So **"after YEAR" starts on 1 January of the next year.** The Rev 3 draft uses the same convention (its notes to Table 3).
- This confirms the Reading in [nist-ir-8547.md](nist-ir-8547.md) §1: IR 8547's "deprecated after 2030" starts on 2031-01-01, and "disallowed after 2035" on 2036-01-01.

## 2. Security strength by key size (SP 800-57 Table 2)

| Strength | FFC (DSA, DH, MQV) | IFC (RSA) | ECC (ECDSA, EdDSA, ECDH, MQV): size of n |
|---|---|---|---|
| 80 | L = 1024 | k = 1024 | 160-223 |
| 112 | L = 2048 | k = 2048 | 224-255 |
| 128 | L = 3072 | k = 3072 | 256-383 |
| 192 | L = 7680 | k = 7680 | 384-511 |
| 256 | L = 15360 | k = 15360 | 512+ |

- Under 112 bits is no longer approved for applying protection to federal information (text after Table 2).
- The table's footnote: quantum computing will change these estimates significantly.

## 3. Under 112 bits: disallowed (Rev 2)

| Use | Rule | Where |
|---|---|---|
| Signature generation | Under 112 bits is **disallowed**: RSA with n under 2048 bits, ECDSA with n under 224 bits, DSA other than (2048, 224), (2048, 256), (3072, 256) | Table 2 |
| Signature verification | Under 112 bits is **legacy use** only, down to the lowest sizes FIPS 186 ever approved | Table 2 |
| DH and MQV (SP 800-56A) | Under 112 bits is **disallowed**: finite field with p under 2048 bits, elliptic curve with n under 224 bits | Table 4 |
| RSA key agreement and key transport (SP 800-56B) | n under 2048 bits is **disallowed** | Table 5 |

- **Generation and verification can't be told apart** from a configuration or a certificate. A record that flags a weak key size says "disallowed for generation and key establishment; legacy use only for verifying".

## 4. Other rows that bind today (Rev 2)

| Algorithm | Status | Where |
|---|---|---|
| Two-key TDEA encryption | Disallowed (decryption: legacy use) | Table 1 |
| Three-key TDEA encryption | Deprecated through 2023, **disallowed after 2023** (decryption: legacy use) | Table 1 |
| SKIPJACK encryption | Disallowed | Table 1 |
| AES-128, AES-192, AES-256 | Acceptable | Table 1 |
| SHA-1 for signature generation | **Disallowed**, except where NIST protocol guidance allows it | Table 8 |
| SHA-1 for signature verification | Legacy use | Table 8 |
| SHA-1 for other uses | Acceptable (Rev 2). IR 8547 Table 8 note 4 since then: deprecated for all uses, disallowed in FIPS-validated modules after 2030 | Table 8 |
| SHA-2 and SHA-3 | Acceptable for all hash uses | Table 8 |

## 5. The Rev 3 draft: what changes, if it is published as drafted

Not in force, so **no record cites it**. Tracked so A-04 is re-checked when the final appears.

- 112-bit classical signatures and key establishment are acceptable through 2030 and deprecated after; no step to 128 bits. This agrees with IR 8547.
- **DSA signature generation is disallowed** at every strength; verification is legacy use (Table 3). Rev 2 still accepts DSA at 112 bits.
- SHA-1 and the 224-bit hashes (SHA-224, SHA-512/224, SHA3-224) are deprecated through 2030 and **disallowed after 2030 for applying protection** (summary of changes; §11).
- Block ciphers and hashes move to 128-bit strength on 2031-01-01 (summary of changes).

## What Ferrolith takes from it

| Use | Where |
|---|---|
| Weak sizes disallowed now: RSA and DH or DSA under 2048 bits | A-04, pack `nist-sp-800-131a` |
| Two-key and three-key TDEA encryption disallowed (the registry has one id, `3des`) | A-04 |
| SHA-1 in signatures disallowed | A-04 |
| ECDSA and ECDH under 224 bits disallowed | **Not encoded:** such curves reach facts as generic ids with `params.curve` (A-50), which records cannot match yet (QUEUE A-70) |
| Table 5 PKCS#1 v1.5 key transport; Table 2 DSA (L, N) pairs; Tables 3, 6, 7 and 9 | **Not encoded** ([packs/README.md](../../packs/README.md) known gaps) |
| The Rev 3 draft (DSA generation, 224-bit hashes, 2031 symmetric step) | Not encoded until final; re-check A-04 then |
