# fx-x509

X.509 certificates, read from the file's bytes alone with a strict, bounded DER reader and no crypto library. QUEUE B-01a. Track B. Keys and CSRs are B-01b.

## What is read

| Files | How |
|---|---|
| Any text file with a certificate PEM label (`CERTIFICATE`, `X509 CERTIFICATE`, `TRUSTED CERTIFICATE`), in any encoding: PEM is ASCII, so the file need not be UTF-8 | Every block, RFC 7468. Whitespace between base64 lines is skipped, and so are `\n` and `\r` escapes and the seams between string literals (`"…" +` then `"…"` in JS, Go and Java; `"…" "…"` in Python and C), so a certificate inside source code is read too |
| A binary file named `*.der`, `*.cer`, `*.crt` or `*.cert` that starts like a certificate (RFC 5280 §4.1: a SEQUENCE holding a SEQUENCE that opens with a version or a serial number) | The first certificate. A key named `.der` is not a certificate (B-01b reads keys) |

## Facts per certificate

All at the certificate's range (its PEM block, or its DER element), joined on `cert-sha256`: the lowercase hex SHA-256 of the DER, exactly `Digest256::to_hex()`, which is what `openssl x509 -fingerprint -sha256` prints (ADR-0009 §3).

| Fact | Fields |
|---|---|
| `certificate` | `sha256`, `format` (`pem`/`der`), `not_before`, `not_after`, `basic_constraints` (`cA` as written, `pathLenConstraint`), `self_issued`, `mtc_proof`, `mtc_authority`. Never the subject or issuer names |
| `crypto-use`, `cert-field = subject-public-key` | RSA with `key-bits` (the modulus); DSA and DH with `key-bits` (p); EC as `ecdsa-<curve>` from namedCurve, or generic `ecdsa` when the curve cannot be read; EdDSA, X25519, X448, ML-DSA, SLH-DSA, ML-KEM by OID |
| `crypto-use`, `cert-field = signature` | `rsa` with no `key-bits` (the size is the issuer's), generic `ecdsa`, `dsa`, or the algorithm the OID fixes (Ed25519, ML-DSA-65, …) |
| `crypto-use`, `cert-field = signature`, role `hash` | The signature's hash: SHA-1 to SHA-512, MD5; RSASSA-PSS's from its parameters (RFC 4055, SHA-1 when absent) |

**Roles.** keyUsage decides (RFC 5280 §4.2.1.3):
- any signing bit (digitalSignature, nonRepudiation, keyCertSign, cRLSign) → `digital-signature`;
- keyAgreement or keyEncipherment alone → `key-establishment`, and an EC key becomes `ecdh-<curve>`;
- dataEncipherment alone → `asymmetric-encryption`.

Without keyUsage, a signature algorithm's key can sign: `digital-signature`, at confidence `inferred`. X25519, X448, ML-KEM and DH keys are `key-establishment` whatever keyUsage says.

**Unresolved, never dropped:**
- an OID with no registry id is `unknown-oid`, with the OID as a parameter;
- `md2` and an MTC proof (`id-alg-mtcProof`) are `unsupported-syntax`, with their name;
- a validity that RFC 5280 §4.1.2.5 does not allow (no seconds, an offset, fractional seconds) gives no `certificate` fact. The uses are still written, and the file is listed `malformed` once every certificate in it has been read (agreed in the #28 review).

## Sources (checked 2026-12-04)

- **OIDs:** every one was checked against OpenSSL 3.5.9's own registry. `openssl list -public-key-algorithms` and `-signature-algorithms` give the dotted ids, and `openssl asn1parse -genstr OID:<oid>` names each number it knows. The output is saved in `ferrolith-workbench/evidence/2026-12-04-b01/`.
- **RFCs:** RFC 8017 App. C and RFC 4055 (RSA, PSS); RFC 3279 and RFC 5758 (DSA, ECDSA); RFC 5480 (curves); RFC 5639 (Brainpool); RFC 8410 (EdDSA, X25519). FIPS 203, 204 and 205 through NIST's CSOR arcs.
- **MTC:** `id-alg-mtcProof` (1.3.6.1.5.5.7.6.67) and `id-pe-mtcCertificationAuthority-SHA256` (1.3.6.1.5.5.7.1.38), from draft-ietf-plants-merkle-tree-certs-09 (ADR-0006 §5, assumption A-6). OpenSSL does not know them.
- **Times:** RFC 5280 §4.1.2.5: UTCTime years 50-99 are 19xx.

## Budgets and broken input (R12)

`max_bytes` before reading; `max_nodes` DER elements per file. The reader never recurses: a certificate's shape is fixed, so nesting is bounded by the code, and 100,000 nested SEQUENCEs are `malformed`, not a stack overflow.

DER is read strictly (X.690 §10). Refused:
- an indefinite length;
- a long-form length that fits the short form, or has a leading zero byte;
- a length past its parent;
- high tag numbers;
- a non-canonical OID.

A broken block is `malformed` at its BEGIN line, after every other certificate in the file has been read.

## Measurements

CENSUS

## Not verified

- `self_issued` compares the issuer and subject names byte for byte. RFC 5280 §7.1 also matches names that differ only in encoding, so such a root reads as not self-issued.
- Certificates inside PKCS#7 (`.p7b`), PKCS#12 (`.p12`, `.pfx`) and Java keystores: not read yet.
- Strings joined in other ways (a comment inside the seam, `concat()`, `join`, template interpolation) do not decode as one block. They are listed `malformed`, never silent.
- A DH key under PKCS#3's `dhKeyAgreement` OID (1.2.840.113549.1.3.1) instead of X9.42's `dhpublicnumber` (RFC 3279 §2.3.3) is `unknown-oid`, unresolved but kept.
