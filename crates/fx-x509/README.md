# fx-x509

X.509 certificates, keys and certification requests, read from the file's bytes alone with a strict, bounded DER reader and no crypto library. Track B. Two extractors:
- `x509-cert`: certificates, alone or inside PKCS #7 and CMS bundles (QUEUE B-01a, B-01c);
- `x509-key`: public and private keys, requests and OpenSSH keys (QUEUE B-01b; [below](#keys-and-requests-x509-key)).

## What is read

| Files | How |
|---|---|
| Any text file with a certificate PEM label (`CERTIFICATE`, `X509 CERTIFICATE`, `TRUSTED CERTIFICATE`), in any encoding: PEM is ASCII, so the file need not be UTF-8 | Every block, RFC 7468. A marker is `-----BEGIN <label>-----` or `-----END <label>-----` on one line, its label upper-case words; it may sit anywhere in a line, as in a source string. A certificate BEGIN opens a block and the next END with its label closes it, so a marker mentioned before a block never swallows it (OpenSSL's `PEM_read_bio` pairs them the same way). Two blocks joined on one dash run (`-----END CERTIFICATE-----BEGIN CERTIFICATE-----`) are both read. Between base64 lines these are skipped, so a certificate inside source code is read too: whitespace; the escapes `\n` and `\r`; `\` before a line break; JSON's `\/` (read as `/`); seams between string literals (`"…" +` then `"…"` in JS, Go and Java; `"…" "…"` in Python and C; `"…",` then `"…"` in a C array; `"…" .` in Perl and PHP; Python's `b`, `r` and `u` prefixes), with `//` comments and `\` continuations inside the seam; and a comment leader at a line's start (`*` in C and JSDoc blocks, `#`, `// `) |
| A binary file named `*.der`, `*.cer`, `*.crt` or `*.cert` that starts like a certificate (RFC 5280 §4.1: a SEQUENCE holding a SEQUENCE that opens with a version or a serial number) | The first certificate. A key named `.der` is not a certificate, nor is a request (its version is followed by a Name, not an AlgorithmIdentifier): `x509-key` reads both |
| A PKCS #7 or CMS bundle (B-01c): a `PKCS7` or `CMS` PEM block (RFC 7468 §§8-9) in any text file, or a binary file of any name that opens as a `signedData` or `signedAndEnvelopedData` ContentInfo (RFC 5652 §5.1, RFC 2315 §11) | Every certificate in its `certificates` set, in order. The container may be BER, as OpenSSL's `cms -stream` writes it (indefinite lengths); each certificate inside is read as DER, as above. Other certificate choices (attribute certificates, `other`) are passed over. Other content types (EnvelopedData, AuthEnvelopedData, data) hold no certificate list and give nothing |

## Facts per certificate

All at the certificate's range (its PEM block, or its DER element; a bundle's certificate at its bundle's PEM block, or at its own element in a binary bundle), joined on `cert-sha256`: the lowercase hex SHA-256 of the DER, exactly `Digest256::to_hex()`, which is what `openssl x509 -fingerprint -sha256` prints (ADR-0009 §3).

| Fact | Fields |
|---|---|
| `certificate` | `sha256`, `format` (`pem`/`der`; a bundle's certificate takes its bundle's encoding, since the schema has no `pkcs7` value, QUEUE A-74), `not_before`, `not_after`, `basic_constraints` (`cA` as written, `pathLenConstraint`), `self_issued`, `mtc_proof`, `mtc_authority`; schema 1.2: `version` (1 to 3, absent for another value) and `self_signed` (OpenSSL's `EXFLAG_SS`: self-issued, the authority key identifier points back, and the signature algorithm fits the key). Never the subject or issuer names |
| `crypto-use`, `cert-field = subject-public-key` | RSA (rsaEncryption, RSASSA-PSS, RSASSA-PSS with SHAKE, RSAES-OAEP, or X.500 id-ea-rsa `2.5.8.1.1`) with `key-bits` (the modulus); DSA and DH with `key-bits` (p); EC as `ecdsa-<curve>`, or `ecdh-<curve>` under id-ecDH, from namedCurve or from explicit parameters equal to that curve's own; generic `ecdsa` (or `ecdh`) for any other curve, named or explicit, with a namedCurve's OID as `curve` (A-50: P-192, P-224, the binary curves; `a1-flag-curves` flags it, ADR-0009 §2); EdDSA, X25519, X448, ML-DSA, SLH-DSA, ML-KEM, HSS, XMSS and XMSS^MT by OID |
| `crypto-use`, `cert-field = signature` | `rsa` with no `key-bits` (the size is the issuer's), generic `ecdsa`, `dsa`, or the algorithm the OID fixes if it signs (Ed25519, ML-DSA-65, HSS, …; an X25519, X448 or ML-KEM OID here is `unknown-oid`). A likely self-signed certificate's ECDSA signature is `ecdsa-<curve>`, its own subject key's curve, at confidence `inferred` (see below) |
| `crypto-use`, `cert-field = signature`, role `hash` | The signature's hash: SHA-1, SHA-224 to SHA-512, SHA-512/224, SHA-512/256, SHA3-224 to SHA3-512, SHAKE128 and SHAKE256 (RSASSA-PSS and ECDSA, RFC 8692), MD4, MD5, RIPEMD-160; RSASSA-PSS's from its parameters (RFC 4055 §3.1: SHA-1 when the hash field is absent). The parameters themselves are required: absent or `NULL` ones are `parse-error`, as OpenSSL prints them invalid |

**Roles.** keyUsage decides (RFC 5280 §4.2.1.3):
- any signing bit (digitalSignature, nonRepudiation, keyCertSign, cRLSign) → `digital-signature`;
- keyAgreement or keyEncipherment alone → `key-establishment`, and an EC key becomes `ecdh-<curve>`;
- dataEncipherment alone → `asymmetric-encryption`.

Without keyUsage, a signature algorithm's key can sign: `digital-signature`, at confidence `inferred`. X25519, X448, ML-KEM, DH and id-ecDH keys are `key-establishment` whatever keyUsage says. Some RSA OIDs limit the key (RFC 4055 §1.2, RFC 8692 §4.2): RSASSA-PSS keys only sign; an RSAES-OAEP key does key transport (`key-establishment`, also without keyUsage) or, with dataEncipherment, `asymmetric-encryption`. A role the key cannot play (Ed25519 with keyEncipherment, an RSASSA-PSS key with keyEncipherment, an RSAES-OAEP key with digitalSignature) is unresolved, `ambiguous`, and the certificates after it are still read. Bits the BIT STRING marks unused are not read; OpenSSL clears them.

**Self-signed certificates.** A signature's size or curve is its issuer's, which a certificate does not hold, so the signature is usually generic. A self-signed certificate is the exception: its issuer is its own subject key. This matters for ECDSA, which the pack judges by curve: a generic `ecdsa` signature is flagged as possibly off P-384, so before this rule every self-signed P-384 root was flagged on its own signature. Like OpenSSL, the crate takes a certificate as *likely* self-signed without verifying the signature (`EXFLAG_SS` in `ossl_x509v3_cache_extensions` and `X509_check_akid`, `crypto/x509/v3_purp.c` at OpenSSL fc9cc249):
- the issuer and subject names are equal;
- each field the authorityKeyIdentifier has points back at the certificate: its keyIdentifier equals the subjectKeyIdentifier (when both exist), its serial number equals the serial number, its first directoryName equals the issuer;
- the signature algorithm is the key's kind (an `ecdsa` signature under an EC key, `rsa` under RSA, `dsa` under DSA);
- neither key identifier is malformed (OpenSSL marks such a certificate invalid).

An ECDSA signature then carries the subject key's curve, `ecdsa-<curve>` for a registry curve, at confidence `inferred`, since the signature is not verified. RSA and DSA signatures stay as the OID gives them (`rsa` with no `key-bits`, `dsa`), proven: their size is judged at the issuer's certificate (ADR-0009 §3), here the certificate's own subject key, and an inferred size would only weaken a proven DSA finding. A re-keyed CA (same name, new key, AKID naming the old key) and a certificate signed with another algorithm keep the generic signature. This crate is stricter than OpenSSL once: a malformed key identifier never makes a certificate self-signed (OpenSSL marks that certificate invalid). A malformed key identifier never makes the certificate unreadable.

**Unresolved, never dropped:**
- an OID with no registry id is `unknown-oid`, with the OID as a parameter. That includes an EC key on the SM2 curve (1.2.156.10197.1.301), which signs with SM2, not ECDSA (GB/T 32918). id-ecMQV (1.3.132.1.13) is one: the registry names no MQV;
- EC parameters that are absent, NULL (`implicitlyCA`, which RFC 5480 forbids), unreadable, or over a field neither prime nor characteristic-two (OpenSSL cannot read that key) are `unsupported-syntax` (`ec-parameters`);
- a negative or zero RSA modulus or DSA or DH prime gives no `key-bits`; OpenSSL prints its size as if it were positive;
- `md2` and an MTC proof (`id-alg-mtcProof`) are `unsupported-syntax`, with their name;
- a validity that RFC 5280 §4.1.2.5 does not allow (no seconds, an offset, fractional seconds) gives no `certificate` fact. The uses are still written, and the file is listed `malformed` once every certificate in it has been read (agreed in the #28 review).

## Keys and requests (`x509-key`)

| Files | Format (`key-format`) | Read |
|---|---|---|
| `PUBLIC KEY` | `spki` | the key, as a certificate's subject key: RSA size, EC curve, DSA p, the algorithm by OID |
| `RSA PUBLIC KEY`, `RSA PRIVATE KEY` | `pkcs1` | the modulus's size |
| Any of these labels over another format's DER (a PKCS #8 key under `RSA PRIVATE KEY`) | what it holds | the label's format first, then the others, as Go's `crypto/tls` loads keys whatever the label |
| `PRIVATE KEY` | `pkcs8` | the key by its OID; an RSA modulus; a DH key's p (X9.42 or PKCS #3); an ML-DSA or ML-KEM key's encoding (`private-key-encoding`): RFC 9881 and RFC 9935's `seed`, `expanded` or `both`, or the pre-standard forms OpenSSL still reads, `bare-seed`, `bare-priv` and OQS's `oqskeypair`, each by its parameter set's sizes |
| `ENCRYPTED PRIVATE KEY` | `pkcs8-encrypted` | the scheme: PBES2 (PBKDF2 with its PRF hash, or scrypt; AES, 3DES, DES, RC2), PBES1 (DES or RC2 with MD2, MD5 or SHA-1) and PKCS #12's PBE (RC4, 3DES or RC2 with SHA-1). The key is `encrypted` |
| `EC PRIVATE KEY` | `sec1` | the curve, from the key's own parameters |
| `DSA PRIVATE KEY` | `openssl-dsa` | p's size |
| `RSA`, `EC` or `DSA PRIVATE KEY` with `Proc-Type: 4,ENCRYPTED` | as above | RSA or DSA without a size (EC is `encrypted`: the curve is inside); the `DEK-Info` cipher; MD5, which OpenSSL derives the key with (`EVP_BytesToKey`) |
| `CERTIFICATE REQUEST`, `NEW CERTIFICATE REQUEST` | `pkcs10` | as a certificate: the key, with the keyUsage its `extensionRequest` asks for, and the signature with its hash |
| `OPENSSH PRIVATE KEY` | `openssh` | each public key (in the clear); the cipher and KDF (`bcrypt`) when it has a passphrase, with an AEAD cipher's tag after the encrypted section |
| A line `<type> AAAA…` in any text file (`.pub`, `authorized_keys`, `known_hosts`, configuration, code) | `openssh` | `ssh-rsa`, `ssh-dss`, `ecdsa-sha2-nistp256/384/521`, `ssh-ed25519`, `ssh-ed448`, the `sk-` security keys, and the key of each `-cert-v01` certificate |
| A binary file named `.der`, `.key`, `.pk8`, `.p8`, `.pkcs8`, `.csr`, `.req` or `.p10`, not like a certificate, whose SEQUENCE opens with a version (INTEGER 0 or 1), with a SEQUENCE that opens with an OID or version 0, or holds exactly an RSA n and e (two INTEGERs, the second odd and at least 17) | each DER format above | the first format that reads whole. DH parameters (p and g = 2 or 5; or p, g, q), CRLs and OCSP requests are not accepted |

**Facts.** One `crypto-use` per key, and per algorithm of an encryption scheme:
- a key: `key-format`, `key-field` (`public-key` or `private-key`), and `key-bits` or the curve in the id, as for a certificate's subject key. Nothing states a key file's role, so a signature algorithm's key is `digital-signature`, inferred; OpenSSH keys sign (RFC 4252 §7), so theirs is proven;
- an encryption scheme: `key-field = encryption`, with `mode`, `key-bits` (RC2, RC4) or `hash` (PBKDF2's PRF);
- a request: `csr-sha256` (the hex SHA-256 of its DER) and `csr-field` (`subject-public-key` or `signature`). PKCS #10 §3 signs a request with its own key, so a signature of the key's kind carries that key's curve or size, `inferred`: it is not verified. Never the subject name.

**Secrets (ADR-0007 §3, Q-T5).** A private key's facts sit on its BEGIN line, or on a DER file's first element header, never on its key bytes: no record holds a digest of them, so nothing needs masking. A public key line's facts cover the type and the base64, never the comment (often `user@host`).

**Broken input.** A block or DER file no format reads is `malformed` at its start, after the rest of the file is read. A PKCS #8 key whose inner key cannot be read keeps its use from its OID (no size, or an unresolved encoding), and the file is listed. A PKCS #8 EC key whose inner ECPrivateKey names another curve is `ambiguous` (OpenSSL takes the inner curve, pyca refuses the key), and the file is listed. An OpenSSH line whose blob is its type and more, but cut short, is `malformed` at the type; one that holds only its type (documentation's `ssh-rsa AAAAB3NzaC1yc2E...`) is not a key. Every key, line and SSH key in a file costs budget, so a file of 2^32 claimed keys stops at `max_nodes`.

**Sources.** RFC 5280 §4.1.2.7, RFC 8017 App. A.1, RFC 5958, RFC 5915, RFC 2986 and RFC 2985 §5.4.2, RFC 8018 (PBES1, PBES2, PBKDF2), RFC 7914 (scrypt), RFC 7292 App. C (PKCS #12 PBE), RFC 1421/1423 (`Proc-Type`, `DEK-Info`); RFC 9881 §6 and RFC 9935 §6 (ML-DSA and ML-KEM private keys), FIPS 204 Table 2 and FIPS 203 Table 3 (sizes), OpenSSL's `EVP_PKEY-ML-DSA(7)` and `EVP_PKEY-ML-KEM(7)` (`input_formats`); PKCS #3 (`dhKeyAgreement`); OpenSSH `sshkey.c` (`authlen`), `PROTOCOL.key`, `PROTOCOL.u2f`, `PROTOCOL.certkeys`, RFC 4253 §6.6, RFC 5656 §3.1, RFC 8709 §4.

**Evidence (2026-12-14).**
- `probes/keys/`: 44 positive and 6 negative probes (`tests/key_probes.rs`), every field of every fact stated. OpenSSL 3.5.9 and `ssh-keygen` made them (`ferrolith-workbench/tools/gen-keys-b01b.sh`), and each expectation was checked against their own output (`openssl pkey -text`, `req -text`, `asn1parse`, `ssh-keygen -l`), saved in `ferrolith-workbench/evidence/2026-12-14-b01b/`.
- The ML-DSA-65 encodings come from OpenSSL's `ml-dsa.output_formats` (`seed-only`, `priv-only`, `seed-priv`, `bare-seed`, `bare-priv`, `oqskeypair`); ML-KEM-512 from `ml-kem.output_formats` (`seed-only`, `oqskeypair`).
- `tests/key_hostile.rs`: 100,000 nested SEQUENCEs, 3,000 blocks, 20,000 key lines, 2^32 claimed OpenSSH keys, lengths past the end, and a broken inner key.
- `private_key_facts_never_cover_the_key` checks every private-key fact's span.
- 38 hand mutants (`ferrolith-workbench/tools/mutants-b01b.mjs`), each applied alone against the key tests: all 38 caught. The first run left 5 alive (the PBKDF2 default, an SSH certificate's nonce, the PKCS #8 version, the key-line budget, the private-key span); each got a test.
- **Corpus census** (the 26-repository corpus, `fx scan`, then `ferrolith-workbench/tools/census-keys-b01b.mjs`): each of the 3,916 keys and requests found was decoded again on its own by OpenSSL 3.5.9 (`pkey`, `req`, `rsa`, `ec`, `dsa`) or `ssh-keygen -l`, and its algorithm, size and curve compared.
  - 3,729 agree, 0 disagree.
  - 126 are encrypted, so not compared.
  - 42 the oracle cannot read: 14 HSS public keys and 9 OpenSSH DSA keys (OpenSSL 3.5.9 and this `ssh-keygen` lack them), 3 of pyca's OpenSSH certificates `ssh-keygen` refuses by design (a DSA signer, an invalid certificate type, a broken signature key type), and 16 test vectors whose key values OpenSSL refuses (an all-ones X25519 point, an EC scalar out of range, a DSA key without parameters) while this crate reads only their structure.
  - 19 are unresolved here: 12 SM2 keys (`unknown-oid`, the registry has no SM2), 6 OpenSSH `ssh-mldsa44-ed25519` composite keys (`unsupported-syntax`), and pyca's `ec-inconsistent-curve2.pem` (`ambiguous`).
- **Malformed files:** 116, each checked. In 100, OpenSSL refuses the block too (documentation's `...`, blocks cut short, made-up keys); 11 are invalid keys `asn1parse` still reads (wrong versions, inconsistent curves, `AAAA` placeholders, a typo'd `Proc-Type`, a request attribute with no value, which RFC 2986 forbids); 5 are DER keys OpenSSL refuses, scripts with broken keys, or an OpenSSH line split across Python literals.
- **Certificates:** the PEM reader is shared. Against `main`'s build on the same corpus, `x509-cert` gains 21 certificates (in C comments and Perl strings; their SHA-256 fingerprints match OpenSSL's) and lists 12 fewer files: 9 requests named `.der` and the 3 files now read.

**Not verified, or not read yet:**
- Encrypted keys' iteration counts and salts.
- PKCS #12 (`.p12`, `.pfx`), Java keystores, PuTTY (`.ppk`) and RFC 4716 (`---- BEGIN SSH2 PUBLIC KEY ----`) files.
- `EC PARAMETERS` and `DH PARAMETERS` blocks: parameters, not keys.
- Recall is measured on keys the extractor found; a key in a shape it does not accept at all (below) is counted by no oracle.
- A bare PKCS #1 RSA public key in DER with e below 17 (e = 3) is not accepted: it is not told apart from DH parameters.
- The converse: PKCS #3 DH parameters in DER whose generator is odd and at least 17 (large generators exist, as in RFC 5114) are read as an RSA public key of p's size. A `.der` file of such parameters is rare; not measured.
- SM2 keys and OpenSSH's composite ML-DSA keys are unresolved: the registry has no id for them.
- Strings joined by `concat()`, `join`, interpolation or `/* */` comments, and SSH key lines split across string literals, are listed `malformed`.
- No key is checked against its own math (a modulus's factors, a point on its curve).

## Sources (checked 2026-12-04; hostile certificates 2026-12-11)

- **OIDs:** every one was checked against OpenSSL 3.5.9's own registry, and the signature and hash arcs against `crypto/objects/objects.txt` at OpenSSL fc9cc249: NIST `sigAlgs` 2.16.840.1.101.3.4.3.1 to 16 (DSA, ECDSA and RSA with SHA-2 and SHA-3), PKCS #1 `pkcs1 15` and `16` (SHA-512/224, SHA-512/256), NIST `nist_hashalgs` 2.16.840.1.101.3.4.2.1 to 12. Every signature OpenSSL's `crypto/objects/obj_xref.txt` pairs with an RSA, DSA or ECDSA key is named, including the OIW ones (`sha1WithRSA` 1.3.14.3.2.29 and others), MD4, RIPEMD-160 and MDC-2 with RSA, and OIW's `dsaEncryption-old` key (1.3.14.3.2.12, which OpenSSL aliases to DSA). A hash with no registry id (SHA-0, MDC-2, ECDSA's `with-Recommended` and `with-Specified`) is `unsupported-syntax` with its name, like MD2. GOST and SM2 signatures stay `unknown-oid`: the registry names neither. `openssl list -public-key-algorithms` and `-signature-algorithms` give the dotted ids, and `openssl asn1parse -genstr OID:<oid>` names each number it knows. The output is saved in `ferrolith-workbench/evidence/2026-12-04-b01/`.
- **RFCs:** RFC 8017 App. C and RFC 4055 (RSA, PSS, OAEP); RFC 3279 and RFC 5758 (DSA, ECDSA); RFC 5480 (curves, id-ecDH, id-ecMQV); RFC 5639 (Brainpool); RFC 8410 (EdDSA, X25519). FIPS 203, 204 and 205 through NIST's CSOR arcs.
- **OIDs OpenSSL does not name** (A-52, blind audit GA-27, checked 2026-12-11) are taken from their RFCs only. RFC 8692 §3: RSASSA-PSS with SHAKE128 and SHAKE256 (1.3.6.1.5.5.7.6.30, 31; also as keys, §4.2) and ECDSA with them (32, 33). RFC 9802 §4: HSS (1.2.840.113549.1.9.16.3.17), XMSS (1.3.6.1.5.5.7.6.34) and XMSS^MT (35), each one OID for the key and the signature. RFC 5480 §2.1.2: id-ecDH (1.3.132.1.12). OpenSSL 3.5.9 reads a certificate under each and prints the number; it decodes none of those keys except the ECDSA ones. It names id-RSAES-OAEP (`rsaesOaep`), MD4 (1.2.840.113549.2.4) and RIPEMD-160 (1.3.36.3.2.1).
- **MTC:** `id-alg-mtcProof` (1.3.6.1.5.5.7.6.67) and `id-pe-mtcCertificationAuthority-SHA256` (1.3.6.1.5.5.7.1.38), from draft-ietf-plants-merkle-tree-certs-09 (ADR-0006 §5, assumption A-6). OpenSSL does not know them.
- **Times:** RFC 5280 §4.1.2.5: UTCTime years 50-99 are 19xx.
- **Explicit EC parameters** (RFC 3279 §2.3.5, SEC 1 §C.2, checked 2026-12-11): `src/curves.rs` is generated by `ferrolith-workbench/tools/gen-ec-explicit-table.mjs` from `openssl ecparam -name <curve> -param_enc explicit -text`. A key matches a curve only when p, a, b, the order and the generator all equal its own. The generator may be uncompressed, compressed or hybrid; for the last two, the parity of y is checked too. The unit tests read OpenSSL's explicit P-256 parameters and one-number edits of them, and `openssl ecparam -check_named` agrees on each.
- **id-ea-rsa** (`2.5.8.1.1`): OpenSSL names it `rsa` (`openssl asn1parse -genstr OID:2.5.8.1.1`) and reads its key as RSA (`openssl x509 -text`, on `test/certs/root-cert-rsa2.pem` in the corpus).
- **Hostile certificates** (A-46, checked 2026-12-11): OpenSSL at fc9cc249 refuses an empty BIT STRING or more than 7 unused bits and clears the unused ones (`ossl_c2i_ASN1_BIT_STRING`), a BOOLEAN that is not one octet (`asn1_ex_c2i`) and an empty INTEGER (`ossl_c2i_ASN1_INTEGER`); it marks a repeated extension invalid (`ossl_x509v3_cache_extensions`) and fails a certificate whose inner and outer signature algorithms differ (`X509_ALGOR_cmp` in `ossl_x509_verify_ex`). RFC 4055 §3.1 requires RSASSA-PSS parameters on a signature.

## Budgets and broken input (R12)

`max_bytes` before reading; `max_nodes` DER elements per file. The reader never recurses: a certificate's shape is fixed, so nesting is bounded by the code, and 100,000 nested SEQUENCEs are `malformed`, not a stack overflow.

DER is read strictly (X.690 §10). Refused:
- an indefinite length;
- a long-form length that fits the short form, or has a leading zero byte;
- a length past its parent;
- high tag numbers;
- a non-canonical OID, or one over 64 bytes. An arc may be any size (ITU-T X.667's `2.25.<UUID>` is 128 bits): it is written in full, as OpenSSL prints it;
- a BOOLEAN that is not one octet, an empty INTEGER, an empty BIT STRING or one with more than 7 unused bits (X.690 §8.2, §8.3, §8.6), as OpenSSL refuses each.

A certificate OpenSSL refuses or marks invalid is `malformed` too:
- an element more in any SEQUENCE read, or one out of order;
- an extension twice (RFC 5280 §4.2);
- inner and outer signature algorithms that differ (§4.1.1.2);
- a basicConstraints with more in it.

**Bundles** (B-01c) are walked as BER, iteratively: each element costs one of `max_nodes`, so 200,000 nested indefinite lengths stop at the budget, not the stack. Refused: an indefinite length on a primitive (X.690 §8.1.3.2), tag 0 where an element must be, high tag numbers, a length past its parent, a missing or misplaced `signerInfos`, and anything after it. A bundle that breaks, a certificate in it that does not read, or bytes after the bundle list the file `malformed` (at the block's BEGIN line, or byte 0 of a binary file); every certificate that reads is still written.

A broken block is `malformed` at its BEGIN line, after every other certificate in the file has been read. So is a certificate BEGIN that opens no block: another BEGIN comes before its END, its END has another label, or no END follows. The file is listed at the first such line, and every block in it is still read.

`tests/data/hostile/` holds one certificate per case: made by OpenSSL 3.5.9, edited as DER, with OpenSSL's verdict on each (`x509 -text`, `-pubkey`, `verify`) as the oracle. `ferrolith-workbench/tools/gen-x509-hostile-a46.mjs` makes them (blind audit GA-10, GA-15, GA-23, GA-28), and `gen-x509-oids-a52.mjs` the `oid-*` ones (GA-27), and `gen-x509-curves-a50.mjs` the `curve-*` ones (GA-13), unedited.

## Measurements

**Recall census, 2026-12-11** (Track B's method: every PEM block and DER file in the corpus that Node's `X509Certificate` can read is checked against this crate's facts; OpenSSL 3.5.9 decides every disagreement). Rerun for A-47; 19 corpus repositories in two tiers. For A-47 the Node side finds blocks with A-47's rules, written again as regular expressions. The tool and its outputs are in the private workbench, not in this repository.

| Tier | Files with certificates | Blocks | Node read | Agree with a fact | Node read, no fact | Disagreements |
|---|---|---|---|---|---|---|
| Small: 8 repositories | 134 | 206 | 204 | 203 | 1, in a file listed `malformed` (excused) | 0 |
| Full: 11 repositories (OpenSSL, pyca, Boulder, Keycloak, strongSwan …) | 1,284 | 1,737 | 1,627 | 1,615 | 11, in files listed `malformed` (excused) | 1, explained below |

- **A-50 (rerun on both tiers; the comparison now requires a generic id, not `?`, for a curve outside the registry):** the same as A-52 but two keys, unresolved before and generic `ecdsa` now: OpenSSL's `65-test_cmp_protect_data/Intermediate_CA.crt` (P-192) and `smime-certs/smec2.pem` (K-283), the curves OpenSSL 3.5.9 names for each. SM2 keys stay unresolved.
- **A-52 (rerun on both tiers):** the same as A-47 but one certificate, which gains a fact: OpenSSL's TPM 1.2 endorsement-key certificate in `x509_test.c`, keyed under id-RSAES-OAEP. It now reads as RSA 2048, where it was unresolved. OpenSSL's own test expects RSA of at least 2048 bits, and its modulus is 2048 bits. Node cannot decode the key, so the census leaves it unchecked.
- **A-47 reads 24 more certificates** (1,440 to 1,464 facts) and lists 6 fewer files (78 to 72):
  - 23 are C string arrays in OpenSSL's tests (`crltest.c`, `ocsptest.c`, `x509_internal_test.c` and four more), 1 is in pyca's docs.
  - The one disagreement is `kRSAModulusNeg` in `x509_internal_test.c`: a negative RSA modulus. This crate reads RSA with no size (A-46); Node says 512 bits. OpenSSL's own test expects `X509_get_pubkey` to fail on it (`EVP_R_DECODE_ERROR`), so this crate matches OpenSSL.
  - The new excused certificate is OpenSSL's duplicate-extension test input (`EXFLAG_DUPLICATE`), refused as in A-46.
- **A-46 lists 8 certificates `malformed` that were read before.** Each one can never verify:
  - 7 have inner and outer signature algorithms that differ: pyca's `mismatch_inner_outer_sig_algorithm.der` and three `rsa_pss_cert_*` vectors; SSLeay's 1995 `v1_cert.pem` (inner `md5WithRSAEncryption`, outer bare `md5`) and its copy in pyca's `ops.rs`; forge's certificate relabeled PSS "in the outer (unsigned) signatureAlgorithm only". OpenSSL fails them in `ossl_x509_verify_ex` (`X509_ALGOR_cmp`).
  - 1 has basicConstraints twice: pyca's `two_basic_constraints.pem`. OpenSSL marks it invalid.
- The other 3 excused certificates were excused before: their validity or PEM padding is refused.

- **Agreement** means the same certificate (SHA-256 fingerprint) in the same file, the same `not_after`, `ca` whenever Node says CA, and the same key family, size or curve. For 19 keys Node cannot name (X9.42 DH, SM2), the key is not compared.
- **Curves outside the registry are generic ids (A-50).** P-192 (`prime192v1`) and `sect283k1` name curves the registry does not hold, so the key is generic `ecdsa` or `ecdh`, never compliant (ADR-0009 §2). OpenSSL 3.5.9 confirms each curve. The census counts that as agreement only when Node cannot name a registry curve either, so a registry curve lost to a generic id still shows as a disagreement. SM2 keys stay unresolved, and Node cannot name them.
- **Rust reads 3 certificates that Node and OpenSSL 3.5.9 both refuse:** pyca test vectors with malformed names (`invalid_utf8_common_name.pem`, `long-form-name-attribute.pem`, `name_attribute_unsupported_tag.pem`). Their keys (RSA 2048, RSA 2048, ECDSA P-256) and dates are intact, so they stay in the inventory.
- **45 blocks Node cannot read are not certificates:** encrypted or unusual PKCS#8 keys, DH and DSA parameters, OCSP requests and responses, CMS messages, SCT pre-certificates and PKCS#7 bundles. Keys are B-01b; the certificates inside PKCS#7 bundles (`amazon-roots.der`, `authenticode.der`) are read since B-01c.
- **Mutation:** B-01a: 50 of 52 hand mutants of this crate are caught (not rerun after A-37); the other 2 are equivalent, each with the reason in the tool (an indefinite length is refused by the short-form check at the same byte; no role reads `keyUsage` bit 8, `decipherOnly`). A-37: 20 of 20 hand mutants of the self-signed test, the key identifiers and the OID tables are caught. A-46: 34 of 34 hand mutants of the hostile-certificate checks are caught, and the four new hostile tests fail on the code before A-46. A-47: 29 of 29 hand mutants of the PEM markers, pairing and source-code idioms are caught. The first run left 8 alive: 6 got a test, 1 (a skipped escaped CRLF) was equivalent, so its code was simplified away, and 1 showed two blocks joined on one dash run dropped in silence, now read. A-52: 30 of 30 hand mutants of the OID decoder, the OID tables and the key-role limits are caught. The first run left 2 alive, the SHAKE128 RSASSA-PSS signature and the RIPEMD-160 hash, mapped but untested; both are tested now. The two new hostile tests fail on the code before A-52. A-50: 4 of 4 hand mutants of the generic-curve path (the SM2 exception, the `curve` parameter, the family) are caught, and the new hostile test fails on the code before A-50. B-01c: 22 of 22 hand mutants of the BER walker, the bundle reader and its wiring are caught; the first run left 6 alive (three header rules, a missing `signerInfos`, bytes after a bundle, a PEM bundle's span), and each got a test. A-59 ran cargo-mutants on the whole crate: 556 mutants, 41 alive at first; after the A-59 tests, 11 remain, each shown to change nothing ([MUTATION](../../docs/MUTATION.md)).
- **Bundle census (B-01c, 2026-12-14):** every PKCS #7 or CMS bundle in the 26-repository corpus, found by content (a `PKCS7` or `CMS` PEM block, or a file opening with the `signedData` OID), against OpenSSL 3.5.9's `pkcs7 -print_certs` and `cms -cmsout -print`. 39 bundles:
  - 22 hold certificates, 28 in all; this crate gives the same 28 SHA-256 fingerprints;
  - 14 hold none, by both readings: enveloped, encrypted, authenticated and auth-enveloped data, signed data with no certificates, and OpenSSL's crash test below;
  - 1 is AES-GCM EnvelopedData that `pkcs7` cannot load; `cms` names its type, and this crate gives nothing;
  - 2 are examples cut short in OpenSSL's man pages; both refuse them, and the files are listed `malformed`.
  - Against the B-01b build on the same corpus: 28 more `certificate` facts (2,439 to 2,467), no other fact changed, 4 more files listed. Two are the man pages; `test/pkcs7-1.pem` ends in an encoding error (`openssl asn1parse` stops on it; its one certificate is still read and agrees); `25-test_pkcs7_data/malformed.pkcs7` is OpenSSL's crash test, a `signedData` OID with no content.
  - Probes (6): DER and PEM `crl2pkcs7` bundles, a BER `cms -sign -stream` message, a `CMS` PEM label, a `signedAndEnvelopedData` built from the DER bundle (OpenSSL reads both certificates), and EnvelopedData (nothing).
- **On real repositories (2026-12-12, A-58 run):** 2,432 `certificate` facts in the 26-repository corpus, of 27,019 facts in all. When this crate joined the pipeline (A-38, 2026-12-11), no earlier fact was lost and the outputs were byte-identical at 16 and 5 threads.

## Not verified

- No signature is verified. A certificate that passes the likely-self-signed test but was signed by another key of the same kind (a broken or forged signature) is still taken as self-signed, as OpenSSL's test takes it; that is why such a signature use is `inferred`, never `proven`.
- `self_signed` differs from OpenSSL 3.5.9 in three known ways. The full-corpus census (1,616 certificates) found the second and third:
  - a key OpenSSL cannot decode (HSS, XMSS, or an EC point off its curve, which this crate does not check; the auditor's case `x509-ecdh-self-issued-sig-upgrade`): OpenSSL never marks such a certificate self-signed; this crate does when the OIDs agree.
  - DSA with SHA-384 or SHA-512 (2 OpenSSL test roots): 3.5.9 does not mark them, though their signatures verify. The source at fc9cc249 lists both in `obj_xref.txt`, so this crate follows the source.
  - a certificate whose extensions OpenSSL finds invalid (pyca `malformed-san.pem`): OpenSSL gives no verdict. This crate does not read subjectAltName, so it judges such a certificate on the rest.
- fx-assess does not model the keyUsage test in OpenSSL's `check_ca`: a self-signed version 1 certificate whose keyUsage lacks keyCertSign still counts as a CA.
- Names compare as OpenSSL's `X509_NAME_cmp` compares them (schema 1.2, `src/name.rs`): string values in any of the seven string types, case-folded for ASCII only, with whitespace trimmed and collapsed. Like OpenSSL, a non-ASCII letter compares as written, so `É` and `é` differ.
- Certificates inside PKCS #12 (`.p12`, `.pfx`) and Java keystores: not read yet.
- A bundle's own algorithms are not read: its signers' digest and signature algorithms, and EnvelopedData's key transport and content encryption (QUEUE A-75).
- A certificate inside a bundle written in BER rather than DER is `malformed`, as the strict reader above refuses it; whether OpenSSL reads one was not checked. No bundle in the corpus holds one.
- Strings joined in other ways (a `/* */` comment inside the seam, `concat()`, `join`, template interpolation) do not decode as one block. They are listed `malformed`, never silent.
- A BEGIN marker written as plain text (Kubernetes' `certreload_test.go` searches for `"-----BEGIN CERTIFICATE-----"`) looks the same as a cut block. Such a file is listed `malformed`, and its certificates are still read.
- OpenSSL 3.5.9 cannot decode HSS, XMSS, XMSS^MT, RSAES-OAEP or id-ecDH keys, so no oracle checks their key bytes. No size is reported for the hash-based keys.
- A generic id's `curve` is the namedCurve OID only; explicit parameters of a curve outside the registry carry none.
