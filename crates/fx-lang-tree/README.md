# fx-lang-tree

Source languages read with tree-sitter ([ADR-0012](../../docs/adr/0012-source-parsers.md), decision 3), as `crypto-use` and `protocol-setting` facts. Beta.

- [Java](#java) (QUEUE B-07b, B-07e): the Java Cryptography Architecture (JCA), TLS (JSSE), key stores, Bouncy Castle, JWT names.
- [Python](#python) (QUEUE B-07c): `hashlib`, `hmac`, `ssl`, `cryptography`, PyCryptodome.
- [Go](#go) (QUEUE B-07d): `crypto/...`, `golang.org/x/crypto`, Cloudflare's CIRCL.

A file is at most 1 MiB: tree-sitter's memory reaches 461 bytes per source byte on hostile input. A larger file is listed `too-large`. Budgets (R12): `max_bytes`, and `max_nodes` over the walk and every lookup. Nothing recurses on the depth of the source.

# Java

## Files

`.java`, text, holding `getInstance` with `security`, `crypto` or `ssl`; or a library, a method or a property named below.

## What is read

### JCA

`X.getInstance("name")`, with or without a provider:

| Package | Classes |
|---|---|
| `java.security` | `MessageDigest`, `Signature`, `KeyPairGenerator`, `KeyFactory`, `AlgorithmParameterGenerator` |
| `javax.crypto` | `Cipher`, `Mac`, `KeyGenerator`, `SecretKeyFactory`, `KeyAgreement`, `KEM`, `KDF` |

Names follow JDK 25 (`KnownOIDs.java` at `jdk-25-ga`) and Java's standard algorithm names, without case: transformations, `<digest>with<encryption>`, password-based names, the post-quantum sets.

### TLS (JSSE)

| Code | Fact |
|---|---|
| `SSLContext.getInstance("TLSv1.2")` | `max-version`, `inferred`: it limits what clients of the context offer. A server made from it still accepts every version of the JDK |
| `SSLContext.getInstance("TLS")`, `"SSL"`, `"DTLS"`, `"Default"` | None: the JDK's settings decide |
| `setEnabledProtocols`, `setProtocols`, `setEnabledCipherSuites`, `setCipherSuites`, `new SSLParameters(…)` | `versions` or `cipher-suites`, as listed |
| `setNamedGroups` | One `crypto-use` per group |
| `System.setProperty` of `https.protocols`, `https.cipherSuites`, `jdk.tls.{client,server}.{protocols,cipherSuites}`, `jdk.tls.namedGroups` | The same, `inferred` |

- A list written at the call, on an `SSLSocket`, `SSLServerSocket`, `SSLEngine` or `SSLParameters`, is `proven`. Read through a variable, partly unknown, or on another object, it is `inferred`.
- On an object of another type, `setProtocols("smtp")` gives no fact: only names of TLS count. `setEnabledProtocols(x)` with an unknown `x` is stated only in a file that imports `javax.net.ssl`.
- `"SSLv3"` as a context is SunJSSE's alias of TLS 1.0. `SSLv2Hello` enables no version.

### Key stores

The type implies what protects the store; the file does not write it, so it is `inferred` and `library-default` (JDK 25: `JavaKeyStore`, `JceKeyStore`, `KeyProtector`).

- `JKS`: SHA-1. `JCEKS`: SHA-1, and 3DES-CBC with a key from MD5.
- `PKCS12`, `PKCS11`, the Windows and macOS stores, `getDefaultType()`: no fact. Another type is unresolved, with its name.

### Bouncy Castle, by its own classes

Names follow `bcgit/bc-java` at `r1rv87`: engines, modes, paddings, digests, MACs, key generators, agreements, signers, KEMs, the static `SCrypt` and `BCrypt`, and the content signer builders.

- **One use, one fact.** `new PaddedBufferedBlockCipher(new CBCBlockCipher(new AESEngine()))` is AES in CBC, at the outermost object. The digest of an HMAC, a KDF or a signer is its `hash` parameter.
- A buffer around a cipher without a mode is ECB. A cipher alone has an unknown mode.
- A class outside the registry is unresolved, with its name and, where its kind is clear, its role.

### JWT names

Constants of jjwt, Nimbus and Spring Security (`SignatureAlgorithm.RS256`), `inferred`: one may be compared with and not used. Auth0's `Algorithm.HMAC256(…)` makes one, so it is `proven`. `none` and `dir` name no algorithm.

## How sure

| The class | Confidence |
|---|---|
| `import javax.crypto.Cipher`, or the full name at the call | `proven` |
| `import javax.crypto.*`, or a static import | `inferred`: a class of the file's package, or an inherited method, would win |
| A variable in the file has the class's name | `inferred` |
| No import; or the file declares or imports another class of that name | no fact |
| The file has a syntax error, or the node budget ran out | at most `inferred`, and the file is listed |

| The name | Result |
|---|---|
| A string, a constant of the same file, or both joined with `+` | read |
| A constant reached through a class that extends another | read, `inferred`: an inherited field or type would hide it |
| A constant of a type that is not in scope at the use (JLS 6.3) | unresolved, `unresolved-import` |
| A parameter, a call, a variable written again, a field another file can write | unresolved, `dynamic-value` |
| A field with the name of a pattern variable declared earlier in the block | unresolved, `dynamic-value`: the pattern's scope depends on the control flow |
| A constant of another file | unresolved, `unresolved-import` |
| A string with an escape, a text block, a name outside the registry | unresolved, `unsupported-syntax`; the fact keeps an unregistered name |

**Key sizes** come from the generator's one `initialize` or `init`: an integer, `ECGenParameterSpec`, `RSAKeyGenParameterSpec`, `DHGenParameterSpec` or `NamedParameterSpec`. They are `inferred`, since the order of the statements is not checked. A variable given two generators, or sized twice, has no size (`ambiguous`).

- An EC key gives two `candidate` facts, ECDSA and ECDH.
- A digest outside the registry (`MD2withRSA`) is an unknown `hash`, never left out. `NONEwithRSA` states none.
- `Cipher.getInstance("AES")` has the mode ECB, marked `library-default`: SunJCE's, which the file does not state.

An expression over 4 KiB is not read, and the fact points to the method's name.

## Evidence

- **Probes:** `probes/java/`, 24 positive and 8 negative, every field of every fact stated.
- **Corpus,** 2026-12-20: Keycloak, Spring Boot and strongSwan, 17,618 `.java` files. Two independent oracles, each with its own lexer and regexes:
  - JCA (workbench `tools/oracle-java-b07b.mjs`): the same 196 calls, 0 missing, 0 extra, 0 with another name. 138 have a known name; 58 are dynamic or from another file.
  - TLS, key stores, Bouncy Castle and JWT (`tools/oracle-java-b07e.mjs`): the same 101 places, 0 missing, 0 extra, 0 with another value. It also finds 36 that rightly state nothing, and 5 setters of Spring's and Tomcat's own classes, read by hand.
- **Where:** 43 of those 101 are unresolved, most often a key store's type from a variable. No corpus file sets a TLS property or named groups, calls Auth0, or uses a Bouncy Castle mode: those rest on probes.
- **Parse failures,** tree-sitter-java 0.23.5: 2 of the 678 files parsed. Both use a type annotation on an array (`byte @Nullable []`), valid Java the grammar does not know.
- **Hostile input:** 33 shapes of 900 KB on a 1 MiB stack, the slowest 3.5 s (release).
- **Speed,** median of 5 warm scans against the build before B-07e: Keycloak 1.41 s, from 1.17 s; Spring Boot 1.41 s, from 1.47 s (noise).
- **Mutants:** 135 written by hand, 135 caught; 20 only after a second round of probes (workbench `tools/mutate-java-b07b.mjs`, `tools/mutate-java-b07e.mjs`).

## Not covered yet

- TLS: `setSignatureSchemes`, `jdk.tls.ephemeralDHKeySize`, `Security.setProperty`; the TLS builders of Netty, OkHttp and Apache HttpClient.
- `SecureRandom`, `AlgorithmParameters`, Tink, `jose4j`, Bouncy Castle's FIPS API. Kotlin and Scala.
- JWT constants that are imported statically, a project's own table of them (Keycloak's `Algorithm`), `JWSAlgorithm.parse`.
- Constants of other files, method return values, `switch` and `?:` values.
- The parser's memory is not charged against `--memory-budget` (ADR-0012 asks for it); the size cap bounds each file.

# Python

## Files

`.py` and `.pyw`, UTF-8, holding one of `hashlib`, `hmac`, `cryptography`, `Crypto`, `PROTOCOL_`, `TLSVersion`.

## What is read

| Library | Calls |
|---|---|
| `hashlib`, `hmac` | Every constructor, `new`, `file_digest`, `getattr(hashlib, …)`, `pbkdf2_hmac`, `scrypt`; `hmac.new`, `HMAC`, `digest` |
| `ssl` | `PROTOCOL_TLSv1` and its like; `minimum_version` and `maximum_version` |
| `cryptography` at `89718e6` | `Cipher`, the AEAD classes, `Fernet`, hashes, MACs, KDFs, key wrap, HPKE suites; RSA, DSA, DH, EC, Edwards and Montgomery keys, ML-KEM, ML-DSA, the paddings |
| PyCryptodome, as `Crypto` or `Cryptodome` | `Cipher`, `Hash`, `PublicKey`, `Signature`, `Protocol.KDF` |

- **One use, one fact.** The hash of an HMAC, a KDF, `ECDSA` or OAEP is its `hash` parameter, and the algorithm of `Cipher` is the cipher's. Neither is a second fact.
- `hashlib.sha256` passed on without a call is a use, `inferred`.
- An EC key gives two `candidate` facts, ECDSA and ECDH; `DSS` gives ECDSA and DSA. An RSA key has no role.
- PyCrypto's and PyCryptodome's defaults (ECB, HMAC with MD5, SHA-1 in PBKDF2 and OAEP) are marked `library-default`.
- An HPKE hybrid KEM has no registry id yet: unresolved, with its name.

## How sure

| The name | Result |
|---|---|
| An import leads to the API, by Python's scope rules | `proven` |
| The name has a second meaning (`except ImportError: x = None`), or a module name and any `import *` | `inferred` |
| Only `import *` of one of these libraries can bring it | `inferred` |
| A TLS limit: the type of the object is not known | `inferred` |
| The file has a syntax error, or the node budget ran out | at most `inferred`, and the file is listed |

A string, an integer or an algorithm object may come through variables that are bound once. Bound twice, a parameter, an f-string, or computed: unresolved, `dynamic-value`. From another module: `unresolved-import`. Another module can still rebind a name of this one; that is not checked.

## Evidence

- **Probes:** `probes/python/`, 13 positive and 5 negative, every field of every fact stated.
- **Corpus,** 2026-12-20: 7 repositories, 22,591 Python files. An independent oracle (CPython 3.13's own parser and compiler scope tables, workbench `tools/oracle-python-b07c.py`) finds the same 2,237 uses: 0 missing, 0 extra, 0 with another API name. 577 values the calls state (algorithm, hash, mode, curve, key size) agree too.
- **Where:** 2,104 of those uses are in pyca/cryptography itself, mostly its tests. No corpus repository uses PyCryptodome: that part rests on probes and unit tables.
- **Parse failures,** tree-sitter-python 0.25.0: 1 file, a type parameter with a default (`class A[T = B]`, Python 3.13).
- **Hostile input:** 35 shapes of 900 KB on a 1 MiB stack, the slowest 2.4 s (release).
- **Mutants:** 70 written by hand, 70 caught (workbench `tools/mutate-python-b07c.mjs`).

## Not covered yet

- `ssl`: `set_ciphers`, `OP_NO_*`, curves, `MINIMUM_SUPPORTED`.
- `cryptography`: PKCS#7 and #12, certificate builders, keys built from numbers, one-time passwords.
- `PyJWT`, `python-jose`, `authlib`, PyNaCl, pyOpenSSL, Paramiko, `secrets` and `random`.
- Constants of other files, attributes of `self`, return values.

# Go

## Files

`.go`, holding an import path of `crypto`, `golang.org/x/crypto/` or `cloudflare/circl/`.

## What is read

| Library | Calls and values |
|---|---|
| `crypto/...`, Go 1.27.5 | Hashes, HMAC, HKDF, PBKDF2; block ciphers and their modes; RSA, DSA, ECDSA, ECDH, Ed25519; ML-KEM, ML-DSA, HPKE |
| `crypto/tls` | `MinVersion`, `MaxVersion`, lists of `CurveID`, lists of `TLS_…` suites |
| `golang.org/x/crypto` | Argon2, bcrypt, scrypt, HKDF, PBKDF2, BLAKE2, ChaCha20, Curve25519, NaCl, Poly1305, SHA-3, MD4, RIPEMD-160, Blowfish, XTS |
| CIRCL | ML-KEM, ML-DSA, SLH-DSA, Ed25519, Ed448, X25519, X448, the TLS hybrids, HPKE suites, `schemes.ByName` |

- **One use, one fact.** `aes.NewCipher` with `cipher.NewGCM` around it is one fact, AES in GCM, at the mode. The hash of an HMAC, a KDF or a signature is its `hash` parameter.
- `sha256.New`, `crypto.SHA256` or `x509.SHA256WithRSA` passed on is a use, `inferred`. One that is compared, or the key of a map, is not.
- `elliptic.P256()` alone gives two `candidate` facts, ECDSA and ECDH.
- BLAKE2 is a hash without a key (`nil`, `[]byte{}`) and a MAC with one. A key from elsewhere leaves the role open.
- The symbol is `crypto/tls.Config.<field>` only in a `tls.Config`; a field of another type has its own name, and a list in a variable that of what it holds.
- Go ignores the order of `CurvePreferences`, so none is stated.
- Read but outside the registry, so unresolved with their name: XChaCha20-Poly1305, XSalsa20-Poly1305, Twofish, Kyber and Dilithium before the standards, the HPKE hybrids.

## How sure

| The name | Result |
|---|---|
| An import leads to the API, by Go's scope rules; a dot import too, since Go refuses a second declaration | `proven` |
| Through a variable of the function with one value | `proven` |
| Through `var` at package level, which another file may write, or `var x T` given its one value later | `inferred` |
| A TLS field in a `tls.Config{…}` literal | `proven` |
| A TLS field set on a variable or in another type, or a list outside its field | `inferred` |
| The file has a syntax error, or the node budget ran out | at most `inferred`, and the file is listed |

A variable written twice, or whose address is taken, a parameter, or a computed value: unresolved, `dynamic-value`. From another file or package: `unresolved-import`.

Go 1.26's `new(value)` is not in the grammar. A file it breaks is parsed again with those calls under another name of the same length.

## Evidence

- **Probes:** `probes/go/`, 16 positive and 5 negative, every field of every fact stated.
- **Corpus,** 2026-12-20: 5 repositories, 31,140 Go files, 2,003 facts. Go 1.27.4's own parser and type checker resolve the names for an independent oracle (workbench `tools/gosites`, `tools/oracle-go-b07d.py`). At 2,112 places: 0 of the engine's facts missing, 0 wrong, and the 331 hashes, curves and key sizes it can compare agree. 10 rows differ and are the oracle's: it loses a map whose type is in another package, and reports `algo.New()` at the constant.
- **TLS and certificate signatures:** a plain text search finds the same 104 settings and 44 signature algorithms; the engine has one more, through a package variable.
- **Findings,** by hand: all 33 in the production code of Grafana and GitLab Runner name the right algorithm, size or version.
- **Parse failures,** tree-sitter-go 0.25.0: 6 files, all code templates that Go refuses too. `new(value)` broke 18 before it was read.
- **Hostile input:** 45 shapes of 900 KB on a 1 MiB stack, the slowest 5.3 s (release).
- **Speed,** median of 5 warm scans against the build without Go: Kubernetes 2.80 s, from 2.08 s; Boulder 1.08 s, from 0.55 s.
- **Mutants:** 76 written by hand, 76 caught; 13 only after a second round of probes (workbench `tools/mutate-go-b07d.mjs`).

## Not covered yet

- `golang.org/x/crypto/ssh`, `openpgp`, `acme`, `ocsp`, BLS and the other curves of CIRCL.
- `go-jose`, `golang-jwt`, `minio/sha256-simd`, BoringSSL and OpenSSL bindings.
- `x509.CreateCertificate` and key parsing, `tls.Config` without a `MinVersion`, `math/rand`.
- Constants of other files, fields of structs, return values.
- A block cipher that has a mode and is also used alone (`block.Encrypt`): only the mode is told.
