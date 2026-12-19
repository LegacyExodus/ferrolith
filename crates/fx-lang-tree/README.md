# fx-lang-tree

Source languages read with tree-sitter ([ADR-0012](../../docs/adr/0012-source-parsers.md), decision 3). One so far: Java, through the Java Cryptography Architecture (JCA), as `crypto-use` facts. QUEUE B-07b, beta.

## Files

`.java`, text, holding `getInstance` and `security` or `crypto`. At most 1 MiB: tree-sitter's memory reaches 461 bytes per source byte on hostile input. A larger file is listed `too-large`.

## What is read

`X.getInstance("name")`, with or without a provider:

| Package | Classes |
|---|---|
| `java.security` | `MessageDigest`, `Signature`, `KeyPairGenerator`, `KeyFactory`, `AlgorithmParameterGenerator` |
| `javax.crypto` | `Cipher`, `Mac`, `KeyGenerator`, `SecretKeyFactory`, `KeyAgreement`, `KEM`, `KDF` |

Names follow JDK 25 (`KnownOIDs.java` at `jdk-25-ga`) and Java's standard algorithm names, without case: transformations, `<digest>with<encryption>`, password-based names, the post-quantum sets.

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
| A constant reached through a class that extends another | read, `inferred`: an inherited field would hide it |
| A parameter, a call, a variable written again, a field another file can write | unresolved, `dynamic-value` |
| A field with the name of a pattern variable declared earlier in the block | unresolved, `dynamic-value`: the pattern's scope depends on the control flow |
| A constant of another file | unresolved, `unresolved-import` |
| A string with an escape, a text block, a name outside the registry | unresolved, `unsupported-syntax`; the fact keeps an unregistered name |

**Key sizes** come from the generator's one `initialize` or `init`: an integer, `ECGenParameterSpec`, `RSAKeyGenParameterSpec`, `DHGenParameterSpec` or `NamedParameterSpec`. They are `inferred`, since the order of the statements is not checked. A variable given two generators, or sized twice, has no size (`ambiguous`).

- An EC key gives two `candidate` facts, ECDSA and ECDH.
- `Cipher.getInstance("AES")` has the mode ECB, marked `library-default`: SunJCE's, which the file does not state.

## Budgets (R12)

`max_bytes`, and `max_nodes` over the walk and every lookup. Nothing recurses on the depth of the source. An expression over 4 KiB is not read, and the fact points to the method's name.

## Evidence

- **Probes:** `probes/java/`, 10 positive and 6 negative, every field of every fact stated.
- **Corpus,** 2026-12-19: Keycloak, Spring Boot and strongSwan, 17,618 `.java` files. An independent oracle (its own lexer and regexes, workbench `tools/oracle-java-b07b.mjs`) finds the same 196 calls: 0 missing, 0 extra, 0 with another name. 138 calls have a known name; 58 are dynamic or from another file.
- **Parse failures,** tree-sitter-java 0.23.5: 2 of the 273 files parsed. Both use a type annotation on an array (`byte @Nullable []`), valid Java the grammar does not know.
- **Hostile input:** 24 shapes of 900 KB on a 1 MiB stack, in linear time (release).
- **Mutants:** 43 written by hand, 43 caught (workbench `tools/mutate-java-b07b.mjs`).

## Not covered yet

- `SSLContext` and `setEnabledProtocols`, `KeyStore`, `SecureRandom`, `AlgorithmParameters`.
- Libraries: Bouncy Castle's own classes, `jjwt`, Nimbus, Tink. Kotlin and Scala.
- Constants of other files, method return values, `switch` and `?:` values.
- The parser's memory is not charged against `--memory-budget` (ADR-0012 asks for it); the size cap bounds each file.
