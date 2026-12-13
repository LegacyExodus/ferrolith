# Ferrolith readiness database (v0)

`libraries.toml` records which releases of 30 cryptographic libraries first
support NIST post-quantum algorithms (FIPS 203 ML-KEM, FIPS 204 ML-DSA, FIPS
205 SLH-DSA) and post-quantum protocol key establishment or signatures, and
whether each protocol feature is enabled by default (QUEUE B-05,
[ADR-0006](../../docs/adr/0006-usage-context-prerequisites-hard-cases.md)).

Every claim carries at least one primary-source HTTPS URL and a calendar
`checked` date. A claim without a primary source and date is refused by both
`readiness.schema.json` and `crates/fx-deps/src/readiness.rs`.

## Scope

This database tracks only NIST-standardized post-quantum algorithms (FIPS 203
ML-KEM, FIPS 204 ML-DSA, FIPS 205 SLH-DSA) and their protocol uses:

- **Non-NIST post-quantum key exchange is out of scope.** For example, OpenSSH
  9.0 through 9.9 prefer `sntrup761x25519-sha512` (Streamlined NTRU Prime +
  X25519), which is not a NIST standard; `libraries.toml` therefore records
  ML-KEM as `offered` in OpenSSH 9.9 even though the default there is non-NIST
  post-quantum rather than classical.
- **SSH ML-KEM hybrid id:** for `ssh-key-exchange` claims, `ml-kem-768` stands
  for the hybrid `mlkem768x25519-sha256` ([RFC 10042](https://www.rfc-editor.org/info/rfc10042),
  Informational, August 2026), because `fx-core`'s algorithm registry has no
  separate SSH hybrid id.

## Files

| File | Role |
|---|---|
| `libraries.toml` | The v0 readiness records for 30 libraries, sorted strictly by `id`. |
| `readiness.schema.json` | JSON Schema 2020-12 contract (`urn:ferrolith:readiness:0`). |
| `crates/fx-deps/src/readiness.rs` | Built-in loader and strict validator (`ReadinessDb::builtin`, `ReadinessDb::parse_toml`). |

## Fields

### `[[library]]`

| Field | Required | Meaning |
|---|---|---|
| `id` | yes | Lowercase kebab-case identifier (`^[a-z0-9]+(-[a-z0-9]+)*$`), unique and strictly sorted across the file. |
| `name` | yes | Display name. |
| `packages` | yes | Sorted, globally unique list of `<ecosystem>:<name>` package references (`cargo`, `go`, `maven`, `npm`, `pypi`); empty when the library is a system or runtime library not pinned in a supported lockfile. |
| `reviewed` | yes | Latest release reviewed when verifying claims. |
| `reviewed_source` | yes | Primary-source HTTPS URL for the `reviewed` release. |
| `checked` | yes | Calendar date (`YYYY-MM-DD`) on which `reviewed` was checked. |
| `claim` | no | Zero or more `[[library.claim]]` tables. An empty list means the library was reviewed up to `reviewed` and its release notes name no standardized post-quantum algorithm (`golang-jwt`, `jsonwebtoken`, `node-forge`). |

### `[[library.claim]]`

| Field | Required | Meaning |
|---|---|---|
| `feature` | yes | One of `ml-kem`, `ml-dsa`, `slh-dsa`, `tls-key-establishment`, `tls-signature`, `ssh-key-exchange`, `ike-key-exchange`. |
| `algorithms` | yes | Non-empty, sorted, unique list of registered `fx-core` algorithm ids (ADR-0008). |
| `from` | yes | Earliest release where the claim holds (inclusive). |
| `below` | no | Exclusive upper bound when a later release changes the default posture or condition. |
| `default` | no | Protocol default posture when stated by the primary source: `off` (supported, opt-in), `offered` (enabled by default, not first), or `preferred` (enabled by default and preferred first). |
| `condition` | no | Build option, provider, runtime or configuration condition stated by the primary source. |
| `sources` | yes | Non-empty, unique list of primary-source HTTPS URLs. |
| `checked` | yes | Calendar date (`YYYY-MM-DD`) on which `sources` were verified. |

## OpenSSL `DEFAULT` group list (verified from `ssl/t1_lib.c`)

In which OpenSSL releases does the built-in `DEFAULT` TLS group list include
ML-KEM groups? Checked directly against `ssl/t1_lib.c` at each release tag:

| OpenSSL release | Source (`ssl/t1_lib.c`) | ML-KEM groups in `DEFAULT` |
|---|---|---|
| **3.4.0** (and earlier) | `openssl-3.4.0/ssl/t1_lib.c#L201-L219` (`supported_groups_default[]`) | **None.** The `DEFAULT` pseudo-group keyword does not exist; `supported_groups_default[]` lists only classical ECDHE/XDH/GOST/FFDHE groups. |
| **3.5.0** (`< 4.0.0`) | `openssl-3.5.0/ssl/t1_lib.c#L203-L205` (`TLS_DEFAULT_GROUP_LIST`) | **`X25519MLKEM768` only** (`preferred`, alone in tuple 1: `?*X25519MLKEM768 / ?*X25519:?secp256r1 / ...`). `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` are supported by the default provider but `off` by default. |
| **4.0.0** (and `4.0.x`) | `openssl-4.0.0/ssl/t1_lib.c#L209-L215` (`TLS_DEFAULT_GROUP_LIST`) and `CHANGES.md#L2132` at `fc9cc249` | **`X25519MLKEM768` (`preferred`) and `SecP256r1MLKEM768` (`offered`)** (tuple 1: `?*X25519MLKEM768:?SecP256r1MLKEM768:?curveSM2MLKEM768 / ...`, where `curveSM2MLKEM768` is an SM2 hybrid not in CNSA 2.0). `SecP384r1MLKEM1024` remains `off` by default. |

## Measurements (2026-12-13)

Checked with `cargo test -p fx-deps --test readiness` and the independent
Python 3.13 `tomllib` oracle:

- **Libraries:** 30 (27 with post-quantum claims; 3 reviewed with 0 standardized post-quantum claims).
- **Claims:** 105 across 7 feature categories (`tls-key-establishment`: 39, `ml-dsa`: 23, `ml-kem`: 20, `tls-signature`: 9, `slh-dsa`: 8, `ssh-key-exchange`: 5, `ike-key-exchange`: 1).
- **Mapped package refs:** 14 across `cargo`, `go`, `maven`, `npm`, `pypi`.
- **Unique primary-source URLs:** 121.

## Not verified

- **Distribution and vendor builds:** OS packages (RHEL, Debian, Ubuntu, Alpine) and FIPS builds often patch defaults, disable experimental features, or backport support across upstream versions. Every claim here describes upstream releases only.
- **wolfSSL SLH-DSA first release:** `v5.9.2-stable` and `v5.9.4-stable` release notes reference FIPS 205 SLH-DSA (`wc_SlhDsaKey_*` and PQ-only TLS 1.3), but the fetched release-note excerpts do not pin which earlier release first introduced SLH-DSA, so no wolfSSL SLH-DSA `from` claim is guessed here.
- **rust-openssl ML-KEM operations:** `v0.10.79` adds seed keypair construction/export (`PKey::private_key_from_seed`, `PKeyRef::seed_into`) for ML-DSA and ML-KEM on OpenSSL 3.5+, but its changelog does not list ML-KEM encapsulate/decapsulate wrapper APIs; only `ml-dsa` is claimed.
- **LibreSSL `libssl` default:** `v4.4.0` release notes specify `X25519MLKEM768` as preferred for `libtls`, and do not state `libssl`'s default group list.
- **strongSwan 6.2.0:** `NEWS` at `e7573555` includes an unreleased `strongswan-6.2.0` ML-DSA entry while `configure.ac` is still `6.1.0`; only released `6.1.0` and earlier claims are recorded.
- **Live URL reachability:** CI runs offline; source texts were verified locally from pinned commits, tags and fetched release notes on 2026-12-12.
