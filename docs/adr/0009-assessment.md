# ADR-0009: Assessment: how rules turn facts into findings

- **Status:** Proposed with A-05 (`crates/fx-assess`). The severity and score weights in §7 are the owner's policy (Q-E14).
- **Context:** The NSA pack names 10 rule ids. ADR-0007 fixed the `Finding` contract, and schema 1.1 added the `certificate` and `protocol-setting` kinds the rules need (Q-E8, Q-E30). What remained open: what each rule id means, how dates and unknowns become verdicts, and where severity and scores come from. A verdict that cannot be re-derived from its facts is not evidence (ADR-0001).

## Decision

1. **Inputs, and nothing else.**
   - Inputs are the facts, the packs and an `as_of` date.
   - `as_of` is an input and is written into the report. `fx-assess` never reads a clock (R14, R16).
   - The facts are read twice, through a function that opens them again:
     - pass 1 builds the join indexes: certificates by file and fingerprint, and TLS key-establishment groups per list (a file and the span of the directive that configures them);
     - pass 2 judges.
   - Both indexes grow with the number of certificates and TLS configuration files, not with the repository (R15).
   - Findings are held in memory and sorted by id. Spilling them to sorted shards waits for the report writer (A-08), when a real repository needs it.
2. **When a record applies to a fact.**
   - Each non-empty list (`algorithms`, `roles`, `contexts`) must contain the fact's resolved value. If `key_bits` is set, the fact's integer `key-bits` parameter must lie inside it.
   - An unresolved algorithm, role or context never matches a non-empty list. Such a fact stays in the unknowns ledger (ADR-0001) and is never made into a guess. A `crypto-use` whose algorithm is unresolved is counted once (`unresolved_algorithms`, A-34), so a report states how many uses no rule could judge.
   - **A generic id** (`ecdsa`, `ecdh`, `aes`, `ml-kem`, `ml-dsa`, `slh-dsa`: the curve or parameter set is not resolved) matches only where a record lists it, and is never compliant (ADR-0008). Its finding gets confidence `unresolved{not-proven}`, because the curve may be an approved one: `ecdsa-with-SHA384` in a certificate names no curve, and the issuer's key may be P-384. Each such fact is counted.
   - **Which context:** a `protocol-setting` is judged by its `protocol` field, which the contract checks, not by its optional `context`. A certificate's `crypto-use` facts and its `certificate` fact are `x509-pki` by the join, whatever context an extractor gave them.
   - **Unknown key size:** a record bounds the size, but the fact's `key-bits` is missing or unresolved. The finding gets the record's verdict with confidence `unresolved{not-proven}`. An unknown never reads as compliant.
3. **Rule ids** (the NSA pack's ten; `alg-transition` added 2026-12-13 for the NIST packs, A-04):

   | Rule | Judges | Non-compliant when | Compliant when |
   |---|---|---|---|
   | `cnsa-alg-not-approved` | `crypto-use` | the record applies (§2) | never: the records list only algorithms that are not approved |
   | `alg-transition` | `crypto-use` | the record applies and its milestones (§4) say disallowed on `as_of`; before then, or while deprecated, the finding is interim | never: the records list only algorithms on a transition schedule |
   | `weak-groups-offered` | `crypto-use` in `tls` or `ipsec`, role key establishment | the record applies | never |
   | `cert-alg-not-approved` | `crypto-use` with `cert-sha256`, joined to its `certificate` | the record applies | never |
   | `root-base-below-3k-p384` | the subject key (`cert-field = subject-public-key`) of a root: a CA (below) that is `self_signed`. A self-issued CA that another key signed (key rollover) is no root (A-49, GA-24). A 1.1 record has no `self_signed`, so `self_issued` stands in | the record applies | never |
   | `trust-anchor-stale` | a CA `certificate`, as OpenSSL's `check_ca` reads it (v3_purp.c at fc9cc249) without its keyUsage test: `ca = true` when `basic_constraints` is present; without it, a self-signed version 1 certificate (`V1_ROOT`; A-49, GA-14) | the UTC day of `not_after` is before `as_of` (Q-E33): a certificate valid at any time on the `as_of` day is not stale, since the validity period includes `notAfter` (RFC 5280 §4.1.2.5) | never |
   | `tls-version-below-1.3` | `protocol-setting`, protocol `tls`, settings `versions`, `min-version` and `max-version` | a version below TLS 1.3 or DTLS 1.3 is enabled, is the minimum, or is the maximum | `versions` holds only 1.3 versions, or `min-version` is a 1.3 version |
   | `tls-pq-off` | each TLS key-establishment group list: the groups of one file whose first derivation step is the same directive | the list names groups and none is quantum-safe | every group in the list's first OpenSSL tuple is quantum-safe (a list without `/` is one tuple) |
   | `hybrid-not-rfc10024` | TLS key-establishment `crypto-use` of family `hybrid-kem` | the group is not one of RFC 10024's three (for example `x25519kyber768draft00`, pre-standard Kyber) | it is one of the three |
   | `sup-pqc-unknown`, `pq-capable-but-classic-default` | need the readiness database | **waiting on B-05** (A-05b): listed in the result, never silently skipped | |

   - **`disabled-versions` is not judged.** The enabled set depends on a default the file does not state; it is counted.
   - **A file whose TLS configuration names no groups gets no `tls-pq-off` finding.** Its defaults depend on the library version (B-05); it is counted.
   - **Each group list is judged on its own** (amended 2026-12-11, audit GA-01). Two server blocks are two lists: judged as one file, a post-quantum block made a classical-only block compliant. The list is the directive the extractor names as the facts' first derivation step.
   - **Quantum-safe** means not breakable by Shor's algorithm (`shor_vulnerable = false`), standardized and resolved (GA-02):
     - a pre-standard Kyber draft (`x25519kyber768draft00`) is not: it is not FIPS 203 ML-KEM ([rfc-10024.md](../standards/rfc-10024.md) §2);
     - a generic id (`ml-kem`) is never compliant (ADR-0008). Preferred, or the only post-quantum group, it makes the finding interim with confidence `unresolved{not-proven}`, on that group, and it is counted.
   - **A list with groups but no quantum-safe one first or anywhere:** non-compliant when none is quantum-safe. When one is present but not first, the finding is interim ("advertised, not preferred", ADR-0006 §5).
   - **Only a known first place is preferred.** A group without a `position`, or with an unresolved one, is present but never preferred. B-02a leaves `position` unresolved after OpenSSL's `DEFAULT`, where the build decides the order, and the build's own list may add a quantum-safe group (which builds do is a readiness claim for B-05, with its source). So a list that includes the default is never proven "off" and is always counted. Its other verdicts are proven when nothing the build adds can change them: a first tuple of quantum-safe groups stays compliant and proven whatever a `DEFAULT` in a later tuple adds, and so does the interim case below.
   - **A list is open when a member cannot be named or placed:** `DEFAULT` itself, a name without a registry id (a newer hybrid's spelling may be one), or a group whose `position` is unresolved. An extractor emits such a member as a TLS `crypto-use` with role `key-establishment` known and the algorithm unresolved. This refines Q-E31 ("role unresolved") for members of a group list, whose role the list states (#30 review). An open list never gets a proven "off" verdict. A quantum-safe group is preferred only if no unnamed member has a lower place. An unnamed member is not evidence, and every open list is counted, whatever its verdict, including a list with no named group at all.
   - **The first OpenSSL tuple decides** (A-35; Q-E32 decided 2026-12-19).
     - **How OpenSSL chooses.** A TLS 1.3 server walks its tuples (`/`) in order. In the first tuple that shares a group with the client, a key share the client already sent wins: by the client's order, or by the server's with server preference. Only when the client sent no key share for that tuple does the server ask for one of its groups (HelloRetryRequest). Source: `ssl/statem/extensions_srvr.c` 886-990 at fc9cc24. A list without `/` is one tuple (`ssl/t1_lib.c` 1301-1326).
     - **Compliant** means the first tuple holds quantum-safe groups only, so every client that supports one of them gets one. `X25519MLKEM768 / X25519` is compliant. `X25519MLKEM768:X25519` is not: a client that supports both but sent only an X25519 key share gets X25519, with or without server preference.
     - **Interim** when a quantum-safe group is anywhere else ("advertised, not preferred": this makes ADR-0006 §5's "first" concrete). When it is first in a first tuple shared with a classical group, the finding is `unresolved{not-proven}`: OpenSSL does not enforce it, but a library that orders a tuple by the server's list would. When a classical group is known to come first in the first tuple, interim is proven: no open member after it, in that tuple or a later one, can make the list compliant (`X25519 / X25519MLKEM768 / DEFAULT`, the #102 review).
     - **Server preference is not a fact this rule needs.** It changes which of the client's key shares wins, never whether a classical one can.
     - **A first tuple is open** when it holds a member this build cannot name or place: `DEFAULT`, an unknown name, or a group after `DEFAULT`. An open first tuple is never compliant, and the list is counted.
     - **Measured:** OpenSSL 3.5.9 handshakes, 5 server lists × 3 clients × both preferences; every result agrees with this rule (workbench `evidence/2026-12-19-a35/openssl-handshakes.txt`).
     - **Not verified:** TLS libraries other than OpenSSL (BoringSSL, AWS-LC or wolfSSL builds of nginx and HAProxy).
   - **A certificate use joins the `certificate` fact of its own file** with the same fingerprint (Q-E8: both come from one certificate). The same certificate twice in one file joins the lower fact id, so the result does not depend on the order facts arrive in. A use whose `certificate` fact is missing from its file (a partial file, or validity RFC 5280 cannot read) is counted as unjoined and never judged.
   - **A signature's key size is the issuer's.** A record that bounds `key_bits` judges a certificate's `subject-public-key` only, under every rule (`cert-alg-not-approved`, and since A-04 also `cnsa-alg-not-approved` and `alg-transition`). Its `signature` is counted, never guessed: the issuer's key is judged at the issuer's own certificate, when the scan holds it.
4. **Dates decide interim.**
   - A record without milestones gives a non-compliant verdict as soon as it applies. That is every NSA record.
   - With milestones, the latest one on or before `as_of` decides:
     - `disallowed` or `exclusive` → non-compliant;
     - `deprecated` or `support-and-prefer` → interim;
     - none reached yet → interim.
5. **One finding per rule and set of facts.** Records that share a rule and the same facts give one finding, because the finding id is the rule plus the facts (ADR-0007). Its `requirement` lists every such clause, its `severity_by_profile` merges their profiles, and the worst verdict wins (non-compliant over interim over compliant). The finding is as sure as the records behind its worst verdict: it is unsure (§2) when every record giving that verdict was unsure. A sure record with a lesser verdict never makes it proven (changed in A-04 after the #93 review: before, any sure record did, so an unknown size could read as a proven non-compliance).
6. **Confidence and route.**
   - Confidence is the weakest of the evidence facts' confidences, ranked proven = observed > inferred > candidate > unresolved.
   - Proven also needs the rule's positive and negative probes in `fx-assess` (R1). Every rule ships with both.
   - The route is `source-change` when the confidence is proven or observed. Otherwise it is `unknown{not-proven}` (critique C6: a route needs proof).
7. **Severity and score are one policy table** in `fx-assess` (`policy.rs`), so a change is one reviewed diff. The weights below are proposed; the owner decides them (Q-E14).

   | Rule | Severity |
   |---|---|
   | `cnsa-alg-not-approved`, `alg-transition`, `weak-groups-offered`, `cert-alg-not-approved`, `root-base-below-3k-p384`, `tls-pq-off` | high |
   | `tls-version-below-1.3`, `hybrid-not-rfc10024`, `trust-anchor-stale` | medium |

   - `score_permille` multiplies four factors, rounding down after each, in integers only (D7):
     - **severity base:** critical 1000, high 800, medium 500, low 200, info 0;
     - **compliance:** non-compliant 1000, interim 500, compliant 0;
     - **confidence:** proven and observed 1000, inferred 800, candidate 600, unresolved 400;
     - **path class:** prod 1000, vendor 700, generated 500, test 300, example 200, docs 100.
   - Production and test findings stay apart in every count (R5). This is how A-05 reads "both views"; the prerequisite and actionable views of ADR-0006 come in v0.2.
8. **Output.** Findings are sorted by id. Counts carry their denominators (R4):
   - facts read;
   - facts each rule judged;
   - unknown key sizes;
   - generic ids that a record lists;
   - certificate signatures whose size belongs to the issuer;
   - unjoined certificate uses;
   - files without groups;
   - open group lists (a member this build cannot name or place);
   - `disabled-versions` settings not judged;
   - the rules waiting on B-05.

## Consequences

- Eight of the ten rule ids run on schema 1.1 facts. The pack test becomes "every rule id is implemented, or waits with a named blocker". A-05b tracks the two that wait.
- `tls-pq-off`, `tls-version-below-1.3` and the certificate rules see nothing until B-02a and B-01 emit facts. Their probes use hand-made facts.
- **Rejected:**
  - Reading the clock for dates.
  - Judging unresolved facts by guessing.
  - Compliant findings for flag rules: a DSA list says nothing about RSA.
