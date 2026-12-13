# Rules changelog

Every rule and pack record added, changed or retired, with its effect on finding ids (CI-CD.md, release step 1). Newest first.

## Unreleased

- **Added** rule `alg-transition` and packs `nist-ir-8547` 0.1.0 (3 records) and `nist-sp-800-131a` 0.1.0 (3 records), profile `nist`, unreviewed (A-04). Quantum-vulnerable public-key algorithms are interim until 2035 and non-compliant from 2036-01-01; RSA, DH and DSA under 2048 bits, SHA-1 in signatures and TDEA are non-compliant now. **Finding ids:** only new findings under `alg-transition`; no existing finding id changes.
- **Changed** `cnsa-alg-not-approved` and `alg-transition` count a certificate signature whose record bounds the key size at the issuer, as `cert-alg-not-approved` already did (A-04); no built-in NSA record was affected.
- **Changed** pack `nsa-pp-26-4956` 0.1.0 → 0.2.0 (A-48, audit GA-11, GA-12, GA-26):
  - `a4-reissue-rsa` covers every role RSA plays (key establishment, signatures, encryption), not signatures only, so an RSA-2048 key-transport certificate is flagged;
  - **added** `a1-flag-weak-hashes` (MD5 and SHA-1 in TLS, SSH, JOSE, SAML, IPsec, X.509 and code signing, `cnsa-alg-not-approved`) and `a4-reissue-weak-hash` (certificates signed with MD5 or SHA-1, `cert-alg-not-approved`);
  - loading refuses a record role that none of its algorithms plays.
  - Finding ids: findings under the changed and new clauses are new; no existing finding id changes. SHA-224 and SHA-256 stay unflagged (Q-E37). HSS/LMS and XMSS stay unflagged on purpose: CNSA 2.0 approves them (NIST SP 800-208).
- **Changed** rules `root-base-below-3k-p384` and `trust-anchor-stale` (A-49, audit GA-14 and GA-24): a CA is read as OpenSSL's `check_ca` reads it, so a self-signed version 1 certificate without basicConstraints is one; a root must be self-signed (schema 1.2 `self_signed`), not merely self-issued, so a key-rollover CA is no root. Finding ids: certificate facts carry two new fields, so their ids, and the ids of findings on them, change once.
- **Changed** rule `tls-pq-off` (A-42, audit GA-01 and GA-02): each TLS group list is judged on its own, not each file; a pre-standard Kyber draft is never quantum-safe; a generic `ml-kem` gives an interim, unresolved finding. **Finding ids:** a file with one list keeps its ids (the 26-repository corpus run is byte-identical); a file with several lists gets one finding per list, with new ids.
- **Added** pack `nsa-pp-26-4956` 0.1.0: NSA PP-26-4956, six actions, 31 records, unreviewed (A-03). Its rule ids are names only until A-05 implements them, so no finding ids exist yet.
