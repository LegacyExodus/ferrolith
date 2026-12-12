# Rules changelog

Every rule and pack record added, changed or retired, with its effect on finding ids (CI-CD.md, release step 1). Newest first.

## Unreleased

- **Changed** rules `root-base-below-3k-p384` and `trust-anchor-stale` (A-49, audit GA-14 and GA-24): a CA is read as OpenSSL's `check_ca` reads it, so a self-signed version 1 certificate without basicConstraints is one; a root must be self-signed (schema 1.2 `self_signed`), not merely self-issued, so a key-rollover CA is no root. Finding ids: certificate facts carry two new fields, so their ids, and the ids of findings on them, change once.
- **Changed** rule `tls-pq-off` (A-42, audit GA-01 and GA-02): each TLS group list is judged on its own, not each file; a pre-standard Kyber draft is never quantum-safe; a generic `ml-kem` gives an interim, unresolved finding. **Finding ids:** a file with one list keeps its ids (the 26-repository corpus run is byte-identical); a file with several lists gets one finding per list, with new ids.
- **Added** pack `nsa-pp-26-4956` 0.1.0: NSA PP-26-4956, six actions, 31 records, unreviewed (A-03). Its rule ids are names only until A-05 implements them, so no finding ids exist yet.
