# Standards notes (QUEUE W0-7)

What the standards Ferrolith judges against actually say, read from the official text and cited by section. Packs (`packs/`) and rules are written from these notes, never from memory or from a secondary source (R26, ADR-0005).

**Rules for every note**
- Paraphrase; quote only a few words where the exact wording decides a rule.
- Cite the section, table or footnote of every fact.
- Say which sections were read, and which were not.
- Mark our own reading of an unclear passage as **Reading**, with the question it raises for the cryptography advisor (Q-C6).
- The source files stay outside the repo (copyright and size). Each note records the URL, the date it was retrieved and the SHA-256 of the exact file read, so anyone can check they read the same bytes.

## Notes

| Note | Source | Status |
|---|---|---|
| [nist-ir-8547.md](nist-ir-8547.md) | NIST IR 8547 (final), *Transition to Post-Quantum Cryptography Standards*, October 2026 | Sections 3.2, 4 and 4.1 to 4.2 and Tables 1 to 8 read in full |
| [nist-sp-800-131a.md](nist-sp-800-131a.md) | NIST SP 800-131A Rev 2 (in force, March 2019), SP 800-57 Pt 1 Rev 5 Table 2, and the SP 800-131A Rev 3 draft (October 2024) | The tables and sections that bind dates and key sizes; the note lists what was not read |
| [rfc-10024.md](rfc-10024.md) | RFC 10024, *PQ/T Hybrid Key Agreement Mechanisms for TLS 1.3*, August 2026 | Read in full |
| CNSA 2.0 tables and FAQ | CNSS Policy 15 (4 March 2025) and NSA's *CNSA 2.0 FAQ* v2.2, both linked from NSA's [Post-Quantum Cybersecurity Resources](https://www.nsa.gov/Cybersecurity/Post-Quantum-Cybersecurity-Resources/) page | **Not written yet: QUEUE W0-7b.** On 2026-12-04 neither file could be read from the build machine: cnss.gov's certificate chain is not trusted there, and the FAQ is served only as a download |

The NSA advisory PP-26-4956 behind the NSA pack was read for A-03; its notes are in the planning repository (Edition 3 §2.3) and in the pack's own comments.
