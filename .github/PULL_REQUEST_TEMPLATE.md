## Why

<!-- The problem, with evidence: a probe, a finding id, a measurement, a QUESTIONS.md id. -->

## What changed

<!-- One scope (R18). Name the crates touched and the track that owns them (R25). -->

## Evidence

- [ ] Probe pairs (positive and negative) for every rule touched; the probe failed before the fix (R1, HARNESS §2)
- [ ] Finding-diff: every loss explained below; gains listed and a sample checked (HARNESS §5)
- [ ] Determinism: bytes equal across runs and thread counts; CRLF checkout equal if ids or spans changed (R14)
- [ ] Scale gate delta read and explained (R15)
- [ ] Assumptions added or changed are in `docs/ASSUMPTIONS.md` with a probe (R7)
- [ ] Docs updated; numbers regenerated from CI, none typed (R6)

### Lost findings (if any)

<!-- One line each: finding id, why it was wrong or why the rule changed. The owner applies `findings-lost-explained` after reading (R21). -->

## Review (required, R20)

<!-- High-effort code review of this diff (PR-REVIEW.md): each finding, its severity and what was done. State how you confirmed the review ran. -->

## Not in this PR

## Hand-off

- [ ] `STATUS.md` updated for my track (R23)
- [ ] New questions recorded in `docs/QUESTIONS.md`
