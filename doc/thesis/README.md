# Thesis Artifacts — Index

Everything the thesis document references lives either in
`doc/thesis/` or alongside the source. Start here.

## Entry points

| File | Audience | Purpose |
|---|---|---|
| [`chapter_outlines.md`](chapter_outlines.md) | writer | Section-by-section skeleton of the final document |
| [`enhancements.md`](enhancements.md) | writer + reviewer | Companion to Chapter 4: 21 enhancements with motivation, design, tests |
| [`defense_brief.md`](defense_brief.md) | defender | 15-minute talk outline with likely committee questions |
| [`multistep-chain-design.md`](multistep-chain-design.md) | reviewer | Original design doc for the base chain engine |
| [`pilot_runbook.md`](pilot_runbook.md) | operator | Step-by-step pilot execution |

## How to reproduce every number in the paper

1. `go test -count=1 ./models/ ./controllers/api/` → all tests
   pass. (The previously-documented `TestAttachment` failure on
   Windows was tracked to Go's `archive/zip` emitting different
   DEFLATE/extended-timestamp bytes than the baked-in fixtures;
   the test now compares the inner Office-XML files semantically.)
2. `go test -bench=. -benchmem -run=^$ ./models/` → fills in the
   latency table in [`enhancements.md`](enhancements.md) §5.1.
3. Policy walk-through — follow
   [`enhancements.md`](enhancements.md) §6 step 4.
4. Replay-based evaluation — follow
   [`enhancements.md`](enhancements.md) §6 step 3.

## Commit map

The git history encodes the three development iterations:

- `feat(chain): multi-step credential phishing simulation engine
  (thesis contribution) (#2)` — base chain engine.
- `feat(thesis): expansion pack — 8 features on top of the chain
  engine (#3)` — initial expansion pack.
- Subsequent commits — the 21 research-platform enhancements
  (three batches of 5–6 plus the operational modules).

`git log --oneline main` is the fastest way to see the progression.
Every batch merge includes the rationale in its PR description.

## Contact

Thesis author: pject410 @ KKU College of Computing.
