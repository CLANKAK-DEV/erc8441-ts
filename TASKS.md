# TASKS.md: erc8441-ts

Prioritized queue for the scheduled Claude Code runs. Rules: see "Task queue" in `CLAUDE.md`.
Status values: `open`, `in progress (PR #n)`, `done`, `blocked`. Highest priority first.

Required checks for every task: `npm run typecheck && npm run lint && npm test && npm run conformance`.

## T1: Cross-implementation known-answer vectors for scheme 3 (issue #15)

- Status: open
- Why: open issue #15. `tests/vectors/scheme3-known-answers.json` does not exist. `conformance/generated.json` already holds recipients A and B with fixed payments, but it is tied to the conformance runner format.
- Do: add a generator that writes `tests/vectors/scheme3-known-answers.json` with at least 10 vectors. Each vector: seed (hex, 128 bytes), meta-address, fixed `esk` and `m`, expected stealth address, ephemeral public key, view tag, expected one-time private key. Reuse the deterministic recipients and payments from `conformance/generate.ts` where possible, plus more recipients derived from fixed labels. Add a `tests/` test that loads the file and checks every vector, and a short section in `conformance/README.md` on the format and how another language uses it.
- Acceptance criteria:
  - At least 10 vectors; regenerating the file gives byte-identical output.
  - The new test passes and fails if any expected value is changed.
  - `npm run typecheck && npm run lint && npm test && npm run conformance` pass.
  - PR description references #15.
- Files likely touched: `tests/vectors/scheme3-known-answers.json`, a generator script, `tests/known-answers.test.ts`, `conformance/README.md`, `package.json` (script only).

## T2: Update the README test count and test file table

- Status: open
- Why: README "Tests" says "The suite is 198 tests across 17 files." On `main` on 13 Dec 2026, `npm test` reports 294 passed across 27 files. The table does not list newer files such as `backup-check`, `conformance`, `eip8141`, `eip8141-claimkey`, `erc8499`, `erc8499-master`, `estimates`, `hash-length`, `receiver`, `selection-downgrade`, `soundness`.
- Do: update the count and file number, and add one row per missing test file with the vectors it runs.
- Acceptance criteria:
  - Count and file number match `npm test` on the PR branch.
  - Every `tests/*.test.ts` file has a row.
  - Required checks pass.
- Files likely touched: `README.md`.

## T3: Run the conformance suite in CI

- Status: open
- Why: `.github/workflows/ci.yml` runs typecheck, lint and test, but not `npm run conformance`, which checks this package against the 19 conformance cases (19/19 locally).
- Do: add a `npm run conformance` step to the CI job.
- Acceptance criteria:
  - CI runs the conformance suite and fails if a case fails.
  - Required checks pass.
- Files likely touched: `.github/workflows/ci.yml`.

## T4: CHANGELOG entries for changes after the last listed item

- Status: open
- Why: the "Unreleased" section of `CHANGELOG.md` does not mention later merges such as the ERC-8543 backup check (PR #14), SOUNDNESS.md updates, or the Measured gas table (PR #16).
- Do: add the missing user-visible changes under "Unreleased" from `git log`. Do not bump the version.
- Acceptance criteria:
  - Each later merge that changed behaviour or public docs is represented.
  - Required checks pass.
- Files likely touched: `CHANGELOG.md`.
