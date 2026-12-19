# TASKS.md: erc8441-ts

Prioritized queue for the scheduled Claude Code runs. Rules: see "Task queue" in `CLAUDE.md`.
Status values: `open`, `in progress (PR #n)`, `done`, `blocked`. Highest priority first.

Required checks for every task: `npm run typecheck && npm run lint && npm test && npm run conformance`.

## T1: Cross-implementation known-answer vectors for scheme 3 (issue #15)

- Status: in progress (PR #24)
- Why: open issue #15. `tests/vectors/scheme3-known-answers.json` does not exist. `conformance/generated.json` already holds recipients A and B with fixed payments, but it is tied to the conformance runner format.
- Do: add a generator that writes `tests/vectors/scheme3-known-answers.json` with at least 10 vectors. Each vector: seed (hex, 128 bytes), meta-address, fixed `esk` and `m`, expected stealth address, ephemeral public key, view tag, expected one-time private key. Reuse the deterministic recipients and payments from `conformance/generate.ts` where possible, plus more recipients derived from fixed labels. Add a `tests/` test that loads the file and checks every vector, and a short section in `conformance/README.md` on the format and how another language uses it.
- Acceptance criteria:
  - At least 10 vectors; regenerating the file gives byte-identical output.
  - The new test passes and fails if any expected value is changed.
  - `npm run typecheck && npm run lint && npm test && npm run conformance` pass.
  - PR description references #15.
- Files likely touched: `tests/vectors/scheme3-known-answers.json`, a generator script, `tests/known-answers.test.ts`, `conformance/README.md`, `package.json` (script only).

## T2: Update the README test count and test file table

- Status: in progress (PR #30)
- Why: README "Tests" says "The suite is 198 tests across 17 files." On `main` on 13 Dec 2026, `npm test` reports 294 passed across 27 files. The table does not list newer files such as `backup-check`, `conformance`, `eip8141`, `eip8141-claimkey`, `erc8499`, `erc8499-master`, `estimates`, `hash-length`, `receiver`, `selection-downgrade`, `soundness`.
- Do: update the count and file number, and add one row per missing test file with the vectors it runs.
- Acceptance criteria:
  - Count and file number match `npm test` on the PR branch.
  - Every `tests/*.test.ts` file has a row.
  - Required checks pass.
- Files likely touched: `README.md`.

## T3: Run the conformance suite in CI

- Status: in progress (PR #29)
- Why: `.github/workflows/ci.yml` runs typecheck, lint and test, but not `npm run conformance`, which checks this package against the 19 conformance cases (19/19 locally).
- Do: add a `npm run conformance` step to the CI job.
- Acceptance criteria:
  - CI runs the conformance suite and fails if a case fails.
  - Required checks pass.
- Files likely touched: `.github/workflows/ci.yml`.

## T4: CHANGELOG entries for changes after the last listed item

- Status: in progress (PR #46)
- Why: the "Unreleased" section of `CHANGELOG.md` does not mention later merges such as the ERC-8543 backup check (PR #14), SOUNDNESS.md updates, or the Measured gas table (PR #16).
- Do: add the missing user-visible changes under "Unreleased" from `git log`. Do not bump the version.
- Acceptance criteria:
  - Each later merge that changed behaviour or public docs is represented.
  - Required checks pass.
- Files likely touched: `CHANGELOG.md`.

## T5: CodeRabbit follow-ups from PR #18 (three small fixes with tests)

- Status: in progress (PR #31)
- Why: three non-blocking CodeRabbit notes on the merged PR #18 (review findings of 14 Dec 2026).
- Do, one commit per item, each with a test in `tests/external-review.test.ts` (or a new `tests/review-followups.test.ts`):
  1. `src/selection.ts` `scanLog`: `announcement.metadata.slice()` returns a view that shares memory when the input is a Node `Buffer` (Buffer.slice is not a copy). Copy with `Uint8Array.from(announcement.metadata)` (also for the `observed.metadata.slice()` on the entry). Test: pass a `Buffer` metadata, mutate the source after `scanLog`, the returned `metadata` and `announcements[].metadata` stay unchanged.
  2. `src/selection.ts` `scanLog`: the `known.announcements.some(...)` lookup and the `metadataConflict` recompute are quadratic in the number of repeats of one address. Keep a `Set<string>` per entry keyed by `hex(metadata) + ':' + caller` and set `metadataConflict` when a second distinct metadata is added. Behaviour must be identical: same `announcements` order, same `metadata` (first seen), same `metadataConflict`. Test: a property-style test with 2,000 random repeats compares the new output with a reference implementation of the old logic written in the test.
  3. `src/contracts.ts` `encodeAnnounceFor(generated, tokenMetadata, schemeId)`: it takes `schemeId` as a free parameter, so a `GeneratedStealthAddress` made for one suite can be encoded under another schemeId. Bind them: if `generated` carries its suite or schemeId, throw `StealthError` (use the existing code that fits, for example 'invalid-scheme') when it differs from `schemeId`; if it does not carry it, derive the expected ephemeralPubKey length from `suiteFor(schemeId)` and throw when the length does not match. Test: a scheme 3 generated address with schemeId 1, and the reverse, both throw; the default call still works.
- Acceptance criteria:
  - `npm run typecheck && npm run lint && npm test && npm run conformance` pass (conformance stays 19/19).
  - No change to any file under `conformance/` or to `tests/vectors/`.
  - Describe in the PR which behaviours changed (item 3 can throw where it used to encode).
- Files likely touched: `src/selection.ts`, `src/contracts.ts`, `tests/`.
- Rules: open a draft PR only; never merge, never deploy or publish, never force-push, no mainnet transactions, no public posting or outreach, no secrets in commits. No `npm publish`.

## T6: Prepare the 0.3.0 release (docs only, no version bump, no publish)

- Status: in progress (PR #33)
- Why: PR #18 changed one behaviour (`selectSuite` now throws `invalid-meta-address` for a broken hybrid entry instead of returning null), so the next release is 0.3.0, not 0.2.1. The notes should be ready before the release decision. T4 owns the CHANGELOG body; do not edit `CHANGELOG.md` here.
- Do: add `docs/RELEASE-0.3.0.md` with (a) an "Upgrading from 0.2.0" section: the `selectSuite` change with a before and after code example, plus every new export since 0.2.0 taken from `CHANGELOG.md` "Unreleased" and `git diff v0.2.0..HEAD -- src/index.ts` (if there is no v0.2.0 tag use the commit that set version 0.2.0); (b) a release checklist with the exact commands: `npm run typecheck && npm run lint && npm test && npm run conformance`, `npm pack --dry-run` (paste the file list and size), `git diff --stat` of `package.json` version bump to be done by the owner, tag and `npm publish` listed as OWNER ONLY steps (never run them). Add one line to the README pointing at the upgrade section.
- Acceptance criteria:
  - Every export listed as new exists in `src/index.ts` (check with a small script or `grep`, paste the check in the PR).
  - `npm pack --dry-run` output pasted in the PR; `package.json` version is still 0.2.0.
  - `npm run typecheck && npm run lint && npm test && npm run conformance` pass.
- Files likely touched: `docs/RELEASE-0.3.0.md`, `README.md`.
- Rules: open a draft PR only; never merge, never deploy or publish, never force-push, no mainnet transactions, no public posting or outreach, no secrets in commits.
