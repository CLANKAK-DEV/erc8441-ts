# CLAUDE.md: erc8441-ts

Independent TypeScript implementation of ERC-8441 scheme 3 (hybrid ML-KEM-768 and secp256k1 stealth addresses), with ERC-5564 and ERC-6538 calldata helpers and a language-neutral conformance suite.

## Layout
- `src/`: library source (TypeScript, ESM).
- `tests/`: vitest suites; `tests/vectors/` holds vector files.
- `conformance/`: ERC-8441 scheme 3 conformance suite (19 cases), runner and adapters; `conformance/generated.json` is frozen.
- `docs/`, `bench/`, `README.md`, `SOUNDNESS.md`, `CHANGELOG.md`.

## Commands
```bash
npm ci                  # install (CI uses Node 22)
npm run typecheck       # tsc --noEmit
npm run lint            # eslint .
npm test                # vitest run
npm run conformance     # conformance suite against this package
npm run build           # tsc -> dist/
```

CI (`.github/workflows/ci.yml`) runs typecheck, lint, test and the conformance suite on every pull request and on pushes to `main`.

## Hard rules for AI contributors (Claude Code, Codex, review bots, hired devs)

1. Work ONLY on a branch named `claude/<topic>` (or another feature branch you were told to use). Open **Draft PRs** only, targeting `main`.
2. EVERY PR must pass `npm run typecheck && npm run lint && npm test && npm run conformance` locally before you push. Paste the result summary in the PR description.
3. NEVER push to `main`, and never force-push shared branches.
4. NEVER merge PRs. Merging is done by the owner (Sirius) only.
5. NEVER deploy to production (no npm publish, no site deploy, no contract deploy, no broadcast scripts).
6. NEVER commit secrets: private keys, keystores, mnemonics, RPC URLs with API keys, `.env` files, tokens. Use throwaway keys generated inside tests only.
7. NEVER touch mainnet contracts or send transactions to a public network without explicit owner approval.
8. Keep changes small and focused; do not reformat or refactor unrelated code. Describe what changed and why in the PR.

## Task queue

`TASKS.md` holds a prioritized list of small engineering tasks for the scheduled Claude Code runs (`grokbotrun`).

1. Each run takes the top task in `TASKS.md` whose status is `open`. Skip tasks that are `in progress (PR #n)`, `done` or `blocked`. If an open Draft PR already covers that task, skip it and take the next open task.
2. One task per run and one task per Draft PR. Work on branch `claude/<task-id>-<slug>` (for example `claude/t1-some-short-slug`), open the Draft PR against `main`.
3. In the same Draft PR, set that task's status in `TASKS.md` to `in progress (PR #n)`. If the PR number is not known before the first push, open the Draft PR, then push the status update to the same branch.
4. Run the acceptance checks listed for the task and the checks required above (`npm run typecheck && npm run lint && npm test && npm run conformance`). Paste the result summary in the PR description.
5. Never merge, never push to `main`, never force-push, never deploy or publish.
6. If the task is blocked, write the blocker under that task in `TASKS.md` in the Draft PR (or in the PR description if no commit is possible) and stop. Do not work around it by touching secrets, keys or deployments.
7. If no task is `open`, make no change and open no PR.
8. Tasks never require mainnet keys, deployments, publishing or secrets. If a task seems to, stop and report it as blocked.
