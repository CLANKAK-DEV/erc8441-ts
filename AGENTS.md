# AGENTS.md

Any coding agent (Claude Code, Grok Build, Cursor, Codex) working in this repo follows [CLAUDE.md](CLAUDE.md). In short:

- Work from a task in [TASKS.md](TASKS.md). One branch per task, open a **draft** PR, never merge.
- Run the CI steps locally before pushing (`.github/workflows/ci.yml`, `.github/workflows/release-check.yml`).
- Never publish to npm, force-push, rewrite history or commit secrets. Security findings stay private until the fix ships.
- A PR from one model is reviewed by another before the maintainer merges.
