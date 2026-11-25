# Operator setup and daily commands

Everything the operator's Mac needs to run Clearward audits, evals and fixes, and the problems hit while
setting it up (details in [HURDLES.md](HURDLES.md)). The first 10 audits run on this Mac (design §7).

## 1. One-time setup

| What | How | Check |
|---|---|---|
| Repo | `git clone https://github.com/Harsha2414/audit-platform` (lives in `~/Desktop/ClearwardProjects/audit-platform`) | `git status` |
| Python | macOS `python3` is **3.9**: all code must stay 3.9-compatible (CI enforces it) | `python3 --version` |
| Engines | `brew install gitleaks osv-scanner`, `pip3 install semgrep pyyaml "setuptools<81"` | `cd audit && python3 audit.py --check` |
| Docker | Install **Docker Desktop**, open it (whale icon in the menu bar) | `docker --version`, `--check` shows `docker OK` |
| Sandbox image | `cd audit && python3 audit.py --build-sandbox` (1–5 min the first time) | `python3 tests/test_fix.py` ends `OK` with **no "skipped"** |
| Anthropic API key | See section 2 | `cwkey` prints `key loaded: sk-ant-...` |

## 2. The Anthropic API key (kept in macOS Keychain, never in files)

1. console.anthropic.com → **Settings → API keys → Create key**. Pick **API key**, not "CLI": the CLI
   sign-in (`ant auth login`) never shows a key, and our tool needs a real key.
   Name `clearward-dev`, workspace **Clearward** (or Default), "where does your code run" → **Your own machine**.
   Set a monthly spend limit (about $20 to start).
2. The key is shown **once**. Copy it, then in Terminal:
   ```bash
   security add-generic-password -a "$USER" -s clearward-anthropic -w
   ```
   At `password data for new item:` paste **the key** (not the command), Enter, paste again, Enter. Nothing shows while you paste.
3. Add the helper to `~/.zshrc` (once):
   ```bash
   cwkey() { export ANTHROPIC_API_KEY="$(security find-generic-password -a "$USER" -s clearward-anthropic -w)" && echo "key loaded: ${ANTHROPIC_API_KEY:0:7}..."; }
   ```
   then `source ~/.zshrc`.
4. In each Terminal window that runs audits: `cwkey`. It must print `key loaded: sk-ant-...`.
   If it prints `key loaded: securit...`, the command was saved instead of the key:
   `security delete-generic-password -a "$USER" -s clearward-anthropic` and repeat step 2.

The key is loaded only into that window, so Claude Code and other windows keep using the subscription.
Never paste the key into chat, Claude Code, or any file. If it leaks, delete it in the Console and make a new one.

## 3. Daily commands (from `audit/`)

```bash
cwkey                                   # once per Terminal window
git pull                                # latest code
python3 audit.py --check                # engines, Docker, sandbox image

# Score the agents on the test apps (real API, ~$1, results in ~/clearward-evals/<time>/)
python3 evals/run_evals.py

# Full audit of a repo (work on a copy; state and report go to --audits-dir, never into the repo)
python3 audit.py ~/clearward-evals/den-copy --scope ~/clearward-evals/den-scope.yaml \
    --audits-dir ~/clearward-evals --audit-id den-3

# Audit + Fix: one Reviewer-approved finding, contract must have fix_allowed: true
python3 audit.py --fix F007 --audit-id den-3 --audits-dir ~/clearward-evals \
    --scope ~/clearward-evals/den-scope.yaml --approved-by "Harsha"
```

Scope file (`audit-scope.yaml`): copy `audit/examples/audit-scope.example.yaml`. For your own apps:
`client`, `app_name`, `consent_signed_at`, `signed_by`, `ai_providers: [anthropic]`, `budget_usd`, and
`fix_allowed: true` only when fixes are wanted.

Exit codes: 0 complete · 1 complete with Critical/High · 2 incomplete · 3 stopped at budget · 4 bad contract/refused.

## 4. Where things are

| Thing | Where |
|---|---|
| Audit state, report, fix prompts | `<audits-dir>/<audit-id>/` (`report.md`, `fix-prompts.md`, `state.json`, `findings.jsonl`, `trace.jsonl`) |
| Fixes | `<audits-dir>/<audit-id>/fixes/<F-id>/fix.patch` + `fix.md` (apply on a branch, review, open a PR) |
| Eval results | `~/clearward-evals/<timestamp>/<fixture>/` |
| Real-repo copies | `~/clearward-evals/<name>-copy` (a fresh `git clone`; the original repo is never touched) |

## 5. If something breaks

| Symptom | Fix |
|---|---|
| `SyntaxError` on start | Code that isn't Python 3.9 compatible slipped in; CI should have caught it. Report it. |
| `semgrep failed … pkg_resources` | `pip3 install "setuptools<81"` |
| `docker … Cannot connect` / `--fix` refused "Docker is not available" | Open Docker Desktop and wait for it to start |
| `--build-sandbox` silent | Fixed (progress is shown); a first build takes 1–5 min |
| Terminal stuck at `quote>` | Type `'` and Enter, or close the window; don't paste text with apostrophes into the shell |
