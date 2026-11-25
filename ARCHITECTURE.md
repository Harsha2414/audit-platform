# Architecture

What exists in the code **today**. The target design (v5), most of it not built yet, is [docs/design/architecture.md](docs/design/architecture.md).

```
                 scanner/vibeaudit.py   (the engine: secret rules, masking, live-site + repo scanning)
                    │  copied by the sync script (never edited in place)
          ┌─────────┴──────────┐
          ▼                    ▼
 web/api/_vibeaudit.py   audit/_vibeaudit.py
          │                    │
 web/api/scan.py         audit/audit.py
 free passive scan       Full Audit agent (paid, with written permission)
```

## scanner/ (engine + CLI)
- `vibeaudit.py`: one file, Python standard library only.
  - `SECRET_RULES`: regex rules with severity, e.g. OpenAI/Stripe/AWS keys, Supabase `service_role`, `sb_secret_` (Critical), `sb_publishable_` (Info).
  - `mask()`: first 6 + last 4 characters; values of 12 characters or fewer show at most 2, 4 or fewer show `***`.
  - `scan_site()`: passive live scan: HTML, same-site pages, JS bundles (Next.js manifest, Vite and webpack chunks), security headers, CORS, Supabase/Firebase detection. `--probe-files` is opt-in and needs permission.
  - `scan_repo()`: files + git history.
  - `scan_list()`: passive scan of many sites with a `--delay` between them; writes `reports/summary.md`.
  - `fetch()`: the single network function. Embedders replace it (see web/).
- Reports go to `scanner/reports/` (git-ignored).

## web/ (website + free scan, Vercel)
- `index.html`: the single-page site, no build step.
- `api/scan.py`: Vercel Python function `GET /api/scan?url=...&verify=1`.
  - Replaces the engine's `fetch` with `safe_fetch`, which resolves the host once, rejects private/internal addresses and non-80/443 ports, and connects to the checked IP (DNS-rebinding safe; TLS still verifies the hostname). Redirects are re-checked; verification never follows redirects to other domains.
  - One deadline per request, chunked reads, per-IP rate limit (in memory, per instance).
  - Without ownership verification it returns counts and issue names only. After the owner adds a meta tag or `/.well-known/clearward.txt` token (HMAC of the domain with `CLEARWARD_SECRET`), it returns locations and masked evidence.
  - Refuses to run without `CLEARWARD_SECRET` unless `ALLOW_PRIVATE=1` (local dev only).
- `dev_server.py`: local preview on http://localhost:3000.
- Deploying from this monorepo: set the Vercel project's Root Directory to `web/`.

## audit/ (Full Audit agent)
- `audit.py <repo> --name <client>` works on a copy of the client repo and writes `reports/<client>/report.md` + `findings.json`.
- Engines: gitleaks (secrets + history), semgrep (bundled rules in `rules/` + registry packs), osv-scanner / npm audit (dependencies), plus the built-in engine for secrets and the live site. `--check` reports MISSING / BROKEN engines.
- Own checks: Supabase RLS and policies, Firebase rules, API route map (Next.js, Express, Supabase edge functions, Vercel Python, Flask, FastAPI, Django) with auth / admin / AI rate-limit flags, Stripe webhooks and client-side prices.
- `--ai` sends masked findings to Claude for triage, only with client consent.
- Harness mode (`--scope`, `harness/runner.py`): client contract, state in `audits/<id>/`, Reviewer agent with code rules, budget cap, done check in code. See audit/README.md.
- Tool layer `clearward-tools` (`harness/toolbox.py`): the only way agents read client code or touch findings. Read-only, confined to the repo copy, masked, per-agent tool lists from `agents.yaml`, evidence-checked `add_finding`, no deletes, every call traced. Used in-process by `harness/llm.run_agent` and over stdio by `mcp_server.py`.
- Agents (`harness/specialists.py`, `triage.py`, `reviewer.py`, `report_writer.py`; instructions in `agents/`): Database, Access control and Payments + AI run after the scanners, then Triage, the Reviewer (read-only code tools) and the Report Writer. Specialists investigate through clearward-tools, and must finish with a summary. Measured by `evals/run_evals.py` against answer keys in `evals/`.
- Audit + Fix (`--fix`, `harness/fixer.py`, `harness/sandbox.py`): fixes one approved finding in a work copy; client code runs only in a locked-down Docker container; pass = finding gone + tests pass + independent fix reviewer approves; max 3 attempts; output is a patch for a human.
- Tests: `tests/run_tests.py` runs against `fixtures/` (planted fake keys and bad patterns); `tests/test_harness.py` (harness, fake API); `tests/test_tools.py` (every tool wall); `tests/test_agents.py` (agents, fake API); `tests/test_fix.py` (sandbox and Fix agent).

## Data and secrets
- Found secrets are never used or tested, and are masked everywhere (terminal, JSON, reports, logs, AI prompts).
- Lead lists and reports are git-ignored. `CLEARWARD_SECRET` and `.env` files are never committed.

## CI
`.github/workflows/tests.yml` compiles the repo and runs every suite (scanner, web, audit regression, harness, tools, agents, fix incl. a real-Docker sandbox test) on Python 3.9 and 3.12, plus gitleaks, on every push and pull request. Agent tests use fake API servers; no API key is stored in CI.
