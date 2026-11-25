# clearward-audit: Full Audit agent

One command turns a client's repository into a client-ready security report.

```bash
python3 audit.py ./client-repo --name "Acme" --url https://acme.app --ai
```
Output: `reports/acme/report.md` (send to client after review) and `reports/acme/findings.json`.

## Install the engines (once, on your Mac)
```bash
brew install gitleaks osv-scanner
pip3 install semgrep
```
Missing engines are skipped and the built-in scanner covers secrets, so it still works without them.

## What it checks
| Area | How |
|---|---|
| Secrets in code + git history | gitleaks + built-in rules (Supabase service_role, NEXT_PUBLIC_ leaks, .env committed) |
| Code patterns | Bundled Clearward Semgrep rules (eval, command/SQL injection, SSRF, open redirect, XSS, JWT decode, service key in client code, Python pickle/yaml/shell) + Semgrep registry packs (OWASP Top 10) when online |
| Dependencies | osv-scanner (all ecosystems), falls back to npm audit |
| Supabase | Every public table has RLS; policies with `using (true)`; login-only policies without ownership checks; RLS disabled |
| Firebase | Firestore/Storage rules `if true`, signed-in-only writes, test-mode expiry, Realtime DB `.read/.write: true` |
| API routes | Maps Next.js (app + pages), Express-style, Supabase edge functions, Vercel Python functions (`api/*.py`), Flask, FastAPI (incl. `APIRouter` / `Blueprint` prefixes) and Django `urls.py`; flags routes without auth, admin routes, AI endpoints without rate limits. If no routes are recognised in a repo with code, the report lists it as a coverage gap |
| Payments | Stripe webhooks without signature verification, prices taken from the request |
| Live site (`--url`) | Same passive checks as the free website scan |
| Claude review (`--ai`) | Removes false positives, re-rates severity, plain-English impact, specific fixes, executive summary |

**Note: semgrep skips `tests/` folders.** If the client's repo has no `.semgrepignore`, semgrep uses its built-in ignore list, which leaves out `tests/` and `test/` folders. So code patterns (eval, injection, XSS, ...) in those folders aren't checked. Secrets there are still scanned by gitleaks and the built-in secret scanner, which don't skip test folders. This is also why the test fixtures live in `fixtures/` and not under `tests/`.

## Options
- `--url URL`: also scan the live site (passive)
- `--ai`: Claude review. Needs `ANTHROPIC_API_KEY`. Model: `CLEARWARD_MODEL` (default `claude-sonnet-5-5`)
- `--offline`: skip online rule packs and OSV (fast; bundled rules still run)
- `--out DIR`: report folder (default `reports/`)

## Harness mode (paid audits)
```bash
cp examples/audit-scope.example.yaml ~/audits-private/acme/scope.yaml   # fill in from the signed scope
python3 audit.py ~/clients/acme-copy --scope ~/audits-private/acme/scope.yaml --audits-dir ~/audits-private
```
- Reads the client contract, keeps state in `<audits-dir>/<audit-id>/` (state.json, findings.jsonl, trace.jsonl, report.md), and resumes from the last finished step if run again with the same `--audit-id`.
- Every finding goes through the evidence gate and the Reviewer agent (Opus, `agents.yaml`). The AI can't delete findings, can't dismiss one next to AI-directed text, and can't dismiss Critical/High without a written reason.
- Stops at the contract's budget (max $25, warning at 80%).
- The report says Complete / Incomplete / STOPPED and lists findings that need a human. Nothing is sent to a client before a person approves it.
- Exit codes: 0 complete, 1 complete with Critical/High, 2 incomplete, 3 stopped at budget, 4 bad contract.
- Keep `--audits-dir` outside this repo: it holds client data.

## Tool layer (clearward-tools)
Agents never read the client's repo directly. They call tools in `harness/toolbox.py`: `list_routes`, `read_excerpt`, `find_references`, `get_schema`, `get_policies`, `get_findings`, `add_finding`, `update_finding`, `set_verdict`. Each agent gets only the tools listed for it in `agents.yaml`.

Same tools for Claude Code or the Agent SDK, as an MCP server (one role per process):
```bash
python3 mcp_server.py --repo ~/clients/acme-copy --audits-dir ~/audits-private --audit-id acme-2026-11-23 --role database
```

## Specialist agents and evals
In harness mode, three specialists run after the scanners: **Database** (RLS, policies, functions, storage, Firebase rules), **Access control** (every route and server action: auth, ownership, roles, mass assignment) and **Payments + AI** (prices, webhooks, credits, paid-API abuse). Then **Triage** merges duplicates and dismisses low-level scanner noise, the **Reviewer** (with read-only code tools) judges every finding, and the **Report Writer** adds a founder summary and fix prompts (`fix-prompts.md`). Their instructions are in `agents/`. They read code only through clearward-tools, add findings with exact evidence, and end with a summary of what they checked and couldn't check.

Measure them with the real API (costs about a few dollars, capped):
```bash
cwkey
python3 evals/run_evals.py          # scores every test app against its answer key in evals/
```
Results go to `~/clearward-evals/<timestamp>/`, never into the repo.

## Audit + Fix (sandboxed)
```bash
python3 audit.py --build-sandbox     # once (needs Docker Desktop running)
python3 audit.py --fix F007 --audit-id acme-1 --audits-dir ~/audits-private --scope scope.yaml --approved-by "Name"
```
Needs `fix_allowed: true` in the contract and a Reviewer-approved finding. Works on a copy, runs the project's tests only inside a locked-down Docker container (no network), up to 3 attempts, and writes `fixes/<id>/fix.patch` + `fix.md` for a human to apply. Nothing is pushed.

## Setup and daily use
Mac setup (engines, Docker, API key in Keychain) and the everyday commands: [../docs/OPERATOR_SETUP.md](../docs/OPERATOR_SETUP.md). Code must stay Python 3.9-compatible; CI checks it.

## Rules of use
- Only with the client's written permission and scope. `--ai` sends masked findings and short code excerpts to the Anthropic API: say so in the scope email.
- Read-only: never edits the client's repo, never uses a found key. Secrets are masked everywhere (terminal, JSON, report, AI prompt).
- "needs review" findings are heuristics (route auth, ownership checks): confirm before sending the report.
- Delete the client's repo copy when the audit is done.
