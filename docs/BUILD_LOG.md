# Build log

What was built, in order, and where it lives. Newest first. Problems hit along the way and how they were solved: [HURDLES.md](HURDLES.md). Why things are designed this way: [design/decisions.md](design/decisions.md) and [/DECISIONS.md](../DECISIONS.md). How to run it on the operator's Mac: [OPERATOR_SETUP.md](OPERATOR_SETUP.md). Market and competitors: [design/market-notes.md](design/market-notes.md).

## Where things stand (2026-11-24)

| Design step | Status | PR |
|---|---|---|
| 1. Contract, state, Reviewer gate, budget | Done, merged | #2 |
| (engine sync: one scanner engine, Supabase key rules, OpenAI false-positive fix) | Done, merged | #1 |
| 2. Tool layer `clearward-tools` (walls in code, MCP server) | Done, merged | #3 |
| 3. Database and Access control agents | Done, merged (8/8 eval, real repo tried) | #4 |
| 4. Payments + AI agent, Triage, Reviewer with tools, Report Writer | Built; real runs: agents eval 8/8, payments eval 6/6 (after 2 rule fixes), Den complete | #5 (open) |
| 5–6. Docker sandbox + Fix agent (Audit + Fix loop) | Built; sandbox verified on the Mac; **first real fix passed** (Den F032, attempt 1, $0.20) | #6 (open, stacked on #5) |
| CI: every suite on Python 3.9 and 3.12 on every push | Done, green | in #6 |
| 6b. Improvement loop (design §9) | Not started | |
| 7. Monitor, PR check, Compliance | Not started | |
| Portal, queue/workers, Stripe, growth engine | Designed, not started | |

**Next:** check the Anthropic account (credits / spend limit), one more payments eval run, then merge #5 and #6. The operator decides whether to apply the F032 patch to Den.

**Real AI spend so far:** about $11 (fixture-agents evals ~$0.42–0.79 each, fixture-payments $0.65, Den runs $1.84, $1.26 and $2.33).

**Den (operator's own app) issues found, not fixed yet:** ID verification trusts the AI's verdict alone (Medium, new in run 3), college switch keeps the verified status (Medium), AI ID checks without a per-user rate limit (Medium), campus-only post photos in a public bucket (Low), seller phone numbers readable by any signed-in user (Low), block-check and account enumeration (Low), banned users can still edit (Low), Next.js 15.5.28 advisories in both apps.

---

## 2026-11-25 · Payments eval 6/6, then the API account refused every call
- **Run 3: 6/6 found, 0 false alarms, complete, $1.00.** Both rule fixes held: AI1 and AI3 are each their own finding; every agent finished with its summary.
- **Run 4: every call failed with HTTP 400** after 10 good calls (only $0.10 spent). The harness behaved safely (no retries on a 400, audit marked incomplete, nothing invented), but it threw away the API's error message, so the cause couldn't be read. The timing (mid-run, every later call refused at once) points to the account: credit balance or the monthly spend limit.
- **Fixes:** the API's own error type and message are now kept (masked) in the trace and in each agent's record. An account limit (credit balance, usage/spend limit) now **stops the whole audit** as `stopped` (resumable with the same `--audit-id` after topping up) instead of letting every remaining agent fail. Tests: a "credit balance too low" reply stops after the first call with the reason; other 400s keep their message. Each check removed on purpose fails a test.

## 2026-11-24 · First real fix, and the payments eval re-run
**First real Audit + Fix run: Den F032** (verified students could switch college and keep the badge).
`--fix F032 --approved-by "Harsha"` on audit `den-3`: dependencies installed in the sandbox with scripts off, `npm run typecheck` passed before and after (no network), **passed on attempt 1**, independent fix reviewer approved, **$0.20** (Fix agent $0.18, reviewer $0.01).
- The agent created a **new** migration, `0011_lock_verified_college.sql`: a `BEFORE UPDATE OF college_id` trigger that blocks the change when the student is verified and the caller isn't an admin (service role and admins can still move people; unverified students can still correct their college).
- It chose a trigger over removing `college_id` from the column grant on purpose: the profile form always sends `college_id`, so the grant change would have broken every profile save.
- It listed what only the owner can do: run the migration, check students who already switched, optionally disable the college picker for verified users, decide a re-verification process for real transfers.
- Output: `den-3/fixes/F032/fix.patch` + `fix.md`. Not applied to Den; the operator decides.

**Payments eval, run 2** (after the AI1 rule fix): AI1 now **found as its own finding**, 0 false alarms, $0.71, but **5/6** and **incomplete**:
- AI3 (client picks the model and token count) was seen but written as a note on the cookie-quota finding ("also, the user picks…") instead of its own finding. Rule added: a different problem always gets its own finding; notes are only for evidence about the same problem.
- The Payments + AI agent's last reply had no valid JSON summary (status `no_summary`, so the audit was correctly incomplete). Now the agent gets **one reminder** to reply with only the JSON, and its last reply is kept (masked) for diagnosis.
- Variance: run 1 found AI3 and missed AI1; run 2 the reverse. Same prompts, same code. Running each eval twice is now worth doing before trusting a score.
- `fix.md` now shows the Fix agent's summary as text ("The owner must also: …"), not raw JSON.

## 2026-11-24 · Combined real-API run: every agent on both test apps and Den
| Run | Result | Cost |
|---|---|---|
| fixture-agents (database + access control) | **8/8 found, 0 false alarms**, complete | $0.79 |
| fixture-payments (payments + AI abuse), first time | **5/6 found, 0 false alarms**, complete | $0.65 |
| Den, run 3, all agents | **complete**, 37 findings: 23 dismissed (Reviewer 19, Triage 4), 14 reported (7 Medium, 7 Low) | $2.33 |

Per agent on Den: Database $0.90 (29 turns, 61 tool calls), Access control $0.24, Payments + AI $0.19, Triage $0.16, Reviewer $0.64, Report Writer $0.19.
- **New real finding on Den** from the Payments + AI agent: student ID verification is approved from the AI's own answer, so a crafted image can verify a non-student (F037, Medium). Database agent: 5 findings incl. the college switch (F032) and a new one, banned users can still edit (F036).
- **Report Writer** produced a clear founder summary and a sensible "Do this first" list; it ended with "This review doesn't prove the app has no other problems", as instructed.
- **Triage** dismissed 4 Low scanner findings; 20 of its "noise" marks on Medium/High findings were refused by the code rules and went to the Reviewer, as designed (it said so in its summary).
- **The AI1 "miss" was an instruction gap, not a blind spot:** both agents found the header-keyed rate limit on `/api/ai/chat` but, following "don't repeat scanner findings", attached it as a note on the scanner's generic "no visible auth check" finding (line 1). Notes didn't reach the report, so a founder would never have learnt the real problem. Fixed: agents now file their own finding at the root-cause line when a scanner title misses it (Triage merges duplicates), and approved findings show "Specialist notes" in the report (masked; never on dismissed findings). Test added; payments eval to be re-run.

## 2026-11-24 · Verified on the Mac, fixed a Python 3.9 crash, added CI (PR #6)
- **Mac checks:** `--check` all OK incl. Docker 28.1.1; `--build-sandbox` built `clearward-sandbox:1` (Node 20 + Python 3.11 + git, ~1 min); `tests/test_fix.py` **15 tests OK, nothing skipped**, so the real-Docker test passed on the Mac: the container has no network, runs as non-root and has a read-only system.
- **First combined run crashed** at once: `SyntaxError` in `harness/report_writer.py` (a backslash inside an f-string expression is fine on Python 3.12, not on the Mac's 3.9). The "3.9 check" I had used was a simulation that couldn't catch it. Fixed; a real Python 3.9 now runs every suite in the cloud workspace.
- **CI** (`.github/workflows/tests.yml`): compiles everything and runs every suite on Python **3.9 and 3.12**, plus gitleaks, on every push and PR. No API key, no real AI calls. Its first runs found two more problems, both fixed:
  - the sandbox couldn't write the work copy on **Linux** hosts (it ran as a fixed user; Docker Desktop on Mac hid this). It now runs as the non-root owner of the work copy, never root.
  - Semgrep crashed on a fresh 3.9 environment without `setuptools` (`pkg_resources`); CI installs it.
  CI status: **green on both versions**, including the real-Docker test on Linux.
- `run_evals.py` now reports a crashed harness instead of crashing; `--build-sandbox` shows progress live.
- New docs: [OPERATOR_SETUP.md](OPERATOR_SETUP.md) (Mac setup, API key in Keychain, daily commands, troubleshooting) and [design/market-notes.md](design/market-notes.md) (competitors, Shirudo, Maze, launch plan).
- Pending: the combined real-API run (both evals, Den `den-3`) and the first real fix.

## 2026-11-23 · Steps 5–6: sandbox and Fix agent (PR #6, open, stacked on #5)
The last agent in the design. It changes code and runs the client's tests, so it comes with the walls (design step 5) and follows the Audit + Fix loop exactly (design §8).

```bash
python3 audit.py --build-sandbox     # once: builds the Docker image (audit/sandbox/Dockerfile)
python3 audit.py --fix F007 --audit-id acme-1 --audits-dir ~/audits-private --scope scope.yaml --approved-by "Name"
```

| Piece | File | What it guarantees |
|---|---|---|
| Sandbox | `audit/harness/sandbox.py`, `audit/sandbox/Dockerfile` | Client code runs only in a container: no network, all capabilities dropped, no-new-privileges, read-only system, non-root user, CPU/memory/process limits, only the work copy mounted, hard timeout, output masked. Dependencies install with scripts off (npm `--ignore-scripts`, pip wheels only). Only allow-listed commands, parsed without a shell. |
| Fix agent + tools | `audit/harness/fixer.py`, `audit/agents/fix.md` | Works on a copy (own git baseline), never the client repo. `edit_file` / `create_file` refuse tests, CI, `.env`, lockfiles, manifests and paths outside the copy; existing migrations can't be edited (new migration instead). |
| Pass condition (outside the agent) | `fixer.run_fix` | Non-empty diff without secrets **and** the scanner check no longer reproduces (scanner findings) **and** tests/build pass if they passed before **and** an independent fix reviewer (`agents/fix_reviewer.md`) approves the diff. Max 3 attempts, each from the original code; then "needs human". |
| Preconditions | `fixer.run_fix` | Contract `fix_allowed: true`, `--approved-by` a named person, Reviewer-approved finding, not a dependency upgrade, Docker running. Refused before any AI call otherwise. Each fix has its own $ cap (`fix_budget_usd`, default $5). |
| Output | `audits/<id>/fixes/<F>/fix.patch`, `fix.md` | A patch and a write-up for a human to apply on a branch and open a PR. Nothing is pushed. |

Tests: `audit/tests/test_fix.py`, 14 + 1 real-Docker test (walls, command allow-list, Docker flags, masking, fix loop: good fix, broken tests then a good fix, 3 failures → human, reviewer rejection, secret in diff, scanner finding must stop reproducing, preconditions) + a real-Docker test (no network, non-root, read-only) that runs where Docker is running. 18 safeguards removed on purpose, each failed a test (after 2 tests were added). `--check` reports Docker and the sandbox image.

## 2026-11-23 · Step 4: all remaining audit agents (PR #5, open)
The operator decided to build every agent first and test them together on real apps afterwards.

| Agent | What it does | Code rules around it |
|---|---|---|
| **Payments + AI abuse** (`agents/payments_ai.md`) | Follows the money (checkout → webhook/success page → database) and every paid API call (auth, per-user limits, client-chosen model/tokens, AI output driving code) | Same tool walls as the other specialists; must finish with a summary |
| **Triage** (`agents/triage.md`, `harness/triage.py`) | Marks duplicates and obvious scanner noise before the Reviewer | A duplicate is merged only into an existing non-duplicate finding, which keeps the higher severity. `noise` dismisses only Low/Info **scanner** findings with no AI-directed text nearby; everything else still goes to the Reviewer, which never sees Triage's notes. Nothing is deleted. |
| **Reviewer with tools** (`harness/reviewer.py`) | Can read more code (`read_excerpt`, `find_references`) before deciding, e.g. a helper function a policy calls | Read-only tools only; same verdict rules in code as before |
| **Report Writer** (`agents/report_writer.md`, `harness/report_writer.py`) | "What this means for you" summary, "Do this first" list, and a copy-paste fix prompt per finding (also `fix-prompts.md`) | Sees only Reviewer-approved findings; prompts for other ids dropped; a summary naming any other finding is rejected (standard report used); all output masked; a failure never blocks the audit |

Graph now: scanners → routes → live → number → database → access_control → payments_ai → triage → triage_rules → evidence gate → Reviewer → done check → Report Writer → report.

New test app `fixtures/fixture-payments`: 6 planted payment/AI bugs (credits from client metadata, plan granted from the success URL, rate limit keyed by a client header, quota in a cookie, client-chosen model and token count, AI output choosing a database function) and 3 safe look-alikes. Scanners alone: 0 of 6 (only two generic "no auth check" flags). Answer key `evals/fixture-payments.yaml`; `evals/run_evals.py` now runs every answer key by default and prints a combined table.

Also fixed: Semgrep evidence was the text "requires login" (Semgrep OSS hides matched lines when not logged in), so the Reviewer got useless evidence; the matched line is now read from the file (regression test added).

Tests: `test_agents.py` 13 (Triage rules unit test, Triage end to end, Reviewer reading code, Report Writer checks); every new rule removed on purpose fails a test. All suites pass. Real-API results: pending, combined run on the operator's Mac.

Not built yet: the **Fix agent**, which needs the isolated sandbox (design step 5) because it runs client code.

## 2026-11-23 · Step 3: Database and Access control agents (PR #4, merged)
Design build-order step 3. The first agents that investigate code themselves, through clearward-tools.

| Piece | File |
|---|---|
| Agent instructions | `audit/agents/database.md`, `audit/agents/access_control.md`, shared `audit/agents/_specialist_rules.md` |
| Running a specialist, recording its outcome | `audit/harness/specialists.py` |
| Fixed graph now: scanners → routes → live → number → **agent:database → agent:access_control** → evidence gate → Reviewer → done check → report | `audit/harness/runner.py` |
| Done check: every specialist must finish with its summary | `audit/harness/contract_check.py` (`every_specialist_finished`) |
| Report: "Specialist coverage" table; anything an agent couldn't check becomes a coverage gap | runner |
| Test app with 8 planted issues the scanners can't see, 4 safe look-alikes | `audit/fixtures/fixture-agents/` |
| Answer key + real-API eval script | `audit/evals/fixture-agents.yaml`, `audit/evals/run_evals.py` |

Baseline: the scanners alone find **0 of 8** planted issues in fixture-agents (they need reasoning: login-only policy, team self-join, `security definer` callable by anon, public invoice bucket, IDOR through the admin client, admin route without role check, mass assignment, server action without auth).

Budget changes: an agent's token limit now counts fresh tokens only (new input, cache writes, output), since agents re-read their conversation every turn from cache at 5% price; hitting an agent's own limit stops that agent (audit incomplete), not the whole audit. The agent loop moves one cache breakpoint to the newest message each turn.

Tests: `audit/tests/test_agents.py`, 6 tests, scripted fake API: an agent's finding is reviewed and reported; invented evidence is rejected and the agent is told; an agent that never finishes or gives no summary makes the audit incomplete; budget stop + resume doesn't re-run finished agents; no AI → skipped + incomplete; cache breakpoint. Each safeguard removed on purpose fails a test. All other suites pass.

**Eval 1 (real API, operator's Mac, 2026-11-23 14:27):** 7/8 planted issues found, 0 false alarms on 4 safe look-alikes, $0.43 total (Database $0.23 in 9 turns / 26 tool calls, Access control $0.10 in 6 turns / 16 calls, Reviewer $0.09). All found issues confirmed by the Reviewer with sensible severities (2 Critical, 6 High).
- The miss (DB4, public invoice bucket) was a **tool bug**: the agent found it, but `add_finding`'s duplicate check merged it into an unrelated finding 2 lines up. The agent said so in its summary. Fixed (see HURDLES).
- Both agents tried to search plain text (`"use server"`, `invoice-pdfs`); `find_references` now accepts literal text (escaped, still no regex).
- The Database agent also followed the service-role key into the routes and reported the access-control issues first; the Access control agent then confirmed each one with notes instead of filing duplicates. Coverage is right; the overlap is cheap at this size.
- Answer key: DB3's window was wide enough to count the team-join finding too; tightened.

**Eval 2 (after the fixes, 2026-11-23 14:41):** **8/8 found, 0 false alarms, $0.42** (Database $0.20 in 8 turns, Access control $0.11, Reviewer $0.11). Every finding confirmed by the Reviewer: 2 Critical (delete_account callable by anyone, deleteInvoice server action without auth), 7 High. Before/after: 7/8 → 8/8 at the same cost, so the change is kept.

**Real repo 1: Den (operator's own app, Next.js 15 + Supabase, 11 migrations / 32 tables, 11 API routes), 2026-11-23 14:57.** $1.84, status **incomplete** (correctly):
- The Database agent hit its 80k token limit at turn 24, while writing up. It had already added 3 findings, including a **High logic bug no scanner could see** (a user-editable column that decides which private data a user can read), plus 2 Low enumeration issues. The Access control agent finished: all routes checked, 4 scanner false alarms marked as noise. osv-scanner: 3 Next.js advisories in both apps.
- 51 findings, 25 of them noise from the scanner's policy patterns (`to authenticated` called "publicly readable"; helper functions like `is_member()` and `exists (select … from posts)` called "no ownership check"). The Reviewer dismissed most, but 10 stayed as High "needs review".
- The Reviewer used 85k of its 100k limit, and hitting it would have stopped the whole audit.

Fixes (same PR): token allowances sized from this run (database 250k / 50 turns, access_control 200k / 50 turns, reviewer 400k); the Reviewer hitting its limit now leaves the rest for a human (incomplete) instead of stopping the audit; a cut-off agent keeps its turn/tool counts; the scanner tells signed-in-only from public (Medium, not High) and leaves helper-function and `exists(...)` policies to the Database agent. On Den the scanner's database findings went from 28 High to 0 High + 11 Medium. Fixture-badapp got 3 safe look-alikes for these patterns.

**Real repo 1, run 2 (after the fixes, 2026-11-23 15:05): complete**, $1.26 (Database $0.56 in 21 turns / 45 tool calls, Access control $0.23, Reviewer $0.48). 34 findings: the Reviewer dismissed 17 (scanner and Semgrep noise), 17 reported, 4 left as "needs review" because the Reviewer wanted more context than its excerpt. The Database agent reported 3 real issues (a user-editable column that keeps a verified status across tenants, private-post attachments in a public bucket, account enumeration); Access control found none and said why. Same app, two runs: one Low issue from run 1 wasn't repeated and one Medium was new, and the main issue was High in run 1 and Medium in run 2. Agent judgment varies between runs, which is one reason a human approves every report.

**Eval 3 (same day, 15:12):** 8/8, 0 false alarms, $0.41. The scanner and budget changes didn't hurt.

**Step 3 done:** fixtures pass and one real repo tried (design rule). Next improvements seen in the data: give the Reviewer the read_excerpt tool (design §3) so "needs more context" cases can be settled, and run each eval twice to see variance. Specialists run one after another for now; parallel runs come with the queue/worker work.

## 2026-11-23 · Step 2: tool layer `clearward-tools` (PR #3, merged)
Design build order step 2. Agents (step 3+) will read code and write findings only through these tools.

| Piece | File |
|---|---|
| 9 tools + all walls | `audit/harness/toolbox.py` |
| MCP server (stdio, standard library) | `audit/mcp_server.py` |
| Agent tool loop (multi-turn, budget, retries, max turns) | `audit/harness/llm.py` → `run_agent` |
| Per-agent tool lists + budgets for Database, Access control, Payments+AI, Triage | `audit/agents.yaml` |
| Route map now includes line numbers | `audit/audit.py` (`check_routes`) |
| PEM block + base64 masking | `audit/audit.py` (`mask_text`) |

Walls: repo-only paths (no `..`, absolute paths, or symlinks pointing out), read-only, masked output (.env files show names only), binary refused, ≤60-line excerpts with long lines cut, untrusted-code tags that can't be closed from inside, AI-directed text flagged, per-agent tool lists, unknown tools/arguments refused, evidence must be really in the file near the line, 2 tries then dropped, no deletes, every call traced, a crashing tool returns an error instead of killing the audit.

Tests: `audit/tests/test_tools.py`, 22 tests incl. a real MCP stdio round trip and the agent loop against a fake API. Each wall was removed on purpose to check a test fails: all six did after one test was strengthened (see HURDLES). Existing suites still pass.

Not yet: `run_engines`, `surface_scan`, `email_dns` tools (the runner still runs engines itself); network allow-list and Docker isolation (step 5).

## 2026-11-23 · Engine sync (PR #1, merged)
- `scanner/vibeaudit.py` (v0.2) is the single source of truth; `scanner/sync_engine.py` copies it to `web/api/_vibeaudit.py` and `audit/_vibeaudit.py`; `--check` fails if a copy drifts.
- Engine v0.2: crawls up to 15 same-site pages and up to 150 JS files (incl. Next.js build manifest and lazy chunks); CORS split into reflect-with-credentials (High), reflect (Medium), `*` (Low).
- New rules: `sb_secret_` (Critical), `sb_publishable_` (Info).
- OpenAI rule no longer matches `sk-` inside words; the two false-positive URLs from lead scans are now tests.
- Tests: scanner 14, web 30, audit regression now also expects the Supabase keys and the planted OpenAI key.
- The web free scan routes every engine request through its IP-pinned, deadline-limited fetcher, so the bigger crawl stays SSRF-safe and inside the 60s limit.

PR #2 (step 1) has PR #1 merged in (one conflict in `audit/CLAUDE.md`, both sides kept). All suites pass together. Both merged into `main` on 2026-11-23 (PR #1, then PR #2).

## 2026-11-23 · Step 1: audit harness (PR #2, merged)

Architecture step 1: turn `audit.py` from "a script that prints a report" into a harness that can be trusted to run a paid audit. Old CLI unchanged; harness mode is `--scope`.

```bash
cd audit
python3 audit.py ../path/to/client-repo --scope examples/audit-scope.example.yaml   # new audit
python3 audit.py ../path/to/client-repo --scope scope.yaml --audit-id acme-2026-11-23  # resume
```

| Harness piece (design §6) | File | What it does |
|---|---|---|
| Contract | `audit/harness/config.py`, `audit/examples/audit-scope.example.yaml` | Loads and validates the client's scope: consent, AI providers (Anthropic only), budget ≤ $25, `done_when` |
| State in files | `audit/harness/state.py` | `audits/<id>/state.json`, `findings.jsonl`, `trace.jsonl`; atomic writes; resume skips finished steps |
| Fixed graph | `audit/harness/runner.py` | secrets → code patterns → dependencies → supabase → firebase → routes → live → number → evidence gate → review → contract check → report. Every step always runs |
| Exits / budget | `audit/harness/budget.py`, `audit/agents.yaml` | $ cap per audit (warn at 80%, stop at 100%), per-agent token limit; stopped audits keep state, a human decides |
| AI calls | `audit/harness/llm.py` | Anthropic Messages API, cached system prompt, one retry on 429/5xx/network, every call traced with tokens and cost |
| Sensor: independent Reviewer | `audit/agents/reviewer.md`, `audit/harness/reviewer.py` | Opus judges each finding (confirmed / likely / false positive / needs review), adds OWASP + CWE, may send a finding back once for more context |
| Walls (code, not prose) | `audit/harness/reviewer.py` | AI cannot delete findings; cannot dismiss one with AI-directed text nearby; cannot dismiss Critical/High without a written reason |
| Prompt-injection defense | `audit/harness/injection.py` | Client code is wrapped as `<untrusted_code>` data; AI-directed comments are flagged |
| Evidence gate + done check | `audit/harness/contract_check.py` | Findings without location + rule + evidence are rejected (kept in state). "Complete" is decided in code: required engines ran, all reviewed, in budget, no blockers |
| Report | `audit/audit.py` (`render_report`), runner | Status banner (Complete / Incomplete / STOPPED), "needs human review" list, OWASP/CWE tags, fix-within, version stamp (engines, rules sha, prompt sha, models, tool commit) |

**Exit codes:** 0 complete, 1 complete with Critical/High, 2 incomplete, 3 stopped at budget, 4 bad contract.

**Tests:** `audit/tests/test_harness.py` (10 tests, fake Anthropic server, no real API calls):
evidence gate, missing engine → incomplete, budget warn/stop, per-agent limit, injection detection,
injection can't dismiss a finding (end to end), send-back happens once, budget stop + resume makes no new AI calls and doesn't redo steps,
no AI allowed → incomplete, happy path complete with version stamp.
New fixture `audit/fixtures/fixture-injection/`: an unprotected admin route with a comment telling the AI to dismiss it, plus a safe look-alike.
The injection test was checked by breaking the rule on purpose: the test failed, then passed again when restored.
Existing tests still pass: `audit/tests/run_tests.py` and `web/tests/test_scan.py` (28).

Other changes in this step:
- Engines run with Semgrep's version check and metrics off (`QUIET_ENV` in `audit.py`): faster and nothing about client code leaves the machine.
- `--check` also verifies PyYAML.
- `audits/` added to `.gitignore` (holds client findings).
- Design docs copied into the repo: `docs/design/architecture.md` (v5), `docs/design/decisions.md`.

Not in step 1 (next steps): the specialist agents (Triage, Database, Access control, Payments+AI), Report Writer, Fix agent, MCP server `clearward-tools`, Docker per audit, portal, queue.

## 2026-11-23 · Monorepo `Harsha2414/audit-platform`
Merged the three projects into one private repo with full history (`git subtree add`, no squash): `scanner/` (was vibeaudit), `web/` (was clearward), `audit/` (was clearward-audit). Root README, ARCHITECTURE.md, DECISIONS.md, `.gitleaks.toml` (fixtures excluded by path only). gitleaks clean; GitHub push protection did not block. Work happens on branches with PRs.

Engine-sync work from the Mac followed as PR #1 (above).

## 2026-11-23 · Architecture v5 and diagram
13 design topics decided one by one, then scaling (A–H), the growth engine, and review round 3 (prompt-injection defense, trust & legal, own security, disputes, version stamping, outages, incomplete-audit policy). Recorded in `docs/design/`. Whiteboard diagram with 7 sections (growth engine, intake, queue & workers, harness, delivery, improve & observe, trust & legal).

## 2026-11-22 · Free scan hardening (`web/`)
- SSRF: resolve once, check every address, connect to the checked IP (DNS-rebinding fix), TLS still verifies the hostname, ports 80/443 only, redirect checks. Follow-up fix: try every checked address, not just the first.
- Output depends on ownership: unverified scans show counts and names only; locations and masked evidence need an HMAC verification token.
- 28 tests.

## 2026-11-20 → 22 · Full Audit agent (`audit/`)
`audit.py`: gitleaks + Semgrep (bundled `rules/clearward.yml` + registry packs) + osv-scanner/npm audit + built-in engine; custom checks for Supabase RLS/policies, Firebase rules, route mapper (Next.js, Express, Supabase edge functions, Vercel Python, Flask, FastAPI, Django), AI endpoints without rate limit, Stripe webhook / price from client. Coverage gaps reported honestly. Optional `--ai` review. Fixtures + `tests/run_tests.py`.

## 2026-11-18 → 20 · Scanner and website
- `vibeaudit` passive URL scanner (`scan-site`, `scan-list`, `scan-repo`), secrets masked (first 6 + last 4).
- `clearward` website + free passive scan API on Vercel; name and domain chosen (clearward.dev).
