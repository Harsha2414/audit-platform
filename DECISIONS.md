# Decisions

Short records of code-level choices that are not obvious from the code. Newest first. Product and design decisions: [docs/design/decisions.md](docs/design/decisions.md).

## 2026-11-24: Python 3.9 is the floor, enforced by CI
The operator's Mac runs the macOS Python (3.9). All code stays 3.9-compatible (no `X | Y` types, no `match`, no backslashes inside f-string expressions), and `.github/workflows/tests.yml` runs every suite on 3.9 and 3.12 on every push and PR. Parsing with a newer Python's `feature_version=(3,9)` is not a valid check.

## 2026-11-24: The sandbox runs as the work copy's owner, never root
`--user` is the non-root user who owns the fix work copy, so it is writable on Linux hosts as well as Docker Desktop. If an audit itself runs as root, the work copy is handed to user 10001 and the container runs as 10001. A test fails if the container user is root.

## 2026-11-23: Build every agent first, then test them together on real apps
Operator's decision (after step 3): finish steps 4–6 using fixtures and fake-API tests, then do one combined real-API run (both evals, Den, a first real fix) and fix what it shows, instead of a real run after each step. PRs #5 and #6 stay open until that run.

## 2026-11-23: Triage can only dismiss low-level scanner noise
Triage marks; code decides. A `noise` mark dismisses only scanner findings proposed as Low or Info with no AI-directed text near them. Agent findings and anything Medium or higher go to the Reviewer, which never sees Triage's notes (independence). Duplicates merge into an existing finding, which keeps the higher severity.

## 2026-11-23: The Reviewer reads code, but can't write
The Reviewer runs with `read_excerpt` and `find_references` so it can follow helper functions instead of answering "needs review". It still answers with JSON that code applies (same rules as before); it never gets `set_verdict`, `add_finding` or `update_finding` in the harness.

## 2026-11-23: Report Writer output is checked, and optional
The Report Writer sees only approved findings (confirmed/likely). Fix prompts for other ids are dropped; a summary or action list that names another finding is rejected and the standard report is used. Its failure is a recorded gap, not an incomplete audit, because the standard report is complete without it.

## 2026-11-23: Client code runs only in the Docker sandbox, with no network
The Fix agent's test runs use `--network none`. The only networked step is downloading dependencies, with install scripts off (npm `--ignore-scripts`, pip wheels only), so no package or client code executes while the network is on. A full network allow-list proxy is not needed for this and is left for when audits move to the cloud.

## 2026-11-23: A fix passes only on outside checks, and a human applies it
Pass = non-empty diff without secrets, the scanner no longer reproduces the finding, tests/build still pass (if they passed before), and an independent fix reviewer approves. 3 attempts, each from the original code. Output is a patch; nothing is pushed, and the Fix agent can't touch tests, CI, lockfiles, manifests, `.env` files or existing migrations.

## 2026-11-23: Specialists run one after another for now
The design says specialists run in parallel. Step 3 runs them in sequence (database, then access_control) because the audit state isn't thread-safe yet and two agents is little time to save. Parallel runs come with the queue/worker work (separate processes, the findings store is already file-locked).

## 2026-11-23: A specialist that doesn't finish makes the audit incomplete
Every specialist must end with a JSON summary (`area_present`, `checked`, `not_checked`, `summary`). Not finishing (max turns, token limit, API failure, no summary, AI not allowed) is recorded, becomes a coverage gap, and the done check marks the audit incomplete. Its `not_checked` items are coverage gaps in the report.

## 2026-11-23: Agent quality is measured on an answer key
`evals/<fixture>.yaml` lists planted issues (file + line + what) and safe look-alikes. `evals/run_evals.py` runs the real harness and scores found / missed / false alarms. Any change to a prompt, model or tool is kept only if the score holds or improves (harness before/after rule).

## 2026-11-23: Agents reach code only through clearward-tools
`harness/toolbox.py` is the single gate (design §4). The walls are code: path confinement (incl. symlinks), read-only, masking on every output, 60-line excerpts, binary refusal, per-agent tool lists in `agents.yaml`. No specialist has `set_verdict`, and Triage can't add findings. `add_finding` checks that the quoted evidence is really in the file within 3 lines of the given line (an agent can't invent code), allows 2 tries, then drops the finding and records it in state. Findings are never deleted, only marked with a reason.

## 2026-11-23: MCP server in plain Python
`mcp_server.py` speaks MCP over stdio with the standard library only (initialize, tools/list, tools/call, ping), because the official `mcp` package needs Python 3.10+ and the operator's Mac may be older. One process = one agent role on one audit. It runs the same `ToolBox` code as the runner, so the walls can't differ between the two paths.

## 2026-11-23: Private key bodies are masked
`mask_text` now masks whole PEM private-key blocks and long base64 runs that mix digits with upper- and lower-case letters. Before this only the `BEGIN PRIVATE KEY` line was masked, so an excerpt starting inside a key embedded in code could show key material. `.env`-style files are shown as names only, values never.

## 2026-11-23: Harness mode is added next to the old CLI
`audit.py --scope FILE` runs the harness (contract, state, Reviewer, budget, done check); without `--scope` the old one-shot CLI behaves exactly as before, so existing tests and habits keep working. The harness reuses the same scanner functions rather than copying them.

## 2026-11-23: "Complete" is decided in code, not by an AI
`harness/contract_check.py` checks the contract's `done_when`: required engines ran, every finding has evidence and a verdict, budget not exceeded, no blockers. An incomplete or stopped audit still writes a report, clearly marked "not for delivery".

## 2026-11-23: AI verdicts pass through code rules
The Reviewer's answer is applied by `harness/reviewer.apply_rules`: findings are never deleted; a dismissal next to AI-directed text, or of a Critical/High without a written reason, becomes `needs_review`; unknown answers become `needs_review`. Client code is sent as `<untrusted_code>` data, masked.

## 2026-11-23: Engines don't phone home
Semgrep runs with its version check and metrics off. The version check hung ~100s behind a proxy, and metrics would send data about client code to a third party.

## 2026-11-23: One monorepo, histories kept
Merged vibeaudit, clearward and clearward-audit into `scanner/`, `web/`, `audit/` with `git subtree add` (no squash), so each project's commits stay in `git log`. One repo makes it possible to change the engine and both of its users in a single commit.
- Imported from each project's `main`. The `engine-sync` branches (single v0.2 engine, sync script, `sb_secret_` / `sb_publishable_` rules) came in later through the monorepo's `engine-sync` branch, also with `git subtree merge` so their commits are kept; the sync script now targets `web/api/_vibeaudit.py` and `audit/_vibeaudit.py`.
- Vercel deploys `web/` (Root Directory setting).

## 2026-11-23: Fixture keys are excluded from gitleaks by path
Fixtures plant fake keys so the scanners have something to find. `.gitleaks.toml` skips `audit/fixtures/` and `scanner/tests/fixtures/` only; `.gitleaksignore` holds single-finding fingerprints (none needed today). GitHub push protection is never bypassed: a block means the file is reviewed first.

## 2026-11-23: Engine has one source of truth
`scanner/vibeaudit.py` is the engine; `web/api/_vibeaudit.py` and `audit/_vibeaudit.py` are copies made by a sync script with a `--check` mode for drift. The copies had drifted (v0.1 vs v0.2 with different masking), so editing them directly is not allowed.

## 2026-11-23: Supabase new key formats
`sb_secret_` keys bypass Row Level Security like `service_role`, so they are Critical. `sb_publishable_` keys (like the anon key) are public by design and only Info. gitleaks does not know these formats, so the built-in rules are what catch them.

## 2026-11-23: OpenAI key rule ignores `sk-` inside words
The OpenAI rule matched `sk-` inside words ("ri**sk-**management-framework") and flagged two URLs as Critical in passive lead scans. The rule now needs no letter or digit right before `sk-` and at least one digit in the value (real keys are random and always have one). Both URLs are must-not-match tests in `scanner/tests/test_engine.py`. The Anthropic rule (`sk-ant-`) has the same shape but has not produced a false positive yet.

## 2026-11-22: Free scan pins the checked IP
DNS rebinding could change the answer between the SSRF check and the connection. `web/api/scan.py` resolves once, checks every address, then connects to that exact IP while TLS still verifies the hostname. Only ports 80 and 443, no proxies, verification redirects stay on the same domain.

## 2026-11-22: Free scan output depends on ownership
Unverified scans show counts and issue names only; locations and masked evidence need a verification token on the site. This keeps the free scan from being a leak finder for other people's sites.

## 2026-11-22: Fixtures live in audit/fixtures/, not tests/
semgrep's default ignore list skips `tests/`, so fixtures there were never checked by semgrep. Real client audits keep semgrep's default behaviour (documented in audit/README.md).

## 2026-11-22: Passive by default
`scan-site` (default) and `scan-list` only fetch what a browser would load. `--probe-files`, `scan-repo`, database queries and login attempts need the owner's written permission. Found keys are never used, not even to check if they are live.
