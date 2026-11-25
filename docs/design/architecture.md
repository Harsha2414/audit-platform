<!-- Design architecture v5. Code-level map of what exists today: /ARCHITECTURE.md. -->

# Clearward Audit Agents: Architecture

Version 5 · 2026-11-23 · Status: design approved incl. scaling, growth engine and review round 3 (steps 1–6 built; status per step in §12 and docs/BUILD_LOG.md). Diagram: https://claude.ai/artifact/PYDTAPsRXVxnVMcicGscyC All detailed decisions: [decisions.md](decisions.md).

Changes in v5: growth engine (§14), prompt-injection defense, trust & legal, own security/supply chain, re-tests/disputes, reproducibility, outage handling (§15). Changes in v4: scaling design (packs, queue/workers, cost routing, quality process, roles, client isolation, observability); see §13 and decisions.md. Changes in v3: orchestration is plain code (Audit Lead removed as an agent); every specialist runs on every audit; Fix agent added; severity, data safety, deployment and quality bar decided (see decisions.md). Changes in v2: all agents start on Opus 5.5 (downgrade only when fixtures prove it); bounded loops with outside checks (§7); Audit + Fix loop (§8); improvement loop with a human gate (§9).

## 1. Summary

One audit = **a code runner (fixed graph) + 6 AI agents** (Fix agent added for Audit + Fix), on top of a **code-only tool layer** (MCP server).
Rule of thumb: **tools find, agents judge, code decides "done", a human approves.**
Shape: a **fixed graph** (pipeline with defined branches), **bounded loops** whose pass/fail comes from outside the agent, inside a **harness** (tools, files as memory, recovery).

| Count | What |
|---|---|
| 1 | Code runner (not AI): runs the fixed graph, tracks state, enforces budgets |
| 4 | Specialist subagents: Triage, Database, Access control, Payments + AI abuse |
| 2 | Gate agents: Reviewer (independent), Report Writer |
| 1 | Fix agent (Audit + Fix only, sandboxed) |
| 7 | Deterministic tools (no AI): surface scan, email DNS, secrets, code patterns, dependencies, route mapper, DB rules parser |

Later products reuse the same parts: **Monitor** (scheduled re-scans), **PR check** (runs on every pull request), **Compliance** (drafts questionnaire answers from audit evidence).

## 2. Flow of one audit

1. **Intake → contract.** Client scope becomes `audit-scope.yaml` (what is allowed, what "done" means).
2. **Tool layer runs first** (code only, fast, cheap). Produces raw findings + coverage gaps.
3. **Code runner** gives each specialist only its slice. **Every specialist runs on every audit**; if its area doesn't exist it records that with evidence.
4. **Specialists run in parallel.** They investigate through tools (read code excerpts, read RLS policies, list routes) and add or update findings with evidence.
5. **Reviewer** (never saw how findings were made) checks every finding against its evidence: confirm, downgrade or reject. May send one finding back once (retry cap 1).
6. **Contract check** (code, not AI): every engine ran or its gap is recorded; every finding has evidence + reviewer verdict; budgets not exceeded. If not met → audit marked incomplete, never "done".
7. **Report Writer** turns approved findings into the client report.
8. **Human approval** before anything is sent to the client. Fix PRs (Audit + Fix) are always merged by a human.

## 3. Agents

| Agent | Model (start) | Later candidate | Job | Tools it may use | Budget |
|---|---|---|---|---|---|
| Triage | Opus 5.5 | Haiku 5.5 | Dedupe, drop obvious noise (test fixtures, public-by-design keys) | get_findings, update_finding, read_excerpt | 30k |
| Database | Opus 5.5 | Sonnet 5.5 | Who can read/write each table: RLS, policies, Firebase rules, storage buckets | get_schema, get_policies, read_excerpt, add_finding | 80k |
| Access control | Opus 5.5 | Sonnet 5.5 | Every route: is the user checked, do they own the resource, admin paths | list_routes, read_excerpt, find_references, add_finding | 120k |
| Payments + AI | Opus 5.5 | Sonnet 5.5 | Price tampering, webhook verification, AI endpoints without auth/limits | list_routes, read_excerpt, add_finding | 60k |
| Reviewer | Opus 5.5 | stays Opus | Independent judge of every finding | get_findings, read_excerpt, set_verdict | 100k |
| Report Writer | Opus 5.5 | Sonnet 5.5 | Report, PDF and fix prompts from approved findings only | get_approved_findings, write_report | 40k |
| Fix agent | Opus 5.5 | stays Opus | Fix one approved finding in a sandbox branch, max 3 attempts | read_excerpt, sandbox_run, propose_diff | 150k |

**Model policy:** start every agent on Opus while audit volume is low (quality and first testimonials matter most). Move an agent to a cheaper model only when it matches Opus on the fixtures (same planted issues found, no more false alarms). The Reviewer stays on Opus. Check current per-model pricing on docs.claude.com before changing.

Models are set in `agents.yaml`, never hard-coded. Every agent returns the same findings JSON, so models can be swapped and compared on the test fixtures. A second provider can be added later for the Reviewer (independent second opinion), with client consent naming every provider.

## 4. Tool layer (MCP server: `clearward-tools`)

All agent access to the client's code and data goes through one MCP server we own. **The walls live in the server, not in prompts.**

| Tool | Job (one each) | Fails loudly when |
|---|---|---|
| run_engines | gitleaks, Semgrep, OSV, built-in scanner; returns findings + coverage gaps | an engine is missing or broken |
| list_routes | Route map (Next.js, Express, Python, edge functions) | 0 routes in a repo with code |
| read_excerpt | ≤60 lines around file:line, **secrets masked** | path outside the repo, binary file |
| find_references | Where a function/middleware is used | symbol not found |
| get_schema / get_policies | Tables, RLS status, policies from migrations or a schema dump | no schema available |
| get_findings / add_finding / update_finding / set_verdict | Read/write the findings store; add_finding rejects findings with no evidence | missing file:line, rule id or evidence |
| surface_scan, email_dns | Passive live-site and DNS checks | blocked or unreachable target |

Server-enforced rules: read-only on the client repo, masking on every output, only allowed network hosts, every call logged to the trace.

Optional external MCPs, only with written client permission: GitHub (read-only, for PR check), Supabase in read-only mode (live RLS check instead of migrations).

## 5. Harness (what makes it reliable)

| Part | Implementation |
|---|---|
| **Contract** | `audit-scope.yaml`: repo, url, allowed checks, providers allowed, `done_when` (all engines ran or gap recorded; every finding has evidence + verdict; no agent over budget) |
| **Map** | Short `CLAUDE.md` / agent prompt files pointing to `docs/checks/*.md` (one page per check type), read only when needed |
| **Tools** | The MCP server above: one job per tool, small outputs, loud failures |
| **State** | `audits/<client>/state.json` (which agents finished, decisions, blockers) + `findings.jsonl`. A crashed audit resumes from files, not from chat history |
| **Sensors** | Fixture apps (planted issues + safe code) must stay green; every finding needs evidence that could be wrong (file:line + rule + excerpt); Reviewer is a separate agent |
| **Exits** | Token + time budget per agent; same error twice → stop and escalate; Reviewer may return a finding only once |
| **Walls** | Client repo mounted read-only in an isolated workspace; network allow-list; secrets masked at the tool layer; sending reports and merging fixes need human approval |
| **Traces** | `audits/<client>/trace.jsonl`: every agent's tool calls, inputs (masked) and outputs. Every false positive or miss becomes a new fixture + rule change |

## 6. Context engineering

- Each agent gets **only its slice**: the contract, its own instructions, the findings relevant to it, and nothing else up front.
- Code is pulled **on demand** through `read_excerpt` (small, masked), never by pasting the repo.
- Long-term memory is **files** (state, findings, trace), not conversation history, so nothing is lost to context compaction.
- Rules are found **when needed** via the map, not loaded all at once.

## 7. Loops (bounded, checked from outside)

A loop only helps when **something outside the agent** decides pass or fail. Self-review alone is not a pass condition.

| Loop | Pass condition (outside the agent) | Cap | On failure |
|---|---|---|---|
| Specialist investigation | add_finding accepts it (file:line + rule + excerpt present) | 2 tries per finding | drop the finding, note it in state |
| Reviewer send-back | Reviewer confirms after one clarification | 1 send-back | mark `needs review` for the human |
| Engine run | `--check` healthy, engine exits 0 | 2 tries | record a coverage gap |
| Whole audit | contract check in code passes | 1 resume after a crash | audit marked incomplete, human notified |

Every loop also stops on: same error twice, token budget spent, or time budget spent.

## 8. Audit + Fix loop

The one place "try until it passes" pays off, because the pass condition is objective.

1. Fix agent works in a **separate copy/branch** of the client's repo, never on their main branch.
2. For each Critical/High finding: write the fix → re-run the scanners on that file → run the client's own tests/build.
3. Pass = the finding no longer reproduces **and** tests/build are green **and** the Reviewer approves the diff.
4. Max **3 attempts** per finding, then stop and hand to a human with what was tried.
5. Output is a **pull request a human reviews and merges**. Nothing is pushed to production by an agent.

## 9. Improvement loop (gets better, with a human gate)

Agents never rewrite their own rules or prompts directly.

1. Traces show a miss or a false positive (from the Reviewer, a client, or a human check).
2. An agent **proposes** a change: a new fixture (bad + safe example) and a rule/prompt edit.
3. A **human approves** the proposal.
4. All fixtures must still pass before the change goes live. A change that breaks an old fixture is rejected.

## 10. Findings format (shared by every agent)

```json
{
  "id": "F012",
  "severity": "Critical|High|Medium|Low|Info",
  "category": "Secrets|Database|Access control|Payments|Abuse|Code|Dependencies|Configuration|Live site",
  "title": "Table 'orders' has no Row Level Security",
  "file": "supabase/migrations/001_init.sql",
  "line": 4,
  "rule": "cw-rls-missing",
  "evidence": "create table public.orders (...)",
  "found_by": "database-agent",
  "confidence": "high|medium|needs review",
  "verdict": "confirmed|likely|false_positive|null",
  "reviewer_note": "",
  "explanation": "",
  "fix": ""
}
```

## 11. How it runs

- **Runner:** Python (today's `audit.py` becomes the code runner) + Claude Agent SDK for the agents + the `clearward-tools` MCP server, one Docker container per audit. Operator's Mac for the first 10 audits, then a cloud sandbox.
- **Website + portal:** Next.js on Vercel + Supabase (auth, database, storage, realtime). Stripe for payments, a read-only GitHub App for code access.
- **Flow:** pay → sign scope → connect access → queued → running (live timeline) → operator approval → delivered (portal, PDF, fix prompts). Details in decisions.md Topic 12.

## 12. Build order

1. **Contract + state + Reviewer gate** (replaces today's single `--ai` call), all agents on Opus 5.5. Biggest quality win.
2. **MCP server** wrapping today's scanners and parsers, with masking and read-only enforced there.
3. **Database agent**, then **Access control agent**, each with new fixtures.
4. **Payments + AI agent**, **Triage**.
5. **Walls:** isolated workspace, network allow-list. **Exits + traces.**
6. **Audit + Fix loop** (§8) and **improvement loop** (§9).
7. Reuse for **Monitor**, **PR check**, **Compliance**.

Each step ships only when the fixtures pass and one real repo has been tried.

**Status (2026-11-24):** 1, 2, 3 done and merged. 4 and 5–6 built and tested (fixtures, fake API, sandbox verified on the operator's Mac); real-API run and first real fix pending (PRs #5, #6). The step-5 network allow-list is covered for now by `--network none` for client code plus install-scripts-off downloads; a full allow-list proxy comes with cloud workers. Improvement loop (§9) and step 7 not started. Details: docs/BUILD_LOG.md.

## 13. Scaling design (summary; details in decisions.md, Scaling A–H)

- **Packs (B, C):** core (runner, MCP server, findings format, Reviewer, Report Writer, portal) is built once; growth = adding stack, check, compliance and product packs (`packs/<name>/pack.yaml`). Stacks are auto-detected and shown to the client; unsupported stacks become coverage gaps. A pack is `supported` only after its fixtures pass the quality bar.
- **More clients (A):** Supabase job queue with safe locking; stateless one-job worker containers; 3 parallel at launch; priority Critical re-checks > paid audits > Watch > free scans. Designed for ~50 audits + 200 Watch apps/month, 10× by adding workers.
- **Cost (D):** all-Opus until 20 real audits, then per-agent before/after tests on cheaper models (Reviewer stays Opus); caching, Batch API, per-pack budgets; cost dashboard and $10 per-audit alert.
- **Quality (E):** failure tags (BLIND, FLOODED, CLUMSY, AMNESIAC, OVERCONFIDENT, STUCK, RECKLESS); before/after rule (run twice, revert if no measured gain); `failures.yaml` ledger; evals on every change, nightly, and weekly real-audit review; never weaken a test.
- **People (F):** Owner, Operator, Reviewer, Fixer; client admin/viewer; two-person rule once 2+ staff; every action logged.
- **Client separation (G):** per-audit containers, org-scoped RLS, per-client encryption keys (crypto-shredding on deletion), single-audit AI context, synthetic fixtures only (client code never reused), cross-org access test in CI.
- **Observability (H):** own Supabase tables + portal dashboards (operations, quality, agent health, cost, client view); alerts for eval drops, stuck jobs, slow approvals, cost spikes, cross-org attempts.

## 14. Growth engine (lead finding, human-approved outreach)

Discovery (code) → Batch Quick Scan (400–500 sites/day, passive, polite) → Lead qualifier (Opus) → Contact finder (security.txt / site's own contact) → Outreach writer (Opus: free fix first, masked evidence, opt-out) → **human approval in the dashboard (Send / Edit / Skip)** → Sender (daily cap, legal footer, opt-outs honored). US recipients first; other countries after legal advice. Do-not-scan and do-not-contact lists. Details: decisions.md, Growth engine.

## 15. Review round 3 additions

- **Prompt injection:** client code is data, never instructions; agents can't delete scanner findings, only mark them with a reason; MCP server flags AI-addressed text; injection fixtures in evals.
- **Trust & legal:** client agreement with liability cap and "no audit finds everything", DPA for EU/UK users, E&O insurance (lawyer drafts).
- **Own security & supply chain:** pinned, checksum-verified engines; no client install scripts or builds during audits; hardened operator Mac; self-audit + yearly outside pentest.
- **Client experience:** dispute button, one free re-test within 30 days, versions of engines/packs/models stamped on every report, outage → pause and retry (no silent provider switch), policy for incomplete audits.
