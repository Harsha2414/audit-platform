# Decisions

Short records of choices that are not obvious from the code. Newest first.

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
