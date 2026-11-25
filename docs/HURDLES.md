# Hurdles

Problems hit while building, why they happened, and how they were solved. Newest first. Add one every time something costs more than a few minutes, so nobody hits it twice.

Format: **Problem** · **Cause** · **Fix** · **Lesson**

---

## 2026-11-25 · An eval run failed with "HTTP 400" and no reason
- **Problem:** the 4th payments eval run failed on every AI call after 10 good ones; the trace only said `HTTP 400`.
- **Cause:** the code recorded the status code and dropped the API's error body, so "out of credits" looked the same as a bad request. Most likely an account limit (credit balance or the Console spend limit), given the timing.
- **Fix:** keep the API's error type and message (masked); stop the audit as `stopped` on account limits so it can be resumed after topping up.
- **Lesson:** always keep the other side's error message. A status code alone sends you guessing.

## 2026-11-24 · A second problem hidden in a note, and a missing summary
- **Problem:** payments eval run 2: AI3 written as "also, the user picks the model" inside a note on another finding; and the Payments + AI agent ended without its JSON summary, making the audit incomplete.
- **Fix:** rule "a different problem always gets its own finding"; one reminder when the summary is missing (then it's recorded as `no_summary` with the agent's last reply kept, masked). Tests: a reminder recovers the summary; without it, exactly one reminder then incomplete.
- **Lesson:** the same eval moved 5/6 → 5/6 with different misses. Run evals twice before trusting a change.

## 2026-11-24 · Agents found the problem, the report didn't say it
- **Problem:** the payments eval scored AI1 as missed: a rate limit keyed by the client header `x-user-id`.
- **Cause:** both agents found it, but the rules said "don't repeat scanner findings; confirm with a note", so they put it in a note on the scanner's vaguer finding ("no visible auth check"). Notes never appeared in the report.
- **Fix:** rule changed (file your own finding at the root-cause line when the scanner's title misses it; Triage merges duplicates), and approved findings now show "Specialist notes". Test added.
- **Lesson:** the answer key measures what the founder will read, not what the agents knew. Keep it strict.

## 2026-11-24 · Code that only failed on the operator's Mac (Python 3.9)
- **Problem:** the combined real run crashed at once on the Mac: `SyntaxError: f-string expression part cannot include a backslash` in `report_writer.py`.
- **Cause:** Python 3.12 allows backslashes inside f-string `{…}`; 3.9 (macOS default) doesn't. My "3.9 check" parsed the files with 3.12's parser (`ast.parse(feature_version=(3,9))`), which doesn't catch this.
- **Fix:** moved the expression out of the f-string. Installed a real Python 3.9 in the workspace and ran every suite on it (all pass). Added GitHub Actions (`.github/workflows/tests.yml`) that compiles and tests everything on 3.9 and 3.12 on every push. `run_evals.py` now reports a crashed harness instead of crashing itself.
- **Side issue:** compiling with 3.9 left `__pycache__` files inside the test fixtures, which tests then tried to read as text. Compile with `PYTHONPYCACHEPREFIX` set so caches never land in the repo.
- **Lesson:** test on the exact runtime the operator uses, not a simulation of it.

## 2026-11-24 · The sandbox couldn't write the work copy on Linux
- **Problem:** CI (Linux) failed the real-Docker test: `touch: /work/ok: Permission denied`. It passed on the Mac because Docker Desktop maps file permissions loosely; on a Linux host every fix would have failed, which matters when audits move to cloud workers.
- **Cause:** the container always ran as user 10001, while the work copy belongs to whoever runs the audit.
- **Fix:** run as the (non-root) user who owns the work copy; if the audit runs as root, use 10001 and give the work copy to it. Never root inside the container (test fails if it is). Git gets `safe.directory` for that one work copy.
- **Lesson:** CI on Linux caught what the Mac hid. Test on both kinds of host.

## 2026-11-24 · Semgrep crashed on a fresh Python 3.9 install
- **Cause:** Semgrep imports `pkg_resources`, which only exists if `setuptools` is installed; new virtual environments don't include it. The audit reported "semgrep failed" and the regression test went red, as designed.
- **Fix:** CI installs `setuptools<81` with Semgrep. If `--check` is OK but an audit says "semgrep failed … pkg_resources", run `pip3 install "setuptools<81"`.

## 2026-11-24 · `--build-sandbox` looked frozen
- **Cause:** Docker's output was captured and printed only at the end (3–5 minutes on the first build). **Fix:** progress is shown live.

## 2026-11-23 · Couldn't find the API key in the Anthropic Console
- **Cause:** the key-creation flow offers several ways to connect; choosing **CLI** signs the Mac in with the `ant` tool and never shows a key. Our tool calls the API directly and needs a real key.
- **Fix:** Settings → API keys → Create key → pick **API key**. The key is shown once; copy it straight into Keychain. Written up in [OPERATOR_SETUP.md](OPERATOR_SETUP.md).

## 2026-11-23 · `cwkey` printed `key loaded: securit...`
- **Cause:** at Keychain's `password data for new item:` prompt the `security add-generic-password` command itself was pasted instead of the key, so the "key" stored was the command.
- **Fix:** `security delete-generic-password -a "$USER" -s clearward-anthropic`, then add again and paste the key. `cwkey` shows the first 7 characters so this is visible at once (a real key starts `sk-ant-`).

## 2026-11-23 · A failed fix attempt poisoned the next one
- **Problem:** in tests, attempt 1 broke the build; attempt 2 couldn't find the code it wanted to change because attempt 1's broken edit was still there.
- **Fix:** every attempt starts from the original code (`git reset --hard` + `git clean` in the work copy, installed dependencies kept); the agent is told its previous change was undone and why.

## 2026-11-23 · Fix safeguards that no test guarded
- "Install with scripts off" was only tested for projects without a lockfile (`npm install`), not `npm ci`; "the finding must stop reproducing" had no test where tests and the reviewer passed but the hole was still there. Both added; found by removing each safeguard on purpose.

## 2026-11-23 · No Docker daemon in the cloud workspace
- The sandbox can't run here, so tests use a fake runner that records the exact `docker run` arguments (network, capabilities, mounts, user), and a real-Docker test runs on the operator's Mac (skipped where Docker isn't running).

## 2026-11-23 · Semgrep evidence said "requires login"
- **Problem:** found while reading a test's output: every Semgrep finding's evidence was the text `requires login`, so the Reviewer saw no code in it.
- **Cause:** Semgrep OSS replaces the matched lines with that placeholder unless you're logged in to Semgrep.
- **Fix:** read the matched line from the file ourselves (masked). `run_tests.py` fails if the placeholder appears.

## 2026-11-23 · A test class that never ran
- **Problem:** removing Triage's safety rules on purpose didn't fail any test.
- **Cause:** the new unit-test class was appended after `unittest.main()`, so Python never reached it.
- **Fix:** moved it above. **Lesson:** the mutation check (remove the rule, watch a test fail) caught this; a green run alone wouldn't have.

## 2026-11-23 · Tests that passed for the wrong reason
- The "Reviewer never sees Triage's note" check looked for a phrase that was also in the test app's own code comments, and checked a finding the Reviewer never receives. Fixed with unique markers on a finding the Reviewer does judge.
- Fake APIs told agents apart by whether a request had tools; the Reviewer now has tools. They now identify agents by their instructions' first line.

## 2026-11-23 · Budgets from the design were guesses; a real repo ran them out
- **Problem:** on Den (11 migrations, 32 tables) the Database agent hit its 80k token limit at turn 24, just before finishing; the Reviewer used 85k of 100k for 51 findings.
- **Cause:** the design's per-agent budgets were set before any real run; the test app has 1 migration.
- **Fix:** sized from the real run (database 250k / 50 turns, access_control 200k / 50 turns, reviewer 400k). The audit's $ cap ($25) stays the hard stop. Revisit after every 10 audits.

## 2026-11-23 · The Reviewer running out would have stopped the whole audit
- **Cause:** the Reviewer's own token limit raised the same error as the audit-wide $ cap.
- **Fix:** the runner catches the agent's own limit, keeps the verdicts made so far, and leaves the rest unreviewed, so the audit is incomplete and a human finishes. Test added (fails without the fix).

## 2026-11-23 · Scanner noise on a real Supabase app
- **Problem:** half of Den's 51 findings were the scanner misreading normal policies: `to authenticated using (true)` reported as "publicly readable", `is_member(id)` / `exists (select … from posts …)` reported as "no ownership check". A human would have had 10 wrong High "needs review" items.
- **Fix:** signed-in-only reads are Medium ("every signed-in user can read every row"), writes High instead of Critical; policies that use a helper function or an `exists(...)` subquery are left to the Database agent, which reads the function. Den: 28 High → 0 High + 11 Medium. Three safe look-alikes added to fixture-badapp.
- **Lesson:** fixtures written by us are cleaner than real apps. Every real run should add its false alarms to a fixture.

## 2026-11-23 · Cut-off agents reported "0 tool calls"
- **Cause:** the counts lived in the loop that was interrupted. **Fix:** the agent loop attaches turns and tool calls to the error.

## 2026-11-23 · The eval's one miss was our tool, not the AI
- **Problem:** first real eval found 7/8; the public invoice-PDF bucket was "missed".
- **Cause:** the agent did find it. `add_finding` treated any finding in the same file and category within 3 lines as a duplicate, so the bucket (line 52) was merged into the unrelated `delete_account` finding (line 50). The agent wrote this in its `not_checked` list.
- **Fix:** a duplicate is now the same line, or the same rule within 3 lines. Test added with two different problems 2 lines apart (fails on the old check).
- **Lesson:** read the agents' traces and summaries before blaming the model. A miss can be a harness bug.

## 2026-11-23 · Agents couldn't search for plain text
- **Cause:** `find_references` only took identifiers, to keep regexes out. Agents needed `"use server"` and a bucket name.
- **Fix:** literal text is allowed and matched exactly (escaped), identifiers still match whole words.

## 2026-11-23 · Token limits would have stopped agents almost at once
- **Problem:** an agent re-sends its whole conversation every turn. Counting all of it against the agent's limit (e.g. 80k for Database) would end a 10-turn investigation early, and the limit stopped the whole audit.
- **Fix:** limits count fresh tokens only (new input, cache writes, output); one cache breakpoint moves to the newest message each turn, so re-reads cost 5%. Hitting an agent's own limit stops only that agent and marks the audit incomplete; the audit-wide $ cap still stops everything.

## 2026-11-23 · Old fake API broke when agents joined the audit
- **Cause:** `test_harness.py`'s fake server assumed every request was one plain-text message; agent requests are multi-part conversations with tools.
- **Fix:** the fake server reads both shapes and answers agent requests with a finished summary. The tests' assertions are unchanged.

## 2026-11-23 · A clean scanner report on a broken app
- **Problem:** the scanners report 0 findings on fixture-agents, which has 8 serious planted problems. A scanner-only audit would have called it clean.
- **Lesson:** this is why the specialists exist, and why their quality is measured on an answer key (`evals/`), not by how a report looks.

## 2026-11-23 · Private key bodies weren't masked
- **Problem:** found while testing `read_excerpt`. A private key pasted inside a code file (e.g. a template string in `lib/sign.ts`) only had its `-----BEGIN PRIVATE KEY-----` line masked; the base64 lines below it went out as-is. Same for the Reviewer's excerpts.
- **Cause:** secret rules work on single matches; a PEM body is many plain base64 lines, and an excerpt can start in the middle of a key, without the BEGIN line.
- **Fix:** `mask_text` masks whole PEM blocks and long base64 runs that mix digits with upper- and lower-case letters (paths and words don't). Test with a window that starts mid-key; it fails on the old code.
- **Lesson:** test masking on excerpt windows, not just whole files.

## 2026-11-23 · A safety wall with no test guarding it
- **Problem:** removing the `.env` masking on purpose didn't fail any test.
- **Cause:** the fixture `.env` only had key-shaped values, which the general masking hides anyway, so the test passed for the wrong reason.
- **Fix:** the test adds plain values (`DB_PASSWORD=correcthorse42`) that only the `.env` wall protects.
- **Lesson:** after writing a wall's test, delete the wall and watch the test fail. Done for all six tool walls.

## 2026-11-23 · `.env` masking hid the names too
- **Cause:** line numbers were added to the excerpt before masking, so `NAME=value` lines didn't match the pattern and the whole line was hidden. Safe, but agents need the names. **Fix:** the masker skips the line-number prefix.

## 2026-11-23 · Step numbering mix-up
- I called the specialist agents "step 2" in chat; the design's build order has the tool server first (agents use it). Followed the design: step 2 = tools, step 3 = Database + Access control agents.

## 2026-11-23 · Two PRs edited the same file
- **Problem:** PR #1 (engine sync) and PR #2 (harness) both added rules to the end of `audit/CLAUDE.md`, so whichever merged second would conflict.
- **Fix:** merged `engine-sync` into the harness branch, kept both sets of rules, re-ran every suite (scanner, web, audit regression, harness, sync `--check`, gitleaks). Merge PR #1 first, then PR #2.
- **Lesson:** when two branches are open at once, fold the earlier one into the later one before review, and run all suites, not just the ones you touched.

## 2026-11-23 · Couldn't compare branches in the cloud copy
- **Cause:** the repo was cloned shallow (1 commit), so `main..engine-sync` had no shared history.
- **Fix:** `git fetch --unshallow`, then fetch the branch explicitly.

## 2026-11-23 · `gh pr create` returned HTTP 403
- **Cause:** GitHub's GraphQL API isn't available from cloud Claude Code sessions.
- **Fix:** open PRs with the REST API: `gh api repos/<owner>/<repo>/pulls -f title=… -f head=… -f base=main -F body=@file.md`.

## 2026-11-23 · `--check` said Semgrep was BROKEN, but audits worked
- **Problem:** `audit.py --check` reported `BROKEN semgrep timeout`, while the regression tests (which run Semgrep) passed.
- **Cause:** `semgrep --version` checks online for a newer version. Behind a proxy that call hung ~98 seconds, past the 60-second health-check timeout. Scans already passed `--disable-version-check`; `--version` did not.
- **Fix:** every engine now runs with `SEMGREP_ENABLE_VERSION_CHECK=0` and `SEMGREP_SEND_METRICS=off` (`QUIET_ENV` in `audit.py`). `--version` now takes ~1 second.
- **Lesson:** engines must never phone home during an audit: it's slow, and metrics would tell a third party about client code.

## 2026-11-23 · Proving a test really protects a rule
- **Problem:** a passing test only proves something if it would fail when the rule breaks.
- **Fix:** for the prompt-injection rule, the rule was disabled on purpose; `test_injection_cannot_dismiss_a_finding` failed; rule restored, test passed. Do this for every new safety rule.

## 2026-11-23 · Client data could end up in git
- **Problem:** harness mode writes `audits/<id>/` (findings, code excerpts, traces) inside the repo folder by default.
- **Fix:** `audits/` in root `.gitignore`. Real audits should point `--audits-dir` outside the repo anyway.

## 2026-11-23 · Personal notes in design docs
- **Problem:** the design decisions included private notes about roles and ownership that don't belong in a code repo.
- **Fix:** the repo copy (`docs/design/decisions.md`) has a neutral line instead; the full version stays in the private project notes.

## 2026-11-23 · Creating the GitHub repo from the cloud workspace failed
- **Cause:** the `gh` CLI there had an invalid token.
- **Fix:** created the repo from the Mac with Claude Code (`gh auth login`, `gh auth setup-git`), then pushed from there. Cloud sessions push to existing repos through the session's git access.

## 2026-11-23 · Monorepo folder names collided on macOS
- **Problem:** commands assumed `Clearward/` and `clearward/` were different folders.
- **Cause:** the macOS file system is case-insensitive by default: they are the same folder.
- **Fix:** built the monorepo in a new folder (`ClearwardProjects/`). Never rely on case to tell folders apart.

## 2026-11-23 · Saving two project docs at once lost one
- **Cause:** parallel writes to the same project raced.
- **Fix:** write project docs one after the other.

## 2026-11-23 · OpenAI key rule flagged URLs as Critical
- **Problem:** passive lead scans flagged a Bloomberg careers URL ("…Ri**sk-**Enterprise…") and NIST's "ai-ri**sk-**management-framework" as leaked OpenAI keys.
- **Cause:** the rule matched `sk-` anywhere, even inside a word.
- **Fix (PR #1):** no letter or digit allowed right before `sk-`, and the value must contain a digit. Both URLs are now must-not-match tests; fake keys with digits still match and stay masked.
- **Lesson:** every false positive from a real scan becomes a test.

## 2026-11-22 · DNS rebinding in the free scan (SSRF)
- **Problem:** the scan checked that a hostname resolved to a public IP, then let the HTTP library resolve it again. An attacker's DNS could answer differently the second time (e.g. `127.0.0.1`).
- **Fix:** resolve once, check every address, connect to that exact IP, keep TLS verifying the hostname, ports 80/443 only.
- **Follow-up bug:** only the first resolved address was tried; when that one was unreachable (for example an IPv6 address on a network without IPv6), the scan failed. Fixed to try every checked address in order. 28 tests.

## 2026-11-22 · Fixture bugs Semgrep never saw
- **Problem:** the regression test failed: Semgrep found nothing in the fixtures.
- **Cause:** Semgrep's default ignore list skips `tests/` folders, and the fixtures lived in `tests/`.
- **Fix:** fixtures moved to `audit/fixtures/`. Documented in the README, because client repos have the same blind spot in their `tests/` folders (secrets there are still caught by gitleaks and the built-in engine).

## 2026-11-22 · Reports said "no gaps" when checks hadn't run
- **Problem 1:** osv-scanner's "no packages found" was reported as a network error.
- **Problem 2:** a repo where the route mapper found 0 routes still said "Coverage gaps: none".
- **Fix:** parse osv's message correctly; report "no API routes recognised" as a gap; added the Python route mapper (Flask, FastAPI, Django, Vercel Python).
- **Lesson:** a silent zero is worse than an error. Every check that didn't really run must show up as a gap.

## 2026-11-21 · Semgrep installed but "not found"
- **Cause:** `pip install semgrep` put it in a user bin folder not on `PATH`; then `pysemgrep` (which `semgrep` calls) was missing from `PATH` too.
- **Fix:** add the folder to `PATH` / symlink both `semgrep` and `pysemgrep`. `--check` now tells MISSING (not installed) apart from BROKEN (installed but fails) and shows the fix.

## 2026-11-20 · Terminal stuck at `quote>`
- **Cause:** pasting rules text with an apostrophe into zsh opened an unfinished quote.
- **Fix:** type `'` and Enter, or close the window. Write files with an editor or Claude Code, not by pasting text into the shell.
- Also: Claude Code's first-run trust prompt defaults to "No, exit"; use the arrow keys to pick "Yes".

## Known, not fixed yet
- **Anthropic key rule** (`sk-ant-`) has the shape the OpenAI rule had before its fix (could match inside words). No false positive seen yet; fix it the same way when one shows up.
- **Agent results vary between runs** on the same repo and on the same eval (Den: a Low found once, not the next time; payments eval: AI1 missed in run 1, AI3 in run 2). Mitigation today: human approval of every report. Planned: run each eval twice and track variance (design Scaling E).
- **Specialists run one after another**, not in parallel (fine at today's size; parallel with the queue/workers).
- **The macOS Python is 3.9 (end of life).** All code stays 3.9-compatible and CI checks it; moving the Mac to a newer Python (e.g. via Homebrew) would remove this constraint.
- **CI warns that Node 20 actions are deprecated** (checkout, setup-uv); harmless now, bump the action versions when new ones are out.
- **Vercel domain availability API returned 403** from the cloud workspace; domain was checked by hand.
