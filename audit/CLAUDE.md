# Clearward audit agent: rules for Claude Code
- Run audits only on repos the client has given written permission for.
- Never modify the client's repository. Work on a copy; delete it after delivery.
- Never use, test or print a found secret. Keep masking (va.mask / mask_text) on every output path.
- Do not send unmasked code or secrets to any API. --ai only with client consent.
- When adding a check: add a fixture to fixtures/ (not tests/: semgrep skips it) with a bad and a safe example, run `python3 tests/run_tests.py`, then commit.
- _vibeaudit.py is a synced copy of scanner/vibeaudit.py (monorepo root). Never edit it here: change scanner/vibeaudit.py, run `python3 sync_engine.py` in scanner/, then run `python3 tests/run_tests.py`.
- Harness or tool changes: run `python3 tests/test_harness.py`, `python3 tests/test_tools.py` `python3 tests/test_agents.py` and `python3 tests/test_fix.py` too. Client code runs only through harness/sandbox.py (Docker, no network); never run a client's scripts on the host. Prompt, model or tool changes: run `python3 evals/run_evals.py` before and after (real API); keep the change only if the score holds or improves. Agents reach client code only through harness/toolbox.py; keep every wall there in code. Never weaken or delete a test to make it pass; a new safety rule needs a test that fails when the rule is removed.
- AI verdicts never delete findings. Keep the code rules in harness/reviewer.py (injection, Critical/High dismissals) in code, not in prompts.
- Harness state (`audits/`) holds client data: keep it outside the repo and never commit it.
