# Clearward audit agent: rules for Claude Code
- Run audits only on repos the client has given written permission for.
- Never modify the client's repository. Work on a copy; delete it after delivery.
- Never use, test or print a found secret. Keep masking (va.mask / mask_text) on every output path.
- Do not send unmasked code or secrets to any API. --ai only with client consent.
- When adding a check: add a fixture to fixtures/ (not tests/: semgrep skips it) with a bad and a safe example, run `python3 tests/run_tests.py`, then commit.
- _vibeaudit.py is a synced copy of scanner/vibeaudit.py (monorepo root). Never edit it here: change scanner/vibeaudit.py, run `python3 sync_engine.py` in scanner/, then run `python3 tests/run_tests.py`.
