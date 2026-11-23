# Clearward rules for Claude Code

## What this is
- index.html: the website (single page, no build step)
- api/scan.py: Vercel serverless function for the free scan (GET /api/scan?url=...&verify=1)
- api/_vibeaudit.py: the scanner engine, a synced copy of scanner/vibeaudit.py (monorepo root). Never edit it here: change
  scanner/vibeaudit.py, run `python3 sync_engine.py` in scanner/, then run tests/test_scan.py
- dev_server.py: local preview (`ALLOW_PRIVATE=1 python3 dev_server.py`, open http://localhost:3000)

## Safety rules (never change these without asking)
- The free scan stays passive: only public pages and JS a browser would load. Never add --probe-files, logins, database queries or API calls with found keys to the public endpoint.
- Unverified results show counts and issue names only. Locations and masked evidence only after ownership verification.
- Keep the SSRF protection in api/scan.py (check_host + SafeRedirect) on every fetch.
- Always mask secrets (first 6 + last 4 chars). Never log or store full keys.
- Never commit CLEARWARD_SECRET or any .env file.

## Workflow
- After any change: run the local preview, test with a fake site that has a planted key, then commit.
