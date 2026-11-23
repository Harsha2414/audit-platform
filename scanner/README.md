# vibeaudit

Security scanner for AI-built ("vibe-coded") web apps: Lovable, Bolt, Cursor, v0, Replit.
Python 3.8+, no installs needed.

## Commands

```bash
# Passive scan of a live site (safe to run before you have permission:
# it only downloads the HTML and JS any visitor's browser downloads)
python3 vibeaudit.py scan-site https://their-app.com

# Passive scan of many sites: one URL per line, # for comments.
# Writes reports/<domain>/scan.md + scan.json and reports/summary.md
python3 vibeaudit.py scan-list sites.txt

# Full repo scan: files + git history (only with the owner's permission)
python3 vibeaudit.py scan-repo ./their-repo --report findings.md

# Extra probe for /.env and /.git/config on the live site (only with permission)
python3 vibeaudit.py scan-site https://their-app.com --probe-files
```

Options: `--report FILE` writes a Markdown findings table for the client report,
`--json FILE` writes JSON, `--no-history` skips git history.
Exit code is 1 when there are Critical or High findings (useful in CI later).

## What it checks

- **Secrets:** OpenAI, Anthropic, Stripe, AWS, GitHub, Slack, SendGrid, Resend, Twilio,
  Google keys, private keys, database URLs with passwords, Supabase `service_role` JWTs and
  `sb_secret_` keys (Critical; `sb_publishable_` is reported as Info, public by design),
  generic hard-coded secrets. Also checks git history, so deleted secrets still show up.
- **Config mistakes:** `.env` committed, `.env` not in `.gitignore`, secrets behind
  `NEXT_PUBLIC_` / `VITE_` / `REACT_APP_` prefixes, Firebase rules `if true`,
  `disable row level security`, CORS `*`.
- **Live site:** keys in JS bundles (follows Next.js / Vite chunks), missing security
  headers, CORS reflection, Supabase project detection.

## What it does NOT check (do these by hand, see the checklist in the plan doc)

Supabase RLS on each table, ID-swap access control, unauthenticated API routes,
rate limits on AI endpoints, Stripe webhook verification, file upload rules.

## Rules

Never use a key you find. Mask keys in messages and reports (the tool already does).
Report privately.

## One engine, three projects

`vibeaudit.py` is the single source of truth for the scanner engine. Copies live in
`clearward/api/_vibeaudit.py` (website free scan) and `clearward-audit/_vibeaudit.py` (Full Audit agent).
Never edit the copies: change `vibeaudit.py`, then

```bash
python3 tests/test_engine.py      # this repo's tests (offline)
python3 sync_engine.py            # copy to the other two projects
python3 sync_engine.py --check    # exit 1 if any copy has drifted
```

and run `python3 tests/test_scan.py` in clearward and `python3 tests/run_tests.py` in clearward-audit.
