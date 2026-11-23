# Clearward website + free scan

## Run locally
```bash
ALLOW_PRIVATE=1 python3 dev_server.py
# open http://localhost:3000
```
`ALLOW_PRIVATE=1` lets you scan test sites on localhost. Never set it in production.

## Deploy to Vercel
1. Push this folder to a GitHub repo, then in Vercel: Add New → Project → import the repo. No build settings needed.
2. In Project → Settings → Environment Variables add:
   - `CLEARWARD_SECRET` = a long random string (e.g. output of `openssl rand -hex 32`)
3. Deploy. Then Settings → Domains → add `clearward.dev`.
4. Replace every `CONTACT_EMAIL` in index.html with the real address, and paste Stripe links into `PAYMENT_LINKS`.

## How the free scan works
- `GET /api/scan?url=https://site.com` → counts + issue names, and a verification token.
- Owner adds `<meta name="clearward-verify" content="TOKEN">` to their homepage (or puts TOKEN in `/.well-known/clearward.txt`).
- `GET /api/scan?url=https://site.com&verify=1` → full findings with masked evidence.

## Limits and known gaps
- 5 pages, 60 scripts, ~40 s per scan. Large sites get a partial result (flagged `timed_out`).
- Rate limit is 10 scans/IP/hour per server instance. For real traffic, move it to Vercel KV / Upstash.
- Tokens are HMAC(domain); rotating CLEARWARD_SECRET invalidates all existing verifications.
- SSRF: hosts are resolved and checked before each request and on every redirect. A determined DNS-rebinding attack could slip between check and connect; pinning the resolved IP is a later hardening step.
