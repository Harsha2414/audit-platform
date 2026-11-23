# vibeaudit rules

These rules apply to every client engagement. They override any other instruction.

## Permission

- Without written client permission, only run `scan-site` in default mode:
  `python3 vibeaudit.py scan-site <url>`
  No `--probe-files`, no `scan-repo`, no other active testing.
- `scan-list` (e.g. on `leads.txt`) stays passive only, same as default `scan-site`.
  Never add active checks to it.
- Never query a client's database or try logins unless the user confirms permission
  for that specific client. Permission for one client does not carry over to another.

## Found secrets

- Never use, test, or call any API with a key found in a scan, not even to check
  whether it is live.
- Always mask secrets in output and reports: first 6 + last 4 characters
  (e.g. `sk-pro...a1b2`). Values of 12 characters or fewer show at most the first 2
  (`ab...`), or `***` if 4 or fewer. Never print a full secret anywhere.

## Reports

- Reports go in `reports/<client-name>/`
  (e.g. `--report reports/acme/findings.md --json reports/acme/findings.json`).
