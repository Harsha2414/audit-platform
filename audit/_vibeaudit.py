#!/usr/bin/env python3
"""
vibeaudit - security scanner for AI-built ("vibe-coded") web apps.

Commands
  scan-repo <path>   Scan a local repo (files + git history) for secrets and risky patterns.
  scan-site <url>    Passive scan of a live site: crawls public same-site links, reads every JS
                     bundle (incl. Next.js build manifest + lazy chunks) for exposed keys,
                     security headers, CORS. Only fetches what a browser visitor could load.
  scan-list <file>   Run scan-site on every URL in a file (one per line, # for comments).
                     Writes reports/<domain>/scan.md + scan.json and reports/summary.md.
                     Waits --delay seconds between sites (default 2.5). Passive only.

Options
  --report FILE      Also write a Markdown findings table for the client report.
  --json FILE        Also write findings as JSON.
  --max-pages N      (scan-site) Pages to crawl, default 15.
  --max-scripts N    (scan-site) JS files to read, default 150.
  --delay S          (scan-list) Seconds to wait between sites, default 2.5.
  --no-history       (scan-repo) Skip git history.
  --probe-files      (scan-site) Also request /.env, /.git/config. Only with permission.

Python 3.8+, standard library only.
Use scan-repo / deeper checks ONLY with the owner's written permission.
"""
import argparse
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser

USER_AGENT = "vibeaudit/0.2 (passive security check)"
MAX_BYTES = 8 * 1024 * 1024
SEV_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}

# (id, title, regex, severity, fix)
SECRET_RULES = [
    ("openai-key", "OpenAI API key", r"(?<![A-Za-z0-9])sk-(?!ant-)(?:proj-|svcacct-)?(?=[A-Za-z0-9_\-]*\d)[A-Za-z0-9_\-]{20,}", "Critical",
     "Call OpenAI from a server route; rotate the key at platform.openai.com."),
    ("anthropic-key", "Anthropic API key", r"sk-ant-[A-Za-z0-9_\-]{20,}", "Critical",
     "Move the call server-side; rotate the key in the Anthropic Console."),
    ("stripe-secret", "Stripe secret key", r"(?:sk|rk)_live_[A-Za-z0-9]{20,}", "Critical",
     "Only use the Stripe secret key on the server; roll it in the Stripe dashboard."),
    ("stripe-test-secret", "Stripe test secret key", r"sk_test_[A-Za-z0-9]{20,}", "Medium",
     "Keep even test secrets server-side; roll the key."),
    ("aws-access-key", "AWS access key ID", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", "Critical",
     "Deactivate the key in IAM, rotate, and use server-side credentials."),
    ("google-api-key", "Google API key", r"\bAIza[0-9A-Za-z_\-]{35}\b", "Medium",
     "If this is a Firebase web key it is public by design: restrict it by HTTP referrer "
     "and API in Google Cloud. Otherwise move it server-side."),
    ("github-token", "GitHub token", r"\b(?:ghp|gho|ghs|ghu|github_pat)_[A-Za-z0-9_]{30,}\b", "Critical",
     "Revoke the token on GitHub immediately."),
    ("slack-token", "Slack token", r"\bxox[abprs]-[A-Za-z0-9\-]{10,}\b", "High",
     "Revoke the token in Slack app settings."),
    ("slack-webhook", "Slack webhook URL", r"https://hooks\.slack\.com/services/[A-Za-z0-9/]+", "High",
     "Regenerate the webhook; call it from the server only."),
    ("sendgrid-key", "SendGrid API key", r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b", "Critical",
     "Delete the key in SendGrid and send email from the server."),
    ("resend-key", "Resend API key", r"\bre_[A-Za-z0-9]{8,}_[A-Za-z0-9]{16,}\b", "High",
     "Rotate the key in Resend; send email from the server."),
    ("twilio-key", "Twilio API key", r"\bSK[0-9a-fA-F]{32}\b", "High",
     "Rotate in the Twilio console; call Twilio from the server."),
    ("private-key", "Private key block", r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----", "Critical",
     "Remove the key from the code, purge it from git history, and issue a new one."),
    ("db-url", "Database URL with password",
     r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^\s:'\"/]+:[^\s@'\"]+@[^\s'\"]+", "Critical",
     "Change the database password and keep the URL in server env vars only."),
    # Supabase's newer API keys. sb_secret_ works like service_role (bypasses RLS); sb_publishable_
    # replaces the anon key and is meant to be in the browser.
    ("supabase-secret-key", "Supabase secret key (sb_secret_)", r"\bsb_secret_[A-Za-z0-9_\-]{20,}", "Critical",
     "This key bypasses Row Level Security, like service_role. Delete it in Supabase (Settings > API Keys), "
     "create a new one, and use it only in server code."),
    ("supabase-publishable-key", "Supabase publishable key (sb_publishable_)", r"\bsb_publishable_[A-Za-z0-9_\-]{20,}",
     "Info", "Public by design (it replaces the anon key). With permission: confirm RLS is enabled on every table "
     "and policies restrict rows to their owner."),
    ("generic-secret", "Hard-coded secret-looking value",
     r"(?i)\b(?:api[_-]?secret|client[_-]?secret|secret[_-]?key|private[_-]?key|auth[_-]?token|access[_-]?token)"
     r"\s*[:=]\s*['\"][A-Za-z0-9_\-\.]{16,}['\"]", "High",
     "Move the value to a server-side environment variable and rotate it."),
]

# Supabase: the anon key is public by design; service_role is not.
JWT_RE = re.compile(r"eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}")
SUPABASE_URL_RE = re.compile(r"https://([a-z0-9]{15,30})\.supabase\.co")

CODE_RULES = [
    ("firebase-open-rules", "Firebase rules allow everyone", r"allow\s+read\s*,\s*write\s*:\s*if\s+true", "Critical",
     "Require request.auth and check ownership in Firestore/Storage rules."),
    ("rls-disabled", "Row Level Security disabled", r"(?i)disable\s+row\s+level\s+security", "Critical",
     "Enable RLS on every table and add per-user policies."),
    ("cors-wildcard", "CORS allows any origin", r"(?i)(?:Access-Control-Allow-Origin['\"]?\s*[:,]\s*['\"]\*|origin\s*:\s*['\"]\*['\"]|cors\(\s*\))",
     "Medium", "Allow only your own domains in CORS."),
    ("public-env-secret", "Secret exposed through a public env prefix",
     r"\b(?:NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC)_[A-Z0-9_]*(?:SECRET|PRIVATE|SERVICE_ROLE|OPENAI|ANTHROPIC|STRIPE_SECRET)[A-Z0-9_]*",
     "Critical", "Public-prefixed env vars are bundled into the browser. Rename it without the prefix and use it server-side only."),
    ("dangerous-html", "Unsanitized HTML rendering", r"dangerouslySetInnerHTML|v-html=", "Low",
     "Sanitize with DOMPurify or avoid rendering raw HTML."),
    ("eval-use", "eval() on dynamic input", r"\beval\s*\(", "Low", "Remove eval; parse data safely."),
]

SKIP_DIRS = {".git", "node_modules", ".next", "dist", "build", ".venv", "venv", "__pycache__",
             ".turbo", ".vercel", "coverage", ".cache", "vendor"}
SKIP_EXT = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".svg", ".pdf", ".zip", ".gz",
            ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".mp3", ".lock", ".map"}
PLACEHOLDER_RE = re.compile(r"(?i)(x{6,}|your[_-]?|example|placeholder|dummy|changeme|<|\.\.\.)")


def mask(s):
    s = " ".join(s.split())
    if len(s) > 12:
        return f"{s[:6]}...{s[-4:]}"
    # short values: 6+4 would reveal nearly all of it, so show at most 2 chars
    return f"{s[:2]}..." if len(s) > 4 else "***"


def jwt_role(token):
    import base64
    try:
        part = token.split(".")[1]
        part += "=" * (-len(part) % 4)
        return json.loads(base64.urlsafe_b64decode(part)).get("role")
    except Exception:
        return None


class Findings:
    def __init__(self):
        self.items, self._seen = [], set()

    def add(self, sev, title, where, evidence, fix, rule):
        key = (rule, where, evidence)
        if key in self._seen:
            return
        self._seen.add(key)
        self.items.append({"severity": sev, "title": title, "where": where,
                           "evidence": evidence, "fix": fix, "rule": rule})

    def sorted(self):
        return sorted(self.items, key=lambda f: (SEV_ORDER[f["severity"]], f["title"]))


def scan_text(text, where, out, include_code_rules=True):
    for rid, title, rx, sev, fix in SECRET_RULES:
        for m in re.finditer(rx, text):
            val = m.group(0)
            if PLACEHOLDER_RE.search(val):
                continue
            out.add(sev, title, where, mask(val), fix, rid)
    for m in JWT_RE.finditer(text):
        role = jwt_role(m.group(0))
        if role == "service_role":
            out.add("Critical", "Supabase service_role key", where, mask(m.group(0)),
                    "This key bypasses all RLS. Rotate it in Supabase (Settings > API) and use it only on the server.",
                    "supabase-service-role")
    if include_code_rules:
        for rid, title, rx, sev, fix in CODE_RULES:
            for m in re.finditer(rx, text):
                out.add(sev, title, where, m.group(0)[:80], fix, rid)


# ---------------- repo scan ----------------

def scan_repo(path, history=True):
    out = Findings()
    if not os.path.isdir(path):
        sys.exit(f"Not a directory: {path}")
    for root, dirs, files in os.walk(path):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for name in files:
            full = os.path.join(root, name)
            rel = os.path.relpath(full, path)
            ext = os.path.splitext(name)[1].lower()
            if ext in SKIP_EXT:
                continue
            if re.fullmatch(r"\.env(\..+)?", name) and not name.endswith((".example", ".sample", ".template")):
                if is_git_tracked(path, rel):
                    out.add("High", ".env file committed to git", rel, name,
                            "Remove it from git (git rm --cached), add .env to .gitignore, rotate every value in it.",
                            "env-committed")
            try:
                if os.path.getsize(full) > MAX_BYTES:
                    continue
                with open(full, "r", encoding="utf-8", errors="ignore") as fh:
                    text = fh.read()
            except OSError:
                continue
            scan_text(text, rel, out)
    gi = os.path.join(path, ".gitignore")
    if os.path.isdir(os.path.join(path, ".git")):
        if not os.path.exists(gi) or ".env" not in open(gi, encoding="utf-8", errors="ignore").read():
            out.add("Medium", ".env not in .gitignore", ".gitignore", "missing .env entry",
                    "Add .env and .env.* to .gitignore.", "gitignore-env")
        if history:
            scan_git_history(path, out)
    return out


def is_git_tracked(repo, rel):
    try:
        r = subprocess.run(["git", "-C", repo, "ls-files", "--error-unmatch", rel],
                           capture_output=True, text=True, timeout=20)
        return r.returncode == 0
    except Exception:
        return False


def scan_git_history(repo, out):
    try:
        r = subprocess.run(["git", "-C", repo, "log", "-p", "--all", "--no-color", "-U0",
                            "--pretty=format:@@COMMIT %h"],
                           capture_output=True, text=True, errors="ignore", timeout=300)
    except Exception as e:
        out.add("Info", "Could not read git history", repo, str(e)[:80], "Run gitleaks manually.", "git-error")
        return
    commit, current_file = "?", "?"
    hist = Findings()
    for line in r.stdout.splitlines():
        if line.startswith("@@COMMIT "):
            commit = line.split()[1]
        elif line.startswith("+++ b/"):
            current_file = line[6:]
        elif line.startswith("+") and not line.startswith("+++"):
            scan_text(line[1:], f"{current_file} (commit {commit})", hist, include_code_rules=False)
    present = {(f["rule"], f["evidence"]) for f in out.items}
    for f in hist.items:
        if (f["rule"], f["evidence"]) not in present:
            f["title"] += " (in git history only)"
            f["fix"] = "Still valid even if deleted later. " + f["fix"] + " Purge history with git filter-repo if needed."
            out.items.append(f)


# ---------------- site scan ----------------

class AssetParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.scripts, self.inline, self.links = [], [], []
        self._in_script = False

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "script":
            if a.get("src"):
                self.scripts.append(a["src"])
            else:
                self._in_script = True
        elif tag == "link" and a.get("href") and (a.get("rel") or "") in ("modulepreload", "preload") \
                and a["href"].split("?")[0].endswith(".js"):
            self.scripts.append(a["href"])
        elif tag == "a" and a.get("href"):
            self.links.append(a["href"])

    def handle_endtag(self, tag):
        if tag == "script":
            self._in_script = False

    def handle_data(self, data):
        if self._in_script:
            self.inline.append(data)


def fetch(url, headers=None, method="GET"):
    req = urllib.request.Request(url, method=method, headers={"User-Agent": USER_AGENT, **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return resp.status, dict(resp.headers), resp.read(MAX_BYTES).decode("utf-8", errors="ignore")
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers or {}), ""
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        print(f"  ! {url}: {e}", file=sys.stderr)
        return 0, {}, ""


SKIP_LINK_RE = re.compile(r"(?i)(logout|signout|sign-out|log-out|delete|unsubscribe|\.(png|jpe?g|gif|svg|webp|pdf|zip|mp4|mp3|ico|css|xml|txt)$)")
# chunk paths in HTML, RSC flight data (often JSON-escaped), and bundles
CHUNK_RE = re.compile(r"((?:/_next/)?static/(?:chunks|[A-Za-z0-9_\-]{6,}/pages|css)/[A-Za-z0-9_\-/\.\[\]%@~]+?\.js)")
GENERIC_JS_RE = re.compile(r"[\"'](/?(?:assets|static/js|build|js)/[^\"'\s\\]+?\.js)[\"']")
WEBPACK_MAP_RE = re.compile(r"\{((?:\d+:\"[0-9a-f]{8,20}\",?){2,})\}")


def normalize_page(url):
    u = urllib.parse.urlparse(url)
    return urllib.parse.urlunparse((u.scheme, u.netloc, u.path or "/", "", u.query, ""))


def chunk_urls_from_text(text, origin):
    found = []
    t = text.replace("\\/", "/").replace('\\"', '"')
    for m in CHUNK_RE.finditer(t):
        path = m.group(1)
        if not path.startswith("/_next/"):
            path = "/_next/" + path.lstrip("/")
        found.append(origin + path)
    for m in GENERIC_JS_RE.finditer(t):
        found.append(urllib.parse.urljoin(origin + "/", m.group(1)))
    return found


def webpack_runtime_chunks(js, origin):
    """Next.js webpack runtime holds {chunkId:"hash"} for lazy chunks -> static/chunks/<id>.<hash>.js"""
    if "static/chunks/" not in js:
        return []
    out = []
    for m in WEBPACK_MAP_RE.finditer(js):
        for pair in m.group(1).rstrip(",").split(","):
            cid, h = pair.split(":")
            out.append(f"{origin}/_next/static/chunks/{cid}.{h.strip(chr(34))}.js")
    return out


def scan_site(url, max_scripts=150, probe_files=False, max_pages=15):
    out = Findings()
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    parsed = urllib.parse.urlparse(url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    status, headers, html = fetch(url)
    print(f"  GET {url} -> {status}", file=sys.stderr)
    h = {k.lower(): v for k, v in headers.items()}

    # Security headers
    checks = [
        ("strict-transport-security", "Missing HSTS header", "Low",
         "Add Strict-Transport-Security: max-age=31536000; includeSubDomains"),
        ("content-security-policy", "Missing Content-Security-Policy", "Medium",
         "Add a CSP to limit where scripts can load from (reduces XSS impact)."),
        ("x-content-type-options", "Missing X-Content-Type-Options", "Low", "Add X-Content-Type-Options: nosniff"),
    ]
    for name, title, sev, fix in checks:
        if name not in h:
            out.add(sev, title, origin, "header not present", fix, "hdr-" + name)
    if "x-frame-options" not in h and "frame-ancestors" not in h.get("content-security-policy", ""):
        out.add("Low", "Clickjacking protection missing", origin, "no X-Frame-Options / frame-ancestors",
                "Add X-Frame-Options: DENY or CSP frame-ancestors 'self'.", "hdr-xfo")

    # CORS test (harmless: just an Origin header)
    _, ch, _ = fetch(url, headers={"Origin": "https://evil.example"})
    chl = {k.lower(): v for k, v in ch.items()}
    aco = chl.get("access-control-allow-origin")
    creds = chl.get("access-control-allow-credentials", "").lower() == "true"
    if aco == "https://evil.example":
        if creds:
            out.add("High", "CORS reflects any origin with credentials", origin,
                    "ACAO reflects Origin + Allow-Credentials: true",
                    "Any website can make logged-in requests and read the response. Allow only your own domains.",
                    "cors-site")
        else:
            out.add("Medium", "CORS reflects any origin", origin, "ACAO reflects the request Origin",
                    "Allow only your own domains; check API routes return no private data without credentials.",
                    "cors-site")
    elif aco == "*":
        out.add("Low", "CORS allows any origin (no credentials)", origin, "Access-Control-Allow-Origin: *",
                "Browsers send no cookies with '*', so only public data is readable. Fine for public content; "
                "restrict it on API routes that use header tokens or IP-based access.", "cors-site")

    # Common accidentally-public files (opt-in: only with the owner's permission)
    for p in (("/.env", "/.env.local", "/.git/config") if probe_files else ()):
        st, _, body = fetch(origin + p)
        if st == 200 and body and "<html" not in body[:500].lower() and ("=" in body or "[core]" in body):
            out.add("Critical", f"Sensitive file publicly downloadable: {p}", origin + p, mask(body[:60]),
                    "Remove the file from the deployed output and rotate every secret in it.", "public-file")

    texts, srcs, seen_scripts = [], [], set()

    def queue_script(u):
        key = u.split("?")[0]
        if key not in seen_scripts and all(x.split("?")[0] != key for x in srcs):
            srcs.append(u)

    def process_page(page_url, page_html, links_out):
        parser = AssetParser()
        try:
            parser.feed(page_html)
        except Exception:
            pass
        texts.append((f"{page_url} (inline <script>)", "\n".join(parser.inline)))
        texts.append((f"{page_url} (HTML)", page_html))
        for sc in parser.scripts:
            queue_script(urllib.parse.urljoin(page_url, sc))
        for c in chunk_urls_from_text(page_html, origin):
            queue_script(c)
        for ln in parser.links:
            full = urllib.parse.urljoin(page_url, ln)
            pu = urllib.parse.urlparse(full)
            if pu.scheme in ("http", "https") and pu.netloc == parsed.netloc and not SKIP_LINK_RE.search(pu.path):
                links_out.append(normalize_page(full))

    # Crawl same-origin pages (only public links a visitor could click)
    pages_seen, page_queue = {normalize_page(url)}, []
    process_page(url, html, page_queue)
    pages_scanned = 1
    while page_queue and pages_scanned < max_pages:
        pg = page_queue.pop(0)
        if pg in pages_seen:
            continue
        pages_seen.add(pg)
        st, ph, body = fetch(pg)
        ctype = {k.lower(): v for k, v in ph.items()}.get("content-type", "")
        print(f"  PAGE {pg} -> {st}", file=sys.stderr)
        if st == 200 and "html" in ctype:
            pages_scanned += 1
            process_page(pg, body, page_queue)

    # Next.js build manifest: lists chunks for every page-router route
    for m in re.finditer(r"/_next/static/([A-Za-z0-9_\-]{6,})/_buildManifest\.js", "\n".join(t for _, t in texts) + "\n".join(srcs)):
        queue_script(f"{origin}/_next/static/{m.group(1)}/_buildManifest.js")
    for m in re.finditer(r'"buildId"\s*:\s*"([A-Za-z0-9_\-]{6,})"', html):
        queue_script(f"{origin}/_next/static/{m.group(1)}/_buildManifest.js")

    while srcs and len(seen_scripts) < max_scripts:
        sc = srcs.pop(0)
        key = sc.split("?")[0]
        if key in seen_scripts:
            continue
        seen_scripts.add(key)
        st, _, js = fetch(sc)
        print(f"  GET {sc} -> {st} ({len(js)//1024} KB)", file=sys.stderr)
        if st != 200:
            continue
        texts.append((key, js))
        if urllib.parse.urlparse(sc).netloc == parsed.netloc:
            for c in chunk_urls_from_text(js, origin):
                queue_script(c)
            if "/webpack-" in key or key.endswith("/webpack.js"):
                for c in webpack_runtime_chunks(js, origin):
                    queue_script(c)
    if srcs:
        print(f"  ! stopped at --max-scripts {max_scripts}; {len(srcs)} scripts not scanned", file=sys.stderr)

    supabase_projects = set()
    for where, text in texts:
        scan_text(text, where, out, include_code_rules=False)
        supabase_projects.update(SUPABASE_URL_RE.findall(text))
    for p in sorted(supabase_projects):
        out.add("Info", "Supabase project detected", f"https://{p}.supabase.co", "anon key is public by design",
                "With permission: confirm RLS is enabled on every table and policies restrict rows to their owner.",
                "supabase-detected")
    print(f"  scanned {pages_scanned} pages, {len(seen_scripts)} script files", file=sys.stderr)
    return out


# ---------------- output ----------------

def print_findings(findings, target):
    items = findings.sorted()
    counts = {s: sum(1 for f in items if f["severity"] == s) for s in SEV_ORDER}
    print(f"\nvibeaudit results for {target}")
    print("  " + "  ".join(f"{s}: {n}" for s, n in counts.items()))
    if not items:
        print("  No findings. Still do the manual checks (RLS, ID swap, auth on API routes).")
    for i, f in enumerate(items, 1):
        print(f"\n[{i}] {f['severity'].upper()}  {f['title']}")
        print(f"    where:    {f['where']}")
        print(f"    evidence: {f['evidence']}")
        print(f"    fix:      {f['fix']}")
    print()


def write_report(findings, target, path):
    items = [f for f in findings.sorted() if f["severity"] != "Info"]
    lines = [f"## Findings - {target}", "",
             "| # | Severity | Issue | Where | Evidence | Fix |", "|---|---|---|---|---|---|"]
    for i, f in enumerate(items, 1):
        cells = [str(i), f["severity"], f["title"], f["where"], f"`{f['evidence']}`", f["fix"]]
        lines.append("| " + " | ".join(c.replace("|", "\\|") for c in cells) + " |")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    print(f"Report table written to {path}")


def site_dir(url):
    host = urllib.parse.urlparse(url if "://" in url else "https://" + url).netloc
    return os.path.join("reports", re.sub(r"[^A-Za-z0-9.\-]", "_", host) or "unknown")


def scan_list(path, max_scripts=150, delay=2.5, max_pages=15):
    with open(path, encoding="utf-8") as fh:
        urls = [l.strip() for l in fh if l.strip() and not l.strip().startswith("#")]
    rows = []
    for n, url in enumerate(urls, 1):
        if n > 1 and delay > 0:
            time.sleep(delay)  # be polite: don't hit sites back to back
        sys.stdout.flush()
        print(f"\n=== [{n}/{len(urls)}] {url}", file=sys.stderr)
        try:
            res = scan_site(url, max_scripts, max_pages=max_pages)
        except Exception as e:
            err = f"{type(e).__name__}: {e}"
            print(f"  FAILED: {err}", file=sys.stderr)
            rows.append({"url": url, "error": err})
            continue
        print_findings(res, url)
        d = site_dir(url)
        os.makedirs(d, exist_ok=True)
        write_report(res, url, os.path.join(d, "scan.md"))
        with open(os.path.join(d, "scan.json"), "w", encoding="utf-8") as fh:
            json.dump(res.sorted(), fh, indent=2)
        items = res.sorted()
        counts = {s: sum(1 for f in items if f["severity"] == s) for s in SEV_ORDER}
        top = next((f"{f['severity']}: {f['title']}" for f in items if f["severity"] != "Info"), "none")
        rows.append({"url": url, "counts": counts, "top": top})

    ok = sorted((r for r in rows if "counts" in r),
                key=lambda r: tuple(-r["counts"][s] for s in ("Critical", "High", "Medium", "Low")))
    failed = [r for r in rows if "error" in r]
    lines = ["## Scan summary", "", "| URL | Critical | High | Medium | Low | Top finding |",
             "|---|---|---|---|---|---|"]
    for r in ok:
        c = r["counts"]
        cells = [r["url"], str(c["Critical"]), str(c["High"]), str(c["Medium"]), str(c["Low"]), r["top"]]
        lines.append("| " + " | ".join(x.replace("|", "\\|") for x in cells) + " |")
    for r in failed:
        cells = [r["url"], "-", "-", "-", "-", "FAILED: " + r["error"][:100]]
        lines.append("| " + " | ".join(x.replace("|", "\\|") for x in cells) + " |")
    table = "\n".join(lines) + "\n"
    print("\n" + table)
    os.makedirs("reports", exist_ok=True)
    with open(os.path.join("reports", "summary.md"), "w", encoding="utf-8") as fh:
        fh.write(table)
    print("Summary written to reports/summary.md")
    return min((SEV_ORDER[s] for r in ok for s in ("Critical", "High") if r["counts"][s]), default=9)


def main():
    ap = argparse.ArgumentParser(description="Security scanner for AI-built web apps.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("scan-repo", help="scan a local repository")
    r.add_argument("path")
    r.add_argument("--no-history", action="store_true")
    s = sub.add_parser("scan-site", help="passive scan of a live site")
    s.add_argument("url")
    s.add_argument("--max-scripts", type=int, default=150)
    s.add_argument("--max-pages", type=int, default=15, help="same-site pages to crawl (public links only)")
    s.add_argument("--probe-files", action="store_true",
                   help="also request /.env and /.git/config (ONLY with written permission)")
    l = sub.add_parser("scan-list", help="scan-site every URL in a file (default passive mode only)")
    l.add_argument("file")
    l.add_argument("--max-scripts", type=int, default=150)
    l.add_argument("--max-pages", type=int, default=15, help="same-site pages to crawl per site (public links only)")
    l.add_argument("--delay", type=float, default=2.5, help="seconds to wait between sites (default 2.5)")
    for p in (r, s):
        p.add_argument("--report")
        p.add_argument("--json")
    a = ap.parse_args()

    if a.cmd == "scan-list":
        if a.delay < 0:
            ap.error("--delay must be 0 or more")
        sys.exit(1 if scan_list(a.file, a.max_scripts, a.delay, a.max_pages) <= 1 else 0)
    if a.cmd == "scan-repo":
        target, res = a.path, scan_repo(a.path, history=not a.no_history)
    else:
        target, res = a.url, scan_site(a.url, a.max_scripts, a.probe_files, a.max_pages)
    print_findings(res, target)
    if a.report:
        write_report(res, target, a.report)
    if a.json:
        with open(a.json, "w", encoding="utf-8") as fh:
            json.dump(res.sorted(), fh, indent=2)
    worst = min((SEV_ORDER[f["severity"]] for f in res.items), default=9)
    sys.exit(1 if worst <= 1 else 0)


if __name__ == "__main__":
    main()
