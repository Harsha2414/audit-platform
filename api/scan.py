"""
Clearward free scan API (Vercel Python serverless function).

GET /api/scan?url=https://example.com
    -> summary only: counts by severity + issue categories (no locations, no evidence),
       plus a verification token the site owner can publish to unlock details.

GET /api/scan?url=https://example.com&verify=1
    -> if the site publishes the token (meta tag or /.well-known/clearward.txt),
       returns the full findings (secrets are always masked).

Safety:
  - Passive only: fetches public pages and JS a browser would load.
  - SSRF protection: refuses private, loopback, link-local and cloud-metadata addresses,
    including on every redirect hop.
  - Hard time budget per scan, small page/script limits, simple per-IP rate limit.

Env vars:
  CLEARWARD_SECRET   required in production: HMAC key for verification tokens
  ALLOW_PRIVATE=1    local testing only: allow localhost targets
"""
import hashlib
import hmac
import ipaddress
import json
import os
import re
import socket
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _vibeaudit as va  # noqa: E402

SECRET = os.environ.get("CLEARWARD_SECRET", "dev-only-change-me").encode()
ALLOW_PRIVATE = os.environ.get("ALLOW_PRIVATE") == "1"
TIME_BUDGET = float(os.environ.get("SCAN_TIME_BUDGET", "40"))   # seconds per scan
FETCH_TIMEOUT = 8
MAX_PAGES = 5
MAX_SCRIPTS = 60
RATE_LIMIT = 10           # scans per IP per hour (per warm instance; use a KV store later)
_rate = {}


# ---------------- safety ----------------

class BlockedTarget(Exception):
    pass


def check_host(host):
    if not host:
        raise BlockedTarget("missing host")
    if ALLOW_PRIVATE:
        return
    h = host.lower().rstrip(".")
    if h in ("localhost",) or h.endswith((".local", ".internal", ".localhost")):
        raise BlockedTarget("internal host")
    try:
        infos = socket.getaddrinfo(h, None)
    except socket.gaierror:
        raise BlockedTarget("domain does not resolve")
    for info in infos:
        ip = ipaddress.ip_address(info[4][0].split("%")[0])
        if not ip.is_global or ip.is_multicast:
            raise BlockedTarget("non-public address")


class SafeRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        u = urllib.parse.urlparse(newurl)
        if u.scheme not in ("http", "https"):
            raise BlockedTarget("bad redirect scheme")
        check_host(u.hostname)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_opener = urllib.request.build_opener(SafeRedirect)
_deadline = [0.0]


def safe_fetch(url, headers=None, method="GET"):
    if time.time() > _deadline[0]:
        return 0, {}, ""
    u = urllib.parse.urlparse(url)
    try:
        if u.scheme not in ("http", "https"):
            raise BlockedTarget("bad scheme")
        check_host(u.hostname)
        req = urllib.request.Request(url, method=method,
                                     headers={"User-Agent": "ClearwardScan/1.0 (+passive check)", **(headers or {})})
        remaining = max(1.0, min(FETCH_TIMEOUT, _deadline[0] - time.time()))
        with _opener.open(req, timeout=remaining) as resp:
            return resp.status, dict(resp.headers), resp.read(va.MAX_BYTES).decode("utf-8", errors="ignore")
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers or {}), ""
    except BlockedTarget:
        return 0, {}, ""
    except Exception:
        return 0, {}, ""


va.fetch = safe_fetch  # the scanner engine uses this for every request


# ---------------- verification ----------------

def domain_of(url):
    return (urllib.parse.urlparse(url).hostname or "").lower().removeprefix("www.")


def token_for(domain):
    return "cw-" + hmac.new(SECRET, domain.encode(), hashlib.sha256).hexdigest()[:24]


def is_verified(url, domain):
    tok = token_for(domain)
    origin = "{0.scheme}://{0.netloc}".format(urllib.parse.urlparse(url))
    st, _, body = safe_fetch(origin + "/.well-known/clearward.txt")
    if st == 200 and tok in body:
        return True
    st, _, html = safe_fetch(origin + "/")
    m = re.search(r'<meta[^>]+name=["\']clearward-verify["\'][^>]*>', html, re.I)
    return bool(m and tok in m.group(0))


# ---------------- scan ----------------

CATEGORY = {
    "Critical": "Critical", "High": "High", "Medium": "Medium", "Low": "Low", "Info": "Info",
}


def run_scan(url, verified):
    _deadline[0] = time.time() + TIME_BUDGET
    st, _, _ = safe_fetch(url)
    if st == 0:
        return {"error": "Could not reach that site. Check the URL is public and starts with https://"}
    _deadline[0] = time.time() + TIME_BUDGET
    res = va.scan_site(url, max_scripts=MAX_SCRIPTS, probe_files=False, max_pages=MAX_PAGES)
    items = res.sorted()
    counts = {s: sum(1 for f in items if f["severity"] == s) for s in CATEGORY}
    out = {"url": url, "domain": domain_of(url), "counts": counts, "verified": verified,
           "timed_out": time.time() > _deadline[0]}
    if verified:
        out["findings"] = [{k: f[k] for k in ("severity", "title", "where", "evidence", "fix")} for f in items]
    else:
        seen, cats = set(), []
        for f in items:
            key = (f["severity"], f["title"])
            if key not in seen:
                seen.add(key)
                cats.append({"severity": f["severity"], "issue": f["title"]})
        out["categories"] = cats
        out["verify"] = {
            "token": token_for(out["domain"]),
            "meta_tag": f'<meta name="clearward-verify" content="{token_for(out["domain"])}">',
            "file": "/.well-known/clearward.txt",
        }
    return out


def normalize(raw):
    raw = (raw or "").strip()
    if not raw:
        return None
    if not raw.startswith(("http://", "https://")):
        raw = "https://" + raw
    u = urllib.parse.urlparse(raw)
    if u.scheme not in ("http", "https") or not u.hostname or len(raw) > 300:
        return None
    return f"{u.scheme}://{u.netloc}{u.path or '/'}"


def rate_limited(ip):
    now = time.time()
    hits = [t for t in _rate.get(ip, []) if now - t < 3600]
    if len(hits) >= RATE_LIMIT:
        _rate[ip] = hits
        return True
    hits.append(now)
    _rate[ip] = hits
    return False


class handler(BaseHTTPRequestHandler):
    def _send(self, code, body):
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        url = normalize(q.get("url", [""])[0])
        if not url:
            return self._send(400, {"error": "Enter a valid website address, like https://yourapp.com"})
        ip = (self.headers.get("x-forwarded-for") or self.client_address[0]).split(",")[0].strip()
        if rate_limited(ip):
            return self._send(429, {"error": "Too many scans from your network. Try again in an hour."})
        try:
            check_host(urllib.parse.urlparse(url).hostname)
        except BlockedTarget:
            return self._send(400, {"error": "That address can't be scanned. Use your public website URL."})
        verified = False
        if q.get("verify", ["0"])[0] == "1":
            _deadline[0] = time.time() + 15
            verified = is_verified(url, domain_of(url))
            if not verified:
                return self._send(403, {"error": "Verification tag not found yet. Add it, redeploy, and try again.",
                                        "verify": {"token": token_for(domain_of(url)),
                                                   "meta_tag": f'<meta name="clearward-verify" content="{token_for(domain_of(url))}">'}})
        try:
            return self._send(200, run_scan(url, verified))
        except Exception as e:  # never leak a stack trace
            print("scan error:", repr(e), file=sys.stderr)
            return self._send(500, {"error": "The scan failed. Please try again."})

    def log_message(self, *args):
        pass
