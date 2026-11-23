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
  - SSRF protection: every connection resolves the host ONCE, refuses private, loopback,
    link-local and cloud-metadata addresses, then connects to that exact IP (no second DNS
    lookup, so DNS rebinding can't swap in an internal address). Applies to every redirect hop.
    Only ports 80 and 443.
  - Verification never follows redirects to another domain.
  - One hard deadline per request (responses are read in chunks and cut off at the deadline),
    small page/script limits, simple per-IP rate limit.

Env vars:
  CLEARWARD_SECRET   required: HMAC key for verification tokens (the scan refuses to run without it,
                     except in local testing with ALLOW_PRIVATE=1)
  ALLOW_PRIVATE=1    local testing only: allow localhost targets and any port
"""
import contextvars
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _vibeaudit as va  # noqa: E402

ALLOW_PRIVATE = os.environ.get("ALLOW_PRIVATE") == "1"
_secret = os.environ.get("CLEARWARD_SECRET")
SECRET = _secret.encode() if _secret else (b"dev-only-change-me" if ALLOW_PRIVATE else None)
TIME_BUDGET = float(os.environ.get("SCAN_TIME_BUDGET", "40"))   # seconds per request (maxDuration is 60)
FETCH_TIMEOUT = 8          # max wait for any single connect/read
CHUNK = 64 * 1024
MAX_PAGES = 5
MAX_SCRIPTS = 60
MAX_REDIRECTS = 5
ALLOWED_PORTS = {80, 443}
RATE_LIMIT = 10            # scans per IP per hour (per warm instance; use a KV store later)
RATE_WINDOW = 3600
_rate = {}
_last_prune = [0.0]


def log(msg):
    print(msg, file=sys.stderr)


# ---------------- per-request deadline ----------------

class RequestState:
    def __init__(self, budget):
        self.deadline = time.monotonic() + budget
        self.timed_out = False

    def remaining(self):
        return self.deadline - time.monotonic()


_state = contextvars.ContextVar("clearward_request_state", default=None)


def start_request(budget=None):
    st = RequestState(TIME_BUDGET if budget is None else budget)
    _state.set(st)
    return st


def current():
    st = _state.get()
    return st if st is not None else start_request()


class DeadlineReached(Exception):
    pass


def _timeout():
    """Socket timeout for the next operation: never past the request deadline."""
    st = current()
    rem = st.remaining()
    if rem <= 0:
        st.timed_out = True
        raise DeadlineReached()
    return min(FETCH_TIMEOUT, rem)


# ---------------- SSRF protection ----------------

class BlockedTarget(Exception):
    pass


def _port_allowed(port):
    return ALLOW_PRIVATE or port in ALLOWED_PORTS


def _ip_allowed(ip):
    return ALLOW_PRIVATE or (ip.is_global and not ip.is_multicast)


def resolve_checked(host, port):
    """Resolve `host` once and check EVERY address. Return the checked [(family, sockaddr), ...] in
    resolver order. Callers connect only to these addresses and never resolve again."""
    if not host:
        raise BlockedTarget("missing host")
    if not _port_allowed(port):
        raise BlockedTarget(f"port {port} not allowed")
    h = host.lower().rstrip(".")
    if not ALLOW_PRIVATE and (h == "localhost" or h.endswith((".local", ".internal", ".localhost"))):
        raise BlockedTarget("internal host")
    try:
        infos = socket.getaddrinfo(h, port, type=socket.SOCK_STREAM)
    except socket.gaierror:
        raise BlockedTarget("domain does not resolve")
    except (UnicodeError, ValueError):
        raise BlockedTarget("invalid host name")
    if not infos:
        raise BlockedTarget("domain does not resolve")
    for info in infos:
        ip = ipaddress.ip_address(info[4][0].split("%")[0])
        if not _ip_allowed(ip):
            raise BlockedTarget("non-public address")
    addrs = []
    for family, _, _, _, sockaddr in infos:
        if (family, sockaddr) not in addrs:
            addrs.append((family, sockaddr))
    return addrs


def check_host(host, port=443):
    """Validation only (used for early, friendly errors). Fetches re-check at connect time."""
    resolve_checked(host, port)


def _open_socket(family, sockaddr, timeout):
    s = socket.socket(family, socket.SOCK_STREAM)
    try:
        s.settimeout(timeout)
        s.connect(sockaddr)
    except BaseException:
        s.close()
        raise
    return s


def _connect_checked(host, port):
    """Connect to the first reachable address from ONE checked lookup (IPv6 and IPv4 both tried,
    like socket.create_connection, but never re-resolving). Each attempt is capped by the deadline."""
    err = None
    for family, sockaddr in resolve_checked(host, port):
        try:
            return _open_socket(family, sockaddr, _timeout())
        except OSError as e:
            err = e
    raise err


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def connect(self):
        self.sock = _connect_checked(self.host, self.port)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def connect(self):
        sock = _connect_checked(self.host, self.port)
        # TLS is verified against the hostname (SNI + certificate), not the IP we connected to
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


class _PinnedHTTPHandler(urllib.request.HTTPHandler):
    def http_open(self, req):
        return self.do_open(_PinnedHTTPConnection, req)


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req):
        return self.do_open(_PinnedHTTPSConnection, req, context=self._context)


class SafeRedirect(urllib.request.HTTPRedirectHandler):
    max_redirections = MAX_REDIRECTS

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        u = urllib.parse.urlparse(newurl)
        if u.scheme not in ("http", "https"):
            raise BlockedTarget("bad redirect scheme")
        try:
            port = u.port or (443 if u.scheme == "https" else 80)
        except ValueError:
            raise BlockedTarget("bad redirect port")
        if not _port_allowed(port):
            raise BlockedTarget(f"redirect to port {port}")
        same = getattr(req, "cw_same_domain", None)
        if same and domain_of(newurl) != same:
            raise BlockedTarget("redirect to another domain")
        # the new hop's IP is resolved and checked when it connects (pinned connection classes)
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None:
            new.cw_same_domain = same
        return new


_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _PinnedHTTPHandler(),
                                      _PinnedHTTPSHandler(context=ssl.create_default_context()), SafeRedirect())


def _read_until_deadline(resp, limit):
    st, parts, n = current(), [], 0
    while n < limit:
        if st.remaining() <= 0:
            st.timed_out = True
            break
        chunk = resp.read1(min(CHUNK, limit - n))
        if not chunk:
            break
        parts.append(chunk)
        n += len(chunk)
    return b"".join(parts)


def safe_fetch(url, headers=None, method="GET", same_domain=None):
    """Fetch with SSRF protection and the request deadline. same_domain: refuse redirects that
    leave this domain (www. ignored)."""
    st = current()
    if st.remaining() <= 0:
        st.timed_out = True
        return 0, {}, ""
    u = urllib.parse.urlparse(url)
    try:
        if u.scheme not in ("http", "https"):
            raise BlockedTarget("bad scheme")
        req = urllib.request.Request(url, method=method,
                                     headers={"User-Agent": "ClearwardScan/1.0 (+passive check)", **(headers or {})})
        req.cw_same_domain = same_domain
        with _opener.open(req, timeout=_timeout()) as resp:
            body = _read_until_deadline(resp, va.MAX_BYTES)
            return resp.status, dict(resp.headers), body.decode("utf-8", errors="ignore")
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers or {}), ""
    except BlockedTarget as e:
        # log host only: never the path or query (may contain tokens)
        log(f"blocked fetch: host={u.hostname!r} reason={e}")
        return 0, {}, ""
    except DeadlineReached:
        return 0, {}, ""
    except socket.timeout:
        if st.remaining() <= 0:
            st.timed_out = True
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
    st, _, body = safe_fetch(origin + "/.well-known/clearward.txt", same_domain=domain)
    if st == 200 and tok in body:
        return True
    st, _, html = safe_fetch(origin + "/", same_domain=domain)
    m = re.search(r'<meta[^>]+name=["\']clearward-verify["\'][^>]*>', html, re.I)
    return bool(m and tok in m.group(0))


# ---------------- scan ----------------

CATEGORY = {
    "Critical": "Critical", "High": "High", "Medium": "Medium", "Low": "Low", "Info": "Info",
}


def run_scan(url, verified):
    state = current()
    st, _, _ = safe_fetch(url)
    if st == 0:
        if state.timed_out:
            return {"error": "The scan ran out of time before the site answered. Please try again."}
        return {"error": "Could not reach that site. Check the URL is public and starts with https://"}
    res = va.scan_site(url, max_scripts=MAX_SCRIPTS, probe_files=False, max_pages=MAX_PAGES)
    items = res.sorted()
    counts = {s: sum(1 for f in items if f["severity"] == s) for s in CATEGORY}
    out = {"url": url, "domain": domain_of(url), "counts": counts, "verified": verified,
           "timed_out": state.timed_out or state.remaining() <= 0}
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
    """Return a clean http(s) URL, or None if invalid. Only ports 80/443 (any port with ALLOW_PRIVATE)."""
    raw = (raw or "").strip()
    if not raw or len(raw) > 300:
        return None
    if not raw.startswith(("http://", "https://")):
        raw = "https://" + raw
    try:
        u = urllib.parse.urlparse(raw)
        port = u.port
    except ValueError:  # e.g. "http://[" or a non-numeric / out-of-range port
        return None
    if u.scheme not in ("http", "https") or not u.hostname or len(raw) > 300:
        return None
    if port is not None and not _port_allowed(port):
        return None
    return f"{u.scheme}://{u.netloc}{u.path or '/'}"


def client_ip(headers, client_address):
    """Prefer headers the platform sets itself (Vercel overwrites these); never trust X-Forwarded-For."""
    for h in ("x-vercel-forwarded-for", "x-real-ip"):
        v = (headers.get(h) or "").split(",")[0].strip()
        if v:
            return v
    return client_address[0]


def rate_limited(ip):
    now = time.time()
    if now - _last_prune[0] > 60:  # drop IPs with no hits in the window, so the dict can't grow forever
        _last_prune[0] = now
        for k in [k for k, v in _rate.items() if not v or now - v[-1] >= RATE_WINDOW]:
            del _rate[k]
    hits = [t for t in _rate.get(ip, []) if now - t < RATE_WINDOW]
    if len(hits) >= RATE_LIMIT:
        _rate[ip] = hits
        return True
    hits.append(now)
    _rate[ip] = hits
    return False


BAD_URL = "Enter a valid website address, like https://yourapp.com"


def handle(req):
    """The request logic. `req` is the BaseHTTPRequestHandler (module-level so dev_server.py can reuse it)."""
    start_request()
    if SECRET is None:
        log("refusing to scan: CLEARWARD_SECRET is not set (set it, or ALLOW_PRIVATE=1 for local testing)")
        return req._send(503, {"error": "The scanner is not configured yet. Please try again later."})
    try:
        q = urllib.parse.parse_qs(urllib.parse.urlparse(req.path).query)
        url = normalize(q.get("url", [""])[0])
    except (ValueError, UnicodeError):
        url = None
    if not url:
        return req._send(400, {"error": BAD_URL})
    if rate_limited(client_ip(req.headers, req.client_address)):
        return req._send(429, {"error": "Too many scans from your network. Try again in an hour."})
    u = urllib.parse.urlparse(url)
    try:
        check_host(u.hostname, u.port or (443 if u.scheme == "https" else 80))
    except BlockedTarget as e:
        log(f"blocked scan target: host={u.hostname!r} reason={e}")
        return req._send(400, {"error": "That address can't be scanned. Use your public website URL."})
    except (ValueError, UnicodeError):
        return req._send(400, {"error": BAD_URL})
    verified = False
    if q.get("verify", ["0"])[0] == "1":
        verified = is_verified(url, domain_of(url))
        if not verified:
            return req._send(403, {"error": "Verification tag not found yet. Add it, redeploy, and try again.",
                                   "verify": {"token": token_for(domain_of(url)),
                                              "meta_tag": f'<meta name="clearward-verify" content="{token_for(domain_of(url))}">'}})
    return req._send(200, run_scan(url, verified))


class handler(BaseHTTPRequestHandler):
    def _send(self, code, body):
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        try:
            return handle(self)
        except Exception as e:  # never leak a stack trace
            log(f"scan error: {e!r}")
            return self._send(500, {"error": "The scan failed. Please try again."})

    def log_message(self, *args):
        pass
