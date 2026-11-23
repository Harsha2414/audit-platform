"""Regression tests for api/scan.py safety: DNS rebinding, bad input, ports, verification redirects,
missing secret, per-request deadline, client IP / rate-limit pruning / blocked-fetch logging.

Run:  python3 tests/test_scan.py
Nothing leaves the machine: a fake resolver maps test host names to a "public" IP, and connections to
that IP are sent to a local test server on 127.0.0.1.
"""
import contextlib
import importlib.util
import io
import json
import os
import socket
import ssl
import sys
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCAN_PY = os.path.join(ROOT, "api", "scan.py")
PUBLIC_IP = "93.184.216.34"  # a global address; connections to it are routed to the local test server
DOWN_IP = "2606:2800:220:1::1"  # a global IPv6 address that the fake network refuses (unreachable IPv6)
_n = [0]


def load_scan(**env):
    """Import a fresh copy of api/scan.py with the given environment."""
    clean = {k: v for k, v in os.environ.items() if k not in ("CLEARWARD_SECRET", "ALLOW_PRIVATE")}
    clean.update(env)
    with mock.patch.dict(os.environ, clean, clear=True):
        _n[0] += 1
        spec = importlib.util.spec_from_file_location(f"scan_under_test_{_n[0]}", SCAN_PY)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
    return mod


scan = load_scan(CLEARWARD_SECRET="test-secret")
TOKEN_VERIFIED = scan.token_for("verified.test")
FAKE_SB_SECRET = "sb_secret_" + "Hq7TzW2mKv9LcR4pXn8BfJ3dYs6Ge1Ua"  # fake key, built here so the file isn't a key


class Site(BaseHTTPRequestHandler):
    hits = []

    def do_GET(self):
        host = (self.headers.get("Host") or "").split(":")[0]
        Site.hits.append((host, self.path))
        p = self.path
        if p == "/keypage":
            return self._body('<html><script src="/assets/keys.js"></script></html>')
        if p == "/assets/keys.js":
            return self._body('const admin = "%s";' % FAKE_SB_SECRET)
        if p == "/redir-evil":
            return self._redirect("http://evil.test/secret")
        if p == "/redir-rebind":
            return self._redirect("http://rebind2.test/secret")
        if p == "/redir-port":
            return self._redirect("http://start.test:8080/x")
        if p == "/drip":
            self.send_response(200)
            self.send_header("Content-Length", "100000")
            self.end_headers()
            try:
                for _ in range(200):
                    self.wfile.write(b"x")
                    self.wfile.flush()
                    time.sleep(0.2)
            except OSError:
                pass
            return
        if p == "/.well-known/clearward.txt":
            if host == "start.test":  # owner of start.test does NOT have the token: redirect to someone else's file
                return self._redirect("http://other.test/token.txt")
            if host == "verified.test":  # same-domain redirect (www.) is fine
                return self._redirect("http://www.verified.test/.well-known/clearward.txt")
            if host == "www.verified.test":
                return self._body(TOKEN_VERIFIED)
        if p == "/token.txt":
            return self._body(scan.token_for("start.test"))
        return self._body("<html><body>hello " + p + "</body></html>")

    def _redirect(self, loc):
        self.send_response(302)
        self.send_header("Location", loc)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _body(self, text):
        data = text.encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):
        pass


class Net:
    """Fake DNS + socket routing. resolve[host] is an IP, a tuple of IPs (one answer with several
    addresses), or a list of those consumed one lookup at a time."""

    def __init__(self, server_port):
        self.port = server_port
        self.lookups = []
        self.connected = []
        self.resolve = {}
        self._real_getaddrinfo = socket.getaddrinfo
        self._real_open = scan._open_socket

    def getaddrinfo(self, host, port, *a, **k):
        if host not in self.resolve:
            return self._real_getaddrinfo(host, port, *a, **k)
        self.lookups.append(host)
        v = self.resolve[host]
        ips = v.pop(0) if isinstance(v, list) else v
        out = []
        for ip in (ips if isinstance(ips, tuple) else (ips,)):
            if ":" in ip:
                out.append((socket.AF_INET6, socket.SOCK_STREAM, 6, "", (ip, port, 0, 0)))
            else:
                out.append((socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port)))
        return out

    def open_socket(self, family, sockaddr, timeout):
        self.connected.append(sockaddr[0])
        if sockaddr[0] == DOWN_IP:
            raise ConnectionRefusedError(61, "unreachable (fake)")
        if sockaddr[0] == PUBLIC_IP:
            return self._real_open(socket.AF_INET, ("127.0.0.1", self.port), timeout)
        return self._real_open(family, sockaddr, timeout)  # only reachable if validation is broken


class FakeReq:
    def __init__(self, path, headers=None, ip="203.0.113.9"):
        self.path, self.headers, self.client_address = path, headers or {}, (ip, 1234)
        self.sent = None

    def _send(self, code, body):
        self.sent = (code, body)


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), Site)
        cls.srv.daemon_threads = True
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def setUp(self):
        Site.hits = []
        scan._rate.clear()
        scan.va.fetch = scan.safe_fetch
        self.net = Net(self.srv.server_address[1])
        self.net.resolve.update({"start.test": PUBLIC_IP, "other.test": PUBLIC_IP, "verified.test": PUBLIC_IP,
                                 "www.verified.test": PUBLIC_IP, "evil.test": "127.0.0.1"})
        p1 = mock.patch("socket.getaddrinfo", self.net.getaddrinfo)
        p2 = mock.patch.object(scan, "_open_socket", self.net.open_socket)
        p1.start(), p2.start()
        self.addCleanup(p1.stop), self.addCleanup(p2.stop)
        scan.start_request(10)

    def fetch(self, url, **kw):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            res = scan.safe_fetch(url, **kw)
        return res, err.getvalue()

    def hosts_hit(self):
        return {h for h, _ in Site.hits}


class T1DnsRebinding(Base):
    def test_sanity_public_host_is_fetched(self):
        (st, _, body), _ = self.fetch("http://start.test/ok")
        self.assertEqual(st, 200)
        self.assertIn("hello /ok", body)
        self.assertEqual(Site.hits, [("start.test", "/ok")])  # Host header keeps the hostname, not the IP

    def test_public_then_loopback_resolves_once_and_connects_to_checked_ip(self):
        self.net.resolve["rebind.test"] = [PUBLIC_IP, "127.0.0.1", "127.0.0.1"]
        (st, _, _), _ = self.fetch("http://rebind.test/secret")
        self.assertEqual(self.net.lookups.count("rebind.test"), 1, "host must be resolved exactly once")
        self.assertEqual(self.net.connected, [PUBLIC_IP], "must connect to the IP that was checked")
        self.assertNotIn("127.0.0.1", self.net.connected)

    def test_loopback_answer_is_blocked(self):
        self.net.resolve["rebind.test"] = ["127.0.0.1", PUBLIC_IP]
        (st, _, _), log = self.fetch("http://rebind.test/secret")
        self.assertEqual(st, 0)
        self.assertEqual(self.net.connected, [])
        self.assertIn("non-public address", log)

    def test_redirect_hop_to_internal_ip_is_blocked(self):
        (st, _, _), _ = self.fetch("http://start.test/redir-evil")
        self.assertEqual(st, 0)
        self.assertNotIn("evil.test", self.hosts_hit())
        self.assertNotIn("127.0.0.1", self.net.connected)

    def test_redirect_hop_rebinding_resolves_once(self):
        self.net.resolve["rebind2.test"] = [PUBLIC_IP, "127.0.0.1", "127.0.0.1"]
        self.fetch("http://start.test/redir-rebind")
        self.assertEqual(self.net.lookups.count("rebind2.test"), 1)
        self.assertEqual(self.net.connected, [PUBLIC_IP, PUBLIC_IP])

    def test_unreachable_first_address_falls_back_to_next_checked_one(self):
        self.net.resolve["dual.test"] = [(DOWN_IP, PUBLIC_IP), "127.0.0.1"]
        (st, _, body), _ = self.fetch("http://dual.test/ok")
        self.assertEqual(st, 200)
        self.assertEqual(self.net.connected, [DOWN_IP, PUBLIC_IP])
        self.assertEqual(self.net.lookups.count("dual.test"), 1, "fallback must not resolve again")

    def test_one_private_address_in_the_answer_blocks_the_host(self):
        self.net.resolve["mixed.test"] = (PUBLIC_IP, "127.0.0.1")
        (st, _, _), _ = self.fetch("http://mixed.test/ok")
        self.assertEqual(st, 0)
        self.assertEqual(self.net.connected, [])

    def test_https_uses_hostname_for_sni_and_certificate(self):
        seen = {}

        class Ctx:  # stands in for ssl.SSLContext: records the server_hostname used for SNI/cert checks
            verify_mode = ssl.CERT_REQUIRED
            check_hostname = True
            post_handshake_auth = None

            def wrap_socket(self, sock, server_hostname=None):
                seen["sni"] = server_hostname
                return sock

        conn = scan._PinnedHTTPSConnection("start.test", 443, context=Ctx())
        conn.connect()
        conn.sock.close()
        self.assertEqual(seen["sni"], "start.test")
        self.assertEqual(self.net.connected, [PUBLIC_IP])


class T2BadInput(Base):
    def handle(self, query):
        req = FakeReq("/api/scan?" + query)
        with contextlib.redirect_stderr(io.StringIO()):
            scan.handler.do_GET(req)
        return req.sent

    def test_malformed_ipv6_returns_json_400(self):
        code, body = self.handle("url=http://%5B")
        self.assertEqual(code, 400)
        self.assertIn("error", body)

    def test_overlong_label_returns_json_400(self):
        code, body = self.handle("url=" + "a" * 64 + ".com")
        self.assertEqual(code, 400)
        self.assertIn("error", body)

    def test_non_numeric_port_returns_json_400(self):
        self.assertEqual(self.handle("url=example.com:abc")[0], 400)

    def test_missing_url_returns_json_400(self):
        self.assertEqual(self.handle("")[0], 400)


class T3Ports(Base):
    def test_normalize_allows_only_80_and_443(self):
        self.assertIsNone(scan.normalize("example.com:22"))
        self.assertIsNone(scan.normalize("http://example.com:8080/"))
        self.assertEqual(scan.normalize("example.com:443/x?q=1"), "https://example.com:443/x")
        self.assertEqual(scan.normalize("http://example.com:80"), "http://example.com:80/")
        self.assertEqual(scan.normalize("example.com"), "https://example.com/")

    def test_handler_rejects_other_ports(self):
        req = FakeReq("/api/scan?url=start.test:22")
        scan.handler.do_GET(req)
        self.assertEqual(req.sent[0], 400)

    def test_redirect_to_other_port_is_blocked(self):
        (st, _, _), log = self.fetch("http://start.test/redir-port")
        self.assertEqual(st, 0)
        self.assertEqual(Site.hits, [("start.test", "/redir-port")])
        self.assertIn("port 8080", log)

    def test_direct_fetch_to_other_port_is_blocked(self):
        (st, _, _), _ = self.fetch("http://start.test:8080/x")
        self.assertEqual(st, 0)
        self.assertEqual(self.net.connected, [])


class T4Verification(Base):
    def test_redirect_to_another_domain_does_not_verify(self):
        with contextlib.redirect_stderr(io.StringIO()):
            ok = scan.is_verified("http://start.test/", "start.test")
        self.assertFalse(ok)
        self.assertNotIn("other.test", self.hosts_hit())

    def test_same_domain_www_redirect_still_verifies(self):
        self.assertTrue(scan.is_verified("http://verified.test/", "verified.test"))
        self.assertIn("www.verified.test", self.hosts_hit())

    def test_normal_scans_may_still_follow_cross_domain_redirects(self):
        Site.hits = []
        (st, _, body), _ = self.fetch("http://start.test/.well-known/clearward.txt")
        self.assertEqual(st, 200)
        self.assertIn("other.test", self.hosts_hit())


class T5Secret(unittest.TestCase):
    def tearDown(self):
        scan.va.fetch = scan.safe_fetch

    def test_refuses_without_secret(self):
        m = load_scan()
        self.assertIsNone(m.SECRET)
        req = FakeReq("/api/scan?url=example.com")
        with contextlib.redirect_stderr(io.StringIO()):
            m.handler.do_GET(req)
        self.assertEqual(req.sent[0], 503)

    def test_dev_fallback_only_with_allow_private(self):
        self.assertEqual(load_scan(ALLOW_PRIVATE="1").SECRET, b"dev-only-change-me")
        self.assertEqual(load_scan(CLEARWARD_SECRET="s3").SECRET, b"s3")


class T6Deadline(Base):
    def test_slow_drip_is_cut_off_at_the_deadline(self):
        state = scan.start_request(1.0)
        t = time.monotonic()
        (st, _, body), _ = self.fetch("http://start.test/drip")
        took = time.monotonic() - t
        self.assertLess(took, 2.0, f"fetch ran {took:.1f}s past a 1s budget")
        self.assertTrue(state.timed_out)
        self.assertEqual(st, 200)
        self.assertLess(len(body), 100000)

    def test_run_scan_returns_timed_out_results_not_an_error(self):
        scan.start_request(1.0)
        t = time.monotonic()
        with contextlib.redirect_stderr(io.StringIO()):
            out = scan.run_scan("http://start.test/drip", False)
        self.assertLess(time.monotonic() - t, 3.0)
        self.assertTrue(out.get("timed_out"), out)
        self.assertIn("counts", out)

    def test_deadline_is_per_request(self):
        scan.start_request(10)
        other = {}

        def worker():  # another request (thread) with an already-expired budget
            scan.start_request(0)
            other["res"] = scan.safe_fetch("http://start.test/ok")
            other["timed_out"] = scan.current().timed_out

        th = threading.Thread(target=worker)
        th.start(), th.join()
        self.assertEqual(other["res"][0], 0)
        self.assertTrue(other["timed_out"])
        (st, _, _), _ = self.fetch("http://start.test/ok")
        self.assertEqual(st, 200, "an expired deadline in another request must not affect this one")
        self.assertFalse(scan.current().timed_out)


class T7IpRateLog(Base):
    def test_client_ip_prefers_platform_headers(self):
        h = {"x-forwarded-for": "1.1.1.1", "x-real-ip": "2.2.2.2", "x-vercel-forwarded-for": "3.3.3.3"}
        self.assertEqual(scan.client_ip(h, ("9.9.9.9", 1)), "3.3.3.3")
        del h["x-vercel-forwarded-for"]
        self.assertEqual(scan.client_ip(h, ("9.9.9.9", 1)), "2.2.2.2")
        self.assertEqual(scan.client_ip({"x-forwarded-for": "1.1.1.1"}, ("9.9.9.9", 1)), "9.9.9.9")

    def test_old_ips_are_pruned(self):
        old = time.time() - 2 * scan.RATE_WINDOW
        scan._rate.update({f"10.0.0.{i}": [old] for i in range(50)})
        scan._last_prune[0] = 0
        scan.rate_limited("1.2.3.4")
        self.assertEqual(list(scan._rate), ["1.2.3.4"])

    def test_rate_limit_still_applies(self):
        results = [scan.rate_limited("5.5.5.5") for _ in range(scan.RATE_LIMIT + 1)]
        self.assertEqual(results, [False] * scan.RATE_LIMIT + [True])

    def test_blocked_fetch_is_logged_without_path_or_query(self):
        _, log = self.fetch("http://evil.test/private/path?token=SUPERSECRET123")
        self.assertIn("blocked fetch", log)
        self.assertIn("evil.test", log)
        self.assertNotIn("SUPERSECRET123", log)
        self.assertNotIn("/private/path", log)


class T8EngineThroughScan(Base):
    def test_supabase_secret_key_is_critical_and_masked_in_api_output(self):
        with contextlib.redirect_stderr(io.StringIO()):
            out = scan.run_scan("http://start.test/keypage", True)
        hits = [f for f in out["findings"] if f["title"].startswith("Supabase secret key")]
        self.assertEqual(len(hits), 1, out)
        self.assertEqual(hits[0]["severity"], "Critical")
        self.assertEqual(hits[0]["evidence"], FAKE_SB_SECRET[:6] + "..." + FAKE_SB_SECRET[-4:])
        self.assertNotIn(FAKE_SB_SECRET, json.dumps(out))

    def test_unverified_output_has_issue_name_but_no_evidence(self):
        with contextlib.redirect_stderr(io.StringIO()):
            out = scan.run_scan("http://start.test/keypage", False)
        self.assertIn("Supabase secret key (sb_secret_)", [c["issue"] for c in out["categories"]])
        self.assertNotIn("findings", out)
        body = json.dumps(out)
        self.assertNotIn(FAKE_SB_SECRET, body)
        self.assertNotIn(FAKE_SB_SECRET[:6] + "..." + FAKE_SB_SECRET[-4:], body)  # not even masked evidence
        self.assertNotIn("keys.js", body)  # no locations before verification


if __name__ == "__main__":
    unittest.main(verbosity=2)
