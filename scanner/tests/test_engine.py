"""Tests for the shared scanner engine (vibeaudit.py). Offline: live-site tests use a fake fetch().

Run:  python3 tests/test_engine.py
"""
import contextlib
import io
import os
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import vibeaudit as v  # noqa: E402

FIXTURES = os.path.join(HERE, "fixtures", "supabase-keys")
SECRET = "sb_secret_" + "Hq7TzW2mKv9LcR4pXn8BfJ3dYs6Ge1Ua"       # same fake values as the fixtures
PUBLISHABLE = "sb_publishable_" + "Rk4nV8sQ2wLm7TcZ5yHb1JpX9Dg3Fe6A"


def quiet(fn, *a, **k):
    with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
        return fn(*a, **k)


def by_file(findings):
    out = {}
    for f in findings.items:
        out.setdefault(f["where"], []).append(f)
    return out


class SupabaseNewKeys(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.res = quiet(v.scan_repo, FIXTURES, history=False)
        cls.files = by_file(cls.res)

    def test_secret_key_is_critical(self):
        hits = [f for f in self.files["bad-admin.ts"] if f["rule"] == "supabase-secret-key"]
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["severity"], "Critical")

    def test_publishable_key_is_info_only(self):
        safe = self.files["safe-client.ts"]
        self.assertEqual([f["rule"] for f in safe], ["supabase-publishable-key"])
        self.assertEqual(safe[0]["severity"], "Info")

    def test_placeholder_secret_is_not_reported(self):
        self.assertFalse([f for f in self.files["safe-client.ts"] if f["severity"] in ("Critical", "High")])

    def test_evidence_is_masked(self):
        for f in self.res.items:
            self.assertNotIn(SECRET, f["evidence"])
            self.assertNotIn(PUBLISHABLE, f["evidence"])
        ev = next(f["evidence"] for f in self.res.items if f["rule"] == "supabase-secret-key")
        self.assertEqual(ev, SECRET[:6] + "..." + SECRET[-4:])

    def test_short_secret_like_values_never_print_in_full(self):
        self.assertEqual(v.mask("abcdefghijkl"), "ab...")   # 12 chars: at most the first 2
        self.assertEqual(v.mask("abcd"), "***")
        self.assertEqual(v.mask("sk-proj-1234567890abcdef"), "sk-pro...cdef")


class OpenAIKeyRule(unittest.TestCase):
    """The OpenAI rule used to match `sk-` inside words. Both strings below were flagged Critical
    in passive lead scans (2026-11-23) and are only URLs."""

    def hits(self, text):
        out = v.Findings()
        v.scan_text(text, "x.js", out)
        return [f for f in out.items if f["rule"] == "openai-key"]

    def test_sk_inside_a_word_is_not_a_key(self):
        for text in [
            'href="https://bloomberg.avature.net/careers/JobDetail/'
            'Buy-Side-Pre-sales-Engineer-Risk-Enterprise-Sales-Financial-Solutions/45773"',
            '{label:"NIST: AI Risk Management Framework",url:"https://www.nist.gov/itl/ai-risk-management-framework"}',
            "const task-management-dashboard-overview = 1",
        ]:
            self.assertEqual(self.hits(text), [], text)

    def test_hyphenated_words_without_digits_are_not_a_key(self):
        self.assertEqual(self.hits('slug = "sk-enterprise-sales-financial-solutions"'), [])

    def test_real_looking_keys_are_still_critical(self):
        fake = "sk-" + "proj-" + "Zq8wN3vR5tY7uI9oP1aS2dF4gH6jK0lX"   # fake value
        for text in [f'OPENAI_API_KEY={fake}', f'const k="{fake}"', f"key:'{fake}'",
                     "Authorization: Bearer sk-" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4"]:
            hits = self.hits(text)
            self.assertEqual(len(hits), 1, text)
            self.assertEqual(hits[0]["severity"], "Critical")
            self.assertNotIn(fake, hits[0]["evidence"])


class FakeWeb:
    """Stands in for vibeaudit.fetch: {url: (status, headers, body)}; records every request."""

    def __init__(self, pages, cors_headers=None):
        self.pages, self.cors, self.requests = pages, cors_headers or {}, []

    def __call__(self, url, headers=None, method="GET"):
        self.requests.append(url)
        st, h, body = self.pages.get(url, (404, {}, ""))
        if headers and "Origin" in headers:
            h = dict(h, **self.cors)
        return st, h, body


class LiveSite(unittest.TestCase):
    def scan(self, web, **kw):
        real = v.fetch
        v.fetch = web
        try:
            return quiet(v.scan_site, "https://app.test/", **kw)
        finally:
            v.fetch = real

    def site(self, cors=None):
        html = ('<html><head><script src="/assets/index-abc.js"></script></head>'
                '<body><a href="/pricing">Pricing</a><a href="/logout">Log out</a></body></html>')
        return FakeWeb({
            "https://app.test/": (200, {"Content-Type": "text/html"}, html),
            "https://app.test/assets/index-abc.js": (200, {}, f'const k="{SECRET}";const p="{PUBLISHABLE}";'),
            "https://app.test/pricing": (200, {"Content-Type": "text/html"},
                                         '<script src="/assets/pricing-def.js"></script>'),
            "https://app.test/assets/pricing-def.js": (200, {}, "console.log('pricing')"),
        }, cors)

    def test_secret_key_in_bundle_is_critical_and_masked(self):
        res = self.scan(self.site())
        crit = [f for f in res.items if f["rule"] == "supabase-secret-key"]
        self.assertEqual(len(crit), 1)
        self.assertEqual(crit[0]["severity"], "Critical")
        self.assertNotIn(SECRET, repr(res.items))

    def test_crawls_same_site_pages_but_never_logout(self):
        web = self.site()
        self.scan(web)
        self.assertIn("https://app.test/pricing", web.requests)
        self.assertIn("https://app.test/assets/pricing-def.js", web.requests)
        self.assertFalse([u for u in web.requests if "logout" in u])

    def test_no_file_probes_by_default(self):
        web = self.site()
        self.scan(web)
        self.assertFalse([u for u in web.requests if u.endswith((".env", ".env.local", "/.git/config"))])

    def test_cors_star_without_credentials_is_low(self):
        res = self.scan(self.site({"Access-Control-Allow-Origin": "*"}))
        cors = [f for f in res.items if f["rule"] == "cors-site"]
        self.assertEqual([f["severity"] for f in cors], ["Low"])

    def test_cors_reflection_with_credentials_is_high(self):
        res = self.scan(self.site({"Access-Control-Allow-Origin": "https://evil.example",
                                   "Access-Control-Allow-Credentials": "true"}))
        self.assertEqual([f["severity"] for f in res.items if f["rule"] == "cors-site"], ["High"])


class ScanList(unittest.TestCase):
    def test_waits_between_sites_and_writes_summary(self):
        starts, real_scan, real_cwd = [], v.scan_site, os.getcwd()
        t0 = time.monotonic()

        def fake_scan(url, max_scripts, max_pages=15):
            starts.append(time.monotonic() - t0)
            return v.Findings()

        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "list.txt"), "w") as fh:
                fh.write("a.test\n# comment\nb.test\n")
            v.scan_site = fake_scan
            os.chdir(td)
            try:
                quiet(v.scan_list, "list.txt", 150, 0.3, 15)
                with open(os.path.join("reports", "summary.md")) as fh:
                    summary = fh.read()
            finally:
                v.scan_site = real_scan
                os.chdir(real_cwd)
        self.assertEqual(len(starts), 2)
        self.assertGreaterEqual(starts[1] - starts[0], 0.3)
        self.assertIn("a.test", summary)
        self.assertIn("b.test", summary)


if __name__ == "__main__":
    unittest.main(verbosity=2)
