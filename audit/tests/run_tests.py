"""Regression test: the audit must find every planted issue in fixtures/fixture-badapp and nothing in safe code."""
import json, os, subprocess, sys
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
out = os.path.join(HERE, "_out")
subprocess.run([sys.executable, os.path.join(ROOT, "audit.py"), os.path.join(ROOT, "fixtures", "fixture-badapp"),
                "--name", "fixture", "--out", out, "--offline"], capture_output=True)
f = json.load(open(os.path.join(out, "fixture", "findings.json")))["findings"]
# Semgrep evidence must be the real code line, never Semgrep OSS's "requires login" placeholder
bad_ev = [x["title"] for x in f if x.get("source") == "semgrep" and "requires login" in (x.get("evidence") or "")]
titles = " | ".join(x["title"] for x in f)
expect = ["/api/admin/users has no visible auth check", "Table 'orders' has no Row Level Security",
          "lets anyone update rows in 'profiles'", "Firebase rule allows anyone", "Supabase service_role key",
          "calls an AI API with no rate limit", "Stripe webhook signature not verified", "price may come from the client",
          "Code execution from request data", "checks login but not ownership", "public env prefix",
          "POST /api/py/items has no visible auth check",
          "Supabase secret key (sb_secret_)", "Supabase publishable key (sb_publishable_)",
          "OpenAI API key", "every signed-in user can read every row in 'catalog'"]
must_not = ["/api/orders/[id] has no visible auth", "/api/health has no visible auth", "/api/checkout has no visible auth",
            "/api/py/profile has no visible auth", "'team_chat' checks login but not ownership",
            "makes every row in 'catalog' publicly readable",
            "'comments' checks login but not ownership"]
fail = [e for e in expect if e not in titles] + [f"SEMGREP EVIDENCE PLACEHOLDER: {t}" for t in bad_ev] + [f"FALSE POSITIVE: {m}" for m in must_not if m in titles]
print("PASS" if not fail else "FAIL:\n  " + "\n  ".join(fail))
sys.exit(1 if fail else 0)
