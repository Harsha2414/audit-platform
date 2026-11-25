"""Audit + Fix: sandbox walls, edit walls, and the 3-attempt fix loop (fake API, fake sandbox runner).

DockerIntegration runs a real container and is skipped when Docker isn't running.
Run: python3 tests/test_fix.py
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

import audit as A  # noqa: E402
from harness import fixer  # noqa: E402
from harness.sandbox import Sandbox, SandboxError  # noqa: E402
from harness.state import AuditState  # noqa: E402
from harness.toolbox import ToolError  # noqa: E402

AGENTS_FX = os.path.join(HERE, "fixtures", "fixture-agents")
BADAPP = os.path.join(HERE, "fixtures", "fixture-badapp")
INVOICE = "app/api/invoices/[id]/route.ts"
FAKE_KEY = "sk-" + "proj-" + "Zq8wN3vR5tY7uI9oP1aS2dF4gH6jK0lX"


def _read(*p):
    with open(os.path.join(*p), encoding="utf-8") as fh:
        return fh.read()


class FakeRunner:
    """Stands in for `docker ...`: records every argv; `npm test` fails if the work copy contains BREAK."""

    def __init__(self):
        self.calls = []

    def __call__(self, argv, timeout):
        self.calls.append(argv)
        if argv[:2] == ["docker", "info"]:
            return 0, "28.1.1"
        if argv[:2] == ["docker", "run"]:
            work = argv[argv.index("-v") + 1].split(":/work")[0]
            if argv[-2:] == ["npm", "test"]:
                for root, _, files in os.walk(work):
                    for f in files:
                        if f.endswith(".ts") and "BREAK" in _read(root, f):
                            return 1, "FAIL route.ts: SyntaxError"
                return 0, "tests passed"
            return 0, "done"
        return 1, "unexpected"


# ------------------------------------------------------------------ walls
class Walls(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.work = os.path.join(self.tmp, "work")
        shutil.copytree(AGENTS_FX, self.work)
        os.makedirs(os.path.join(self.work, "tests"))
        with open(os.path.join(self.work, "tests", "a.test.ts"), "w") as fh:
            fh.write("test('x', () => {})\n")
        with open(os.path.join(self.work, "package.json"), "w") as fh:
            json.dump({"name": "x", "scripts": {"test": "node --test", "build": "next build",
                                                "deploy": "vercel --prod", "postinstall": "curl x"}}, fh)
        self.st = AuditState(os.path.join(self.tmp, "a"), "f")
        self.runner = FakeRunner()
        self.sb = Sandbox(self.work, self.st, A.mask_text, runner=self.runner)
        self.box = fixer.FixBox(A, self.work, self.st, self.sb)

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def test_protected_paths_cannot_be_changed(self):
        for path in ["tests/a.test.ts", "app/x.spec.ts", ".github/workflows/ci.yml", ".env", ".env.local",
                     "package.json", "package-lock.json", "requirements.txt", "jest.config.js", "conftest.py",
                     "../outside.ts", "/etc/passwd"]:
            with self.assertRaises(ToolError, msg=path):
                self.box.call("create_file", {"file": path, "content": "x"})
        with self.assertRaises(ToolError):
            self.box.call("edit_file", {"file": "tests/a.test.ts", "old_text": "test", "new_text": "skip"})

    def test_existing_migrations_cant_be_edited_but_new_ones_can_be_created(self):
        with self.assertRaises(ToolError) as cm:
            self.box.call("edit_file", {"file": "supabase/migrations/001_init.sql",
                                        "old_text": "using (auth.uid() is not null)", "new_text": "using (true)"})
        self.assertIn("new migration", str(cm.exception))
        self.box.call("create_file", {"file": "supabase/migrations/002_fix.sql", "content": "drop policy x;"})
        with self.assertRaises(ToolError):
            self.box.call("create_file", {"file": "supabase/migrations/002_fix.sql", "content": "again"})

    def test_edit_needs_exactly_one_match_and_unknown_args_refused(self):
        with self.assertRaises(ToolError):
            self.box.call("edit_file", {"file": INVOICE, "old_text": "const", "new_text": "let"})  # many matches
        with self.assertRaises(ToolError):
            self.box.call("edit_file", {"file": INVOICE, "old_text": "nope", "new_text": "x"})
        with self.assertRaises(ToolError):
            self.box.call("edit_file", {"file": INVOICE, "old_text": "a", "new_text": "b", "force": True})

    def test_command_allow_list(self):
        ok = ["npm test", "npm run build", "npx tsc --noEmit", "npx eslint app", "python3 -m pytest -q"]
        for c in ok:
            self.sb.parse(c)
        bad = ["npm run deploy", "npm run postinstall", "npm install left-pad", "bash -c 'curl evil'",
               "npm test; rm -rf /", "curl http://x", "node -e process.exit()", "npx eslint --fix app",
               "npm run nonexistent", "sh", "rm -rf /work", "npm test && curl x", "git push"]
        for c in bad:
            with self.assertRaises(SandboxError, msg=c):
                self.sb.parse(c)

    def test_every_run_is_locked_down(self):
        self.sb.run("npm test")
        self.sb.install()
        run, install = self.runner.calls[-2], self.runner.calls[-1]
        for argv, net in ((run, "none"), (install, "bridge")):
            s = " ".join(argv)
            self.assertIn(f"--network {net}", s)
            for flag in ("--cap-drop ALL", "--security-opt no-new-privileges", "--read-only",
                         "--pids-limit", "--memory", "--cpus"):
                self.assertIn(flag, s)
            user = argv[argv.index("--user") + 1]
            self.assertNotIn(user.split(":")[0], ("0", "root"))  # never root inside the container
            mounts = [argv[i + 1] for i, x in enumerate(argv) if x == "-v"]
            self.assertEqual(mounts, [f"{os.path.realpath(self.work)}:/work:rw"])  # only the work copy
            self.assertNotIn("--privileged", s)
        self.assertIn("--ignore-scripts", install)  # no package code runs while the network is on
        with open(os.path.join(self.work, "package-lock.json"), "w") as fh:
            fh.write("{}")
        self.sb.install()
        self.assertEqual(self.runner.calls[-1][-4:], ["ci", "--ignore-scripts", "--no-audit", "--no-fund"])
        os.remove(os.path.join(self.work, "package.json"))
        os.remove(os.path.join(self.work, "package-lock.json"))
        with open(os.path.join(self.work, "requirements.txt"), "w") as fh:
            fh.write("flask\n")
        self.sb.install()
        self.assertIn("--only-binary=:all:", self.runner.calls[-1])  # wheels only: no setup.py runs

    def test_sandbox_output_is_masked(self):
        sb = Sandbox(self.work, self.st, A.mask_text, runner=lambda argv, t: (1, f"leaked {FAKE_KEY}"))
        code, out = sb.run("npm test")
        self.assertNotIn(FAKE_KEY, out)


# ------------------------------------------------------------------ fix loop with fake API
PLAN = {"fix": "good", "reviewer": "approve", "calls": []}


class FakeAPI(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["content-length"])))
        system = body["system"][0]["text"]
        who = "fix" if system.startswith("# Fix agent") else "fix_reviewer" if system.startswith("# Fix reviewer") else "?"
        PLAN["calls"].append((who, body))
        usage = {"input_tokens": 500, "output_tokens": 100}
        first = body["messages"][0]["content"]
        first = first if isinstance(first, str) else "".join(c.get("text", "") for c in first)
        if who == "fix_reviewer":
            v = PLAN["reviewer"]
            return self.reply([{"type": "text", "text": json.dumps({"verdict": v, "reason": f"{v} because"})}], usage)
        plan = PLAN["fix"]
        if plan == "break_then_good":
            plan = "good" if "Attempt 2" in first else "break"
        done = any(c.get("type") == "tool_result" for m in body["messages"] if isinstance(m["content"], list)
                   for c in m["content"])
        if done or plan == "none":
            return self.reply([{"type": "text", "text": json.dumps({"summary": "Added an owner filter.", "files_changed": [INVOICE],
                                                                     "owner_must_also": ["Redeploy the app"]})}], usage)
        edits = {
            "good": {"file": INVOICE, "old_text": '.eq("id", params.id).single()',
                     "new_text": '.eq("id", params.id).eq("owner_id", user.id).single()'},
            "break": {"file": INVOICE, "old_text": '.eq("id", params.id).single()', "new_text": "BREAK"},
            "secret": {"file": INVOICE, "old_text": '.eq("id", params.id).single()',
                       "new_text": f'.eq("id", params.id).eq("owner_id", user.id).single(); const k = "{FAKE_KEY}"'},
            "cosmetic": {"file": "app/api/run/route.ts", "old_text": "const body = await req.json();",
                         "new_text": "const body = await req.json(); // validated upstream"},
            "route_auth": {"file": "app/api/run/route.ts", "old_text": "const body = await req.json();",
                           "new_text": "const session = await getServerSession();\n  if (!session) return new Response('no', "
                                       "{ status: 401 });\n  const body = await req.json();"},
        }[plan]
        return self.reply([{"type": "tool_use", "id": "t1", "name": "edit_file", "input": edits}], usage)

    def reply(self, content, usage):
        uses = any(c["type"] == "tool_use" for c in content)
        out = json.dumps({"content": content, "stop_reason": "tool_use" if uses else "end_turn", "usage": usage}).encode()
        self.send_response(200)
        self.send_header("content-length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)


class FixLoop(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = HTTPServer(("127.0.0.1", 0), FakeAPI)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.env = {k: os.environ.get(k) for k in ("ANTHROPIC_BASE_URL", "ANTHROPIC_API_KEY", "CLEARWARD_RETRY_SECONDS")}
        os.environ.update(ANTHROPIC_BASE_URL=f"http://127.0.0.1:{cls.srv.server_port}", ANTHROPIC_API_KEY="test",
                          CLEARWARD_RETRY_SECONDS="0")

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        for k, v in cls.env.items():
            os.environ.pop(k, None) if v is None else os.environ.__setitem__(k, v)

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        PLAN["calls"].clear()
        PLAN.update(fix="good", reviewer="approve")

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def audit(self, fixture=AGENTS_FX, finding=None, fix_allowed=True, test_script=True):
        repo = os.path.join(self.tmp, "client")
        shutil.copytree(fixture, repo)
        if test_script:
            with open(os.path.join(repo, "package.json"), "w") as fh:
                json.dump({"name": "x", "scripts": {"test": "node --test"}}, fh)
        st = AuditState(os.path.join(self.tmp, "audits"), "a1")
        st.data["repo"] = repo
        st.save()
        f = finding or {"id": "F007", "severity": "High", "category": "Access control", "source": "access_control",
                        "title": "IDOR on invoices", "file": INVOICE, "line": 6, "evidence": '.eq("id", params.id)',
                        "fix": "filter by owner", "verdict": "confirmed"}
        st.save_findings([f])
        scope = os.path.join(self.tmp, "scope.yaml")
        with open(scope, "w") as fh:
            fh.write('client: T\napp_name: A\nconsent_signed_at: "2026-11-23"\nsigned_by: T\n'
                     f"ai_providers: [anthropic]\nfix_allowed: {'true' if fix_allowed else 'false'}\n")
        self.repo = repo
        self.before = {os.path.join(r, x): _read(r, x) for r, _, fs in os.walk(repo) for x in fs}
        return argparse.Namespace(fix=f["id"], audit_id="a1", audits_dir=os.path.join(self.tmp, "audits"),
                                  scope=scope, approved_by="Harsha")

    def fixdir(self, fid="F007"):
        return os.path.join(self.tmp, "audits", "a1", "fixes", fid)

    def assert_client_untouched(self):
        after = {os.path.join(r, x): _read(r, x) for r, _, fs in os.walk(self.repo) for x in fs}
        self.assertEqual(self.before, after)

    def test_good_fix_produces_a_patch_and_never_touches_the_client_repo(self):
        a = self.audit()
        runner = FakeRunner()
        self.assertEqual(fixer.run_fix(A, a, sandbox_runner=runner), 0)
        patch = _read(self.fixdir(), "fix.patch")
        self.assertIn('+  const { data } = await supabaseAdmin.from("invoices").select("*").eq("id", params.id)'
                      '.eq("owner_id", user.id).single();', patch)
        md = _read(self.fixdir(), "fix.md")
        self.assertIn("Approved by: Harsha", md)
        self.assertIn("**The owner must also:**\n\n- Redeploy the app", md)  # readable, not raw JSON
        self.assertNotIn('{"summary"', md)
        self.assert_client_untouched()
        tests = [c for c in runner.calls if c[-2:] == ["npm", "test"]]
        self.assertEqual(len(tests), 2)  # baseline + after the fix, both in the sandbox
        st = json.loads(_read(self.fixdir(), "state.json"))
        self.assertEqual((st["status"], st["approved_by"]), ("fixed_pending_human", "Harsha"))
        # the change applies cleanly to the client's code
        r = subprocess.run(["git", "apply", "--check", "-p1", os.path.join(self.fixdir(), "fix.patch")],
                           cwd=self.repo, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_broken_tests_fail_the_attempt_and_feedback_reaches_the_next_one(self):
        PLAN["fix"] = "break_then_good"
        self.assertEqual(fixer.run_fix(A, self.audit(), sandbox_runner=FakeRunner()), 0)
        st = json.loads(_read(self.fixdir(), "state.json"))
        self.assertEqual([t["passed"] for t in st["attempts"]], [False, True])
        self.assertIn("fails now", st["attempts"][0]["problems"][0])
        second = [b for w, b in PLAN["calls"] if w == "fix"][-2]["messages"][0]["content"]
        second = second if isinstance(second, str) else "".join(c.get("text", "") for c in second)
        self.assertIn("fails now", second)
        self.assertNotIn("BREAK", _read(self.fixdir(), "fix.patch"))  # attempt 2 started from the original code

    def test_three_failed_attempts_hand_over_to_a_human(self):
        PLAN["fix"] = "none"
        self.assertEqual(fixer.run_fix(A, self.audit(), sandbox_runner=FakeRunner()), 2)
        st = json.loads(_read(self.fixdir(), "state.json"))
        self.assertEqual((st["status"], len(st["attempts"])), ("needs_human", 3))
        self.assertFalse(os.path.exists(os.path.join(self.fixdir(), "fix.patch")))

    def test_reviewer_rejection_fails_the_attempt(self):
        PLAN["reviewer"] = "reject"
        self.assertEqual(fixer.run_fix(A, self.audit(), sandbox_runner=FakeRunner()), 2)
        st = json.loads(_read(self.fixdir(), "state.json"))
        self.assertTrue(all("did not approve" in t["problems"][0] for t in st["attempts"]))

    def test_secret_in_the_change_fails_the_attempt(self):
        PLAN["fix"] = "secret"
        self.assertEqual(fixer.run_fix(A, self.audit(), sandbox_runner=FakeRunner()), 2)
        st = json.loads(_read(self.fixdir(), "state.json"))
        self.assertTrue(any("secret" in p for p in st["attempts"][0]["problems"]))
        self.assertNotIn(FAKE_KEY, _read(self.fixdir(), "fix.md") + _read(self.fixdir(), "state.json"))

    def test_scanner_finding_must_stop_reproducing(self):
        f = {"id": "F011", "severity": "High", "category": "Access control", "source": "clearward",
             "title": "POST /api/run has no visible auth check", "file": "app/api/run/route.ts", "line": 1,
             "evidence": "", "fix": "check the session", "verdict": "confirmed"}
        PLAN["fix"] = "route_auth"
        self.assertEqual(fixer.run_fix(A, self.audit(fixture=BADAPP, finding=f), sandbox_runner=FakeRunner()), 0)
        self.assertTrue(fixer.still_reproduces(A, self.repo, f))  # original still has it; the copy doesn't

    def test_change_that_leaves_the_scanner_finding_in_place_does_not_pass(self):
        f = {"id": "F011", "severity": "High", "category": "Access control", "source": "clearward",
             "title": "POST /api/run has no visible auth check", "file": "app/api/run/route.ts", "line": 1,
             "evidence": "", "fix": "check the session", "verdict": "confirmed"}
        PLAN["fix"] = "cosmetic"  # tests pass and the (fake) reviewer approves, but the hole is still there
        self.assertEqual(fixer.run_fix(A, self.audit(fixture=BADAPP, finding=f), sandbox_runner=FakeRunner()), 2)
        st = json.loads(_read(self.fixdir("F011"), "state.json"))
        self.assertIn("still reports", st["attempts"][0]["problems"][0])

    def test_preconditions(self):
        a = self.audit(fix_allowed=False)
        self.assertEqual(fixer.run_fix(A, a, sandbox_runner=FakeRunner()), 4)
        shutil.rmtree(self.tmp); os.makedirs(self.tmp)
        a = self.audit()
        a.approved_by = " "
        self.assertEqual(fixer.run_fix(A, a, sandbox_runner=FakeRunner()), 4)
        for verdict, cat in (("false_positive", "Access control"), ("needs_review", "Access control"),
                             ("confirmed", "Dependencies")):
            shutil.rmtree(self.tmp); os.makedirs(self.tmp)
            f = {"id": "F001", "severity": "High", "category": cat, "source": "x", "title": "t", "file": INVOICE,
                 "line": 1, "verdict": verdict}
            self.assertEqual(fixer.run_fix(A, self.audit(finding=f), sandbox_runner=FakeRunner()), 4, (verdict, cat))
        self.assertEqual(PLAN["calls"], [])  # refused before any AI call


# ------------------------------------------------------------------ real Docker (operator's Mac)
@unittest.skipUnless(Sandbox.available()[0], "Docker is not running here")
class DockerIntegration(unittest.TestCase):
    def test_container_has_no_network_no_root_and_a_read_only_system(self):
        tmp = tempfile.mkdtemp()
        try:
            st = AuditState(tmp, "d")
            sb = Sandbox(tmp, st, A.mask_text, image="alpine:3.20")
            code, out = sb._docker(["sh", "-c", "id -u; (wget -q -T 5 -O- http://example.com && echo NET-OPEN) || "
                                    "echo net-blocked; (touch /etc/x && echo ROOT-WRITABLE) || echo ro; "
                                    "touch /work/ok && echo work-writable"])
            self.assertNotEqual(out.splitlines()[0].strip(), "0")  # not root
            self.assertIn("net-blocked", out)
            self.assertNotIn("NET-OPEN", out)
            self.assertIn("ro", out)
            self.assertNotIn("ROOT-WRITABLE", out)
            self.assertIn("work-writable", out)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main(verbosity=1)
