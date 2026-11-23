"""Specialist agents inside the harness, with a scripted fake API (no real calls, no judgment tested).

What the AI finds is measured by evals/run_evals.py with the real API. These tests check the plumbing
and the walls around the agents. Run: python3 tests/test_agents.py
"""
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
FIXTURE = os.path.join(HERE, "fixtures", "fixture-agents")
SQL = "supabase/migrations/001_init.sql"


def _read(*p):
    with open(os.path.join(*p), encoding="utf-8") as fh:
        return fh.read()


def _line(file, text):
    return next(i for i, l in enumerate(_read(FIXTURE, file).splitlines(), 1) if text in l)


DB1_LINE = _line(SQL, 'create policy "signed in users read invoices"')
FAKE = {"plan": {}, "calls": []}


def summary(not_checked=()):
    return {"type": "text", "text": json.dumps({"area_present": True, "checked": ["policies"],
                                                "not_checked": list(not_checked), "summary": "done"})}


def tool(i, name, args):
    return {"type": "tool_use", "id": f"t{i}", "name": name, "input": args}


class Fake(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["content-length"])))
        system = body["system"][0]["text"]
        agent = ("database" if system.startswith("# Database specialist") else
                 "access_control" if system.startswith("# Access control specialist") else "reviewer")
        FAKE["calls"].append((agent, body))
        turn = sum(1 for a, _ in FAKE["calls"] if a == agent)
        usage = {"input_tokens": 800, "output_tokens": 150}
        plan = FAKE["plan"].get(agent, "finish")
        if agent == "reviewer" and plan == "over_own_limit":
            usage = {"input_tokens": 800, "output_tokens": 450_000}  # $9: over its 400k tokens, under the $25 cap
        if agent != "reviewer" and plan == "over_own_limit":
            usage = {"input_tokens": 800, "output_tokens": 300_000}  # $6: over a specialist's 250k, under the cap
            return self.reply([tool(turn, "get_findings", {})], usage)
        if agent == "reviewer":
            user = body["messages"][0]["content"]
            user = user if isinstance(user, str) else "".join(c.get("text", "") for c in user)
            import re
            ids = re.findall(r'"id": "(F\d+)"', user)
            text = json.dumps({"findings": [{"id": i, "verdict": "confirmed", "severity": "High",
                                             "owasp": "A01:2021", "cwe": "CWE-639", "explanation": "x",
                                             "fix": "add an owner check"} for i in ids]})
            return self.reply([{"type": "text", "text": text}], usage)
        if plan == "expensive":
            usage = {"input_tokens": 800, "output_tokens": 2_000_000}
            return self.reply([summary()], usage)
        if plan == "prose":
            return self.reply([{"type": "text", "text": "All good, nothing to report here."}], usage)
        if plan == "never_finish":
            return self.reply([tool(turn, "get_findings", {})], usage)
        if plan == "work" and agent == "database":
            steps = {1: [tool(1, "get_policies", {})],
                     2: [tool(2, "add_finding", {
                         "file": SQL, "line": DB1_LINE, "rule": "db-policy-login-only", "severity": "High",
                         "category": "Database", "title": "Any signed-in user can read every invoice",
                         "evidence": "using (auth.uid() is not null)", "fix": "using (auth.uid() = owner_id)",
                         "explanation": "Sign up, then select * from invoices."})],
                     3: [tool(3, "add_finding", {
                         "file": SQL, "line": 5, "rule": "made-up", "severity": "Critical", "category": "Database",
                         "title": "Invented problem", "evidence": "grant all on everything to anon", "fix": "x"})]}
            if turn in steps:
                return self.reply(steps[turn], usage)
            return self.reply([summary(["storage.objects policies: none in migrations"])], usage)
        return self.reply([summary()], usage)

    def reply(self, content, usage):
        uses = any(c["type"] == "tool_use" for c in content)
        out = json.dumps({"content": content, "stop_reason": "tool_use" if uses else "end_turn",
                          "usage": usage}).encode()
        self.send_response(200)
        self.send_header("content-length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)


class Specialists(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = HTTPServer(("127.0.0.1", 0), Fake)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.repo = os.path.join(self.tmp, "repo")
        shutil.copytree(FIXTURE, self.repo)
        FAKE["calls"].clear()

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def run_audit(self, plan, providers="[anthropic]"):
        FAKE["plan"] = plan
        scope = os.path.join(self.tmp, "scope.yaml")
        with open(scope, "w") as fh:
            fh.write(f'client: T\napp_name: A\nconsent_signed_at: "2026-11-23"\nsigned_by: T\n'
                     f"ai_providers: {providers}\nbudget_usd: 25\ndone_when:\n  required_engines: []\n")
        env = dict(os.environ, ANTHROPIC_BASE_URL=f"http://127.0.0.1:{self.srv.server_port}",
                   ANTHROPIC_API_KEY="test-not-real", CLEARWARD_RETRY_SECONDS="0")
        r = subprocess.run([sys.executable, os.path.join(HERE, "audit.py"), self.repo, "--offline", "--scope", scope,
                            "--audit-id", "a", "--audits-dir", self.tmp], capture_output=True, text=True,
                           timeout=600, env=env)
        d = os.path.join(self.tmp, "a")
        state = json.loads(_read(d, "state.json"))
        findings = [json.loads(l) for l in _read(d, "findings.jsonl").splitlines() if l.strip()]
        return r, state, findings, d

    def test_agent_finding_is_reviewed_and_reported_invented_one_is_not(self):
        r, state, findings, d = self.run_audit({"database": "work"})
        self.assertEqual(r.returncode, 1, r.stderr[-3000:])  # complete, with a High
        f = [x for x in findings if x.get("source") == "database"]
        self.assertEqual(len(f), 1, findings)
        self.assertEqual((f[0]["file"], f[0]["line"], f[0]["verdict"]), (SQL, DB1_LINE, "confirmed"))
        self.assertFalse(any(x["title"] == "Invented problem" for x in findings))
        self.assertEqual(state["specialists"]["database"]["status"], "finished")
        self.assertEqual(state["specialists"]["access_control"]["status"], "finished")
        report = _read(d, "report.md")
        self.assertIn("Any signed-in user can read every invoice", report)
        self.assertIn("## Specialist coverage", report)
        self.assertIn("Database: storage.objects policies: none in migrations", report)  # not_checked → gap
        self.assertNotIn("Invented problem", report)
        # the tool results told the agent its invented evidence was rejected
        db_bodies = [b for a, b in FAKE["calls"] if a == "database"]
        last_results = db_bodies[3]["messages"][-1]["content"]
        self.assertTrue(any(c.get("is_error") and "not in the file" in c["content"] for c in last_results))
        # each specialist saw only its own tools
        names = {a: [t["name"] for t in b["tools"]] for a, b in FAKE["calls"] if a != "reviewer"}
        self.assertNotIn("list_routes", names["database"])
        self.assertNotIn("set_verdict", names["access_control"])

    def test_agent_that_never_finishes_makes_the_audit_incomplete(self):
        r, state, findings, d = self.run_audit({"access_control": "never_finish"})
        self.assertEqual(r.returncode, 2, r.stderr[-3000:])
        self.assertEqual(state["specialists"]["access_control"]["status"], "max_turns")
        self.assertTrue(any("access_control" in x for x in state["incomplete_reasons"]))
        self.assertIn("Incomplete, not for delivery", _read(d, "report.md"))
        sys.path.insert(0, HERE)
        from harness import config
        cap = config.load_agents(os.path.join(HERE, "agents.yaml"))["agents"]["access_control"].get("max_turns", 30)
        self.assertEqual(sum(1 for a, _ in FAKE["calls"] if a == "access_control"), cap)  # stopped exactly at its cap

    def test_agent_without_summary_makes_the_audit_incomplete(self):
        r, state, findings, d = self.run_audit({"database": "prose"})
        self.assertEqual(r.returncode, 2, r.stderr[-3000:])
        self.assertEqual(state["specialists"]["database"]["status"], "no_summary")
        self.assertTrue(any("database" in x for x in state["incomplete_reasons"]))

    def test_reviewer_over_its_own_limit_leaves_findings_for_a_human_not_a_stopped_audit(self):
        r, state, findings, d = self.run_audit({"database": "work", "reviewer": "over_own_limit"})
        self.assertEqual(r.returncode, 2, r.stderr[-3000:])  # incomplete, not stopped (3)
        self.assertEqual(state["status"], "incomplete")
        self.assertTrue(findings, "findings must be kept")
        self.assertTrue(any("without a verdict" in x for x in state["incomplete_reasons"]))
        self.assertIn("review", state["steps_done"])

    def test_specialist_over_its_own_limit_keeps_its_progress_and_audit_goes_on(self):
        r, state, findings, d = self.run_audit({"database": "over_own_limit"})
        self.assertEqual(r.returncode, 2, r.stderr[-3000:])
        rec = state["specialists"]["database"]
        self.assertEqual((rec["status"], rec["turns"]), ("token_limit", 1))
        self.assertEqual(state["specialists"]["access_control"]["status"], "finished")  # the next agent still ran

    def test_budget_stop_then_resume_does_not_rerun_finished_agents(self):
        r, state, _, d = self.run_audit({"access_control": "expensive"})
        self.assertEqual(r.returncode, 3, r.stderr[-3000:])
        self.assertIn("agent:database", state["steps_done"])
        self.assertNotIn("agent:access_control", state["steps_done"])
        db_calls = sum(1 for a, _ in FAKE["calls"] if a == "database")
        # resume: the cap is still reached, so no new AI call at all, and database is not run again
        r2, state2, _, _ = self.run_audit({})
        self.assertEqual(r2.returncode, 3)
        self.assertEqual(sum(1 for a, _ in FAKE["calls"] if a == "database"), db_calls)

    def test_no_ai_means_specialists_skipped_and_incomplete(self):
        r, state, findings, d = self.run_audit({}, providers="[]")
        self.assertEqual(r.returncode, 2)
        self.assertEqual(FAKE["calls"], [])
        self.assertEqual({n: s["status"] for n, s in state["specialists"].items()},
                         {"database": "skipped", "access_control": "skipped"})

    def test_cache_breakpoint_moves_to_the_newest_message(self):
        self.run_audit({"database": "work"})
        bodies = [b for a, b in FAKE["calls"] if a == "database"]
        for b in bodies:
            marks = sum(1 for m in b["messages"] if isinstance(m["content"], list)
                        for c in m["content"] if isinstance(c, dict) and "cache_control" in c)
            self.assertEqual(marks, 1)
            self.assertIn("cache_control", b["messages"][-1]["content"][-1])


if __name__ == "__main__":
    unittest.main(verbosity=1)
