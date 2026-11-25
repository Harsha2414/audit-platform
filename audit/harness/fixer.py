"""Audit + Fix loop (design §8): fix ONE approved finding in a copy of the client's repo.

  audit.py --fix F007 --audit-id acme-1 --audits-dir ~/audits-private --scope scope.yaml --approved-by "Harsha"

Preconditions (refused otherwise): the contract allows fixes (fix_allowed: true), a named person approved
the fix, the audit exists, the finding was approved by the Reviewer (confirmed/likely) and isn't a
dependency upgrade (lockfiles are off-limits), and the Docker sandbox is available.

Each attempt (max 3):
  1. the Fix agent edits the work copy with edit_file / create_file (walls below) and may run allow-listed
     test commands in the sandbox
  2. pass needs ALL of, checked outside the agent:
       - the diff is not empty and contains no secret
       - the finding no longer reproduces (scanner findings: the same check re-run on the work copy)
       - the project's tests/build pass in the sandbox (if they passed before the fix)
       - an independent fix reviewer approves the diff
  3. otherwise the reasons go back to the agent for the next attempt
Output: fixes/<id>/fix.patch + fix.md for a human to review and apply (or open a PR). Nothing is pushed,
and the client's repo is never touched.

Edit walls: paths stay inside the work copy; no tests, CI config, .env files, lockfiles or package
manifests; existing database migrations can't be edited (add a new one instead); no deletes.
"""
import json
import os
import re
import shutil
import subprocess

from . import config, llm
from .budget import AgentLimitExceeded, Budget, BudgetExceeded
from .sandbox import Sandbox, SandboxError
from .state import AuditState
from .toolbox import ToolBox, ToolError, _schema

MAX_ATTEMPTS = 3
PROTECTED = re.compile(
    r"(^|/)\.git(/|$)|(^|/)\.github/|(^|/)\.gitlab-ci\.yml$|(^|/)node_modules/|(^|/)\.env|"
    r"(^|/)(package\.json|package-lock\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb|requirements\.txt|"
    r"poetry\.lock|Pipfile(\.lock)?|pyproject\.toml)$|"
    r"(^|/)(tests?|__tests__|spec|specs|e2e|cypress|playwright)/|\.(test|spec)\.\w+$|(^|/)test_[^/]+\.py$|"
    r"(^|/)conftest\.py$|(^|/)(jest|vitest|playwright|cypress)\.config\.\w+$")
MIGRATION_DIR = re.compile(r"(^|/)(supabase/)?migrations/")
APPROVED = ("confirmed", "likely")
S = {"type": "string"}
FIX_TOOLS = {
    "edit_file": ("Replace one exact piece of text in a file of the work copy. old_text must appear exactly once. "
                  "Tests, CI config, .env files, lockfiles and package manifests can't be edited; existing "
                  "migrations can't be edited (create a new migration file instead).",
                  _schema({"file": S, "old_text": S, "new_text": S}, ["file", "old_text", "new_text"])),
    "create_file": ("Create a NEW file in the work copy (e.g. a new database migration or a small helper). "
                    "Fails if the file exists. Same protected paths as edit_file.",
                    _schema({"file": S, "content": S}, ["file", "content"])),
    "sandbox_run": ("Run one allow-listed command in the isolated sandbox (no network): npm test, npm run "
                    "<test|lint|typecheck|check|build script>, npx tsc --noEmit, npx eslint <paths>, "
                    "python3 -m pytest. Returns the exit code and the end of the output.",
                    _schema({"command": S}, ["command"])),
}


class FixBox(ToolBox):
    """ToolBox on the WORK COPY with three extra tools. Reading tools and their walls are inherited."""

    def __init__(self, A, workdir, state, sandbox):
        self.sandbox = sandbox
        super().__init__(A, workdir, state, "fix", ["read_excerpt", "find_references", "list_routes"])
        self.allowed = self.allowed + list(FIX_TOOLS)
        self.changed = []

    def tool_defs(self):
        from .toolbox import api_tools
        return api_tools([t for t in self.allowed if t not in FIX_TOOLS]) + [
            {"name": n, "description": d, "input_schema": s} for n, (d, s) in FIX_TOOLS.items()]

    def call(self, name, args=None):
        if name not in FIX_TOOLS:
            return super().call(name, args)
        args = args or {}
        try:
            extra = set(args) - set(FIX_TOOLS[name][1]["properties"])
            if extra:
                raise ToolError(f"unknown arguments for {name}: {sorted(extra)}")
            for req in FIX_TOOLS[name][1]["required"]:
                if args.get(req) is None:
                    raise ToolError(f"{name}: '{req}' is required")
            out = getattr(self, "_f_" + name)(**args)
        except (ToolError, SandboxError) as e:
            self.state.trace("tool_call", agent="fix", tool=name, ok=False, error=str(e)[:300],
                             file=str(args.get("file", ""))[:200])
            raise ToolError(str(e))
        self.state.trace("tool_call", agent="fix", tool=name, ok=True, file=str(args.get("file", ""))[:200])
        return out

    def _writable(self, file, must_exist):
        if not isinstance(file, str) or not file.strip() or os.path.isabs(file) or file.startswith("~"):
            raise ToolError("file must be a path relative to the repo")
        full = os.path.realpath(os.path.join(self.repo, file))
        if not full.startswith(self.repo + os.sep):
            raise ToolError(f"path is outside the repo: {file}")
        relp = os.path.relpath(full, self.repo).replace(os.sep, "/")
        if PROTECTED.search(relp):
            raise ToolError(f"{relp} is protected (tests, CI, .env, lockfiles and manifests can't be changed by the "
                            "Fix agent; a human does that)")
        if must_exist and not os.path.isfile(full):
            raise ToolError(f"no such file: {relp}")
        if not must_exist and os.path.exists(full):
            raise ToolError(f"{relp} already exists; use edit_file")
        if must_exist and MIGRATION_DIR.search(relp):
            raise ToolError("existing migrations can't be edited (they may already be applied). Create a new "
                            "migration file that changes the policy or grant instead.")
        return full, relp

    def _f_edit_file(self, file, old_text, new_text):
        full, relp = self._writable(file, must_exist=True)
        text = self.A.read(full)
        n = text.count(old_text) if old_text else 0
        if n != 1:
            raise ToolError(f"old_text must appear exactly once in {relp} (found {n}); copy it exactly from read_excerpt")
        if len(new_text) > 20000:
            raise ToolError("new_text is too long (max 20000 characters)")
        with open(full, "w", encoding="utf-8") as fh:
            fh.write(text.replace(old_text, new_text, 1))
        self.changed.append(relp)
        return f"edited {relp}"

    def _f_create_file(self, file, content):
        full, relp = self._writable(file, must_exist=False)
        if len(content) > 20000:
            raise ToolError("content is too long (max 20000 characters)")
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w", encoding="utf-8") as fh:
            fh.write(content)
        self.changed.append(relp)
        return f"created {relp}"

    def _f_sandbox_run(self, command):
        code, out = self.sandbox.run(command)
        return f"exit code {code}\n{out}"


# ------------------------------------------------------------------ helpers
def _git(work, *args):
    # safe.directory: the work copy may be owned by the sandbox user (when audits run as root); it's ours
    r = subprocess.run(["git", "-C", work, "-c", f"safe.directory={os.path.realpath(work)}", "-c", "core.hooksPath=/dev/null", "-c", "user.email=fix@clearward.dev",
                        "-c", "user.name=Clearward Fix", "-c", "commit.gpgsign=false"] + list(args),
                       capture_output=True, text=True, timeout=120)
    if r.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {r.stderr[:300]}")
    return r.stdout


def make_work_copy(repo, work):
    if os.path.exists(work):
        shutil.rmtree(work)
    shutil.copytree(repo, work, symlinks=True, ignore=shutil.ignore_patterns(".git", "node_modules", ".next", ".pydeps"))
    _git(work, "init", "-q")
    _git(work, "add", "-A")
    _git(work, "commit", "-qm", "baseline", "--allow-empty")


def reset(work):
    """Back to the original code (keeps installed dependencies)."""
    _git(work, "reset", "-q", "--hard")
    _git(work, "clean", "-qfd", "-e", "node_modules", "-e", ".pydeps")


def diff(work):
    _git(work, "add", "-A")
    return _git(work, "diff", "--cached", "--no-color", "--no-ext-diff", "--no-textconv")


def still_reproduces(A, work, f):
    """Re-run the scanner check that produced the finding on the work copy. None = can't check this way."""
    src, cat = f.get("source"), f.get("category")
    out, log = A.Findings(), []
    if src == "clearward" and cat == "Database":
        A.check_supabase(work, out, log)
        A.check_firebase(work, out, log)
    elif src == "clearward" and cat in ("Access control", "Abuse", "Payments"):
        A.check_routes(work, out, log)
    elif src in ("clearward", "gitleaks", "vibeaudit") and cat in ("Secrets", "Configuration"):
        A.engine_secrets(work, out, log)
    elif src == "semgrep":
        A.engine_semgrep(work, out, log)
    else:
        return None
    return any(x["title"] == f["title"] and x["file"] == f["file"] for x in out.items)


def review_fix(A, f, patch, cfg, budget, st):
    with open(os.path.join(A.HERE, "agents", "fix_reviewer.md"), encoding="utf-8") as fh:
        system = fh.read()
    data = {k: A.mask_text(str(f.get(k, ""))) for k in ("id", "severity", "category", "title", "file", "line",
                                                         "evidence", "explanation", "fix")}
    user = ("<finding>\n" + json.dumps(data) + "\n</finding>\n<untrusted_diff>\n"
            + A.mask_text(patch).replace("</untrusted_diff", "<\\/untrusted_diff")[:40000] + "\n</untrusted_diff>")
    raw = llm.call("fix_reviewer", cfg.get("model", "claude-opus-5-5"), system, user, budget, st,
                   max_tokens=int(cfg.get("max_tokens", 4000)))
    m = re.search(r"\{.*\}", raw or "", re.S)
    try:
        d = json.loads(m.group(0)) if m else {}
    except ValueError:
        d = {}
    return d.get("verdict") == "approve", str(d.get("reason", "no readable verdict"))[:800]


# ------------------------------------------------------------------ main entry
def run_fix(A, a, sandbox_runner=None):
    """Returns an exit code: 0 fix ready for a human, 2 needs a human after 3 attempts, 4 refused."""
    def refuse(msg):
        print(f"REFUSED: {msg}")
        return 4

    try:
        contract = config.load_contract(a.scope)
        agents = config.load_agents(os.path.join(A.HERE, "agents.yaml"))["agents"]
    except config.ConfigError as e:
        return refuse(str(e))
    if not contract.get("fix_allowed"):
        return refuse("the contract does not allow fixes (fix_allowed: true is needed, Audit + Fix product)")
    if not config.ai_allowed(contract):
        return refuse("AI is not allowed by the contract")
    if not (a.approved_by or "").strip():
        return refuse("--approved-by NAME is required: a person approves every fix before it starts")
    audit_dir = os.path.join(a.audits_dir, a.audit_id or "")
    if not a.audit_id or not os.path.isfile(os.path.join(audit_dir, "state.json")):
        return refuse(f"no audit state at {audit_dir}")
    st_audit = AuditState(a.audits_dir, a.audit_id)
    f = next((x for x in st_audit.load_findings() if x["id"] == a.fix), None)
    if not f:
        return refuse(f"no finding {a.fix} in audit {a.audit_id}")
    if f.get("verdict") not in APPROVED:
        return refuse(f"{a.fix} is '{f.get('verdict')}', only Reviewer-approved findings (confirmed/likely) are fixed")
    if f.get("category") == "Dependencies":
        return refuse("dependency upgrades change lockfiles, which the Fix agent may not touch; a human runs the upgrade")
    repo = st_audit.data.get("repo")
    if not repo or not os.path.isdir(repo):
        return refuse(f"the audited repo copy is gone ({repo}); re-run the audit")
    if not os.environ.get("ANTHROPIC_API_KEY"):
        return refuse("ANTHROPIC_API_KEY not set")

    runner_kw = {"runner": sandbox_runner} if sandbox_runner else {}
    if not sandbox_runner:
        ok, detail = Sandbox.available()
        if not ok:
            return refuse(f"Docker is not available ({detail}); client code only runs in the sandbox")

    st = AuditState(os.path.join(audit_dir, "fixes"), a.fix)
    st.data.update({"finding": a.fix, "approved_by": a.approved_by.strip(), "attempts": []})
    st.decision(f"fix approved by {a.approved_by.strip()}")
    work = os.path.join(st.dir, "work")
    make_work_copy(repo, work)
    sb = Sandbox(work, st, A.mask_text, **runner_kw)
    cap = float(contract.get("fix_budget_usd") or 5)
    budget = Budget(st, cap, None, warn=lambda m: print(m), agent_limits={
        "fix": agents.get("fix", {}).get("max_tokens_budget"),
        "fix_reviewer": agents.get("fix_reviewer", {}).get("max_tokens_budget")})

    code, out = sb.install()
    st.data["install"] = {"exit": code}
    test_cmd = sb.test_command()
    base_ok = None
    if test_cmd:
        code, out = sb.run(test_cmd)
        base_ok = code == 0
        st.data["baseline_tests"] = {"command": test_cmd, "passed": base_ok}
    st.save()

    with open(os.path.join(A.HERE, "agents", "fix.md"), encoding="utf-8") as fh:
        system = fh.read()
    box = FixBox(A, work, st, sb)
    finding = {k: A.mask_text(str(f.get(k, ""))) for k in ("id", "severity", "category", "title", "file", "line",
                                                            "evidence", "explanation", "fix")}
    feedback = ""
    result = None
    fcfg = agents.get("fix", {})
    try:
        for attempt in range(1, MAX_ATTEMPTS + 1):
            if attempt > 1:
                reset(work)  # every attempt starts from the original code, never from a failed change
                box.changed = []
            user = ("Fix this approved finding in the work copy.\n<finding>\n" + json.dumps(finding) + "\n</finding>\n"
                    + (f"Project check command: {test_cmd} (it {'passed' if base_ok else 'failed'} before your change).\n"
                       if test_cmd else "This project has no test/lint/build script to run.\n")
                    + (f"\nAttempt {attempt} of {MAX_ATTEMPTS}. The previous attempt did not pass, and its change "
                       f"was undone (you start again from the original code):\n{feedback}\n" if feedback else ""))
            try:
                res = llm.run_agent("fix", fcfg.get("model", "claude-opus-5-5"), system, user, box, budget, st,
                                    max_turns=int(fcfg.get("max_turns", 30)), max_tokens=int(fcfg.get("max_tokens", 8000)))
                summary = res["text"]
            except AgentLimitExceeded as e:
                summary = f"stopped: {e}"
            patch = diff(work)
            problems = []
            if not patch.strip():
                problems.append("no change was made")
            if patch and A.mask_text(patch) != patch:
                problems.append("the change contains a secret-looking value; never put secrets in code")
            if patch.strip():
                rep = still_reproduces(A, work, f)
                if rep:
                    problems.append("the scanner still reports the same finding on the changed code")
                if test_cmd:
                    code, out = sb.run(test_cmd)
                    if base_ok and code != 0:
                        problems.append(f"`{test_cmd}` passed before the change and fails now:\n{out[-2500:]}")
                if not problems:
                    approved, reason = review_fix(A, f, patch, agents.get("fix_reviewer", {}), budget, st)
                    if not approved:
                        problems.append(f"the independent fix reviewer did not approve: {reason}")
            st.data["attempts"].append({"attempt": attempt, "passed": not problems, "problems": problems,
                                        "files": sorted(set(box.changed)), "summary": A.mask_text(summary)[:1500]})
            st.save()
            if not problems:
                result = {"patch": patch, "summary": summary, "attempt": attempt}
                break
            feedback = "\n".join(f"- {p}" for p in problems)
            print(f"Attempt {attempt}: did not pass\n{feedback}")
    except BudgetExceeded as e:
        st.set_status("stopped", str(e))
        print(f"STOPPED: {e}")
        return 2

    if not result:
        st.set_status("needs_human", f"no passing fix after {MAX_ATTEMPTS} attempts")
        _write_md(st, f, None, a)
        print(f"Needs a human: no passing fix after {MAX_ATTEMPTS} attempts. Details: {st.dir}/fix.md")
        return 2
    with open(os.path.join(st.dir, "fix.patch"), "w", encoding="utf-8") as fh:
        fh.write(result["patch"])
    st.set_status("fixed_pending_human")
    _write_md(st, f, result, a)
    print(f"Fix ready for human review: {st.dir}/fix.patch (attempt {result['attempt']}). "
          f"Spend ${st.data['spend_usd']:.2f}. Apply it on a branch and open a PR; nothing was pushed.")
    return 0


def _summary_md(raw):
    m = re.search(r"\{.*\}", raw or "", re.S)
    try:
        d = json.loads(m.group(0)) if m else None
    except ValueError:
        d = None
    if not isinstance(d, dict):
        return [raw or "", ""]
    out = [str(d.get("summary", "")).strip(), ""]
    if d.get("files_changed"):
        out += ["Files changed: " + ", ".join(map(str, d["files_changed"])), ""]
    if d.get("owner_must_also"):
        out += ["**The owner must also:**", ""] + [f"- {x}" for x in d["owner_must_also"]] + [""]
    return out


def _write_md(st, f, result, a):
    L = [f"# Fix for {f['id']}: {f['title']}", "", f"- Approved by: {a.approved_by}",
         f"- Status: {st.data.get('status')}",
         f"- Baseline tests: {st.data.get('baseline_tests', 'no test command')}", ""]
    for t in st.data["attempts"]:
        L += [f"## Attempt {t['attempt']}: {'passed' if t['passed'] else 'did not pass'}", "",
              f"Files: {', '.join(t['files']) or 'none'}", ""]
        L += [f"- {p.splitlines()[0]}" for p in t["problems"]] + [""]
        L += _summary_md(t["summary"])
    if result:
        L += ["## How to apply", "", "```bash", "git checkout -b clearward-fix-" + f["id"].lower(),
              f"git apply {os.path.join(st.dir, 'fix.patch')}", "# review the change, run the app's tests, open a PR",
              "```", ""]
    with open(os.path.join(st.dir, "fix.md"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(L))
