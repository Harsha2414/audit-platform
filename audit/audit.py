#!/usr/bin/env python3
"""
clearward-audit: Full Audit agent for AI-built apps.

  python3 audit.py ./client-repo --name acme [--url https://acme.app] [--ai]

Pipeline
  1. Engines (used when installed, skipped otherwise):
       gitleaks      secrets in files + git history
       semgrep       code patterns (injection, XSS, unsafe crypto, ...)
       osv-scanner   vulnerable dependencies (npm, pip, go, ...)
       npm audit     fallback for JS dependencies
     Built-in fallback for secrets: the vibeaudit engine.
  2. Custom checks generic tools miss:
       Supabase RLS + policies, Firebase rules, API routes without auth,
       AI endpoints without rate limits, Stripe webhook verification,
       client-controlled prices, committed .env, public env prefixes.
  3. Optional live-site scan (--url): passive, same as the free scan.
  4. Optional Claude review (--ai): triages false positives, explains each
     finding in plain English, writes fix steps and the executive summary.
     Needs ANTHROPIC_API_KEY. Sends masked findings + short code excerpts
     to the Anthropic API: only use with the client's written consent.

Output: reports/<name>/report.md and reports/<name>/findings.json
Read-only: never modifies the client's repo, never uses found keys.
"""
import argparse
import datetime as dt
import glob
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import _vibeaudit as va  # noqa: E402

SEV_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
SKIP_DIRS = va.SKIP_DIRS | {"supabase/.temp"}
CODE_EXT = {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".go", ".rb", ".php"}


# ---------------------------------------------------------------- helpers

class Findings:
    def __init__(self):
        self.items = []
        self._keys = set()

    def add(self, severity, category, title, file="", line=0, evidence="", fix="",
            source="clearward", confidence="high"):
        key = (category, title, file, line)
        skey = ("secret", file, evidence) if category == "Secrets" and evidence else None
        if key in self._keys or (skey and skey in self._keys):
            return
        self._keys.add(key)
        if skey:
            self._keys.add(skey)
        self.items.append({
            "id": f"F{len(self.items) + 1:03d}", "severity": severity, "category": category,
            "title": title, "file": file, "line": line, "evidence": evidence,
            "fix": fix, "source": source, "confidence": confidence,
        })

    def sorted(self):
        return sorted(self.items, key=lambda f: (SEV_ORDER[f["severity"]], f["category"], f["file"]))


# A private key's body is plain base64 lines: the secret rules only see the BEGIN line, and an excerpt
# can start in the middle of a key. Mask whole PEM blocks, and any long base64-only run on a line.
PEM_BLOCK_RE = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.S)
B64_RUN_RE = re.compile(r"(?<![A-Za-z0-9+/=_.-])[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9+/=_.-])")


def _mask_b64(m):
    s = m.group(0)
    # key material mixes digits with upper- and lower-case letters; paths and words don't
    mixed = any(c.isdigit() for c in s) and any(c.isupper() for c in s) and any(c.islower() for c in s)
    return "<masked base64>" if mixed else s


def mask_text(text):
    """Mask anything that looks like a secret before it leaves the machine or hits a report."""
    text = PEM_BLOCK_RE.sub("<masked private key>", text)
    text = B64_RUN_RE.sub(_mask_b64, text)
    for _rid, _t, rx, _s, _f in va.SECRET_RULES:
        text = re.sub(rx, lambda m: va.mask(m.group(0)), text)
    text = va.JWT_RE.sub(lambda m: va.mask(m.group(0)), text)
    return text


def walk(repo, exts=None, names=None):
    for root, dirs, files in os.walk(repo):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for f in files:
            if (exts and os.path.splitext(f)[1] in exts) or (names and f in names):
                yield os.path.join(root, f)


def read(path, limit=2_000_000):
    try:
        with open(path, encoding="utf-8", errors="ignore") as fh:
            return fh.read(limit)
    except OSError:
        return ""


def rel(repo, path):
    return os.path.relpath(path, repo)


def line_of(text, idx):
    return text.count("\n", 0, idx) + 1


def snippet(path, line, radius=12):
    lines = read(path).splitlines()
    a, b = max(0, line - radius - 1), min(len(lines), line + radius)
    return mask_text("\n".join(f"{i + 1:4d}  {lines[i]}" for i in range(a, b)))


# Engines must not phone home during an audit: Semgrep's version check alone can hang ~100s
# behind a proxy, and metrics would send data about the client's code to a third party.
QUIET_ENV = {"SEMGREP_ENABLE_VERSION_CHECK": "0", "SEMGREP_SEND_METRICS": "off"}


def run(cmd, cwd=None, timeout=900):
    try:
        r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout,
                           env={**os.environ, **QUIET_ENV})
        return r.returncode, r.stdout, r.stderr
    except FileNotFoundError:
        return 127, "", "not installed"
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"


def have(tool):
    return shutil.which(tool) is not None


# name, version command, what is lost when it is missing, install command
ENGINES = [
    ("gitleaks", ["gitleaks", "version"],
     "git-history secret scan and gitleaks' secret rules (built-in secret scanner still runs)",
     "brew install gitleaks"),
    ("semgrep", ["semgrep", "--version"],
     "code-pattern checks (injection, XSS, code execution, unsafe crypto, ...)",
     "pip3 install semgrep"),
    ("osv-scanner", ["osv-scanner", "--version"],
     "vulnerable-dependency scan (npm audit fallback covers package-lock.json only)",
     "brew install osv-scanner"),
]


def _off_path_hint(tool):
    """Installed by pip --user but not on PATH? Say where, so the fix is obvious."""
    for p in sorted(glob.glob(os.path.expanduser(f"~/Library/Python/*/bin/{tool}"))
                    + glob.glob(os.path.expanduser(f"~/.local/bin/{tool}"))):
        if os.access(p, os.X_OK):
            return f"found at {p} but its folder is not on PATH"
    return ""


def missing_engines():
    """[(name, what is skipped, how to fix)] for every engine not on PATH."""
    return [(n, lost, _off_path_hint(n) or install) for n, _, lost, install in ENGINES if not have(n)]


def warn_missing(missing, when):
    if not missing:
        return
    bar = "!" * 72
    lines = [bar, f"WARNING ({when}): {len(missing)} of {len(ENGINES)} engines missing, coverage is INCOMPLETE"]
    lines += [f"  - {n}: skipped {lost}\n      fix: {fix}" for n, lost, fix in missing]
    lines += ["  Run `python3 audit.py --check` to verify engines before a client audit.", bar]
    print("\n".join(lines), file=sys.stderr)


_ENGINE_ERROR = re.compile(r"\[ERROR\]|\bError:|\bexception\b|Traceback \(most recent call last\)|command not found")


def engine_status(vcmd):
    """Run an engine's version command. Return (healthy, detail): detail is the version when
    healthy, otherwise the first error line (or exit code)."""
    code, so, err = run(vcmd, timeout=60)
    lines = [l.strip() for l in (so + "\n" + err).splitlines() if l.strip()]
    bad = [l for l in lines if _ENGINE_ERROR.search(l)]
    if code != 0 or bad:
        return False, (bad[0] if bad else (lines[-1] if lines else "")) + f" (exit {code})"
    out = [l.strip() for l in so.splitlines() if l.strip()] or lines
    # semgrep prints warnings first and the bare version last; others lead with the version
    ver = out[-1] if vcmd[0] == "semgrep" and out else (out[0] if out else "")
    return True, ver or f"exit {code}"


def check_engines():
    """--check: verify every engine is installed AND runs, and print its version.
    Exit 1 if any is missing or broken (version command fails or prints an error)."""
    ok = True
    for n, vcmd, lost, install in ENGINES:
        if not have(n):
            ok = False
            print(f"MISSING  {n:12} {_off_path_hint(n) or 'not installed'}  →  {install}")
            continue
        healthy, detail = engine_status(vcmd)
        if not healthy:
            ok = False
            print(f"BROKEN   {n:12} {detail}  ({shutil.which(n)})")
            continue
        print(f"OK       {n:12} {detail}  ({shutil.which(n)})")
    from harness.sandbox import IMAGE, Sandbox
    dok, ddetail = Sandbox.available()
    if not dok:
        print(f"MISSING  {'docker':12} needed only for --fix (Audit + Fix)  →  install and start Docker Desktop")
    else:
        img = run(["docker", "image", "inspect", IMAGE, "--format", "{{.Id}}"], timeout=30)[0] == 0
        print(f"OK       {'docker':12} {ddetail}" + ("" if img else f"  (sandbox image not built: python3 audit.py --build-sandbox)"))
    try:
        import yaml
        print(f"OK       {'pyyaml':12} {yaml.__version__}  (harness: reads audit-scope.yaml)")
    except ImportError:
        ok = False
        print(f"MISSING  {'pyyaml':12} needed for --scope with .yaml contracts  →  pip3 install pyyaml")
    print("\nAll engines installed and working." if ok
          else "\nWARNING: some engines are missing or broken, audits will have coverage gaps.")
    return 0 if ok else 1


# ---------------------------------------------------------------- engines

def engine_secrets(repo, out, log):
    if have("gitleaks"):
        with tempfile.TemporaryDirectory() as td:
            rp = os.path.join(td, "gl.json")
            is_git = os.path.isdir(os.path.join(repo, ".git"))
            cmd = ["gitleaks", "detect", "--source", repo, "--report-format", "json",
                   "--report-path", rp, "--no-banner", "--exit-code", "0"]
            if not is_git:
                cmd.append("--no-git")
            code, _, err = run(cmd)
            data = json.load(open(rp)) if os.path.exists(rp) else []
        log.append(f"gitleaks: {len(data)} findings" + ("" if code == 0 else f" (exit {code}: {err.strip()[:120]})"))
        for d in data:
            commit = d.get("Commit", "")
            where = d.get("File", "")
            title = (d.get("RuleID") or "secret").replace("-", " ").capitalize()
            if commit:
                title += " (in git history)"
            out.add("Critical" if d.get("RuleID") not in ("generic-api-key",) else "High", "Secrets",
                    title, where, d.get("StartLine", 0), va.mask(d.get("Secret", "") or d.get("Match", "")),
                    "Rotate the secret now, move it to a server-side environment variable, "
                    "and purge it from git history (git filter-repo) if it was committed.", "gitleaks")
    else:
        log.append("gitleaks: not installed, using built-in secret scanner")
    # Built-in engine always runs too: it knows vibe-stack specifics (service_role, NEXT_PUBLIC_, RLS SQL)
    res = va.scan_repo(repo, history=os.path.isdir(os.path.join(repo, ".git")))
    for f in res.items:
        where = f["where"]
        cat = "Secrets" if f["rule"] in {r[0] for r in va.SECRET_RULES} | {"supabase-service-role"} else "Configuration"
        if f["rule"] in ("rls-disabled", "firebase-open-rules"):
            continue  # handled with more context by the database checks below
        if f["rule"] in ("eval-use", "dangerous-html"):
            if have("semgrep"):
                continue  # the bundled Semgrep rules report these with exact lines
            cat = "Code"
        out.add(f["severity"], cat, f["title"], where.split(" (commit")[0], 0, f["evidence"], f["fix"], "clearward")


SEMGREP_REGISTRY = ["p/owasp-top-ten", "p/javascript", "p/typescript", "p/react", "p/nodejsscan", "p/python"]
LOCAL_RULES = os.path.join(HERE, "rules", "clearward.yml")
OFFLINE = False


def _semgrep(repo, configs, timeout):
    cmd = ["semgrep", "scan", "--json", "--metrics=off", "--quiet", "--disable-version-check", "--timeout", "30"]
    for c in configs:
        cmd += ["--config", c]
    cmd.append(repo)
    code, so, err = run(cmd, timeout=timeout)
    try:
        return json.loads(so), None
    except json.JSONDecodeError:
        return None, f"exit {code}: {(err or so).strip()[:160]}"


def _semgrep_lines(repo, r, extra):
    """Semgrep OSS returns "requires login" instead of the matched code; read the line from the file."""
    lines = (extra.get("lines") or "").strip()
    if lines and lines != "requires login":
        return lines
    path = r.get("path") or ""
    full = path if os.path.isabs(path) else os.path.join(repo, path)
    n = int(r.get("start", {}).get("line", 0) or 0)
    src = read(full).splitlines() if os.path.isfile(full) else []
    return src[n - 1].strip() if 0 < n <= len(src) else ""


def engine_semgrep(repo, out, log):
    if not have("semgrep"):
        log.append("semgrep: not installed, code-pattern checks skipped (pip install semgrep)")
        return
    sev = {"ERROR": "High", "WARNING": "Medium", "INFO": "Low"}
    runs = [("clearward rules", [LOCAL_RULES], 600)]
    if not OFFLINE:
        runs.append(("semgrep registry", SEMGREP_REGISTRY, 1200))
    for label, configs, tmo in runs:
        data, err = _semgrep(repo, configs, tmo)
        if data is None:
            log.append(f"semgrep ({label}): failed ({err})" + (" - check internet access or use --offline" if "registry" in label else ""))
            continue
        results = data.get("results", [])
        log.append(f"semgrep ({label}): {len(results)} findings")
        for r in results:
            extra = r.get("extra", {})
            meta = extra.get("metadata", {})
            cwe = meta.get("cwe")
            cwe = cwe[0] if isinstance(cwe, list) and cwe else cwe
            rule_id = r.get("check_id", "").split(".")[-1]
            path = r.get("path", "")
            fix = meta.get("fix") or f"See Semgrep rule {rule_id}."
            out.add(sev.get(extra.get("severity"), "Low"), "Code",
                    (extra.get("message") or rule_id).split("\n")[0][:150],
                    rel(repo, path) if os.path.isabs(path) else path,
                    r.get("start", {}).get("line", 0), mask_text(_semgrep_lines(repo, r, extra)[:160]),
                    fix + (f" ({cwe})" if cwe else ""), "semgrep", "medium" if "registry" in label else "high")


def _osv_severity(v):
    s = (v.get("database_specific") or {}).get("severity", "")
    s = str(s).upper()
    if s in ("CRITICAL",):
        return "Critical"
    if s in ("HIGH",):
        return "High"
    if s in ("MODERATE", "MEDIUM"):
        return "Medium"
    if s in ("LOW",):
        return "Low"
    return "Medium"


RUN_GAPS = []  # coverage gaps discovered while running (added to the report's Coverage gaps)


def _osv_no_packages(output):
    """osv-scanner says this when the repo has no lockfiles/manifests with packages: not a failure."""
    return "No package sources found" in output


def engine_deps(repo, out, log):
    if have("osv-scanner") and not OFFLINE:
        code, so, err = run(["osv-scanner", "scan", "source", "-r", "--format", "json", repo], timeout=300)
        if not so.strip() and not _osv_no_packages(so + err):
            code, so, err = run(["osv-scanner", "--format", "json", "-r", repo])
        if _osv_no_packages(so + err):
            log.append("osv-scanner: no dependencies found (no lockfiles or package manifests with packages)")
            return
        try:
            data = json.loads(so)
        except json.JSONDecodeError:
            data = None
            detail = next((l.strip() for l in (err or so).splitlines()[::-1] if l.strip()), f"exit {code}")
            log.append(f"osv-scanner: failed ({detail[:120]}), falling back to npm audit")
            RUN_GAPS.append("osv-scanner failed, so dependencies were only checked with npm audit "
                            "(package-lock.json only; other ecosystems not checked)")
        if data is not None and not OFFLINE:
            n = 0
            for res in data.get("results", []):
                src = (res.get("source") or {}).get("path", "")
                for pkg in res.get("packages", []):
                    p = pkg.get("package", {})
                    for v in pkg.get("vulnerabilities", []):
                        n += 1
                        out.add(_osv_severity(v), "Dependencies",
                                f"{p.get('name')} {p.get('version')}: {(v.get('summary') or v.get('id'))[:110]}",
                                rel(repo, src) if os.path.isabs(src) else src, 0, v.get("id", ""),
                                f"Upgrade {p.get('name')} to a fixed version (see https://osv.dev/{v.get('id')}).",
                                "osv-scanner")
            log.append(f"osv-scanner: {n} vulnerable package versions")
            return
    else:
        log.append("osv-scanner: skipped (--offline)" if have("osv-scanner") else "osv-scanner: not installed")
    # Fallback: npm audit for each lockfile
    if not have("npm"):
        log.append("npm audit: npm not installed, dependency scan skipped")
        return
    for lock in walk(repo, names={"package-lock.json"}):
        code, so, err = run(["npm", "audit", "--json", "--package-lock-only"], cwd=os.path.dirname(lock), timeout=300)
        try:
            data = json.loads(so)
        except json.JSONDecodeError:
            log.append(f"npm audit: failed for {rel(repo, lock)}")
            continue
        vulns = data.get("vulnerabilities", {})
        log.append(f"npm audit ({rel(repo, lock)}): {len(vulns)} vulnerable packages")
        for name, v in vulns.items():
            sevmap = {"critical": "Critical", "high": "High", "moderate": "Medium", "low": "Low", "info": "Info"}
            via = next((x for x in v.get("via", []) if isinstance(x, dict)), {})
            out.add(sevmap.get(v.get("severity"), "Medium"), "Dependencies",
                    f"{name}: {via.get('title', 'known vulnerability')}"[:140], rel(repo, lock), 0, via.get("url", ""),
                    "Run npm audit fix, or upgrade the package to a fixed version.", "npm audit")


# ---------------------------------------------------------------- custom checks: database

CREATE_TABLE_RE = re.compile(r"create\s+table\s+(?:if\s+not\s+exists\s+)?(?:\"?(\w+)\"?\.)?\"?(\w+)\"?", re.I)
ENABLE_RLS_RE = re.compile(r"alter\s+table\s+(?:only\s+)?(?:\"?(\w+)\"?\.)?\"?(\w+)\"?\s+enable\s+row\s+level\s+security", re.I)
DISABLE_RLS_RE = re.compile(r"alter\s+table\s+(?:only\s+)?(?:\"?(\w+)\"?\.)?\"?(\w+)\"?\s+disable\s+row\s+level\s+security", re.I)
POLICY_FN_RE = re.compile(r"\b((?!auth\.)[a-z_][\w]*(?:\.[a-z_]\w*)?)\s*\(", re.I)
SQL_BUILTINS = {"exists", "select", "coalesce", "now", "lower", "upper", "in", "any", "array", "current_setting",
                "nullif", "length", "and", "or", "not", "using", "check", "with", "cast", "trim", "count", "uid",
                "role", "jwt", "split_part", "storage", "foldername", "extension", "filename"}
POLICY_RE = re.compile(r"create\s+policy\s+(\"[^\"]+\"|\w+)\s+on\s+(?:\"?(\w+)\"?\.)?\"?(\w+)\"?(.*?);", re.I | re.S)


def check_supabase(repo, out, log):
    sql_files = sorted(set(glob.glob(os.path.join(repo, "supabase", "**", "*.sql"), recursive=True)) |
                       set(glob.glob(os.path.join(repo, "**", "migrations", "*.sql"), recursive=True)) |
                       set(glob.glob(os.path.join(repo, "*.sql"))))
    uses_supabase = any("supabase" in read(p, 200_000) for p in walk(repo, names={"package.json", "requirements.txt"}))
    if not sql_files:
        if uses_supabase:
            out.add("Info", "Database", "Supabase used but no migrations in the repo", "", 0, "",
                    "RLS can't be verified from code. Export the schema (supabase db dump) or check "
                    "Supabase dashboard → Advisors → Security Advisor, and confirm RLS is on for every table.",
                    "clearward", "high")
        return
    tables, enabled, where = {}, set(), {}
    for path in sql_files:
        text = read(path)
        for m in CREATE_TABLE_RE.finditer(text):
            schema = (m.group(1) or "public").lower()
            if schema in ("public",):
                tables[m.group(2).lower()] = (rel(repo, path), line_of(text, m.start()))
        for m in ENABLE_RLS_RE.finditer(text):
            enabled.add(m.group(2).lower())
        for m in DISABLE_RLS_RE.finditer(text):
            out.add("Critical", "Database", f"RLS explicitly disabled on table '{m.group(2)}'", rel(repo, path),
                    line_of(text, m.start()), m.group(0)[:80],
                    "Re-enable RLS and add policies that limit rows to their owner (auth.uid() = user_id).")
        for m in POLICY_RE.finditer(text):
            name, table, body = m.group(1).strip('"'), m.group(3).lower(), " ".join(m.group(4).split()).lower()
            ln = line_of(text, m.start())
            op = next((o for o in ("select", "insert", "update", "delete", "all") if re.search(rf"\bfor\s+{o}\b", body)), "all")
            open_using = re.search(r"using\s*\(\s*true\s*\)", body)
            open_check = re.search(r"with\s+check\s*\(\s*true\s*\)", body)
            roles = re.search(r"\bto\s+([\w\s,]+?)\s+(?:using|with)\b", body)
            signed_in_only = bool(roles) and set(r.strip() for r in roles.group(1).split(",")) <= {"authenticated"}
            # Access decided by a helper function (is_member(id), is_admin(), can_see_space(...)): the scanner
            # can't judge it; the Database agent reads the function. Flagging these as "no ownership check" was
            # most of the noise on the first real repo.
            helpers = {h for h in POLICY_FN_RE.findall(body) if h.split(".")[-1] not in SQL_BUILTINS}
            # exists (select ... from other_table ...) hands the decision to that table's own RLS policy
            delegated = bool(re.search(r"\bexists\s*\(\s*select\b[^;]*?\bfrom\s+[\w.\"]+", body))
            role_only = (("auth.role()" in body or "to authenticated" in body) and "auth.uid()" not in body
                         and "auth.jwt()" not in body and not helpers and not delegated)
            who = "any signed-in user" if signed_in_only else "anyone"
            if (open_using or open_check) and op in ("insert", "update", "delete", "all"):
                out.add("High" if signed_in_only else "Critical", "Database",
                        f"Policy '{name}' lets {who} {op} rows in '{table}'", rel(repo, path), ln,
                        "using (true)" if open_using else "with check (true)",
                        "Restrict the policy to the row owner, e.g. using (auth.uid() = user_id) with check (auth.uid() = user_id).")
            elif open_using and op == "select" and signed_in_only:
                out.add("Medium", "Database", f"Policy '{name}': every signed-in user can read every row in '{table}'",
                        rel(repo, path), ln, "to authenticated using (true)",
                        "Fine for data meant for all members (a directory, a shared feed). If rows are private to a "
                        "user, team or organisation, limit them, e.g. using (auth.uid() = user_id).",
                        confidence="needs review")
            elif open_using and op == "select":
                out.add("High", "Database", f"Policy '{name}' makes every row in '{table}' publicly readable", rel(repo, path), ln,
                        "using (true)", "Fine only for truly public data (e.g. published posts). Otherwise limit to auth.uid() = user_id.",
                        confidence="needs review")
            elif role_only and op in ("update", "delete", "all", "select"):
                out.add("High", "Database", f"Policy '{name}' on '{table}' checks login but not ownership", rel(repo, path), ln,
                        body[:90], "Any signed-in user can reach every user's rows. Add an ownership check: auth.uid() = user_id.",
                        confidence="needs review")
    for t, (path, ln) in tables.items():
        if t not in enabled:
            out.add("Critical", "Database", f"Table '{t}' has no Row Level Security", path, ln, f"create table {t}",
                    f"alter table {t} enable row level security; then add owner-based policies. "
                    "Without RLS, anyone with the public anon key can read and change this table.")
    log.append(f"supabase: {len(sql_files)} SQL files, {len(tables)} public tables, {len(enabled & set(tables))} with RLS")


def check_firebase(repo, out, log):
    n = 0
    for path in walk(repo, names={"firestore.rules", "storage.rules"}):
        n += 1
        text = read(path)
        for m in re.finditer(r"allow\s+([\w\s,]+?)\s*:\s*if\s+([^;]+);", text):
            ops, cond = m.group(1).replace(" ", ""), " ".join(m.group(2).split())
            ln = line_of(text, m.start())
            writes = any(o in ops for o in ("write", "create", "update", "delete"))
            if cond == "true":
                out.add("Critical" if writes else "High", "Database", f"Firebase rule allows anyone to {ops}",
                        rel(repo, path), ln, m.group(0)[:80], "Require request.auth != null and check ownership "
                        "(request.auth.uid == resource.data.userId).")
            elif "request.auth != null" in cond and "uid" not in cond and writes:
                out.add("High", "Database", f"Firebase rule lets any signed-in user {ops}", rel(repo, path), ln,
                        m.group(0)[:80], "Add an ownership check: request.auth.uid == resource.data.userId.",
                        confidence="needs review")
        if re.search(r"request\.time\s*<\s*timestamp\.date", text):
            out.add("High", "Database", "Firebase rules use the temporary 'test mode' expiry", rel(repo, path), 0, "",
                    "Test-mode rules open the database until a date. Replace with real auth-based rules.")
    for path in walk(repo, names={"database.rules.json"}):
        n += 1
        text = read(path)
        for m in re.finditer(r'"\.(read|write)"\s*:\s*true', text):
            out.add("Critical" if m.group(1) == "write" else "High", "Database",
                    f"Realtime Database open {m.group(1)} access", rel(repo, path), line_of(text, m.start()), m.group(0),
                    "Use auth-based rules: \".read\": \"auth != null && auth.uid === $uid\".")
    if n:
        log.append(f"firebase: {n} rules files checked")


# ---------------------------------------------------------------- custom checks: API routes

AUTH_RE = re.compile(r"getServerSession|getSession|auth\(\)|currentUser|getAuth|requireAuth|isAuthenticated|verifyToken|"
                     r"jwt\.verify|jwtVerify|getUser\(|supabase\.auth|withAuth|authenticate|clerk|lucia|"
                     r"verifyIdToken|requireUser|ensureAuth|passport\.authenticate|req\.user|ctx\.user|"
                     r"authorization|x-api-key|CRON_SECRET|validateRequest|"
                     # Python: Flask-Login, FastAPI dependencies, Django/DRF, JWT helpers
                     r"login_required|is_authenticated|get_current_user|current_active_user|Depends\(\s*\w*(?:auth|user|token)\w*|request\.user|permission_classes|HTTPBearer|"
                     r"OAuth2PasswordBearer|Security\(|jwt\.decode|verify_token|token_required|auth_required", re.I)
AI_RE = re.compile(r"from\s+['\"](openai|@anthropic-ai/sdk|@google/generative-ai|@google/genai|ai|@ai-sdk/[\w-]+|groq-sdk|replicate)['\"]"
                   r"|require\(['\"](openai|@anthropic-ai/sdk)['\"]\)|api\.openai\.com|api\.anthropic\.com|generativelanguage\.googleapis"
                   r"|^\s*(?:from|import)\s+(?:openai|anthropic|google\.generativeai|google\.genai|groq|replicate|litellm|mistralai|cohere)\b"
                   r"|^\s*from\s+google\s+import\s+genai\b", re.I | re.M)
RATELIMIT_RE = re.compile(r"ratelimit|rateLimit|rate_limit|@upstash/ratelimit|limiter|throttle|slowDown", re.I)
METHODS_RE = re.compile(r"export\s+(?:async\s+)?(?:function|const)\s+(GET|POST|PUT|PATCH|DELETE)\b")
EXPRESS_RE = re.compile(r"\b(?:app|router|server|api)\.(get|post|put|patch|delete)\(\s*['\"`]([^'\"`]+)['\"`]\s*,([^\n]*)", re.I)
PUBLIC_PATH_RE = re.compile(r"health|status|ping|public|og|sitemap|robots|webhook|auth/|login|signup|register|callback", re.I)


def _route_path_next(repo, path):
    r = rel(repo, path).replace(os.sep, "/")
    m = re.search(r"(?:^|/)app/(.*)/route\.\w+$", r)
    if m:
        return "/" + re.sub(r"\([^/]+\)/", "", m.group(1))
    m = re.search(r"(?:^|/)pages/(api/.*)\.\w+$", r)
    if m:
        return "/" + re.sub(r"/index$", "", m.group(1))
    m = re.search(r"supabase/functions/([^/]+)/index\.\w+$", r)
    if m:
        return f"edge-function:{m.group(1)}"
    return None


# Python routes ---------------------------------------------------------------
# Flask:   @app.route("/x", methods=["POST"])      FastAPI / Flask 2: @app.get("/x"), @router.post("/x")
PY_ROUTE_RE = re.compile(r"^[ \t]*@(\w+)\.route\(\s*[rbuf]*['\"]([^'\"]*)['\"]([^\n]*)", re.M)
PY_VERB_RE = re.compile(r"^[ \t]*@(\w+)\.(get|post|put|patch|delete|api_route)\(\s*[rbuf]*['\"](/[^'\"]*)['\"]", re.M)
PY_PREFIX_RE = re.compile(r"^(\w+)\s*=\s*(?:\w+\.)?(?:APIRouter|Blueprint)\(([^\n]*)", re.M)
DJANGO_PATH_RE = re.compile(r"\b(?:re_)?path\(\s*[rbuf]*['\"]([^'\"]*)['\"]\s*,\s*([^,)\n]+(?:\([^)\n]*\))?)")
PY_AI_CALL_RE = re.compile(r"openai|anthropic|genai|groq|replicate|litellm|mistral|cohere|completions|"
                           r"messages\.create|generate_content|\bclient\.|\bllm\b", re.I)
PY_DEF_RE = re.compile(r"^([ \t]*)(?:async\s+)?(?:def|class)\s+\w+", re.M)


def _py_block(text, start):
    """Source of the decorated def/class that follows `start` (decorators included), up to where its body ends."""
    m = PY_DEF_RE.search(text, start)
    if not m:
        return text[start:start + 2000]
    indent, end = len(m.group(1).expandtabs()), len(text)
    pos = text.find("\n", m.end())
    while 0 <= pos < len(text):
        nxt = text.find("\n", pos + 1)
        line = text[pos + 1: nxt if nxt != -1 else len(text)]
        if line.strip() and not line.lstrip().startswith("#") and len(line) - len(line.lstrip()) <= indent \
                and not line.lstrip().startswith(")"):
            end = pos
            break
        pos = nxt
    return text[start:end]


def _py_def_index(repo):
    """{name: (file, line, block)} for every top-level-ish def/class in the repo's Python files (for Django views)."""
    idx = {}
    for path in walk(repo, exts={".py"}):
        text = read(path)
        for m in re.finditer(r"^[ \t]*(?:async\s+)?(?:def|class)\s+(\w+)", text, re.M):
            # include decorators directly above the def/class
            s = m.start()
            while True:
                prev = text.rfind("\n", 0, max(s - 1, 0))
                pline = text[prev + 1:s - 1] if s > 0 else ""
                if s > 0 and pline.lstrip().startswith("@"):
                    s = prev + 1
                else:
                    break
            idx.setdefault(m.group(1), (rel(repo, path), line_of(text, m.start()), _py_block(text, s)))
    return idx


def _py_methods(block, default):
    found = {v.upper() for v in re.findall(r"methods\s*=\s*\[([^\]]*)\]", block) for v in re.findall(r"\w+", v)}
    found |= {v.upper() for v in re.findall(r"def\s+(get|post|put|patch|delete)\s*\(", block)}
    found |= {v.upper() for v in re.findall(r"request\.method\s*==\s*['\"](\w+)['\"]", block)}
    found |= {v.upper() for v in re.findall(r"@require_(GET|POST)\b", block)}
    found |= {v.upper() for v in re.findall(r"def\s+do_(GET|POST|PUT|PATCH|DELETE)\b", block)}
    return sorted(found) or default


def _python_routes(repo, path, text, vercel_root):
    """Routes declared in one Python file. Each route's `inline` is the handler's own source, so the auth check is
    per handler (one protected route does not cover its neighbours)."""
    r_file, routes = rel(repo, path), []
    prefixes = {}
    for m in PY_PREFIX_RE.finditer(text):
        p = re.search(r"(?:url_)?prefix\s*=\s*['\"]([^'\"]*)['\"]", m.group(2))
        if p:
            prefixes[m.group(1)] = p.group(1).rstrip("/")

    # Vercel Python function: api/<name>.py next to vercel.json (files starting with _ are not routes)
    rp = r_file.replace(os.sep, "/")
    vm = re.match(r"(?:(.*)/)?api/((?:[^/]+/)*[^_/][^/]*)\.py$", rp)
    if vm and (vercel_root(vm.group(1) or "") or re.search(r"^class\s+handler\b", text, re.M)):
        route = "/api/" + re.sub(r"(^|/)index$", "", vm.group(2))
        routes.append({"route": route.rstrip("/") or "/api", "methods": _py_methods(text, ["handler"]),
                       "file": r_file, "line": 1, "text": text, "inline": text, "py": True})

    for m in PY_ROUTE_RE.finditer(text):
        block = _py_block(text, m.start())
        mm = re.search(r"methods\s*=\s*[\[(]([^\])]*)[\])]", m.group(3))
        methods = sorted({v.upper() for v in re.findall(r"\w+", mm.group(1))}) if mm else ["GET"]
        routes.append({"route": prefixes.get(m.group(1), "") + m.group(2), "methods": methods, "file": r_file,
                       "line": line_of(text, m.start()), "text": text, "inline": block, "py": True})
    for m in PY_VERB_RE.finditer(text):
        block = _py_block(text, m.start())
        verb = m.group(2).upper()
        methods = _py_methods(m.group(0) + block[:300], ["ANY"]) if verb == "API_ROUTE" else [verb]
        routes.append({"route": prefixes.get(m.group(1), "") + m.group(3), "methods": methods, "file": r_file,
                       "line": line_of(text, m.start()), "text": text, "inline": block, "py": True})
    return routes


def _django_routes(repo, path, text, def_index):
    routes = []
    for m in DJANGO_PATH_RE.finditer(text):
        view = m.group(2).strip()
        if view.startswith("include("):
            continue
        name = re.sub(r"\.as_view\(.*$", "", view)
        name = re.sub(r"^.*\(", "", name).split(".")[-1].strip()  # login_required(views.x) -> x
        file, line, block = def_index.get(name, (rel(repo, path), line_of(text, m.start()), ""))
        route = "/" + m.group(1).lstrip("^").rstrip("$")
        routes.append({"route": route, "methods": _py_methods(block, ["handler"]), "file": file, "line": line,
                       "text": block or text, "inline": view + "\n" + block, "py": True})
    return routes


def _python_global_auth(repo):
    """Django/DRF project-wide auth: DEFAULT_PERMISSION_CLASSES with IsAuthenticated, or LoginRequiredMiddleware."""
    for path in walk(repo, exts={".py"}):
        if re.search(r"settings", os.path.basename(path)) or "/settings/" in path.replace(os.sep, "/"):
            t = read(path)
            if re.search(r"DEFAULT_PERMISSION_CLASSES[^\]]*IsAuthenticated", t, re.S) or "LoginRequiredMiddleware" in t:
                return True
    return False


def check_routes(repo, out, log):
    routes = []
    middleware = ""
    for mw in ("middleware.ts", "middleware.js", "src/middleware.ts", "src/middleware.js"):
        if os.path.exists(os.path.join(repo, mw)):
            middleware = read(os.path.join(repo, mw))
    mw_protects_api = bool(middleware and AUTH_RE.search(middleware) and re.search(r"/api", middleware))
    py_global_auth = _python_global_auth(repo)
    py_defs = None
    vercel_root = lambda d: os.path.exists(os.path.join(repo, d, "vercel.json"))  # noqa: E731

    for path in walk(repo, exts=CODE_EXT):
        text = read(path)
        if path.endswith(".py"):
            routes += _python_routes(repo, path, text, vercel_root)
            if os.path.basename(path) == "urls.py" and DJANGO_PATH_RE.search(text):
                py_defs = py_defs if py_defs is not None else _py_def_index(repo)
                routes += [dict(r, global_auth=py_global_auth) for r in _django_routes(repo, path, text, py_defs)]
            continue  # Express/Next patterns below are JS-only (and would misread requests.get(...) etc.)
        rp = _route_path_next(repo, path)
        if rp:
            methods = METHODS_RE.findall(text) or (["handler"] if "pages/api" in rel(repo, path) or rp.startswith("edge") else [])
            routes.append({"route": rp, "methods": methods, "file": rel(repo, path), "line": 1, "text": text})
        for m in EXPRESS_RE.finditer(text):
            routes.append({"route": m.group(2), "methods": [m.group(1).upper()], "file": rel(repo, path),
                           "line": line_of(text, m.start()), "text": text, "inline": m.group(3)})

    for r in routes:
        text, method_set = r["text"], set(r["methods"])
        has_auth = bool(AUTH_RE.search(r.get("inline") or text))
        mutating = bool(method_set & {"POST", "PUT", "PATCH", "DELETE", "handler", "ANY"})
        is_admin = "admin" in r["route"].lower()
        looks_public = bool(PUBLIC_PATH_RE.search(r["route"]))
        label = f"{'/'.join(sorted(method_set)) or 'ANY'} {r['route']}"

        if not has_auth and not looks_public:
            if mw_protects_api and r["route"].startswith("/api"):
                out.add("Info", "Access control", f"{label} relies on middleware for auth", r["file"], r["line"], "",
                        "Confirm the middleware matcher covers this route and checks the user, not just a cookie.",
                        confidence="needs review")
            elif r.get("global_auth"):
                out.add("Info", "Access control", f"{label} relies on project-wide auth settings", r["file"], r["line"], "",
                        "Django settings require login by default (IsAuthenticated / LoginRequiredMiddleware). Confirm "
                        "this view doesn't opt out (AllowAny, @login_not_required) unless it is meant to be public.",
                        confidence="needs review")
            else:
                sev = "Critical" if is_admin else ("High" if mutating else "Medium")
                out.add(sev, "Access control", f"{label} has no visible auth check", r["file"], r["line"], "",
                        "Verify the user at the top of the handler (e.g. supabase.auth.getUser() / getServerSession) "
                        "and check they own the resource. If it is meant to be public, document why.",
                        confidence="needs review")
        # Python files often hold many routes: only flag handlers that use the AI client themselves
        ai_here = r.get("py") is None or PY_AI_CALL_RE.search(r.get("inline") or "")
        if AI_RE.search(text) and ai_here and not RATELIMIT_RE.search(text) and not RATELIMIT_RE.search(middleware):
            out.add("High", "Abuse", f"{label} calls an AI API with no rate limit", r["file"], r["line"], "",
                    "Add per-user rate limiting (e.g. @upstash/ratelimit) and require login, or anyone can run up your AI bill.")
        if re.search(r"stripe", text, re.I) and re.search(r"webhook", r["route"] + r["file"], re.I) \
                and not re.search(r"constructEvent|construct_event", text):
            out.add("High", "Payments", f"{label}: Stripe webhook signature not verified", r["file"], r["line"], "",
                    "Use stripe.webhooks.constructEvent(rawBody, sig, STRIPE_WEBHOOK_SECRET); otherwise anyone can fake "
                    "'payment succeeded' events.")
        pm = re.search(r"(unit_amount|amount|price)\s*:\s*(req\.body|body|request\.body|data|params|input)\.", text)
        if re.search(r"stripe", text, re.I) and pm:
            out.add("High", "Payments", f"{label}: price may come from the client", r["file"], line_of(text, pm.start()),
                    pm.group(0)[:80], "Look the price up on the server (from a Stripe Price ID or your DB), never from the request.",
                    confidence="needs review")
    log.append(f"routes: {len(routes)} API routes mapped" + (" (auth middleware detected)" if mw_protects_api else ""))
    return [{"route": r["route"], "methods": r["methods"], "file": r["file"], "line": r["line"]} for r in routes]


# ---------------------------------------------------------------- live site

def check_live(url, out, log):
    res = va.scan_site(url, max_scripts=120, max_pages=15)
    for f in res.items:
        cat = "Secrets" if f["rule"] in {r[0] for r in va.SECRET_RULES} | {"supabase-service-role"} else "Live site"
        out.add(f["severity"], cat, f["title"], f["where"], 0, f["evidence"], f["fix"], "live scan")
    log.append(f"live site: {len(res.items)} findings")


# ---------------------------------------------------------------- Claude review

MODEL = os.environ.get("CLEARWARD_MODEL", "claude-sonnet-5-5")

REVIEW_PROMPT = """You are a senior application security engineer reviewing automated findings for a client's web app
(typically built with AI coding tools: Next.js/React/Vite + Supabase/Firebase).

For EACH finding, decide using the code excerpt:
- verdict: "confirmed", "likely", or "false_positive"
- severity: Critical/High/Medium/Low/Info (adjust if the context changes the impact)
- explanation: 1-2 plain-English sentences a non-technical founder understands: what could happen.
- fix: concrete steps for THIS codebase (short, specific; code allowed).

Rules: be conservative about false_positive (only when the excerpt clearly shows it's safe, e.g. auth enforced elsewhere,
public-by-design Firebase/Supabase anon keys, test fixtures). Never invent findings. Secrets are masked; never ask for them.

Then write "summary": 3-4 sentences for the founder: overall risk, the top 3 things to fix first.

Return ONLY JSON: {"summary": "...", "findings": [{"id": "F001", "verdict": "...", "severity": "...", "explanation": "...", "fix": "..."}]}

App: {name}
Stack hints: {stack}
Mapped API routes: {routes}

Findings with excerpts:
{findings}
"""


def claude_review(name, repo, findings, routes, log):
    key = os.environ.get("ANTHROPIC_API_KEY")
    if not key:
        log.append("ai review: ANTHROPIC_API_KEY not set, skipped")
        return None
    stack = []
    pkg = os.path.join(repo, "package.json")
    if os.path.exists(pkg):
        try:
            deps = json.load(open(pkg)).get("dependencies", {})
            stack = [d for d in deps if d in ("next", "react", "vite", "@supabase/supabase-js", "firebase", "stripe",
                                               "openai", "@anthropic-ai/sdk", "express", "@clerk/nextjs", "next-auth")]
        except Exception:
            pass
    blocks, budget = [], 120_000
    for f in findings:
        ex = ""
        fp = os.path.join(repo, f["file"]) if f["file"] and not f["file"].startswith("http") else ""
        if fp and os.path.isfile(fp) and f["category"] not in ("Dependencies",):
            ex = snippet(fp, max(1, f["line"] or 1), 10 if f["line"] else 25)
        b = json.dumps({k: f[k] for k in ("id", "severity", "category", "title", "file", "line", "evidence", "source")})
        b += ("\n```\n" + ex[:3000] + "\n```" if ex else "")
        if budget - len(b) < 0:
            break
        budget -= len(b)
        blocks.append(b)
    prompt = (REVIEW_PROMPT.replace("{name}", name).replace("{stack}", ", ".join(stack) or "unknown")
              .replace("{routes}", json.dumps(routes)[:4000]).replace("{findings}", "\n\n".join(blocks)))
    body = json.dumps({"model": MODEL, "max_tokens": 16000,
                       "messages": [{"role": "user", "content": prompt}]}).encode()
    req = urllib.request.Request(os.environ.get("ANTHROPIC_BASE_URL", "https://api.anthropic.com").rstrip("/") + "/v1/messages", data=body, headers={
        "x-api-key": key, "anthropic-version": "2023-06-01", "content-type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=600) as r:
            resp = json.loads(r.read())
        text = "".join(c.get("text", "") for c in resp.get("content", []) if c.get("type") == "text")
        m = re.search(r"\{.*\}", text, re.S)
        review = json.loads(m.group(0))
        log.append(f"ai review: {len(review.get('findings', []))} findings reviewed by {MODEL}")
        return review
    except Exception as e:
        log.append(f"ai review: failed ({e}); report uses automated results only")
        return None


def apply_review(findings, review):
    if not review:
        return findings, None
    by_id = {r.get("id"): r for r in review.get("findings", [])}
    kept = []
    for f in findings:
        r = by_id.get(f["id"])
        if r:
            f["verdict"] = r.get("verdict", "likely")
            if r.get("severity") in SEV_ORDER:
                f["severity"] = r["severity"]
            f["explanation"] = r.get("explanation", "")
            if r.get("fix"):
                f["fix"] = r["fix"]
        kept.append(f)
    return kept, review.get("summary")


# ---------------------------------------------------------------- report

def coverage_gaps(missing, offline):
    gaps = [f"{n} not installed, so {lost} skipped" for n, lost, _ in missing]
    if offline:
        gaps.append("--offline run, so Semgrep registry rule packs"
                    + ("" if any(n == "osv-scanner" for n, _, _ in missing) else " and the osv-scanner dependency scan")
                    + " skipped")
    return gaps


def render_report(name, repo, url, findings, summary, log, routes, gaps=()):
    real = [f for f in findings if f.get("verdict") not in ("false_positive", "duplicate")]
    fps = [f for f in findings if f.get("verdict") == "false_positive"]
    dups = [f for f in findings if f.get("verdict") == "duplicate"]
    counts = {s: sum(1 for f in real if f["severity"] == s) for s in SEV_ORDER}
    today = dt.date.today().isoformat()
    L = [f"# Security Audit — {name}", "",
         f"Prepared by Clearward · {today} · Scope: repository" + (f" + live site ({url})" if url else ""), ""]
    L += ["## Summary", ""]
    if summary:
        L += [summary, ""]
    else:
        top = [f for f in real if f["severity"] in ("Critical", "High")][:3]
        L += [f"{name} has {counts['Critical']} Critical, {counts['High']} High and {counts['Medium']} Medium issues."
              + (" Fix first: " + "; ".join(f["title"] for f in top) + "." if top else ""), ""]
    L += ["| Critical | High | Medium | Low | Info |", "|---|---|---|---|---|",
          f"| {counts['Critical']} | {counts['High']} | {counts['Medium']} | {counts['Low']} | {counts['Info']} |", ""]
    L += ["## Findings", "", "| # | Severity | Area | Issue | Where |", "|---|---|---|---|---|"]
    for f in real:
        where = f"{f['file']}" + (f":{f['line']}" if f["line"] else "")
        flag = " *(needs review)*" if f.get("confidence") == "needs review" and "verdict" not in f else ""
        L.append(f"| {f['id']} | {f['severity']} | {f['category']} | {f['title'].replace('|', '/')}{flag} | `{where}` |")
    L += ["", "## Details", ""]
    for f in real:
        if f["severity"] == "Info" and not f.get("explanation"):
            continue
        L += [f"### {f['id']}. {f['title']}", "",
              f"- **Severity:** {f['severity']} · **Area:** {f['category']} · **Found by:** {f['source']}"
              + (f" · **Review:** {f['verdict']}" if f.get("verdict") else ""),
              f"- **Where:** `{f['file']}" + (f":{f['line']}" if f["line"] else "") + "`"]
        if f.get("evidence"):
            L.append(f"- **Evidence:** `{f['evidence']}`")
        if f.get("explanation"):
            L.append(f"- **What could happen:** {f['explanation']}")
        tags = [t for t in (f.get("owasp"), f.get("cwe")) if t]
        if tags:
            L.append(f"- **Tags:** {' · '.join(tags)}")
        if f.get("fix_within"):
            L.append(f"- **Fix within:** {f['fix_within']}")
        if f.get("verdict") == "needs_review" and f.get("reviewer_note"):
            L.append(f"- **Reviewer note:** {f['reviewer_note']}")
        notes = [n for n in (f.get("agent_notes") or []) if n.get("note")]
        if f.get("triage") == "keep" and f.get("triage_reason"):
            notes.append({"by": f.get("triage_by", "agent"), "note": f["triage_reason"]})
        notes = notes[:3]
        if notes and f.get("verdict") in ("confirmed", "likely"):  # specialists' context on approved findings
            L.append("- **Specialist notes:** " + " · ".join(
                f"{n.get('by', 'agent')}: {mask_text(str(n['note']))[:400]}" for n in notes))
        L += [f"- **Fix:** {f['fix']}", "- **Status:** Open", ""]
    if routes:
        L += ["## API routes reviewed", "", "| Route | Methods | File |", "|---|---|---|"]
        L += [f"| `{r['route']}` | {', '.join(r['methods']) or '-'} | `{r['file']}` |" for r in routes[:80]]
        L.append("")
    if fps:
        L += ["## Checked and dismissed", "", "Automated flags reviewed and found safe:", ""]
        L += [f"- {f['title']} (`{f['file']}`)" + (" (dismissed by Triage as low-level noise)"
              if f.get("reviewed_by") == "triage" else "") for f in fps] + [""]
    if dups:
        L += ["## Merged duplicates", ""]
        L += [f"- {f['title']} (`{f['file']}`): {f.get('reviewer_note', '')}" for f in dups] + [""]
    L += ["## Method", "", "Automated checks: " + "; ".join(log) + ".", "",
          "**Coverage gaps:** " + ("; ".join(gaps) + "." if gaps else "none, all engines ran."), "",
          "Secrets are masked in this report. No found key was used or tested.", "",
          "## Next steps", "", "Fix Critical items first, then High. Clearward can quote a fixed price to fix and re-test "
          "every Critical and High issue (Audit + Fix).", ""]
    return "\n".join(L)


# ---------------------------------------------------------------- main

def main():
    ap = argparse.ArgumentParser(description="Clearward Full Audit agent")
    ap.add_argument("repo", nargs="?", help="path to the client's repository (read-only)")
    ap.add_argument("--check", action="store_true", help="only verify gitleaks, semgrep and osv-scanner are installed and print their versions")
    ap.add_argument("--name", help="client/app name for the report (default: folder name)")
    ap.add_argument("--url", help="also run the passive live-site scan on this URL")
    ap.add_argument("--ai", action="store_true", help="Claude review: triage + explanations (needs ANTHROPIC_API_KEY and client consent)")
    ap.add_argument("--out", default="reports", help="output folder (default: reports/)")
    ap.add_argument("--offline", action="store_true", help="skip online rule packs (Semgrep registry); bundled rules still run")
    ap.add_argument("--scope", help="harness mode: client contract (audit-scope.yaml); enables state, Reviewer gate, budget cap")
    ap.add_argument("--audit-id", help="harness mode: audit id (default <client>-<date>); reuse it to resume")
    ap.add_argument("--audits-dir", default="audits", help="harness mode: where audits/<id>/ state lives (default audits/)")
    ap.add_argument("--fix", metavar="FINDING_ID", help="Audit + Fix: fix one approved finding of --audit-id in a sandboxed copy")
    ap.add_argument("--approved-by", help="Audit + Fix: name of the person who approved this fix")
    ap.add_argument("--build-sandbox", action="store_true", help="build the Docker sandbox image used by --fix")
    a = ap.parse_args()
    if a.check:
        sys.exit(check_engines())
    if a.build_sandbox:
        from harness.sandbox import Sandbox
        code = Sandbox.build_image()
        print("Sandbox image ready." if code == 0 else f"Sandbox build failed (exit {code}).")
        sys.exit(0 if code == 0 else 1)
    if a.fix:
        if not a.scope:
            ap.error("--fix needs --scope (the contract must allow fixes) and --audit-id")
        from harness import fixer
        sys.exit(fixer.run_fix(sys.modules[__name__], a))
    if not a.repo:
        ap.error("the repo argument is required (or use --check)")
    if a.scope:
        from harness import runner
        sys.exit(runner.run(sys.modules[__name__], a))

    global OFFLINE
    OFFLINE = a.offline
    repo = os.path.abspath(a.repo)
    if not os.path.isdir(repo):
        sys.exit(f"Not a folder: {repo}")
    name = a.name or os.path.basename(repo)
    out, log = Findings(), []
    missing = missing_engines()
    gaps = coverage_gaps(missing, OFFLINE)
    warn_missing(missing, "start of run")

    steps = [("secrets", lambda: engine_secrets(repo, out, log)),
             ("code patterns", lambda: engine_semgrep(repo, out, log)),
             ("dependencies", lambda: engine_deps(repo, out, log)),
             ("supabase", lambda: check_supabase(repo, out, log)),
             ("firebase", lambda: check_firebase(repo, out, log))]
    for label, fn in steps:
        print(f"→ {label}", file=sys.stderr)
        try:
            fn()
        except Exception as e:
            log.append(f"{label}: error {e!r}")
    print("→ api routes", file=sys.stderr)
    routes = check_routes(repo, out, log)
    gaps += RUN_GAPS
    if not routes and next(walk(repo, exts=CODE_EXT), None):
        gaps.append("no API routes recognised (the mapper knows Next.js, Express-style, Supabase edge functions, "
                    "Vercel Python, Flask, FastAPI and Django), so route auth / rate-limit checks did not run: "
                    "review the API by hand")
    if a.url:
        print("→ live site", file=sys.stderr)
        try:
            check_live(a.url, out, log)
        except Exception as e:
            log.append(f"live site: error {e!r}")

    findings = out.sorted()
    for i, f in enumerate(findings, 1):
        f["id"] = f"F{i:03d}"
    summary = None
    if a.ai:
        print(f"→ Claude review ({MODEL})", file=sys.stderr)
        findings, summary = apply_review(findings, claude_review(name, repo, findings, routes, log))
        findings.sort(key=lambda f: (f.get("verdict") == "false_positive", SEV_ORDER[f["severity"]]))

    dest = os.path.join(a.out, re.sub(r"[^\w.-]+", "-", name.lower()))
    os.makedirs(dest, exist_ok=True)
    with open(os.path.join(dest, "findings.json"), "w") as fh:
        json.dump({"name": name, "date": dt.date.today().isoformat(), "log": log, "coverage_gaps": gaps,
                   "routes": routes, "summary": summary, "findings": findings}, fh, indent=2)
    with open(os.path.join(dest, "report.md"), "w") as fh:
        fh.write(render_report(name, repo, a.url, findings, summary, log, routes, gaps))

    real = [f for f in findings if f.get("verdict") != "false_positive"]
    c = {s: sum(1 for f in real if f["severity"] == s) for s in SEV_ORDER}
    print("\n" + "\n".join("  " + l for l in log))
    print(f"\n{name}: Critical {c['Critical']} · High {c['High']} · Medium {c['Medium']} · Low {c['Low']} · Info {c['Info']}")
    print(f"Report: {os.path.join(dest, 'report.md')}")
    sys.stdout.flush()
    warn_missing(missing, "end of run")
    sys.exit(1 if c["Critical"] or c["High"] else 0)


if __name__ == "__main__":
    main()
