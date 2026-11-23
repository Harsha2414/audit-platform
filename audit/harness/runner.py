"""The fixed graph for one Full Audit (architecture step 1).

Every step runs on every audit, in this order, and is recorded in state.json so a stopped or crashed
audit resumes from the next unfinished step:

  secrets → code_patterns → dependencies → supabase → firebase → routes → live → number
  → agent:database → agent:access_control → agent:payments_ai → agent:triage → triage_rules
  → evidence_gate → review → contract_check → write_summary (Report Writer) → report

Exit codes: 0 complete, no Critical/High · 1 complete with Critical/High · 2 incomplete
            3 stopped (budget cap) · 4 bad contract/config
"""
import datetime as dt
import hashlib
import os
import re
import subprocess
import sys

from . import config, contract_check, report_writer, reviewer, specialists, triage
from .budget import AgentLimitExceeded, Budget, BudgetExceeded
from .llm import LLMError
from .state import AuditState
from .toolbox import ToolBox

ENGINE_STEPS = ["secrets", "code_patterns", "dependencies", "supabase", "firebase"]
GRAPH = (ENGINE_STEPS + ["routes", "live", "number"] + [f"agent:{n}" for n in specialists.SPECIALISTS]
         + ["agent:triage", "triage_rules", "evidence_gate", "review", "contract_check", "write_summary", "report"])


def _slug(s):
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-") or "audit"


def _sha(path):
    try:
        with open(path, "rb") as fh:
            return hashlib.sha256(fh.read()).hexdigest()[:12]
    except OSError:
        return "missing"


def _restore_findings(A, items):
    out = A.Findings()
    out.items = list(items)
    for f in out.items:
        out._keys.add((f["category"], f["title"], f["file"], f["line"]))
        if f["category"] == "Secrets" and f.get("evidence"):
            out._keys.add(("secret", f["file"], f["evidence"]))
    return out


def versions(A, agents_cfg):
    v = {"python": sys.version.split()[0],
         "engine_sha": _sha(os.path.join(A.HERE, "_vibeaudit.py")),
         "rules_sha": _sha(A.LOCAL_RULES),
         "reviewer_prompt_sha": _sha(os.path.join(A.HERE, "agents", "reviewer.md")),
         "specialist_prompts_sha": {n: _sha(os.path.join(A.HERE, "agents", f"{n}.md"))
                                    for n in specialists.SPECIALISTS},
         "specialist_rules_sha": _sha(os.path.join(A.HERE, "agents", "_specialist_rules.md")),
         "models": {n: c["model"] for n, c in agents_cfg["agents"].items()}}
    for name, vcmd, _lost, _install in A.ENGINES:
        if A.have(name):
            ok, detail = A.engine_status(vcmd)
            v[name] = detail if ok else f"BROKEN ({detail})"
        else:
            v[name] = "missing"
    try:
        v["tool_commit"] = subprocess.run(["git", "-C", A.HERE, "rev-parse", "--short", "HEAD"],
                                          capture_output=True, text=True, timeout=10).stdout.strip() or "unknown"
    except Exception:
        v["tool_commit"] = "unknown"
    return v


def run(A, args):
    """A is the audit module (scanners, report renderer). args: repo, scope, audit_id, audits_dir, out, offline."""
    try:
        contract = config.load_contract(args.scope)
        agents_cfg = config.load_agents(os.path.join(A.HERE, "agents.yaml"))
    except config.ConfigError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 4
    repo = os.path.abspath(args.repo)
    if not os.path.isdir(repo):
        print(f"ERROR: not a folder: {repo}", file=sys.stderr)
        return 4

    audit_id = args.audit_id or f"{_slug(contract['client'])}-{dt.date.today().isoformat()}"
    st = AuditState(args.audits_dir, audit_id)
    print(f"Audit {audit_id} ({'resuming' if st.resumed else 'new'}) · state: {st.dir}", file=sys.stderr)
    if st.data.get("status") == "complete" and st.done("report"):
        print("Already complete. Use a new --audit-id to run again.", file=sys.stderr)
        return 0
    st.data.update({"client": contract["client"], "app_name": contract["app_name"], "repo": repo,
                    "budget_usd": contract["budget_usd"]})
    if st.data.get("status") in ("stopped", "incomplete"):
        st.decision(f"resumed after status '{st.data['status']}'")
    st.set_status("running")

    A.OFFLINE = bool(args.offline)
    budget = Budget(st, contract["budget_usd"], agents_cfg.get("prices_per_mtok"),
                    warn=lambda m: print(m, file=sys.stderr),
                    agent_limits={n: c.get("max_tokens_budget") for n, c in agents_cfg["agents"].items()})
    out = _restore_findings(A, st.load_findings())
    log = st.data["log"]
    missing = A.missing_engines()
    A.warn_missing(missing, "start of run")

    def save():
        st.save_findings(out.items)
        st.save()

    engine_fns = {"secrets": A.engine_secrets, "code_patterns": A.engine_semgrep, "dependencies": A.engine_deps,
                  "supabase": A.check_supabase, "firebase": A.check_firebase}
    findings = None
    reviewed = st.data.get("reviewed", False)
    try:
        for step in GRAPH:
            if st.done(step):
                continue
            print(f"→ {step}", file=sys.stderr)
            st.trace("step_start", step=step)
            if step in engine_fns:
                A.RUN_GAPS.clear()
                try:
                    engine_fns[step](repo, out, log)
                except Exception as e:  # a crashing check is recorded, never silent
                    log.append(f"{step}: error {e!r}")
                    st.data["gaps"].append(f"{step} crashed ({type(e).__name__}); not checked")
                st.data["gaps"].extend(g for g in A.RUN_GAPS if g not in st.data["gaps"])
                save()
            elif step == "routes":
                st.data["routes"] = A.check_routes(repo, out, log)
                if not st.data["routes"] and next(A.walk(repo, exts=A.CODE_EXT), None):
                    st.data["gaps"].append("no API routes recognised, so route auth / rate-limit checks did not run")
                save()
            elif step == "live":
                if contract["live_url"]:
                    try:
                        A.check_live(contract["live_url"], out, log)
                    except Exception as e:
                        log.append(f"live site: error {e!r}")
                        st.data["gaps"].append("live site scan failed; not checked")
                else:
                    log.append("live site: not in scope")
                save()
            elif step == "number":
                items = out.sorted()
                for i, f in enumerate(items, 1):
                    f["id"] = f"F{i:03d}"
                out.items = items
                save()
            elif step.startswith("agent:"):
                name = step.split(":", 1)[1]
                save()  # the agent reads and writes findings through the tool layer's store
                if not config.ai_allowed(contract):
                    specialists._save(st, name, {"status": "skipped", "area_present": None, "checked": [],
                                                 "not_checked": [], "turns": 0, "tool_calls": 0,
                                                 "summary": "AI not allowed by the contract; a human must cover this area"})
                elif not os.environ.get("ANTHROPIC_API_KEY"):
                    st.blocker(f"{name}: ANTHROPIC_API_KEY not set")
                    specialists._save(st, name, {"status": "skipped", "area_present": None, "checked": [],
                                                 "not_checked": [], "turns": 0, "tool_calls": 0,
                                                 "summary": "ANTHROPIC_API_KEY not set"})
                else:
                    rec = specialists.run(name, A, repo, st, budget, agents_cfg)
                    log.append(f"{specialists.LABELS.get(name, name)} agent: {rec['status']}, "
                               f"{rec['tool_calls']} tool calls")
                out = _restore_findings(A, st.load_findings())
                save()
            elif step == "triage_rules":
                def _ex(f):
                    p = os.path.join(repo, f.get("file") or "")
                    return A.snippet(p, max(1, int(f.get("line") or 1)), 12) if f.get("file") and os.path.isfile(p) else ""
                n = triage.apply(out.items, st, _ex)
                log.append(f"triage: {n['duplicate']} duplicates merged, {n['noise']} low-level noise dismissed, "
                           f"{n['refused']} marks refused by code rules")
                save()
            elif step == "evidence_gate":
                kept, rejected = contract_check.evidence_gate(out.items)
                out.items = kept
                st.data["rejected"].extend(rejected)
                if rejected:
                    st.decision(f"evidence gate rejected {len(rejected)} finding(s) without evidence")
                save()
            elif step == "review":
                if not out.items:
                    reviewed = True
                elif not config.ai_allowed(contract):
                    log.append("review: AI not allowed by the contract; human review required")
                elif not os.environ.get("ANTHROPIC_API_KEY"):
                    st.blocker("review: ANTHROPIC_API_KEY not set")
                else:
                    rcfg = agents_cfg["agents"].get("reviewer", {})
                    ctx = {"repo": repo, "here": A.HERE, "model": rcfg.get("model", "claude-opus-5-5"),
                           "max_tokens": int(rcfg.get("max_tokens", 8000)), "budget": budget, "state": st,
                           "snippet": A.snippet, "max_turns": int(rcfg.get("max_turns", 12))}
                    read_only = [t for t in rcfg.get("tools", []) if t in ("read_excerpt", "find_references")]
                    if read_only:  # the Reviewer reads code but never writes findings or verdicts through tools
                        ctx["toolbox"] = ToolBox(A, repo, st, "reviewer", read_only)
                    try:
                        reviewer.review(out.items, ctx)
                        reviewed = True
                    except AgentLimitExceeded as e:
                        # Keep the verdicts made so far; the rest stay unreviewed, so the audit is incomplete.
                        reviewed = True
                        n = sum(1 for f in out.items if not f.get("verdict"))
                        log.append(f"review: stopped at the Reviewer's token limit, {n} finding(s) not reviewed")
                        st.decision(f"reviewer hit its token limit ({e}); {n} finding(s) left for a human")
                    except LLMError as e:
                        log.append(f"review: failed ({e})")
                    finally:
                        save()
                st.data["reviewed"] = reviewed
                save()
            elif step == "contract_check":
                complete, reasons = contract_check.check(contract, out.items, missing, st, reviewed)
                st.data["complete"] = complete
                st.data["incomplete_reasons"] = reasons
                save()
            elif step == "write_summary":
                wcfg = agents_cfg["agents"].get("report_writer")
                if wcfg and config.ai_allowed(contract) and os.environ.get("ANTHROPIC_API_KEY"):
                    try:
                        report_writer.run(A, repo, out.items, st, budget, wcfg)
                    except AgentLimitExceeded as e:
                        st.data["report_writer"] = {"status": "token_limit", "problems": [str(e)]}
                    rw = st.data.get("report_writer", {})
                    log.append(f"report writer: {rw.get('status')}")
                    if rw.get("status") not in ("used", "skipped"):
                        st.data["gaps"].append("founder summary and fix prompts not written "
                                               f"({rw.get('status')}); the standard report is complete without them")
                save()
            elif step == "report":
                _write_report(A, st, contract, out.items, missing, agents_cfg, args)
            st.mark_done(step)
    except BudgetExceeded as e:
        save()
        st.set_status("stopped", str(e))
        _write_report(A, st, contract, out.items, missing, agents_cfg, args, stopped=str(e))
        print(f"\nSTOPPED: {e}. State saved in {st.dir}; a human decides whether to continue.", file=sys.stderr)
        return 3

    real = [f for f in out.items if f.get("verdict") not in ("false_positive", "duplicate")]
    crit_high = sum(1 for f in real if f["severity"] in ("Critical", "High"))
    if st.data.get("complete"):
        st.set_status("awaiting_approval")
        code = 1 if crit_high else 0
    else:
        st.set_status("incomplete", "; ".join(st.data.get("incomplete_reasons", [])))
        code = 2
    print("\n" + "\n".join("  " + l for l in log))
    print(f"\nStatus: {st.data['status']} · AI spend ${st.data['spend_usd']:.2f} of ${contract['budget_usd']:.2f}")
    for r in st.data.get("incomplete_reasons", []):
        print(f"  - {r}")
    A.warn_missing(missing, "end of run")
    return code


def _write_report(A, st, contract, findings, missing, agents_cfg, args, stopped=None):
    gaps = A.coverage_gaps(missing, A.OFFLINE) + [g for g in st.data["gaps"]]
    text = A.render_report(contract["app_name"], st.data["repo"], contract["live_url"], findings, None,
                           st.data["log"], st.data["routes"], gaps)
    if stopped:
        status = f"**STOPPED, not for delivery:** {stopped}"
    elif st.data.get("complete"):
        status = "**Complete**: all contract checks passed. Awaiting human approval before delivery."
    else:
        status = "**Incomplete, not for delivery:** " + "; ".join(st.data.get("incomplete_reasons", []))
    needs = [f["id"] for f in findings if f.get("verdict") == "needs_review"]
    header = [f"> Audit status: {status}"]
    if needs:
        header.append(f"> Needs human review before delivery: {', '.join(needs)}")
    rw = (st.data.get("report_writer") or {}).get("result")
    if rw:
        header += ["", "## What this means for you", "", rw["executive_summary"], ""]
        if rw["top_actions"]:
            header += ["**Do this first:**", ""] + [f"{i}. {a}" for i, a in enumerate(rw["top_actions"], 1)]
        for fid, prompt in rw["fix_prompts"].items():  # fix prompt at the end of each finding's section
            i = text.find(f"\n### {fid}. ")
            if i == -1:
                continue
            nxt = [k for k in (text.find("\n### ", i + 1), text.find("\n## ", i + 1)) if k != -1]
            j = min(nxt) if nxt else len(text)
            block = "**Fix prompt** (paste into your AI coding tool):\n\n```text\n" + prompt + "\n```\n"
            text = text[:j].rstrip("\n") + "\n\n" + block + text[j:]
    lines = text.split("\n")
    lines[3:3] = header + [""]
    v = versions(A, agents_cfg)
    specs = st.data.get("specialists") or {}
    if specs:
        lines += ["## Specialist coverage", "", "| Area | Status | Summary |", "|---|---|---|"]
        for name, rec in specs.items():
            summ = (rec.get("summary") or "").replace("|", "/").replace("\n", " ")
            lines.append(f"| {specialists.LABELS.get(name, name)} | {rec.get('status')} | {summ} |")
        lines.append("")
    lines += ["## Versions", "", "| Item | Version |", "|---|---|"]
    for k, val in v.items():
        if isinstance(val, dict):
            val = ", ".join(f"{n}: {m}" for n, m in val.items())
        lines.append(f"| {k} | {val} |")
    lines.append("")
    os.makedirs(st.dir, exist_ok=True)
    with open(os.path.join(st.dir, "report.md"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))
    if rw and rw["fix_prompts"]:
        fp = [f"# Fix prompts: {contract['app_name']}", "",
              "Paste one prompt at a time into your AI coding tool, review its change, then re-test.", ""]
        sev = {f["id"]: f["severity"] for f in findings}
        for fid, prompt in rw["fix_prompts"].items():
            fp += [f"## {fid} ({sev.get(fid, '')})", "", "```text", prompt, "```", ""]
        with open(os.path.join(st.dir, "fix-prompts.md"), "w", encoding="utf-8") as fh:
            fh.write("\n".join(fp))
    st.data["versions"] = v
    st.data["report"] = os.path.join(st.dir, "report.md")
    st.save()
    print(f"Report: {st.data['report']}", file=sys.stderr)
