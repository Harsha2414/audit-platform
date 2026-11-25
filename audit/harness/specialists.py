"""Run one specialist agent (design §2-3): it investigates its area through clearward-tools and adds
findings with evidence. It never sees other agents' reasoning and never judges findings (the Reviewer does).

Every specialist runs on every audit. Its outcome is recorded in state["specialists"][name]:
  status: finished | no_summary | max_turns | token_limit | api_failed | skipped
  area_present, checked, not_checked, summary, turns, tool_calls
Anything it could not check becomes a coverage gap. contract_check marks the audit incomplete unless
every specialist finished.
"""
import json
import os
import re

from . import llm
from .budget import AgentLimitExceeded
from .toolbox import ToolBox

SPECIALISTS = ["database", "access_control", "payments_ai"]
LABELS = {"database": "Database", "access_control": "Access control", "payments_ai": "Payments + AI",
          "triage": "Triage"}


def _prompt(here, name):
    with open(os.path.join(here, "agents", f"{name}.md"), encoding="utf-8") as fh:
        own = fh.read()
    if name not in SPECIALISTS:  # e.g. triage: self-contained instructions, no add_finding rules
        return own
    with open(os.path.join(here, "agents", "_specialist_rules.md"), encoding="utf-8") as fh:
        return own + "\n\n" + fh.read()


def _stack(A, repo):
    """Dependency names only (no versions, no values): enough context to start, nothing sensitive."""
    deps = set()
    for p in A.walk(repo, names={"package.json"}):
        try:
            with open(p, encoding="utf-8") as fh:
                d = json.load(fh)
        except (OSError, ValueError):
            continue
        for k in ("dependencies", "devDependencies"):
            deps.update((d.get(k) or {}).keys())
    for p in A.walk(repo, names={"requirements.txt"}):
        for ln in A.read(p).splitlines():
            m = re.match(r"^\s*([A-Za-z0-9_.\-]+)", ln)
            if m and not ln.lstrip().startswith("#"):
                deps.add(m.group(1))
    return sorted(deps)[:80]


def _user_message(A, repo, findings, name):
    if name == "triage":
        by_src = {}
        for f in findings:
            by_src[f.get("source", "?")] = by_src.get(f.get("source", "?"), 0) + 1
        return (f"There are {len(findings)} findings (by source: {json.dumps(by_src)}). Use get_findings, read the "
                "code where needed, mark duplicates and obvious scanner noise, then finish with the JSON summary.")
    by_cat = {}
    for f in findings:
        by_cat[f["category"]] = by_cat.get(f["category"], 0) + 1
    files = sum(1 for _ in A.walk(repo, exts=A.CODE_EXT | {".sql", ".rules"}))
    return (f"Audit this app for your area ({LABELS.get(name, name)}).\n"
            f"Code and rules files: {files}\n"
            f"Dependencies: {', '.join(_stack(A, repo)) or 'none found'}\n"
            f"Scanner findings so far by category: {json.dumps(by_cat) if by_cat else 'none'} "
            f"(use get_findings to read them).\n"
            "Investigate with your tools, add findings with exact evidence, then finish with the JSON summary.")


def _summary(text):
    m = re.search(r"\{.*\}", text or "", re.S)
    if not m:
        return None
    try:
        d = json.loads(m.group(0))
    except ValueError:
        return None
    if not isinstance(d, dict) or "summary" not in d:
        return None
    return {"area_present": bool(d.get("area_present", True)),
            "checked": [str(x)[:200] for x in (d.get("checked") or [])][:30],
            "not_checked": [str(x)[:200] for x in (d.get("not_checked") or [])][:30],
            "summary": str(d.get("summary", ""))[:1200]}


def run(name, A, repo, st, budget, agents_cfg):
    """Run one specialist. Returns its record (also stored in state). Raises BudgetExceeded only for the
    audit-wide cap; everything else is recorded and the audit goes on."""
    cfg = agents_cfg["agents"].get(name)
    rec = {"status": "skipped", "area_present": None, "checked": [], "not_checked": [], "summary": "",
           "turns": 0, "tool_calls": 0}
    if not cfg:
        rec["summary"] = f"agent '{name}' is not configured in agents.yaml"
        return _save(st, name, rec)
    box = ToolBox(A, repo, st, name, cfg["tools"])
    system = _prompt(A.HERE, name)
    user = A.mask_text(_user_message(A, repo, st.load_findings(), name))
    try:
        res = llm.run_agent(name, cfg["model"], system, user, box, budget, st,
                            max_turns=int(cfg.get("max_turns", 30)), max_tokens=int(cfg.get("max_tokens", 8000)),
                            finish_check=lambda t: _summary(t) is not None)
    except AgentLimitExceeded as e:
        rec.update(status="token_limit", summary=f"stopped: {e}", turns=getattr(e, "turns", 0),
                   tool_calls=getattr(e, "tool_calls", 0))
        st.decision(f"{name}: stopped at its token limit; its area is only partly checked")
        return _save(st, name, rec)
    except llm.LLMError as e:
        rec.update(status="api_failed", summary=f"API failed: {e}", turns=getattr(e, "turns", 0),
                   tool_calls=getattr(e, "tool_calls", 0))
        return _save(st, name, rec)
    rec.update(turns=res["turns"], tool_calls=res["tool_calls"])
    if res["stopped"]:
        rec.update(status="max_turns", summary=f"stopped: {res['stopped']}")
        return _save(st, name, rec)
    s = _summary(res["text"])
    if not s:
        rec.update(status="no_summary", summary="finished without the required JSON summary",
                   last_reply=A.mask_text(res["text"] or "")[:2000])  # kept so the failure can be diagnosed
        return _save(st, name, rec)
    rec.update(status="finished", **{k: A.mask_text(v) if isinstance(v, str) else
                                     [A.mask_text(x) for x in v] if isinstance(v, list) else v
                                     for k, v in s.items()})
    return _save(st, name, rec)


def _save(st, name, rec):
    st.data.setdefault("specialists", {})[name] = rec
    label = LABELS.get(name, name)
    for item in rec["not_checked"]:
        gap = f"{label}: {item}"
        if gap not in st.data["gaps"]:
            st.data["gaps"].append(gap)
    if rec["status"] != "finished":
        gap = f"{label} specialist did not finish ({rec['status']}): its area may be only partly checked"
        if gap not in st.data["gaps"]:
            st.data["gaps"].append(gap)
    st.trace("specialist_done", agent=name, status=rec["status"], turns=rec["turns"], tool_calls=rec["tool_calls"])
    st.save()
    return rec
