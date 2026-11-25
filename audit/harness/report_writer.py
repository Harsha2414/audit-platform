"""Report Writer agent: founder summary, top actions and a fix prompt per approved finding.

Code rules (the AI cannot override them):
  - input: only findings with verdict confirmed or likely (approved by the Reviewer); nothing else is sent
  - fix prompts for ids outside that set are dropped; a summary or action that names any other id is
    rejected and the report falls back to the standard version
  - every text is masked before it is stored
  - a failure never blocks the audit: the standard report is complete without it; the gap is recorded
"""
import json
import os
import re

from . import llm

APPROVED = ("confirmed", "likely")
ID_RE = re.compile(r"\bF\d{3,}\b")
FIELDS = ("id", "severity", "category", "title", "file", "line", "evidence", "explanation", "fix", "owasp", "cwe")


def approved(findings):
    return [f for f in findings if f.get("verdict") in APPROVED]


def _block(f, excerpt):
    data = {k: f.get(k) for k in FIELDS if f.get(k) not in (None, "")}
    out = "<finding>\n" + json.dumps(data) + "\n"
    if excerpt:
        safe = excerpt.replace("</untrusted_code", "<\\/untrusted_code")  # Python 3.9: no backslash inside f-string braces
        out += f'<untrusted_code file="{f.get("file", "")}">\n{safe}\n</untrusted_code>\n'
    return out + "</finding>"


def validate(raw, ids, mask):
    """Return (result, problems). result is None if the summary can't be used."""
    m = re.search(r"\{.*\}", raw or "", re.S)
    if not m:
        return None, ["no JSON in the reply"]
    try:
        d = json.loads(m.group(0))
    except ValueError:
        return None, ["reply is not valid JSON"]
    problems = []
    summary = str(d.get("executive_summary") or "").strip()
    actions = [str(a).strip() for a in (d.get("top_actions") or []) if str(a).strip()][:5]
    prompts = d.get("fix_prompts") if isinstance(d.get("fix_prompts"), dict) else {}
    stray = set(ID_RE.findall(summary + " " + " ".join(actions))) - set(ids)
    if not summary:
        return None, ["empty executive summary"]
    if stray:
        return None, [f"summary or actions mention findings that are not approved: {sorted(stray)}"]
    kept = {}
    for fid, text in prompts.items():
        if fid not in ids:
            problems.append(f"dropped fix prompt for {fid}: not an approved finding")
            continue
        kept[fid] = mask(str(text).strip())[:4000]
    missing = [i for i in ids if i not in kept]
    if missing:
        problems.append(f"no fix prompt for {', '.join(missing)}")
    return {"executive_summary": mask(summary)[:3000], "top_actions": [mask(a)[:300] for a in actions],
            "fix_prompts": kept}, problems


def run(A, repo, findings, st, budget, cfg):
    """Returns the validated result or None. Never raises except for the audit-wide budget cap."""
    items = approved(findings)
    if not items:
        st.data["report_writer"] = {"status": "skipped", "problems": ["no approved findings"]}
        return None
    with open(os.path.join(A.HERE, "agents", "report_writer.md"), encoding="utf-8") as fh:
        system = fh.read()
    blocks = []
    for f in items:
        path = os.path.join(repo, f.get("file") or "")
        ex = A.snippet(path, max(1, int(f.get("line") or 1)), 6) if f.get("file") and os.path.isfile(path) else ""
        blocks.append(_block({k: A.mask_text(v) if isinstance(v, str) else v for k, v in f.items()}, ex))
    user = "Approved findings for this report:\n\n" + "\n\n".join(blocks)
    try:
        raw = llm.call("report_writer", cfg.get("model", "claude-opus-5-5"), system, user, budget, st,
                       max_tokens=int(cfg.get("max_tokens", 16000)))
    except llm.LLMError as e:
        st.data["report_writer"] = {"status": "api_failed", "problems": [str(e)]}
        return None
    result, problems = validate(raw, [f["id"] for f in items], A.mask_text)
    st.data["report_writer"] = {"status": "used" if result else "rejected", "problems": problems}
    if result:
        st.data["report_writer"]["result"] = result
    st.trace("report_writer", status=st.data["report_writer"]["status"], problems=problems)
    st.save()
    return result
