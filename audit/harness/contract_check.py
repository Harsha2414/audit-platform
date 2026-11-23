"""Decide in code, not by any AI, whether the audit is complete.

done_when (from the contract):
  required_engines            every listed engine ran (a missing one makes the audit incomplete)
  every_finding_has_evidence  findings without location + rule/source + evidence are rejected (kept in state)
  every_finding_reviewed      every finding has a Reviewer verdict
  every_specialist_finished   every specialist agent finished with a summary (default true)
  within_budget               always required
"""


def has_evidence(f):
    where = bool(f.get("file")) or str(f.get("evidence", "")).startswith("http")
    how = bool(f.get("source") or f.get("rule"))
    what = bool(str(f.get("evidence", "")).strip()) or (bool(f.get("file")) and int(f.get("line") or 0) > 0)
    return where and how and what


def evidence_gate(findings):
    """Split findings into (kept, rejected). Rejected ones keep a reason and never reach the client."""
    kept, rejected = [], []
    for f in findings:
        if has_evidence(f):
            kept.append(f)
        else:
            r = dict(f)
            r["rejected_reason"] = "no evidence (needs location, rule/source and evidence)"
            rejected.append(r)
    return kept, rejected


def check(contract, findings, missing_engines, state, reviewed):
    """Return (complete: bool, reasons: list)."""
    dw = contract["done_when"]
    reasons = []
    missing = {n for n, _lost, _fix in missing_engines}
    for e in dw["required_engines"]:
        if e in missing:
            reasons.append(f"required engine '{e}' did not run")
    if dw["every_finding_has_evidence"]:
        bad = [f["id"] for f in findings if not has_evidence(f)]
        if bad:
            reasons.append(f"{len(bad)} finding(s) without evidence: {', '.join(bad[:10])}")
    if dw["every_finding_reviewed"]:
        if not reviewed:
            reasons.append("findings were not reviewed (AI review not allowed or not run); a human must review every finding")
        else:
            unreviewed = [f["id"] for f in findings if not f.get("verdict")]
            if unreviewed:
                reasons.append(f"{len(unreviewed)} finding(s) without a verdict: {', '.join(unreviewed[:10])}")
    if dw.get("every_specialist_finished", True):
        for name, rec in (state.data.get("specialists") or {}).items():
            if rec.get("status") != "finished":
                reasons.append(f"specialist '{name}' did not finish ({rec.get('status')}): {rec.get('summary', '')[:120]}")
    if state.data.get("spend_usd", 0) >= contract["budget_usd"]:
        reasons.append("AI budget cap reached")
    for b in state.data.get("blockers", []):
        reasons.append("blocker: " + b["text"])
    return (not reasons), reasons
