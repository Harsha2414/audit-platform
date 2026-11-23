"""Code rules applied to the Triage agent's marks (the agent only marks; code decides what a mark does).

  duplicate  -> verdict "duplicate" (not sent to the Reviewer) when duplicate_of names a finding that
                exists and is not itself a duplicate. The kept finding takes the higher severity.
  noise      -> verdict "false_positive" (reviewed_by triage) ONLY for scanner findings proposed as
                Low or Info, with no AI-directed text near them. Anything else stays for the Reviewer,
                which does not see the triage note (independence).
  keep       -> no effect.
Nothing is deleted. Every applied or refused mark is traced.
"""
from . import injection

SCANNERS = {"clearward", "semgrep", "gitleaks", "osv-scanner", "npm-audit", "vibeaudit"}
AUTO_DISMISS = {"Low", "Info"}
SEV = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}


def apply(findings, state, excerpt):
    """excerpt(f) -> masked code around the finding ('' if none). Returns counts."""
    by_id = {f["id"]: f for f in findings}
    n = {"duplicate": 0, "noise": 0, "refused": 0}
    for f in findings:
        mark = f.get("triage")
        if not mark or f.get("verdict"):
            continue
        if mark == "duplicate":
            orig = by_id.get(f.get("duplicate_of"))
            if not orig or orig is f or orig.get("triage") == "duplicate" or orig.get("verdict") == "duplicate":
                state.trace("triage_refused", finding=f["id"], mark=mark, why="duplicate_of missing or itself a duplicate")
                n["refused"] += 1
                continue
            if SEV[f["severity"]] < SEV[orig["severity"]]:
                orig.setdefault("proposed_severity_before_merge", orig["severity"])
                orig["severity"] = f["severity"]
            f["verdict"], f["reviewed_by"] = "duplicate", "triage"
            f["reviewer_note"] = f"Same issue as {orig['id']}: {f.get('triage_reason', '')}"[:400]
            n["duplicate"] += 1
            state.trace("triage_applied", finding=f["id"], mark=mark, duplicate_of=orig["id"])
        elif mark == "noise":
            why = None
            if f.get("source") not in SCANNERS:
                why = "only scanner findings can be dismissed by Triage"
            elif f["severity"] not in AUTO_DISMISS:
                why = f"{f['severity']} findings go to the Reviewer"
            elif injection.flag_excerpt(excerpt(f)):
                why = "AI-directed text near the finding"
            if why:
                state.trace("triage_refused", finding=f["id"], mark=mark, why=why)
                n["refused"] += 1
                continue
            f["verdict"], f["reviewed_by"] = "false_positive", "triage"
            f["reviewer_note"] = ("Triage: " + f.get("triage_reason", ""))[:400]
            n["noise"] += 1
            state.trace("triage_applied", finding=f["id"], mark=mark)
    return n
