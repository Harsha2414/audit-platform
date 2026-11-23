"""Audit state on disk, so an audit can resume after a crash or a stop.

audits/<id>/state.json     graph step reached, spend, status, decisions, blockers
audits/<id>/findings.jsonl one finding per line (latest version of each)
audits/<id>/trace.jsonl    one event per line: steps, agent calls (masked, no code), decisions
"""
import datetime as dt
import json
import os
import tempfile


def _now():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def _atomic_write(path, text):
    d = os.path.dirname(path)
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".tmp-")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)
    os.replace(tmp, path)


class AuditState:
    def __init__(self, root, audit_id):
        self.dir = os.path.join(root, audit_id)
        os.makedirs(self.dir, exist_ok=True)
        self.state_path = os.path.join(self.dir, "state.json")
        self.findings_path = os.path.join(self.dir, "findings.jsonl")
        self.trace_path = os.path.join(self.dir, "trace.jsonl")
        if os.path.exists(self.state_path):
            with open(self.state_path, encoding="utf-8") as fh:
                self.data = json.load(fh)
            self.resumed = True
        else:
            self.data = {"audit_id": audit_id, "created_at": _now(), "status": "running",
                         "steps_done": [], "spend_usd": 0.0, "tokens": {}, "decisions": [],
                         "blockers": [], "log": [], "gaps": [], "routes": [], "rejected": []}
            self.resumed = False
            self.save()

    # ---- state.json
    def save(self):
        self.data["updated_at"] = _now()
        _atomic_write(self.state_path, json.dumps(self.data, indent=2))

    def done(self, step):
        return step in self.data["steps_done"]

    def mark_done(self, step):
        if step not in self.data["steps_done"]:
            self.data["steps_done"].append(step)
        self.save()
        self.trace("step_done", step=step)

    def set_status(self, status, reason=""):
        self.data["status"] = status
        if reason:
            self.data["status_reason"] = reason
        self.save()
        self.trace("status", status=status, reason=reason)

    def decision(self, text):
        self.data["decisions"].append({"at": _now(), "text": text})
        self.save()

    def blocker(self, text):
        self.data["blockers"].append({"at": _now(), "text": text})
        self.save()

    # ---- findings.jsonl (rewritten whole: small files, keeps one line per finding)
    def save_findings(self, findings):
        _atomic_write(self.findings_path, "".join(json.dumps(f) + "\n" for f in findings))

    def load_findings(self):
        if not os.path.exists(self.findings_path):
            return []
        with open(self.findings_path, encoding="utf-8") as fh:
            return [json.loads(line) for line in fh if line.strip()]

    # ---- trace.jsonl (append only; callers pass masked data only)
    def trace(self, event, **fields):
        with open(self.trace_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"at": _now(), "event": event, **fields}) + "\n")
