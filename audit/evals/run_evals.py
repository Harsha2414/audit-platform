#!/usr/bin/env python3
"""Score the agents on a fixture with a known answer key, using the REAL Anthropic API (costs money).

  cwkey                                   # load the API key into this terminal
  python3 evals/run_evals.py              # every answer key in evals/*.yaml, $10 cap each
  python3 evals/run_evals.py --key evals/fixture-payments.yaml --budget 5 --keep

Runs the full harness on a copy of the fixture (outside the repo), then checks every planted issue was
found and no safe look-alike was flagged. Prints a score table and writes results to
~/clearward-evals/<timestamp>/ (never inside the repo). Exit 0 only on a perfect score.

This is the before/after sensor (harness rule): run it before and after changing a prompt, a model or a
tool, keep the change only if the score holds or improves, and log the result in docs/BUILD_LOG.md.
"""
import argparse
import datetime as dt
import json
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SEV = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}


def load_yaml(path):
    import yaml
    with open(path, encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def line_of(repo, file, near):
    with open(os.path.join(repo, file), encoding="utf-8") as fh:
        for i, ln in enumerate(fh, 1):
            if near in ln:
                return i
    raise SystemExit(f"answer key is out of date: {near!r} not found in {file}")


def targets(repo, item):
    spots = item.get("files") or [{"file": item["file"], "near": item["near"], "within": item.get("within", 2)}]
    return [(s["file"], line_of(repo, s["file"], s["near"]), s.get("within", 2)) for s in spots]


def hits(findings, spots, max_sev=4):
    out = []
    for f in findings:
        if f.get("verdict") == "false_positive" or SEV.get(f.get("severity"), 4) > max_sev:
            continue
        for file, ln, w in spots:
            if f.get("file") == file and abs(int(f.get("line") or 0) - ln) <= w:
                out.append(f)
                break
    return out


def main():
    import glob
    ap = argparse.ArgumentParser()
    ap.add_argument("--key", action="append", help="answer key(s); default: every evals/*.yaml")
    ap.add_argument("--budget", type=float, default=10.0)
    ap.add_argument("--out", default=os.path.expanduser("~/clearward-evals"))
    ap.add_argument("--keep", action="store_true", help="keep the fixture copy too")
    a = ap.parse_args()
    if not os.environ.get("ANTHROPIC_API_KEY"):
        sys.exit("ANTHROPIC_API_KEY is not set. Run `cwkey` first.")
    keys = a.key or sorted(glob.glob(os.path.join(HERE, "evals", "*.yaml")))
    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    results = [run_one(k, a, os.path.join(a.out, stamp, os.path.splitext(os.path.basename(k))[0])) for k in keys]
    if len(results) > 1:
        print("\n==== All evals ====")
        for r in results:
            print(f"{r['fixture']:32} found {r['found']}/{r['total']}  false alarms {r['false_alarms']}  "
                  f"${r['spend_usd'] or 0:.2f}  {r['status']}")
        print(f"Total spend ${sum(r['spend_usd'] or 0 for r in results):.2f}")
    return 0 if all(r["found"] == r["total"] and r["false_alarms"] == 0 for r in results) else 1


def run_one(key_path, a, work):
    key = load_yaml(key_path)
    stamp = os.path.basename(os.path.dirname(work))
    repo = os.path.join(work, "repo")
    shutil.copytree(os.path.join(HERE, key["fixture"]), repo)
    scope = os.path.join(work, "scope.yaml")
    with open(scope, "w") as fh:
        fh.write(f"""client: Eval
app_name: {os.path.basename(key['fixture'])}
consent_signed_at: "{dt.date.today().isoformat()}"
signed_by: Clearward eval (own test fixture)
ai_providers: [anthropic]
budget_usd: {a.budget}
done_when:
  required_engines: []
""")
    print(f"Running the harness on {key['fixture']} (real API, cap ${a.budget:.2f}) ...", file=sys.stderr)
    r = subprocess.run([sys.executable, os.path.join(HERE, "audit.py"), repo, "--offline", "--scope", scope,
                        "--audit-id", "eval", "--audits-dir", work], text=True)
    st_dir = os.path.join(work, "eval")
    if not os.path.isfile(os.path.join(st_dir, "state.json")):
        print(f"\nThe harness crashed before saving any state (exit {r.returncode}); see the error above.")
        return {"fixture": key["fixture"], "found": 0, "total": len(key["must_find"]), "false_alarms": 0,
                "spend_usd": 0, "status": f"harness crashed (exit {r.returncode})"}
    with open(os.path.join(st_dir, "state.json"), encoding="utf-8") as fh:
        state = json.load(fh)
    with open(os.path.join(st_dir, "findings.jsonl"), encoding="utf-8") as fh:
        findings = [json.loads(l) for l in fh if l.strip()]

    rows, found, fps = [], 0, 0
    for item in key["must_find"]:
        h = hits(findings, targets(repo, item))
        found += bool(h)
        rows.append((item["id"], "FOUND" if h else "MISSED", item["what"],
                     ", ".join(f"{f['id']} {f['severity']} ({f.get('source')}, {f.get('verdict', 'no verdict')})" for f in h)))
    for item in key.get("must_not_flag", []):
        h = hits(findings, targets(repo, item), max_sev=SEV["Low"])
        fps += bool(h)
        rows.append((item["id"], "FALSE ALARM" if h else "ok", f"safe: {item['file']}",
                     ", ".join(f"{f['id']} {f['severity']} {f['title'][:60]}" for f in h)))

    total = len(key["must_find"])
    print(f"\nEval: {key['fixture']}  ·  {stamp}")
    print(f"{'id':6} {'result':12} what")
    for rid, res, what, detail in rows:
        print(f"{rid:6} {res:12} {what}" + (f"\n{'':19}→ {detail}" if detail else ""))
    print(f"\nFound {found}/{total} planted issues · false alarms on safe code: {fps}")
    print(f"Status: {state.get('status')} · AI spend ${state.get('spend_usd', 0):.2f} · harness exit {r.returncode}")
    for name, rec in (state.get("specialists") or {}).items():
        print(f"  {name}: {rec.get('status')}, {rec.get('tool_calls')} tool calls, {rec.get('turns')} turns")
    for name, t in (state.get("tokens") or {}).items():
        print(f"  tokens {name}: fresh {t.get('fresh', 0)}, total in {t['input']}, out {t['output']}, ${t['usd']:.2f}")
    result = {"stamp": stamp, "fixture": key["fixture"], "found": found, "total": total, "false_alarms": fps,
              "spend_usd": state.get("spend_usd"), "status": state.get("status"), "rows": rows,
              "versions": state.get("versions")}
    with open(os.path.join(work, "eval_result.json"), "w") as fh:
        json.dump(result, fh, indent=2)
    print(f"\nResults and full trace: {work}")
    if not a.keep:
        shutil.rmtree(repo, ignore_errors=True)
    return result


if __name__ == "__main__":
    sys.exit(main())
