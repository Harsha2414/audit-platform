#!/usr/bin/env python3
"""Copy the scanner engine (this repo's vibeaudit.py, the single source of truth) to the projects that
embed it, so the copies never drift.

  python3 sync_engine.py           copy vibeaudit.py to every target, then show what changed
  python3 sync_engine.py --check   only compare; exit 1 if any copy differs (use before committing)

Targets (relative to the folder that contains this repo):
  clearward/api/_vibeaudit.py      the website's free-scan engine
  clearward-audit/_vibeaudit.py    the Full Audit agent's built-in engine

Never edit the copies directly: change vibeaudit.py here, run this script, then run each project's tests.
"""
import filecmp
import os
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SOURCE = os.path.join(HERE, "vibeaudit.py")
PROJECTS = os.path.dirname(HERE)
TARGETS = [
    os.path.join(PROJECTS, "clearward", "api", "_vibeaudit.py"),
    os.path.join(PROJECTS, "clearward-audit", "_vibeaudit.py"),
]


def main():
    check = "--check" in sys.argv[1:]
    drift = False
    for t in TARGETS:
        name = os.path.relpath(t, PROJECTS)
        if not os.path.isdir(os.path.dirname(t)):
            print(f"MISSING  {name}  (project folder not found)")
            drift = True
            continue
        same = os.path.exists(t) and filecmp.cmp(SOURCE, t, shallow=False)
        if same:
            print(f"OK       {name}  (identical)")
        elif check:
            print(f"DRIFT    {name}  differs from vibeaudit/vibeaudit.py")
            drift = True
        else:
            shutil.copyfile(SOURCE, t)
            print(f"SYNCED   {name}")
    if check and drift:
        print("\nRun `python3 sync_engine.py` (without --check) to update the copies.")
    return 1 if drift else 0


if __name__ == "__main__":
    sys.exit(main())
