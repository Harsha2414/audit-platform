# Clearward audit platform

Clearward finds security holes in AI-built ("vibe-coded") web apps. This repo holds all three parts of the product.

| Folder | What it is | Was |
|---|---|---|
| `scanner/` | The scanner engine and its CLI (`scan-site`, `scan-list`, `scan-repo`). Single source of truth for the engine. | `vibeaudit` |
| `web/` | The website and the free passive scan API (`/api/scan`), deployed on Vercel. | `clearward` |
| `audit/` | The Full Audit agent: turns a client repo into a client-ready report (gitleaks, semgrep, osv-scanner, built-in engine). | `clearward-audit` |

Each folder keeps its own README, CLAUDE.md (safety rules) and tests, and its full git history (imported with `git subtree`).

- How the parts fit together: [ARCHITECTURE.md](ARCHITECTURE.md)
- Why things are the way they are: [DECISIONS.md](DECISIONS.md)
- Target design (v5) and every design decision: [docs/design/architecture.md](docs/design/architecture.md), [docs/design/decisions.md](docs/design/decisions.md)
- What was built, step by step: [docs/BUILD_LOG.md](docs/BUILD_LOG.md)
- Problems hit and how they were solved: [docs/HURDLES.md](docs/HURDLES.md)

## Tests
```bash
cd scanner && python3 tests/test_engine.py
cd web     && python3 tests/test_scan.py
cd audit   && python3 tests/run_tests.py && python3 tests/test_harness.py && python3 tests/test_tools.py && python3 tests/test_agents.py && python3 tests/test_fix.py
```

## Secret scanning
Run `gitleaks detect --source . --redact` from the repo root before pushing. `.gitleaks.toml` skips only the fixture folders, whose keys are fake on purpose.
