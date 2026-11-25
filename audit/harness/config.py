"""Load and validate the client contract (audit-scope.yaml) and the agents config (agents.yaml)."""
import json
import os

ALLOWED_PROVIDERS = {"anthropic"}
DB_ACCESS = {"dump", "live_readonly", "none"}
RETENTION = {"default", "keep_30d", "delete_all"}
DEFAULT_REQUIRED_ENGINES = ["gitleaks", "semgrep", "osv-scanner"]


class ConfigError(Exception):
    pass


def load_file(path):
    """Read a .yaml/.yml (needs PyYAML) or .json file into a dict."""
    if not os.path.isfile(path):
        raise ConfigError(f"file not found: {path}")
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    if path.endswith(".json"):
        data = json.loads(text)
    else:
        try:
            import yaml
        except ImportError:
            raise ConfigError("reading .yaml needs PyYAML: pip3 install pyyaml (or use a .json file)")
        data = yaml.safe_load(text)
    if not isinstance(data, dict):
        raise ConfigError(f"{path}: expected a mapping at the top level")
    return data


def load_contract(path):
    """Validate the contract. Anything missing or unsafe is an error, never a silent default."""
    c = load_file(path)
    errors = []
    for field in ("client", "app_name", "consent_signed_at", "signed_by"):
        if not c.get(field):
            errors.append(f"'{field}' is required")
    providers = set(c.get("ai_providers") or [])
    if providers - ALLOWED_PROVIDERS:
        errors.append(f"ai_providers {sorted(providers - ALLOWED_PROVIDERS)} not allowed (only {sorted(ALLOWED_PROVIDERS)})")
    if c.get("db_access", "none") not in DB_ACCESS:
        errors.append(f"db_access must be one of {sorted(DB_ACCESS)}")
    if c.get("retention", "default") not in RETENTION:
        errors.append(f"retention must be one of {sorted(RETENTION)}")
    budget = c.get("budget_usd", 25)
    if not isinstance(budget, (int, float)) or budget <= 0 or budget > 25:
        errors.append("budget_usd must be a number above 0 and at most 25 (the hard cap)")
    if errors:
        raise ConfigError("audit-scope invalid:\n  - " + "\n  - ".join(errors))

    done = c.get("done_when") or {}
    contract = {
        "client": str(c["client"]),
        "app_name": str(c["app_name"]),
        "repos": list(c.get("repos") or []),
        "zip_upload": bool(c.get("zip_upload", False)),
        "live_url": c.get("live_url") or None,
        "db_access": c.get("db_access", "none"),
        "test_accounts": bool(c.get("test_accounts", False)),
        "checks_allowed": list(c.get("checks_allowed") or ["all"]),
        "ai_providers": sorted(providers),
        "retention": c.get("retention", "default"),
        "consent_signed_at": str(c["consent_signed_at"]),
        "signed_by": str(c["signed_by"]),
        "budget_usd": float(budget),
        # Audit + Fix: off unless the signed scope says so; each fix has its own $ cap
        "fix_allowed": c.get("fix_allowed") is True,
        "fix_budget_usd": min(float(c.get("fix_budget_usd", 5) or 5), 25.0),
        "done_when": {
            "required_engines": list(done.get("required_engines", DEFAULT_REQUIRED_ENGINES)),
            "every_finding_has_evidence": bool(done.get("every_finding_has_evidence", True)),
            "every_finding_reviewed": bool(done.get("every_finding_reviewed", True)),
            "every_specialist_finished": bool(done.get("every_specialist_finished", True)),
            "within_budget": True,  # never optional
        },
    }
    return contract


def ai_allowed(contract):
    return "anthropic" in contract["ai_providers"]


def load_agents(path):
    a = load_file(path)
    agents = a.get("agents") or {}
    for name, cfg in agents.items():
        if not cfg.get("model"):
            raise ConfigError(f"agents.yaml: agent '{name}' has no model")
        if not isinstance(cfg.get("max_tokens_budget", 0), int):
            raise ConfigError(f"agents.yaml: agent '{name}' max_tokens_budget must be an integer")
        tools = cfg.get("tools", [])
        if not isinstance(tools, list) or not all(isinstance(t, str) for t in tools):
            raise ConfigError(f"agents.yaml: agent '{name}' tools must be a list of tool names")
        cfg["tools"] = tools
    a["agents"] = agents
    a.setdefault("prices_per_mtok", {})
    return a
