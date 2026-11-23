"""Per-audit AI spend cap. Warns once at 80%, stops the run at 100%."""


class BudgetExceeded(Exception):
    pass


class AgentLimitExceeded(BudgetExceeded):
    """One agent used its own token allowance. Stops that agent only; the audit goes on (and is marked
    incomplete). The audit-wide $ cap is plain BudgetExceeded and stops the whole audit."""


# USD per million tokens (platform.claude.com pricing page, checked 2026-11-23).
# Overridable from agents.yaml `prices_per_mtok`.
DEFAULT_PRICES = {
    "claude-opus-5-5": {"input": 4.00, "output": 20.00, "cache_read": 0.20, "cache_write": 5.00},
    "claude-sonnet-5-5": {"input": 2.00, "output": 10.00, "cache_read": 0.10, "cache_write": 2.50},
    "claude-haiku-5-5": {"input": 0.10, "output": 0.50, "cache_read": 0.01, "cache_write": 0.125},
}


class Budget:
    def __init__(self, state, cap_usd, prices=None, warn=print, agent_limits=None):
        self.state = state
        self.cap = float(cap_usd)
        self.prices = dict(DEFAULT_PRICES)
        self.prices.update(prices or {})
        self.warn = warn
        self.agent_limits = agent_limits or {}  # agent -> max total tokens (input + output) per audit

    @property
    def spent(self):
        return float(self.state.data.get("spend_usd", 0.0))

    def cost_of(self, model, usage):
        p = self.prices.get(model)
        if not p:
            # Unknown model: price it like the most expensive one rather than as free.
            p = max(self.prices.values(), key=lambda x: x["output"])
        return (usage.get("input_tokens", 0) * p["input"]
                + usage.get("output_tokens", 0) * p["output"]
                + usage.get("cache_read_input_tokens", 0) * p.get("cache_read", p["input"])
                + usage.get("cache_creation_input_tokens", 0) * p.get("cache_write", p["input"])) / 1_000_000

    def check_before_call(self):
        if self.spent >= self.cap:
            raise BudgetExceeded(f"AI spend ${self.spent:.2f} reached the ${self.cap:.2f} cap")

    def record(self, agent, model, usage):
        cost = self.cost_of(model, usage)
        before = self.spent
        d = self.state.data
        d["spend_usd"] = round(before + cost, 6)
        t = d["tokens"].setdefault(agent, {"input": 0, "output": 0, "calls": 0, "usd": 0.0})
        t.setdefault("fresh", 0)
        # Limits count fresh tokens: new input + cache writes + output. Cache reads (the agent re-reading
        # its own conversation each turn) cost 5% and are not counted, or multi-turn agents hit limits early.
        t["fresh"] += (usage.get("input_tokens", 0) + usage.get("cache_creation_input_tokens", 0)
                       + usage.get("output_tokens", 0))
        t["input"] += usage.get("input_tokens", 0) + usage.get("cache_read_input_tokens", 0) + usage.get("cache_creation_input_tokens", 0)
        t["output"] += usage.get("output_tokens", 0)
        t["calls"] += 1
        t["usd"] = round(t["usd"] + cost, 6)
        self.state.save()
        self.state.trace("ai_spend", agent=agent, model=model, usd=round(cost, 6), total_usd=d["spend_usd"])
        if before < 0.8 * self.cap <= d["spend_usd"]:
            self.warn(f"WARNING: AI spend ${d['spend_usd']:.2f} passed 80% of the ${self.cap:.2f} cap")
            self.state.decision(f"budget warning at ${d['spend_usd']:.2f} of ${self.cap:.2f}")
        if d["spend_usd"] >= self.cap:
            raise BudgetExceeded(f"AI spend ${d['spend_usd']:.2f} reached the ${self.cap:.2f} cap")
        limit = self.agent_limits.get(agent)
        if limit and t["fresh"] > limit:
            raise AgentLimitExceeded(f"agent '{agent}' used {t['fresh']} fresh tokens, over its {limit} limit")
        return cost
