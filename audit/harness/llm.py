"""Anthropic Messages API call with spend accounting, prompt caching and one retry.

Standard library only. ANTHROPIC_BASE_URL can point at a local fake server for tests.
Never sends anything that was not masked by the caller.
"""
import json
import os
import time
import urllib.error
import urllib.request

from .budget import BudgetExceeded


class LLMError(Exception):
    pass


def _post(body, key, timeout):
    base = os.environ.get("ANTHROPIC_BASE_URL", "https://api.anthropic.com").rstrip("/")
    req = urllib.request.Request(base + "/v1/messages", data=json.dumps(body).encode(), headers={
        "x-api-key": key, "anthropic-version": "2023-06-01", "content-type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())


def call(agent, model, system, user, budget, state, max_tokens=8000, timeout=600):
    """One agent call. Returns the text. Raises BudgetExceeded or LLMError.

    Retry policy (harness "exits"): one retry on a transient error (429/5xx/network);
    the same error twice stops this call and is recorded as a blocker.
    """
    key = os.environ.get("ANTHROPIC_API_KEY")
    if not key:
        raise LLMError("ANTHROPIC_API_KEY not set")
    budget.check_before_call()
    body = {
        "model": model,
        "max_tokens": max_tokens,
        # Fixed instructions are cached: repeated calls in one audit pay ~5% for them.
        "system": [{"type": "text", "text": system, "cache_control": {"type": "ephemeral"}}],
        "messages": [{"role": "user", "content": user}],
    }
    last = None
    for attempt in (1, 2):
        started = time.time()
        try:
            resp = _post(body, key, timeout)
        except urllib.error.HTTPError as e:
            last = f"HTTP {e.code}"
            transient = e.code == 429 or e.code >= 500
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            last = f"network: {e}"
            transient = True
        else:
            usage = resp.get("usage") or {}
            state.trace("ai_call", agent=agent, model=model, attempt=attempt,
                        seconds=round(time.time() - started, 2), usage=usage,
                        prompt_chars=len(system) + len(user))
            budget.record(agent, model, usage)  # may raise BudgetExceeded
            return "".join(c.get("text", "") for c in resp.get("content", []) if c.get("type") == "text")
        state.trace("ai_error", agent=agent, model=model, attempt=attempt, error=last)
        if not transient:
            break
        if attempt == 1:
            time.sleep(float(os.environ.get("CLEARWARD_RETRY_SECONDS", "5")))
    state.blocker(f"{agent}: API call failed twice or permanently ({last})")
    raise LLMError(last)
