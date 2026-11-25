"""Anthropic Messages API call with spend accounting, prompt caching and one retry.

Standard library only. ANTHROPIC_BASE_URL can point at a local fake server for tests.
Never sends anything that was not masked by the caller.
"""
import json
import os
import re
import time
import urllib.error
import urllib.request

from .budget import BudgetExceeded


class LLMError(Exception):
    pass


ACCOUNT_LIMIT = ("credit balance", "usage limit", "spend limit", "spending limit", "billing")


class AccountLimit(BudgetExceeded):
    """The Anthropic account is out of credits or over its spend limit. Stops the whole audit (resumable
    after topping up), instead of letting every remaining agent fail one by one."""


def _http_detail(e):
    """The API's own error message (type + message), masked and short. Never the request."""
    try:
        d = json.loads(e.read().decode("utf-8", "replace") or "{}").get("error") or {}
        msg = f"HTTP {e.code} {d.get('type', '')}: {d.get('message', '')}".strip()
    except Exception:
        msg = f"HTTP {e.code}"
    msg = re.sub(r"sk-ant-[A-Za-z0-9_\-]+", "sk-ant-…", msg)[:300]
    return msg, any(k in msg.lower() for k in ACCOUNT_LIMIT)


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
            last, account = _http_detail(e)
            if account:
                state.trace("ai_error", agent=agent, model=model, attempt=attempt, error=last)
                raise AccountLimit(f"Anthropic account limit reached ({last}). Top up or raise the limit in the "
                                   "Console, then re-run with the same --audit-id to resume.")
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


def _cache_last(messages):
    """Move the single conversation cache breakpoint to the newest message, so each turn re-reads the
    earlier turns from cache (5% price) instead of paying for them again. Max 4 breakpoints per request:
    system uses 1, this uses 1."""
    for m in messages:
        if isinstance(m["content"], list):
            for c in m["content"]:
                if isinstance(c, dict):
                    c.pop("cache_control", None)
    last = messages[-1]
    if isinstance(last["content"], str):
        last["content"] = [{"type": "text", "text": last["content"]}]
    if last["content"]:
        last["content"][-1]["cache_control"] = {"type": "ephemeral"}


def run_agent(agent, model, system, user, toolbox, budget, state, max_turns=25, max_tokens=8000, timeout=600,
              finish_check=None):
    """Tool-use loop for one agent. Every tool request goes through toolbox.call (the walls live there).

    Exits (harness): stops at max_turns, at the budget cap (BudgetExceeded), or after an API failure
    (LLMError). A tool error is returned to the agent as an error result so it can correct itself;
    the toolbox's own caps (e.g. 2 tries per finding) decide when to give up.
    Returns {"text": final text, "turns": n, "tool_calls": n, "stopped": reason or ""}.
    """
    from .toolbox import ToolError, api_tools  # local import: toolbox imports reviewer, which imports llm

    key = os.environ.get("ANTHROPIC_API_KEY")
    if not key:
        raise LLMError("ANTHROPIC_API_KEY not set")
    messages = [{"role": "user", "content": user}]
    tools = toolbox.tool_defs() if hasattr(toolbox, "tool_defs") else api_tools(toolbox.allowed)
    progress = {"turns": 0, "tool_calls": 0}
    try:
        return _agent_loop(agent, model, system, messages, tools, toolbox, budget, state, max_turns, max_tokens,
                           timeout, key, progress, ToolError, finish_check)
    except (BudgetExceeded, LLMError) as e:
        e.turns, e.tool_calls = progress["turns"], progress["tool_calls"]  # so a cut-off agent's work is still counted
        raise


def _agent_loop(agent, model, system, messages, tools, toolbox, budget, state, max_turns, max_tokens, timeout, key,
                progress, ToolError, finish_check=None):
    calls = 0
    nudged = False
    for turn in range(1, max_turns + 1):
        progress["turns"] = turn
        budget.check_before_call()
        _cache_last(messages)
        body = {"model": model, "max_tokens": max_tokens, "tools": tools, "messages": messages,
                "system": [{"type": "text", "text": system, "cache_control": {"type": "ephemeral"}}]}
        resp, last = None, None
        for attempt in (1, 2):
            started = time.time()
            try:
                resp = _post(body, key, timeout)
                break
            except urllib.error.HTTPError as e:
                last, account = _http_detail(e)
                if account:
                    state.trace("ai_error", agent=agent, model=model, turn=turn, attempt=attempt, error=last)
                    raise AccountLimit(f"Anthropic account limit reached ({last}). Top up or raise the limit in "
                                       "the Console, then re-run with the same --audit-id to resume.")
                transient = e.code == 429 or e.code >= 500
            except (urllib.error.URLError, TimeoutError, OSError) as e:
                last, transient = f"network: {e}", True
            state.trace("ai_error", agent=agent, model=model, turn=turn, attempt=attempt, error=last)
            if not transient:
                break
            if attempt == 1:
                time.sleep(float(os.environ.get("CLEARWARD_RETRY_SECONDS", "5")))
        if resp is None:
            state.blocker(f"{agent}: API call failed twice or permanently ({last})")
            raise LLMError(last)
        state.trace("ai_call", agent=agent, model=model, turn=turn, seconds=round(time.time() - started, 2),
                    usage=resp.get("usage") or {}, stop_reason=resp.get("stop_reason"))
        budget.record(agent, model, resp.get("usage") or {})  # may raise BudgetExceeded
        content = resp.get("content") or []
        messages.append({"role": "assistant", "content": content})
        uses = [c for c in content if c.get("type") == "tool_use"]
        if not uses:
            text = "".join(c.get("text", "") for c in content if c.get("type") == "text")
            if finish_check and not finish_check(text) and not nudged and turn < max_turns:
                # One reminder, then accept whatever comes (the caller records a missing summary).
                nudged = True
                state.trace("finish_nudge", agent=agent, turn=turn)
                messages.append({"role": "user", "content": "Your last reply did not contain the required JSON "
                                 "summary. Reply now with only that JSON object, nothing else."})
                continue
            return {"text": text, "turns": turn, "tool_calls": calls, "stopped": ""}
        results = []
        for u in uses:
            calls += 1
            progress["tool_calls"] = calls
            try:
                out, err = toolbox.call(u.get("name"), u.get("input") or {}), False
            except ToolError as e:
                out, err = f"ERROR: {e}", True
            except Exception as e:  # a bug in a tool must not end the audit or leak a traceback to the model
                state.trace("tool_crash", agent=agent, tool=u.get("name"), error=type(e).__name__)
                out, err = f"ERROR: tool failed ({type(e).__name__})", True
            results.append({"type": "tool_result", "tool_use_id": u.get("id"), "content": out, "is_error": err})
        messages.append({"role": "user", "content": results})
    state.blocker(f"{agent}: stopped after {max_turns} turns without finishing")
    return {"text": "", "turns": max_turns, "tool_calls": calls, "stopped": f"max_turns ({max_turns})"}
