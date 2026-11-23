"""Clearward audit harness (architecture step 1).

Pieces, each in its own module:
  config         load the client contract (audit-scope.yaml) and agents.yaml
  state          audits/<id>/state.json + findings.jsonl + trace.jsonl, resumable
  budget         per-audit AI spend cap (warn at 80%, stop at 100%)
  injection      flags text in client code that tries to talk to an AI
  llm            Anthropic Messages API call with usage accounting and one retry
  reviewer       the independent Reviewer agent (one send-back max)
  contract_check code that decides whether the audit is complete
  runner         the fixed graph that ties it together

Python 3.9+ (the operator's Mac ships 3.9). Needs PyYAML for .yaml contracts.
"""
