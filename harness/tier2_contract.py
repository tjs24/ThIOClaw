"""
harness/tier2_contract.py
-------------------------
The Tier 2 agent contract: the verdict vocabulary, the verdict *result* shape the
agent must return, and the catalogue of tools it may call (names, safety classes,
and the JSON schemas for the LiteLLM loop).

`harness/finding.py` owns the Tier 1 -> Tier 2 *input* (the Finding the agent
reads). This module owns the Tier 2 *output* surface — the other half of the
seam. Both framework loops (litellm-direct + Strands), the guardrail policy, and
the subprocess result parser import from here, so the verdict enum, the result
keys, the tool names, and the safety classification are each defined exactly
once.

Deleting this module re-scatters the verdict enum across the guardrail + both
tool modules, the {verdict,confidence,reasoning_trace,recommended_action} result
shape across both agents' fallback paths, and the tool-name/safety-class table
across the guardrail + schemas. See CONTEXT.md (Tier 2 contract).
"""
from __future__ import annotations

from harness.finding import (
    VERDICT_BENIGN,
    VERDICT_EXPLOITED,
    VERDICT_INCONCLUSIVE,
    VERDICT_SUSPICIOUS,
)

# --- Verdict vocabulary (single source: harness.finding) -------------------
ALLOWED_VERDICTS: tuple[str, ...] = (
    VERDICT_EXPLOITED,
    VERDICT_SUSPICIOUS,
    VERDICT_BENIGN,
    VERDICT_INCONCLUSIVE,
)

# The keys every Tier 2 verdict dict carries — the cross-process result shape
# scripts/thioclaw.py serializes and the benchmark reads back.
VERDICT_KEYS: tuple[str, ...] = (
    "verdict",
    "confidence",
    "reasoning_trace",
    "recommended_action",
)


def inconclusive_verdict(
    reasoning_trace: str,
    recommended_action: str = "Manual review required.",
) -> dict:
    """The canonical fallback verdict both agent loops return when they cannot
    produce a real one (turn/token budget exhausted, no submit_verdict call,
    model-side refusal). Keeping the shape here means a change to the result
    contract can never drift between the two frameworks."""
    return {
        "verdict": VERDICT_INCONCLUSIVE,
        "confidence": 0.0,
        "reasoning_trace": reasoning_trace,
        "recommended_action": recommended_action,
    }


# --- Tool catalogue --------------------------------------------------------
# Tool names referenced by the schemas below, the dispatch switch in each agent,
# and the guardrail safety map — so a rename cannot silently drift between them.
TOOL_GET_TIER1_SUMMARY = "get_tier1_summary"
TOOL_GET_CVE_THEORETICAL_PATH = "get_cve_theoretical_path"
TOOL_GET_EXPLOIT_EVIDENCE = "get_exploit_evidence"
TOOL_PROPOSE_QUERY_EXECUTION = "propose_query_execution"
TOOL_SUBMIT_VERDICT = "submit_verdict"

# Safety classes (the guardrail re-exports these for back-compat).
SAFETY_READ_ONLY = "read_only"
SAFETY_STATE_CHANGING = "state_changing"
SAFETY_TERMINAL = "terminal"

TOOL_SAFETY_CLASS: dict[str, str] = {
    TOOL_GET_TIER1_SUMMARY: SAFETY_READ_ONLY,
    TOOL_GET_CVE_THEORETICAL_PATH: SAFETY_READ_ONLY,
    TOOL_GET_EXPLOIT_EVIDENCE: SAFETY_READ_ONLY,
    TOOL_PROPOSE_QUERY_EXECUTION: SAFETY_STATE_CHANGING,
    TOOL_SUBMIT_VERDICT: SAFETY_TERMINAL,
}


# JSON tool schemas for the litellm-direct loop. (Strands derives its schemas
# from the @tool function signatures, but shares the enum + tool names above.)
AVAILABLE_TOOLS: list[dict] = [
    {
        "type": "function",
        "function": {
            "name": TOOL_GET_TIER1_SUMMARY,
            "description": "Reads the summary of deterministic signals that fired on the workload.",
        },
    },
    {
        "type": "function",
        "function": {
            "name": TOOL_GET_CVE_THEORETICAL_PATH,
            "description": "Reads the theoretical exploit path and rules for the target CVE.",
        },
    },
    {
        "type": "function",
        "function": {
            "name": TOOL_GET_EXPLOIT_EVIDENCE,
            "description": "Fetches raw telemetry rows containing evidence for a specific signal.",
            "parameters": {
                "type": "object",
                "properties": {
                    "signal_name": {
                        "type": "string",
                        "description": "Name of the signal (e.g., UID_ESCALATION_AFTER_AFALG)",
                    }
                },
                "required": ["signal_name"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": TOOL_PROPOSE_QUERY_EXECUTION,
            "description": "Proposes executing a modified or new query against the telemetry.",
            "parameters": {
                "type": "object",
                "properties": {
                    "query_sql": {"type": "string", "description": "The exact SQL or Pandas code to execute."},
                    "rationale": {"type": "string", "description": "Why this execution is necessary."},
                    "performance_impact": {"type": "string", "description": "Estimated impact (e.g., 'Low - filters 100 rows')."},
                    "target_sql_file": {"type": "string", "description": "The file to update if successful (e.g. queries/CVE-2026-31431/q6.sql)"},
                },
                "required": ["query_sql", "rationale", "performance_impact", "target_sql_file"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": TOOL_SUBMIT_VERDICT,
            "description": "Submits the final investigation verdict.",
            "parameters": {
                "type": "object",
                "properties": {
                    "verdict": {"type": "string", "enum": list(ALLOWED_VERDICTS)},
                    "confidence": {"type": "number", "description": "Confidence score (0.0 - 1.0)"},
                    "reasoning_trace": {"type": "string", "description": "Markdown explanation."},
                    "recommended_action": {"type": "string", "description": "Immediate remediation steps."},
                },
                "required": ["verdict", "confidence", "reasoning_trace", "recommended_action"],
            },
        },
    },
]
