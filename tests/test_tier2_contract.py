"""
tests/test_tier2_contract.py
The Tier 2 contract is the one place the verdict enum, the verdict result shape,
and the tool catalogue (names + safety classes + JSON schemas) are defined. The
default benchmark is Tier-1-only and never exercises Tier 2, so these assertions
are how we keep the five former copies from drifting back apart — a desync here
would otherwise only surface as a live-model guardrail block under `--tier2`.
"""
from __future__ import annotations

import observability.guardrails as guardrails
import scripts.thioclaw_agent.tools as tools
from harness.finding import VERDICT_INCONCLUSIVE
from harness.tier2_contract import (
    ALLOWED_VERDICTS,
    AVAILABLE_TOOLS,
    TOOL_SAFETY_CLASS,
    VERDICT_KEYS,
    inconclusive_verdict,
)


def test_tools_module_reexports_the_one_schema():
    # agent.py imports AVAILABLE_TOOLS from tools; it must be the contract's list,
    # not a second copy.
    assert tools.AVAILABLE_TOOLS is AVAILABLE_TOOLS


def test_submit_verdict_enum_is_the_shared_vocabulary():
    sv = next(t for t in AVAILABLE_TOOLS if t["function"]["name"] == "submit_verdict")
    assert sv["function"]["parameters"]["properties"]["verdict"]["enum"] == list(ALLOWED_VERDICTS)


def test_guardrail_and_schema_agree_on_verdicts():
    # The guardrail refuses to record a verdict outside this set; if it drifts
    # from the schema enum the agent can emit verdicts the policy then blocks.
    assert guardrails._ALLOWED_VERDICTS == set(ALLOWED_VERDICTS)


def test_every_catalogued_tool_has_a_safety_class():
    schema_names = {t["function"]["name"] for t in AVAILABLE_TOOLS}
    assert schema_names == set(TOOL_SAFETY_CLASS)
    # guardrail.classify must resolve every tool to its declared class.
    for name, cls in TOOL_SAFETY_CLASS.items():
        assert guardrails.classify(name) == cls


def test_fallback_verdict_has_the_full_result_shape():
    v = inconclusive_verdict("ran out of turns")
    assert set(v) == set(VERDICT_KEYS)
    assert v["verdict"] == VERDICT_INCONCLUSIVE
    assert v["confidence"] == 0.0
    assert v["reasoning_trace"] == "ran out of turns"
