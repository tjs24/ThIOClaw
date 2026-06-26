"""
data_plane/generic.py
---------------------
The detection-as-data Tier 1 target. Everything it scores comes from the signal
YAML — weights, tiers, per-rule `match:` predicates, and source support. No code
is specific to any one detection, and (unlike the CVE data plane) it runs zero
bespoke pandas: an adopter onboards a detection by writing YAML, not Python.

It shares the audited ingest / reconciliation / blind-cap / Finding pipeline
with every other target via `data_plane.pipeline.run_tier1_pipeline`. The only
thing it contributes is a `score_frame` built from the pack's predicates.

Scope: row-local field-match rules — the common shape for the large majority of
SIEM detections. Relational rules (self-joins, sequences, aggregations) are not
expressible in the closed predicate vocabulary and need a bespoke data plane;
the onboarding skill flags those rather than silently mis-scoring them.
"""
from __future__ import annotations

import pandas as pd
import yaml

from data_plane.pipeline import run_tier1_pipeline
from data_plane.predicates import match_rule, validate_match
from harness.finding import TIER_EXPLOITED, TIER_SUSPICIOUS
from harness.investigation import InvestigationRequest


def load_detection_pack(signals_file: str):
    """Parse a detection pack YAML into (signal_meta, rules_by_id).

    signal_meta: {id: (weight, tier, query_label)} for the pipeline.
    rules_by_id: {id: match_block} for the scorer.

    Raises ValueError on a malformed `match:` so a bad pack fails loudly at load
    rather than silently scoring nothing.
    """
    with open(signals_file) as f:
        data = yaml.safe_load(f) or {}

    signal_meta: dict[str, tuple[float, str, str]] = {}
    rules_by_id: dict[str, dict] = {}

    for rule in data.get("rules", []):
        rid = rule["id"]
        weight = float(rule.get("weight", 0.0))
        # accept either `tier:` or the CVE-style `verdict_contribution:`
        raw_tier = rule.get("tier") or rule.get("verdict_contribution") or TIER_SUSPICIOUS
        tier = TIER_EXPLOITED if raw_tier == TIER_EXPLOITED else TIER_SUSPICIOUS
        query = str(rule.get("query", rid))

        match = rule.get("match")
        if not match:
            raise ValueError(
                f"rule {rid!r} has no `match:` block — the generic data plane "
                f"scores predicates from YAML. Use a bespoke data plane for "
                f"relational rules."
            )
        problems = validate_match(match)
        if problems:
            raise ValueError(f"rule {rid!r} invalid match: {'; '.join(problems)}")

        signal_meta[rid] = (weight, tier, query)
        rules_by_id[rid] = match

    return signal_meta, rules_by_id


def _make_score_frame(rules_by_id: dict[str, dict]):
    def score_frame(df: pd.DataFrame) -> dict[str, pd.DataFrame]:
        empty = pd.DataFrame()
        if df is None or df.empty:
            return {rid: empty for rid in rules_by_id}
        return {rid: match_rule(df, match) for rid, match in rules_by_id.items()}
    return score_frame


# ---------------------------------------------------------------------------
# Entry point — same signature as every data-plane target
# ---------------------------------------------------------------------------
def run_investigation(req: InvestigationRequest) -> dict:
    """Score a BYO detection by building the pipeline's `score_frame` from the
    pack's `match:` predicates — zero detection-specific code."""
    signal_meta, rules_by_id = load_detection_pack(req.signals_file)
    return run_tier1_pipeline(
        req,
        signal_meta=signal_meta,
        score_frame=_make_score_frame(rules_by_id),
    )
