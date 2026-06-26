"""
data_plane/pipeline.py
----------------------
The shared Tier 1 pipeline: ingest every configured telemetry source through
the TelemetrySource seam, score each frame independently, reconcile the
per-source results into one typed `Finding` (provenance preserved — decision
1.a), apply the blind cap (decision 3), persist, optionally invoke the Tier 2
agent, and render the reports.

Everything in here is detection-agnostic. The one axis that varies between
detections is *how a normalized frame becomes per-signal matching rows* — that
is the `score_frame` callable a caller passes in. The CVE data plane passes its
bespoke pandas; the generic data plane passes a predicate-driven scorer. Both
get the same audited reconciliation, the same blind cap, and the same Finding
contract. Deleting this module would re-scatter the blind-cap logic across every
data-plane script — it earns its keep as one deep module (CONTEXT.md).
"""
from __future__ import annotations

import datetime
import json
import pathlib
import subprocess
import uuid
from typing import Callable, Optional

import pandas as pd
import yaml

from harness.finding import (
    Finding,
    SignalHit,
    SourceCoverage,
    build_response_plan,
    compute_verdict,
)
from harness.investigation import InvestigationRequest
from harness.report_writer import write_tier1, write_final_report
from telemetry.sources import SOURCE_REGISTRY

# event_source value -> the telemetry sources it configures.
CONFIGURED_SOURCES: dict[str, list[str]] = {
    "osquery": ["osquery"],
    "auditd": ["auditd"],
    "both": ["osquery", "auditd"],
}

# how a normalized frame becomes {signal_id: matching_rows_df}
ScoreFrame = Callable[[pd.DataFrame], "dict[str, pd.DataFrame]"]
# optional snapshot scorer: inventory_df -> {signal_id: fired_bool}. The keys
# also declare which signal ids are inventory-sourced (so the pipeline stamps
# their provenance as the osquery inventory snapshot rather than event rows).
ScoreInventory = Callable[[pd.DataFrame], "dict[str, bool]"]


# ---------------------------------------------------------------------------
# Helpers shared by every data-plane script
# ---------------------------------------------------------------------------
def supported_sources(signals_file: str) -> dict[str, list[str]]:
    """Read each rule's supported_sources from the signal YAML."""
    out: dict[str, list[str]] = {}
    try:
        with open(signals_file) as f:
            data = yaml.safe_load(f)
        for rule in data.get("rules", []):
            out[rule["id"]] = rule.get("supported_sources", ["osquery"])
    except Exception:
        pass
    return out


def evidence(df: pd.DataFrame, n: int = 3) -> list[dict]:
    """Top-n matching rows as JSON-safe dicts (to_json handles NaN + numpy)."""
    if df is None or df.empty:
        return []
    return json.loads(df.head(n).to_json(orient="records"))


# ---------------------------------------------------------------------------
# The pipeline
# ---------------------------------------------------------------------------
def run_tier1_pipeline(
    req: InvestigationRequest,
    *,
    signal_meta: dict[str, tuple[float, str, str]],
    score_frame: ScoreFrame,
    score_inventory: Optional[ScoreInventory] = None,
) -> dict:
    """Run the full deterministic Tier 1 + (optional) Tier 2 investigation.

    `req` carries the per-run environment (paths, telemetry source, lookback,
    Tier 2 toggle — see harness.investigation.InvestigationRequest). The three
    keyword args are the detection's behaviour, supplied by the target module:
    `signal_meta` maps signal id -> (weight, tier, query_label); `score_frame`
    turns one normalized frame into {signal id: matching rows}; `score_inventory`
    (optional) handles snapshot signals that read the inventory CSV rather than
    the event stream. `req.run_tier2=False` produces a Tier-1-only Finding (no
    agent subprocess) — the benchmark's model-independent baseline.
    """
    target_id = req.target_id
    workload_id = req.workload_id
    run_id = req.run_id or str(uuid.uuid4())
    output_path = pathlib.Path(req.output_dir)
    output_path.mkdir(parents=True, exist_ok=True)
    now_ts = datetime.datetime.now(datetime.timezone.utc).timestamp()

    configured = CONFIGURED_SOURCES.get(req.event_source, ["osquery"])
    source_paths = {"osquery": req.local_events_path, "auditd": req.local_auditd_path}

    # --- ingest every configured source through the seam (decision 2.b) ----
    results = []
    inventory_df = pd.DataFrame()
    if req.raw_telemetry == "local":
        for name in configured:
            adapter = SOURCE_REGISTRY[name](
                workload_id_default=(workload_id if workload_id != "ALL" else "ALL")
            )
            results.append(adapter.ingest(
                source_paths.get(name, ""), workload_id=workload_id,
                lookback_hours=req.lookback_hours, anchor=req.lookback_anchor, now_ts=now_ts,
            ))
        try:
            inventory_df = pd.read_csv(req.local_inventory_path, dtype=str)
        except Exception:
            inventory_df = pd.DataFrame()

    loaded = [r for r in results if r.ok]
    loaded_names = [r.source for r in loaded]
    per_source_hits = {r.source: score_frame(r.frame) for r in loaded}
    inventory_fired = score_inventory(inventory_df) if score_inventory else {}

    supported = supported_sources(req.signals_file)

    # --- reconcile per-source results into one Finding (decision 1.a) ------
    signal_hits: list[SignalHit] = []
    for sig_id, (weight, tier, query) in signal_meta.items():
        sup = supported.get(sig_id) or loaded_names      # fallback: no blind if YAML silent
        blind = [s for s in sup if s not in loaded_names]

        if sig_id in inventory_fired:                    # snapshot (inventory) signal
            fired = bool(inventory_fired[sig_id])
            detected_by = ["osquery"] if (fired and "osquery" in loaded_names) else []
            rows: list[dict] = []
        else:                                            # event-stream signal
            detected_by = [
                n for n in loaded_names
                if not per_source_hits[n].get(sig_id, pd.DataFrame()).empty
            ]
            fired = bool(detected_by)
            rows = []
            for n in detected_by:
                rows.extend(evidence(per_source_hits[n][sig_id]))

        signal_hits.append(SignalHit(
            id=sig_id, weight=weight, tier=tier, fired=fired, query=query,
            detected_by=detected_by, blind_sources=blind, evidence_rows=rows,
        ))

    coverage = SourceCoverage(
        configured=configured,
        loaded=loaded_names,
        failed=[{"source": r.source, "reason": r.report.reason} for r in results if not r.ok],
        visible_signals={
            n: [sid for sid in signal_meta if n in (supported.get(sid) or loaded_names)]
            for n in loaded_names
        },
    )

    verdict, score = compute_verdict(signal_hits, coverage)

    scoped = set()
    for r in loaded:
        if "workload_id" in r.frame.columns:
            scoped.update(
                w for w in r.frame["workload_id"].dropna().unique().tolist()
                if w and w != "ALL"
            )
    scoped_workloads = sorted(scoped) or ([workload_id] if workload_id and workload_id != "ALL" else [])

    finding = Finding(
        run_id=run_id, cve_id=target_id, verdict=verdict, score=score,
        scoped_workloads=scoped_workloads, signals=signal_hits,
        source_coverage=coverage, response_plan=build_response_plan(verdict),
    )

    tier1_path = write_tier1(finding, output_path)

    # --- invoke Tier 2 agent (skipped for the Tier-1-only benchmark) -------
    tier2_finding: dict = {}
    if req.run_tier2 and pathlib.Path(req.thioclaw_bin).exists():
        res = subprocess.run([
            req.thioclaw_bin, "investigate",
            "--cve", target_id, "--workload-id", workload_id,
            "--tier1-results", str(tier1_path),
            "--exploit-signals", req.signals_file,
            "--raw-telemetry", req.raw_telemetry,
            "--output-json", "--output-file", str(output_path / f"{run_id}_tier2.json"),
        ], capture_output=True, text=True)
        try:
            tier2_path = output_path / f"{run_id}_tier2.json"
            if tier2_path.exists():
                tier2_finding = json.loads(tier2_path.read_text())
            elif res.stdout:
                tier2_finding = json.loads(res.stdout)
        except json.JSONDecodeError:
            pass

    paths = write_final_report(
        finding=finding, tier2_finding=tier2_finding,
        findings_dir=output_path, docs_dir=pathlib.Path(req.docs_dir),
    )

    return {
        "run_id": run_id,
        "status": "success",
        "elapsed_ms": 0,
        "verdict": verdict,
        "score": score,
        # signals_fired + telemetry_rows let the orchestrator emit the
        # thioclaw_tier1_signals_matched / thioclaw_telemetry_rows_loaded
        # metrics without re-reading the Finding off disk.
        "signals_fired": finding.signals_fired(),
        "telemetry_rows": {r.source: int(len(r.frame)) for r in loaded},
        "tier1_json": str(tier1_path),
        "finding_yaml": str(paths.finding_yaml),
        "finding_md": str(paths.report_md),
        "finding_html": str(paths.report_html),
    }
