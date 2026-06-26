"""
harness/investigation.py
------------------------
The orchestrator -> data-plane request object.

`harness/finding.py` owns the *output* seam (the typed Tier 1 -> Tier 2 Finding).
This module owns the *input* seam: everything the orchestrator (or the benchmark
runner) must hand a data-plane target to run one investigation. Before this
existed, the same ~16 parameters were re-declared verbatim on every
`run_investigation()` and unpacked kwarg-by-kwarg at each call site; one typed
request collapses that interface to a single argument.

What is NOT here, on purpose: the detection-specific behaviour — `signal_meta`,
`score_frame`, `score_inventory`. Those are supplied by the target module itself
(see `data_plane/pipeline.run_tier1_pipeline`), because they are code, not
per-run configuration. This object carries only the run environment + IO config
that every target consumes identically.

Deleting this module re-scatters the parameter list across both data-plane
targets, the orchestrator, and the benchmark runner. See CONTEXT.md
(InvestigationRequest).
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class InvestigationRequest:
    """One investigation's run environment, handed from caller to data plane.

    `target_id` is the Finding's opaque id (a CVE id for a bespoke data plane, a
    detection id for the generic one). `run_id` empty means "let the pipeline
    mint a uuid". `run_tier2=False` yields a Tier-1-only run (no agent
    subprocess) — the model-independent benchmark baseline.
    """
    target_id: str
    workload_id: str
    raw_telemetry: str
    output_dir: str
    local_events_path: str
    local_inventory_path: str
    s3_manifest_path: str
    signals_file: str = ""
    event_source: str = "osquery"
    local_auditd_path: str = ""
    lookback_hours: int = 24
    lookback_anchor: str = "latest_event"
    thioclaw_bin: str = "./scripts/thioclaw.py"
    run_id: str = ""
    run_tier2: bool = True
    docs_dir: str = "docs"
