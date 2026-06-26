"""
data_plane/cve_2026_31431.py
----------------------------
Tier 1 for CVE-2026-31431 (CopyFail). Ingests every configured telemetry
source through the TelemetrySource seam, scores each independently, then
reconciles into one typed Finding (provenance preserved — decision 1.a) before
handing off to the Tier 2 agent.

The signal scoring math (Q1-Q6) is unchanged; the per-source ingest,
reconciliation, blind cap, Finding contract, and Tier 2 hand-off now live in the
shared `data_plane.pipeline` so the generic (BYO-detection) data plane reuses
the exact same audited path. This module contributes only the bespoke scoring:
Q2-Q6 over the event frame (incl. the relational Q4 self-join) and Q1 over the
inventory snapshot.
"""
import pandas as pd

from data_plane.pipeline import run_tier1_pipeline
from harness.investigation import InvestigationRequest

# Signal weight / tier / query id. Source support is read from the signal YAML.
SIGNAL_META: dict[str, tuple[float, str, str]] = {
    "ALGIF_LOADED":                  (0.3, "suspicious", "Q1"),
    "AF_ALG_SOCKET_OPEN_UNPRIV":     (0.5, "suspicious", "Q2"),
    "UID_ESCALATION_AFTER_AFALG":    (1.0, "exploited",  "Q3"),
    "ROOT_SHELL_FROM_UNPRIV_PARENT": (0.9, "exploited",  "Q4"),
    "MODULE_LOAD_EVENT":             (0.4, "suspicious", "Q5"),
    "EXPLOIT_STAGING_ARTIFACTS":     (0.6, "suspicious", "Q6"),
}
_EVENT_SIGNALS = [k for k in SIGNAL_META if k != "ALGIF_LOADED"]  # Q2-Q6

SHELL_NAMES = frozenset(["bash", "sh", "dash", "su", "sudo", "id", "whoami",
                         "passwd", "useradd", "newgrp"])
STAGING_PREFIXES = ("/tmp/", "/dev/shm/", "/proc/")


# ---------------------------------------------------------------------------
# Scoring (runs per source; returns the matching rows so they can be evidence)
# ---------------------------------------------------------------------------
def score_events(events_df: pd.DataFrame) -> dict[str, pd.DataFrame]:
    """Q2-Q6 against one normalized frame. Returns sig_id -> matching rows."""
    hits = {k: pd.DataFrame() for k in _EVENT_SIGNALS}
    if events_df is None or events_df.empty:
        return hits

    df = events_df
    hits["AF_ALG_SOCKET_OPEN_UNPRIV"] = df[
        (df.get("socket_family") == 38) & (df.get("uid") > 0)
    ]
    hits["UID_ESCALATION_AFTER_AFALG"] = df[
        (df.get("socket_family") == 38) & (df.get("uid") != 0) & (df.get("euid") == 0)
    ]

    if "event_type" in df.columns:
        proc = df[df["event_type"] == "process"].copy()
        if not proc.empty and "process_name" in proc.columns:
            root_shells = proc[
                proc["process_name"].isin(SHELL_NAMES) &
                (proc.get("euid", pd.Series(dtype=float)) == 0)
            ].copy()
            if not root_shells.empty and "ppid" in root_shells.columns and "pid" in proc.columns:
                parent_map = proc.set_index("pid")[["uid"]].rename(columns={"uid": "parent_uid"})
                q4 = root_shells.join(parent_map, on="ppid", how="left")
                hits["ROOT_SHELL_FROM_UNPRIV_PARENT"] = q4[
                    q4["parent_uid"].notna() & (q4["parent_uid"] != 0)
                ]

    hits["MODULE_LOAD_EVENT"] = df[
        (df.get("event_type") == "kernel_module") & (df.get("module_name") == "algif_aead")
    ]

    if "event_type" in df.columns:
        file_events = df[df["event_type"] == "file"].copy()
        if not file_events.empty and "file_path" in file_events.columns:
            hits["EXPLOIT_STAGING_ARTIFACTS"] = file_events[
                file_events["file_path"].str.startswith(STAGING_PREFIXES, na=False) |
                file_events.get("cmdline", pd.Series(dtype=str)).str.contains("memfd", na=False)
            ]
    return hits


def score_inventory(inventory_df: pd.DataFrame) -> bool:
    """Q1 — is algif_aead loaded per the inventory snapshot?"""
    if inventory_df is not None and "algif_aead" in inventory_df.columns:
        return len(inventory_df[inventory_df["algif_aead"] == "loaded"]) > 0
    return False


def _score_inventory_signals(inventory_df: pd.DataFrame) -> dict[str, bool]:
    """Adapt the Q1 snapshot check into the pipeline's {sig_id: fired} shape."""
    return {"ALGIF_LOADED": score_inventory(inventory_df)}


# ---------------------------------------------------------------------------
# Entry point — thin wrapper over the shared Tier 1 pipeline
# ---------------------------------------------------------------------------
def run_investigation(req: InvestigationRequest) -> dict:
    """Score CVE-2026-31431 by handing the shared pipeline this module's bespoke
    behaviour: Q2-Q6 over the event frame plus the Q1 inventory snapshot."""
    return run_tier1_pipeline(
        req,
        signal_meta=SIGNAL_META,
        score_frame=score_events,
        score_inventory=_score_inventory_signals,
    )
