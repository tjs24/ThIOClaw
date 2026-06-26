"""
tests/test_generic_scorer.py
The detection-as-data Tier 1 target end to end: it loads a pack, scores the
bundled benchmark fixtures to the expected deterministic verdicts, reuses the
shared blind cap, and fails loudly on a malformed pack.
"""
import json
from pathlib import Path

import pytest
import yaml

from data_plane import generic
from harness.investigation import InvestigationRequest

REPO = Path(__file__).resolve().parent.parent
PACK = str(REPO / "signals" / "DET-2026-0001.yaml")


def _run(evidence, out_dir, signals_file=PACK, event_source="osquery", auditd_path=""):
    req = InvestigationRequest(
        target_id="DET-2026-0001", workload_id="ALL", raw_telemetry="local",
        output_dir=str(out_dir), local_events_path=str(evidence),
        local_inventory_path="", s3_manifest_path="", signals_file=signals_file,
        event_source=event_source, local_auditd_path=auditd_path,
        thioclaw_bin="/nonexistent", run_tier2=False, docs_dir=str(out_dir / "docs"),
    )
    res = generic.run_investigation(req)
    return json.loads(Path(res["tier1_json"]).read_text())


def test_load_detection_pack_reads_weights_and_tiers():
    meta, rules = generic.load_detection_pack(PACK)
    assert meta["PRIV_SHELL_FROM_WEB_UID"] == (1.0, "exploited", "R2")
    assert "WEBPROC_OUTBOUND_SOCKET" in rules


@pytest.mark.parametrize("fixture,verdict,fired", [
    ("det_2026_0001_compromise.json", "exploited",
     {"WEBPROC_OUTBOUND_SOCKET", "PRIV_SHELL_FROM_WEB_UID", "WEBSHELL_STAGING"}),
    ("det_2026_0001_beacon_only.json", "suspicious", {"WEBPROC_OUTBOUND_SOCKET"}),
    ("det_2026_0001_benign.json", "benign", set()),
])
def test_bench_fixtures_score_as_labelled(tmp_path, fixture, verdict, fired):
    d = _run(REPO / "bench" / "evidence" / fixture, tmp_path)
    assert d["verdict"] == verdict
    assert set(d["signals_fired"]) == fired


def test_evidence_rows_are_attached_for_fired_signals(tmp_path):
    d = _run(REPO / "bench" / "evidence" / "det_2026_0001_compromise.json", tmp_path)
    by_id = {s["id"]: s for s in d["signals"]}
    shell = by_id["PRIV_SHELL_FROM_WEB_UID"]
    assert shell["fired"] and shell["detected_by"] == ["osquery"]
    assert shell["evidence_rows"] and shell["evidence_rows"][0]["process_name"] == "bash"


def test_blind_exploited_signal_caps_verdict_at_inconclusive(tmp_path):
    """An exploited-tier rule that no LOADED source can see must floor the
    verdict at inconclusive, never benign — exercised through the generic path.
    The benign fixture fires nothing; declaring the exploited rule auditd-only
    while running osquery-only makes it structurally blind."""
    pack = yaml.safe_load(Path(PACK).read_text())
    for rule in pack["rules"]:
        if rule["id"] == "PRIV_SHELL_FROM_WEB_UID":
            rule["supported_sources"] = ["auditd"]      # blind on an osquery-only run
    blind_pack = tmp_path / "blind_pack.yaml"
    blind_pack.write_text(yaml.dump(pack))

    d = _run(REPO / "bench" / "evidence" / "det_2026_0001_benign.json",
             tmp_path, signals_file=str(blind_pack))
    assert d["verdict"] == "inconclusive"               # not benign — blind cap held


def test_pipeline_result_exposes_metrics_fields(tmp_path):
    """The orchestrator's metric wiring reads signals_fired + telemetry_rows off
    the result dict (not the on-disk Finding the benchmark inspects). Pin that
    contract here so a pipeline change can't silently drop the keys."""
    req = InvestigationRequest(
        target_id="DET-2026-0001", workload_id="ALL", raw_telemetry="local",
        output_dir=str(tmp_path),
        local_events_path=str(REPO / "bench" / "evidence" / "det_2026_0001_compromise.json"),
        local_inventory_path="", s3_manifest_path="", signals_file=PACK,
        thioclaw_bin="/nonexistent", run_tier2=False, docs_dir=str(tmp_path / "docs"),
    )
    res = generic.run_investigation(req)
    assert set(res["signals_fired"]) == {
        "WEBPROC_OUTBOUND_SOCKET", "PRIV_SHELL_FROM_WEB_UID", "WEBSHELL_STAGING"}
    assert res["telemetry_rows"].get("osquery", 0) > 0


def test_malformed_pack_fails_loudly(tmp_path):
    bad = tmp_path / "bad.yaml"
    bad.write_text(yaml.dump({"rules": [{"id": "X", "weight": 0.5, "tier": "suspicious"}]}))
    with pytest.raises(ValueError, match="no `match:`"):
        generic.load_detection_pack(str(bad))
