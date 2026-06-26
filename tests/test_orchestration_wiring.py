"""
tests/test_orchestration_wiring.py
The benchmark builds its own InvestigationRequest and never runs the orchestrator,
so it cannot catch a bad config->request mapping or a broken metrics wire. These
tests pin exactly that seam: investigate_target must hand the data plane a request
populated from config + target, and must emit the per-finding / per-signal /
per-source / per-docs metrics from the result it gets back.
"""
from __future__ import annotations

import data_plane.cve_2026_31431 as cve_module
from harness import orchestrator
from harness.config import load_config
from harness.ingester import InventoryIngester
from harness.investigation import InvestigationRequest


class _NoopLog:
    def info(self, *a, **k):
        pass


class _RecordingMetrics:
    """Captures every metric call so the test can assert the wiring fires."""

    def __init__(self):
        self.calls: list[tuple] = []

    def __getattr__(self, name):
        def _rec(*args):
            self.calls.append((name, args))
        return _rec

    def kinds(self) -> set[str]:
        return {name for name, _ in self.calls}


def _cfg_and_target():
    cfg = load_config()
    target = next(t for t in cfg.targets if t.cve_id == "CVE-2026-31431")
    return cfg, target


def test_investigate_target_builds_request_from_config(monkeypatch):
    cfg, target = _cfg_and_target()
    ingester = InventoryIngester(csv_path=cfg.inventory.csv_path)

    captured: dict = {}

    def fake_run(req):
        captured["req"] = req
        return {
            "status": "success", "elapsed_ms": 7, "verdict": "exploited",
            "signals_fired": ["AF_ALG_SOCKET_OPEN_UNPRIV", "MODULE_LOAD_EVENT"],
            "telemetry_rows": {"osquery": 9},
        }

    monkeypatch.setattr(cve_module, "run_investigation", fake_run)
    metrics = _RecordingMetrics()

    orchestrator.investigate_target(target, cfg, "local", ingester, _NoopLog(), metrics)

    req = captured["req"]
    assert isinstance(req, InvestigationRequest)
    assert req.target_id == "CVE-2026-31431"
    assert req.workload_id == "ALL"
    assert req.raw_telemetry == "local"
    # the fields most likely to get crossed in a kwargs->dataclass migration:
    assert req.local_events_path == cfg.telemetry.local_json_path
    assert req.local_auditd_path == cfg.telemetry.local_auditd_path
    assert req.s3_manifest_path == cfg.telemetry.s3_manifest_path
    assert req.signals_file == target.signals_file
    assert req.event_source == cfg.telemetry.event_source
    assert req.lookback_anchor == cfg.telemetry.lookback_anchor
    assert req.thioclaw_bin == cfg.agent.thioclaw_bin


def test_investigate_target_wires_result_metrics(monkeypatch):
    cfg, target = _cfg_and_target()
    ingester = InventoryIngester(csv_path=cfg.inventory.csv_path)

    monkeypatch.setattr(cve_module, "run_investigation", lambda req: {
        "status": "success", "elapsed_ms": 1, "verdict": "exploited",
        "signals_fired": ["S1", "S2", "S3"], "telemetry_rows": {"osquery": 9},
    })
    metrics = _RecordingMetrics()

    orchestrator.investigate_target(target, cfg, "local", ingester, _NoopLog(), metrics)

    kinds = metrics.kinds()
    # the metrics CLAUDE.md promises, now actually emitted:
    assert {"record_run", "record_workloads_matched", "record_finding",
            "record_signal_match", "record_telemetry_rows", "record_docs_page"} <= kinds
    # one record_signal_match per fired signal
    assert sum(1 for n, _ in metrics.calls if n == "record_signal_match") == 3
