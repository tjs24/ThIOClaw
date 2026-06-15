"""
tests/test_bench_runner.py
The benchmark runner is the adopter's regression gate, so smoke-test that it
runs the bundled cases green and that a wrong expectation actually fails.
"""
import sys
from pathlib import Path

import yaml

from bench import runner

REPO = Path(__file__).resolve().parent.parent


def test_bundled_cases_pass(tmp_path, monkeypatch):
    monkeypatch.setattr(sys, "argv", ["bench.runner"])
    assert runner.main() == 0


def test_wrong_expectation_fails(tmp_path):
    spec = yaml.safe_load((REPO / "bench" / "cases" / "det_2026_0001.yaml").read_text())
    # flip the benign case to expect 'exploited' — the runner must catch it
    case = next(c for c in spec["cases"] if c["name"] == "benign_build")
    case["expect"]["verdict"] = "exploited"
    r = runner._run_one(spec, case, tier2=False, workdir=tmp_path)
    assert not r["passed"]
    assert any("verdict" in p for p in r["problems"])
