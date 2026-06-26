"""
bench/runner.py
---------------
The ThIOClaw detection benchmark. Runs labelled evidence fixtures through Tier 1
and asserts the deterministic verdict, then prints a scorecard.

Because Tier 1 is deterministic pandas math, this benchmark is
**model-independent** — it is the ground-truth baseline you measure every model,
prompt, and framework against. `--tier2` additionally runs the LLM agent and
reports its verdict next to the Tier 1 truth, so you can see where a given model
agrees or drifts. That comparison is the seam for a full multi-provider eval.

Usage:
    python -m bench.runner                         # all cases in bench/cases/
    python -m bench.runner bench/cases/det_2026_0001.yaml
    python -m bench.runner --tier2                 # also run the agent (best effort)

Exit code is non-zero if any Tier 1 case fails its expected verdict — wire it
into CI to lock detection behaviour against regressions.
"""
from __future__ import annotations

import argparse
import importlib
import json
import sys
import tempfile
from pathlib import Path

import yaml

from harness.investigation import InvestigationRequest

REPO_ROOT = Path(__file__).resolve().parent.parent
CASES_DIR = REPO_ROOT / "bench" / "cases"


def _contained(rel: str) -> Path:
    """Resolve a case-relative path and confirm it stays inside the repo — a
    case YAML must not point evidence/signals at ../../etc/passwd."""
    p = (REPO_ROOT / rel).resolve()
    if not p.is_relative_to(REPO_ROOT):
        raise ValueError(f"path {rel!r} escapes the repo root")
    return p


def _load_case_files(paths: list[str]) -> list[Path]:
    if paths:
        return [Path(p) for p in paths]
    return sorted(CASES_DIR.glob("*.yaml"))


def _run_one(spec: dict, case: dict, tier2: bool, workdir: Path) -> dict:
    """Run a single case through Tier 1 (and optionally Tier 2). Returns a
    result dict with actual verdict + fired signals and a pass/fail flag."""
    # importing a module executes its top-level code, so a case file must not be
    # able to name an arbitrary module. Restrict to the vetted data_plane package
    # — consistent with "we never execute code from a detection repo".
    script = spec["script"]
    if not script.startswith("data_plane."):
        raise ValueError(f"case script {script!r} must be a data_plane.* module")
    module = importlib.import_module(script)
    evidence = str(_contained(case["evidence"]))
    signals_file = str(_contained(spec["signals_file"]))
    out_dir = workdir / case["name"]
    out_dir.mkdir(parents=True, exist_ok=True)

    req = InvestigationRequest(
        target_id=spec["detection"],
        workload_id="ALL",
        raw_telemetry="local",
        output_dir=str(out_dir),
        local_events_path=evidence,
        local_inventory_path="",                 # detections are event-stream; ignored
        s3_manifest_path="",
        signals_file=signals_file,
        event_source=case.get("event_source", "osquery"),
        local_auditd_path=evidence if case.get("event_source") == "auditd" else "",
        thioclaw_bin=("./scripts/thioclaw.py" if tier2 else "/nonexistent"),
        run_tier2=tier2,
        docs_dir=str(out_dir / "docs"),          # keep reports out of the repo docs/
    )
    result = module.run_investigation(req)

    tier1 = json.loads(Path(result["tier1_json"]).read_text())
    actual_verdict = tier1["verdict"]
    actual_fired = sorted(tier1["signals_fired"])

    expect = case.get("expect", {})
    problems = []
    if "verdict" in expect and actual_verdict != expect["verdict"]:
        problems.append(f"verdict: expected {expect['verdict']}, got {actual_verdict}")
    if "signals_fired" in expect and actual_fired != sorted(expect["signals_fired"]):
        problems.append(f"signals_fired: expected {sorted(expect['signals_fired'])}, got {actual_fired}")

    out = {
        "name": case["name"],
        "passed": not problems,
        "verdict": actual_verdict,
        "signals_fired": actual_fired,
        "problems": problems,
    }
    if tier2:
        tier2_path = Path(result["finding_yaml"])
        agent_verdict = None
        try:
            doc = yaml.safe_load(tier2_path.read_text())
            agent_verdict = (doc.get("tier2") or {}).get("verdict")
        except Exception:
            pass
        out["tier2_verdict"] = agent_verdict
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description="ThIOClaw detection benchmark")
    parser.add_argument("cases", nargs="*", help="Case YAML files (default: all in bench/cases/)")
    parser.add_argument("--tier2", action="store_true",
                        help="Also run the LLM agent and report its verdict (best effort).")
    args = parser.parse_args()

    case_files = _load_case_files(args.cases)
    if not case_files:
        print("No case files found.", file=sys.stderr)
        return 2

    total = passed = 0
    with tempfile.TemporaryDirectory(prefix="thioclaw-bench-") as tmp:
        workdir = Path(tmp)
        for cf in case_files:
            spec = yaml.safe_load(cf.read_text())
            print(f"\n=== {spec['detection']}  ({cf.name}) ===")
            for case in spec.get("cases", []):
                total += 1
                try:
                    r = _run_one(spec, case, args.tier2, workdir)
                except Exception as exc:
                    print(f"  ✗ {case['name']}: ERROR {type(exc).__name__}: {exc}")
                    continue
                passed += r["passed"]
                mark = "✓" if r["passed"] else "✗"
                line = f"  {mark} {r['name']}: {r['verdict']} {r['signals_fired']}"
                if args.tier2:
                    line += f"  (agent: {r.get('tier2_verdict')})"
                print(line)
                for p in r["problems"]:
                    print(f"      - {p}")

    print(f"\nTier 1 scorecard: {passed}/{total} cases passed "
          f"(deterministic, model-independent).")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
