# bench — the ThIOClaw detection benchmark

A benchmark case is a **labelled evidence fixture** plus the **deterministic
Tier 1 verdict it must produce**. The runner scores Tier 1 only — no LLM — so
the benchmark is a *model-independent* ground truth. That is the point: you fix
the truth here, then measure every model, prompt, and framework against it.

```
bench/
├── runner.py                 # scores cases, prints a pass/fail scorecard, CI-able exit code
├── cases/<detection>.yaml    # the labelled cases for one detection
└── evidence/*.json           # the telemetry fixtures the cases point at
```

## Run it

```bash
python -m bench.runner                          # all cases under bench/cases/
python -m bench.runner bench/cases/det_2026_0001.yaml
python -m bench.runner --tier2                  # also run the agent; report its verdict vs truth
```

Exit code is non-zero if any Tier 1 case misses its expected verdict — wire it
into CI to lock detection behaviour against regressions.

## Case format

```yaml
detection: DET-2026-0001
signals_file: signals/DET-2026-0001.yaml
script: data_plane.generic              # generic (detection-as-data) or a bespoke data plane

cases:
  - name: full_compromise
    evidence: bench/evidence/det_2026_0001_compromise.json
    event_source: osquery               # osquery | auditd | both
    expect:
      verdict: exploited                # required: the deterministic Tier 1 verdict
      signals_fired: [WEBPROC_OUTBOUND_SOCKET, PRIV_SHELL_FROM_WEB_UID, WEBSHELL_STAGING]
```

`evidence` is a NormalizedEvent-shaped JSON array (the osquery sample shape).
Author **positive** cases (the exploit chain → `exploited`/`suspicious`),
**negative** cases (benign activity → `benign`), and **blind** cases (the
exploited signal's only source is absent → `inconclusive`, never `benign`).

## Why model-independent first

Tier 1 is deterministic pandas math, so its verdict is the same on every run and
every machine. That makes it the stable yardstick. `--tier2` then runs the LLM
agent and prints its verdict next to the Tier 1 truth, so you can see where a
model agrees, drifts, or hallucinates — the seam for a full multi-provider eval.
