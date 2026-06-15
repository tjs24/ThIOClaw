# Authoring benchmark test cases

Phase 6. A detection you can't measure is a detection you can't trust. The
benchmark turns "I think this rule works" into a deterministic, model-independent
scorecard. See `bench/README.md` for the format; this file is about *what cases
to write*.

## The three kinds of case — write all three

1. **Positive** — evidence that contains the attack. Expect `exploited` (the
   full chain fired) or `suspicious` (partial). Pin `signals_fired` so you catch
   a rule that stops firing.
2. **Negative** — benign activity that *looks* like the attack but isn't (the
   admin running `bash`, a legitimate web upload, a normal outbound connection).
   Expect `benign`. **This is the most valuable kind** — false positives are
   where detection programs bleed time. One realistic negative per positive is a
   good floor.
3. **Blind** — the evidence is fine, but the *source that can see the exploited
   signal is absent* (e.g. an auditd-only run where the key signal is
   osquery-only). Expect `inconclusive`, never `benign`. This proves the blind
   cap protects you when a collector is down.

## Building a fixture

A fixture is a NormalizedEvent-shaped JSON array — copy the shape of
`bench/evidence/det_2026_0001_compromise.json`. Each row needs at least
`workload_id, ts, event_type` and whichever columns your predicates read. Keep
fixtures **small and legible** (3–6 events): a reviewer should see the whole
scenario at a glance. Derive them from real incidents where you can, with
secrets and PII stripped.

To build a negative, take a positive and break exactly one link in the chain
(drop the escalation event, or change the path to a legitimate one). The diff
between a positive and its paired negative documents *what the detection keys
on* better than prose.

## Wiring it up

```yaml
# bench/cases/<your-detection>.yaml
detection: <DETECTION-ID>
signals_file: signals/<DETECTION-ID>.yaml
script: data_plane.generic
cases:
  - name: full_chain
    evidence: bench/evidence/<your>_positive.json
    event_source: osquery
    expect:
      verdict: exploited
      signals_fired: [SIGNAL_A, SIGNAL_B]
  - name: lookalike_benign
    evidence: bench/evidence/<your>_benign.json
    event_source: osquery
    expect: { verdict: benign, signals_fired: [] }
```

Run it:

```bash
python -m bench.runner bench/cases/<your-detection>.yaml      # Tier 1 truth
python -m bench.runner bench/cases/<your-detection>.yaml --tier2   # vs the agent
```

## Reading the result

- **Tier 1 scorecard** is the ground truth — deterministic, identical on every
  machine and run. Green here means your weights/predicates encode what you
  meant. Wire it into CI so a detection edit can't silently change behaviour.
- **`--tier2`** runs the LLM agent and prints its verdict next to the Tier 1
  truth. Disagreements are the interesting signal: a model that calls a blind
  case `benign`, or a positive `inconclusive`, is telling you something about
  that model/prompt. Re-run with a different `THIOCLAW_MODEL` to compare
  providers against the *same* fixed cases — that is how you evaluate the agent
  independently of which LLM backs it.

## Coverage goal

Aim for, per detection: every `exploited`-tier signal exercised by at least one
positive, at least one realistic negative, and one blind case if any signal is
single-source. You don't need exhaustive cases — you need the ones that would
actually change your mind about whether the detection works.
