# PLAN — "Onboard your own detections" (feature branch)

Working doc for `feat/onboarding-byo-detection`. Captures the plan, the
architecture self-critique, and the iteration log. Absorb the durable parts
into README/CONTEXT when done, then delete this file.

## The ask

Make ThIOClaw publishable so a *different* D&R engineer can either deploy it in
their own cloud or test it locally. The local on-ramp is a **guided skill**:

1. Interview the adopter — which SIEM do they run? (decides rule format)
2. Short live research on that SIEM's rule format (so we parse it correctly)
3. Read their detection GitHub repo, inventory the rules
4. Ask for the evidence folder; walk through configuring our access to it,
   **disclosing the security implications** and configuring as securely as possible
5. Help them author **test cases** so they can benchmark

North star: Writer's *Cerebro* alert-triage system — but our harness is the
transparent, tiered (deterministic Tier 1 + LLM Tier 2), version-controlled one.

## Reframe: ThIOClaw is CVE-shaped; adopters are detection-shaped

Today the unit of work is a CVE (`signals/CVE-*.yaml` + bespoke pandas in
`data_plane/cve_*.py`). An adopting D&R engineer's unit of work is a
**detection** (a SIEM rule). The on-ramp has to let them bring detections, not
write Python. So the supporting build is three things, smallest that works:

### A. Detection-as-data scorer (the adoption enabler)
A new adopter must NOT have to hand-write pandas per rule, and we must NOT
execute code pulled from their repo (supply-chain + telemetry-exfil risk). So:

- `data_plane/predicates.py` — a **closed** predicate vocabulary
  (`eq/ne/gt/ge/lt/le/in/contains/startswith`) evaluated against the
  NormalizedEvent frame. No `eval`, no arbitrary code. Detections onboard as
  YAML `match:` blocks, not Python.
- `data_plane/generic.py` — a data-plane target whose weights/tiers/predicates
  come entirely from the signals YAML. Row-local predicates only. Relational
  rules (self-joins like the CVE's "root shell from unpriv parent") stay a
  bespoke-pandas escape hatch — the skill flags those instead of pretending.

### B. Shared Tier 1 pipeline (so BYO reuses the audited path)
The reconciliation logic (per-source scoring → `detected_by`/`blind_sources` →
`SourceCoverage` → blind cap → `Finding` → Tier 2 → report) currently lives
inside `cve_2026_31431.py`. If `generic.py` copy-pastes it, the blind-cap and
coverage rules exist in two places — exactly the shallow duplication to avoid.
Extract `data_plane/pipeline.py`; both targets call it with a `score_frame`
callable. Deletion test: deleting the duplicate would re-concentrate the
blind-cap logic across N targets → it earns its keep as one deep module.

### C. Benchmark harness (the "test cases" deliverable)
`bench/runner.py` runs labelled cases (evidence fixture + expected verdict)
through **Tier 1 only** — deterministic, so the benchmark is *model-independent*
(this is the "eval the agent regardless of which LLM" baseline). Optional
`--tier2` runs the agent and reports its verdict against the Tier 1 ground
truth, the seam for the deferred multi-provider eval (candidate D).

### The skill itself (the product)
`.claude/skills/onboard-detections/` — auto-discovered when someone clones the
repo and opens Claude Code. SKILL.md drives the interview→research→read→
configure→testcase loop; reference files keep it bounded:
- `SIEM-FORMATS.md` — map of major SIEM rule dialects (research is *refreshed*
  live, not invented from scratch each time)
- `EVIDENCE-SECURITY.md` — the disclosure + secure-config checklist
- `TESTCASES.md` — how to author benchmark cases

## Security posture (the part the user emphasised)

The skill must disclose, in plain terms, before touching anything:
1. **Tier 2 sends evidence rows to your LLM provider.** A hosted model
   (Anthropic/OpenAI/Bedrock/Vertex) means raw telemetry leaves the host. For
   sensitive data: local Ollama, or redact, or Tier-1-only. This is the
   headline risk for an AI security harness and ties to "provider of choice."
2. **We parse your rules as data; we never execute code from your repo.** The
   predicate vocabulary is closed. Reading a third-party detection repo and
   running its code would be a supply-chain compromise.
3. **Evidence is local-first and read-only.** Keep it out of git (gitignore),
   the harness only reads it, validate the path is contained.
4. **Cloud evidence → least privilege.** Scoped read-only IAM/profile, named
   profiles/env not committed keys.
5. **Evidence holds PII/secrets.** Command lines, file paths, tokens — handle
   accordingly; redact before Tier 2 if using a hosted model.

## Self-critique (improve-codebase-architecture lens)

- **Is the generic scorer speculative?** No — it's the literal adoption story
  ("bring detections without writing Python") and the *secure* choice (data,
  not code). Kept minimal: only the predicate ops the bundled YAML already
  needs. Two data-plane styles (bespoke CVE + generic) make the pipeline seam
  real, not hypothetical.
- **Is the pipeline extraction over-refactor?** It touches working CVE code, so
  it's the riskiest step. Mitigation: differential test — the refactored CVE
  path must produce a byte-identical `Finding.to_dict()` to `main`. If it
  doesn't, the extraction is wrong.
- **Two scorers diverging?** They share `pipeline.py` + `harness/finding.py` +
  the telemetry seam. Only the `score_frame` callable differs. That's the one
  genuine axis of variation, which is what the seam is for.
- **`Finding.cve_id` for a non-CVE detection?** Renaming the field ripples
  through tests/report_writer/agent. Treat it as an opaque target id, document
  it, defer the rename. (Ponytail: don't rename 6 files to satisfy a label.)
- **Don't rebuild what exists.** Reuse `targets.yaml` extension path, telemetry
  sources, Finding, report_writer. The skill *automates the documented 3-step
  add-a-target flow* for a SIEM rule instead of a CVE.

## Out of scope (deferred, consistent with prior decisions)
- Full multi-provider model-matrix eval (candidate D) — bench gives the Tier 1
  baseline + a single-provider Tier 2 hook; the matrix lands later.
- A SIEM-rule→predicate transpiler. The skill maps rules *with the user in the
  loop*; it doesn't ship an automatic Splunk/KQL compiler.
- Relational/stateful predicate engine (joins, sequences). Escape hatch only.

## Build order
1. `pipeline.py` extraction + CVE refactor → differential test green
2. `predicates.py` + `generic.py` + unit tests
3. Example detection pack `DET-2026-0001` + disabled target + evidence
4. `bench/` runner + cases + tests
5. `.claude/skills/onboard-detections/` (SKILL + 3 reference files)
6. Docs (README/CONTEXT/CLAUDE), full verify (pytest + quickstart + bench),
   security-review, commit, push.

## Iteration log
- **Iter 1 — pipeline extraction.** Captured a pre-refactor CVE Finding snapshot,
  extracted `data_plane/pipeline.py`, made the CVE scorer a thin caller.
  Differential test: `Finding.to_dict()` byte-identical before/after. 74 tests
  still green.
- **Iter 2 — generic scorer.** Built `predicates.py` (closed op set) +
  `generic.py` (detection-as-data). Example pack `DET-2026-0001` (row-local
  rules, one osquery-only exploited rule for a blind-cap demo). Proved
  exploited/suspicious/benign all score correctly.
- **Iter 3 — bench.** `bench/runner.py` + 3 cases + fixtures. 3/3 green,
  model-independent Tier 1 scorecard. Added `docs_dir` param so bench reports
  don't litter the repo `docs/`.
- **Iter 4 — skill.** `.claude/skills/onboard-detections/` SKILL + SIEM-FORMATS
  + EVIDENCE-SECURITY + TESTCASES. Security disclosures front-loaded.
- **Iter 5 — security review (subagent).** Confirmed the "no third-party code
  execution" promise holds (no eval/exec, safe_load only, argv-list subprocess,
  importlib gated to `data_plane.*`). Fixed two correctness findings: numeric
  coercion for `eq/ne/in` (a YAML-quoting slip no longer silently zeroes a
  detection) and `validate_match` rejecting non-numeric values for numeric ops
  (fails at load, not mid-scoring). Plus NaN guards on `contains/startswith` and
  a path-containment guard in the bench runner. 104 tests green; CVE unchanged
  at exploited 3.7.

## Status: DONE — ready to absorb into docs and delete this file.
The durable narrative now lives in README ("Onboard your own detections" +
"Benchmark"), CONTEXT.md (DetectionPack / detection-as-data / predicate
vocabulary / Tier 1 pipeline / benchmark case / Tier 1 scorecard), and CLAUDE.md.
