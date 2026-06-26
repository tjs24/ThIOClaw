# CONTEXT.md — ThIOClaw Domain Glossary

Domain vocabulary for the investigation pipeline. Architecture vocabulary
(module / interface / seam / adapter / depth) lives in the
`improve-codebase-architecture` skill; this file names the *domain* concepts so
deepened modules get named after concepts, not implementation details.

Maintained as design decisions crystallize. Terms below are load-bearing —
use them exactly in code, tests, and reports.

---

## Application & scope

- **Component** — a distinct element in the application's topology, each treated
  as its own unit: a point-of-interaction interface (API endpoint, load balancer,
  `IP:port`), a backend processing service (nginx, database), or a runtime /
  compute processor. The unit a threat model describes, a vulnerability is
  confirmed *applicable to*, and controls attach to. The threat model identifies
  the trust boundaries and interaction patterns *between* components; each
  business process or service has its own data flow across them. One component is
  realized on many workloads.
  _Avoid_: asset (overloaded — say workload for the runtime instance); service
  (a service is one kind of component).

- **Workload** — the runtime instance telemetry is partitioned by (`workload_id`
  on every `NormalizedEvent`): a host or running instance. A vulnerability's
  *affected asset subset* is the set of workloads running the affected component.
  _Avoid_: asset, host (host is one kind of workload).

The locality chain: `CVE → applicable to → Component → realized on → Workloads →
emit → NormalizedEvents`.

- **Applicability** — the upstream verdict that a CVE affects a component at all
  (CPE / version matching, AppSec triage). ThIOClaw's *trigger*, not its work: an
  investigation begins at a confirmed `(CVE, component)` pair, and ThIOClaw never
  performs vuln-applicability triage itself (that is vuln management, upstream).

- **Manifestation** — how a confirmed-applicable vuln actually surfaces on *this*
  component, derived from its threat model and controls. ThIOClaw's first piece of
  work and the origin of the hunt hypothesis that later guides the verification
  workflows.

- **Component threat model** — a bring-your-own, organization-specific artifact
  describing a component's trust boundaries, data flows / entry points, the
  workloads that realize it, and the controls present. ThIOClaw consumes it as a
  *fact source only*: it never fabricates or infers content not literally present.
  A thin or absent threat model degrades the hypothesis and is surfaced as such —
  never silently backfilled. Hypothesis accuracy is a transparent function of its
  fidelity. ThIOClaw defines only the minimal structured fields its deterministic
  scoping keys off; the org's richer artifact rides alongside, read verbatim.
  _Avoid_: STRIDE doc, DFD (those are formats a threat model may take, not the
  concept).

- **Control** — a mechanism on a component that *prevents* or *detects*
  anomalous activity, giving visibility into the component's operations or state
  (e.g. `auth.log`, `access.log`, `syslog`, a seccomp filter). Two kinds:
  *preventive* (blocks the exploit → adjusts applicability) and *detective*
  (emits telemetry → determines what the hunt can query). Controls are read from
  the component threat model or the org's knowledge base, **verified with the
  user, never inferred, and documented for posterity**. An undeclared control is
  an unknown surfaced as a gap, never assumed present or absent.

- **Theoretical exploit path** — the CVE-scoped, prose description of how a vuln
  works *in the abstract* (`agent_context` in the signals YAML, read via
  `get_cve_theoretical_path`). Distinct axis from the component threat model: the
  exploit path is universal, the threat model is local. The hunt hypothesis is
  their intersection — the exploit chain projected onto this component.

> **Reserved terms.** *Control Plane* and *Data Plane* refer **only** to
> ThIOClaw's two tiers (LLM reasoning / deterministic analysis). The org's
> application topology is described purely via components, trust boundaries, and
> interaction patterns — never "plane". The app's request path is the
> *application data flow*.

## Telemetry ingest

- **NormalizedEvent** — the canonical telemetry row schema every collector is
  normalized into before scoring. Columns the scoring layer depends on:
  `workload_id, ts, event_type, pid, ppid, uid, euid, socket_family,
  socket_protocol, process_name, cmdline, module_name, file_path`. This schema
  is the contract at the telemetry seam — defined once in `telemetry/schema.py`,
  not re-derived per CVE.

- **TelemetrySource** — an adapter at the telemetry seam. One per collector
  format (`OsquerySource`, `AuditdSource`). Interface: `load(path, scope) → raw`,
  `normalize(raw) → NormalizedEvent frame`, `validate(frame) → report`,
  `can_see(signal_id) → bool`. Two adapters make the seam real; one makes it a
  claim.

- **source_coverage** — run-level record produced by Tier 1 before scoring:
  which sources were configured, which loaded, which failed validation, and the
  set of signals each loaded source can see. The input to distinguishing
  *absent* from *blind*.

## Verdict & evidence

- **InvestigationRequest** — the typed orchestrator → data-plane *input* seam
  (`harness/investigation.py`): the per-run environment (paths, telemetry source,
  lookback, Tier 2 toggle) a target needs to run one investigation. The mirror of
  `Finding` on the input side. Detection *behaviour* (`signal_meta`,
  `score_frame`, `score_inventory`) is deliberately not here — that is code the
  target supplies, not per-run config.

- **Finding** — the typed Tier 1 → Tier 2 *output* contract object. Replaces the
  ad-hoc `tier1.json` dict. Owns the entire seam: verdict, score, scoped
  workloads, the per-signal `SignalHit` list, `source_coverage`, and the
  `ResponsePlan`. The single test surface for "what Tier 2 sees."

- **Tier 2 contract** — `harness/tier2_contract.py`: the single definition of the
  verdict vocabulary (`ALLOWED_VERDICTS`), the verdict *result* shape
  (`VERDICT_KEYS` / `inconclusive_verdict`), and the agent tool catalogue (names,
  safety classes, JSON schemas). Both framework loops, the guardrail policy, and
  the subprocess result parser import from here, so the enum / result keys / tool
  names exist exactly once. The Tier 2 *output* counterpart to `Finding`.

- **SignalHit** — one signal's record inside a Finding: `id, weight, tier,
  fired, evidence_rows, detected_by, blind_sources`.

- **detected_by** — the source(s) whose rows fired a given signal. Falls out of
  per-source scoring (reconciliation decision 1.a). Lets the Finding express
  corroboration ("both osquery and auditd saw the UID escalation").

- **blind_sources** — sources in a signal's `supported_sources` that were *not*
  present/loaded this run. A non-empty `blind_sources` on a signal that did not
  fire means "we couldn't have seen it," not "it didn't happen."

- **blind verdict cap** (decision 3) — when an `exploited`-tier signal is
  structurally invisible this run (no loaded source can see it), Tier 1 caps the
  verdict at `inconclusive`. A blind spot must never resolve to `benign`.

## Detection packs & scoring

- **DetectionPack** — a `signals/<id>.yaml` describing one detection as a set of
  weighted, tiered rules. A CVE signal file is a DetectionPack; so is a BYO
  detection an adopter onboards. The pack is the version-controlled unit a D&R
  engineer reviews and diffs.

- **detection-as-data** — onboarding a rule as a YAML `match:` block of
  predicates rather than bespoke pandas. Scored by `data_plane/generic.py`. The
  enabling property: no code from a third-party detection repo is ever executed,
  because the predicate vocabulary is closed.

- **predicate vocabulary** — the closed op set in `data_plane/predicates.py`
  (`eq ne gt ge lt le in contains startswith`). A `match:` block is an optional
  `event_type` filter plus `all:` (AND) and `any:` (OR) lists of
  `{column, op, value}` clauses. The entire trust surface for BYO rules.

- **row-local vs relational** — a rule whose condition reads one event's fields
  is *row-local* (expressible as predicates). A rule needing a self-join,
  sequence, or aggregation is *relational* and stays a bespoke `data_plane/<id>.py`
  (e.g. the CVE's Q4 root-shell-from-unpriv-parent join). The onboarding skill
  classifies every rule into one of these and never silently mis-maps a
  relational rule as row-local.

- **Tier 1 pipeline** — the detection-agnostic ingest → per-source score →
  reconcile → blind cap → Finding → (optional) Tier 2 → report path, owned by
  `data_plane/pipeline.py`. Every data-plane target (CVE-bespoke and generic)
  calls it; the only thing that varies is the `score_frame` callable. Deleting
  it would re-scatter the blind-cap logic across every target.

## Benchmark

- **benchmark case** — a labelled evidence fixture plus the deterministic Tier 1
  verdict it must produce (`bench/cases/<detection>.yaml` → `bench/evidence/*.json`).
  Three kinds: *positive* (attack present), *negative* (benign lookalike), and
  *blind* (the exploited signal's only source absent → `inconclusive`).

- **Tier 1 scorecard** — the `bench/runner.py` output. Because Tier 1 is
  deterministic, the scorecard is *model-independent* — the fixed ground truth
  against which any model, prompt, or provider (run via `--tier2`) is measured.

## Hunt

- **Hunt plan** — a hypothesized detection condition for a confirmed-applicable
  vuln, scoped to the affected workloads and the telemetry the component's
  *detective controls* expose. The agent **proposes** it; the analyst **approves
  it before it runs** (HITL). Its deliverable is a recommendation to *test and
  detect*. The detection-side mirror of `ResponsePlan` — one phase earlier.
  Only *row-local* (predicate-expressible) hypotheses auto-execute and score
  deterministically; *relational* ones (self-join / sequence) are escalated to a
  human under the escalation contract and, once authored, graduate into a reusable
  `DetectionPack` so the same pattern is never escalated twice.

- **Hypothesis accuracy** — the success metric for a hunt plan, and explicitly
  **not** repeatability. A hunt plan is judged by whether it is grounded in the
  *current* state of the component's threat model and controls and is on-par with
  the *current* threat. Because both the threat model and controls drift, accuracy
  is measured against the live state — there is no static ground truth for
  hypotheses (unlike Tier 1 scoring). Auditability of a single run still holds
  (an approved plan executes and scores deterministically), but determinism is not
  the benchmark.

- **Grounding currency** — the threat model and controls are time-varying inputs;
  a hunt plan is valid only as-of the state it was grounded in. Drift in either
  invalidates the hypothesis and demands re-grounding. Formulating against the most
  up-to-date state is the core job — hence preferring a live knowledge base over a
  static artifact.

## Response

- **ResponsePlan** — a deterministic, bounded, ranked set of candidate response
  actions emitted by Tier 1, keyed off verdict tier × scoped workloads. Each
  action carries `blast_radius`, `reversibility`, and `required_approval`. Tier 2
  selects and justifies from this set (then HITL on irreversible actions); it
  does not invent actions as free text.

## Human-in-the-loop

- **Escalation contract** — whenever ThIOClaw hands a decision or action to a
  human (a relational hunt it can't auto-execute, control verification, query
  approval, an irreversible response), the handoff must state: (1) *exactly why*
  it couldn't do it itself, (2) *what would raise its confidence* to do it
  autonomously next time, and (3) a pointer to the agentic-workflow improvement
  guidance. Every escalation is **convergent**: it must leave behind an artifact
  (a human-authored detection that graduates into a `DetectionPack`, an extended
  predicate vocabulary, a verified-and-documented control) so the same handoff
  never recurs. A HITL gate is a learning event, not a permanent tax.

## Ingest policy (locked decisions)

- **Reconciliation (1.a)** — sources are scored independently, then reconciled
  into one Finding. Provenance is preserved; union-then-score is rejected.
- **Validation failure (2.b)** — a malformed source is dropped, recorded as
  `source_unavailable` in `source_coverage`, and the run continues on the rest.
  A failed source is flagged, never silently treated as a clean negative.
