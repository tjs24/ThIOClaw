---
name: onboard-detections
description: Guided onboarding that brings an adopter's own detection repo into ThIOClaw for local testing. Interviews them about their SIEM, researches that SIEM's rule format, reads their detection repo, maps a subset of rules into a ThIOClaw detection pack, walks through configuring evidence access securely (with full disclosure of the risks), and helps author benchmark test cases. Use when a user says "onboard my detections", "import my SIEM rules", "set up ThIOClaw with my repo", "test my detections locally", or invokes /onboard-detections.
---

# Onboard your detections into ThIOClaw

Drive a new adopter from *"here is my detection repo"* to *"ThIOClaw scores my
detections against my evidence and I can benchmark it."* This is an interactive,
human-in-the-loop workflow — you do the work **with** the user, pausing for their
input and approval. Do not run ahead and assume answers.

Read the three reference files as you reach the phases that need them:
- [SIEM-FORMATS.md](SIEM-FORMATS.md) — how each SIEM dialect maps to ThIOClaw predicates
- [EVIDENCE-SECURITY.md](EVIDENCE-SECURITY.md) — the disclosure + secure-config checklist (Phase 5)
- [TESTCASES.md](TESTCASES.md) — authoring benchmark cases (Phase 6)

Ground yourself first: skim `CONTEXT.md` (domain vocabulary), `README.md`
(quick start), `signals/DET-2026-0001.yaml` (the worked example pack you will
copy), and `bench/cases/det_2026_0001.yaml` (the example cases). The whole point
of ThIOClaw is transparency and repeatability — keep that bar: everything you
produce is a version-controlled YAML file the user can read, diff, and revert.

---

## Phase 0 — Orient and disclose up front

Before touching their repo or evidence, state plainly what this will and will
not do. Two disclosures are non-negotiable and must happen now, not later:

1. **We parse your detection rules as DATA; we never execute code from your
   repo.** ThIOClaw maps rules into a closed predicate vocabulary
   (`data_plane/predicates.py`). Reading a third-party repo and running its code
   would be a supply-chain compromise. If a rule cannot be expressed as data, we
   flag it for a hand-written scorer that *you* review — we do not auto-run it.
2. **Tier 2 sends evidence to your LLM provider.** The deterministic Tier 1
   never leaves the host, but if you enable the Tier 2 agent with a *hosted*
   model (Anthropic/OpenAI/Bedrock/Vertex), the evidence rows it inspects are
   sent to that provider. For sensitive telemetry, use local Ollama, redact, or
   stay Tier-1-only. (Full detail in EVIDENCE-SECURITY.md.)

Confirm the user is onboarding their **own** detections and evidence, or has
authorization to. Then proceed.

---

## Phase 1 — Interview

Ask, and wait for answers (use AskUserQuestion for the structured ones):

1. **Which SIEM / detection platform?** (Splunk, Elastic, Microsoft Sentinel,
   Panther, Chronicle/SecOps, raw Sigma, Falco, other.) This decides the rule
   dialect.
2. **Where is the detection repo?** A local path or a GitHub URL. If a URL,
   confirm you may clone it read-only into a scratch dir (never into the
   ThIOClaw tree); clone shallow, do not run any of its build/test tooling.
3. **What telemetry do their detections assume?** (osquery / EDR process+socket
   +file events, Linux auditd, Windows event logs, cloud audit logs, network.)
   Map this onto ThIOClaw's collector formats — today `osquery` and `auditd`
   normalize into the NormalizedEvent schema (`telemetry/schema.py`). If their
   telemetry is something else, say so honestly: they will need a new
   TelemetrySource adapter (point them at `telemetry/sources/` as the pattern).
4. **What does "responded" mean in their world?** (Just triage verdict? Forensic
   capture? Isolation?) This informs the ResponsePlan later; placeholder
   actions are fine for a first pass.

Record the answers; you will reference them throughout.

---

## Phase 2 — Research the rule format (briefly, live)

You have SIEM-FORMATS.md as a baseline, but rule dialects drift. Do a **short**
live web search to confirm the current syntax of the user's specific format —
field names, how conditions/aggregations are expressed, and which constructs are
relational (joins, stats, sequences, transactions). One or two searches, then
fetch the authoritative doc. Summarize for the user: "here is how your dialect's
constructs map onto ThIOClaw predicates, and here is what won't map cleanly."

The goal of the research is one classification per rule construct: **row-local
field match** (maps to the generic predicate vocabulary) vs **relational /
stateful** (needs a bespoke data plane). Do not over-research; you only need
enough to classify and translate field matches accurately.

---

## Phase 3 — Read the repo and inventory the rules

Clone/read the repo (read-only). Produce an inventory the user can see:

- Every detection file, its title, the telemetry it targets, and your
  classification: **mappable (row-local)** or **needs-bespoke (relational)**.
- For mappable rules, note the fields and the predicate each condition becomes.
- For needs-bespoke rules, note *why* (the join/sequence/aggregation involved)
  so the user understands the limit — never silently drop or mis-map them.

Present the inventory and let the user pick which detections to onboard first.
Start with a handful of mappable ones; a working end-to-end loop beats a
half-mapped backlog.

---

## Phase 4 — Map the chosen detections into a detection pack

For each chosen mappable detection, write a rule into a new pack at
`signals/<DETECTION-ID>.yaml`, copying the shape of `signals/DET-2026-0001.yaml`:

- `id`, `description`, `weight` (0–1), `tier` (`exploited` for high-confidence
  "this happened", `suspicious` for contributing evidence).
- `supported_sources` — which collectors can actually see this rule. **Be
  honest about blind spots**: if only osquery can see a signal, list `[osquery]`
  so an auditd-only run correctly marks it blind (and the blind cap floors the
  verdict at `inconclusive`, never `benign`).
- `match:` — the predicate block. Only the ops in
  `data_plane/predicates.py:OPS` are allowed
  (`eq ne gt ge lt le in contains startswith`). Validate every block with
  `data_plane.predicates.validate_match` before trusting it.

Map the columns onto the NormalizedEvent schema (`telemetry/schema.py`):
`workload_id, ts, event_type, pid, ppid, uid, euid, socket_family,
socket_protocol, process_name, cmdline, module_name, file_path`. If a rule needs
a field outside that schema, that is a schema-extension or adapter decision —
raise it with the user, don't invent a column silently.

Add the pack to `targets.yaml` (disabled by default, like the example) and tune
the `verdict_logic` description. The scoring math itself is fixed in
`harness/finding.py` — you are only declaring weights, tiers, and predicates.

For **needs-bespoke** rules, do not fake them. Either leave them out of this
pass and tell the user, or scaffold a `data_plane/<id>.py` modelled on
`data_plane/cve_2026_31431.py` (which keeps its relational Q4 self-join in
pandas) and hand it to the user to review. Code you write for them is reviewed
by them; code from their repo is never executed.

---

## Phase 5 — Configure evidence access, securely

Now wire up the telemetry/evidence. **Read EVIDENCE-SECURITY.md and walk the
user through it** — do not just set paths. The headline points:

- Evidence is **local-first and read-only**; keep it out of git, the harness
  only reads it. Point `telemetry.local_json_path` / `local_auditd_path` in
  `harness.yaml` at their evidence; confirm the path is contained and the files
  are the format they think.
- If evidence lives in the cloud (S3), use a **scoped, read-only** IAM
  role/profile and named profiles/env — never committed keys. Edit
  `data/s3_manifest.json`, set `aws.profile_name`.
- Re-state the **Tier 2 exfiltration** disclosure in concrete terms for *their*
  data: which provider they plan to use, and therefore where their evidence
  rows go. Help them choose: local Ollama for sensitive data, or redact, or
  Tier-1-only.
- Confirm `findings/`, `logs/`, and `data/*.db` are gitignored so investigation
  output (which embeds evidence rows) is never committed.

Then run one investigation against a small slice of their evidence and read the
report together (`docs/<id>_<run>.md`), so they see the transparency: which
signals fired, which source detected each, which were blind, and the verdict.

---

## Phase 6 — Help them author benchmark test cases

A detection you cannot measure is a detection you cannot trust. Read
TESTCASES.md and help the user build cases under `bench/`:

- **Positive** cases: evidence that contains the attack → expect `exploited` or
  `suspicious`, with the specific `signals_fired`.
- **Negative** cases: benign-but-similar evidence → expect `benign`. These catch
  false positives, which is where most detection pain actually lives.
- **Blind** cases: the exploited signal's only source absent → expect
  `inconclusive` (never `benign`).

Write each as a `bench/cases/<detection>.yaml` entry pointing at a
`bench/evidence/*.json` fixture, then run `python -m bench.runner`. Because Tier
1 is deterministic, a green scorecard is a **model-independent** baseline. Show
them `--tier2` to compare the LLM agent's verdict against that baseline — the
same cases now measure any model or provider they deploy.

---

## Phase 7 — Wrap up

Summarize, for the user to keep:
- Detections onboarded (pack files), and which rules were flagged needs-bespoke.
- The evidence configuration and the security decisions made (especially the
  Tier 2 provider choice).
- The benchmark scorecard and how to re-run it in CI.
- Concrete next steps *only if they asked for direction* — otherwise stop.

Everything you produced is a YAML file in Git. That is the contract: the user
can read it, diff it, review it, and revert it. No black boxes.
