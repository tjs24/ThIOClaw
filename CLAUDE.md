# CLAUDE.md — ThIOClaw Project Guide

## Why This Project Exists

Security operations is undergoing a fundamental shift. LLMs are being embedded into detection and response workflows at an accelerating pace — but the way most teams adopt them is **dangerously opaque**. Managed AI features ship as black boxes: you cannot inspect the reasoning, you cannot reproduce a verdict, you cannot version-control the logic, and you cannot evaluate whether the agent actually improved your security posture or just generated convincing-sounding text.

**ThIOClaw exists because engineering-first detection & response workflows demand:**

- **Transparency.** Every reasoning step the LLM takes — every tool call, every piece of evidence it examined, every verdict it reached — must be visible, logged, and auditable. Security teams cannot accept "the AI said so" as a justification for incident response actions. ThIOClaw logs the full agentic trace (tool calls, intermediate results, final verdicts) in structured JSONL and OpenTelemetry spans so that every investigation is fully reconstructable after the fact.

- **Repeatability.** Given the same telemetry input and the same signal rules, ThIOClaw's Tier 1 (deterministic pandas scoring) produces the exact same verdict every time. The LLM is confined to Tier 2 reasoning *on top of* deterministic foundations — it does not control the signal scoring math. This means investigations are reproducible and auditable even if the LLM's behavior varies between runs.

- **Configurability.** Signal rules, weights, verdict thresholds, exploit chain descriptions, and query logic are all defined in version-controlled YAML and Python files — not hidden in a vendor dashboard. Security engineers can tune weights, add new CVE targets, or redefine what "exploited" means by editing a YAML file and committing the change. The LLM's system prompt, available tools, and behavioral constraints are all source code.

- **Version Control.** Every component of the investigation pipeline — from the signal rules (`signals/CVE-*.yaml`) to the data plane analysis logic (`data_plane/cve_*.py`) to the agent's system prompt (`scripts/thioclaw_agent/prompts.py`) — lives in Git. Changes to detection logic produce clean diffs. Teams can review, approve, and roll back changes to their threat-hunting workflows using the same engineering practices they use for production code.

- **Measurability of Agentic Workflows.** This is the hardest problem and the core reason ThIOClaw exists. When you give an LLM agent tools and autonomy, how do you know it's actually making good decisions? ThIOClaw provides the scaffolding to answer this: deterministic Tier 1 scoring as a baseline, structured Tier 2 agent traces for comparison, Human-In-The-Loop (HITL) approval gates for high-impact actions, and Prometheus metrics tracking agent performance over time. Teams can run the same investigation with different models, different prompts, or different tool configurations and objectively compare outcomes.

**This project is for security teams who want engineering control and observability as they adopt LLM-powered SecOps.** It is not a product — it is a harness, a workbench, and an evaluation framework. It is designed to be forked, extended, and adapted to any vulnerability or threat-hunting workflow.

---

## Architecture Overview

ThIOClaw separates concerns into a **Control Plane** (LLM agent reasoning) and a **Data Plane** (deterministic telemetry analysis), connected by a typed interface (`tier1.json`).

```
┌──────────────────────────────────────────────────────────────────────┐
│                        ORCHESTRATOR (harness/)                       │
│  harness.yaml + targets.yaml → config → run_cycle() → ThreadPool    │
└──────────────┬───────────────────────────────────────────────────────┘
               │ importlib.import_module(target.script)
               ▼
┌──────────────────────────────────────────────────────────────────────┐
│                    DATA PLANE (data_plane/)                           │
│  <cve_id>.py                                                         │
│  ├── Load telemetry (Local/S3/API)                                   │
│  ├── Deterministic signal scoring (e.g. Pandas)                      │
│  ├── Tier 1 deterministic verdict                                    │
│  ├── Write tier1.json                                                │
│  └── Invoke ThIOClaw Tier 2 agent (subprocess)                              │
└──────────────┬───────────────────────────────────────────────────────┘
               │ scripts/thioclaw.py investigate --tier1-results ...
               ▼
┌──────────────────────────────────────────────────────────────────────┐
│                 CONTROL PLANE (scripts/thioclaw_agent/)               │
│  ThIOClawAgent (agent.py)                                            │
│  ├── System prompt (prompts.py)                                      │
│  ├── Tool definitions (tools.py)                                     │
│  │   ├── get_tier1_summary        → reads tier1.json                 │
│  │   ├── get_cve_theoretical_path → reads signals YAML               │
│  │   ├── get_exploit_evidence     → fetches raw telemetry rows       │
│  │   ├── propose_query_execution  → HITL approval gate               │
│  │   └── submit_verdict           → final output                     │
│  └── Agentic loop (max 15 turns, Ollama local LLM)                   │
└──────────────┬───────────────────────────────────────────────────────┘
               │ verdict dict
               ▼
┌──────────────────────────────────────────────────────────────────────┐
│                      OUTPUT & OBSERVABILITY                          │
│  ├── findings/{run_id}_finding.yaml    (machine-readable)            │
│  ├── findings/{run_id}_tier1.json      (deterministic signals)       │
│  ├── docs/{CVE}_{run_id}.md + .html    (human-readable reports)      │
│  ├── logs/agent_runs.jsonl             (structured event log)        │
│  ├── Prometheus metrics (:9090)        (operational dashboards)      │
│  └── OpenTelemetry traces              (distributed tracing)         │
└──────────────────────────────────────────────────────────────────────┘
```

---

## Key Concepts

### Tier 1: Deterministic Signal Scoring
The Data Plane runs deterministic queries against raw telemetry and scores them using weighted rules defined in `signals/<CVE-ID>.yaml`. This produces a **deterministic** verdict that is reproducible and auditable. No LLM is involved.

### Telemetry Source Independence
The Data Plane is **source-agnostic** at the scoring layer — it consumes normalized pandas DataFrames regardless of where the events came from. Two collector formats are first-class today:
- **osquery** (default) — `process_events`, `socket_events`, `kernel_module_events`, `file_events` tables, normalized into `data/sample_events.json`-shaped JSON.
- **auditd** — Linux kernel audit subsystem via `auditctl` rules + `ausearch`/`auparse`. Mirror Sigma rules ship in [SigmaHQ/sigma#6052](https://github.com/SigmaHQ/sigma/pull/6052); end-to-end replication runbook at `runbooks/CVE-2026-31431_sigma_validation.md`.

Selected via `telemetry.event_source: osquery | auditd | both` in `harness.yaml`. Per-signal source support is declared on each rule in `signals/<CVE-ID>.yaml` via `supported_sources:`. An auditd ingester that normalizes raw `audit.log` into the same DataFrame schema is on the roadmap (not yet implemented) — until then, `event_source: auditd` is a documentation contract, not a runtime path.

### Tier 2: LLM Agentic Reasoning
The Control Plane (ThIOClaw agent) receives the Tier 1 results and uses an LLM (via Ollama) to perform deeper reasoning. It can request additional evidence, correlate signals against the theoretical exploit chain, and propose new queries — but it must go through the analyst for approval.

### Detection-as-data & the shared Tier 1 pipeline
A detection does not have to be hand-written pandas. `data_plane/generic.py` scores a detection straight from its `signals/<id>.yaml` `match:` blocks using a **closed** predicate vocabulary in `data_plane/predicates.py` (`eq ne gt ge lt le in contains startswith`). This is what makes ThIOClaw adoptable by D&R engineers who bring their own SIEM rules — and it is the secure choice: no code from a third-party detection repo is ever executed. Row-local field matches map to predicates; relational rules (self-joins, sequences, aggregations) stay a bespoke data plane like `data_plane/cve_2026_31431.py`.

Both styles share `data_plane/pipeline.py` (`run_tier1_pipeline`), which owns the ingest → per-source score → reconcile → blind-cap → `Finding` → Tier 2 → report path. A data-plane target supplies only a `score_frame` callable; everything auditable (provenance, the blind cap, the contract) lives in the one pipeline.

### Onboarding & benchmarking
- `.claude/skills/onboard-detections/` — the guided onboarding skill (interview → research SIEM format → read repo → map to a pack → configure evidence securely → author benchmark cases). Auto-discovered in Claude Code.
- `bench/` — labelled evidence fixtures + expected Tier 1 verdicts. `python -m bench.runner` prints a deterministic, model-independent scorecard; `--tier2` compares the LLM agent's verdict to that ground truth. This is the seam for evaluating the agent independently of which LLM backs it.

### Human-In-The-Loop (HITL)
When the agent calls `propose_query_execution`, execution pauses and the analyst sees the rationale, performance impact, and proposed query in the terminal. The analyst must approve execution. After seeing results, they must approve any updates to the signature SQL files. The LLM cannot autonomously modify detection logic.

---

## Project Structure

```
ThIOClaw/
├── CLAUDE.md                          # This file
├── README.md                          # User-facing setup and usage guide
├── harness.yaml                       # Main harness configuration
├── targets.yaml                       # CVE investigation targets
├── requirements.txt                   # Python dependencies
│
├── harness/                           # Orchestrator (entry point)
│   ├── orchestrator.py                #   CLI + run loop + concurrent dispatch
│   ├── config.py                      #   Typed dataclasses from YAML
│   └── ingester.py                    #   CSV → SQLite inventory ingestion
│
├── data_plane/                        # Modular Data Plane scripts
│   └── <cve_id>.py                    #   CVE-specific investigation logic
│
├── scripts/                           # LLM Control Plane
│   ├── thioclaw.py                    #   CLI wrapper for the agent
│   └── thioclaw_agent/
│       ├── agent.py                   #   Agentic loop (Ollama + tool calling)
│       ├── prompts.py                 #   System prompt
│       └── tools.py                   #   Tool definitions + implementations
│
├── signals/                           # Signal rule definitions (YAML)
│   └── CVE-2026-31431.yaml            #   Rules, weights, exploit chain context
│
├── queries/                           # Reference Detection Queries (e.g., SQL, KQL)
│   └── CVE-2026-31431/               #   Example query files
│
├── observability/                     # OpenTelemetry + structured logging
│   ├── logger.py                      #   Thread-safe JSONL structured logger
│   ├── metrics.py                     #   Prometheus metrics via OTel
│   └── traces.py                      #   OTel trace context helpers
│
├── data/                              # Sample telemetry and inventory
│   ├── sample_events.json             #   9 events simulating a full exploit
│   ├── sample_inventory.csv           #   8 workloads with mixed statuses
│   └── s3_manifest.json               #   S3 bucket config (no secrets)
│
├── findings/                          # Output (gitignored except .gitkeep)
├── docs/                              # Per-run Markdown + HTML reports
├── logs/                              # Structured logs (gitignored)
└── tests/                             # Unit tests
    ├── test_ingester.py               #   InventoryIngester tests
    └── test_signal_detection.py       #   Tier 1 signal scoring tests
```

---

## How to Add a New CVE Target

1. **Define the target** in `targets.yaml`:
   ```yaml
   - cve_id: CVE-YYYY-NNNNN
     description: "Short description"
     script: data_plane.cve_yyyy_nnnnn
     signals_file: signals/CVE-YYYY-NNNNN.yaml
     priority: high
     enabled: true
     trigger_assessments:
       - vulnerable_or_not_confirmed_fixed
   ```

2. **Create signal rules** at `signals/CVE-YYYY-NNNNN.yaml` with weighted rules and an `agent_context` block describing the exploit chain for the LLM.

3. **Write the data plane script** at `data_plane/<cve_id>.py`. It must export a `run_investigation()` function matching the standard signature. Implement queries (e.g. pandas) specific to the vulnerability's telemetry fingerprint.

4. **Add reference queries** to `queries/<CVE-ID>/` for documentation and HITL query proposals.

---

## Running the Harness

```bash
# Setup
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# Start Ollama (separate terminal)
ollama serve && ollama pull llama3.1:8b

# Single investigation cycle
python -m harness.orchestrator --raw-telemetry local --once

# Investigate a specific CVE
python -m harness.orchestrator --cve CVE-2026-31431 --once

# Continuous monitoring loop (runs every 300s)
python -m harness.orchestrator --raw-telemetry local

# Run tests
pytest tests/ -v --cov=harness --cov=observability --cov-report=term-missing
```

### Environment Variables

| Variable | Default | Purpose |
|---|---|---|
| `THIOCLAW_MODEL` | `ollama/llama3.1:8b` | Which LLM the agent uses |
| `THIOCLAW_BASE_URL` | `http://localhost:11434` | The API endpoint for the LLM |

---

## Observability Stack

| Layer | Implementation | Location |
|---|---|---|
| Structured logs | Thread-safe JSONL writer | `logs/agent_runs.jsonl` |
| Metrics | OTel → Prometheus scrape endpoint | `http://localhost:9090/metrics` |
| Traces | OTel spans (stdout or OTLP gRPC) | Configured in `harness.yaml` |

### Key Metrics Exported

- `thioclaw_run_total` — investigation runs by CVE and status
- `thioclaw_run_duration_ms` — investigation duration histogram
- `thioclaw_workloads_matched` — vulnerable workloads found per CVE
- `thioclaw_findings_total` — findings by CVE and verdict
- `thioclaw_tier1_signals_matched` — individual signal fire counts

---

## Design Decisions

### Why modular Python scripts instead of Jupyter notebooks?
The data plane was originally implemented as Jupyter notebooks executed via Papermill. We migrated to pure Python scripts because: (1) clean git diffs for version-controlled detection logic, (2) standard `pytest` unit testing of individual query functions, (3) dramatically faster execution without kernel startup overhead, and (4) deployment flexibility (Docker, Lambda, stream processors).

### Why LiteLLM instead of raw SDKs?
The control plane uses the LiteLLM library because it provides a single, unified interface to 100+ LLM providers. Instead of writing separate code paths for Anthropic, OpenAI, and Ollama, we write one tool-calling loop. Teams can default to Ollama for complete privacy (telemetry never leaves the host), but easily swap to Claude 3.5 Sonnet or GPT-4o via the `THIOCLAW_MODEL` environment variable.

### Why separate Tier 1 and Tier 2?
Deterministic signal scoring (Tier 1) provides a reproducible, auditable baseline that works even if the LLM is unavailable or produces nonsense. The LLM (Tier 2) adds reasoning depth but cannot override the math. This layered architecture lets teams measure what the LLM actually contributes versus deterministic rules alone.

### Why HITL gates on query execution?
An LLM proposing to run arbitrary queries against production telemetry is a potential performance and security risk. The HITL approval flow forces the agent to articulate *why* it needs the query and *what the cost is*, giving the analyst veto power. If the query produces useful results, the analyst can approve updating the signature file — creating a human-supervised feedback loop that improves detection logic over time.

---

## Common Development Tasks

### Editing the agent's behavior
Modify `scripts/thioclaw_agent/prompts.py` (system prompt) and `scripts/thioclaw_agent/tools.py` (available tools). The agent's reasoning loop is in `agent.py`.

### Tuning signal weights
Edit `signals/<CVE-ID>.yaml`. Weights and verdict thresholds are defined there and consumed by the data plane script.

### Adding a new agent tool
1. Add the tool schema to `AVAILABLE_TOOLS` in `tools.py`
2. Implement the Python function in `tools.py`
3. Add the dispatch case in `agent.py`'s agentic loop
4. Update `prompts.py` to instruct the LLM on when to use it

### Swapping the LLM model
```bash
# Local Ollama
export THIOCLAW_MODEL="ollama/qwen2.5:7b"

# Anthropic
export ANTHROPIC_API_KEY="sk-ant-..."
export THIOCLAW_MODEL="claude-3-5-sonnet-20241022"
```

---

## Known Limitations

- The HITL `propose_query_execution` tool currently uses a mock execution backend. Real SQL/pandas execution against live telemetry is not yet wired up.
- One bespoke CVE target (CVE-2026-31431) and one example generic detection (DET-2026-0001) ship as references. New row-local detections onboard as data (YAML predicates); relational ones still need a bespoke data plane script.
- The Tier 2 agent runs without OTel span instrumentation — `get_tracer()` is a no-op shim in each agent. Real distributed tracing is not wired up; the metrics + structured-log layers are.
