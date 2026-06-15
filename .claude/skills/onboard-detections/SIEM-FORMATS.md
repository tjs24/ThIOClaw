# SIEM rule formats → ThIOClaw predicates

Baseline reference for Phase 2–4. **Refresh it with a short live search** for the
user's specific platform — these dialects drift, and you want current field
names and current syntax before you translate anything.

The translation target is always the same: a `match:` block of row-local
predicates over the NormalizedEvent schema. The ops are closed
(`eq ne gt ge lt le in contains startswith`). The recurring decision per rule
construct is **row-local field match** (translatable) vs **relational/stateful**
(needs a bespoke data plane). The table below is about making that call fast.

| Platform | Rule shape | Field match → predicate | Relational constructs (flag these) |
|---|---|---|---|
| **Sigma** (YAML, vendor-neutral) | `detection:` `selection:` maps + `condition:` | `field: value` → `eq`; lists → `in`; `field\|contains` → `contains`; `field\|startswith` → `startswith` | `condition` with counts (`| count() > N`), `near`/temporal correlation, `timeframe` |
| **Splunk SPL** | search pipeline | leading `field=value`, `IN(...)`, `field="*x*"` | `stats`/`eventstats`/`tstats`, `transaction`, `join`, `streamstats`, subsearches |
| **Elastic** | Lucene/KQL/EQL/ES\|QL | KQL `field:value`, `field:(a or b)` → `in` | EQL `sequence`/`sample`, ES\|QL `STATS ... BY`, `ENRICH` |
| **Microsoft Sentinel** | KQL analytics rule | `where field == x`, `in (...)`, `has`/`contains` | `summarize`, `join`, `make-series`, `bin()` time windows |
| **Panther** | Python `rule(event)` | `event.get("f") == x`, membership tests | anything touching `cache`/state, `window`, cross-event correlation |
| **Chronicle / Google SecOps** | YARA-L 2.0 | `$e.field = "x"`, `or` lists | `match:` over event vars, `outcome`/`condition` aggregations, multi-event joins |
| **Falco** | YAML `condition` macros | `evt.type=`, `proc.name in (...)`, `fd.name startswith` | stateful macros, rate counters |

## Mapping rules of thumb

- A condition that inspects **one event's fields** → one or more clauses in
  `all:` / `any:`. AND across clauses goes in `all:`; OR goes in `any:`.
- A list membership (`in (a,b,c)`, `field:(a or b)`) → `{op: in, value: [...]}`.
- Substring / wildcard `*x*` → `{op: contains, value: "x"}`. Path/prefix anchors
  (`/tmp/*`, `startswith`) → `{op: startswith, value: [...]}`.
- Numeric thresholds on a single field (`bytes > 1000`, `uid > 0`) →
  `gt/ge/lt/le`. **Aggregations** (`count() > 5`, `sum(bytes) by host`) are NOT
  row-local — flag as needs-bespoke.
- `event_type` restriction (process vs socket vs file vs kernel_module) goes in
  the `match.event_type` key, not a clause.

## When the telemetry itself doesn't fit

If the detection targets a telemetry source ThIOClaw doesn't normalize yet
(Windows EVTX, cloud audit, netflow), the gap is a **TelemetrySource adapter**,
not a predicate. Point the user at `telemetry/sources/osquery.py` and
`auditd.py` as the two-adapter pattern, and at `telemetry/schema.py` for the
target schema. That is a real piece of work — name it honestly rather than
forcing their fields into columns that mean something else.

## Honesty rule

Every translated rule loses something (the SIEM's full context, correlation,
enrichment). Tell the user what each mapping keeps and what it drops. A
faithfully-partial detection that they understand beats a "complete" one that
silently means something different from their production rule.
