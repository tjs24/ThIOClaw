# Evidence access — security disclosure & secure configuration

Phase 5 of onboarding. Telemetry/evidence is the most sensitive thing the user
will hand the harness: it contains command lines, file paths, usernames, IPs,
and sometimes secrets in process arguments. **Walk the user through every item
below, disclose the implication, then configure for least exposure.** Do not
silently set paths.

## The disclosures (say these out loud)

### 1. Tier 2 sends evidence to your LLM provider — the headline risk
Tier 1 (deterministic scoring) runs entirely on the host; nothing leaves. But
the Tier 2 agent inspects evidence rows and sends them to whatever model
`THIOCLAW_MODEL` points at. With a **hosted** provider (Anthropic, OpenAI,
Bedrock, Vertex), those rows leave the host and may be retained per that
provider's terms.

Help the user choose, by data sensitivity:
- **Sensitive / regulated telemetry** → local **Ollama** (`ollama/...`), so
  evidence never leaves the host; or run **Tier-1-only** (`run_tier2=False` /
  `python -m bench.runner` with no `--tier2`).
- **Redact first** → strip secrets/PII from evidence before Tier 2 sees it.
- **Hosted model is acceptable** → confirm the provider and data-handling terms
  explicitly, and write down that decision.

### 2. We never execute code from the detection repo
ThIOClaw parses rules into a closed predicate vocabulary. It does not import,
eval, or run anything from the user's repo. Clone read-only, shallow, and do not
invoke its build/test tooling. A rule that can't be expressed as data is flagged
for a hand-written scorer the user reviews — never auto-run.

### 3. Evidence is local-first and read-only
The harness only **reads** evidence. Keep it on the analyst host. Confirm:
- `findings/`, `logs/`, and `data/*.db` are gitignored (investigation output
  embeds evidence rows — it must never be committed).
- The evidence files themselves are gitignored or live outside the repo tree.
- The configured path is contained and is the format you think it is (don't
  point an `auditd` source at an osquery JSON and trust the result).

### 4. Cloud evidence → least privilege
If evidence is in S3 (`--raw-telemetry s3`, `data/s3_manifest.json`):
- Use a **scoped, read-only** IAM policy: `s3:GetObject`/`s3:ListBucket` on the
  specific prefix only. No write, no other buckets.
- Auth via a **named profile** (`aws.profile_name` in `harness.yaml`) or env
  vars / instance role — **never commit access keys**. `data/s3_manifest.json`
  holds bucket/region/keys only, no secrets.
- Prefer short-lived credentials (SSO/STS) over long-lived keys.

### 5. Reports are sensitive too
`docs/<id>_<run>.md|.html` and `findings/*.yaml` embed the evidence rows that
fired each signal. Note that `docs/*` is **not** gitignored by default — those
reports must be excluded from commits (the benchmark runner writes its reports
to a temp dir for exactly this reason).

## Secure-config checklist (do these with the user)

- [ ] Decided Tier 2 provider per data sensitivity; recorded the decision.
- [ ] Evidence path set in `harness.yaml`, confirmed contained + correct format.
- [ ] `event_source` matches the evidence (`osquery` | `auditd` | `both`).
- [ ] `findings/`, `logs/`, `data/*.db`, and the evidence files are gitignored.
- [ ] If S3: read-only scoped profile, no committed keys, manifest has no secrets.
- [ ] Ran one small investigation and read the report together — transparency check.
- [ ] Confirmed no secrets/PII will be sent to a hosted model (or accepted it knowingly).
