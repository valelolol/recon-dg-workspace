
# RECON-DG — December 8 Rehearsal Checklist

**Owner:** Aliyan Javed
**Week:** 10 — Demo Validation
**Rehearsal date:** December 8, 2026
**Presentation date:** December 9, 2026
**Status:** Checkpoint run 2026-11-27 complete — 10/10 (100%): C08 verified with the local model (`OPENAI_MAX_TOKENS=1024`), C09 and C10 verified on a sandbox copy of the controlled project; final rehearsal runbook finalized 2026-11-29 (§ 4 — every command verified end-to-end on a fresh disposable copy, including the full remediation flow propose → apply → verify; post-fix systemic risk corrected to 1.894); final rehearsal pending December 8

## 1. Purpose

Validate that the RECON-DG prototype is ready for the December 9 interim presentation.

The demonstration covers the security analysis workflow from dependency scanning through vulnerability findings, risk analysis, dashboard visualization, AI-assisted explanations, human approval, and verification.

This is an interim prototype demonstration, not a claim that the complete application is finished.

## 2. Prerequisites

- RECON-DG repository is available.
- Python and required project dependencies are installed.
- The committed standard-library dashboard can be generated and opened.
- A controlled demonstration project or clearly labeled synthetic fixture is available.
- Demo findings include the fields required by the dashboard, including `severity_score`.
- API credentials, if needed, are configured through environment variables.
- No credentials or secrets appear in demonstration output.

## 3. Rehearsal Checkpoints

Record PASS, FAIL, or BLOCKED for each checkpoint after testing.

| ID | Checkpoint | Expected result | Status |
|----|------------|-----------------|--------|
| C01 | Scan a controlled project | Dependency inventory is generated successfully | PASS (2026-11-27) |
| C02 | Display OSV vulnerability findings | Findings include evidence-backed identifiers, affected packages, and available severity values | PASS (2026-11-27) |
| C03 | Generate dependency graph | Graph represents actual dependency relationships without fabricated edges | PASS (2026-11-27) |
| C04 | Display systemic risk | Calculated risk is shown when available; otherwise an explicit unavailable state is shown | PASS (2026-11-27) |
| C05 | Open the standard-library dashboard | Dashboard renders the committed report without errors | PASS (2026-11-27) |
| C06 | Test package search and severity filtering | Package search and numeric severity thresholds filter displayed findings correctly | PASS (2026-11-27) |
| C07 | Demonstrate deterministic AI fallback | With `--model OFF`, deterministic explanations are available without external AI credentials | PASS (2026-11-27) |
| C08 | Demonstrate optional AI explanation | Configured provider produces an explanation, or the unavailable service is clearly disclosed | PASS (2026-11-27, verified) — local model produces explanations with `OPENAI_MAX_TOKENS=1024` (default `max_tokens=256` falls back to deterministic for this reasoning model) |
| C09 | Demonstrate bounded fix and human approval | A bounded fix proposal is shown; no patch is applied without explicit approval | PASS (2026-11-27, sandbox) |
| C10 | Verify rescan and results | A rescan shows verified changes, or unsupported functionality is clearly identified as pending | PASS (2026-11-27, sandbox) |

## 4. Final Rehearsal Runbook (December 8, 2026)

**Scope rules — do not deviate:**

- The original controlled project (`examples/controlled-project/`, untracked local work) is the "before" state. Do not modify, patch, or re-lock it. All remediation runs on a disposable copy.
- Do not change code, do not commit or push, do not delete the controlled project. The scan (Step 1) and pipeline (Step 2) regenerate the derived artifacts `osvscan.json` and `report.json` — they are reproducible (the 2026-11-29 fresh scan is semantically identical to the committed scan: same 36 advisory entries, no database drift) and are never hand-edited. The manifest and lockfile must not be touched.
- Use only the scanner-supported fixed version (`pyyaml 5.4`, the highest version the OSV scan marks as fixed) and the explicit approval line `APPROVED pyyaml==5.4`. Do not invent approvals or fixed versions.
- All `python -m src.*` commands must be run from the repo root (`/home/vale/projects/recon-dg-workspace`): the `src` package is not importable from inside `examples/controlled-project/` or the scratch copy (`ModuleNotFoundError: No module named 'src'` — verified 2026-11-29).
- The OSV database updates continuously. If the December 8 scan returns different counts than the 2026-11-27/29 baseline, present the live numbers (they are still real scan results) — never present stale numbers as live.
- Only verified results are presented as confirmed; everything else is labeled as pending.

### 4.1 Windows side (PowerShell)

1. Open PowerShell on the Windows machine.
2. Start the SSH tunnel to the VM and keep it open for the whole dashboard segment:

   ```powershell
   ssh -L 8765:127.0.0.1:8765 vale@vale-llm
   ```

3. Dashboard URL on Windows: `http://127.0.0.1:8765`
4. (Tunnel not verified in this session — confirm the tunnel works before the rehearsal; if it fails, open the dashboard directly on the VM at `http://127.0.0.1:8765`.)

### 4.2 VM preflight (vale-llm)

```bash
hostname
# → vale-llm
cd /home/vale/projects/recon-dg-workspace
git branch
# → feat/inventory-report
git status --short examples/controlled-project/
# → ?? examples/controlled-project/ (untracked local work — do not modify)
.venv/bin/python --version
# → Python 3.14.4
which osv-scanner
# → /home/vale/.local/bin/osv-scanner
```

Confirm the "before" state is still intact (unpatched original):

```bash
.venv/bin/python -c "import json; print(json.load(open('examples/controlled-project/report.json'))['remediation']['verification']['status'])"
# → not_run
```

### 4.3 Step 1 — Clean OSV scan

```bash
cd examples/controlled-project
osv-scanner scan uv.lock --format json > osvscan.json
```

Expected (verified 2026-11-27 / 2026-11-29):

- Exit code 1 (findings present).
- 3 packages with findings: pyyaml 5.1 (6), requests 2.28.0 (8), urllib3 1.21.1 (22) — 36 advisory entries; the lockfile contains 7 packages in total.
- The pipeline collapses aliases into 18 unique findings.

Fallback: if the scanner is unavailable, use the committed scan `examples/controlled-project/osvscan.json` and disclose that fact. A synthetic fixture is only acceptable if clearly labeled **SYNTHETIC / DEMO ONLY**.

### 4.4 Step 2 — Pipeline → report

```bash
cd ..
.venv/bin/python -m src.pipeline --lock examples/controlled-project/uv.lock \
    --osv examples/controlled-project/osvscan.json \
    --report examples/controlled-project/report.json
```

Expected (verified 2026-11-27 / 2026-11-29):

- Topology status `known`; 7 nodes / 7 edges; no unresolved packages.
- 18 findings; 8 high/critical.
- PHEI 6.000 (topology-only); systemic risk 2.264 (severity-aware).
- Remediation verification status: `not_run` (before state).

### 4.5 Step 3 — Dashboard

```bash
# (already at repo root after step 2; `src` is only importable from here)
.venv/bin/python -m src.web --report examples/controlled-project/report.json --port 8765
```

Expected (verified in a real browser, 2026-11-27 / 2026-11-29):

- Served at `127.0.0.1:8765`; reachable from Windows at `http://127.0.0.1:8765` through the SSH tunnel.
- Findings table: 18 findings with advisory IDs and CVSS scores; topology 7 nodes / 7 edges; PHEI 6.000 + systemic risk 2.264.
- Search `pyyaml` → 3/18; severity ≥ 7.0 → 8/18; ≥ 9.0 → 4/18; the counter updates to the filtered count.
- Stop the dashboard server after the segment.

### 4.6 Step 4 — Security explanations

**Deterministic mode (default, always available — no credentials needed):**

```bash
.venv/bin/python -m src.web --report examples/controlled-project/report.json --port 8765
# --model OFF is the default
```

Expected: 18 deterministic explanations; subtitle "no LLM supplied"; footer "Source: 0 model, 18 deterministic".

**Optional model mode (local model server must be running):**

Local model: `Ternary-Bonsai-2.5-27B-PTQ1_0-mtp.gguf` served by `llama-server` at `127.0.0.1:5802`. Credentials come from the environment only — never written to files, never echoed:

```bash
export OPENAI_BASE_URL=http://127.0.0.1:5802
export OPENAI_API_KEY="<from environment only>"
export OPENAI_MAX_TOKENS=1024
.venv/bin/python -m src.web --report examples/controlled-project/report.json --port 8765 --model ON
```

Expected (verified 2026-11-29, fresh 18-finding run): **17 model explanations + 1 deterministic fallback** (pyyaml 5.1 / PYSEC-2021-142). Evidence: `docs/demo-validation/rehearsal-2026-11-29/model_explanations_1024_t90.json`.

Important: the model is a reasoning model — it spends the token budget on `reasoning_content`. With the current server configuration, `max_tokens=256` (default) and `max_tokens=512` both fall back to deterministic; `OPENAI_MAX_TOKENS=1024` is the minimum that yields model output (verified 2026-11-29).

### 4.7 Step 5 — Remediation (disposable copy only)

```bash
# Create a disposable copy — the original controlled project is not touched
cp -a examples/controlled-project /home/vale/.hermes/cache/scratch/recon-dg-rehearsal-dec8

# All commands below run from the repo root with absolute paths:
# `src` is only importable from the repo root (verified 2026-11-29), and the
# scratch copy is not a Python package.
S=/home/vale/.hermes/cache/scratch/recon-dg-rehearsal-dec8

# 1) Propose a bounded fix
.venv/bin/python -m src.remediation propose \
    --manifest $S/pyproject.toml --osv $S/osvscan.json --lock $S/uv.lock --out $S/proposal.json
# → Proposed: pyyaml 5.1 -> 5.4 (highest version the scanner marks as fixed)
#   fixes 6 advisories: PYSEC-2020-176, PYSEC-2020-96, PYSEC-2021-142,
#   GHSA-3pqx-4fqf-j49f, GHSA-6757-jp84-gxfx, GHSA-8q59-q68h-6hv4
#   manifest diff shown before application: "PyYAML==5.1" -> "PyYAML==5.4"

# 2) Approval gate — must fail without an approval file
.venv/bin/python -m src.remediation apply --proposal $S/proposal.json
# → exit code 2: "error: the following arguments are required: --approval"

# 3) Write the explicit approval (scanner-supported fixed version only)
echo 'APPROVED pyyaml==5.4' > $S/approval.txt

# 4) Apply
.venv/bin/python -m src.remediation apply --proposal $S/proposal.json --approval $S/approval.txt
# → manifest updated (PyYAML==5.1 -> PyYAML==5.4); uv.lock backed up to uv.lock.orig;
#   lockfile regenerated via `uv lock` (network access required)

# 5) Verify — real osv-scanner rescan of the regenerated lockfile
.venv/bin/python -m src.remediation verify \
    --lock $S/uv.lock --before-osv $S/osvscan.json --report $S/report.json
# → verification status: verified; new=0, resolved=6, unchanged=30, regressed=0
#   (the 30 unchanged are the requests 2.28.0 and urllib3 1.21.1 advisories, not patched)

# 6) Clean up the disposable copy
rm -rf /home/vale/.hermes/cache/scratch/recon-dg-rehearsal-dec8
```

**Expected before/after counts (before: original project, unpatched; after: patched disposable copy — verified on the sandbox run 2026-11-27, re-verified end-to-end 2026-11-29):**

| Metric | Before | After |
|---|---|---|
| Unique findings (report) | 18 | 15 (the 3 pyyaml findings resolve; derived from the verified rescan) |
| Raw advisory entries | 36 | 30 |
| High/critical findings | 8 | 5 (the 3 high pyyaml findings resolve; derived from the verified rescan) |
| PHEI | 6.000 | 6.000 (topology unchanged) |
| Systemic risk (severity-aware) | 2.264 | 1.894 (the 3 high pyyaml findings resolve, so the severity-aware score drops) |
| Verification status | `not_run` | `verified` |
| Rescan deltas | — | new=0, resolved=6, unchanged=30, regressed=0 |

### 4.8 Test runs (before the demo, on the VM)

```bash
.venv/bin/python -m pytest tests/test_dashboard.py -q
# → 20 passed
.venv/bin/python -m pytest tests/ -q
# → 322 passed, 7 skipped, 29 subtests passed (the 7 skips are pre-existing in
#    tests/test_e2e_risk.py: missing fixtures/loader — skips are not passes)
```

### 4.9 Fallbacks

| Problem | Fallback |
|---------|----------|
| Controlled project unavailable | Use the committed scan plus a clearly labeled synthetic fixture (SYNTHETIC / DEMO ONLY) |
| OSV-Scanner unavailable | Use the committed `examples/controlled-project/osvscan.json` and disclose it |
| Dashboard fails to render | Inspect the report JSON and document the failure; do not claim a passing C05/C06 |
| Systemic risk cannot be calculated | Show the unavailable state; do not invent a score |
| Local model unavailable or times out | Show deterministic explanations (`--model OFF`); disclose the model fallback count |
| `OPENAI_MAX_TOKENS=1024` falls back | Fall back to `--model OFF` deterministic mode; do not present partial model output as a full model explanation |
| Patch-and-rescan unavailable | Show the bounded proposal (pyyaml 5.1 → 5.4) plus the sandbox verification evidence; mark live verification as pending |
| Docker unavailable | Continue without Docker; it is outside Week 10 scope |

## 5. Validation Rules

- Use only real, evidence-backed vulnerability identifiers for real projects.
- Label all synthetic fixtures as **SYNTHETIC / DEMO ONLY**.
- Never present fixture findings as real-project findings.
- Never fabricate dependency edges, severity scores, or scan results.
- Do not expose API keys or other credentials.
- Do not automatically apply patches without explicit human approval.
- Do not claim that a fix succeeded unless a rescan verifies the result.
- If an external AI service is unavailable, demonstrate the deterministic fallback.
- If systemic risk cannot be calculated, display its unavailable state rather than inventing a score.

## 6. Pass/Fail Calculation

Acceptance target: at least 80% of checkpoints must PASS.

Total checkpoints: 10

Passing checkpoints: 10 (2026-11-27 checkpoint run; C09 and C10 verified on a sandbox copy of the controlled project, C08 verified with the local model — to be re-confirmed at the December 8 rehearsal)

Failing checkpoints: 0 (2026-11-27 run)

Blocked checkpoints: 0 (2026-11-27 run)

Not run: 0 (2026-11-27 run)

Pass rate = (PASS checkpoints / 10) × 100

Minimum passing checkpoints required: 8

**Overall result:** 100% (10/10) — meets the 80% acceptance threshold as of the 2026-11-27 run; C08 (optional AI explanation) verified — the local model produces explanations with `OPENAI_MAX_TOKENS=1024` (default `max_tokens=256` falls back to deterministic for this reasoning model). Final decision pending the December 8 rehearsal.

Blocked and failed checkpoints do not count as passing.

## 7. Fallback Procedures

| Problem | Fallback |
|---------|----------|
| Controlled vulnerable project unavailable | Use a clearly labeled synthetic fixture |
| Dashboard fails to render | Inspect the generated report JSON and document the failure |
| Systemic risk cannot be calculated | Show the unavailable result without inventing a score |
| External AI service unavailable | Demonstrate deterministic explanations using `--model OFF` |
| Patch-and-rescan workflow unavailable | Show the bounded patch proposal and mark live verification as pending |
| Docker unavailable | Continue without Docker; it is outside Week 10 scope |

## 8. Rehearsal Evidence

Record the following after executing the checklist:

- Git commit or branch tested: `feat/inventory-report`, HEAD `44643be` (working tree, uncommitted)
- Python version: 3.14.4 (`.venv`)
- Dashboard report used: `examples/controlled-project/report.json`
- Fixture or controlled project: `examples/controlled-project/` (real `uv.lock` + real OSV scan; not a synthetic fixture)
- Commands executed:
  - `uv lock`
  - `osv-scanner scan uv.lock --format json > osvscan.json` (exit 1; 7 packages scanned; 18 findings)
  - `.venv/bin/python -m src.pipeline --lock examples/controlled-project/uv.lock --osv examples/controlled-project/osvscan.json --report examples/controlled-project/report.json` (run from the repo root)
  - `.venv/bin/python -m src.web --report examples/controlled-project/report.json --port 8765`
  - `.venv/bin/python -m pytest tests/test_dashboard.py -q` → 20 passed
  - `.venv/bin/python -m pytest tests/ -q` → 322 passed, 7 skipped, 29 subtests passed (the 7 skips are pre-existing in `tests/test_e2e_risk.py`: missing fixtures/loader)
- Screenshots or output evidence: browser session — findings/topology/risk cards rendered; search `pyyaml` → 3/18; severity ≥ 7.0 → 8/18; ≥ 9.0 → 4/18; 18 deterministic explanations rendered ("no LLM supplied"; "Source: 0 model, 18 deterministic"). Dashboard server stopped after the run.
- Failed or blocked checkpoints: none (2026-11-27 run).
- Issues requiring team attention:
  - C08: optional AI explanation verified (2026-11-27) — the local model (Ternary-Bonsai-2.5-27B MTP) produces per-finding explanations, but requires `OPENAI_MAX_TOKENS=1024` to emit content; the default `max_tokens=256` falls back to deterministic for this reasoning model. The deterministic fallback (Step 7) remains the safe default.
  - Live patch-and-rescan on the real controlled project: verified only on a sandbox copy (2026-11-27); the December 8 rehearsal decides whether the live demo applies the approved patch to the real project with explicit human approval, or presents the proposal plus the sandbox verification evidence.
  - `docs/fixtures/report-fixture-demo.json` has the known schema mismatch (`id`/`package`/`severity` vs. the dashboard's `vulnerability_id`/`package_name`/`severity_score`); the fixture was not modified — open team decision.
  - The 7 skipped tests in `tests/test_e2e_risk.py` remain skipped (missing fixtures/loader). Skips are not passes.

## 9. Final Decision

- [ ] At least 8 of 10 checkpoints PASS.
- [ ] Demo script has no more than 10 steps.
- [ ] Every demo step includes an expected output.
- [ ] Synthetic fixtures are clearly labeled.
- [ ] No credentials are exposed.
- [ ] Unverified functionality is identified as pending.
- [ ] The team has reviewed outstanding blockers.

**Rehearsal decision:** PENDING

**Notes:** Complete this section after actual validation. Do not mark checkpoints as passing before they have been tested.

## Week 10 Validation Results — November 13, 2026

**Tester:** Aliyan Javed
**Branch:** feat/aliyan-w10-demo-validation
**Test environment:** Windows, Python 3.13
**Test data:** SYNTHETIC / DEMO ONLY

### Automated Tests

- Dashboard pytest suite: PASS (13/13)
- Git whitespace check: PASS (`git diff --check`)

### Manual Dashboard Validation

| Test | Result | Evidence |
|---|---|---|
| Dashboard launches locally | PASS | Served at 127.0.0.1:8765 |
| Demonstration report loads | PASS | 89 fixture findings |
| Package names display | PASS | pyyaml, urllib3, requests |
| Package search | PASS | Searching pyyaml displays matching findings |
| Numeric severity filter | PASS | 9+ displayed 18 of 89 findings |
| Unknown-only filter | PASS | Known-severity findings hidden |
| Filtered findings counter | PASS | Heading updates to 18 of 89 |
| Deterministic explanations | PASS | Displayed with --model OFF |
| Systemic risk status | PASS | Unreported when no score is supplied |

### Fixture Compatibility Issue

The committed demonstration fixture uses `package`, while the
dashboard expects `package_name`.

A temporary local report named `w10-demo-report.json` was created
with the required package_name fields.

The original fixture was not modified.

### Remaining Validation

- Live dependency scanning: NOT TESTED
- Complete dependency graph accuracy: NOT TESTED
- Optional external AI provider: NOT TESTED
- Human approval workflow: NOT TESTED
- Patch-and-rescan verification: NOT TESTED

**December 8 final rehearsal:** PENDING

These preliminary tests do not constitute final rehearsal acceptance.

## Week 11 Validation Run — November 27, 2026

**Tester:** Vale
**Branch:** `feat/inventory-report` (working tree, uncommitted; HEAD `44643be`)
**Test environment:** Linux, Python 3.14.4 (`.venv`)
**Test data:** Real controlled project (`examples/controlled-project/`), real OSV scan of `uv.lock` — not a synthetic fixture

### Automated Tests

- Dashboard pytest suite: PASS (20/20)
- Full suite: PASS (322 passed, 7 skipped, 29 subtests passed)
- The 7 skips are pre-existing in `tests/test_e2e_risk.py` (missing fixtures/loader). Skips are not passes.

### Controlled-Project Run

| Command | Result |
|---|---|
| `uv lock` | Lockfile regenerated (7 packages) |
| `osv-scanner scan uv.lock --format json > osvscan.json` | Exit code 1 (findings present); 7 packages scanned; 18 findings |
| `.venv/bin/python -m src.pipeline --lock examples/controlled-project/uv.lock --osv examples/controlled-project/osvscan.json --report examples/controlled-project/report.json` (repo root) | Known topology; 7 nodes / 7 edges; 18 findings; 8 high/critical; PHEI 6.000 (topology-only); systemic risk 2.264 (severity-aware) |
| `.venv/bin/python -m src.web --report examples/controlled-project/report.json --port 8765` | Served; verified in a real browser; server stopped after the run |

### Manual Dashboard Validation

| Test | Result | Evidence |
|---|---|---|
| Dashboard launches locally | PASS | Served at 127.0.0.1:8765 |
| Findings table display | PASS | 18 findings with advisory IDs + CVSS |
| Topology display | PASS | 7 nodes / 7 edges, "known" |
| Systemic risk cards | PASS | PHEI 6.000 + systemic risk 2.264 |
| Package search | PASS | pyyaml → 3/18 |
| Numeric severity filter | PASS | ≥ 7.0 → 8/18; ≥ 9.0 → 4/18 |
| Filtered findings counter | PASS | Heading updates to the filtered count |
| Deterministic explanations | PASS | 18 deterministic explanations; "no LLM supplied"; "Source: 0 model, 18 deterministic" |

### Remaining Validation (December 8 Rehearsal)

- Optional external AI provider: VERIFIED (2026-11-27) — the local model (Ternary-Bonsai-2.5-27B MTP) produces per-finding explanations with `OPENAI_MAX_TOKENS=1024` (default `max_tokens=256` falls back to deterministic for this reasoning model)
- Live patch-and-rescan on the real controlled project: PENDING — the full propose → approve → apply → rescan → verify workflow is verified on a sandbox copy (see below); the live demonstration requires explicit human approval
- The 7 skipped tests in `tests/test_e2e_risk.py` remain skipped (missing fixtures/loader)

**December 8 final rehearsal:** PENDING

This run is rehearsal-checkpoint evidence, not final acceptance: the pass rate is 100% (10/10) — C08 (optional AI explanation) verified with the local model (`OPENAI_MAX_TOKENS=1024`); C09 and C10 are verified on a sandbox copy of the controlled project.

### W11 Remediation Workflow Verification (2026-11-27, Vale)

**Goal:** verify the bounded, approval-gated remediation workflow (propose → approve → apply → rescan → compare) on the controlled project, without modifying the original project used as the "before" state for the live demo.

**Method:** sandbox copy of `examples/controlled-project/` at `/home/vale/.hermes/cache/scratch/recon-dg-demo-run`. The original project was not modified.

**Commands and results:**

| Command | Result |
|---|---|
| `python -m src.remediation propose --manifest pyproject.toml --osv osvscan.json --lock uv.lock --out proposal.json` | Proposed: pyyaml 5.1 → 5.4 (highest version the scanner marks as fixed); fixes 6 advisories (PYSEC-2020-176, PYSEC-2020-96, PYSEC-2021-142, GHSA-3pqx-4fqf-j49f, GHSA-6757-jp84-gxfx, GHSA-8q59-q68h-6hv4); manifest diff shown before application |
| `python -m src.remediation apply --proposal proposal.json` (no `--approval` flag) | Exit code 2 — "error: the following arguments are required: --approval" (verified 2026-11-29) |
| `python -m src.remediation apply --proposal proposal.json --approval <missing file>` | Exit code 1 — "error: approval file not found: <path> (explicit approval is required)" (verified 2026-11-29) |
| `python -m src.remediation apply --proposal proposal.json --approval <wrong content>` | Exit code 1 — "error: approval does not match the proposal. Expected exactly: 'APPROVED pyyaml==5.4'. Refusing to apply." (verified 2026-11-29) |
| `echo 'APPROVED pyyaml==5.4' > approval.txt` then `python -m src.remediation apply --proposal proposal.json --approval approval.txt` | Manifest updated (`PyYAML==5.1` → `PyYAML==5.4`); `uv.lock` backed up to `uv.lock.orig`; lockfile regenerated via `uv lock` |
| `python -m src.remediation verify --lock uv.lock --before-osv osvscan.json --report report.json` | Real `osv-scanner` rescan of the regenerated lockfile; report verification status `verified`; new=0, resolved=6, unchanged=30 (requests 2.28.0 and urllib3 1.21.1 remain flagged — they were not patched), regressed=0 |

Note: the commands above are abbreviated for readability; per the § 4 scope rules they are run from the repo root with full paths to the sandbox copy (`src` is not importable from the scratch directory itself).

**Fixed versions** are taken verbatim from the OSV scan's `affected[].ranges[].events` (extraction added to `src/web/osv_normalizer.py`; covered by new tests in `tests/test_osv_normalizer.py`). The rescan is the only source of resolution; a missing or unusable after scan reports `not_run` with no resolution claim.

**Tests:** `tests/test_remediation.py` — 24 passed; full suite — 322 passed, 7 skipped, 29 subtests passed (the 7 skips are pre-existing in `tests/test_e2e_risk.py`).

### C08 Optional AI Explanation Verification (2026-11-27, re-verified 2026-11-29; Vale)

**Goal:** verify the optional AI explanation backend (local OpenAI-compatible model) without touching the deterministic core.

**Setup:** local model `Ternary-Bonsai-2.5-27B-PTQ1_0-mtp.gguf` served by `llama-server` at `127.0.0.1:5802`; the dashboard server ran with `--model ON` and `OPENAI_BASE_URL`/`OPENAI_API_KEY` set from the environment only (credentials never written to files or printed).

**Finding (re-verified 2026-11-29):** the model is a reasoning model — it emits its answer in `reasoning_content`, not `content`. The client (`src/explanation/local_model.py`, `_extract_completion`) reads only `message.content`. With the current server configuration (MTP draft spec + `reasoning_effort=medium`), the token budget is consumed by reasoning before the answer, so the limit must be raised: `max_tokens=256` and `max_tokens=512` both fall back to deterministic, while `max_tokens=1024` yields model output.

**Evidence (real client code path, one real finding, 2026-11-29):**

| Config | `source` | Time |
|---|---|---|
| `max_tokens=256`, timeout 10s (default) | `deterministic` (fallback) | 6.8s |
| `max_tokens=512`, timeout 120s | `deterministic` (fallback) | 6.7s |
| `max_tokens=1024`, timeout 120s | `model` (model output) | 8.1s |

Model output with `max_tokens=1024` (single finding, pyyaml 5.1 / PYSEC-2020-176): "The pyyaml package at version 5.1 is flagged by maintainer advisory PYSEC-2020-176 with a CVSS score of 9.8, indicating a critical-severity issue. The scanner lists 5.2b1 and 5.2 as fixed versions, but no specific recommended action is provided for this finding."

**Full run (2026-11-29, all 18 findings, `max_tokens=1024`, 90s timeout, `--model ON`):** 17/18 findings produced model output; 1 finding (pyyaml 5.1 / PYSEC-2021-142) fell back to the deterministic explanation. See `rehearsal-2026-11-29/model_explanations_1024_t90.json`.

**Correction to the 2026-11-27 record:** the earlier record stated `OPENAI_MAX_TOKENS=512` was sufficient. That is no longer true with the current server configuration — `max_tokens=512` now falls back to deterministic (the reasoning model exhausts the budget on `reasoning_content`). `max_tokens=1024` is the minimum that yields non-empty model output.

**Implications for the demo:**
- To display model-generated explanations, run the dashboard with `--model ON` and `OPENAI_MAX_TOKENS=1024` (or higher).
- Model output is not guaranteed for every finding: a slow finding (timeout) falls back to the deterministic explanation, which is always available and grounded.
- The deterministic fallback (`--model OFF`) always works and remains the safe default.
- The default `max_tokens=256` in `src/explanation/local_model.py` is insufficient for this reasoning model — open item: consider raising the default (a code change, tracked separately).
