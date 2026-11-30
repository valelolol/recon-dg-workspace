
# RECON-DG — December 9 Interim Demo Script

**Owner:** Aliyan Javed
**Week:** 10 — Demo Validation
**Presentation:** December 9, 2026
**Status:** Updated 2026-11-27 — steps 2–7 verified in a live browser run on the controlled project (see § Verification); steps 8–10 verified end-to-end on a sandbox copy of the controlled project (original project left untouched — see § Verification)

## Purpose

Demonstrate the progress of the RECON-DG cybersecurity prototype through dependency scanning, OSV vulnerability findings, dependency graph analysis, systemic risk, dashboard visualization, AI-assisted explanations, bounded fix proposals, human approval, and verification.

This is an interim demonstration, not a completed production application.

**Target duration:** Approximately 10 minutes for this demonstration segment, subject to team confirmation.

## Demonstration Steps

### Step 1 — Introduce RECON-DG

**Action:** Explain the project and the security problems it addresses.

**Expected output:** Audience understands that RECON-DG analyzes software dependencies and helps identify and explain security risks.

### Step 2 — Scan a Controlled Project

**Action:** Run the supported dependency scanner against a controlled demonstration project.

**Expected output:** A dependency inventory is generated containing packages and supported version information.

**Verified (2026-11-27):** `osv-scanner scan uv.lock --format json > osvscan.json` → exit code 1 (findings present); 7 packages scanned; 18 findings.

**Fallback:** Use a clearly labeled synthetic demonstration fixture if a controlled project is unavailable.

### Step 3 — Show OSV Vulnerability Findings

**Action:** Present the vulnerability findings generated from the scan.

**Expected output:** Evidence-backed vulnerability identifiers, affected packages, and available severity information are displayed.

**Verified (2026-11-27):** 18 findings with PYSEC/CVE/GHSA advisory IDs, affected packages, and CVSS scores displayed.

**Important:** Never present synthetic fixture findings as real scan results.

### Step 4 — Show Dependency Graph

**Action:** Display the generated dependency relationships.

**Expected output:** The graph shows actual relationships supported by the dependency inventory, without fabricated edges.

**Verified (2026-11-27):** 7 nodes / 7 edges derived from the lockfile; topology status "known"; no fabricated edges.

### Step 5 — Explain Systemic Risk

**Action:** Show the available systemic risk analysis.

**Expected output:** Supported risk results are displayed. If the graph or required data is insufficient, the system clearly reports that risk is unavailable.

**Verified (2026-11-27):** PHEI 6.000 (topology-only) and systemic risk 2.264 (severity-aware) displayed.

### Step 6 — Demonstrate the Dashboard

**Action:** Open the committed standard-library dashboard. Test package-name search and severity filtering.

**Expected output:** The dashboard displays findings, filters packages by name, and applies numeric severity thresholds correctly.

**Verified (2026-11-27):** Dashboard rendered in a real browser without errors; search `pyyaml` → 3/18; severity ≥ 7.0 → 8/18; ≥ 9.0 → 4/18; the counter updates to the filtered count.

### Step 7 — Demonstrate Security Explanations

**Action:** Show deterministic explanations with `--model OFF`. If configured and available, demonstrate an optional user-selected AI provider (run the dashboard with `--model ON` and `OPENAI_MAX_TOKENS=1024`; the default `max_tokens=256` falls back to deterministic for the local reasoning model).

**Expected output:** Deterministic explanations remain available without external AI credentials. Optional AI explanations describe supported findings without inventing vulnerability information.

**Verified (2026-11-27):** With `--model OFF` (the default), the server injects grounded deterministic explanations at serve time; 18 deterministic explanations rendered with the "deterministic fallback:" label; the subtitle shows "no LLM supplied"; the footer shows "Source: 0 model, 18 deterministic".

**Status (2026-11-27):** Optional AI explanation — VERIFIED: the local model (Ternary-Bonsai-2.5-27B MTP) produces per-finding explanations; requires `OPENAI_MAX_TOKENS=1024` (the default `max_tokens=256` falls back to deterministic for this reasoning model).

**Security:** Provider credentials must remain in environment variables, never in the script or output.

### Step 8 — Show a Bounded Fix Recommendation

**Action:** Present a proposed dependency update or other supported remediation recommendation.

**Expected output:** The audience sees a specific, bounded fix proposal tied to an identified finding.

**Verified (2026-11-27):** Verified end-to-end on a copy of the controlled project (the original project is left untouched as the "before" state for the live demo):

```bash
python -m src.remediation propose --manifest pyproject.toml --osv osvscan.json --lock uv.lock --out proposal.json
# → Proposed: pyyaml 5.1 -> 5.4 (highest version the scanner marks as fixed)
#   fixes 6 advisories: PYSEC-2020-176, PYSEC-2020-96, PYSEC-2021-142,
#   GHSA-3pqx-4fqf-j49f, GHSA-6757-jp84-gxfx, GHSA-8q59-q68h-6hv4
#   manifest diff shown before application: "PyYAML==5.1" -> "PyYAML==5.4"
```

**Fallback:** If a live patch-and-rescan is not possible on the day, present the proposal plus the sandbox verification evidence and disclose that the live rescan is pending.

### Step 9 — Explain Human Approval

**Action:** Show or explain the explicit approval requirement before a patch can be applied.

**Expected output:** The workflow requires human approval. No patch is automatically applied without authorization.

**Verified (2026-11-27):** The approval gate works as specified on the sandbox copy: `apply` without an approval file exits with code 2 and "approval required before applying the patch (write an explicit approval line)"; with an approval file containing `APPROVED pyyaml==5.4`, the manifest is updated and the lockfile is regenerated — both are backed up to `.orig` before any change.

### Step 10 — Rescan and Summarize Verified Results

**Action:** If the patch-and-rescan workflow is available, run a rescan after an approved change. Otherwise, explain the pending verification stage.

**Expected output:** Only verified rescan results are presented as confirmed improvements. Unsupported functionality is clearly identified as pending.

**Verified (2026-11-27):** On the patched sandbox copy, a real `osv-scanner` rescan of the regenerated lockfile produced:

- new=0, resolved=6 (all six pyyaml 5.1 advisories), unchanged=30 (requests 2.28.0 and urllib3 1.21.1 remain flagged — they were not patched), regressed=0
- report verification status: `verified`; the report lists each resolved/unchanged advisory by ID

The "before" state of the real controlled project is preserved: the live December 9 demo applies the approved patch to the real project in front of the audience, with explicit human approval.

## Verification (2026-11-27)

Run in `/home/vale/projects/recon-dg-workspace`, branch `feat/inventory-report` (HEAD `44643be`, working tree uncommitted), Python 3.14.4 (`.venv`). Controlled project: `examples/controlled-project/` — a real `uv.lock`, scanned with a real OSV scan; **not** a synthetic fixture.

```bash
cd examples/controlled-project
uv lock
osv-scanner scan uv.lock --format json > osvscan.json
# → exit code 1 (findings present); 7 packages scanned

.venv/bin/python -m src.pipeline --lock uv.lock --osv osvscan.json --report report.json
# (run from examples/controlled-project/; paths are relative to it)
# → known topology, 7 nodes / 7 edges, 18 findings, 8 high/critical,
#   PHEI 6.000 (topology-only), systemic risk 2.264 (severity-aware)

cd ../..
.venv/bin/python -m src.web --report examples/controlled-project/report.json --port 8765
# → dashboard served at 127.0.0.1:8765; verified in a real browser (server stopped after)
```

Remediation workflow (2026-11-27), run on a sandbox copy of the controlled project at `/home/vale/.hermes/cache/scratch/recon-dg-demo-run` — the original project was **not** modified:

```bash
python -m src.remediation propose --manifest pyproject.toml --osv osvscan.json --lock uv.lock --out proposal.json
# → Proposed: pyyaml 5.1 -> 5.4; fixes 6 advisories; manifest diff shown
echo 'APPROVED pyyaml==5.4' > approval.txt
python -m src.remediation apply --proposal proposal.json --approval approval.txt
# → manifest updated, lockfile backed up to uv.lock.orig, regenerated via uv lock
python -m src.remediation verify --lock uv.lock --before-osv osvscan.json --report report.json
# → real osv-scanner rescan; verification status: verified
#   new=0 resolved=6 unchanged=30 regressed=0
```

Test verification:

```bash
.venv/bin/python -m pytest tests/test_dashboard.py -q
# → 20 passed
.venv/bin/python -m pytest tests/ -q
# → 322 passed, 7 skipped, 29 subtests passed
# (the 7 skips are pre-existing in tests/test_e2e_risk.py: missing fixtures/loader)
```

Browser-verified results (server stopped after the run):

| Checkpoint | Result | Evidence |
|------------|--------|----------|
| C01 | Scan a controlled project | `osv-scanner` exit 1; 7 packages scanned; 18 findings |
| C02 | Display OSV findings | 18 findings with advisory IDs and CVSS scores displayed |
| C03 | Generate dependency graph | 7 nodes / 7 edges; topology "known"; no fabricated edges |
| C04 | Display systemic risk | PHEI 6.000 + systemic risk 2.264 displayed |
| C05 | Open the dashboard | Rendered in a real browser without errors |
| C06 | Search and severity filter | `pyyaml` → 3/18; ≥ 7.0 → 8/18; ≥ 9.0 → 4/18 |
| C07 | Deterministic AI fallback | 18 deterministic explanations rendered; "no LLM supplied"; "Source: 0 model, 18 deterministic" |
| C08 | Optional AI explanation | Verified: local model produces explanations with OPENAI_MAX_TOKENS=1024 (default 256 → deterministic fallback) |
| C09 | Bounded fix and human approval | Verified in sandbox: proposed pyyaml 5.1 -> 5.4 (6 advisories fixed); approval gate rejects without an approval file and applies only on `APPROVED pyyaml==5.4` |
| C10 | Verify rescan and results | Verified in sandbox: real rescan → new=0, resolved=6, unchanged=30, regressed=0; report status `verified` |

## Remaining Gaps (2026-11-27)

- **C08 (optional AI explanation):** VERIFIED (2026-11-27) — the local model (Ternary-Bonsai-2.5-27B MTP) produces per-finding explanations; requires `OPENAI_MAX_TOKENS=1024` (the default `max_tokens=256` falls back to deterministic for this reasoning model). The deterministic fallback (Step 7, `--model OFF`) always works and remains the safe default.
- **C09 (bounded fix + human approval):** Verified in a sandbox copy of the controlled project (2026-11-27): the proposal is pyyaml 5.1 -> 5.4 (6 advisories fixed; scanner-provided fixed versions are now present in the report's remediation plan), and the approval gate applies the patch only on an explicit `APPROVED` line. The live demo applies the patch to the real project with explicit human approval.
- **C10 (rescan verification):** Verified in a sandbox copy (2026-11-27): a real `osv-scanner` rescan after the approved patch → new=0, resolved=6, unchanged=30, regressed=0; report status `verified`.

## Rehearsal and Validation

Use `docs/demo-validation/dec-8-rehearsal.md` as the single source of truth for the December 8 rehearsal.

- December 4: Internal team demo
- December 7: Internal team demo
- December 8: Final rehearsal and buffer day
- December 9: Interim presentation

## Presentation Safety Rules

- Never fabricate CVEs, dependency edges, or severity scores.
- Clearly label synthetic fixtures as **SYNTHETIC / DEMO ONLY**.
- Never expose API credentials.
- Require explicit human approval before applying patches.
- Do not claim that remediation succeeded without verified rescan evidence.
- Use deterministic fallback when an external AI service is unavailable.
- Identify incomplete prototype functionality accurately.

## Outstanding Team Decisions

- Confirm whether live patch-and-rescan is included or whether only a patch proposal is demonstrated.
  (2026-11-27: the full propose → approve → apply → rescan → verify workflow is implemented and verified on a copy of the controlled project (pyyaml 5.1 -> 5.4: new=0, resolved=6, unchanged=30, regressed=0). A live demonstration requires explicit human approval in front of the audience; otherwise present the proposal plus the sandbox verification evidence.)
- Confirm which dependency ecosystem will be used.
  (2026-11-27: the verified run used a live OSV scan of the Python/`uv` lockfile.)
- Confirm the time allocated to this demonstration segment.
- Confirm which validation evidence should be committed.

**Default approach:** One ecosystem, approximately 10 minutes, bounded patch proposal, and validation evidence committed to `docs/demo-validation/`.

The patch-and-rescan decision must be documented in `docs/REVIEW-DECISIONS.md` by November 24.

## Final Status

**Demo script:** Updated 2026-11-27 — steps 2–7 verified on the controlled project; steps 8–10 verified end-to-end on a sandbox copy of the controlled project (the original project is unmodified, preserved as the "before" state).

**Rehearsal:** Pending (December 8).

**Acceptance:** The 2026-11-27 checkpoint run is 10/10 (100%): C08 (optional AI explanation) verified with the local model (`OPENAI_MAX_TOKENS=1024`); C09 and C10 are now verified.
