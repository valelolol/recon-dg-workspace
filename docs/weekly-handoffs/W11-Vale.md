# W11 Handoff — Vale (Engine: End-to-End CVE→Systemic-Risk Demo)

## Goal and demo value

**Interim-demo scope:** The Dec 9 presentation is an interim demonstration of progress toward the larger RECON-DG project — not a declaration that the full project is complete. The December deliverable is a working prototype (scan → graph → OSV findings → systemic risk → dashboard → AI explanation → bounded fix → human approval → rescan → verified results), not a finished application.

**Demo opportunities before presentation:** Dec 4 (Fri) and Dec 7 (Mon) are scheduled as internal team demos to validate the pipeline end-to-end before the Dec 9 presentation. Dec 8 (Tue) is a rehearsal/buffer day.


**One sentence:** Run a real OSV-Scanner scan on a controlled project with known CVEs and produce a Mode B `report.json` whose systemic risk score is non-None — or, if a verified known-topology source is unavailable, produce real scanner findings with `risk.status == "unavailable"` (no fabricated score) — so the Dec 9 demo shows live CVE data flowing through the pipeline with an honest risk state.

## Proposed accountable owner

Vale.

## Prerequisites

- **Mode B serializer — done:** `3b7de56` (PR #10): `generate_report_mode_b(graph: DependencyGraph) -> RiskReport` in `src/reporter/report_generator.py`; `RiskReport` contract fields (findings, evidence, risk, remediation_plan, input, analysis_mode, topology_status, warnings, vulnerability_lookup, packages, edges); +251 test lines. Unavailable topology → `phei_score = None` (no score fabricated). Mode B is topology-only (PHEI) and does **not** call `calculate_systemic_risk()`.
- **go.mod parser — done:** `b899ce8` (PR #10). Parser at 3/4 minimum formats (requirements.txt, pyproject.toml, go.mod).
- **NVD/OSV wiring — done:** `src/engine/risk_analyzer.py` `get_cve_severity()` → `NVDClient.query_nvd_api()` → `query_osv_api()`; no MOCK_CVE_DB fallback in production.
- **Dashboard contract:** `src/web/osv_normalizer.py` (`normalize(osv_path)` / `python -m src.web.osv_normalizer <osv.json>`) emits dashboard JSON; PR #12 verified its output against the keys `dashboard.html` reads.
- **RD-W10-01** (`docs/REVIEW-DECISIONS.md`): `parse_go_mod()` is direct-only by default — a vulnerable indirect module appears in OSV findings but not in the parser inventory; use `include_indirect=True` if the demo needs both views aligned.
- **Pipeline gap to respect (do not overclaim):** Mode B takes a `DependencyGraph` (known topology), not raw OSV JSON. A scan JSON without a verified known-topology source yields inventory-only output with risk unavailable — that is the fallback demo, not a failure.
- **Local workspace (Vale's VM):** the untracked `docs/REVIEW-DECISIONS.md` (2026-10-20 audit notes) collides with the committed decision-log path — rename/move it **before** writing the W11 decisions into `docs/REVIEW-DECISIONS.md`. Stash `stash@{0}` (`premerge-local-edits`, a pre-merge copy of the NVD wiring that is already committed on `main`) is preserved — do not drop it.

## Input / Output contract

| Direction | Artifact | Format |
|-----------|----------|--------|
| Input | OSV-Scanner JSON from a controlled project | Real scanner output (never synthetic) |
| Input | Known-topology source (if verifiable) | Reproducible lockfile / package-manager graph output with provenance |
| Output | Mode B `report.json` | `RiskReport` JSON: non-None score **or** `risk.status == "unavailable"` |
| Output | `tests/test_integration_e2e.py` | ≥1 test: scan JSON → report → risk state, deterministic |

## Deliverable (one bounded item)

A real OSV-Scanner scan of a controlled project with known CVEs, fed through the Mode B pipeline into a `report.json` with a non-None systemic risk score — or, if no verified known-topology source exists, the same real scan with `risk.status == "unavailable"` (no fabricated score) — plus `tests/test_integration_e2e.py` (≥1 test) proving the path end-to-end.

## Acceptance criteria

- [ ] Controlled project identified and documented in `docs/REVIEW-DECISIONS.md` (plan defaults: a small Go project with a known CVE, e.g. `golang.org/x/crypto`, or a Python project, e.g. `requests`/`urllib3`)
- [ ] Real OSV-Scanner JSON collected (not synthetic; labeled if a fixture is the fallback)
- [ ] Mode B `report.json` has a non-None systemic risk score — **or** risk unavailable (topology unverified); no fabricated score
- [ ] Inventory-only input still raises `UnavailableTopologyError` (unavailable, not a score)
- [ ] `tests/test_integration_e2e.py` (≥1 test) passes offline
- [ ] All evidence traceable to source code (no invented findings)

## Verification commands / evidence

```bash
# 1. Real scan of the controlled project (OSV-Scanner CLI)
osv-scanner scan <controlled-project-path> -f json > /tmp/scan.json

# 2. Dashboard-contract normalization
python -m src.web.osv_normalizer /tmp/scan.json > /tmp/report-dash.json

# 3. Mode B report from a known-topology graph (only when a verified topology source exists)
python -c "from src.reporter.report_generator import generate_report_mode_b"  # exact call per the verified topology source

# 4. Integration test
python -m pytest tests/test_integration_e2e.py -q
```

## Open decisions (due today — W11 Tue, Nov 17; owner: Vale)

1. **Controlled project:** which small project with a known CVE? Document the choice in `docs/REVIEW-DECISIONS.md`.
2. **Known-topology source:** **explicitly pending verification.** Do **not** treat `deps.dev` as authoritative (enrichment/cross-check only). Prefer a reproducible lockfile or package-manager graph output with provenance that the repo can actually parse into verified edges. If that cannot be demonstrated: real OSV findings + risk unavailable — no inferred topology, no fabricated score.

## Security / privacy controls

- No fabricated scores; unknown stays `None` / unavailable.
- Synthetic fallback fixtures must be clearly labeled and never presented as real scan results.
- No credentials or API keys in any committed artifact.

## Fallbacks

| Blocked on | Fallback |
|------------|----------|
| No controlled project with known CVEs | Synthetic fixture (clearly labeled) + note that real CVE→systemic-risk is pending |
| Known-topology source not verified | Real OSV findings with risk unavailable — demonstrated as a feature, not a bug |
| Dashboard render failure | Validate `report.json` directly as JSON |

## Stop conditions

- `calculate_phei` / `generate_report_mode_b` produces a score on inventory-only input → stop; the topology guard is broken.
- Real scan returns zero findings on the controlled project → stop; the project does not actually contain a known-CVE dependency; re-identify.

---

*Handoff v1 — 2026-11-17. Owner: Vale. W11 plan: `docs/weekly-plan/W11-2026-11-16-to-2026-11-22.md`. Verified against `origin/main` `74deb27`.*
