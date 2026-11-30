# W11 Handoff — Aliyan (Demo: Filter Verification + Demo Script)

## Goal and demo value

**Interim-demo scope:** The Dec 9 presentation is an interim demonstration of progress toward the larger RECON-DG project — not a declaration that the full project is complete. The December deliverable is a working prototype (scan → graph → OSV findings → systemic risk → dashboard → AI explanation → bounded fix → human approval → rescan → verified results), not a finished application.

**Demo opportunities before presentation:** Dec 4 (Fri) and Dec 7 (Mon) are scheduled as internal team demos to validate the pipeline end-to-end before the Dec 9 presentation. Dec 8 (Tue) is a rehearsal/buffer day.


**One sentence:** Verify that the search bar + severity filter (present in `dashboard.html` since PR #7) actually work against Mode B output, and bring `docs/demo-validation/demo-script.md` up to the W11 demo so the Dec 9 run is ≤ 10 steps with expected outputs.

## Proposed accountable owner

Aliyan.

## Prerequisites

- `src/web/dashboard.html` — `package-search` input + `severity-filter` select (merged via PR #7, `feat/aliyan-w8-dashboard-filters`); filter logic: package-name substring match; severity filter with "unknown" bucket and numeric "at or above" threshold. **Not yet verified end-to-end against Mode B output.**
- `docs/demo-validation/demo-script.md` — draft (W10; status: pending rehearsal validation) + `dec-8-rehearsal.md` (not yet executed).
- Vale's Mode B `report.json` (W11 Tue/Wed) + Christian's dashboard tests.
- `--model OFF` is the default (deterministic explanations only); `--model ON` requires explicit opt-in + a configured endpoint.

## Input / Output contract

| Direction | Artifact | Format |
|-----------|----------|--------|
| Input | Vale's Mode B `report.json`; Christian's dashboard test results | JSON + test evidence |
| Output | Filter verification results + updated `docs/demo-validation/demo-script.md` | Markdown (W11 steps, ≤10, each with expected output) |

## Deliverable (one bounded item)

Severity-filter + search verification against the Mode B report (numeric `severity_score` threshold: at-or-above matches; below filtered out; null scores → Unknown, never classified), plus the demo script updated to the W11 flow (real scan → Mode B report → dashboard → filters → `--model OFF`).

## Acceptance criteria

- [ ] Search: typing a package name leaves only matching findings; clearing restores the full list
- [ ] Severity filter: numeric threshold behavior verified (at-or-above matches; null → Unknown, not classified)
- [ ] `docs/demo-validation/demo-script.md` updated: ≤10 steps, each with expected output, W11 flow
- [ ] `--model OFF` step present (deterministic fallback)
- [ ] Inventory-only contrast step present (unavailable risk rendered)

## Verification commands / evidence

```bash
# Manual against the served dashboard
python -m src.web --report <mode-b-report.json> --port 8000
# → exercise search + severity filter in the browser; record pass/fail per criterion
python -m pytest tests/test_dashboard.py -q   # Christian's tests must stay green
```

## Security / privacy controls

- No model endpoint configured during verification (`--model OFF`).
- No fabricated findings or score labels in the demo script.

## Fallbacks

| Blocked on | Fallback |
|------------|----------|
| Mode B report not ready | Verify filters against the committed demo fixture + an unavailable report; mark W11 re-verification pending |
| Filter bug found | Document exact repro (input, expected, actual); hand to the dashboard owner — do not fix in place |

## Stop conditions

- A filter result implies a severity classification the data does not contain (e.g. a null score shown as a level) → stop; that is a fabrication, not a filter.

---

*Handoff v1 — 2026-11-17. Owner: Aliyan. Verified against `origin/main` `74deb27`.*
