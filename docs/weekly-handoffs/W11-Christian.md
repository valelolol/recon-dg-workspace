# W11 Handoff — Christian (Dashboard: Mode B Rendering Verification)

## Goal and demo value

**Interim-demo scope:** The Dec 9 presentation is an interim demonstration of progress toward the larger RECON-DG project — not a declaration that the full project is complete. The December deliverable is a working prototype (scan → graph → OSV findings → systemic risk → dashboard → AI explanation → bounded fix → human approval → rescan → verified results), not a finished application.

**Demo opportunities before presentation:** Dec 4 (Fri) and Dec 7 (Mon) are scheduled as internal team demos to validate the pipeline end-to-end before the Dec 9 presentation. Dec 8 (Tue) is a rehearsal/buffer day.


**One sentence:** Verify that the dashboard renders Vale's Mode B `report.json` correctly — the risk card shows a non-None score when available and the "No score is fabricated" state when unavailable — plus the inventory-only contrast, so every dashboard claim in the Dec 9 demo is backed by a test.

## Proposed accountable owner

Christian.

## Prerequisites

- `tests/test_dashboard.py` — 20 tests (13 → 20 in PR #12, `d0d2d80`): empty `{}`, non-object JSON, malformed/truncated, unknown-topology, committed demo-fixture insertion order (no sort), schema-gap characterisation, normalizer→dashboard key contract.
- `src/web/dashboard.html` — hardened in PR #12: missing `findings` → `[]`; `report.error` shown; topology treated as known only when `risk.status != "unavailable"` **and** `risk.score` is non-null (otherwise red "No score is fabricated" card).
- **Vale's Mode B `report.json` (W11 Tue/Wed)** — the primary input. The fixture schema gap (`id`/`package`/`severity` vs. `vulnerability_id`/`package_name`/`severity_score`) does **not** apply to normalizer/Mode B output — but verify.
- `python -m src.web --report <report.json> --port 8000` serves the page + JSON on loopback.

## Input / Output contract

| Direction | Artifact | Format |
|-----------|----------|--------|
| Input | Vale's Mode B `report.json` (+ an inventory-only report for contrast) | RiskReport / dashboard JSON |
| Output | `tests/test_dashboard.py` extended (≥3 new tests) | Python test module (offline; asserts on served script + JSON, does not execute page JS) |

## Deliverable (one bounded item)

Extend `tests/test_dashboard.py` (currently 20) with ≥3 tests: (1) a Mode B report with a non-None risk score renders the score; (2) a report with `risk.status == "unavailable"` renders the "No score is fabricated" state; (3) the inventory-only contrast (unavailable) vs. Mode B (score) — proving the dashboard distinguishes the two states.

## Acceptance criteria

- [ ] `python -m pytest tests/test_dashboard.py -q` passes (20 existing + new, no regressions)
- [ ] Dashboard renders the non-None risk score (no level labels invented)
- [ ] Dashboard renders the unavailable state correctly (red card, "No score is fabricated")
- [ ] Inventory-only contrast: unavailable, never a score
- [ ] No findings invented by tests (real advisory data or the existing SYNTH sample, labeled)

## Verification commands / evidence

```bash
python -m pytest tests/test_dashboard.py -q
# Manual: python -m src.web --report <mode-b-report.json> --port 8000
# → check the risk card for the score and the unavailable state
```

## Security / privacy controls

- Tests run offline against committed/local reports; no live API calls.
- No resolution claims rendered without an after-scan (`not_run` stays visible).

## Fallbacks

| Blocked on | Fallback |
|------------|----------|
| Vale's Mode B report.json not ready | Use the committed `docs/fixtures/report-fixture-demo.json` + an unavailable-topology report for the contrast; note the dependency in the PR |

## Stop conditions

- The dashboard renders a score for an unavailable topology → stop; the PR #12 guard is broken; report it, do not paper over it.

---

*Handoff v1 — 2026-11-17. Owner: Christian. Verified against `origin/main` `74deb27`.*
