# W11 Handoff — Nick (Status: W10 go.mod delivered; W11 assignment pending team decision)

## Goal and demo value

**Interim-demo scope:** The Dec 9 presentation is an interim demonstration of progress toward the larger RECON-DG project — not a declaration that the full project is complete. The December deliverable is a working prototype (scan → graph → OSV findings → systemic risk → dashboard → AI explanation → bounded fix → human approval → rescan → verified results), not a finished application.

**Demo opportunities before presentation:** Dec 4 (Fri) and Dec 7 (Mon) are scheduled as internal team demos to validate the pipeline end-to-end before the Dec 9 presentation. Dec 8 (Tue) is a rehearsal/buffer day.


**One sentence:** W10's go.mod parser is delivered and merged; the W11 plan assigns Nick no new deliverable — this handoff records the W10 outcome and proposes one candidate W11 task (the last remaining minimum format, `package.json`) for team confirmation.

## Proposed accountable owner

Nick — **W11 assignment pending team confirmation** (the W11 plan lists no W11 deliverable for Nick).

## W10 outcome (verified on `origin/main` `74deb27`)

- `parse_go_mod(file_path, include_indirect=False)` — `b899ce8` (PR #10): the go.mod format, inventory-only (`edge_availability = "unavailable"`), focused fixture `examples/fixtures/sample_go.mod` (3 modules, 2 indirect), +72 test lines in `tests/test_parser.py`.
- Parser now at **3/4** minimum formats (requirements.txt, pyproject.toml, go.mod).
- **RD-W10-01 recorded** (`docs/REVIEW-DECISIONS.md`): direct-only default; `include_indirect=True` opt-in.

## Proposed W11 task (for team confirmation — not assigned)

**`parse_package_json()` in `src/parser/parser.py` — the last remaining minimum format (4/4).**

- Evidence of the gap: `src/parser/parser.py` at `74deb27` contains `parse_requirements`, `parse_pyproject_toml`, `parse_go_mod` — **no `parse_package_json()`**. The W9-era claim that commit `1ad2a7b` added it is incorrect: `1ad2a7b` is a docs/planning commit ("Publish W9 planning package"), not a parser commit.
- If confirmed, the deliverable is one bounded item: `parse_package_json(file_path) -> DependencyGraph` reading npm `dependencies` into the shared `DependencyGraph` with `edge_availability = "unavailable"` (whether `devDependencies` are included is a team decision).

Acceptance criteria (only if confirmed):

- [ ] `parse_package_json` returns a `DependencyGraph` with `edge_availability == "unavailable"` and the correct node count for a real `package.json`
- [ ] `python -m pytest tests/test_parser.py -q` passes (all existing + new)
- [ ] No fabricated edges; no version resolution beyond what `package.json` declares
- [ ] Focused fixture added and labeled
- [ ] `git diff --check` clean

If **not** confirmed: support role only — help prepare the controlled project's manifests for Vale's W11 scan (e.g. the Go project's `go.mod`) and review the scan JSON. No new code.

## Verification commands / evidence

```bash
python -m pytest tests/test_parser.py -q
# Current state (3/4):
python -c "import src.parser.parser as p; print(sorted(n for n in dir(p) if n.startswith('parse_')))"
# → ['parse_go_mod', 'parse_pyproject_toml', 'parse_requirements']
```

## Security / privacy controls

- No fabricated edges; inventory-only → `edge_availability = "unavailable"`.

## Fallbacks

| Blocked on | Fallback |
|------------|----------|
| Team does not confirm the package.json task | Support role on Vale's controlled project; no new code |

---

*Handoff v1 — 2026-11-17. Owner: Nick. W11 assignment pending team confirmation. Verified against `origin/main` `74deb27`.*
