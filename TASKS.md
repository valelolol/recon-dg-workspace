# TASKS.md — Predictive Risk Mapping Agent

## Project Scope (December deliverable)

recon-dg is a **dependency risk mapper**. One command must, for a given project:

1. **Scan** → build a dependency graph (which third-party packages are used + how they
   connect).
2. **Check** → look up known CVEs for each package via **OSV-Scanner** (the project's
   external vulnerability scanner — the project does *not* build a scanner from scratch);
   NVD/OSV data feeds the *engine's* enrichment layer, not the scanner.
3. **Score systemic risk** → not "this package has a flaw," but whether low-severity
   flaws combine along critical dependency paths into a real threat. PHEI (topology-only
   path-max × impact-multiplicity, capped at 10.0) is a separate topology-based score;
   severity-aware systemic risk is computed by `calculate_systemic_risk()` and is distinct
   from PHEI. Neither score is fabricated without a known-topology source.
4. **Display** → a clear dashboard showing the graph, per-package risk, and the top
   risk paths.
5. **Explain** → an AI backend that turns each finding into plain-language explanations
   and helps developers prioritize what to fix.

**Constraint:** inventory-only input must not produce invented dependency edges. Risk
scoring requires an explicitly "known" topology; with inventory-only input the edges
array stays empty and risk is unavailable.

**Synthetic data rule:** synthetic graph/advisory data is only for clearly labeled offline tests or a separate demo. It is **never** scanner evidence. Real scanner output (OSV-Scanner JSON) is the only valid input for the agent and PHEI scoring.

### December-critical path (in order)
1. **Dec 3 (Thu):** candidate freeze — all deliverables locked for review.
2. **Dec 4 (Fri):** team demo (internal).
3. **Dec 7 (Mon):** team demo (internal).
4. **Dec 8 (Tue):** rehearsal/buffer.
5. **Dec 9 (Wed):** presentation.

> **Interim-demo scope:** The Dec 9 presentation is an interim demonstration of progress toward the larger RECON-DG project — not a declaration that the full project is complete. The December deliverable is a working prototype (scan → graph → OSV findings → systemic risk → dashboard → AI explanation → bounded fix → human approval → rescan → verified results), not a finished application.

6. Parser: enough manifest formats to scan a real project.
7. Engine: wire NVD/OSV into the graph so **real** CVE data flows into PHEI.
8. Reporter: structured report schema + deterministic fallback.
9. Dashboard: web app (graph + risks + per-package risk).
10. AI explanations: `src/agent/` pluggable model layer (plain-language + prioritization).

## Task register

Stable IDs used by `docs/STATUS.md`, the handoffs, and the plan files in `docs/weekly-plan/`. (`docs/WEEKLY.md` is historical and not an active reference.) "Unverified"
means a completion claim that is not yet backed by a run command or a passing test in
the tree — treat it as not done until verified.

| Task ID | Title | Track | Owner | Status | Depends on |
|---------|-------|-------|-------|--------|-----------|
| T-DE-01 | Parser: multi-format manifest support | Core | Vale | In progress (3/4: requirements.txt, pyproject.toml, go.mod; package.json remaining) | v0.1 contract (done) |
| T-DE-02 | Engine: real CVE lookups + PHEI reconciliation | Core | Vale | **Done** (2026-11-27: live topology-to-risk integration verified on a controlled project — `uv lock` → `osv-scanner scan uv.lock` (exit 1, 18 findings) → `parse_uv_lock` (7 nodes / 7 edges, known topology) → `attach_findings` + `FindingsSeverityClient` → PHEI 6.0 (topology-only) + systemic risk 2.264 (severity-aware) → `report.json` → dashboard renders findings, topology, and both risk values. All 18 findings map to the exact lockfile package/version; nothing fabricated. 47 T-DE-02 unit tests pass; full suite 317 passed, 7 skipped, 29 subtests passed (re-verified 2026-11-27, includes the W10 dashboard test extension; 11 NVD integration tests pass). New files: `src/parser/lockfile.py`, `src/engine/findings_client.py`, `src/pipeline.py`, `src/reporter/topology_report.py`, `examples/controlled-project/`.) | T-DE-01 |
| T-DE-03 | Reporter schema + deterministic fallback | Core | Vale | **Partial** (Mode A: report schema + fallback — done; Mode B: dependency-graph serializer implemented 2026-11-11, `3b7de56` — `generate_report_mode_b()` + contract fields + 251 test lines; end-to-end CVE→systemic-risk demo verified 2026-11-27 on `examples/controlled-project/` — see T-DE-02 entry) | T-DE-01, T-DE-02 |
| T-DE-04 | Dashboard: graph + risk + per-package view | Core | Aliyan (provisional) | **Partial** (stdlib read-only dashboard + interactive demo session mode implemented and committed 2026-12-01 on `feat/interactive-demo` (`1132f41`): upload (ZIP primary, lockfile+manifest advanced) → scan → analyze → review → approve → apply → verify → reset over a temp working copy, verified end-to-end in a real browser; findings by severity, PHEI + systemic-risk cards, topology block, remediation plan, verification state. 2026-12-03: requirements-only project ZIPs supported — `requirements*.txt` detection/selection (shallowest-first, canonical name preferred; every file found is reported), OSV-Scanner source-mode scan of the working directory, inventory-only report (`scan_mode="requirements"`, PHEI unavailable — never fabricated), pyproject-only uploads resolved with `uv lock` (failure reported, never invented), scanning and remediation availability reported separately (remediation requires pyproject.toml + lockfile regeneration; requirements projects explain why), upload status notes + dashboard gating updated. 15 new tests (`WorkshopRequirementsScanTests`); full suite 471 passed, 7 skipped, 29 subtests (2026-12-03). 2026-12-04: fixed the reported apply-failure chain (Windows desktop remediation) — `apply` now rolls the manifest + lockfile back from their `.orig` backups when `uv lock` fails (previously the manifest kept the new pin while the lockfile stayed stale, so every later apply rejected the change as "ambiguous" → HTTP 500), and an unlaunchable `uv` (missing from PATH) raises a plain, actionable error instead of an opaque launch failure; 4 regression tests (3 unit + 1 HTTP end-to-end); full suite 475 passed, 7 skipped, 29 subtests (2026-12-04). 2026-12-04 (cont.): two workshop improvements — (1) **retained session history**: the first scan seeds `remediation.history` (original plan + baseline findings count); `apply` records each applied package/version bump (installed→target, approval, timestamp); `verify` records the latest verification (status, summary, before→after counts); a re-scan never rebuilds the plan from the after-scan report or erase verification state; Reset or a different upload starts a fresh session; the dashboard renders a "Session history" section and keeps showing the original plan after apply+verify. (2) **"Export updated project"**: `POST /export` builds a separate ZIP of the remediated working copy (single top-level project root folder, so nested GitHub-ZIP layouts export cleanly; excludes `*.orig` backups, scan reports, `__pycache__`/caches, and virtual environments) — native Save As in the desktop shell (pywebview dialog with Tk fallback), browser download otherwise; the original upload is never modified; export without a session returns 400. 17 new regression tests (6 history + 8 export unit + 3 HTTP end-to-end); full suite 492 passed, 7 skipped, 29 subtests (2026-12-04). 2026-12-04 (cont.): **Session Q&A chat** — contextual question answering over the current workshop session: `chat_answer()` (`src/explanation/chat.py`) assembles grounded session facts (scan kind, findings count + severity breakdown, affected packages, topology, PHEI/systemic risk, top findings, remediation plan + retained history, verification state); the optional model endpoint may only restate those facts, and when it is off or fails the answer falls back deterministically to the facts themselves — `{answer, used_llm, model, error}`, `used_llm` true only when the endpoint actually answered, findings never fabricated. `Workshop.chat()` + `POST /chat` (empty question → 400); chat history capped at the 20 most recent messages and cleared on reset/re-upload. Dashboard: Session Q&A transcript panel with source labels (model / grounded facts / model failure), Enter to send, status line tied to the `/model` configuration, transcript cleared on reset. 27 new tests (`tests/test_chat.py`); full suite 519 passed, 7 skipped, 29 subtests (2026-12-04). Deferred to W12: interactive graph visualization, per-package detail view, trend history, ecosystem/criticality filters. 2026-12-06 (`f621dcd`): demo verification-flow fixes — batch Verify button re-enabled (was created disabled, `ae682f9`) with a `verifyPending` explanation card; alias double-count collapsed (36 records → 18 advisories) via `_merge_alias_findings()`; background model explanations moved off the startup path; live batch apply→verify through the dashboard buttons 18→3 (15 resolved). 2026-12-07 (`46027d4`): visual refresh — black/`#5300FF`/`#C0FE04` palette per spec, severity-differentiated ramp + severity-colored group headers, bundled UAV OSD fonts via a restrictive `/assets/` route + `--add-data` (offline, no CDN); MARATYPE/NuCore title slots + pixel-art banner await user-supplied files; self-test now checks the bundled-font endpoint. 2026-12-07 (`0e88552`): title fonts + banner integrated — user-supplied `Maratype.otf` (primary title face, chosen over NuCore Condensed after in-dashboard comparison: NuCore lacks hyphen/em-dash glyphs) + `NuCore-Condensed.otf` (fallback) + `banner.jpg` (header-only masked slot, hue-rotated toward violet); self-test now asserts all five bundled assets; CI run 47859347264 success incl. frozen-exe asset check. 2026-12-07 (`df5349b`): title-font decision reversed on user feedback — title/headings now use the label face (UAV OSD Sans Mono), Maratype dropped from the stack (OTFs stay bundled as spares); lime `#C0FE04` accent → blue `#2563eb` with white button text. Severity colors untouched. CI run 47868649296 success. Full suite 547 passed. See Phase 4 checklist.) | T-DE-02, T-DE-03 |
| T-DE-05 | Standalone GUI (Windows/Linux): dashboard + local-model explanations | Core | Team | In progress (Windows double-click executable built and self-tested on `windows-latest` (2026-12-01, `55d29d1`; Windows scan-failure fixes — `ed9a576` (UTF-8 capture, hidden subprocess, logging) and `19fd528` (re-rooted the ZIP workdir to the manifest's directory), 2026-12-02; model-endpoint Settings fixes — `fd2ecce` (base-URL `/v1` normalization) and `c6fe306` (Fetch models), 2026-12-03; cold-start test timeout (`24d6a92`), 2026-12-03; dashboard startup hang fix (inline-script JS syntax error, 2026-12-03): source + frozen-exe self-tests with `--require-scan` (real OSV-Scanner scan) both pass (latest Windows Desktop Build #11, commit `24d6a92`, completed successfully 2026-12-03); GUI window lifecycle not verified on Windows; 2026-12-06 (`f621dcd`): saved model settings now survive a desktop restart (`_restore_saved_model_settings`) — fixes the Windows demo deterministic-fallback Q&A; verified headless, GUI restart on Windows pending) | T-DE-04 |

## M-DE-CORE — One-Week Demo Dependency-Risk Report (historical; not current track)

> **Status:** the *plan* below is committed (HEAD `b4fc87c`). The *implementation* it
> describes (known-topology loader, Mode B serializer, `src/cli.py`, viewer, reference
> output, E2E test) is **not in the tree yet** — these are the deliverables the handoffs
> assign. Do not read any file below as "already built."

Goal: one command → a **v0.1 `report.json`** with **no live NVD/OSV calls**, in two
modes:
- **Mode A — inventory** (unchanged): `requirements.txt` → edgeless graph,
  `analysis_mode: inventory`, `topology_status: unavailable`, `edges: []`, risk unavailable.
  Acceptance: existing fields/behavior preserved and existing tests pass.
- **Mode B — dependency-graph** (new this week): a clearly-labeled synthetic
  `known_topology.json` + `cve_fixture.json` → graph with `edge_availability: known`
  → **topology-based PHEI** score (**6.0**) → `report.json` (packages, edges,
  `findings`, `vulnerability_lookup`, `warnings`) + a static HTML
  view (`report.html`, no framework).

**Score wording (all outputs must carry it):** *"This is a labeled synthetic
dependency-risk demo. Graph and CVE data are fictional fixtures. The PHEI score
6.0 is topology-based (edge weights × node multiplicity). Advisory severity is
unspecified — `findings[].severity` is `null` per v0.1 — and is not included in the
score (edge-weight function resolved: topology-only, no edge weight needed). This is a
topology PHEI report, not a complete vulnerability-risk score."*

**Out of scope this week:** live NVD/OSV, the full dashboard framework (Phase 4
Flask+D3 is T-DE-04's December meaning and is preserved, not rewritten — the viewer
is a provisional spike toward it), the AI layer, Docker, severity-in-score, and
LOW/MEDIUM/HIGH/CRITICAL labels (level thresholds deferred).

**Contract checkpoint C0 (sign before parallel work):** the Mode B field mapping below
and the **proposed input-fixture contract** (§ C0-prereq). All emitted fields are
spec-defined v0.1 fields — **no out-of-spec extension is emitted this week**; a
risk-path field (e.g. `top_risk_path`) is deferred to a separate schema decision.
Scope: C0 gates Nick's fixture authoring and the downstream fixture-consuming steps
(Vale's E2E + generated reference, Christian's running assertions, Aliyan's viewer)
— it does not gate drafting the loader/serializer/CLI or the handoff review (see
`docs/STATUS.md` §C0).

| Subtask | Parent | Owner | Owned file(s) — exactly one owner each | First checkpoint | Acceptance |
|---------|--------|-------|----------------------------------------|------------------|------------|
| W1-DE-01.F | T-DE-01 | Nick | `examples/fixtures/known_topology.json` | Fixture loads; 3 unique nodes, 2 directed unit-weight edges; labeled synthetic | Round-trips to a `known` graph; no duplicate IDs |
| W1-DE-02.S | T-DE-02 | Nick | `examples/fixtures/cve_fixture.json`, `docs/limitations.md` | Fixture loads; IDs `SYNTH-2026-xxxx`; limitations note names source + severity-not-in-score limit | Synthetic-labeled; no real identifiers |
| W1-DE-01.L | T-DE-01 | Vale | `src/parser/parser.py` | `load_known_topo_json()` → graph `edge_availability="known"`; correct nodes/edges/weights | `calculate_phei` on it == 6.0; `parse_requirements` untouched |
| W1-DE-02.R | T-DE-02 | Vale | `src/engine/risk_analyzer.py`, `src/reporter/report_generator.py` | `calculate_phei` returns the argmax scalar score (6.0); `generate_report` calls PHEI (path-max), not `calculate_systemic_risk` (global-sum); edge-weight function resolved as topology-only | Score numerics preserved (6.0) and invariant to severity; no formula change/invented; no path field emitted; severity not in score. **Complete 2026-10-03 (uncommitted):** `generate_report()` wired to `calculate_phei`; unavailable topology → "unavailable" risk (no fabricated score); `calculate_systemic_risk` kept as legacy; latent `KeyError` in "removed" section fixed (reads `previous_graph`); new `tests/test_report_generator.py` (8 tests). Verification: `python -m pytest tests/test_report_generator.py tests/test_parser.py tests/test_risk_analyzer.py tests/test_inventory_reporter.py -q` → 76 passed; `git diff --check` clean. |
| W1-DE-03.R | T-DE-03 | Vale | `src/reporter/inventory.py`, `src/cli.py`, `examples/fixtures/sample_risk_report.json` | `sample_risk_report.json`: `input.type=="file"`, `input.format=="synthetic-graph"`, `risk.score==6.0`, `method=="phei"`, 3 findings, synthetic-labeled, no path field | Matches v0.1; Mode A fields/behavior preserved + existing tests pass; offline, deterministic |
| W1-DE-04.V | T-DE-04 | Aliyan (provisional) | `src/web/dashboard.html` | `dashboard.html` (served at `/` by `python -m src.web`) renders findings table, risk summary, remediation plan; **no level labels** | Data-driven; no framework; numeric score + status only |
| W1-DE-03.T | T-DE-02/03 | Christian | `tests/test_e2e_risk.py`, `docs/E2E_EXPECTED_RESULTS.md` | Passing offline test asserts the 6.0 reference (and no path field) | Deterministic: run twice with the same fixed scan_id and created_at and compare outputs. **Partial 2026-11-02 (Christian):** test module and `docs/E2E_EXPECTED_RESULTS.md` written. Verification: `python -m pytest tests/test_e2e_risk.py -v` -> 6 passed, 7 skipped (Windows, Python 3.15); the 7 skips need W1-DE-01.F, W1-DE-01.L, and W1-DE-03.R, so the reference and byte-identity assertions are not yet verified. |

**Resolved field mapping (all spec-supported; see STATUS.md Verified/Proposed/Unverified):**
- `input = { type: file, filename: "known_topology.json", format:
  "synthetic-graph" }` — the known-topology case is a JSON file, so its `type` is
  `file`; `format` is a free string and `synthetic-graph` is a spec-valid value (the
  spec lists it as an example; the committed demo uses it). `type` is a separate
  field with enum `directory`/`lockfile`/`manual`/`file`.
- `analysis_mode: dependency_graph`, `topology_status: known`.
- `packages[]`: id, name, version, hash (null). `edges[]`: id, source_id, target_id,
  type (edge weight is an input consumed by PHEI, not an output field).
- `vulnerability_lookup`: `{ status, total_packages, checked_package_ids, matched }`
  only — **no `advisory_source`** in the lookup (it belongs on each finding, not the
  lookup). `matched` = the number of **distinct** package IDs with at least one finding
  — 3 here only because each of the 3 findings is on a different checked package.
- `findings[]`: one per synthetic advisory — required `id`, `package_id` (references a
  checked package), `advisory_source` (e.g. `synthetic-fixture`), `advisory_id`
  (`SYNTH-2026-xxxx`), `severity` **`null`** (v0.1 defines no severity values yet),
  `title`, `description` (marked synthetic). Synthetic findings are included; severity
  is unspecified and does not affect the score.
- `risk`: `{ status: available, score: 6.0, method: phei, reason }` — risk status enum
  is `available`/`unavailable` (NOT `complete`); `available` here because a numeric
  PHEI score is present. Reason: topology-based (edge weights × node multiplicity); severity
  is unspecified (`findings[].severity` is `null`) and is not in the score.
- **No path field emitted.** v0.1 defines no risk-path field; a risk-path (e.g. a
  `top_risk_path`) is **not** part of this week's report and is deferred to a
  separate schema decision. **`packages[].risk_score`: deferred** (node-level PHEI
  undefined; emitting it would require inventing a definition).
- `warnings[]`: carries (a) "CVE/advisory data is a synthetic fixture, not a live lookup; `findings[].severity` is unspecified (`null`) and not in the score; edge-weight function resolved as topology-only."

**PHEI argmax (how the 6.0 is obtained; no path field is emitted this week):**
`calculate_phei` computes each path's value as
`path_phei = sum_edge_weights(P) × impact_multiplicity(P)` and returns the scalar
maximum (`max_path_phei`). For the 3-node unit chain (A→B, B→C): 2 edges × 1.0 =
path weight 2.0, × 3 nodes = 6.0. The score is this argmax value, capped at 10.0,
and is invariant to CVE severity (severity is `null` per v0.1 and does not enter the
score).
`calculate_phei` returns **only the scalar score** — its return shape is **unchanged**.
v0.1 defines **no** risk-path field, so no path (e.g. a `top_risk_path`) is emitted,
rendered, or asserted in this week's report or tests. Any risk-path output is a
**proposed** out-of-spec addition to be decided separately (not this week); it is
deferred, not added.

### C0-prereq — Proposed input-fixture contract (APPROVAL REQUIRED before Nick authors)

There is **no committed input-fixture shape** in the repository yet (the spec and the
committed demo define only the *output* report; `examples/fixtures/` does not exist).
The shape below is **proposed** and must be **approved at C0** before Nick writes the
fixtures. Approval = an explicit user decision; do not treat this as agreed until then.

`examples/fixtures/known_topology.json` — known-topology *input* (not the output report):
```json
{
  "_demo_fixture": "Synthetic known-topology INPUT. Fictional packages; not a real dependency graph.",
  "packages": [
    { "id": "synth-a", "name": "synth-a", "version": "0.0.0" },
    { "id": "synth-b", "name": "synth-b", "version": "0.0.0" },
    { "id": "synth-c", "name": "synth-c", "version": "0.0.0" }
  ],
  "edges": [
    { "id": "e1", "source": "synth-a", "target": "synth-b", "weight": 1.0 },
    { "id": "e2", "source": "synth-b", "target": "synth-c", "weight": 1.0 }
  ]
}
```

`examples/fixtures/cve_fixture.json` — synthetic advisory *input*:
```json
{
  "_demo_fixture": "Synthetic advisory INPUT. Fictional advisories; not real CVEs.",
  "advisories": [
    {
      "id": "SYNTH-2026-0001",
      "package_id": "synth-a",
      "title": "Synthetic advisory A",
      "description": "Synthetic example advisory for synth-a. Not a real vulnerability."
    },
    {
      "id": "SYNTH-2026-0002",
      "package_id": "synth-b",
      "title": "Synthetic advisory B",
      "description": "Synthetic example advisory for synth-b. Not a real vulnerability."
    },
    {
      "id": "SYNTH-2026-0003",
      "package_id": "synth-c",
      "title": "Synthetic advisory C",
      "description": "Synthetic example advisory for synth-c. Not a real vulnerability."
    }
  ]
}
```

**Rules for the proposed shape:**
- **Packages** `packages[]`: each has `id` (unique string), `name`, `version`. The
  *output* report uses a *separate* `packages` shape (see the spec) — these two
  `packages` arrays are **distinct** (input vs output); do not conflate them.
- **Edges** `edges[]`: each has `id`, `source`, `target` (each references a package
  `id` in `packages[]`), and `weight` (number; unit weight `1.0`). Three packages,
  two directed unit-weight edges (`a→b`, `b→c`) is the intended chain.
- **Advisories** `advisories[]`: each has `id` (form `SYNTH-2026-XXXX`, all unique),
  `package_id` (references a package `id` in the topology), `title`, `description`.
  Three advisories, one per package (synth-a, synth-b, synth-c).
- **Required:** `_demo_fixture` (synthetic label), and, per item above, the fields
  listed. **Uniqueness:** package `id`s unique; edge `id`s unique; advisory `id`s
  unique. **Invalid references:** an edge `source`/`target` or an advisory
  `package_id` must name an existing package `id`; otherwise the loader must reject
  it (do not invent the package).
- **No real identifiers:** no real CVE numbers, package versions, or advisory IDs.

> **Not a loader promise:** nothing in the tree currently accepts this shape. `load_known_topo_json()`
> is *proposed* (W1-DE-01.L, Vale) and does not exist yet. This contract only defines what Nick's
> input fixtures *should* look like once the shape is approved.

## DECISIONS — Severity mapping, topology, PHEI, model backend, and GUI (2026-11-03)

### Severity (OSV authoritative)
- **OSV is the authoritative source** for vulnerability findings and supplied severity data.
- When OSV provides a usable CVSS score, map deterministically:
  - `Low`: 0.1–3.9
  - `Medium`: 4.0–6.9
  - `High`: 7.0–10.0
- If severity is missing or unusable, label it **Unknown**; do **not** infer it with an LLM.
- Preserve the source score, CVSS version/vector, and provenance where available.
- `deps.dev` may add package/dependency context or cross-check package metadata. It **must not** invent or override OSV severity.

### Dependency edges and PHEI
- An edge records that one package depends on another; nodes are packages, edges are their dependency relationships.
- **Prefer the project's resolved lockfile or package-manager dependency tree** as the source of actual edges.
- `deps.dev` may enrich or cross-check dependency information, but its graph can vary by environment/options. **Do not** silently treat it as the project's authoritative resolved graph.
- **Never infer edges from an LLM or from a flat package list.**
|- **PHEI (topology-only)**: current implementation is `path_weight × impact_multiplicity`
   capped at **10.0** (not 100). It is a separate topology-based score; severity-aware
   systemic risk is computed by `calculate_systemic_risk()` and is distinct from PHEI.
   If the graph has no known edges, PHEI is **unavailable** (do not fabricate a score).
|- **Proposed (unimplemented) 0–100 normalization** (for reference only — not code):
  1. **Reachable dependents**: for each vulnerable package, count how many other packages
     transitively depend on it (direct + indirect). This is the "impact multiplicity."
  2. **Recorded importance/criticality**: if the graph carries a `node_risks` dict
     (CVE-severity per node) or a separate `importance` field on nodes, use those as
     weighted factors. If no importance data exists, use unweighted reachable-dep counts
     only.
  3. **Normalization**: `raw_score = Σ(reachable_dependents[node] × importance[node])`
     over all vulnerable nodes in the graph; `PHEI = min(100, raw_score / max(1,
     total_vulnerable_nodes) × 10)`. This yields a 0–100 score.
|- PHEI is distinct from per-finding Low/Medium/High severity. It requires a known
  dependency graph and the approved scoring rule above.
|- If trustworthy topology or an approved PHEI scoring rule is absent, **report
  topology-based PHEI as unavailable**; do not fabricate a score.

### Model backend — **OpenAI/ChatGPT, Claude, or a custom endpoint** (user-selected)
||- **OpenAI/ChatGPT, Claude, or a custom endpoint configured by URL/IP and port (credentials if required)** are valid for AI explanations in the demo. The user selects and configures the provider.
|- Keep deterministic explanation fallback available when no provider is configured or the endpoint is unreachable.
|- The `src/explanation/` layer's deterministic explainer is the default; the optional local-model client targets any `/v1/chat/completions` endpoint via `OPENAI_BASE_URL` / `OPENAI_API_KEY` (no credentials committed).
|- **No remote endpoint is approved by default.** Model use requires explicit opt-in (`--model ON` + `OPENAI_BASE_URL` pointing to a configured endpoint).

### GUI — settled: standalone app for Windows/Linux
- **Deliver a standalone GUI for Windows and Linux.** Docker is **dismissed/out of scope**.
- The stdlib `http.server` dashboard (`src/web/`) is the appropriate approach: a self-contained Python script that serves `dashboard.html` on loopback (127.0.0.1), works on any OS with Python 3.10+, requires no third-party deps, and is a single `python -m src.web` command.
- The dashboard is **read-only**: it serves a report and its page; it does not re-run scans, edit manifests, or imply a fix was verified.
- For the Dec 9 demo, the stdlib dashboard is sufficient. A full Flask+D3 interactive graph is deferred.

### Bounded dependency fixes
- The agent may propose bounded dependency fixes when a known fixed version exists, but must show rationale, diff, and verification results and obtain explicit approval before modifying scanned project files.
- Source-code fixes are **suggestions only** for the initial demo.
- If evidence is inadequate or verification fails, stop without applying the fix.

## Phase 1: Parser (Multi-format Manifest Support) — December-critical → T-DE-01
Owner: Vale. Depends: shared `DependencyGraph` IR (T-DE-03 schema).
- [x] Parse `requirements.txt` (`package==version`) — `src/parser/parser.py:7–57`
- [x] Parse `pyproject.toml` (`[project] dependencies`) — `src/parser/parser.py:78–111`
- [x] `build_mock_graph()` test helper — `src/parser/parser.py:113–130`
- [ ] Add `package.json` (JSON) parser — **not implemented** (claimed in W9 handoff but never committed)
- [ ] Add `go.mod` / `go.sum` parser — **W10 blocker for ≥4 target**
- [ ] Add `Cargo.toml` / `Cargo.lock` parser
- [ ] Add `Gemfile` / `package-lock.json` parsers
- [ ] Normalize all formats into shared `DependencyGraph` IR
- [x] Tests: `tests/test_parser.py` (mock graph + file read)
- **Status: 3/4 minimum formats** (requirements.txt, pyproject.toml, package.json). go.mod is the remaining blocker.

## Phase 2: Engine (Real CVE Lookups + PHEI Reconciliation) — December-critical → T-DE-02
Owner: Vale. Depends: parser (T-DE-01), reporter schema (T-DE-03).
|- [x] PHEI path-max scoring implemented in `src/engine/risk_analyzer.py`
  (replaces the old global-sum; resolves the path-max vs global-sum divergence)
|- [x] Wire NVD API client into the graph so `get_cve_severity(node_key)` returns real data
  (2026-11-03: `risk_analyzer.py` patched — `get_cve_severity(node_key)` calls `_get_nvd_client()` →
  `NVDClient.query_nvd_api()`, falls back to `MOCK_CVE_DB` on `None`/error;
  `MOCK_CVE_DB` restricted to explicit test/demo paths only)
|- [x] OSV API fallback for ecosystems not in NVD (npm, PyPI, Go, Rust)
  (2026-11-03: `nvd_client.py` has `query_osv_api()`; `get_cve_severity` tries NVD first,
  falls back to OSV; real OSV scan on repo root returned 0 findings — clean)
|- [x] Severity normalization (NVD CVSS ↔ OSV severity ↔ PHEI scale)
  (2026-11-03: NVD returns CVSS score as `severity_score`; OSV returns `severity` enum;
  unknown severity stays `None` — no fabricated categorical labels)
|- [x] Rate-limiting / retry / exponential backoff for API clients
  (2026-11-03: `nvd_client.py` `RateLimiter` + `CachedResponse`; 5 req/30s no key, 50/30s with key)
|- [x] Update `tests/test_risk_analyzer.py` with mocked API responses
  (2026-11-03: `tests/test_risk_analyzer_nvd_integration.py` — 12 focused tests, all passing,
  injected client, clean scan, NVD→OSV fallback, rate-limit, cache, single-node, no edges, etc.)
|- [x] Run PHEI end-to-end on a **real** project (2026-11-03: real OSV-Scanner scan on repo root
  returned 0 findings — clean scan; normalizer produces dashboard-compatible JSON with
  `risk.status: "unavailable"`, `risk.score: null` for inventory-only input; 12 focused offline
  tests pass; full suite 272 tests pass)
|- [x] Live topology-to-risk integration on a controlled project (W11 deliverable,
  verified 2026-11-27): `src/parser/lockfile.py` (`parse_uv_lock`: uv.lock → DependencyGraph
  with verified edges + provenance + known/unavailable topology), `src/engine/findings_client.py`
  (`attach_findings` maps scanner findings to graph nodes by (package, version);
  `FindingsSeverityClient` serves them in-memory to `calculate_systemic_risk` — no network),
  `src/pipeline.py` (CLI: lockfile + OSV-Scanner JSON → additive report),
  `src/reporter/topology_report.py` (`build_topology_report`: PHEI topology-only + severity-aware
  systemic risk; never fabricated when topology or severity is missing). Verified flow:
  real OSV-Scanner scan of `examples/controlled-project/uv.lock` (PyYAML 5.1, requests 2.28.0,
  urllib3 1.21.1 — all pinned, all with known CVEs) → 18 findings, each on the exact
  lockfile package/version → PHEI 6.0, systemic risk 2.264 →
  `examples/controlled-project/report.json` → `python -m src.web --report report.json`
  renders findings, topology (7 nodes / 7 edges), and both risk values in a real browser.
  47 T-DE-02 unit tests pass (`tests/test_lockfile_parser.py`, `tests/test_topology_report.py`,
  `tests/test_pipeline.py`); full suite 299 passed, 7 skipped, 29 subtests; NVD integration
  suite 11 passed.

## Phase 3: Reporter & Agent Layer — December-critical → T-DE-03
Owner: Vale. Depends: engine (T-DE-02).
- [x] Structured output schema: `RiskReport` dataclass + `src/reporter/interface.py`
  (v0.1 contract: `docs/specs/scan-result-v0.1.md`; inventory serializer implemented,
  dependency-graph serializer **unimplemented**)
- [ ] Agree graph construction + scoring semantics; export graph adjacency for dashboard
- [ ] Generate dependency risk-path summaries using the agreed scoring contract
- [x] Produce plain-language risk narratives per component
- [x] **AI layer (`src/agent/`):** pluggable model backend (local endpoint or API key),
  grounded in the structured report + before/after risk diff. **Investigation loop
  implemented and tested** (2026-10-03; 45 passing tests in `tests/test_agent.py`)
  **plus a remediation stage** (uncommitted in the working tree): `build_remediation_plan`
  emits one item per baseline finding using only normalized scanner evidence — scanner-provided
  fixed versions verbatim (never invented), no numeric CVSS score or high/low label (unknown
  severity stays unknown), and a plain recommended action that names a fixed version
  only when the scanner supplies one; `verify_remediation` reconciles the plan against a
  user-supplied after scan (no network) and makes **no resolution claim** with no after
  scan (`status == "not_run"`); malformed/missing/unusable after reports fail closed to
  `not_run`. The system does **not** edit manifests, install packages, execute project code,
  or claim a fix worked without an after-scan.  An opt-in deps.dev
  enrichment layer (`tests/test_enrichment.py`, 26 passing)
  adds the `package_context` tool. Bounded tool loop over normalized OSV-Scanner output,
  conditional allowlisted tool selection, append-only `EvidenceTrail`, deterministic
  grounded policy when no model
  (or when the model is out of band), and `compare_scans` before/after delta. The
  **W9 real-project OSV-Scanner scan (Vale)**: `osv-scanner scan . --experimental-exclude tests examples docs` returned **0 findings** (clean scan; no known CVEs in project deps). Normalizer produces dashboard-compatible JSON (`risk.status: "unavailable"`, `risk.score: null` for inventory-only). 15 focused offline tests pass. `src/agent/normalizer.py` (445 lines) remains the older agent-format normalizer; `src/web/osv_normalizer.py` is the dashboard-format normalizer. No single canonical normalizer yet — two exist with different schemas. **NVD/OSV wiring now complete (2026-11-03): `risk_analyzer.py` patched — `get_cve_severity(node_key)` calls `NVDClient.query_nvd_api()`, then `query_osv_api()`; MOCK_CVE_DB removed from production path (audit 2026-11-03). Full suite: 275 tests pass.**
  loop is **not** "OSV-Scanner + LLM summary": every claim is backed by a real field
  from the OSV-Scanner output and every tool call is recorded.  A **real** model backend (**OpenAI/ChatGPT, Claude, or a custom endpoint**, user-selected — resolved; the user selects and configures the provider) is **not yet wired** (`used_llm=False` in current runs).
- [x] Deterministic plain-language fallback when no model is configured / generation fails
- [x] Tests: `tests/test_agent.py` (45) + `tests/test_remediation.py` (24, remediation
  planning + after-scan verification, uncommitted) + `tests/test_report_generator.py` (8)
  (`tests/test_reporter.py` still to be added alongside the Mode B serializer)

## Phase 4: Dashboard — December-critical (the visible deliverable) → T-DE-04
Owner: Team. Depends: engine (T-DE-02) + reporter (T-DE-03).
- [x] `src/web/` stdlib dashboard (read-only, 127.0.0.1, no third-party deps): `__init__.py`, `__main__.py`, `server.py`, `dashboard.html`
- [x] `src/web/osv_normalizer.py` (committed): normalizes OSV JSON for dashboard (corrected to dashboard contract)
- [ ] Severity filter (numeric `severity_score` ≥ 7.0 threshold; null → Unknown; select present in `dashboard.html` via PR #7 — W11 verification pending)
- [ ] Search bar (implemented — `package-search` input present in `dashboard.html`, merged via PR #7 `feat/aliyan-w8-dashboard-filters`; checkbox pending W11 end-to-end verification)
- [x] W10 dashboard validation (Christian, 2026-11-12): `tests/test_dashboard.py` 13 → 20 tests covering empty, non-object, malformed, unknown-topology, real-fixture insertion order, fixture schema gap, and normalizer → dashboard contract. `dashboard.html` hardened: missing `findings` no longer crashes `render()`; `report.error` is shown; missing/scoreless risk is rendered as unavailable topology. Verification: `python -m pytest tests/test_dashboard.py -q` → 20 passed (Windows, Python 3.15, repo `.venv`). Fixture schema gap documented in `docs/STATUS.md` (not resolved).
- [x] T-DE-02 dashboard extension (verified 2026-11-27): `dashboard.html` now renders PHEI (topology-only) and Systemic risk as **separate summary cards**, plus the topology block (node/edge counts + edge list) from the T-DE-02 report. Verified in a real browser against `examples/controlled-project/report.json`: findings (18), topology (7 nodes / 7 edges + edges), PHEI 6.00, Systemic risk 2.26 all render.
- [x] Interactive demo session mode (Vale, 2026-11-30; startup/UI fixes 2026-12-01 `d21b2a9`; ZIP-upload primary path + reset fix 2026-12-01 `1132f41`, committed): `src/web/workshop.py` + `src/web/server.py` POST endpoints (`/upload`, `/scan`, `/analyze`, `/propose`, `/apply`, `/verify`, `/snapshot`, `/reset`) + `dashboard.html` upload/scan/agent/remediation UI (ZIP upload primary, lockfile+manifest advanced); human-approval-gated apply over a temp working copy, verified live over HTTP and end-to-end in a real browser (see "Complete Demo Flow"). Workshop session attached by default — the dashboard starts blank (`/report.json` is `{}` until the first scan); `--workshop` makes it explicit, `--read-only` serves the static report only (mutually exclusive with `--workshop`). Findings render grouped by severity (critical/high/medium/low/unknown) with every finding shown (no per-group cap); expand/collapse toggles update their own labels on every click. `/model` exposes the model-endpoint configuration as booleans only (base URL and API key never echoed) and is shown in the Agent section so a missing endpoint/key is visible instead of a silent fallback. `tests/test_workshop.py` (63) + `tests/test_dashboard.py` (20) pass; full suite 394 passed, 7 skipped, 29 subtests passed (2026-12-01, repo `.venv`).
- [x] Demo verification-flow fixes (Vale, 2026-12-06, committed in `f621dcd`): three defects behind the 2026-12-05 Windows screenshots, fixed and verified live. (1) **Dead batch Verify button:** created with `disabled=true` and never re-enabled (`dashboard.html`, introduced in `ae682f9`), so after a successful batch apply it looked clickable but could never fire and the after-scan panel stayed at `not_run`; the dead attribute is removed and a `verifyPending` state card now explains that lockfile regeneration alone proves nothing until the after-scan runs (cleared on Verify, new scan, or reset). (2) **Alias double-count:** osv-scanner 2.6.0 emits one record per advisory alias (demo project: 36 records → 18 distinct advisories), so verification compared 36 after-records against an 18-finding baseline and reported `unchanged_count: 36`; `_merge_alias_findings()` in `src/agent/normalizer.py` collapses alias-linked records per package (union-find on id/aliases, fixed versions unioned, strongest severity evidence kept) before findings are built. (3) **Startup blocking on model explanations:** `_build_server` ran the explanation pass (one completion per finding, 120 s timeout each) before the listener bound; the deterministic report is now served first and the model version regenerates on a background daemon thread, with state published via `/model` (`report_explanations: not_needed|pending|ready|failed`). Workshop mode skips the refresh — `/report.json` serves the live session there, so a background pass would spend endpoint capacity on bytes never served. **Live evidence (vale-llm, real dashboard buttons, 2026-12-06):** individual apply requests 2.28.0→2.33.0 → verify `verified`, 11→7 (4 resolved, 7 unchanged); batch apply [requests, urllib3] in one lock regeneration → verify `verified`, **18→3** (15 resolved, 3 unchanged, 0 regressed). **Recorded conflict:** an individual `urllib3==2.8.0` apply cannot resolve while `requests==2.28.0` pins `urllib3>=1.21.1,<1.27` (`uv lock`: "No solution found when resolving dependencies", 500 + clean rollback) — the batch path changes both pins together, which resolves; no approval or version check was weakened. **WorkshopError review:** `WorkshopStateError`→400, `WorkshopError`→500, generic→500; every error body carries the real reason and the dashboard surfaces it verbatim — kept as-is (a test asserts the 500 for failed applies). Regression tests in `tests/test_agent.py`, `tests/test_remediation.py`, `tests/test_dashboard.py`, `tests/test_workshop.py`. Full suite: **547 passed, 7 skipped, 29 subtests passed** (repo `.venv`, Python 3.14.4, 38.06 s, 2026-12-06).
- [x] Dashboard visual refresh (Vale, 2026-12-07, commit `46027d4`): black/deep-purple/violet `#5300FF`/lime `#C0FE04`/`#D7D7D7` palette per the user's spec, flat hard-edged HUD styling, low-opacity scanline texture, header-only pixel-art banner slot (image still to be supplied; CSS degrades gracefully). Dashboard only — README/pages/slides untouched; layout, text, controls, and behavior preserved. Severity ramp differentiated (critical=red `#ff5e62`, high=orange-red `#ff7a4d`, medium=amber `#ffb52a`, low=yellow, clean=green, unknown=neutral) with severity-colored group headers via `severityColor()`; `#4a3a3f` literals asserted by `tests/test_dashboard.py` preserved. Fonts bundled for offline use: UAV OSD Sans Mono + UAV OSD Mono (DaFont, "100% Free") in `src/web/assets/` + `ATTRIBUTION.txt`, served by a new restrictive `/assets/<flatname>` route (flat names only, allow-listed extensions, no traversal, `no-store`; stdlib-only) and bundled via one `--add-data "src/web/assets;src/web/assets"` line (single line kept). MARATYPE/NuCore could not be downloaded programmatically (Behance JS-gated; direct GET → 403) — their `@font-face` blocks ship commented, `--font-title` lists both first, and the exact missing files are recorded in `ATTRIBUTION.txt` for manual transfer; the title comparison stays open. Contrast/readability pass: muted/detail `#ada5c9`, violet text `#b18cff`, placeholders `#8d85ab`, themed native `select`/file buttons, tabs wrap at narrow widths, metric-card values flex-aligned. `app.py` self-test now checks `GET /assets/UAV-OSD-Sans-Mono.ttf` so the Windows CI build proves the frozen exe serves the bundled fonts offline. Verified: full suite **547 passed / 7 skipped / 29 subtests** (38.03 s, repo `.venv`, Python 3.14.4); `ruff check src/desktop/` clean; source-tree self-test passes; browser checks at 1440×900 and 420×850 (no overflow). Not verified: frozen-exe asset loading — pending the CI run triggered by the push. (Resolved: run 47796632955, head `22fe137`, success — frozen-exe self-test passed including the bundled-font check.)
- [x] Title fonts + banner integration (Vale, 2026-12-07, commit `0e88552`): user supplied `Maratype.otf`, `NuCore-Condensed-.otf`, and the abstract banner image. **Maratype chosen as the primary title face** after rendering both in the live dashboard and comparing at the real 22.4px title size: Maratype covers the full title string (`RECON-DG — Dependency Risk Report`, 166 glyphs, only `%` absent) with heavier, more distinctive letterforms and no fallback characters; NuCore Condensed (65 glyphs) lacks the hyphen and em dash, producing a visible fallback weight mismatch, and scored lower on small-size glyph distinctiveness. NuCore Condensed stays bundled as the second fallback in `--font-title`. Banner wired as `/assets/banner.jpg` (596×335 JPEG) in the existing header-only masked slot (`body::before`, opacity .15) with `hue-rotate(50deg) saturate(.85)` toward the violet palette — verified to fade out before any content. `server.py` needed no change (`.otf`/`.jpg` already allow-listed); the workflow's existing `--add-data "src/web/assets;src/web/assets"` covers the new files. `app.py` `_self_test` extended to assert HTTP 200 for **all five** bundled assets (UAV ×2, Maratype.otf, NuCore-Condensed.otf, banner.jpg). `ATTRIBUTION.txt` rewritten: sources, sha256s, glyph-coverage notes, comparison outcome, license provenance (Behance listings state "Personal License"; user confirmed 2026-12-07 the fonts are free to use). Verified: full suite **547 passed / 7 skipped / 29 subtests** (38.92 s); `ruff check src/desktop/` clean; source-tree self-test passed with all five asset checks; browser at 1440×900 (Maratype title, banner subtle behind header, 18 findings, no overflow) and 420×850 (tabs wrap, no horizontal overflow); **CI run 47859347264 (head `0e88552`) success — all 17 steps green including the frozen-exe self-test with the five-asset check**; artifact `recon-dg-windows-desktop` (31.0 MB, id 16077179047).
- [x] Title-font decision reversed + accent recolor (Vale, 2026-12-07, commit `df5349b`): user reviewed the rendered dashboard and asked to (1) use only the label font for the title (the face used by the Overview/Remediation tabs) and drop Maratype — readability was not great — and (2) replace the lime green with a blue carrying white text for readability and color consistency. `--font-title` is now `'UAV OSD Sans Mono'` (identical to `--font-label`); the Maratype/NuCore `@font-face` rules were removed from `dashboard.html` (the OTFs remain bundled as documented spares; nothing references them — `ATTRIBUTION.txt` updated with the decision). `--lime:#c0fe04` → `--blue:#2563eb` everywhere: primary buttons (`button.act` background blue, white 600-weight text, hover `#1d4ed8`), `:focus-visible` ring, `.section h2::before` marker, `.next-action` border. Severity/success colors (`--ok`/`--warn`/`--bad`, severity ramp, `button.act.ok`) untouched per "keep severity colors meaningful". Known cosmetic note: UAV OSD Sans Mono lacks the em dash (U+2014), so that single glyph in the title falls back to the next family — verified to render cleanly. Verified: browser 1440×900 + 420×850 (title/labels same face, blue-on-white buttons, no overflow, vision-analyzed PASS, no lime anywhere); full suite **547 passed / 7 skipped / 29 subtests** (38.75 s); `ruff check src/desktop/` clean; source-tree `--self-test --no-provision` exit 0 with all five bundled-asset checks; **CI run 47868649296 (head `df5349b`) success — 17/17 steps**, artifact `recon-dg-windows-desktop` (32.5 MB, id 16080972804).
- [ ] Interactive graph visualization (deferred to W12)
- [ ] Real-time risk score display with trend history (deferred)
- [ ] Filter by ecosystem, severity threshold, node criticality (deferred)

## Phase 5: Standalone GUI (Windows/Linux) — December deliverable → T-DE-05
Owner: Team. Depends: dashboard (T-DE-04).
- [ ] Finalize `src/web/dashboard.html` (read-only stdlib `http.server` + vanilla JS, no framework)
- [ ] Ensure `python -m src.web --report <report.json> --port 8000` works on Windows and Linux
- [ ] Add `--model ON/OFF` flag for **OpenAI/ChatGPT, Claude, or a custom endpoint** explanation toggle (deterministic fallback when OFF)
- [ ] Verify dashboard renders: findings table, risk status, remediation plan (fixed versions verbatim), `not_run` state
- [ ] No Docker, no third-party deps, no API keys required
- [ ] Single-command launch: `python -m src.web --report examples/fixtures/sample_risk_report.json --port 8000`
- [x] Windows double-click executable (Vale, 2026-12-01): `src/desktop/` launcher (`app.py`, `config.py`, `tools.py`) — starts the dashboard backend in a background thread, opens the dashboard in a python-webview window (browser fallback if webview is unavailable), ties the backend lifecycle to the app window (clean shutdown on window close), auto-provisions pinned OSV-Scanner 2.6.0 + uv 0.12.17 into `%LOCALAPPDATA%/recon-dg/tools` on first run, and persists optional OpenAI-compatible model-endpoint settings (no model bundled). Built with PyInstaller (one-file, windowed) on `windows-latest` via `.github/workflows/windows-desktop-build.yml`; artifact `recon-dg-windows-desktop` (~31 MB, `RECON-DG.exe`). Verified on Windows (GitHub Actions run #3, commit `55d29d1`): source self-test and frozen-exe self-test with `--require-scan` (real OSV-Scanner scan) both pass. Scanning requires network access to OSV.
- [x] Windows scan failure fix (Vale, 2026-12-02, `ed9a576`): the desktop scan returned HTTP 500 on Windows because the external tools were launched with bare `subprocess.run(text=True)`, which decodes captured output with the *platform locale* codec (cp1252 on many Windows installs) while OSV-Scanner emits UTF-8 — the scan crashed with `UnicodeDecodeError` before the dashboard ever saw it. Added `src/diagnostics.py`: `run_tool_subprocess()` (the single launch point for external tools — forces `text=True` + `encoding="utf-8"`, and on Windows adds `creationflags=CREATE_NO_WINDOW` so the windowed executable never flashes a CMD window) and `log_subprocess_failure()` (appends the redacted command, exception traceback, exit code, and captured stdout/stderr to `%LOCALAPPDATA%/recon-dg/recon-dg.log` on Windows, `$XDG_DATA_HOME/recon-dg/recon-dg.log` elsewhere; never raises). Routed all launches through the wrapper (`src/pipeline.py`, `src/remediation.py`, `src/agent/scan_runner.py`, `src/web/workshop.py`). Dashboard: scan failures are now visible in the status element (red `error` class + scanner stderr in the message); in-flight `/progress` polls can no longer overwrite the final message (stop flag checked before writing). Tests: new `tests/test_diagnostics.py` (16 tests, including the UTF-8-vs-cp1252 root-cause regression and `CREATE_NO_WINDOW` on Windows); workshop mocks moved to the new call site; dashboard HTML regression tests. Full suite: 414 passed, 7 skipped (repo `.venv`, Python 3.14.4, 2026-12-02). Verified on Windows: GitHub Actions run #6 (commit `ed9a576`) — source self-test and frozen-exe self-test with `--require-scan` (real OSV-Scanner scan) both pass; artifacts `recon-dg-windows-desktop` (32.4 MB) and `recon-dg-example-project` published.
- [x] Windows scan workdir fix (Vale, 2026-12-02, `19fd528`): the `/scan` HTTP 500 that persisted after `ed9a576` was caused by `upload_zip` setting the working copy to the ZIP extraction root — for a project nested one level deep without an explicit directory entry the manifest ended up one level too deep, so `osv-scanner` reported "No package sources found" (exit 128). `upload_zip` now re-roots the working copy to the directory that actually contains the lockfile/manifest (a no-op when the files are already at the extraction root), and `reset()` removes the full extraction root so the nested working copy is cleaned up. Regression tests for the nested-without-dir-entry, nested-with-dir-entry, and flat ZIP layouts; full suite 418 passed, 7 skipped (repo `.venv`, Python 3.14.4, 2026-12-02).
- [x] Windows model-endpoint "Test connection" fix (Vale, 2026-12-03, `fd2ecce`): the Settings "Test connection" (and the model explanation client) appended `/v1` unconditionally (`base_url.rstrip("/") + "/v1/chat/completions"`), so a base URL entered as `http://host:port/v1` (the llama-swap convention) was requested at `/v1/v1/chat/completions` and returned 404. Added `chat_completions_url()` in `src/explanation/local_model.py` that normalizes both the host-root (`http://host:port`) and API-root (`http://host:port/v1`) conventions to a single `/v1` segment (trailing slashes stripped); used it in both call sites (`_chat_completions_request` and `_test_model_endpoint` in `src/web/server.py`) and exported it from `src/explanation/__init__.py`. Updated the dashboard base-URL placeholder to show both forms. Regression tests in `tests/test_explanation_http.py` (both base-URL forms, asserting the request path is `/v1/chat/completions` — not `/v1/v1/...` — and the configured model is sent, plus direct `chat_completions_url` normalization incl. the exact llama-swap endpoint). Relevant suite (explanation + dashboard): 53 passed (repo `.venv`, Python 3.14.4, 2026-12-03). Committed and pushed to `origin/feat/interactive-demo` (triggers the Windows desktop build CI).
- [x] Model-endpoint "Fetch models" discovery (Vale, 2026-12-03): the Settings panel replaced the free-text "Model name" field with a dropdown populated from the endpoint's `GET /v1/models` list, so the user picks a model the endpoint actually exposes. Added `models_url()` (normalizes host-root and API-root base URLs to a single `/v1/models` path — never doubles `/v1`), `parse_model_ids()` (defensive extraction of `data[].id`; returns `[]` for non-dict bodies, missing/non-list `data`, or entries without a string `id`), and `fetch_models()` (single `GET /v1/models` with the API key in the `Authorization` header; returns `{"connected", "models", "message"}` and never echoes the key or endpoint) in `src/explanation/local_model.py`, exported from `src/explanation/__init__.py`. Added the `/models` endpoint in `src/web/server.py` (base URL + API key from the form, falling back to the configured env values; only model ids returned, the key never echoed to the client). Dashboard: a "Fetch models" button populates the dropdown; save uses the selected model and preserves the saved model if it is not in the latest fetch list; the API key is a password field that is never displayed, pre-filled, or logged. Tests: `tests/test_explanation.py` (models_url normalization, parse_model_ids, fetch_models success/no-base-url/non-2xx/malformed/empty-data/network-error, auth header) and `tests/test_explanation_http.py` (real server: both base-URL forms hit `/v1/models` without `/v1/v1`, non-2xx, connection-refused, and no credential echo) plus `tests/test_workshop.py` (`/models` fetch + unreachable endpoint, model_active requires flag + credentials, model config visible in agent section). Full suite: 438 passed, 7 skipped (repo `.venv`, Python 3.14.4, 2026-12-03).
- [x] Settings "Test connection" cold-start timeout (Vale, 2026-12-03, `24d6a92`): the connection test used a hard-coded 5s timeout, so a local model still loading its weights (e.g. llama.cpp / llama-swap) was reported as a connection failure even though the endpoint is reachable. `_test_model_endpoint` (`src/web/server.py`) now uses a generous, configurable timeout (`_MODEL_TEST_TIMEOUT_S = 180.0` by default, overridable via the request body) and reports a timeout as a distinct "no response within Xs — the model may still be loading (cold start). It usually responds on the next request." condition rather than a generic connection failure. Dashboard: "Starting model / waiting for response…" status while the test runs and the button disabled, keeping the UI responsive; model listing keeps its own shorter 5s timeout. Added `tests/test_web_server.py` (13 tests: timeout handling — unit + loopback end-to-end — and the new UI status). Full suite: 451 passed, 7 skipped, 29 subtests passed (repo `.venv`, Python 3.14.4, 2026-12-03). Committed and pushed to `origin/feat/interactive-demo`; verified on Windows: GitHub Actions run #11 (commit `24d6a92`) completed successfully in 1m 55s; artifact `recon-dg-windows-desktop` published.
- [x] Dashboard startup hang fix (Vale, 2026-12-03): commit `24d6a92` (base of Windows Desktop Build #11) shipped a JavaScript syntax error in the dashboard inline script — the Settings "Test connection" POST body had been corrupted to `api_key:***` — which aborts the entire inline script: the initial `fetch('/report.json')` never ran (page stuck on "Loading report…") and no event handlers were ever bound (Settings tab completely unusable) — exactly the two symptoms reported by the Windows user. Restored the body to `api_key:keyInput.value`; additionally wrapped the three startup fetches (`/report.json`, `/snapshot`, `/model`) in a 10-second `fetchWithTimeout` (AbortController) so a slow or not-yet-ready server shows a visible "request timed out" error instead of hanging indefinitely. Regression tests: `tests/test_dashboard.py` (full inline script parses with `node --check`; test-connection sends the key from the input, never `***`; timeout wrappers on all three startup fetches + "request timed out" message) and `tests/test_workshop.py` (`/model` fetch uses the timeout wrapper). Full suite: 454 passed, 7 skipped, 29 subtests passed (repo `.venv`, Python 3.14.4, 2026-12-03).
- [x] Model-client request timeout — cold-start-safe default (Vale, 2026-12-05, commit `89f2197`): `LocalModelConfig.timeout_s` defaulted to a hard 10 s, so a cold-starting local model (llama.cpp / llama-swap mmap-loading a multi-GB GGUF before the first token) could exceed it — the request was silently discarded and the explanation / Session Q&A chat answer fell back to deterministic text even though the endpoint works. The default is now 120 s (`timeout_s: Optional[float] = None`, resolved in `__post_init__`), tunable per deployment via the `OPENAI_TIMEOUT_S` environment variable; precedence is an explicit `timeout_s` argument > `OPENAI_TIMEOUT_S` (when it parses to a positive number) > the 120 s default, and a malformed or non-positive override never breaks the client (it falls back to the default). `_chat_completions_request`'s own default was aligned to 120 s so a direct call behaves like a config-built one; `src/explanation/chat.py` and the `OpenAILocalClient` call sites pass the resolved float. Tests: new cases in `tests/test_explanation.py` — default 120 s; env override; parametrized invalid env (`abc`/`0`/`-5`/`""`) keeps the default; explicit argument beats env (7 cases total; suite 523 → 530). Verified this session: full suite **530 passed, 7 skipped, 29 subtests passed** (repo `.venv`, Python 3.14.4, 36.3 s, 2026-12-05); ruff rule codes on the three changed files identical to the HEAD baseline (no new findings). Committed in `89f2197` together with the completion-floor fix below and pushed to `origin/feat/interactive-demo`.

- [x] Explanation completion-budget floor — reasoning-model truncation (Vale, 2026-12-05, commit `89f2197`): qwen4-35b is a reasoning model; at the default `max_tokens=256` (`LocalModelConfig` / `OPENAI_MAX_TOKENS`) it spends the whole budget on `reasoning_content` and truncates the actual explanation mid-sentence (`finish_reason="length"`, 68 chars of content vs 949 chars of reasoning — reproduced live against `http://100.86.193.106:8090/v1` on 2026-12-05); at 700 it completes (`finish_reason="stop"`, 643 chars). The per-finding explanation path (`_one_call`) had no floor while `summarize()` floored at 800 and `chat_answer()` at 700 — an inconsistent-budget defect that silently degraded model explanations to deterministic text. Fix: shared `_MIN_COMPLETION_TOKENS = 700` floor applied in `_one_call` (a larger explicit budget is preserved, never lowered); `chat.py` now aliases the same constant so the explanation and chat paths cannot drift apart. Verified end-to-end against the live endpoint: 3/3 findings return `source="model"` with complete 620–677-char explanations. Tests: three new (`_one_call` payload floor at the default 256, larger explicit budget preserved, shared-floor constant); suite 530 → 533 passed, 7 skipped, 29 subtests. Ruff: one new UP045 (`timeout_s: Optional[float]`, consistent with the file's 17 existing `Optional[...]` fields; lint is not gated on this branch — `ci.yml` runs only on `main`/PRs).
- [x] Desktop restart model-settings persistence (Vale, 2026-12-06, committed in `f621dcd`): the Windows demo answered Session Q&A with the deterministic fallback ("Model answers are turned off (deterministic mode)") even though the Settings tab showed the llama-swap endpoint saved, checked, and "connection OK" (user screenshots 2026-12-05). Root cause: the desktop app started its backend from the `config.json` defaults (model disabled) and never re-read `~/.recon-dg/settings.json` — the file the dashboard's `POST /settings` writes — so every fresh app start silently reverted to deterministic mode; a successful Test-connection only proves the endpoint is reachable, never that chat uses the model. Fix: `_restore_saved_model_settings(use_model)` in `src/desktop/app.py`, called from `main()` before the server starts, re-applies the saved base URL/model/key/flag (dashboard settings win; `config.json` stays the fallback). **Verified live (vale-llm, 2026-12-06):** a fresh headless process running the real desktop startup path printed `use_model` pre-restore `False` → post-restore `True`, `/model` reported `model_active: true`; a real Session Q&A sent through the dashboard UI reached `qwen4-35b` on the live llama-swap endpoint (`used_llm: true`, `model: qwen4-35b`, `error: ""`) and the answer rendered in the UI labelled "answered by model: qwen4-35b" (screenshot + evidence JSON under `/tmp/recon-dg-repro/`). Three regression tests in `tests/test_desktop.py`. **Not verified:** a full GUI restart on Windows — the VM proof is headless; pending the user's Windows artifact test.

- [x] Expanded-demo ZIP scan 500 fix (Vale, 2026-12-07): the `recon-dg-many-findings-python-demo` ZIP failed `/scan` with HTTP 500 — `ValueError: could not convert string to float: ''` at `src/web/osv_normalizer.py:164`. The ZIP pins `cryptography==3.3.1`, and OSV-Scanner 2.6.0 reports three bundled-OpenSSL advisories for it (GHSA-5cpq-8wj7-hf2v, GHSA-jm77-qphf-c4w8, GHSA-v8gr-m533-ghj9) with qualitative-only severity (`database_specific.severity: "LOW"`, no CVSS), so the group `max_severity` is `""` (empty string, not null) — the existing `is not None` guard passed it to `float()`. Reproduced on vale-llm with the exact ZIP: ZIP discovery, OSV source scan (36 groups), and `parse_uv_lock` (17 nodes / 18 edges, topology known) all succeed; the crash is in report generation. The controlled example never triggers it (0 empty severities across 18 groups); the lockfile revision is irrelevant. Fix: unparseable severities coerce to `None` — never a fabricated number (the module's `float | None` contract; the explanation layer already renders "no numeric CVSS score reported"). The dashboard `post()` helper also masked the failure — its chained `.catch()` replaced the server's `j.error` text with a generic "status 500"; converted to a two-argument `then` so only a JSON-parse failure falls back. Tests: `TestUnparseableMaxSeverity` (4 regressions in `tests/test_osv_normalizer.py`: empty string/None/whitespace → None; numeric still converted; report counts and `high_severity_count` survive). Full suite: **551 passed, 7 skipped, 29 subtests passed** (repo `.venv`, Python 3.14.4, 38.93 s). End-to-end with the exact failing ZIP over HTTP: upload 200 → scan completes → 36 findings / 5 packages, topology known, PHEI 10.0, systemic risk 2.95, the three unscored advisories at `severity_score: None`, 36 model explanations (`explanation_source: {model: 36, deterministic: 0}`); `node --check` passes on the edited inline JS. Note: with the model endpoint enabled a 36-finding workshop scan spends ~2–3 min in synchronous per-finding explanations (pre-existing behavior; the pre-fix crash at 1.3 s never reached that stage). Changes uncommitted in the working tree; the Windows artifact (built at `df5349b`) still contains the bug until the next build. Not verified on Windows itself.

## Complete Demo Flow (T-DE-02 + T-DE-03, W10–W13)
**Owners:** Vale (scanner/reporter), Christian (dashboard), Aliyan (demo validation)
**Due:** Dec 8 rehearsal, Dec 9 presentation

1. Scan a controlled vulnerable project (fixture with known CVEs, clearly labeled as non-real).
2. Show OSV findings and severity scores on the dashboard.
3. Generate grounded AI explanation and fix recommendation (user-selectable endpoint: OpenAI/ChatGPT, Claude, or custom).
4. Require visible human approval before applying any patch.
5. Apply only the approved patch; run a second scan.
6. Report only verified results (no unverified claims).

**Verified 2026-11-27 (Vale) — steps 4-6 on a sandbox copy of `examples/controlled-project/`
(`/home/vale/.hermes/cache/scratch/recon-dg-demo-run`):**
`src/remediation.py` (CLI: `python -m src.remediation`) displays the bounded fix proposal
(fixed versions taken verbatim from OSV `affected[].ranges[].events`) and the proposed
manifest diff; `apply` without an approval file exits code 2, and nothing is applied
without an explicit approval line. The approved run (`APPROVED pyyaml==5.4` in
`approval.txt`) updated the manifest (`PyYAML==5.1` → `PyYAML==5.4`) and regenerated the
lockfile via `uv lock`; both files were backed up to `.orig` before the change. The rescan
(`osv-scanner scan uv.lock`) verified the result: status `verified`, new=0, resolved=6
(all pyyaml 5.1 advisories: PYSEC-2020-176, PYSEC-2020-96, PYSEC-2021-142,
GHSA-3pqx-4fqf-j49f, GHSA-6757-jp84-gxfx, GHSA-8q59-q68h-6hv4), unchanged=30 (requests
2.28.0 and urllib3 1.21.1 remain flagged), regressed=0; the original controlled project
was left unmodified. The rescan is the only source of resolution.

**Verified 2026-11-29 (Vale) — full December demo readiness rehearsal in a disposable copy
(`/home/vale/.hermes/cache/scratch/recon-dg-rehearsal`), all six steps:**
1. OSV-Scanner scan of the controlled `uv.lock` → 18 findings (exit code 1 = findings present; 0=clean, 1=findings, 2=internal error, 3=unknown).
2. Report generation from the same lockfile + scan output → topology known (7 edges), PHEI 6.000, systemic risk 2.264.
3. Dashboard serve (HTTP 200); search `pyyaml` → 3/18; severity ≥ 7.0 → 8/18, ≥ 9.0 → 4/18; deterministic explanations rendered with "no LLM supplied".
4. Model explanation (local Bonsai 2.5, `OPENAI_MAX_TOKENS=1024`) → model output for 17/18 findings, deterministic fallback for 1; deterministic fallback always available.
5–6. Remediation in the disposable copy (pyyaml 5.1 → 5.4): approval gate rejects without approval, approved patch applied, `uv lock` regenerated, OSV rescan → before 18 findings (pyyaml 3) → after 15 findings (pyyaml 0); urllib3/requests unchanged. The original controlled project was left unmodified.

**Key correction (2026-11-29):** the local model now requires `OPENAI_MAX_TOKENS=1024` for model output; the previously documented 512 now falls back to deterministic (the reasoning model consumes the token budget on `reasoning_content`). See `docs/demo-validation/dec-8-rehearsal.md` (C08).

**Final rehearsal runbook (2026-11-29, Vale):** `docs/demo-validation/dec-8-rehearsal.md` finalized — every command in § 4 cross-checked against the actual CLI (`src.pipeline`, `src.web`, `src.remediation propose`/`apply`/`verify`), and the approval-gate failure modes verified with live exit codes and messages (missing `--approval` flag → exit 2 "the following arguments are required: --approval"; missing approval file → exit 1 "approval file not found … (explicit approval is required)"; mismatched approval → exit 1 "approval does not match the proposal. Expected exactly: 'APPROVED pyyaml==5.4'. Refusing to apply."). W11 evidence table updated to the verified messages. Final rehearsal pending December 8.

**Verified 2026-11-30 (Vale) — dashboard-interactive (HTTP) demo flow, the in-browser path:**
The dashboard now runs the full demo flow over a workshop session API that operates on an
in-memory working copy under a temp dir (the repo's controlled project is never modified).
New files: `src/web/workshop.py` (upload/scan/analyze/propose/apply/verify/snapshot/reset),
`src/web/server.py` (POST `/upload`, `/scan`, `/analyze`, `/propose`, `/apply`, `/verify`,
`/snapshot`, `/reset`; read-only mode unchanged via `--read-only`), `src/web/dashboard.html`
(upload/scan/agent/remediation UI wired to the session API), `tests/test_workshop.py` (30
tests: upload validation, scan errors/progress, agent invocation, approval gating, verify,
dashboard controls). Verified live over HTTP against `examples/controlled-project/` (real
OSV-Scanner + `uv lock`): upload → scan (18 findings, known topology) → analyze (26 turns,
deterministic, no LLM) → propose (pyyaml 5.1 → 5.4, 6 advisories) → apply without approval
(400, "package, target_version and approval are required") → apply with mismatched approval
(400, "approval does not match the proposal. Expected exactly: 'APPROVED pyyaml==5.4'") →
apply with correct approval (200, lockfile regenerated) → verify (rescan, status `verified`,
resolved=6, new=0, unchanged=30, regressed=0, findings 18 → 15). Full suite: 352 passed,
7 skipped, 29 subtests passed (2026-11-30, repo `.venv`, Python 3.14.4). Uncommitted in the
working tree.

**Verified 2026-11-30 (Vale, continued) — remediation target correctness + CRLF preservation:**
Two corrections from the December demo rehearsal, both verified against the working tree.
(1) *Per-package remediation target.* Confirmed the plan uses the package-level target —
the highest *clean* (git-SHA dropped) scanner-provided fixed version across **all** of a
package's advisories — not the first advisory's fixed version. On the real controlled-project
scan: pyyaml 5.1 → **5.4** (not 5.2b1, which is only one advisory's fix), requests → **2.33.0**
(git-SHA `74ea7cf…` excluded from the fixed-version set), urllib3 → **2.8.0** (all six
40-char SHAs excluded). The same computation feeds both `build_remediation_plan`
(`src/agent/agent.py`, now also emits a `packages` summary) and the workshop `propose` step
(`src/remediation.pick_remediation`), so the dashboard and the interactive flow agree.
(2) *CRLF line endings.* `Workshop._write`/`_read` (`src/web/workshop.py`) now use
`newline=""` so a Windows-originated upload (CRLF) is written byte-for-byte instead of having
its `\n` translated to `\r\n` on Windows (which would turn CRLF into `\r\r\n` and break the
TOML). Added 2 regression tests to `tests/test_workshop.py` (CRLF upload written unchanged +
still valid TOML; apply round-trip preserves CRLF and `.orig` backup is an exact copy).
Re-verified the full flow **live over HTTP with CRLF input** (real OSV-Scanner + `uv lock`)
against `examples/controlled-project/`: upload (CRLF lockfile + manifest) → scan (18 findings)
→ analyze (deterministic, no LLM) → propose (pyyaml 5.1 → 5.4) → apply with approval
(200, lockfile regenerated, `PyYAML==5.1` → `PyYAML==5.4`) → verify (status `verified`,
resolved=6, new=0, unchanged=30, regressed=0, findings 18 → 15). Full suite this session:
**358 passed, 7 skipped, 29 subtests passed** (repo `.venv`, Python 3.14.4, 15.5s). Uncommitted
in the working tree. Note: the dashboard Findings tab counts by *group* (18) while the agent's
internal `ScanResult` counts by *vulnerability entry* (36) — a pre-existing counting-granularity
difference, not a defect in the remediation path.

**Verified 2026-12-01 (Vale) — interactive demo startup and UI flow fixes:**
The demo starts blank on normal launch: `python -m src.web --host 127.0.0.1 --port 8765 --model OFF --workshop` serves the dashboard at `/` (200), an empty `/report.json` (`{}`), and a blank `/snapshot` (`has_lockfile`/`has_manifest`/`has_scan`/`has_agent` all false); a scan before any upload returns 400 with a clear state error instead of 500. Findings render grouped by severity (critical/high/medium/low/unknown) with every finding shown, and expand/collapse toggles update their own labels on every click. The Agent section reads `/model` (booleans only — the base URL and API key are never echoed) and shows the missing-configuration note pointing at `OPENAI_BASE_URL`/`OPENAI_API_KEY` + `--model ON` instead of falling back silently; `model_active` is true only when the flag is ON and both env vars are set. New tests (13 in `tests/test_workshop.py`): CLI startup modes (default attaches workshop deterministic; `--read-only` serves the static report only; `--workshop` explicit; `--workshop --read-only` → SystemExit 2), session-state snapshot tracking, analyze over HTTP (deterministic, `used_llm=False`), reset to blank (empty `/report.json`, post-reset scan → 400), `/model` booleans-only and activation-requirement checks; plus dashboard HTML tests for grouped findings rendering, toggle label updates, blank-state rendering, and model-config visibility. Full suite: **394 passed, 7 skipped, 29 subtests passed** (repo `.venv`, 2026-12-01). Committed and pushed to `origin/feat/interactive-demo`.

**Verified 2026-12-01 (Vale, continued) — ZIP-upload primary path + reset fix, browser-verified end-to-end (committed `1132f41`):**
ZIP upload is now the primary path (`uploadZip` in `dashboard.html` → `Workshop.upload_zip` in `src/web/workshop.py`): safe extraction (rejects symlinks, devices, sockets, and FIFOs; absolute paths and `..` traversal; bounded entry count and uncompressed size), project-root detection (single top-level dir or flat ZIP), and dependency-file discovery (`uv.lock` lockfile, `pyproject.toml` manifest, plus `requirements.txt`/`Pipfile`/`package.json`/`poetry.lock`/others) with plain-language notes listing exactly what is missing; the lockfile + manifest upload is kept as a collapsed `advanced` path. Added a next-step action banner (`showNextAction`) after every step and a session-snapshot refresh (`refreshSession`) after each action; the server exposes apply progress so the dashboard polls `/progress` every 800 ms and shows the current step (scan/apply/verify). Findings keep the search/severity filters and render a `Findings (N)` heading; the Reset null-report crash is fixed (`if(!report) report={}`). Verified end-to-end in a real browser: blank → upload ZIP → scan (18 findings) → analyze (deterministic) → review → approve → apply (200, lockfile regenerated) → verify (status `verified`; 6 resolved, 0 new, 30 unchanged, 0 regressed; findings 18 → 15) → reset (back to blank); the repo's controlled project was left unmodified (the session runs on a temp working copy). Full suite re-run this session: 394 passed, 7 skipped, 29 subtests passed (repo `.venv`, Python 3.14.4, 21.58 s). Committed as `1132f41` on `feat/interactive-demo` and pushed to `origin/feat/interactive-demo` (fast-forward from `d21b2a9`).

**Systemic risk vs. PHEI:** Systemic risk (CVE severity × topology) and PHEI (topology-only path-max × impact-multiplicity) are **separate results**. Risk is unavailable when topology or scoring evidence is missing.

**Clean repo scan vs. controlled demo:** The repo-root OSV-Scanner scan (0 findings) is a **clean-repository scan**, not a demo. The December demo uses a **controlled vulnerable project** (fixture with known CVEs) — never present the fixture's findings as real project findings. The two are distinct and must not be conflated.

## Status

### Current baseline (published baseline `83b10fb`, 2026-10-19)
- **Date:** 2026-11-09. **Branch:** `feat/inventory-report`. **HEAD (local):** `11937e4a9a9ea60eeea64c510d35855e170cfe31` (W10 handoffs, 2026-11-09). **Published tip:** `origin/feat/inventory-report` = `11937e4a9a9ea60eeea64c510d35855e170cfe31`.
- **Agent layer (`src/agent/`):**
- **Explanation + dashboard (committed 83b10fb):**  `src/explanation/` (3 files:
  `__init__.py`, `deterministic.py`, `local_model.py`) — a grounded deterministic
  explainer plus an optional **OpenAI/ChatGPT, Claude, or a custom** local-model client (env-only
  `OPENAI_BASE_URL` / `OPENAI_API_KEY`, stdlib `urllib`, per-finding deterministic
  fallback on any failure, bounded `max_calls` cap, no credentials committed).
  `src/web/` (4 files: `__init__.py`, `__main__.py`, `server.py`,
  `dashboard.html`): a minimal *read-only* stdlib `http.server` dashboard (no
  third-party deps) serving `dashboard.html` at `/` and the report at
  `/report.json`, rendering findings, risk limitations, the remediation plan,
  and the verification state **including `not_run`** (no resolution claim).
  Tests: `tests/test_explanation.py` (20), `tests/test_explanation_http.py` (7),
  `tests/test_dashboard.py` (10). All **committed** in 83b10fb and pushed to
  `origin/feat/inventory-report`.
- **Prior baseline (historical):** `a873a90` (2026-10-17), `1b4a8d9` (2026-10-03),
  `b4fc87c` (2026-10-02), `f1c59a8` (agent/enrichment/pipeline implementation),
  `6129e14` (remediation stage, last implementation commit before 83b10fb).
||- **Working tree:** tracked files **unmodified** at HEAD (`11937e4a9a9ea60eeea64c510d35855e170cfe31`).
|- **Test count:** 248 passed, 29 subtests — reported historical result (date 2026-10-19
  not independently verifiable from repository evidence; no test output file present).
  Full suite: 241 passed, 29 subtests, 2 warnings (re-run 2026-10-10): 53 reporter, 45 agent,
  26 enrichment, 23 pipeline, **24 remediation**, 11 NVD integration, 10 parser, 8
  report generator, 5 risk analyzer, 23 explanation, 7 explanation-HTTP, 13
  dashboard (23 explanation, 7 explanation-HTTP, 13 dashboard). The T-DE-02
  NVD integration suite currently passes (11).
  > **Unverified:** The aggregate totals "248 passed" and "241 passed" are **unverified**.
  > The per-module breakdown (53+45+26+23+24+11+10+8+5+23+7+13 = 248) does not
  > establish a passing-test total — it is a function-count listing, not a run result.
  > No test output file exists on disk to confirm either figure.


### Implementation state (published HEAD `11937e4a9a9ea60eeea64c510d35855e170cfe31`; 2026-11-09)
|- **Parser (T-DE-01):** `requirements.txt` + `pyproject.toml` (W3, merged) — 5 new test methods, 62 lines added. `parse_pyproject_toml()` reads `[project].dependencies` and `[project.optional-dependencies]` into a `DependencyGraph` with `edge_availability = "unavailable"`. **Status: 2/4 minimum formats (requirements.txt, pyproject.toml). Remaining to reach the ≥4 target: go.mod (W10 blocker). The W9 claim that `parse_package_json()` was committed (`1ad2a7b`) is incorrect — that commit does not exist in the repo.**
- **Engine (T-DE-02):** PHEI path-max scoring implemented
  (`calculate_path_weight` / `calculate_impact_multiplicity` / `calculate_phei`) +
  `UnavailableTopologyError` guard. NVD/OSV client code present
  (`src/engine/nvd_client.py`) — **NVD/OSV wiring closed (2026-11-03):** `get_cve_severity(node_key)` calls `NVDClient.query_nvd_api()` then `query_osv_api()`; MOCK_CVE_DB removed from production path. Real OSV-Scanner scan on repo root returned **0 findings** (clean). Rate-limiting / retry / exponential backoff implemented (5 req/30s no key, 50/30s with key).
- **Reporter (T-DE-03):** `RiskReport` dataclass + `src/reporter/interface.py` +
  `report_generator.py` present. Inventory serializer implemented; **dependency-graph
  serializer unimplemented (W10 deliverable)**. The **read-only stdlib dashboard** (`src/web/`) is
  **committed** (83b10fb) — a stdlib `http.server` + `dashboard.html`, serving the
  report and its page; the full Flask+D3 dashboard (T-DE-04) is still not started.
|- **Agent (T-DE-03 AI layer):** implemented + tested — new `src/agent/` package
  (bounded tool loop, `EvidenceTrail`, allowlisted tools, deterministic grounded policy
  with no model, `compare_scans`). **45 passing tests** (`tests/test_agent.py`).
  Plus **remediation** (`build_remediation_plan` / `verify_remediation`; committed in
  `6129e14`): `build_remediation_plan` (pure; one item per finding; fixed versions
  verbatim; severity left `None` / evidence-only) + `verify_remediation` (user-supplied
  after scan; no after scan → `not_run`, no resolution claim; unusable after report
  fails closed to `not_run`). **24 passing tests** (`tests/test_remediation.py`).
  A **real** model backend (**OpenAI/ChatGPT, Claude, or a custom endpoint**, user-selected) is **resolved** — the user selects and configures the provider; deterministic fallback when no provider configured.
  current runs use the deterministic policy (`used_llm=False`). The **explanation layer**
  (`src/explanation/`, **committed** 83b10fb) provides a grounded deterministic
  explainer plus an optional **OpenAI/ChatGPT, Claude, or a custom** local-model client (env-only config,
  per-finding deterministic fallback) — tested by `tests/test_explanation.py` (23) and
  `tests/test_explanation_http.py` (7).

> Test counts are **historical** unless re-run. The "pytest 79 passed" figure dates to
> the `5b8a1f7` baseline and has been **superseded**: the full suite now runs
> **241 passed, 29 subtests, 2 warnings** (re-run 2026-10-10): 53 reporter, 45 agent,
> 26 enrichment, 23 pipeline, **24 remediation**, 11 NVD integration, 10 parser, 8
> report generator, 5 risk analyzer, 23 explanation, 7 explanation-HTTP, 13
> dashboard (23 explanation, 7 explanation-HTTP, 13 dashboard). The T-DE-02
> NVD integration suite currently passes (11).

## Unresolved technical contradictions (do not guess)
- Dashboard stack: **settled** — stdlib `src/web/` (read-only, 127.0.0.1, no third-party deps) is the December deliverable. Flask+D3 deferred to W12. The `src/web/osv_normalizer.py` (committed) normalizes OSV JSON for the dashboard contract.
- Search bar: implemented — `package-search` input + severity-filter select present in `src/web/dashboard.html` (merged via PR #7, `feat/aliyan-w8-dashboard-filters`); end-to-end verification against Mode B output is W11 (Aliyan).
- Severity filter: plan expects numeric `severity_score` threshold (≥ 7.0 matches; below 7.0 = Unknown; null = Unknown).
- go.mod indirect deps: resolved — RD-W10-01 (`docs/REVIEW-DECISIONS.md`): direct only by default; `include_indirect=True` opt-in for indirect modules.
- **OSV severity mapping:** resolved — TASKS.md §DECISIONS (Low: 0.1–3.9, Medium: 4.0–6.9, High: 7.0–10.0).
- Professor recommendations (agent handoffs with context blocks, evidence-grounded solutions, user approval before code changes, ML/model support, architecture diagrams) are **proposed design work pending team/sponsor agreement**; they are not implemented. The current remediation behavior is read-only (no manifest edits, no package installs, no execution of project code; no resolution claim without an after-scan).