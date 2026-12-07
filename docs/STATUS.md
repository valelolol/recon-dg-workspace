# STATUS — Recon-DG

**Date:** 2026-12-07 (CST)
**Host:** vale-llm
**Active branch:** `feat/interactive-demo` (feature HEAD `df5349b` + docs commits `22fe137`, `c214802`, `ae3b9ff`, and this one; pushed — in sync with `origin/feat/interactive-demo`; `feat/inventory-report` is behind; `main` contains the W10→W11 merge via PR #15).
**Last feature commit:** `df5349b` "style(dashboard): title uses label font; lime accent -> blue with white text" (2026-12-07), following `0e88552` (title fonts + banner), `46027d4` (violet/lime visual refresh with bundled offline fonts), `3fd40d0` (Windows CI success record for `f6669d4`), and `f621dcd` (demo verification-flow fixes + desktop restart model persistence).
**Local worktree:** clean except pre-existing untracked files (untouched): `uv.lock`, `docs/demo-validation/rehearsal-2026-11-29/`. The 2026-12-07 dashboard visual refresh is committed in `46027d4`; the title-font + banner integration in `0e88552`; the user-directed title-font reversal (label face, Maratype dropped) + lime→blue accent recolor in `df5349b`. **Windows CI:** run 47868649296 (head `df5349b`, 2026-12-07) completed **success** — all 17 steps green, including the **frozen-exe self-test with the five-bundled-asset check** (UAV ×2, Maratype.otf, NuCore-Condensed.otf, banner.jpg), proving the packaged app serves every bundled asset offline; artifact `recon-dg-windows-desktop` (32.5 MB, id 16080972804) and `recon-dg-example-project` (id 16079534916) at https://github.com/valelolol/recon-dg-workspace/actions/runs/47868649296. Previous successful run: 47859347264 (head `0e88552`) for the title-font + banner integration; before that 47796632955 (head `22fe137`) for the visual refresh. Remaining: field verification of the refreshed dashboard on the Windows machine with the new artifact. (Runs readable via unauthenticated REST from this host; `gh` CLI is not installed.)
**Published baseline:** `83b10fb` ("feat: add opt-in explanations and read-only dashboard", 2026-10-19) — last implementation baseline before the W10 serializer + dashboard-validation work (`b899ce8`, `3b7de56`, `d0d2d80`).

`6129e14` ("feat(agent): add evidence-grounded remediation verification", 2026-10-10)
is the last commit that changed implementation code before the explanation/dashboard slice.
The published baseline **includes** the `src/agent/` investigation layer, the **remediation
stage** (`build_remediation_plan` / `verify_remediation`, published in `6129e14`), `src/enrichment/`,
`tests/data/osv-scanner.json`, `tests/test_agent.py`,
`tests/test_report_generator.py`, `tests/test_enrichment.py`,
`tests/test_pipeline.py`, and `tests/test_remediation.py`.

The explanation + dashboard layer (`src/explanation/` ×3, `src/web/` ×4, 3 test files)
is **committed in 83b10fb** and pushed — not untracked.

*Historical prior states (label only, not the current state):* `f1c59a8`
("Implement evidence-grounded agent and scanner pipeline" — added the
agent/enrichment/pipeline implementation; now superseded by `6129e14` which commits
the remediation stage); `1b4a8d9` (docs-only); `b4fc87c` (docs-only) and the other
docs-only publishes did not change implementation code; `c548f32` added NVD/reporter/
scanner scaffolding.

*This session (2026-10-19):* reconciled docs against accepted scope; updated README.md,
TASKS.md, and docs/STATUS.md to reflect the published commit 83b10fb (explanation +
dashboard committed and pushed). The full suite now runs **248 passed, 29 subtests**
(2026-10-19 — reported historical result, date not independently verifiable from
repository evidence). **Working tree:** tracked files unmodified at HEAD.

*This session (2026-11-29):* ran the December demo readiness rehearsal end-to-end in a disposable copy; all six steps verified — OSV-Scanner scan (18 findings, exit 1), report generation (topology known, PHEI 6.000, systemic risk 2.264), dashboard serve (HTTP 200; search + severity filters verified), model explanation (local Bonsai 2.5 at `OPENAI_MAX_TOKENS=1024` → model output for 17/18 findings, deterministic fallback for the rest), and remediation in a disposable copy (pyyaml 5.1→5.4: 18 findings → 15, pyyaml 3 → 0; urllib3/requests unchanged). Full suite: 322 passed, 7 skipped, 29 subtests passed (2026-11-29). **Key correction:** the local model now requires `OPENAI_MAX_TOKENS=1024` for model output — the previously documented 512 now falls back to deterministic. **Final rehearsal runbook finalized** (`docs/demo-validation/dec-8-rehearsal.md` § 4 — every command cross-checked against the actual CLI, and approval-gate failure modes verified with live exit codes/messages: missing flag → exit 2, missing approval file → exit 1, mismatched approval → exit 1, refuse to apply; W11 evidence table updated to the verified messages). Docs updated only (`docs/demo-validation/`, `docs/STATUS.md`, `TASKS.md`); no implementation changes; no commit/push.

*This session (2026-11-30):* completed and verified the dashboard-interactive demo flow — upload → scan → agent → remediation → verify — over the workshop session API, operating on a temp working copy (the repo's controlled project is never modified). Added `src/web/workshop.py` (upload/scan/analyze/propose/apply/verify/snapshot/reset), extended `src/web/server.py` with the workshop POST endpoints (read-only mode preserved via `--read-only`), wired the upload/scan/agent/remediation UI in `src/web/dashboard.html`, and added `tests/test_workshop.py` (30 tests). Verified live over HTTP against `examples/controlled-project/` (real OSV-Scanner + `uv lock`): scan → 18 findings (known topology); analyze → 26 turns, deterministic, no LLM; propose → pyyaml 5.1→5.4 (6 advisories); apply rejected without approval (400) and on mismatch (400, "Expected exactly: 'APPROVED pyyaml==5.4'"), applied with correct approval (200, lockfile regenerated); verify → status `verified`, resolved=6, new=0, unchanged=30, regressed=0, findings 18 → 15. Full suite: 352 passed, 7 skipped, 29 subtests passed (repo `.venv`, Python 3.14.4). Also corrected the stale STATUS.md header (HEAD is now `abe5c50` with the W11 implementation committed). No commit/push; all new/modified files remain uncommitted in the working tree.

*This session (2026-11-30, continued):* two demo-rehearsal corrections, both verified against the working tree. (1) Remediation target correctness — confirmed the plan proposes the package-level target (highest clean, git-SHA-dropped fixed version across all of a package's advisories), not the first advisory's: pyyaml 5.1 → 5.4 (not 5.2b1), requests → 2.33.0, urllib3 → 2.8.0. (2) CRLF preservation — `Workshop._write`/`_read` (`src/web/workshop.py`) now use `newline=""` so Windows-originated (CRLF) uploads are written byte-for-byte instead of becoming invalid `\r\r\n` TOML; added 2 regression tests to `tests/test_workshop.py`. Re-verified the full flow live over HTTP **with CRLF input** (real OSV-Scanner + `uv lock`): upload → scan (18 findings) → analyze (deterministic) → propose (pyyaml 5.1 → 5.4) → apply with approval (200, lockfile regenerated) → verify (status `verified`, resolved=6, new=0, unchanged=30, regressed=0, findings 18 → 15). Full suite this session: **358 passed, 7 skipped, 29 subtests passed** (repo `.venv`, Python 3.14.4, 15.5s). No commit/push; all changes remain uncommitted in the working tree.

*This session (2026-12-01):* fixed the interactive demo startup and UI flow. Startup: the workshop session is now attached by default, so the dashboard starts blank — `/report.json` is `{}` and `/snapshot` reports all flags false until the first upload/scan; `--workshop` makes it explicit and `--read-only` serves the static report only (mutually exclusive with `--workshop`, SystemExit 2 on conflict). Findings: rendered grouped by severity (critical/high/medium/low/unknown) with every finding shown (no per-group cap), and expand/collapse toggles that actually update their own labels. Agent section: a new `/model` endpoint reports the model-endpoint configuration as booleans only (base URL and API key never echoed); the UI shows the missing-configuration note (pointing at `OPENAI_BASE_URL`/`OPENAI_API_KEY` + `--model ON`) instead of falling back silently — `model_active` is true only when the flag is ON and both env vars are set. Errors: session-state errors return 400 with a clear message instead of 500. Added 13 tests to `tests/test_workshop.py` (CLI startup modes, snapshot tracking, analyze over HTTP, reset to blank, `/model` booleans/activation, grouped-findings rendering, toggle label updates, blank-state rendering, model-config visibility). Verified: full suite **394 passed, 7 skipped, 29 subtests passed** (repo `.venv`, 2026-12-01); live smoke test — server started with `--model OFF --workshop`, `/` → 200, `/report.json` → `{}`, `/snapshot` blank, `/scan` without upload → 400. Committed to `feat/inventory-report` and pushed to `origin/feat/interactive-demo` (fast-forward).

*This session (2026-12-01, continued):* made ZIP upload the primary path in the interactive demo — `dashboard.html` `uploadZip` → `Workshop.upload_zip` (`src/web/workshop.py`) with safe extraction (rejects symlinks, devices, sockets, FIFOs, absolute paths, `..` traversal; bounded entry count and size), project-root detection, and dependency-file discovery (`uv.lock`, `pyproject.toml`, plus `requirements.txt`/`Pipfile`/`package.json`/`poetry.lock`/others) with plain-language missing-file notes; the lockfile + manifest upload is kept as a collapsed `advanced` path. Fixed the Reset null-report crash (`if(!report) report={}`), added a next-step action banner (`showNextAction`) and a session-snapshot refresh (`refreshSession`) after each step, and exposed apply progress so the dashboard polls `/progress` every 800 ms. Verified end-to-end in a real browser: blank → upload ZIP → scan (18 findings) → analyze (deterministic) → review → approve → apply (200, lockfile regenerated) → verify (status `verified`; 6 resolved, 0 new, 30 unchanged, 0 regressed; findings 18 → 15) → reset (back to blank); the repo's controlled project was left unmodified (temp working copy). Full suite re-run: **394 passed, 7 skipped, 29 subtests passed** (repo `.venv`, Python 3.14.4, 21.58 s). Committed as `1132f41` on `feat/interactive-demo` and pushed to `origin/feat/interactive-demo` (fast-forward from `d21b2a9`). This file + `TASKS.md` updated to match in a follow-up docs commit on the same branch.

*This session (2026-12-01, Windows desktop):* packaged RECON-DG as a Windows double-click desktop executable (T-DE-05, Standalone GUI). Added `src/desktop/` (`app.py`, `config.py`, `tools.py`): starts the dashboard backend in a background thread, opens the dashboard in a python-webview window (browser fallback if webview is unavailable), ties the backend lifecycle to the app window (clean shutdown on window close), auto-provisions pinned OSV-Scanner 2.6.0 + uv 0.12.17 into `%LOCALAPPDATA%/recon-dg/tools` on first run, and persists optional OpenAI-compatible model-endpoint settings (no model bundled). Added `.github/workflows/windows-desktop-build.yml` (PyInstaller one-file windowed build on `windows-latest`, publishes the `recon-dg-windows-desktop` artifact). Verified on Windows — GitHub Actions run #3, commit `55d29d1`, branch `feat/interactive-demo` (committed and pushed; no local commits ahead of origin): source self-test and frozen-exe self-test with `--require-scan` (real OSV-Scanner scan) both pass. Artifact `recon-dg-windows-desktop` (~31 MB, `RECON-DG.exe`) published. Not yet verified on Windows: the actual GUI window opening (python-webview), clean shutdown via window close, the `/verify` endpoint, and interactive browser steps — the self-test covers upload/scan/propose but not verify or the window lifecycle. Scanning requires network access to OSV. Docs updated this session (not yet committed).

*This session (2026-12-02, Windows desktop):* fixed the Windows desktop scan failure (HTTP 500 on `/scan`). Root cause: external tools were launched with bare `subprocess.run(text=True)`, which decodes captured output with the *platform locale* codec (cp1252 on many Windows installs) while OSV-Scanner emits UTF-8 — the scan crashed with `UnicodeDecodeError` before the dashboard ever saw it. Added `src/diagnostics.py`: `run_tool_subprocess()` is now the single launch point for external tools (forces `text=True` + `encoding="utf-8"`; on Windows adds `creationflags=CREATE_NO_WINDOW` so the windowed executable never flashes a CMD window) and `log_subprocess_failure()` appends the redacted command, exception traceback, exit code, and captured stdout/stderr to `%LOCALAPPDATA%/recon-dg/recon-dg.log` (XDG dir elsewhere) without ever raising. All launches routed through the wrapper (`src/pipeline.py`, `src/remediation.py`, `src/agent/scan_runner.py`, `src/web/workshop.py`). Dashboard: scan failures are now visible in the status element (red `error` class + the scanner's stderr in the message), and in-flight `/progress` polls can no longer overwrite the final message (stop flag checked before writing). Tests: new `tests/test_diagnostics.py` (16 tests, including the UTF-8-vs-cp1252 root-cause regression, the `CREATE_NO_WINDOW` check, redaction, and log capture); workshop mocks moved from `src.web.workshop.subprocess.run` to the new `run_tool_subprocess` call site; dashboard HTML regression tests for error visibility and poll-stop. Full suite: **414 passed, 7 skipped** (repo `.venv`, Python 3.14.4, 21.6 s, 2026-12-02). Committed as `ed9a576` on `feat/interactive-demo` and pushed to `origin/feat/interactive-demo`. Verified on Windows: GitHub Actions run #6 (commit `ed9a576`) — source self-test and frozen-exe self-test with `--require-scan` (real OSV-Scanner scan) both pass; artifacts `recon-dg-windows-desktop` (32.4 MB, `RECON-DG.exe`) and `recon-dg-example-project` published (both expire 2027-03-02). Docs updated this session (not yet committed).

*This session (2026-12-02, Windows desktop):* fixed the *remaining* Windows `/scan` 500 — the working-directory root cause that the earlier fix (`ed9a576`) did not address. `ed9a576` resolved the UTF-8 capture, CMD-window flash, failure logging, and UI error display, but `upload_zip` still set the working copy to the ZIP extraction root (or the single top-level directory). For a project ZIP nested one level deep *without* an explicit directory entry, that leaves the manifest one level too deep; `osv-scanner scan <dir>` only recognises manifests at the scanned directory's top level, so it reported "No package sources found" (exit 128) and the scan returned HTTP 500. Confirmed from the user's Windows log: `osv-scanner scan source C:\Users\...\recon-dg-zip-d5lpqdn5 --format json` → "No package sources found" (2 dirs visited, 0 Extract calls). `upload_zip` now re-roots the working copy to the directory that actually contains the lockfile/manifest (a no-op when the files are already at the extraction root), and `reset()` removes the full extraction root (not just the working sub-directory) so the nested working copy is cleaned up. Tests: added `tests/test_workshop.py` regression tests for the nested-without-dir-entry, nested-with-dir-entry, and flat ZIP layouts. Full suite: **418 passed, 7 skipped** (repo `.venv`, Python 3.14.4, 21.61 s, 2026-12-02). End-to-end verified with the real OSV-Scanner across all three ZIP layouts (18 findings each, no temp-dir leaks). Committed as `19fd528` on `feat/interactive-demo`.

*This session (2026-12-03, Windows desktop):* fixed the Settings "Test connection" for the llama-swap model endpoint. Root cause: the request URL was built as `base_url.rstrip("/") + "/v1/chat/completions"`, so a base URL entered with the `/v1` suffix (the llama-swap convention, e.g. `http://100.86.193.106:8090/v1`) was requested at `/v1/v1/chat/completions` and returned 404 — even though `GET /v1/models` on the same host worked. Added `chat_completions_url()` in `src/explanation/local_model.py` that normalizes both the host-root (`http://host:port`) and API-root (`http://host:port/v1`) conventions to a single `/v1` segment (trailing slashes stripped); used it in both call sites (`_chat_completions_request` in `local_model.py` and `_test_model_endpoint` in `src/web/server.py`) and exported it from `src/explanation/__init__.py`. Updated the dashboard base-URL placeholder to show both forms. Added regression tests in `tests/test_explanation_http.py` (both base-URL forms assert the request path is `/v1/chat/completions` — not `/v1/v1/...` — and the configured model is sent; plus direct `chat_completions_url` normalization including the exact llama-swap endpoint). Verified: `tests/test_explanation_http.py` + `tests/test_explanation.py` + `tests/test_dashboard.py` → **53 passed** (repo `.venv`, Python 3.14.4, 2026-12-03). No model files downloaded on Windows — the test only issues an HTTP request. Committed as `fd2ecce` on `feat/interactive-demo` and pushed to `origin/feat/interactive-demo` (triggers the Windows desktop build CI, `.github/workflows/windows-desktop-build.yml`).

*This session (2026-12-03):* added the model-endpoint "Fetch models" discovery to the Settings panel — the free-text "Model name" field is now a dropdown populated from the endpoint's `GET /v1/models` list, so the user picks a model the endpoint actually exposes. Added `models_url()` in `src/explanation/local_model.py` that normalizes both the host-root (`http://host:port`) and API-root (`http://host:port/v1`) conventions to a single `/v1/models` path (trailing slashes stripped, never doubles `/v1`), `parse_model_ids()` (defensive extraction of `data[].id`; returns `[]` for non-dict bodies, missing/non-list `data`, or entries without a string `id`), and `fetch_models()` (single `GET /v1/models` with the API key in the `Authorization` header; returns `{"connected", "models", "message"}` and never echoes the key or endpoint). Exported the helpers from `src/explanation/__init__.py`. Added the `/models` endpoint in `src/web/server.py` (base URL + API key from the form, falling back to the configured env values; only model ids returned, the key never echoed to the client). Dashboard: a "Fetch models" button populates the dropdown; save uses the selected model and preserves the saved model if it is not in the latest fetch list; the API key is a password field that is never displayed, pre-filled, or logged. No model files are downloaded on the user's machine — requests go to the endpoint. Added tests: `tests/test_explanation.py` (models_url normalization, parse_model_ids, fetch_models success and failure modes — no base URL, non-2xx, malformed body, empty data, network error — and auth header) and `tests/test_explanation_http.py` (real server: both base-URL forms hit `/v1/models` without `/v1/v1`, non-2xx, connection-refused, and no credential echo) plus `tests/test_workshop.py` (`/models` fetch + unreachable endpoint, model_active requires flag + credentials, model config visible in agent section). Full suite: **438 passed, 7 skipped** (repo `.venv`, Python 3.14.4, 2026-12-03). Committed as `c6fe306` on `feat/interactive-demo` and pushed to `origin/feat/interactive-demo` (triggers the Windows desktop build CI, `.github/workflows/windows-desktop-build.yml`).

*This session (2026-12-03, continued):* fixed the Settings "Test connection" timeout for remote endpoints with cold-start latency (e.g. llama.cpp / llama-swap). `_test_model_endpoint` (`src/web/server.py`) now uses a generous, configurable timeout (`_MODEL_TEST_TIMEOUT_S = 180.0` by default, overridable via the request body) and reports a timeout as a distinct "no response within Xs — the model may still be loading (cold start). It usually responds on the next request." condition rather than a generic connection failure. The dashboard shows "Starting model / waiting for response…" while the test runs and disables the button, keeping the UI responsive; model listing keeps its own shorter 5s timeout so the dropdown stays fast. Added `tests/test_web_server.py` (13 tests: timeout handling — unit + loopback end-to-end — and the new UI status). Full suite: **451 passed, 7 skipped, 29 subtests passed** (repo `.venv`, Python 3.14.4, 2026-12-03). Committed as `24d6a92` on `feat/interactive-demo` and pushed to `origin/feat/interactive-demo`. Verified on Windows: GitHub Actions run #11 (commit `24d6a92`) completed successfully in 1m 55s; artifact `recon-dg-windows-desktop` published.

*This session (2026-12-03, continued):* fixed the dashboard startup hang that shipped in Windows Desktop Build #11 (commit `24d6a92`): the dashboard inline script contained a JavaScript syntax error — the Settings "Test connection" POST body had been corrupted to `api_key:***` — which aborts the entire inline script, so the initial `fetch('/report.json')` never ran (page stuck on "Loading report…") and no event handlers were ever bound (Settings tab unusable). Restored the body to `api_key:keyInput.value` and wrapped the three startup fetches (`/report.json`, `/snapshot`, `/model`) in a 10-second `fetchWithTimeout` (AbortController) so a slow or not-yet-ready server shows a visible "request timed out" error instead of hanging indefinitely. Regression tests: `tests/test_dashboard.py` (full inline script parses with `node --check`; test-connection sends the key from the input, never `***`; timeout wrappers on all three startup fetches + "request timed out" message) and `tests/test_workshop.py`. Full suite: **454 passed, 7 skipped, 29 subtests passed** (repo `.venv`, Python 3.14.4, 2026-12-03).

*This session (2026-12-03, continued):* broadened the interactive demo's ZIP upload so GitHub project ZIPs scan without `uv.lock`/`pyproject.toml`. Detection: `_find_dependency_files` now also collects every `requirements*.txt` (ordered shallowest-first, canonical `requirements.txt` preferred at equal depth) and returns them alongside the lockfile/manifest; `upload_zip` selects one as the scan input (only when there is no lockfile), re-roots the working copy at the directory holding the declarations (nested layouts work), and reports the selection — `scan_input`, `scan_kind`, `scan_available`, `remediation_available`, `found.requirements`, `selected_requirements`, plus plain-language notes (including which files were found but not scanned). Scan: lockfile → the existing resolved-graph flow unchanged; requirements → OSV-Scanner source mode over the working directory + `parse_requirements` inventory graph via the new `build_report_from_graph()` (`src/pipeline.py`) — `scan_mode="requirements"`, topology/PHEI/risk `unavailable` (no score fabricated from an inventory-only input); pyproject-only → resolved with `uv lock` (`_resolve_pyproject_lock`), and a resolution failure is reported with the resolver's own reason (dependency data is never invented). Remediation is gated separately: `apply`/`verify` raise explicit state errors for requirements projects explaining that RECON-DG edits a uv project's manifest and regenerates its lockfile, so nothing is guessed or written. Dashboard: scan-button gating uses `scan_available` (backward-compatible fallback to `has_lockfile`), the upload status shows the scan input and ordered notes, and the next-action banner flags remediation unavailability; fixed stale-note accumulation (notes from a previous upload are cleared on re-upload and reset). Tests: 15 new (`WorkshopRequirementsScanTests` — detection/selection, nesting, precedence, inventory-only scan, pyproject resolution + failure, remediation gating, snapshot/advanced-upload/reset state). Full suite: **471 passed, 7 skipped, 29 subtests passed** (repo `.venv`, Python 3.14.4, 2026-12-03). Pyright: 0 errors in the changed `src/` files; the 23 pre-existing `tests/test_workshop.py` errors are unchanged from HEAD (verified against the HEAD baseline). Committed as `37b27a6` on `feat/interactive-demo` and pushed to `origin/feat/interactive-demo` (triggers the Windows desktop build CI); this file + `TASKS.md` updated in a follow-up docs commit on the same branch.

*This session (2026-12-04):* two interactive-workshop improvements. (1) **Retained session history** — `Workshop.remediation_history` (`src/web/workshop.py`) is seeded by the first scan with the original remediation plan + baseline findings count; `apply()` records each applied package/version bump (installed → target, approval, timestamp) and `verify()` records the latest verification result (status, summary, before → after counts). A re-scan never rebuilds the plan from the after-scan report or erase verification state; Reset and a different lockfile/ZIP upload start a fresh session, while re-uploading the same lockfile keeps it. The report carries `remediation.history`; the dashboard renders a "Session history" section (applied bumps + latest verification) and keeps showing the original plan after apply+verify. (2) **"Export updated project"** — new `POST /export` endpoint (`src/web/server.py`): returns the updated working copy as a base64 ZIP (browser download) or writes it to `dest_path` (desktop Save-As). `export_zip_bytes()` places every entry under one top-level project-root folder (the uploaded ZIP name or the archive's single top-level directory, so nested GitHub-ZIP layouts export cleanly) and excludes RECON-DG's own artifacts (`*.orig` backups, `report.json`/`osvscan.json`, `__pycache__`/cache/venv directories). The original upload and working copy are never modified; export without a session returns 400. Desktop shell (`src/desktop/app.py`): `_DesktopBridge` js_api `save_project` with a native Save As dialog (pywebview v5 module-level and v6 window-method APIs, plus a Tk fallback); the dashboard adds an "Export updated project" button (enabled once the session has scanned) with a browser blob-download fallback. Tests: 17 new regression tests in `tests/test_workshop.py` (6 session history, 8 export unit, 3 HTTP end-to-end). Full suite: **492 passed, 7 skipped, 29 subtests passed** (repo `.venv`, Python 3.14.4, 2026-12-04). Live end-to-end verified: real server on `127.0.0.1:8765`, uploaded `demo-project.zip` (uv.lock fixture + pyproject.toml + sources), real OSV-Scanner scan (0 findings — the fixture packages are fictitious), report carried the seeded history; `/export` verified in both modes (browser ZIP: 4 files under `demo-project/`; `dest_path`: wrote `/tmp/recon-e2e/saved-copy.zip`); the repository fixture files were untouched. Committed as `55c438e` on `feat/interactive-demo` and pushed to `origin/feat/interactive-demo` (triggers the Windows desktop build CI).

*This session (2026-12-04, continued):* added the **Session Q&A chat** to the workshop dashboard. New `src/explanation/chat.py` — `chat_answer()` assembles grounded session facts from the current workshop state (scan kind, findings count + severity breakdown, affected packages, topology availability, PHEI / systemic risk, top findings, remediation plan + retained history, verification state); the optional OpenAI-compatible model endpoint (same `OPENAI_BASE_URL`/`OPENAI_API_KEY` configuration as the explanation layer) may only restate those facts, and when the model is off or the call fails the answer falls back deterministically to the facts themselves. Each response carries `{answer, used_llm, model, error}` — `used_llm` is true only when the endpoint actually answered; findings are never fabricated. `Workshop.chat()` (`src/web/workshop.py`) keeps the chat history capped at the 20 most recent messages, cleared on reset / re-upload; new `POST /chat` (`src/web/server.py`) answers a free-text question about the current session (empty question → 400). Dashboard: a Session Q&A panel with transcript, per-answer source labels (model / grounded facts / model failure), Enter to send, a status line tied to the `/model` configuration, and the transcript cleared on reset. Tests: 27 new in `tests/test_chat.py`; both new files are ruff-clean. Full suite: **519 passed, 7 skipped, 29 subtests passed** (repo `.venv`, Python 3.14.4, 34.83 s, 2026-12-04). Committed as `de3b806` on `feat/interactive-demo`; this docs commit and `de3b806` pushed to `origin/feat/interactive-demo` (triggers the Windows Desktop Build CI, `.github/workflows/windows-desktop-build.yml`).

*This session (2026-12-05):* three fixes committed and pushed to `origin/feat/interactive-demo`. (1) `25e6527` "fix(model): API key optional — endpoint URL alone activates the model": Settings showed "Model active: no" with endpoint + model configured and no API key, but unauthenticated local endpoints (llama.cpp / llama-swap) are the common case — `base_url` alone now gates activation everywhere (`/model` status, `OpenAILocalClient.is_configured()`, `chat_answer()`; an empty key is sent as an empty Bearer token; desktop config sets `OPENAI_API_KEY` only when non-empty, else pops it; dashboard status text and key placeholder note the key is optional). Deterministic fallback on endpoint failure unchanged. Focused tests: 224 passed; full suite 523 passed, 7 skipped. (2) `7d91304` docs-only: aligned the `_model_active` comment in `src/agent/agent.py` with the new activation rule. (3) `cb88999` "fix(remediation): re-apply guards, clean rollbacks, visible before/after": `apply()` rejects already-applied packages (400) instead of failing at `uv lock`; `RemediationError` maps to a state error, not an unhandled 500; the manifest is backed up/restored at its real path (nested ZIP layouts) so a failed apply rolls back cleanly; the `do_POST` catch-all returns a JSON error instead of an empty connection (browser "Failed to fetch"); the dashboard marks applied packages from the retained session history (survives rescan and reload), withholds re-apply buttons, and excludes them from batch selection; `verify()` backfills findings before/after onto `remediation.verification` so the response is self-contained ("Findings: N → M"). Verified: 523 passed / 7 skipped / 29 subtests plus a live HTTP repro (upload → scan → individual apply → re-apply 400 → interdependent 500 + rollback → batch apply → stale batch 400 → verify 18 → 0 → rescan retains plan/applied/verification → re-apply 400).

*This session (2026-12-05, continued):* model-client request timeout — cold-start-safe default (committed in `89f2197`). `LocalModelConfig.timeout_s` defaulted to a hard 10 s, so a cold-starting local model (llama.cpp / llama-swap mmap-loading a multi-GB GGUF before the first token) could exceed it — the request was silently discarded and the explanation / Session Q&A chat answer fell back to deterministic text even though the endpoint works. The default is now 120 s (`timeout_s: Optional[float] = None`, resolved in `__post_init__`), tunable per deployment via `OPENAI_TIMEOUT_S`; precedence is an explicit `timeout_s` argument > `OPENAI_TIMEOUT_S` (when it parses to a positive number) > the 120 s default, and a malformed or non-positive override never breaks the client. `_chat_completions_request`'s own default was aligned to 120 s so a direct call behaves like a config-built one; `src/explanation/chat.py` and the `OpenAILocalClient` call sites pass the resolved float. Tests: 7 new cases in `tests/test_explanation.py` (default 120 s; env override; parametrized invalid env `abc`/`0`/`-5`/`""` keeps the default; explicit argument beats env). Verified: full suite **530 passed, 7 skipped, 29 subtests passed** (repo `.venv`, Python 3.14.4, 36.3 s, 2026-12-05); ruff rule codes on the three changed files identical to the HEAD baseline (no new findings). Committed in `89f2197` (with the completion-floor fix) and pushed to `origin/feat/interactive-demo`.

*This session (2026-12-05, evening block — llama-swap contention investigation, remediation-400 triage, completion-floor fix, push):* Task: determine whether Hermes and RECON-DG were competing for the llama-swap model slot behind the Windows demo's failures, fix the app-side defects without touching the inference server, and diagnose the remediation 400. **Contention: no evidence found.** llama-swap's 404s are router misses for *unknown model ids* — reproduced live: `definitely-not-a-model` → `{"message":"no router for requested model"}` in 5.4 ms — and the laptop's Dec-3 `/v1/v1/chat/completions` 404s were the client base-URL doubling bug already fixed by `fd2ecce` (the laptop was running a pre-`fd2ecce` build). GPU memory (~10 GB/card) is the idle `qwen4-35b` server (llama-swap ttl 900 s keeps it loaded); a live probe while Hermes was idle returned HTTP 200 in 5.9 s. The laptop's Dec-3 500s (0.4–6.5 ms, small bodies) are llama-swap backend errors during model cold starts, and the 499s at ~5.0 s are the client's then-10 s timeout firing on cold-start latency — both addressed by the 120 s default committed in `89f2197`. **llama-swap configuration untouched** (19 entries, on-demand loading; no multi-model claim is made — the config proves on-demand switching, not simultaneous loading). **Remediation 400: the observed 400s are the intended guards, not a defect** — missing `target_version`/approval, approval/target mismatch, already-applied re-apply, and requirements.txt-project rejection all return 400 by design (`WorkshopStateError` → 400 in `src/web/server.py`). Full flow verified live on the VM against `examples/controlled-project`: upload → scan (36 findings) → analyze → propose (pyyaml→5.4, urllib3→2.8.0) → apply (`uv.lock` + `pyproject.toml` rewritten, `.orig` backups, `uv lock` re-resolved) → verify (0 findings, topology known, score 0.0). **New fix:** the completion-budget floor — qwen4-35b truncates explanations at the default `max_tokens=256` (reasoning model spends the budget on `reasoning_content`; `finish_reason="length"`, 68 chars content); `_one_call` now floors at the shared `_MIN_COMPLETION_TOKENS = 700` (details in the TASKS.md entry; verified end-to-end: 3/3 live explanations complete, `source="model"`, 620–677 chars). Suite 530 → **533 passed, 7 skipped, 29 subtests**. Committed in `89f2197` (timeout fix + floor fix + tests) and pushed with this docs commit. Windows CI: the `cb88999` build completed successfully (2026-12-05 18:15:50Z); the build for `89f2197` + docs (`cfee517`) completed successfully (run 47577914688, 2026-12-05 22:38:57Z) with artifacts `recon-dg-windows-desktop` and `recon-dg-example-project` published — field verification of both flows on the Windows machine with the new artifact is the remaining step before the demo is called fixed.

*This session (2026-12-06):* fixed the two Windows demo defects from the user's 2026-12-05 screenshots, verified both live, committed as `f621dcd` (9 files, +633/−12). **(1) Session Q&A deterministic fallback:** the desktop app started its backend from the `config.json` defaults (model disabled) and never re-read `~/.recon-dg/settings.json` — the file the dashboard's `POST /settings` writes — so every fresh app start silently reverted to deterministic mode even though the Settings tab showed the endpoint saved, checked, and "connection OK" (a successful Test-connection proves reachability only, never that chat uses the model). Fix: `_restore_saved_model_settings()` in `src/desktop/app.py` re-applies the saved settings before the server starts. Verified with a fresh headless process running the real desktop startup path (`use_model` `False`→`True`; `/model` `model_active: true`), then a real Session Q&A through the dashboard UI: `used_llm: true`, `model: qwen4-35b`, `error: ""`, answer rendered and labelled "answered by model: qwen4-35b" (screenshot `ui-chat-model-answer.png`, `evidence-ui-chat.json` under `/tmp/recon-dg-repro/`). **(2) Apply → Verify:** the batch Verify button was created disabled and never re-enabled (`ae682f9`) — the dead attribute is removed and a `verifyPending` card now explains that lockfile regeneration proves nothing until the after-scan runs; the osv-scanner alias double-count (demo project: 36 alias records → 18 distinct advisories, producing `unchanged_count: 36` against an 18-finding baseline) is collapsed by `_merge_alias_findings()` in `src/agent/normalizer.py`. Live through the real dashboard buttons: individual apply requests 2.28.0→2.33.0 → verify `verified`, 11→7 (4 resolved, 7 unchanged); batch apply [requests, urllib3] in one lock regeneration → verify `verified`, **18→3** (15 resolved, 3 unchanged, 0 regressed). Recorded dependency conflict: an individual `urllib3==2.8.0` apply is unsatisfiable while `requests==2.28.0` pins `urllib3>=1.21.1,<1.27` (`uv lock`: "No solution found when resolving dependencies", 500 + clean rollback) — the batch path changes both pins together, which resolves; no approval or version check was weakened. **(3) Startup blocking:** model explanations for the static report ran one completion per finding (120 s timeout each) before the listener bound; the deterministic report is now served first and the model version regenerates on a background daemon thread, with state published via `/model` (`report_explanations: not_needed|pending|ready|failed`); workshop mode skips the refresh because `/report.json` serves the live session there. **(4) WorkshopError review:** mapping kept as-is — `WorkshopStateError`→400, `WorkshopError`→500, generic→500; every error body carries the real reason and the dashboard surfaces it verbatim (an existing test asserts the 500 for failed applies). Full suite: **547 passed, 7 skipped, 29 subtests passed** (repo `.venv`, Python 3.14.4, 38.06 s, 2026-12-06; `.venv/bin/python -m pytest -q --tb=short`). **Known latent defect (not fixed, out of scope):** `verify_remediation` hard-codes `resolution_claim: True` regardless of `resolved_count` (observed previously with `resolved_count: 0`; accurate in every 2026-12-06 run) — deferred to a later task. **Not verified:** a full GUI restart on Windows (the VM proof is headless only). Windows CI for `f6669d4` (fix + docs) completed successfully — run 47619557065, artifacts `recon-dg-windows-desktop` and `recon-dg-example-project` published (https://github.com/valelolol/recon-dg-workspace/actions/runs/47619557065); field verification on the Windows machine remains. Checkpoint: `/tmp/recon-dg-checkpoint-2026-12-06.md`; evidence: `/tmp/recon-dg-repro/`.

*This session (2026-12-07):* dashboard visual refresh per the user's spec — black background, deep-purple panels, `#5300FF` violet for selected/active controls, `#C0FE04` lime as a restrained accent for primary actions/focus/highlights, `#D7D7D7` body text, white headings; flat hard-edged HUD styling with a low-opacity scanline texture and a header-only pixel-art banner slot (the image is still to be supplied by the user; the CSS degrades gracefully without it). Applied to the dashboard only — README, other project pages, and slides untouched; layout, text, controls, and every existing behavior preserved. **Severity ramp now meaningfully differentiated:** `critical` and `high` previously shared one red; now critical=red (`#ff5e62`), high=orange-red (`#ff7a4d`), medium=amber (`#ffb52a`), low=yellow (`#e2c94c`), clean=green, unknown=neutral, and the group headers carry the same severity color as their badges via `severityColor()` (verified by computed styles and a screenshot review — critical vs high distinguishable at a glance). **Bundled offline fonts:** UAV OSD Sans Mono + UAV OSD Mono (DaFont, listed "100% Free") added under `src/web/assets/` with a written `ATTRIBUTION.txt`, served by a new restrictive `/assets/<flatname>` route in `server.py` (flat filenames only, allow-listed extensions, no traversal, `no-store`; still stdlib-only, 404 fallthrough unchanged) and bundled with PyInstaller via one added `--add-data "src/web/assets;src/web/assets"` line (single line kept); no CDN, no dependence on laptop-installed fonts. **MARATYPE/NuCore could not be obtained programmatically** — Behance gates source-file downloads behind a JS-signed flow (direct `GET /asset/740845/download` → 403; CDN zip patterns → 404) — so their `@font-face` blocks ship commented in `dashboard.html`, `--font-title` lists both first, and `ATTRIBUTION.txt` records the exact missing files for manual transfer; the MARATYPE-vs-NuCore title comparison is therefore still open. **Contrast/readability fixes from a visual review pass:** muted/detail text → `#ada5c9`, violet text → `#b18cff`, placeholders → `#8d85ab`, native `select`/file buttons themed (previously light OS chrome), tabs wrap at narrow widths (no clipping at 420 px), metric-card values aligned via a flex baseline. **Checks run this session:** full suite **547 passed / 7 skipped / 29 subtests** (38.03 s, repo `.venv`, Python 3.14.4); `ruff check src/desktop/` clean; the source-tree self-test passes including the new `GET /assets/UAV-OSD-Sans-Mono.ttf` check added to `_self_test` (so the Windows CI build proves the frozen exe serves the bundled fonts offline); browser inspection at 1440×900 and 420×850 (no horizontal overflow, severity ramp distinct). Committed as `46027d4` (7 files, +292/−85) with this docs follow-up; pushed together to `origin/feat/interactive-demo` (triggers the `Windows Desktop Build` workflow; test artifact only — no release, v0.1 untouched). **Verified (CI):** asset loading inside the frozen Windows `.exe` — run 47796632955 (head `22fe137`) completed **success**: ruff clean, source-tree self-test passed, and the frozen-exe self-test passed including the new `GET /assets/UAV-OSD-Sans-Mono.ttf` check, so the packaged app serves the bundled fonts offline with no network access; artifacts `recon-dg-windows-desktop` (31.0 MB, id 16049766476) and `recon-dg-example-project` (id 16047664859) at https://github.com/valelolol/recon-dg-workspace/actions/runs/47796632955. The pixel-art banner image is still user-supplied (`/assets/banner.png` 404s by design; the CSS degrades gracefully).

*This session (2026-12-07, continued):* **title fonts + banner integrated** — the user supplied `Maratype.otf`, `NuCore-Condensed-.otf`, and the abstract banner image, resolving the only blockers from the entry above. **Maratype chosen as the primary title face** on two grounds, both measured in the live dashboard rather than from glyph data alone: (1) coverage — Maratype renders the full title string `RECON-DG — Dependency Risk Report` with zero missing characters (166 glyphs; only `%` absent), while NuCore Condensed encodes no punctuation at all and lacks the hyphen (U+002D) and em dash (U+2014) that appear in the product name; (2) rendered comparison — side-by-side title bands at the real 22.4px size: Maratype rated good legibility / strong distinctiveness / very good on-brand fit with no rendering problems; NuCore Condensed showed a visible weight/style mismatch where its hyphen and dashes fall back to another font (thin bars against heavy condensed strokes) and rated lower on small-size distinctiveness. NuCore Condensed stays bundled as the second fallback in `--font-title` (`'Maratype','NuCore Condensed','UAV OSD Sans Mono',…`). Banner wired as `/assets/banner.jpg` (596×335 JPEG, sha256 `acdb65b8…`) in the existing header-only masked slot (`body::before`, opacity .15) with `hue-rotate(50deg) saturate(.85)` toward the violet palette — recolored in CSS, pixels untouched; verified at 1440×900 and 420×850 to fade out before any content. No server or workflow change was needed: `.otf`/`.jpg` were already in the `_ASSET_CONTENT_TYPES` allow-list (live 200s: `font/otf` 7,804 B + 7,120 B, `image/jpeg` 19,060 B) and the single-line `--add-data "src/web/assets;src/web/assets"` already ships the whole directory. `app.py` `_self_test` now loops all **five** bundled assets (UAV ×2, Maratype.otf, NuCore-Condensed.otf, banner.jpg) asserting HTTP 200, so a wrong `--add-data` path would fail in source tree and frozen exe alike. `ATTRIBUTION.txt` rewritten: sources, sha256s, glyph-coverage notes, the comparison outcome, and license provenance (both Behance listings state "Personal License"; the user confirmed 2026-12-07 the fonts are free to use; no upstream license file accompanied the transfers). Verified: full suite **547 passed / 7 skipped / 29 subtests** (38.92 s, repo `.venv`); `ruff check src/desktop/` clean; source-tree `--self-test --no-provision` passed with all five asset checks; browser at 1440×900 (Maratype title, banner subtle behind header only, 18 findings, no horizontal overflow) and 420×850 (tabs wrap to two rows, no overflow; two cosmetic notes — the Q&A placeholder truncates mid-word and `PHEI (TOPOLOGY-ONLY)` wraps to three lines at narrow widths, neither blocking). Committed `0e88552` (6 files, +87/−59) and pushed; **CI verified:** run 47859347264 success — all 17 steps green including the frozen-exe self-test with the five-asset check, proving the packaged app loads every bundled asset offline; artifact `recon-dg-windows-desktop` 31.0 MB (id 16077179047). Remaining: field verification on the Windows machine.

## Scope

RECON-DG identifies project dependencies, checks known vulnerabilities (NVD + OSV),
uses actual dependency relationships when available, and helps developers prioritize
findings via deterministic PHEI risk analysis. The December prototype includes a clear
dashboard and AI explanations grounded in the findings. Inventory-only input must not
produce invented dependency edges; risk scoring requires explicitly "known" topology.

## Current state (HEAD `83b10fb` + committed explanation + dashboard)

- **Agent layer (`src/agent/`) — implemented (published in `f1c59a8`) and tested:** a
  package (`agent.py`, `normalizer.py`, `scan_runner.py`, `__init__.py`) runs a bounded,
  evidence-grounded investigation over normalized OSV-Scanner output (45 passing
  tests in `tests/test_agent.py`; tested against the checked-in
  `tests/data/osv-scanner.json` fixture). It is *not* "OSV-Scanner with an LLM
  summary": a pluggable `llm` hook may steer tool selection but is restricted to an
  allowlisted tool set (`findings`, `get_finding`, `package_info`, `package_context`,
  `high_severity`, `risk_score`, `summary`, `stop`) and every call is recorded in an
  append-only `EvidenceTrail`; out-of-band choices fall back to a grounded deterministic
  policy (recorded). On the flat fixture (5 findings, 4 packages, 0 edges) a run reports
  `risk.status == "unavailable"` and `risk.score is None` with *"No score is
  fabricated; this is an inventory-only result."* A **real** model backend (**OpenAI/ChatGPT, Claude, or a custom endpoint**, user-selected) is **resolved** — the user selects and configures the provider; deterministic fallback when no provider configured.
- **Remediation stage (`src/agent/`) — implemented and published in `6129e14`:** a pure
  `build_remediation_plan` (one item per baseline finding; scanner-provided fixed
  versions verbatim, never "latest"/"best"; `severity_score` left `None` — no numeric
  CVSS score or high/low category; scheme types + vector strings preserved as evidence;
  a plain recommended action) plus `verify_remediation` (reconciles the plan against a
  user-supplied after scan, no network; no after scan → `status == "not_run"` with
  no resolution claim; same version persists as `unchanged`, key absent → `resolved`,
  same advisory at a different version → `regressed`; unusable after report fails
  closed to `not_run`). Verified by 24 passing tests in `tests/test_remediation.py`.
- **Explanation layer (`src/explanation/`, committed 83b10fb):** a grounded
  deterministic explainer (default; `explain_finding` / `explain_findings`) that cites
  only facts already on the finding and never fabricates a numeric CVSS score, version,
  or CVE. Plus an optional **OpenAI/ChatGPT, Claude, or a custom** local-model client
  (`src/explanation/local_model.py`) targeting a single `/v1/chat/completions` endpoint
  via stdlib `urllib`, configured only by `OPENAI_BASE_URL` / `OPENAI_API_KEY` (no
  credentials or endpoint secrets committed). `add_explanations` is additive: it adds
  `report["ai_explanations"]` (one `{"text", "source"}` entry per finding) and
  `report["explanation_source"]` (counts model vs deterministic; never echoes the key/
  endpoint). Deterministic fallback is guaranteed and labelled per finding on any
  failure (no config, network/timeout, non-2xx, malformed body, empty completion,
  `max_calls` cap). Verified by `tests/test_explanation.py` (23) +
  `tests/test_explanation_http.py` (7, a real local `/v1/chat/completions` server
  driven by real `urllib` requests — no injected transport seam).
- **Read-only dashboard (`src/web/`, committed 83b10fb):** a minimal read-only stdlib
  `http.server` dashboard (no third-party deps) serving `dashboard.html` at `/` and the
  structured report at `/report.json` on local loopback. It does **not** re-run scans,
  edit manifests, or imply a fix was verified. It renders findings, the risk
  limitations (`risk.status == "unavailable"` → "no score is fabricated"), the
  remediation plan (scanner-provided fixed versions verbatim), and the after-scan
  verification state **including `not_run`** (a red card with a zero count summary
  and no resolution claim). Additive labelled explanations are rendered alongside
  findings when `use_model=True`. Verified by `tests/test_dashboard.py` (13, real
  loopback GETs).
- **Model activation:** `--model` defaults to **OFF** (deterministic only). Only the
  exact value `--model ON` (case-insensitive) enables the optional local-model backend.
  The backend targets any `/v1/chat/completions` endpoint via
  `OPENAI_BASE_URL` / `OPENAI_API_KEY` env vars. **No remote endpoint is approved
  by default.** When **ON** and the endpoint is configured, the dashboard sends
  **finding data** (package name, version, vulnerability ID, aliases, severity
  score, severity vector, severity types, published date, affected range, fixed versions,
  recommended action) to the configured endpoint. Whether the configured endpoint is
  unencrypted HTTP or encrypted HTTPS is an **open privacy decision** — the endpoint
  receives the API key and finding data in either case. Model use is **not approved
  by default**; it requires explicit opt-in. Deterministic fallback is guaranteed
  and labelled `source` per finding.

## Implementation state (current tree: `11937e4a9a9ea60eeea64c510d35855e170cfe31`; published baseline `83b10fb`)

- **Parser (T-DE-01):** `requirements.txt` + `pyproject.toml` (PR #4, merged 5d1101d, 2026-11-02). `parse_pyproject_toml()` added with fixture `tests/fixtures/pyproject_with_deps.toml` and **5 new test methods** (`tests/test_parser.py`). `parse_package_json()` was **never merged** — committed `1ad2a7b` was reverted/discarded. The repo-root `pyproject.toml` declares no dependencies (confirmed by `test_repo_pyproject_has_no_dependencies`). **Status: 3/4 minimum formats (requirements.txt, pyproject.toml, go.mod — go.mod merged in PR #10, `b899ce8`). Remaining to reach the ≥4 target: package.json (`parse_package_json()` was never merged; the W9-era claim that `1ad2a7b` added it is incorrect — that commit is docs-only).**
|- **Engine (T-DE-02):** PHEI path-max scoring implemented
  (`calculate_path_weight` / `calculate_impact_multiplicity` / `calculate_phei`) +
  `UnavailableTopologyError` guard. NVD/OSV client code present
  (`src/engine/nvd_client.py`) and **wired into the graph** (`risk_analyzer.py` patched:
  `get_cve_severity(node_key)` calls `NVDClient.query_nvd_api()`, then `query_osv_api()`;
  **no MOCK_CVE_DB fallback in production — removed 2026-11-03 per audit**.
  Real OSV-Scanner scan on repo root returned 0 findings (clean). 15 focused offline tests
  pass (`tests/test_risk_analyzer_nvd_integration.py`). Full suite: 275 tests pass.
  **Live topology-to-risk integration verified 2026-11-27 (W11 deliverable):**
  `parse_uv_lock` + `attach_findings` + `FindingsSeverityClient` + `build_topology_report`
  on `examples/controlled-project/uv.lock` — 18 real scanner findings on the exact
  lockfile packages (PyYAML 5.1, requests 2.28.0, urllib3 1.21.1), PHEI 6.0 (topology-only),
  systemic risk 2.264 (severity-aware), report served and rendered by the dashboard.
  See "W11 live topology-to-risk integration" below.
  **Audit note (2026-11-03):** `get_cve_severity` production path with no injected/default
  client returns `{}` (never MOCK_CVE_DB). Three new tests (13–15) prove API failure
  cannot produce mock findings.
- **Reporter (T-DE-03):** `RiskReport` dataclass + `src/reporter/interface.py` +
  `report_generator.py` present. Inventory serializer implemented (Mode A). **Mode B
  dependency-graph serializer implemented 2026-11-11** (`3b7de56`, PR #10): `RiskReport`
  contract fields (findings, evidence, risk, remediation_plan, input, analysis_mode,
  topology_status, warnings, vulnerability_lookup, packages, edges) +
  `generate_report_mode_b()` (topology-only PHEI score; unavailable topology →
  `phei_score = None`, no score fabricated; Mode B does not call `calculate_systemic_risk()`).
  End-to-end CVE→systemic-risk demo pending W11.
||
||**⚠️ W9 audit finding (2026-11-03, T-DE-02):** NVD/OSV client wiring **exists** and is covered by 15 focused offline tests (`tests/test_risk_analyzer_nvd_integration.py`). A clean real-project OSV-Scanner scan was run (0 findings, clean). **However, live CVE data has NOT been demonstrated flowing into the PHEI score on a real project.** The `get_cve_severity()` function is wired to `NVDClient.query_nvd_api()` → `query_osv_api()` and **no MOCK_CVE_DB fallback exists in production** (removed 2026-11-03). But `calculate_phei()` (risk_analyzer.py:186-190) computes `path_weight * impact_multiplicity` **without using `node_risks`** (the CVE-severity dict computed at lines 146-154). CVE severity is used in `calculate_systemic_risk()` (lines 224-258) but **not** in `calculate_phei()`. PHEI is **topology-only by design** (ROADMAP §7 resolved); severity is handled by `calculate_systemic_risk()`, not by `calculate_phei()`. T-DE-02 was **completed** in W11 (2026-11-27): the end-to-end demo — live CVE data flowing into `calculate_systemic_risk()` on a controlled project — was demonstrated and verified (see the "W11 live topology-to-risk integration" section below).
||  The **read-only stdlib dashboard** (`src/web/`) is
||  **committed** (83b10fb) — a stdlib `http.server` + `dashboard.html`, serving the
|  report and its page; the full Flask+D3 dashboard (T-DE-04) is still not started.
|  **Scan-to-report integration met (2026-11-03):** `src/web/osv_normalizer.py` corrected
|  to match the dashboard contract (`vulnerability_id`, `package_name`, `numeric severity_score`,
|  no `risk_level` label; aliases merged per group). Real OSV-Scanner scan on the repo root
|  (2026-11-03) returned **0 findings** (clean scan; no known CVEs in project deps).
|  Normalizer produces dashboard-compatible JSON with `risk.status: "unavailable"`,
|  `risk.score: null` for inventory-only input. 12 focused offline tests added
|  (`tests/test_osv_normalizer.py`). `src/agent/normalizer.py` (445 lines) remains the
|  older agent-format normalizer; `src/web/osv_normalizer.py` is the dashboard-format
|  normalizer. No single canonical normalizer yet — two exist with different schemas.
- **Agent (T-DE-03 AI layer):** implemented + tested — new `src/agent/` package
  (bounded tool loop, `EvidenceTrail`, allowlisted tools, deterministic grounded policy
  with no model, `compare_scans`). **45 passing tests** (`tests/test_agent.py`).
  Plus **remediation** (`build_remediation_plan` / `verify_remediation`; committed in
  `6129e14`): `build_remediation_plan` (pure; one item per finding; fixed versions
  verbatim; severity left `None` / evidence-only) + `verify_remediation` (user-supplied
  after scan; no after scan → `not_run`, no resolution claim; unusable after report
  fails closed to `not_run`). **24 passing tests** (`tests/test_remediation.py`). A real model
  backend (**OpenAI/ChatGPT, Claude, or a custom endpoint**, user-selected) is **resolved** — the user selects and configures the provider; deterministic fallback when no provider configured.
  current runs use the deterministic policy (`used_llm=False`). The **explanation layer**
  (`src/explanation/`, **committed** 83b10fb) provides a grounded deterministic
  explainer plus an optional **OpenAI/ChatGPT, Claude, or a custom** local-model client (env-only config,
  per-finding deterministic fallback) — tested by `tests/test_explanation.py` (23) and
  `tests/test_explanation_http.py` (7).

## Open decisions (not yet resolved)

1. **Full interactive dashboard (T-DE-04):** Flask+D3 graph, per-node `/paths/<node>`,
   filters, trend history — **not started**. The stdlib dashboard (committed 83b10fb)
   is read-only and dependency-free.
2. **Dependency-graph serializer (T-DE-03):** unimplemented; inventory-only input
   produces no risk score (by design, `risk.status == "unavailable"`).
3. **Real NVD/OSV end-to-end scan:** Client code present; repo-root scan returned 0 findings (no known CVEs in project deps). **Resolved 2026-11-27:** a controlled project with known CVEs has been scanned end-to-end (`examples/controlled-project/` — see W11 live topology-to-risk integration section above): 18 findings, all mapped to exact lockfile package/version, PHEI 6.0 + systemic risk 2.264, rendered on the dashboard.
4. **Edge-weight function (ROADMAP §7):** Resolved. Systemic risk is topology-only (path-max × impact-multiplicity, capped at 10.0). Severity is handled by `calculate_systemic_risk()`. No fabricated edge weights.

## Prior published baselines (historical)

- `7e8d4c4` (2026-09-28): docs-scope + templates + PHEI engine + handoffs.
- `24c99b6` (docs-only): reconciled docs against accepted scope.
- `6129e14` (2026-10-10): evidence-grounded remediation verification.
- `f1c59a8`: agent/enrichment/pipeline implementation (superseded by `6129e14`).
- `1b4a8d9` (docs-only): last-implementation baseline to c548f32.
- `b4fc87c` (docs-only): correct Aliyan handoff schema/path.
- `c548f32`: NVD/reporter/scanner scaffolding.
- `e455881` (2026-10-20): docs: fix test_inventory_reporter.py count (3 docs-only commits ahead of published baseline `83b10fb`).

## W1-DE-03.T progress (2026-11-02, Christian)

- `tests/test_e2e_risk.py` and `docs/E2E_EXPECTED_RESULTS.md` added. Verification: `python -m pytest tests/test_e2e_risk.py -v` -> 6 passed, 7 skipped (Windows, Python 3.15).
- **Still blocked:** the 7 skipped tests need `examples/fixtures/sample_risk_report.json`, `load_known_topo_json()`,
  known-topology support in `serialize_inventory`, and `examples/fixtures/known_topology.json`. None exist on any branch.

## W9 plan and handoffs (2026-11-03)

- **Weekly plan:** `docs/weekly-plan/W9-2026-11-02-to-2026-11-08.md` (archived)
  - Goal: Parser at 3/4 formats; NVD/OSV wiring closed (2026-11-03); dashboard validation; W10 handoffs
  - Deliverables: W10 handoffs for Nick (go.mod), Christian (dashboard validation), Aliyan (demo script/search/filter), Vale (end-to-end CVE-to-PHEI demo on controlled data)
- **Historical handoffs (W1–W7):** removed from the repository (see the rule in `docs/weekly-handoff-template.md` that old handoff files must not be archived in the repo). The M-DE-CORE week (Sep 28–Oct 4, 2026) is documented in `docs/WEEKLY.md` (historical) and `docs/ROADMAP.md` §47.

## W9 reconciliation (2026-11-03)

- **Nick's W9 parser deliverable (W9-Nick.md, archived):** ✅ **3/4 minimum formats reached.** `parse_pyproject_toml()` (PR #4, merged `5d1101d`) + `parse_package_json()` (W9, committed `1ad2a7b`). The repo-root `pyproject.toml` declares **no** dependencies (confirmed by `test_repo_pyproject_has_no_dependencies`). **Status: 3/4 minimum formats (requirements.txt, pyproject.toml, package.json). Remaining to reach the ≥4 target: go.mod. Any additional formats listed in the task register are further scope, not part of the minimum-four count.**
- **Christian's W9 dashboard validation (W9-Christian.md, archived):** ⏳ **Pending.** PR #5 merged as `423511f` (2026-11-02). `tests/test_e2e_risk.py` (6 passed, 7 skipped) + `docs/E2E_EXPECTED_RESULTS.md`. The 7 skipped tests require `examples/fixtures/sample_risk_report.json`, `load_known_topo_json()`, and `examples/fixtures/known_topology.json` — none exist. Skips are **not** passes. Christian's W9 scan-JSON test assignment (empty input, malformed input, unknown-topology) is **pending** until those three cases are present and verified. **Note: PR #5 is the historical W1-DE-03.T E2E skeleton only — it is NOT a completion of Christian's current W9 handoff (offline scan-JSON → normalized-report tests) unless those specific acceptance criteria are independently verified in the repo.**
- **Vale's W9 real-project OSV-Scanner scan (W9-Vale.md, archived):** ✅ **Delivered (2026-11-03).** `src/web/osv_normalizer.py` corrected to dashboard contract. Real OSV-Scanner scan on the repo root (`osv-scanner scan . --experimental-exclude tests examples docs`) returned **0 findings** (clean scan; no known CVEs in project deps). Normalizer produces dashboard-compatible JSON (`risk.status: "unavailable"`, `risk.score: null` for inventory-only). 15 focused offline tests pass. `src/agent/normalizer.py` (445 lines) remains the older agent-format normalizer; `src/web/osv_normalizer.py` is the dashboard-format normalizer. No single canonical normalizer yet — two exist with different schemas. **NVD/OSV wiring complete (2026-11-03): `risk_analyzer.py` patched — `get_cve_severity(node_key)` calls `NVDClient.query_nvd_api()`, then `query_osv_api()`; MOCK_CVE_DB removed from production path (audit 2026-11-03). Full suite: 275 tests pass.**
  **W10 deliverable (Vale):** end-to-end CVE-to-PHEI demo on controlled data. `calculate_phei()` (risk_analyzer.py:186-190) computes `path_weight * impact_multiplicity` **without using `node_risks`** (the CVE-severity dict). CVE severity IS used in `calculate_systemic_risk()` (lines 224-258) but **not** in `calculate_phei()`. The agreed PHEI target is **topology-only and separate from systemic risk** (ROADMAP §7 resolved); severity is handled by `calculate_systemic_risk()`, not by `calculate_phei()`. T-DE-02 **completed in W11 (2026-11-27):** the end-to-end (real scan → real CVE data → `calculate_systemic_risk()` on a controlled project) was demonstrated and verified (see the "W11 live topology-to-risk integration" section below).
- **Aliyan's W9 bounded dashboard search/filter (W9-Aliyan.md, archived):** ⏳ **W10 deliverable (moved from W9).** No repository evidence of search bar or severity_score threshold filter in `src/web/dashboard.html`. No new files or edits to `dashboard.html` exist.
- **Christian's W9 dashboard validation (W9-Christian.md, archived):** ⏳ **W10 deliverable (moved from W9).** PR #5 merged as `423511f` (2026-11-02). `tests/test_e2e_risk.py` (6 passed, 7 skipped) + `docs/E2E_EXPECTED_RESULTS.md`. The 7 skipped tests require `examples/fixtures/sample_risk_report.json`, `load_known_topo_json()`, and `examples/fixtures/known_topology.json` — none exist. Skips are **not** passes. Christian's W9 scan-JSON test assignment (empty input, malformed input, unknown-topology) is **pending** until those three cases are present and verified. **Note: PR #5 is the historical W1-DE-03.T E2E skeleton only — it is NOT a completion of Christian's current W9 handoff (offline scan-JSON → normalized-report tests) unless those specific acceptance criteria are independently verified in the repo.**
- **Nick's W9 parser deliverable (W9-Nick.md, archived):** ✅ **3/4 minimum formats reached.** `parse_pyproject_toml()` (PR #4, merged `5d1101d`) + `parse_package_json()` (W9, committed `1ad2a7b`). The repo-root `pyproject.toml` declares **no** dependencies (confirmed by `test_repo_pyproject_has_no_dependencies`). **Status: 3/4 minimum formats (requirements.txt, pyproject.toml, package.json). Remaining to reach the ≥4 target: go.mod (W10 deliverable).**

- **Edge-weight function (ROADMAP §7):** Resolved. Systemic risk is topology-only (path-max × impact-multiplicity, capped at 10.0). Severity is handled by `calculate_systemic_risk()`. No fabricated edge weights.
- **Clean repo scan vs. controlled demo:** The repo-root OSV-Scanner scan (0 findings) is a **clean-repository scan**, not a demo. The December demo uses a **controlled vulnerable project** (fixture with known CVEs) — never present the fixture's findings as real project findings. The two are distinct and must not be conflated.
- **Complete demo flow (T-DE-02 + T-DE-03, W10–W13):**
  - **Owner:** Vale (scanner/reporter), Christian (dashboard), Aliyan (demo validation)
  - **Due:** Dec 8 rehearsal, Dec 9 presentation
  - **Acceptance criteria (W10–W13):**
    1. Scan a controlled vulnerable project (fixture with known CVEs, clearly labeled as non-real).
    2. Show OSV findings and severity scores on the dashboard.
    3. Generate grounded AI explanation and fix recommendation (user-selectable endpoint: OpenAI/ChatGPT, Claude, or custom).
    4. Require visible human approval before applying any patch.
    5. Apply only the approved patch; run a second scan.
    6. Report only verified results (no unverified claims).
  - **Systemic risk vs. PHEI:** Systemic risk (CVE severity × topology) and PHEI (topology-only path-max × impact-multiplicity) are **separate results**. Risk is unavailable when topology or scoring evidence is missing.
- **Post-demo next steps:** What comes after the December deliverable? — Not yet decided.
- **AI backend:** **OpenAI/ChatGPT, Claude, or a custom endpoint** (user-selected); deterministic fallback when no provider configured.

> **Interim-demo scope:** The Dec 9 presentation is an interim demonstration of progress toward the larger RECON-DG project — not a declaration that the full project is complete. The December deliverable is a working prototype (scan → graph → OSV findings → systemic risk → dashboard → AI explanation → bounded fix → human approval → rescan → verified results), not a finished application.

## W10 dashboard validation (2026-11-12, Christian)

- **Branch:** `mde-christian-e2e` (fast-forwarded to `origin/main` `21e73b4` before the change).
- **Tests:** `tests/test_dashboard.py` extended from 13 to 20 tests. Verification:
  `python -m pytest tests/test_dashboard.py -q` → **20 passed** (Windows, Python 3.15, repo `.venv`).
  New cases: empty `{}` report, non-object JSON (`[]`, `null`, scalar), malformed/truncated JSON,
  unknown topology (`risk.status == "unavailable"` and missing risk block), the committed
  `docs/fixtures/report-fixture-demo.json` served verbatim in insertion order (no sort),
  a characterisation test for the fixture schema gap, and `src/web/osv_normalizer.normalize`
  output checked against the keys `dashboard.html` reads. No findings are invented: tests use
  the existing `SYNTH-` sample or the committed fixture's real advisory data.
- **Dashboard fixes (`src/web/dashboard.html`), found while validating:**
  1. An empty `{}` or malformed report crashed `render()` (`report.findings.length` on
     `undefined`), showing "Failed to load report: Cannot read properties of undefined".
     A missing `findings` list is now treated as `[]` and the "No findings in this report."
     message renders.
  2. A malformed report (`{"error": "report is not valid JSON"}` from the server) now shows
     "Report could not be loaded: …" instead of looking like a clean empty scan.
  3. A report with no `risk` block (e.g. the demo fixture) was rendered as "Risk scoring uses
     the known dependency topology". The topology is now treated as known only when
     `risk.status != "unavailable"` and `risk.score` is non-null; otherwise the PHEI card gets
     the red border and the "No score is fabricated" note.
  4. The findings header used `findings_count || 0`; it now falls back to the list length.
  Page behaviour was checked manually in a browser against `python -m src.web --report …` for
  empty, malformed, unknown-topology and demo-fixture reports. The Python tests do not execute
  the page's JavaScript; they assert on the served script.
- **Schema gap (documented, not resolved — team decision):** `docs/fixtures/report-fixture-demo.json`
  findings use `id` / `package` / `severity` (plus `severity_score`, `advisory_ids`, `risk_level`,
  `recommendation`, `source_file`) and carry **no `risk` block**. `dashboard.html` and
  `src/web/osv_normalizer.py` use `vulnerability_id` / `package_name` / `severity_score` and emit
  `risk: {"status": "unavailable", "score": null}`. Served as-is, the fixture renders every finding
  header as `undefined@<version>` and the deterministic explanation as "advisory unknown".
  The fixture also contains repeated rows (e.g. each `pyyaml 5.1` advisory appears twice, once per
  scanned manifest). Options: regenerate the fixture via `python -m src.web.osv_normalizer`, or add
  a key mapping in the server/page. `test_demo_fixture_schema_gap_is_still_present` pins the
  current state and should be replaced by a positive rendering test once resolved.
- **Not covered:** the 7 skipped tests in `tests/test_e2e_risk.py` (still need
  `examples/fixtures/sample_risk_report.json`, `load_known_topo_json()`, `known_topology.json`);
  Flask/D3 (T-DE-04) remains deferred.

## W10→W11 rollover (2026-11-17)

- **Merged to `main` (PRs #9–#15):** go.mod parser (`b899ce8`, PR #10 — parser now at **3/4**: requirements.txt, pyproject.toml, go.mod; `package.json` still unmerged); Mode B serializer (`3b7de56`, PR #10); dashboard validation (PR #12, `d0d2d80` — 20 tests, `dashboard.html` hardened); demo docs (PRs #13/#14 — `docs/demo-validation/demo-script.md` draft + `dec-8-rehearsal.md`); full merge of `feat/inventory-report` into `main` (PR #15, `74deb27`).
- **Task register updated (TASKS.md):** T-DE-01 → 3/4 formats; T-DE-03 Mode B implemented (end-to-end demo pending W11); T-DE-02 → Done (end-to-end CVE→systemic-risk demo completed in W11, 2026-11-27, owner Vale — see "W11 live topology-to-risk integration").
- **W11 handoffs published** (`docs/weekly-handoffs/W11-{Nick,Vale,Christian,Aliyan}.md`), replacing the W10 four per the AGENTS.md handoff-discipline rule (exactly four current-week files; old handoffs are not archived in the repo).
- **Open decisions due 2026-11-17 (owner: Vale):** controlled-project choice; known-topology source (`deps.dev` is not authoritative — enrichment/cross-check only) — to be recorded in `docs/REVIEW-DECISIONS.md`.
- **Still blocked:** the 7 skipped tests in `tests/test_e2e_risk.py` (`examples/fixtures/sample_risk_report.json`, `load_known_topo_json()`, `examples/fixtures/known_topology.json` missing on `main`). Skips are not passes.
- **Fixture schema gap (Christian, W10):** documented in the W10 dashboard-validation section above — unresolved, team decision.

## W11 live topology-to-risk integration (2026-11-27, Vale)

**Goal:** demonstrate the W11 deliverable — real scanner data flowing through the graph
into the risk scores on a real project.

**Flow (every step verified in this run, `feat/inventory-report` working tree):**

1. **Controlled project:** `examples/controlled-project/` — `pyproject.toml` pins
   `PyYAML==5.1`, `requests==2.28.0`, `urllib3==1.21.1` (each with known CVEs).
   `uv lock` resolves 7 packages → `uv.lock`. The same lockfile feeds both the graph
   and the scan, so graph and scan share identical resolved versions.
2. **Real scan:** `osv-scanner scan uv.lock --format json` → exit 1 (findings present),
   18 findings across the 3 vulnerable packages (with CVE/GHSA aliases); the clean
   packages (certifi, charset-normalizer, idna) produce no findings.
3. **Graph:** `parse_uv_lock()` → 7 nodes / 7 edges, `edge_availability="known"`,
   provenance from the lockfile; edges directed dependency → dependent.
4. **Findings attachment:** `attach_findings()` maps each scanner finding to the exact
   (package, version) node; unknown severities are not attached; packages not in the
   graph are skipped. `FindingsSeverityClient` serves the attached severities in-memory
   (no network) and is always cleared after scoring.
5. **Scores:** PHEI (topology-only) = 6.0; systemic risk (severity-aware) = 2.264.
   Both available; the legacy `risk` field carries the systemic score. Neither score is
   fabricated when topology or severity input is missing (requirements-only graph →
   both `unavailable`, covered by `tests/test_topology_report.py`).
6. **Report + dashboard:** `python -m src.pipeline --lock uv.lock --osv osvscan.json
   --report report.json` → `examples/controlled-project/report.json` (additive: base
   report fields preserved, findings authoritative). `python -m src.web --report
   report.json --port 8000` → dashboard renders findings (18), topology (7 nodes /
   7 edges + edge list), PHEI 6.00 and Systemic risk 2.26 — verified in a real browser.

**Tests:** 47 T-DE-02 unit tests pass (`tests/test_lockfile_parser.py`,
`tests/test_topology_report.py`, `tests/test_pipeline.py`); full suite 299 passed,
7 skipped, 29 subtests; `tests/test_nvd_integration.py` 11 passed (previously failing
suite now passing — no regressions from this integration).

**Files:** `src/parser/lockfile.py`, `src/engine/findings_client.py`, `src/pipeline.py`,
`src/reporter/topology_report.py` (new); `src/web/dashboard.html` (extended: PHEI and
Systemic risk as separate summary cards + topology block); `examples/controlled-project/`
(pyproject.toml, uv.lock, osvscan.json, report.json — untracked, not committed).

## W11 Demo Validation Run (2026-11-27, Vale)

Reconciled the December demo documentation (`docs/demo-validation/demo-script.md`, `docs/demo-validation/dec-8-rehearsal.md`) with a fresh verified run of the controlled project (`examples/controlled-project/`, real `uv.lock` + real OSV scan — not a synthetic fixture).

**Commands and results:**

- `osv-scanner scan uv.lock --format json > osvscan.json` → exit 1 (findings present); 7 packages scanned; 18 findings.
- `.venv/bin/python -m src.pipeline --lock uv.lock --osv osvscan.json --report report.json` (from `examples/controlled-project/`) → known topology, 7 nodes / 7 edges, 18 findings, 8 high/critical, PHEI 6.000 (topology-only), systemic risk 2.264 (severity-aware).
- `.venv/bin/python -m src.web --report examples/controlled-project/report.json --port 8765` → served; verified in a real browser; server stopped after the run.
- `.venv/bin/python -m pytest tests/test_dashboard.py -q` → 20 passed.
- `.venv/bin/python -m pytest tests/ -q` → 322 passed, 7 skipped, 29 subtests passed (the 7 skips are pre-existing in `tests/test_e2e_risk.py`, missing fixture/loader; includes 24 `tests/test_remediation.py` tests).

**Browser-verified:** findings / topology / risk cards rendered; search `pyyaml` → 3/18; severity ≥ 7.0 → 8/18; ≥ 9.0 → 4/18; 18 deterministic explanations rendered (`--model OFF` default — the server injects grounded deterministic text at serve time; subtitle "no LLM supplied"; footer "Source: 0 model, 18 deterministic").

**Remediation workflow (verified 2026-11-27 on a sandbox copy of the controlled project, `/home/vale/.hermes/cache/scratch/recon-dg-demo-run`; the original controlled project was left unmodified):** `src/remediation.py` (new CLI module, 458 lines; `python -m src.remediation` with `propose` / `apply` / `verify` subcommands):

```bash
python -m src.remediation propose --manifest pyproject.toml --osv osvscan.json --lock uv.lock --out proposal.json
# → Proposed: pyyaml 5.1 -> 5.4 (highest version the scanner marks as fixed);
#   fixes 6 advisories; manifest diff shown before application
echo 'APPROVED pyyaml==5.4' > approval.txt
python -m src.remediation apply --proposal proposal.json --approval approval.txt
# → without approval file: exit code 2, "approval required before applying the patch"
# → with approval: manifest updated (PyYAML==5.1 -> PyYAML==5.4), lockfile backed up
#   to uv.lock.orig, regenerated via uv lock
python -m src.remediation verify --lock uv.lock --before-osv osvscan.json --report report.json
# → real osv-scanner rescan of the regenerated lockfile; verification status: verified
#   new=0, resolved=6 (PYSEC-2020-176, PYSEC-2020-96, PYSEC-2021-142,
#   GHSA-3pqx-4fqf-j49f, GHSA-6757-jp84-gxfx, GHSA-8q59-q68h-6hv4),
#   unchanged=30 (requests 2.28.0 / urllib3 1.21.1 remain flagged), regressed=0
```

Fixed versions are taken verbatim from the OSV scan's `affected[].ranges[].events`
(extraction added to `src/web/osv_normalizer.py`, covered by new tests in
`tests/test_osv_normalizer.py`). Resolution is claimed only when the rescan confirms it;
an after scan that is missing or unusable reports `not_run` with no resolution claim.

**Rehearsal checkpoints (10):** C01–C07 PASS; C08 PASS (re-verified 2026-11-29 — local model produces explanations with `OPENAI_MAX_TOKENS=1024`; `max_tokens=256` and `max_tokens=512` fall back to deterministic for this reasoning model; full run 17/18 model, 1 deterministic); C09 PASS (sandbox — bounded fix proposal shown, approval gate rejects without an explicit approval line, applies only with `APPROVED pyyaml==5.4`); C10 PASS (sandbox — rescan verified: new=0, resolved=6, unchanged=30, regressed=0). Pass rate 100% (10/10) — meets the 80% acceptance threshold; the live (non-sandbox) patch-and-rescan on the real controlled project is still pending the December 8 rehearsal, requiring explicit human approval in front of the audience.

**Remaining blockers:**

- Live patch-and-rescan on the real controlled project: pending — the full workflow is verified in the sandbox; the December demo applies the approved patch to the real project with explicit human approval (or presents the proposal plus the sandbox verification evidence).
- `docs/fixtures/report-fixture-demo.json` still has the known schema mismatch (`id`/`package`/`severity` vs the dashboard's `vulnerability_id`/`package_name`/`severity_score`); not regenerated — open team decision.

## Critical dependency correction

The dependency-graph serializer (T-DE-03 Mode B) is **unimplemented** and **must be scheduled before** the W11 end-to-end CVE-to-PHEI demo. The W9 plan already noted this gap; W10 delivers the serializer; W11 demonstrates it. Without the serializer, the W10 CVE-to-PHEI demo milestone is impossible. T-DE-03 is corrected from "Done" to "Partial" in TASKS.md (2026-11-03).
