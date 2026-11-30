# Untracked-file review — corrected decisions

## 1. Branch tip and remote tip

| Item | SHA |
|------|-----|
|| HEAD | `88f2b2c12e979000aaaa604955e205010f76c133` |
|| `origin/feat/inventory-report` | `88f2b2c12e979000aaaa604955e205010f76c133` |

**Result: matched.** The last reported push was correct; nothing has changed on the remote.

## 2. Which files are local-only vs. published

All 10 files are `??` in `git status --porcelain=v1 --untracked-files=all` and **do not appear in `git ls-tree -r HEAD`** (nor in `origin/feat/inventory-report`). None are published.

| # | File | Status |
|---|------|--------|
| 1 | `src/explanation/__init__.py` | local-only |
| 2 | `src/explanation/deterministic.py` | local-only |
| 3 | `src/explanation/local_model.py` | local-only |
| 4 | `src/web/__init__.py` | local-only |
| 5 | `src/web/__main__.py` | local-only |
| 6 | `src/web/dashboard.html` | local-only |
| 7 | `src/web/server.py` | local-only |
| 8 | `tests/test_dashboard.py` | local-only |
| 9 | `tests/test_explanation.py` | local-only |
| 10 | `tests/test_explanation_http.py` | local-only |

## 3. Test-count reconciliation

| Source | Count |
|--------|-------|
| Focused (explanation + dashboard + HTTP) | **36** |
| Full suite (`tests/`) | **241** |

The previously cited 36 = 8 + 19 + 9 (dashboard + explanation + HTTP) was correct; the earlier "34" was an arithmetic error (8 + 19 + 7). The full suite is 241 tests collected.

## 4. `local_model.py` — what is sent to the endpoint

The `_finding_prompt()` function (lines 160–211) sends these grounded fields to the model:

- `package_name`
- `version`
- `vulnerability_id`
- `aliases`
- `advisory_type`
- `vulnerability_spec`
- `severity_score`
- `severity_vector`
- `severity_types`
- `published`
- `fixed_versions`
- `recommended_action` (from remediation plan)

**Credential handling:** `api_key` is read from `OPENAI_API_KEY` env var (line 74), never from a file. It is included in the `Authorization: Bearer ...` header (line 119). Whether this constitutes a credential risk depends on the transport:

- **HTTP (unencrypted):** HTTP is unencrypted in transit; the API key and all 12 finding fields are transmitted in plaintext to the configured endpoint.
- **HTTPS (encrypted):** HTTPS encrypts in transit, but the configured endpoint *receives* the API key and all 12 finding fields. The server operator can read them.

**Activation conditions (confirmed in source):** A request is issued **only** when *both* `base_url` and `api_key` are non-empty (line 267: `if not cfg.base_url or not cfg.api_key`). If either is empty, the client returns the grounded deterministic fallback immediately (line 268). The defaults are `base_url = ""` and `api_key = ""` (lines 62, 74), so **no request is issued by default**.

**Activation via env vars:** `OPENAI_BASE_URL` (line 76) and `OPENAI_API_KEY` (line 74) each default to `""`. If the user sets *both* to non-empty values, the client will issue requests to that endpoint.

**Remote endpoint use remains a privacy decision.** Configuring `OPENAI_BASE_URL` to a non-local endpoint is a technical opt-in, not sponsor/user approval for sending project data (package names, versions, vulnerability IDs, severity scores, fixed versions) to an external service. The code does not distinguish between local and remote endpoints; it sends the same 12 fields regardless. The concern is limited to enabling remote model endpoints while the AI-privacy decision is unresolved.

## 6. AI-privacy decision

| Question | Status |
|----------|--------|
| Credentials echoed in reports? | No (verified line 289) |
| Dependency data sent to remote? | Yes (12 fields, lines 168–211) |
| Endpoint always local? | No — configurable via `OPENAI_BASE_URL` |
| Decision: AI-privacy risk? | **OPEN** — the user must confirm whether sending `package_name` + `version` + `vulnerability_id` to a non-local endpoint is acceptable for their use case. |

## 7. Demo remediation workflow — sandbox copy vs. original project

**Decision (2026-11-27, Vale):** In the December demo, the approved patch and the
rescan are executed on a **disposable sandbox copy** of `examples/controlled-project/`
(e.g. `/home/vale/.hermes/cache/scratch/recon-dg-demo-run/`). The **original
controlled project is preserved unmodified** — `PyYAML==5.1` and verification status
`not_run` — so it remains the demo's "before" state.

**Rationale:** The demo must show the approval gate and the rescan-verified fix.
Applying the patch in place would permanently alter the fixture (it would no longer
display the unpatched vulnerable version, and the "not_run" verification state would be
lost). The sandbox copy is regenerated on demand from the untouched original.

**Verified evidence (2026-11-27):**
- `python -m src.remediation` against the sandbox copy: the proposal shows fixed versions
  verbatim from OSV `affected[].ranges[].events`, and `apply` without an approval file
  exits code 2 and applies nothing.
- Approved run (`APPROVED pyyaml==5.4` in `approval.txt`): manifest updated
  `PyYAML==5.1` → `PyYAML==5.4`; lockfile regenerated via `uv lock`; both files backed up
  to `.orig` before the change.
- Rescan (`osv-scanner scan uv.lock`): status `verified`, new=0, resolved=6 (all pyyaml
  5.1 advisories), unchanged=30, regressed=0.
- Original `examples/controlled-project/`: unchanged (`PyYAML==5.1`, `not_run`).
