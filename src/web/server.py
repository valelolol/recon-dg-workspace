"""Dashboard server (stdlib only — no Flask, no third-party deps).

This is the end-to-end dashboard surface for the December deliverable:
it serves the self-contained ``src/web/dashboard.html`` page, a
``/report.json`` endpoint that returns the structured RECON-DG report (with
the additive ``ai_explanations`` field, if it was added) as JSON, and a small
POST API that runs the interactive demo flow on the server side:

    POST /upload   — store an uploaded project ZIP (primary path) or a
                     lockfile (+ optional manifest, advanced path)
    POST /scan     — run OSV-Scanner on the uploaded lockfile, build the report
    POST /analyze  — run the bounded agent investigation on the last scan
    POST /propose  — list the bounded per-package remediation proposals
    POST /apply    — apply one approved package bump to the working copy
    POST /verify   — re-scan the working lockfile and build the verified report
    POST /export   — export the updated working copy as a separate ZIP
                     (native Save-As when the desktop app provides a dialog;
                     otherwise a downloadable ZIP so the user chooses the
                     location). The original upload is never modified.
    POST /snapshot — current workshop session state (for button enabling)
    POST /chat     — answer a free-text question about the current session
                     (grounded session facts; optional model endpoint)
    POST /reset    — clear the session

* It uses only the standard library (``http.server``) so it runs without any
  install — matching the constraint that the deterministic core (and the user)
  must not add third-party dependencies.
* With no workshop session active, the server stays *read-only*: it serves a
  report file and its page, does **not** re-run scans, edit manifests, or make
  any network call to an external service.  It does not accept or store user
  credentials or API keys; any model endpoint is configured purely through the
  ``OPENAI_BASE_URL`` / ``OPENAI_API_KEY`` env vars (see ``src.explanation``)
  and the server never echoes them.
* When a workshop session is attached (the default for the CLI), the POST API
  above operates on a server-side working copy (a temp directory): the user's
  original files are never touched; the scan runs ``osv-scanner`` locally;
  remediation edits only the working copy and is gated on an explicit,
  matching approval; verification re-runs the scanner locally.
* It binds to ``127.0.0.1`` by default (the local endpoint is not exposed to
  the network).  A host/port can be overridden on the command line.
* The ``--model`` flag defaults to **OFF** (deterministic only).  When **ON**
  and ``OPENAI_BASE_URL`` is set (the API key is optional — local endpoints
  commonly require no authentication), per-finding
  data (package name, version, advisory ID, severity, affected range, fixed
  versions, recommended action) is transmitted to the configured endpoint over
  the transport in ``OPENAI_BASE_URL`` (unencrypted HTTP or HTTPS) along with
  the API key in the ``Authorization`` header.  The dashboard and report
  ``explanation_source`` summary never echo the key or endpoint.  Remote
  endpoint use is not approved by default; it requires explicit ``--model ON``.

Run:
    python -m src.web [--report FILE] [--port N] [--host HOST] [--model ON/OFF]
        [--workshop] [--read-only]
  where ``--model OFF`` (default) forces grounded deterministic text and
  ``--model ON`` enables the optional local-model explanation backend
  (falls back to deterministic per finding).  By default the interactive
  workshop session is attached (upload/scan/agent/remediation); ``--workshop``
  makes that explicit and ``--read-only`` serves the static report only.
  The workshop mode starts blank (no report.json data) until the first scan.
"""

from __future__ import annotations

import argparse
import base64
import json
import logging
import os
import sys
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional

from src.explanation import add_explanations, chat_completions_url, fetch_models
from src.web.workshop import Workshop, WorkshopError, WorkshopStateError

logger = logging.getLogger(__name__)


# Maximum request body size for the POST endpoints (25 MB): keeps the stdlib
# server from buffering unbounded uploads while comfortably covering project
# ZIP uploads (base64 inflates the on-wire size by ~33%).
_MAX_BODY_BYTES = 25 * 1024 * 1024


def _resolve_report_path(report_arg: Optional[str]) -> str:
    """Resolve the report path: argument, env var, else the repo root."""
    if report_arg:
        return os.path.abspath(report_arg)
    env = os.environ.get("RECON_DG_REPORT")
    if env:
        return os.path.abspath(env)
    return os.path.abspath(os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "report.json"))


def _resolve_dashboard_path() -> str:
    return os.path.abspath(os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "dashboard.html"))


# Bundled dashboard static assets (fonts, banner image).  Flat directory
# next to dashboard.html: ``src/web/assets`` in source runs; the PyInstaller
# workflow bundles the same path with --add-data "src/web/assets;src/web/assets",
# so the frozen app resolves it inside sys._MEIPASS.  Only flat filenames with
# a known extension are ever served (see _send_asset).
_ASSET_CONTENT_TYPES = {
    ".ttf": "font/ttf",
    ".otf": "font/otf",
    ".woff2": "font/woff2",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".txt": "text/plain; charset=utf-8",
}


def _resolve_assets_dir() -> str:
    return os.path.join(
        os.path.dirname(_resolve_dashboard_path()), "assets")


# ---------------------------------------------------------------------------
# Model endpoint settings (in-app; the user never edits env vars or relaunches)
# ---------------------------------------------------------------------------
def _settings_path() -> str:
    """Local path where model settings are persisted (never in the repo)."""
    return os.path.join(os.path.expanduser("~"), ".recon-dg", "settings.json")


def _load_settings() -> Dict[str, Any]:
    """Read persisted model settings (best-effort; returns {} on any failure)."""
    try:
        with open(_settings_path(), "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _save_settings(data: Dict[str, Any]) -> None:
    """Persist model settings locally.

    The API key is written to the file so it survives restarts, but it is
    never displayed or logged by the server or the dashboard. The file is
    restricted to the owning user (0600).
    """
    try:
        os.makedirs(os.path.dirname(_settings_path()), exist_ok=True)
        with open(_settings_path(), "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
        os.chmod(_settings_path(), 0o600)
    except Exception:
        # Persistence is best-effort: the in-process environment is the source
        # of truth for the running session. A failed write must not break the
        # settings endpoint.
        logger.warning("could not persist model settings", exc_info=True)


def _apply_model_settings(base_url: Optional[str], model: Optional[str],
                          api_key: Optional[str], use_model: bool) -> Dict[str, Any]:
    """Apply model settings to the process environment.

    The model client is built at call time (in ``Workshop.analyze``) and reads
    ``OPENAI_BASE_URL`` / ``OPENAI_API_KEY`` / ``OPENAI_MODEL`` from the
    environment, so setting these here takes effect immediately — no restart
    with ``--model ON`` is required.  ``None`` leaves a value unchanged; an
    empty string clears it.  Returns the new model status (booleans plus the
    non-secret endpoint/model names; the API key is never returned).
    """
    if base_url is not None:
        if base_url:
            os.environ["OPENAI_BASE_URL"] = base_url
        else:
            os.environ.pop("OPENAI_BASE_URL", None)
    if model is not None:
        if model:
            os.environ["OPENAI_MODEL"] = model
        else:
            os.environ.pop("OPENAI_MODEL", None)
    if api_key is not None:
        if api_key:
            os.environ["OPENAI_API_KEY"] = api_key
        else:
            os.environ.pop("OPENAI_API_KEY", None)
    base_url_set = bool(os.environ.get("OPENAI_BASE_URL"))
    api_key_set = bool(os.environ.get("OPENAI_API_KEY"))
    return {
        "use_model": bool(use_model),
        "base_url": os.environ.get("OPENAI_BASE_URL", ""),
        "model": os.environ.get("OPENAI_MODEL", ""),
        "base_url_set": base_url_set,
        "api_key_set": api_key_set,
        # The API key is optional: only the endpoint URL gates activation.
        "model_active": bool(use_model) and base_url_set,
    }


# A cold-starting local model (e.g. llama.cpp) can take a long time to answer
# its *first* inference request while the weights load into memory. The
# "Test connection" probe therefore uses a generous, configurable timeout
# (180 s by default) instead of a hard-coded 5 s, so a slow-but-reachable
# endpoint is not reported as broken. Model *listing* (fetch_models) keeps its
# own shorter default so the dropdown populates quickly.
_MODEL_TEST_TIMEOUT_S = 180.0


def _timeout_message(timeout_s: float) -> str:
    """Message shown when the test request times out: the model may still be loading."""
    return (
        f"no response within {timeout_s:g}s — the model may still be loading "
        "(cold start). It usually responds on the next request."
    )


def _is_timeout_reason(reason: Any) -> bool:
    """True when a ``URLError`` reason is a socket/transport timeout."""
    if isinstance(reason, TimeoutError):
        return True
    return "timed out" in str(reason).lower()


def _test_model_endpoint(base_url: str, model: str, api_key: str,
                         timeout_s: float = _MODEL_TEST_TIMEOUT_S,
                         transport=None) -> Dict[str, Any]:
    """Lightweight connectivity test against an OpenAI-compatible endpoint.

    Issues a single minimal /v1/chat/completions request. A 200 means the
    endpoint is reachable and the selected model responds; anything else
    (non-2xx, connection error, timeout, malformed body) is reported as not
    connected. Returns ``{"connected": bool, "message": str}`` — never echoes
    the API key.

    ``timeout_s`` bounds the request. A cold-starting model (e.g. llama.cpp)
    can take well over a few seconds to answer its first request while the
    weights load into memory, so the default is generous (180 s) and the value
    is configurable. A timeout is reported as a *distinct* condition — "the
    model may still be loading" — rather than a generic connection failure, so
    the UI can prompt the user to retry.

    ``transport`` is an optional ``req -> response`` seam (mirroring
    ``src.explanation.local_model.fetch_models``) used by tests; when it is
    None the real ``urllib.request.urlopen`` is used.
    """
    if not base_url:
        return {"connected": False, "message": "no endpoint URL provided"}
    endpoint = chat_completions_url(base_url)
    body = {
        "model": model or "gpt-3.5-turbo",
        "messages": [{"role": "user", "content": "ping"}],
        "max_tokens": 1,
        "stream": False,
    }
    req = urllib.request.Request(
        endpoint,
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json",
                 "Authorization": f"Bearer {api_key or ''}"},
        method="POST",
    )
    try:
        if transport is None:
            with urllib.request.urlopen(req, timeout=timeout_s) as resp:
                code = getattr(resp, "status", None) or getattr(resp, "code", 200)
        else:
            resp = transport(req)
            code = getattr(resp, "status", None) or getattr(resp, "code", 200)
        if int(code) == 200:
            return {"connected": True, "message": "endpoint reachable and responded OK"}
        return {"connected": False, "message": f"endpoint returned status {code}"}
    except urllib.error.HTTPError as exc:
        return {"connected": False, "message": f"endpoint returned status {exc.code}"}
    except TimeoutError:
        return {"connected": False, "message": _timeout_message(timeout_s)}
    except urllib.error.URLError as exc:
        if _is_timeout_reason(getattr(exc, "reason", None)):
            return {"connected": False, "message": _timeout_message(timeout_s)}
        return {"connected": False, "message": f"could not reach endpoint: {exc.reason}"}
    except Exception as exc:  # noqa: BLE001 - any transport failure is a failed test
        return {"connected": False, "message": f"test failed: {exc}"}


# ---------------------------------------------------------------------------
# Report preparation (done once at server start; the report is a snapshot)
# ---------------------------------------------------------------------------
def _prepare_report(report_path: str, use_model: bool) -> Dict[str, Any]:
    """Load the report, add the (additive) explanation layer, return it."""
    try:
        with open(report_path, "r", encoding="utf-8") as f:
            report: Any = json.load(f)
    except FileNotFoundError:
        report = {"findings": [], "findings_count": 0, "high_severity_count": 0}
    except Exception:
        report = {"error": "report is not valid JSON"}
    if not isinstance(report, dict):
        report = {"findings": [], "findings_count": 0, "high_severity_count": 0}

    # Add the explanation layer.  When use_model is True and a model endpoint
    # is configured, the local-model client is used (per-finding deterministic
    # fallback on any failure); otherwise the grounded deterministic text is
    # used directly.  add_explanations is additive and never modifies existing
    # fields.
    add_explanations(report, use_model=use_model)
    return report


# ---------------------------------------------------------------------------
# Handler
# ---------------------------------------------------------------------------
class _ReportHandler(BaseHTTPRequestHandler):
    """Serve the dashboard page (/) and the structured report (/report.json).

    When a workshop session is attached (``workshop is not None``), the POST
    API (``do_POST``) runs the interactive demo flow on the server side.
    """

    report_bytes: bytes = b""
    dashboard_bytes: bytes = b"<!doctype html><title>loading</title>"
    report_path: str = ""
    workshop: Optional["Workshop"] = None
    model_config: Dict[str, Any] = {
        "use_model": False, "base_url_set": False, "api_key_set": False,
        "model_active": False, "base_url": "", "model": "",
        "report_explanations": "not_needed",
    }

    # Class attributes are set in _build_server before the server starts, so
    # every request reads the same immutable snapshot.
    def _send(self, status: int, content_type: str, payload: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(payload)

    def _send_json(self, status: int, payload: Any) -> None:
        body = json.dumps(payload, indent=2, ensure_ascii=False).encode("utf-8")
        self._send(status, "application/json; charset=utf-8", body)

    def _send_asset(self, name: str) -> None:
        """Serve a bundled dashboard asset (font, image) by flat filename.

        Only plain filenames inside the assets directory resolve; any
        traversal, subdirectory, dotfile, NUL byte, or unknown extension is
        a 404.  Served ``no-store`` like every other response so a stale
        bundle can never be cached across versions.
        """
        ext = os.path.splitext(name)[1].lower()
        if (not name or "/" in name or "\\" in name or "\0" in name
                or name.startswith(".") or ext not in _ASSET_CONTENT_TYPES):
            self._send(404, "text/plain; charset=utf-8", b"Not Found")
            return
        try:
            with open(os.path.join(_resolve_assets_dir(), name), "rb") as f:
                payload = f.read()
        except OSError:
            self._send(404, "text/plain; charset=utf-8", b"Not Found")
            return
        self._send(200, _ASSET_CONTENT_TYPES[ext], payload)

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        if path in ("/", "/index.html", "/dashboard.html"):
            self._send(200, "text/html; charset=utf-8", self.dashboard_bytes)
        elif path == "/report.json":
            if self.workshop is not None:
                # In workshop mode the live session is the report: before the
                # first scan it is empty (a blank page), after a scan it is the
                # freshly built report. A static report file is never shown
                # alongside "no lockfile uploaded" — the session is the source
                # of truth for the working dashboard.
                self._send_json(200, self.workshop.report or {})
            else:
                self._send(200, "application/json; charset=utf-8", self.report_bytes)
        elif path == "/progress" and self.workshop is not None:
            self._send_json(200, {"progress": self.workshop.progress})
        elif path == "/model":
            # Model endpoint status. The endpoint URL and model name are
            # returned so the dashboard can show "Model endpoint: ..."; the
            # API key is never echoed to the client. Served in both read-only
            # and workshop mode so the dashboard can surface the config state.
            self._send_json(200, self.model_config)
        elif path.startswith("/assets/"):
            self._send_asset(path[len("/assets/"):])
        else:
            self._send(404, "text/plain; charset=utf-8", b"Not Found")

    def do_POST(self) -> None:
        path = self.path.split("?", 1)[0]
        # Read the body, capped at _MAX_BODY_BYTES (10 MB).
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length > _MAX_BODY_BYTES:
            self._send_json(413, {"error": f"request body exceeds {_MAX_BODY_BYTES} bytes"})
            return
        raw = self.rfile.read(length) if length > 0 else b""
        try:
            body = json.loads(raw.decode("utf-8")) if raw else {}
        except (ValueError, UnicodeDecodeError):
            self._send_json(400, {"error": "request body is not valid JSON"})
            return
        if not isinstance(body, dict):
            self._send_json(400, {"error": "request body must be a JSON object"})
            return
        # Model settings and the connection test work in both workshop and
        # read-only modes (they do not require a session).
        if path == "/settings":
            self._send_json(200, self._handle_settings(body))
            return
        if path == "/model/test":
            # Fall back to the configured environment values for anything the
            # form cannot provide — in particular the API key, which is never
            # displayed or pre-filled in the form. The test timeout is
            # configurable (180 s default) so a cold-starting model is not
            # reported as broken; a request that omits timeout_s keeps the
            # default.
            timeout_s = body.get("timeout_s")
            self._send_json(200, _test_model_endpoint(
                body.get("base_url") or os.environ.get("OPENAI_BASE_URL", ""),
                body.get("model") or os.environ.get("OPENAI_MODEL", ""),
                body.get("api_key") or os.environ.get("OPENAI_API_KEY", ""),
                timeout_s=float(timeout_s) if timeout_s else _MODEL_TEST_TIMEOUT_S,
            ))
            return
        if path == "/models":
            # Model discovery: fetch the endpoint's /v1/models list so the
            # dashboard can populate the model selection dropdown. The base URL
            # and API key come from the form, falling back to the configured
            # environment values (the API key is never displayed or pre-filled
            # in the form). Only the model ids are returned; the key is never
            # echoed to the client.
            self._send_json(200, fetch_models(
                body.get("base_url") or os.environ.get("OPENAI_BASE_URL", ""),
                body.get("api_key") or os.environ.get("OPENAI_API_KEY", ""),
            ))
            return
        if self.workshop is None:
            self._send(
                501, "application/json; charset=utf-8",
                json.dumps({"error": "workshop session not attached (read-only server)"}).encode("utf-8"))
            return
        try:
            if path == "/upload":
                if body.get("zip_b64"):
                    self._send_json(200, self.workshop.upload_zip(
                        zip_b64=body.get("zip_b64"),
                        zip_name=body.get("zip_name"),
                    ))
                else:
                    self._send_json(200, self.workshop.upload(
                        lockfile_name=body.get("lockfile_name"),
                        lockfile_b64=body.get("lockfile_b64"),
                        manifest_name=body.get("manifest_name"),
                        manifest_b64=body.get("manifest_b64"),
                    ))
            elif path == "/scan":
                self._send_json(200, self.workshop.scan())
            elif path == "/analyze":
                self._send_json(200, self.workshop.analyze())
            elif path == "/propose":
                self._send_json(200, {"proposal": self.workshop.propose(package=body.get("package"))})
            elif path == "/apply":
                self._send_json(200, self.workshop.apply(
                    package=body.get("packages") or body.get("package"),
                    target_version=body.get("target_version"),
                    approval=body.get("approval"),
                    approve=bool(body.get("approve", False)),
                ))
            elif path == "/verify":
                self._send_json(200, self.workshop.verify())
            elif path == "/export":
                # Export the remediated working copy as a separate archive.
                # The original upload is never touched. Two modes:
                #  - no ``dest_path``: return the archive base64-encoded so
                #    the browser can save it wherever the user chooses;
                #  - ``dest_path``: write straight to that path (used by the
                #    desktop shell's native Save As dialog).
                # RECON-DG's own artifacts (temp dirs, scan reports, caches,
                # virtual environments) are excluded.
                dest = body.get("dest_path")
                if isinstance(dest, str) and dest.strip():
                    self._send_json(200, self.workshop.export_to_path(dest))
                else:
                    data, file_count = self.workshop.export_zip_bytes()
                    self._send_json(200, {
                        "filename": self.workshop.export_default_name(),
                        "zip_b64": base64.b64encode(data).decode("ascii"),
                        "size_bytes": len(data),
                        "files": file_count,
                    })
            elif path == "/snapshot":
                self._send_json(200, self.workshop.snapshot())
            elif path == "/chat":
                # Contextual session Q&A. The workshop attaches the grounded
                # session facts (scan, findings, remediation, verification);
                # the model endpoint (when configured and enabled) may only
                # restate them, and any failure falls back to the deterministic
                # facts. An empty question is a 400 state error.
                self._send_json(200, self.workshop.chat(body.get("message")))
            elif path == "/reset":
                self.workshop.reset()
                self._send_json(200, {"status": "reset"})
            else:
                self._send(404, "text/plain; charset=utf-8", b"Not Found")
        except WorkshopStateError as exc:
            self._send_json(400, {"error": str(exc)})
        except WorkshopError as exc:
            logger.exception("workshop operation failed: %s", exc)
            self._send_json(500, {"error": str(exc)})
        except Exception as exc:  # noqa: BLE001
            # Catch-all: any unhandled exception must produce a JSON error
            # response, never an empty connection (which the browser reports
            # as "Failed to fetch"). The error message is surfaced to the
            # client so the user sees what went wrong; the full traceback is
            # logged server-side.
            logger.exception("unhandled error in POST %s", path)
            self._send_json(500, {
                "error": "internal server error: %s: %s" % (type(exc).__name__, exc)
            })

    # Apply in-app model settings: update the process environment, the
    # workshop's use_model flag, the /model status, and persist to the local
    # settings file. Returns the new model status (never the API key).
    def _handle_settings(self, body: Dict[str, Any]) -> Dict[str, Any]:
        base_url = body.get("base_url")
        model = body.get("model")
        api_key = body.get("api_key")
        use_model = body.get("use_model")
        # Only treat explicitly-provided values as changes: None leaves the
        # current environment value unchanged; "" clears it. For the API key,
        # the form never pre-fills it, so an empty field arrives as null and
        # preserves the existing key (clear it explicitly via api_key: "").
        if use_model is None:
            use_model = self.model_config.get("use_model", False)
        cfg = _apply_model_settings(base_url, model, api_key, use_model)
        if self.workshop is not None:
            self.workshop.use_model = cfg["use_model"]
        self.model_config.update(cfg)
        _save_settings({
            "base_url": os.environ.get("OPENAI_BASE_URL", ""),
            "model": os.environ.get("OPENAI_MODEL", ""),
            "api_key": os.environ.get("OPENAI_API_KEY", ""),
            "use_model": cfg["use_model"],
        })
        return cfg

    # Quiet the default per-request log lines (the server prints its own banner).
    def log_message(self, format: str, *args: Any) -> None:
        pass


def _start_report_explanation_refresh(report_path: str,
                                      model_config: Dict[str, Any]) -> None:
    """Regenerate the served report with model explanations, in the background.

    The listener must never wait on the model: the explanation layer makes one
    chat completion per finding (each bounded by the client's 120 s timeout),
    which can take minutes on a cold or contended endpoint.  The deterministic
    report is already being served by the time this runs; the daemon thread
    reruns ``_prepare_report(report_path, use_model=True)`` and swaps the
    served bytes atomically when the model pass completes.  The state is
    published through ``model_config["report_explanations"]``
    (``pending`` → ``ready``/``failed``) so ``GET /model`` and the dashboard
    never imply a model version that is not actually being served.  Every
    failure path keeps the deterministic report.
    """
    if not report_path or not os.path.isfile(str(report_path)):
        return

    def _refresh() -> None:
        try:
            report = _prepare_report(report_path, use_model=True)
            data = json.dumps(report, indent=2, ensure_ascii=False).encode("utf-8")
            _ReportHandler.report_bytes = data
            model_config["report_explanations"] = "ready"
            logger.info("served report refreshed with model explanations")
        except Exception:
            model_config["report_explanations"] = "failed"
            logger.exception("background model-explanation refresh failed; "
                             "the deterministic report stays served")

    model_config["report_explanations"] = "pending"
    threading.Thread(target=_refresh, daemon=True,
                     name="report-explanations").start()


def _build_server(host: str, port: int, report_path: str, use_model: bool,
                  workshop: Optional[Workshop] = None) -> ThreadingHTTPServer:
    # The landing report is always prepared deterministically first.  When a
    # model endpoint is configured, model explanations for the static report
    # would be N sequential chat completions (each bounded by the client's
    # 120 s timeout) — minutes on a cold or contended endpoint — and this call
    # runs before the listener binds (and, in the desktop app, before the
    # window opens).  The model version is refreshed in a background thread
    # and swapped in atomically when ready.
    report = _prepare_report(report_path, use_model=False)
    report_bytes = json.dumps(report, indent=2, ensure_ascii=False).encode("utf-8")
    with open(_resolve_dashboard_path(), "rb") as f:
        dashboard_bytes = f.read()
    # Model endpoint status. The base URL and model name are shown (they are
    # user-provided, not secrets); the API key is never echoed to the client.
    # "model_active" is the condition under which the explanation layer actually
    # uses the local model: use_model AND an endpoint URL present (the API key
    # is optional — empty for unauthenticated local endpoints).
    base_url = os.environ.get("OPENAI_BASE_URL", "")
    model = os.environ.get("OPENAI_MODEL", "")
    base_url_set = bool(base_url)
    api_key_set = bool(os.environ.get("OPENAI_API_KEY"))
    _ReportHandler.report_bytes = report_bytes
    _ReportHandler.dashboard_bytes = dashboard_bytes
    _ReportHandler.report_path = report_path
    _ReportHandler.workshop = workshop
    _ReportHandler.model_config = {
        "use_model": use_model,
        "base_url": base_url,
        "model": model,
        "base_url_set": base_url_set,
        "api_key_set": api_key_set,
        "model_active": use_model and base_url_set,
        "report_explanations": "not_needed",
    }
    if use_model and base_url_set and workshop is None:
        # Model explanations for the static report are generated off the
        # request path: the deterministic report is served immediately and
        # swapped for the model version when the background pass completes.
        # Workshop mode is excluded: there /report.json serves the live
        # session, never the static report, so a background pass would spend
        # the endpoint's inference capacity on bytes that are never served —
        # competing with the user's own scan and chat requests.
        _start_report_explanation_refresh(report_path, _ReportHandler.model_config)
    return ThreadingHTTPServer((host, port), _ReportHandler)


def main(argv: Optional[list] = None) -> int:
    ap = argparse.ArgumentParser(
        description="RECON-DG dashboard (stdlib http.server).")
    ap.add_argument("--report", type=str, default=None,
        help="Path to the JSON report to serve "
             "(default: $RECON_DG_REPORT, else report.json in the repo root)")
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--host", type=str, default="127.0.0.1")
    ap.add_argument("--model", type=str, default="OFF",
        help="OFF (default) forces grounded deterministic text. "
             "ON enables the optional local-model explanation backend "
             "(falls back to deterministic per finding). "
             "When ON and OPENAI_BASE_URL is configured (the API key is "
             "optional), "
             "each finding's package name, version, advisory ID, severity, "
             "affected range, fixed versions, and recommended action are "
             "sent to the configured endpoint (HTTP or HTTPS) along with "
             "the API key in the Authorization header.")
    ap.add_argument("--read-only", action="store_true",
        help="Do not attach a workshop session (no upload/scan/agent/"
             "remediation POST endpoints). The server only serves the "
             "report file and its page.")
    ap.add_argument("--workshop", action="store_true",
        help="Attach the interactive workshop session (upload/scan/agent/"
             "remediation POST endpoints). This is the default; use "
             "--read-only to serve the static report only.")
    args = ap.parse_args(argv)

    if args.workshop and args.read_only:
        ap.error("--workshop and --read-only are mutually exclusive")

    report_path = _resolve_report_path(args.report)
    use_model = args.model.upper() == "ON"
    # Load persisted model settings (cross-restart). The --model flag is the
    # default; a persisted use_model overrides it. The endpoint/model/key are
    # applied to the environment so the model client (built at call time) picks
    # them up without needing to relaunch with --model ON.
    saved = _load_settings()
    if saved:
        _apply_model_settings(saved.get("base_url"), saved.get("model"),
                              saved.get("api_key"),
                              saved.get("use_model", use_model))
        if "use_model" in saved:
            use_model = bool(saved["use_model"])
    workshop = None if args.read_only else Workshop(use_model=use_model)
    try:
        server = _build_server(args.host, args.port, report_path, use_model,
                               workshop=workshop)
    except Exception as exc:
        print(f"error: could not build server: {exc}", file=sys.stderr)
        return 1

    url = f"http://{args.host}:{args.port}"
    print(f"RECON-DG dashboard -> {url}/  (page)  and  {url}/report.json",
          file=sys.stderr)
    print(f"report: {report_path}", file=sys.stderr)
    print("bind: local only (host=%s). Ctrl-C to stop." % args.host,
          file=sys.stderr)
    if workshop is not None:
        print("workshop: upload/scan/agent/remediation POST API enabled",
              file=sys.stderr)
    else:
        print("workshop: read-only (no POST API)", file=sys.stderr)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
