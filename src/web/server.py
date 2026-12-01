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
    POST /snapshot — current workshop session state (for button enabling)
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
  and both ``OPENAI_BASE_URL`` and ``OPENAI_API_KEY`` are set, per-finding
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
import json
import logging
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional

from src.explanation import add_explanations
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

    # Add the explanation layer.  When use_model is True and a model endpoint/key
    # are configured, the local-model client is used (per-finding deterministic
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
        "model_active": False,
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
            # Model endpoint status (booleans only; the base URL and API key are
            # never echoed to the client). Served in both read-only and workshop
            # mode so the dashboard can surface the configuration state.
            self._send_json(200, self.model_config)
        else:
            self._send(404, "text/plain; charset=utf-8", b"Not Found")

    def do_POST(self) -> None:
        path = self.path.split("?", 1)[0]
        if self.workshop is None:
            self._send(
                501, "application/json; charset=utf-8",
                json.dumps({"error": "workshop session not attached (read-only server)"}).encode("utf-8"))
            return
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
                ))
            elif path == "/verify":
                self._send_json(200, self.workshop.verify())
            elif path == "/snapshot":
                self._send_json(200, self.workshop.snapshot())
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

    # Quiet the default per-request log lines (the server prints its own banner).
    def log_message(self, format: str, *args: Any) -> None:
        pass


def _build_server(host: str, port: int, report_path: str, use_model: bool,
                  workshop: Optional[Workshop] = None) -> ThreadingHTTPServer:
    report = _prepare_report(report_path, use_model)
    report_bytes = json.dumps(report, indent=2, ensure_ascii=False).encode("utf-8")
    with open(_resolve_dashboard_path(), "rb") as f:
        dashboard_bytes = f.read()
    # Model endpoint status (booleans only — the base URL and API key are never
    # echoed to the client). "model_active" is the condition under which the
    # explanation layer actually uses the local model: the --model ON flag AND
    # both credentials present.
    base_url_set = bool(os.environ.get("OPENAI_BASE_URL"))
    api_key_set = bool(os.environ.get("OPENAI_API_KEY"))
    _ReportHandler.report_bytes = report_bytes
    _ReportHandler.dashboard_bytes = dashboard_bytes
    _ReportHandler.report_path = report_path
    _ReportHandler.workshop = workshop
    _ReportHandler.model_config = {
        "use_model": use_model,
        "base_url_set": base_url_set,
        "api_key_set": api_key_set,
        "model_active": use_model and base_url_set and api_key_set,
    }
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
             "When ON and OPENAI_BASE_URL/OpenAI_API_KEY are configured, "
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
