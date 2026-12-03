"""Tests for the model-settings endpoints in ``src/web/server.py``.

This module covers the two concerns behind the "Test connection" flow:

1. **Timeout handling** — the connectivity test used to use a hard-coded 5 s
   timeout, so a local model that is still cold-starting (weights loading into
   memory) was reported as "connection failed" even though the endpoint is
   reachable. The test now uses a generous, configurable default (180 s) and
   reports a timeout as a *distinct* condition ("the model may still be
   loading") rather than a generic connection failure.

2. **UI status** — while the test request runs (which can now take a long
   time), the dashboard shows a "Starting model / waiting for response" status
   instead of a bare "testing…", and keeps the page responsive.

All traffic is local loopback. The unit tests use the ``transport`` injection
seam (mirroring ``src.explanation.local_model.fetch_models``) so timeouts are
deterministic and fast; the end-to-end tests spin up real ``ThreadingHTTPServer``
instances on 127.0.0.1 and issue real ``urllib`` requests. No external service,
no scan, and no live model is involved.
"""
from __future__ import annotations

import inspect
import json
import os
import tempfile
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from src.explanation import fetch_models
from src.web import build_server
from src.web.server import (
    _MODEL_TEST_TIMEOUT_S,
    _resolve_dashboard_path,
    _test_model_endpoint,
)


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------
class _FakeResponse:
    """A minimal response object for the ``transport`` seam."""

    def __init__(self, status: int):
        self.status = status
        self.code = status

    def read(self) -> bytes:
        return b""


def _post_json(base_url: str, path: str, payload: dict) -> tuple[int, dict]:
    """POST JSON to ``path`` under ``base_url``; return (status, body_dict)."""
    req = urllib.request.Request(
        f"{base_url}{path}",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return int(resp.status), json.loads(resp.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        return int(e.code), json.loads(e.read().decode("utf-8", "replace"))


def _dashboard_script() -> str:
    with open(_resolve_dashboard_path(), encoding="utf-8") as f:
        html = f.read()
    return html.split("<script>", 1)[1].split("</script>", 1)[0]


class _SlowModelServer:
    """A loopback OpenAI-compatible stand-in that delays its POST response.

    Simulates a local model (e.g. llama.cpp) that is still cold-starting: the
    server accepts the connection but only answers its inference (POST
    /v1/chat/completions) request after ``delay`` seconds. Model listing
    (GET /v1/models) always responds immediately — model discovery is meant to
    stay fast.
    """

    def __init__(self, delay: float = 2.0):
        self.delay = delay
        self.requests: list[dict] = []
        self.httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def start(self, port: int = 0) -> None:
        self.httpd = ThreadingHTTPServer(("127.0.0.1", port), self._handler_factory())
        self._thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self._thread.start()
        self.port = self.httpd.socket.getsockname()[1]

    def stop(self) -> None:
        if self.httpd is not None:
            self.httpd.shutdown()
            self.httpd.server_close()
            if self._thread is not None:
                self._thread.join(timeout=5)

    def _handler_factory(self):  # type: ignore[return-value]
        server = self

        class _Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                # Model listing: fast, always immediate (discovery stays quick).
                server.requests.append({"path": self.path, "method": self.command})
                body = json.dumps(
                    {"object": "list", "data": [{"id": "slow-model"}]}
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0") or 0)
                if length:
                    self.rfile.read(length)
                server.requests.append({"path": self.path, "method": self.command})
                # Simulate a slow, cold-starting model.
                time.sleep(server.delay)
                try:
                    body = json.dumps(
                        {"choices": [{"message": {"content": "ok"}}]}
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                except (BrokenPipeError, ConnectionResetError, OSError):
                    # The client already timed out and closed the connection;
                    # nothing to write to. Not an error for this test.
                    pass

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                pass

        return _Handler


def _serve_recon_dg() -> tuple[ThreadingHTTPServer, threading.Thread, str]:
    """Build a real recon-dg loopback server; return (server, thread, base_url)."""
    tmp = tempfile.TemporaryDirectory()
    rp = os.path.join(tmp.name, "report.json")
    with open(rp, "w", encoding="utf-8") as f:
        json.dump({"findings": []}, f)
    server = build_server("127.0.0.1", 0, rp, use_model=False)  # port 0 => ephemeral
    loop = threading.Thread(target=server.serve_forever, daemon=True)
    loop.start()
    return server, loop, f"http://127.0.0.1:{server.server_address[1]}"


def _stop_recon_dg(server: ThreadingHTTPServer, loop: threading.Thread) -> None:
    server.shutdown()
    loop.join(timeout=5)
    server.server_close()


# ---------------------------------------------------------------------------
# Unit tests: timeout handling via the transport seam (deterministic, fast)
# ---------------------------------------------------------------------------
def test_model_test_default_timeout_is_generous() -> None:
    """The test timeout defaults to a generous value (180 s), not 5 s."""
    assert _MODEL_TEST_TIMEOUT_S == 180.0
    # The default argument on the function is the generous constant.
    sig = inspect.signature(_test_model_endpoint)
    assert sig.parameters["timeout_s"].default == _MODEL_TEST_TIMEOUT_S
    # The model-list fetch keeps its own shorter timeout (the dropdown stays fast).
    fetch_sig = inspect.signature(fetch_models)
    assert fetch_sig.parameters["timeout_s"].default == 5.0
    assert _MODEL_TEST_TIMEOUT_S > fetch_sig.parameters["timeout_s"].default


def test_test_model_endpoint_success_via_transport() -> None:
    """A 200 response reports connected=True and never touches the real network."""
    result = _test_model_endpoint(
        "http://127.0.0.1:1", "m1", "sk-secret",
        transport=lambda req: _FakeResponse(200),
    )
    assert result["connected"] is True
    assert "endpoint reachable" in result["message"]
    assert "sk-secret" not in result["message"]


def test_test_model_endpoint_non2xx_via_transport() -> None:
    """A non-200 response reports connected=False with the status."""
    result = _test_model_endpoint(
        "http://127.0.0.1:1", "m1", "sk-secret",
        transport=lambda req: _FakeResponse(500),
    )
    assert result["connected"] is False
    assert "status 500" in result["message"]


def test_test_model_endpoint_timeout_socket_timeout() -> None:
    """A bare socket/TimeoutError is reported as 'model may still be loading'."""
    def _raise(req):
        raise TimeoutError("timed out")
    result = _test_model_endpoint("http://127.0.0.1:1", "m1", "sk-secret",
                                  timeout_s=0.5, transport=_raise)
    assert result["connected"] is False
    assert "model may still be loading" in result["message"]
    assert "sk-secret" not in result["message"]


def test_test_model_endpoint_timeout_urlerror_reason() -> None:
    """A URLError whose reason is a timeout is also treated as a timeout."""
    def _raise(req):
        raise urllib.error.URLError(TimeoutError("timed out"))
    result = _test_model_endpoint("http://127.0.0.1:1", "m1", "sk-secret",
                                  timeout_s=0.5, transport=_raise)
    assert result["connected"] is False
    assert "model may still be loading" in result["message"]


def test_test_model_endpoint_connection_error_is_not_a_timeout() -> None:
    """A connection-refused error is a plain connection failure, not a timeout."""
    def _raise(req):
        raise urllib.error.URLError(ConnectionRefusedError("connection refused"))
    result = _test_model_endpoint("http://127.0.0.1:1", "m1", "sk-secret",
                                  timeout_s=0.5, transport=_raise)
    assert result["connected"] is False
    assert "could not reach endpoint" in result["message"]
    assert "model may still be loading" not in result["message"]


def test_test_model_endpoint_no_base_url_short_circuits() -> None:
    """An empty base URL returns not-connected without making any request."""
    called = []
    result = _test_model_endpoint("", "m1", "sk-secret",
                                  transport=lambda req: (called.append(1), _FakeResponse(200))[1])
    assert result["connected"] is False
    assert result["message"] == "no endpoint URL provided"
    assert called == []


def test_test_model_endpoint_never_echoes_api_key() -> None:
    """The API key never appears in the returned message for any outcome."""
    for transport in (
        lambda req: _FakeResponse(200),
        lambda req: _FakeResponse(500),
        lambda req: (_ for _ in ()).throw(TimeoutError("timed out")),
    ):
        result = _test_model_endpoint("http://127.0.0.1:1", "m1", "sk-super-secret",
                                      timeout_s=0.5, transport=transport)
        assert "sk-super-secret" not in result["message"]


# ---------------------------------------------------------------------------
# End-to-end tests: real loopback servers
# ---------------------------------------------------------------------------
def test_model_test_endpoint_times_out_on_slow_model() -> None:
    """The /model/test endpoint reports a timeout (not a hard failure) when the
    selected model is slow to start, honours a short timeout_s, and never
    echoes the API key."""
    slow = _SlowModelServer(delay=2.0)
    slow.start()
    server, loop, base = _serve_recon_dg()
    try:
        status, result = _post_json(base, "/model/test", {
            "base_url": f"http://127.0.0.1:{slow.port}",
            "model": "slow-model",
            "api_key": "sk-secret",
            "timeout_s": 0.5,
        })
        assert status == 200
        assert result["connected"] is False
        assert "model may still be loading" in result["message"]
        assert "sk-secret" not in result["message"]
        # The request was actually issued to the slow model endpoint.
        assert len(slow.requests) >= 1
    finally:
        _stop_recon_dg(server, loop)
        slow.stop()


def test_model_test_endpoint_default_timeout_waits_for_slow_model() -> None:
    """With the default (generous) timeout, a slow-but-reachable model is
    reported as connected rather than as a timeout."""
    slow = _SlowModelServer(delay=1.0)
    slow.start()
    server, loop, base = _serve_recon_dg()
    try:
        # No timeout_s in the body -> the server applies the 180 s default,
        # which is long enough to wait for the 1 s cold start.
        status, result = _post_json(base, "/model/test", {
            "base_url": f"http://127.0.0.1:{slow.port}",
            "model": "slow-model",
            "api_key": "sk-secret",
        })
        assert status == 200
        assert result["connected"] is True
    finally:
        _stop_recon_dg(server, loop)
        slow.stop()


def test_models_endpoint_uses_shorter_timeout() -> None:
    """The /models endpoint fetches the model list over the wire and returns the
    ids (and never the API key). The list fetch keeps its own shorter timeout
    (5 s, asserted in the unit test) so the dropdown populates fast — distinct
    from the 180 s connection-test timeout."""
    srv = _SlowModelServer(delay=0.0)
    srv.start()
    server, loop, base = _serve_recon_dg()
    try:
        req = urllib.request.Request(
            f"{base}/models",
            data=json.dumps({"base_url": f"http://127.0.0.1:{srv.port}",
                             "api_key": "sk-secret"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=30) as resp:
            result = json.loads(resp.read().decode("utf-8", "replace"))
        assert result["connected"] is True
        assert result["models"] == ["slow-model"]
        assert "sk-secret" not in json.dumps(result)
    finally:
        _stop_recon_dg(server, loop)
        srv.stop()


# ---------------------------------------------------------------------------
# UI status tests
# ---------------------------------------------------------------------------
def test_dashboard_shows_starting_model_status() -> None:
    """While the test request runs, the UI shows 'Starting model / waiting for
    response' (not the old bare 'testing…'), and disables the button so it is
    not double-fired."""
    script = _dashboard_script()
    assert "Starting model / waiting for response" in script
    assert "testBtn.disabled=true" in script
    assert "testBtn.disabled=false" in script
    # The old placeholder is gone.
    assert "testing…" not in script


def test_dashboard_model_list_fetch_is_separate_from_test() -> None:
    """The model-list fetch and the connection test are two independent actions
    in the script (the dropdown populates fast; the test may wait a long time)."""
    script = _dashboard_script()
    assert "post('/models'" in script
    assert "post('/model/test'" in script
