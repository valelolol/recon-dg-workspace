"""Tests for the contextual session Q&A chat (src/explanation/chat.py).

The chat must be grounded in the session's real facts: the model (when one
is configured) may only restate them, and every answer is labelled with its
provenance. With no endpoint configured — the default — the chat answers
deterministically from the session facts and never issues a request.

Transport seam: ``chat_answer`` accepts a callable ``transport(request)``
whose return value exposes ``.read()`` and ``.status``/``.code``, matching
``urllib.request.urlopen``.
"""
from __future__ import annotations

import json
import os
import threading
import unittest
import urllib.error
import urllib.request
from unittest import mock

from src.explanation.chat import _CHAT_SYSTEM_PROMPT, _context_facts, chat_answer
from src.explanation.local_model import (LocalModelConfig,
                                         chat_completions_url)
from src.web.workshop import _CHAT_HISTORY_MAX_MESSAGES, Workshop, WorkshopStateError

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURE_LOCKFILE = os.path.join(REPO_ROOT, "tests", "fixtures", "uv.lock")

with open(FIXTURE_LOCKFILE, encoding="utf-8") as f:
    LOCKFILE_TEXT = f.read()

# A clearly fake credential used only to exercise the redaction path; it is
# never sent anywhere (all transport is injected in these tests).
FAKE_KEY = "***" + "unit-test-not-a-real-key"

# An empty API key models an unauthenticated local endpoint
# (llama.cpp server / llama-swap): the key is optional, the endpoint
# URL is what activates the model.
NO_AUTH = ""

# OSV-Scanner shaped payload (same fixture as tests/test_workshop.py):
# alpha 1.0.0 is vulnerable, fixed in 1.1.0.
OSV_JSON = {
    "results": [
        {
            "source": {"path": "uv.lock", "type": "lockfile"},
            "packages": [
                {
                    "package": {"name": "alpha", "version": "1.0.0",
                                "ecosystem": "PyPI"},
                    "vulnerabilities": [
                        {
                            "id": "PYSEC-TEST-1",
                            "aliases": ["CVE-1999-0001"],
                            "type": "VULNERABILITY",
                            "severity": {"score": 9.8,
                                          "vector": "AV:N/AC:L/PR:N"},
                            "affected": [
                                {
                                    "ecosystem": "PyPI",
                                    "ranges": [
                                        {
                                            "events": [
                                                {"introduced": "1.0.0"},
                                                {"fixed": "1.1.0"},
                                            ]
                                        }
                                    ],
                                }
                            ],
                        }
                    ],
                    "groups": [
                        {
                            "ids": ["PYSEC-TEST-1"],
                            "aliases": ["CVE-1999-0001"],
                            "max_severity": "9.8",
                            "fixed_versions": ["1.1.0"],
                        }
                    ],
                }
            ],
        }
    ]
}


def b64(text: str) -> str:
    import base64
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


class _FakeResponse:
    def __init__(self, status: int, body: bytes):
        self._status = status
        self._body = body

    def read(self) -> bytes:
        return self._body

    @property
    def status(self) -> int:
        return self._status

    @property
    def code(self) -> int:
        return self._status


def _completion_body(content: str, model: str = "test-model") -> bytes:
    return json.dumps({
        "model": model,
        "choices": [{"message": {"role": "assistant", "content": content}}],
    }).encode("utf-8")


class _RecordingTransport:
    """Returns a canned response and records every request it sees."""

    def __init__(self, status: int, body: bytes, raise_exc=None):
        self.status = status
        self.body = body
        self.raise_exc = raise_exc
        self.requests: list = []

    def __call__(self, request):
        self.requests.append(request)
        if self.raise_exc is not None:
            raise self.raise_exc
        return _FakeResponse(self.status, self.body)


def _sent_messages(transport: _RecordingTransport):
    """Parse the ``messages`` list and full payload from the one request."""
    assert len(transport.requests) == 1, transport.requests
    payload = json.loads(transport.requests[0].data.decode("utf-8"))
    return payload["messages"], payload


def _cfg(**overrides) -> LocalModelConfig:
    defaults: dict = {"base_url": "http://127.0.0.1:9",
                      "api_key": "***",
                      "model": "test-model"}
    defaults.update(overrides)
    return LocalModelConfig(**defaults)


# ---------------------------------------------------------------------------
# Deterministic paths: no request is ever issued.
# ---------------------------------------------------------------------------

class TestChatDeterministicPaths(unittest.TestCase):
    def _no_transport(self, request):
        raise AssertionError(f"transport must not be called: {request!r}")

    def test_empty_message_returns_prompt_without_request(self):
        for bad in ("", "   ", None):
            res = chat_answer(bad, config=_cfg(), transport=self._no_transport)
            self.assertFalse(res["used_llm"])
            self.assertIn("Type a question about the current session",
                          res["answer"])
            self.assertEqual(res["error"], "")
            # Endpoint is configured in _cfg(), so the model name is reported.
            self.assertEqual(res["model"], "test-model")

    def test_model_disabled_returns_grounded_facts_without_request(self):
        ctx = {"has_scan": True, "findings_count": 1,
               "severity_breakdown": {"critical": 1},
               "top_findings": ["alpha@1.0.0 — PYSEC-TEST-1 "
                                "(critical severity); fixed in 1.1.0"]}
        res = chat_answer("what did we find?", context=ctx, model_enabled=False,
                          config=_cfg(), transport=self._no_transport)
        self.assertFalse(res["used_llm"])
        self.assertIn("Model answers are turned off", res["answer"])
        self.assertIn("findings: 1", res["answer"])
        self.assertIn("alpha@1.0.0", res["answer"])
        self.assertIn("PYSEC-TEST-1", res["answer"])

    def test_no_endpoint_configured_returns_grounded_facts_without_request(self):
        # No base_url and no api_key in the environment: the chat must fall
        # back to session facts without ever touching the network.
        with mock.patch.dict(os.environ, {"OPENAI_BASE_URL": "",
                                          "OPENAI_API_KEY": ""}):
            cfg = LocalModelConfig()
        res = chat_answer("what did we find?", context=None, config=cfg,
                          transport=self._no_transport)
        self.assertFalse(res["used_llm"])
        # No endpoint -> the model name is deliberately not reported.
        self.assertEqual(res["model"], "")
        self.assertIn("No model endpoint is configured", res["answer"])
        self.assertIn("No session facts are available", res["answer"])


# ---------------------------------------------------------------------------
# Model path: the endpoint is asked, grounded facts are always included.
# ---------------------------------------------------------------------------

class TestChatModelPath(unittest.TestCase):
    def test_success_returns_model_text(self):
        transport = _RecordingTransport(200, _completion_body("alpha is critical"))
        res = chat_answer("what did we find?", context=None, config=_cfg(),
                          transport=transport)
        self.assertTrue(res["used_llm"])
        self.assertEqual(res["answer"], "alpha is critical")
        self.assertEqual(res["model"], "test-model")
        self.assertEqual(res["error"], "")

    def test_system_prompt_carries_grounding_guards(self):
        transport = _RecordingTransport(200, _completion_body("ok"))
        chat_answer("q", config=_cfg(), transport=transport)
        messages, _ = _sent_messages(transport)
        self.assertEqual(messages[0]["role"], "system")
        self.assertIn("Never invent", _CHAT_SYSTEM_PROMPT)
        self.assertIn("Never invent", messages[0]["content"])
        self.assertIn("explicit matching approval", _CHAT_SYSTEM_PROMPT)
        self.assertIn("never suggest skipping", _CHAT_SYSTEM_PROMPT)
        # The facts block is appended to the system prompt, authoritative.
        self.assertIn("Grounded session facts (authoritative):",
                      messages[0]["content"])

    def test_grounded_facts_accompany_every_model_request(self):
        ctx = {"has_scan": True, "findings_count": 2,
               "high_severity_count": 1,
               "severity_breakdown": {"critical": 1, "high": 1},
               "package_count": 2,
               "top_findings": [
                   "alpha@1.0.0 — PYSEC-TEST-1 (critical severity); "
                   "fixed in 1.1.0",
                   "beta@2.0.0 — GHSA-TEST-2 (high severity)",
               ]}
        transport = _RecordingTransport(200, _completion_body("ok"))
        chat_answer("what did we find?", context=ctx, config=_cfg(),
                    transport=transport)
        messages, payload = _sent_messages(transport)
        self.assertEqual(messages[-1]["role"], "user")
        self.assertEqual(messages[-1]["content"], "what did we find?")
        system = messages[0]["content"]
        self.assertIn("Grounded session facts (authoritative):", system)
        self.assertIn("findings: 2; high severity (>=7.0): 1", system)
        self.assertIn("severity breakdown: critical 1, high 1", system)
        self.assertIn("packages with findings: 2", system)
        self.assertIn("alpha@1.0.0", system)
        self.assertIn("PYSEC-TEST-1", system)
        self.assertIn("GHSA-TEST-2", system)
        # The question is sent verbatim as the last message.
        self.assertEqual(payload["messages"][-1]["content"],
                         "what did we find?")

    def test_non_2xx_falls_back_to_grounded_facts(self):
        transport = _RecordingTransport(500, b"boom")
        res = chat_answer("q", context=None, config=_cfg(), transport=transport)
        self.assertFalse(res["used_llm"])
        self.assertIn("status 500", res["error"])
        self.assertIn("could not answer the question", res["answer"])
        self.assertIn("No session facts are available", res["answer"])

    def test_malformed_body_falls_back(self):
        transport = _RecordingTransport(200, b"not json")
        res = chat_answer("q", config=_cfg(), transport=transport)
        self.assertFalse(res["used_llm"])
        self.assertTrue(res["error"])  # JSON decode failure reason
        self.assertIn("could not answer the question", res["answer"])

    def test_empty_completion_falls_back(self):
        transport = _RecordingTransport(200, json.dumps({"choices": []}).encode())
        res = chat_answer("q", config=_cfg(), transport=transport)
        self.assertFalse(res["used_llm"])
        self.assertIn("no choices", res["error"])

    def test_network_error_falls_back_and_redacts_api_key(self):
        transport = _RecordingTransport(
            0, b"", raise_exc=RuntimeError("connect failed with key " + FAKE_KEY))
        cfg = _cfg()
        cfg.api_key = FAKE_KEY
        res = chat_answer("q", config=cfg, transport=transport)
        self.assertFalse(res["used_llm"])
        self.assertIn("[redacted]", res["error"])
        self.assertNotIn(FAKE_KEY, res["error"])

    def test_empty_api_key_still_uses_configured_endpoint_and_model(self):
        # Regression (Settings showed "Model active: no" with the endpoint
        # set): an unauthenticated local endpoint with NO api key must still
        # send a real completion to the configured endpoint with the selected
        # model — the key is optional.
        cfg = _cfg(api_key="", model="qwen4-35b")
        transport = _RecordingTransport(200, _completion_body(
            "alpha is critical", model="qwen4-35b"))
        res = chat_answer("what did we find?", context=None, config=cfg,
                          transport=transport)
        self.assertTrue(res["used_llm"])
        self.assertEqual(res["answer"], "alpha is critical")
        self.assertEqual(res["model"], "qwen4-35b")
        self.assertEqual(res["error"], "")
        request = transport.requests[0]
        self.assertEqual(request.full_url,
                         chat_completions_url(cfg.base_url))
        # Empty bearer token — unauthenticated local endpoints accept it.
        self.assertEqual(request.headers.get("Authorization"), "Bearer ")
        _, payload = _sent_messages(transport)
        self.assertEqual(payload["model"], "qwen4-35b")

    def test_endpoint_failure_with_empty_key_falls_back_clearly(self):
        # A failing endpoint with no api key falls back to the grounded
        # deterministic answer with a clear error — never a silent skip.
        cfg = _cfg(api_key="", model="qwen4-35b")
        transport = _RecordingTransport(503, b'{"error": "model not loaded"}')
        res = chat_answer("q", context=None, config=cfg, transport=transport)
        self.assertFalse(res["used_llm"])
        self.assertIn("status 503", res["error"])
        self.assertIn("could not answer the question", res["answer"])

    def test_history_is_sanitized_and_capped(self):
        history = [
            "junk",                                     # dropped (not a dict)
            {"role": "system", "content": "x"},        # dropped (role filter)
            {"role": "user", "content": ""},           # dropped (empty)
            {"role": "user", "content": 42},           # dropped (non-str)
            {"role": "user", "content": "keep me"},
        ] + [{"role": "user", "content": f"h{i}"} for i in range(15)]
        transport = _RecordingTransport(200, _completion_body("ok"))
        chat_answer("latest", history=history, config=_cfg(), transport=transport)
        messages, _ = _sent_messages(transport)
        # 16 well-formed entries survive the filter; the window keeps the
        # most recent 12 (h3..h14), plus the system prompt and the current
        # user turn.
        self.assertEqual(len(messages), 1 + 12 + 1)
        self.assertEqual(messages[0]["role"], "system")
        self.assertEqual(messages[1]["content"], "h3")
        self.assertNotIn("keep me", [m["content"] for m in messages])
        self.assertEqual(messages[-2]["content"], "h14")
        self.assertEqual(messages[-1]["content"], "latest")

    def test_max_tokens_floor_is_enforced(self):
        transport = _RecordingTransport(200, _completion_body("ok"))
        chat_answer("q", config=_cfg(max_tokens=50), transport=transport)
        _, payload = _sent_messages(transport)
        self.assertGreaterEqual(payload["max_tokens"], 700)


# ---------------------------------------------------------------------------
# Grounded facts rendering.
# ---------------------------------------------------------------------------

class TestContextFacts(unittest.TestCase):
    def test_missing_context_states_no_facts(self):
        for ctx in (None, {}):
            facts = _context_facts(ctx)
            self.assertIn("No session facts are available", facts)

    def test_no_scan_states_so(self):
        facts = _context_facts({"has_scan": False})
        self.assertIn("No scan has been run in this session yet", facts)
        # The approval gate is stated even before any scan.
        self.assertIn("cannot be skipped", facts)

    def test_scan_with_findings_renders_the_real_facts(self):
        ctx = {
            "project_name": "demo-app",
            "scan_kind": "lockfile",
            "has_scan": True,
            "findings_count": 2,
            "high_severity_count": 1,
            "severity_breakdown": {"critical": 1, "high": 1},
            "package_count": 2,
            "topology_status": "known",
            "phei": {"score": 6.4, "status": "computed"},
            "top_findings": [
                "alpha@1.0.0 — PYSEC-TEST-1 (critical severity); "
                "fixed in 1.1.0",
                "beta@2.0.0 — GHSA-TEST-2 (high severity)",
            ],
            "remediation_packages": ["alpha: 1.0.0 → 1.1.0 (1 advisories)"],
            "verification": {"status": "not_run", "summary": None,
                             "findings_before": None,
                             "findings_after": None},
        }
        facts = _context_facts(ctx)
        self.assertIn("project: demo-app", facts)
        self.assertIn("scan input: lockfile (uv.lock)", facts)
        self.assertIn("findings: 2; high severity (>=7.0): 1", facts)
        self.assertIn("severity breakdown: critical 1, high 1", facts)
        self.assertIn("packages with findings: 2", facts)
        self.assertIn("dependency topology: known", facts)
        self.assertIn("PHEI (topology-only) risk score: 6.4 "
                      "(status: computed)", facts)
        self.assertIn("alpha@1.0.0", facts)
        self.assertIn("GHSA-TEST-2", facts)
        self.assertIn("alpha: 1.0.0 → 1.1.0 (1 advisories)", facts)
        self.assertIn("verification: status not_run", facts)
        self.assertIn("cannot be skipped", facts)

    def test_phei_unavailable_without_a_score(self):
        facts = _context_facts({"has_scan": True,
                                "phei": {"score": None,
                                         "status": "unavailable"}})
        self.assertIn("PHEI (topology-only) risk: unavailable", facts)
        # No verification recorded -> stated plainly, no resolution claim.
        self.assertIn("verification: not run (no resolution claim is made)",
                      facts)

    def test_zero_findings_is_stated_explicitly(self):
        facts = _context_facts({"has_scan": True, "findings_count": 0,
                                "severity_breakdown": {}, "top_findings": []})
        self.assertIn("findings: 0", facts)


# ---------------------------------------------------------------------------
# Workshop integration: history bookkeeping and session facts.
# ---------------------------------------------------------------------------

class TestWorkshopChat(unittest.TestCase):
    def setUp(self):
        self.w = Workshop(use_model=False)

    def test_chat_empty_message_raises_state_error(self):
        for bad in ("", "   ", None):
            with self.assertRaises(WorkshopStateError):
                self.w.chat(bad)

    def test_chat_before_scan_answers_from_session_state(self):
        res = self.w.chat("what did we find?")
        self.assertFalse(res["used_llm"])
        self.assertIn("No scan has been run in this session yet",
                      res["answer"])
        # The exchange is retained for follow-up context.
        self.assertEqual([m["role"] for m in self.w.chat_history],
                         ["user", "assistant"])

    def test_chat_appends_history_and_caps_it(self):
        for i in range(_CHAT_HISTORY_MAX_MESSAGES + 5):
            self.w.chat(f"question {i}")
        self.assertEqual(len(self.w.chat_history), _CHAT_HISTORY_MAX_MESSAGES)
        # History alternates user/assistant; the last entry is the assistant's.
        self.assertEqual(self.w.chat_history[-1]["role"], "assistant")
        self.assertEqual(self.w.chat_history[0]["role"], "user")

    def test_reset_clears_chat_history(self):
        self.w.chat("hello")
        self.assertTrue(self.w.chat_history)
        self.w.reset()
        self.assertEqual(self.w.chat_history, [])

    def test_chat_context_after_scan(self):
        self.w.upload("uv.lock", b64(LOCKFILE_TEXT))
        with mock.patch("src.pipeline.run_osv_scanner", return_value=OSV_JSON):
            self.w.scan()
        ctx = self.w._chat_context()
        self.assertTrue(ctx["has_scan"])
        self.assertEqual(ctx["findings_count"], 1)
        self.assertEqual(ctx["severity_breakdown"], {"critical": 1})
        self.assertEqual(ctx["package_count"], 1)
        self.assertTrue(ctx["top_findings"])
        first = ctx["top_findings"][0]
        self.assertIsInstance(first, str)
        self.assertIn("alpha@1.0.0", first)
        self.assertIn("PYSEC-TEST-1", first)
        self.assertIn("critical", first)
        # A grounded chat answer cites the real finding.
        res = self.w.chat("what did we find?")
        self.assertIn("alpha@1.0.0", res["answer"])
        self.assertIn("PYSEC-TEST-1", res["answer"])

    def test_chat_never_issues_a_request_without_an_endpoint(self):
        # use_model=False and no endpoint: even a "question" must not reach
        # the network. Patch urlopen to catch any accidental request.
        with mock.patch("urllib.request.urlopen",
                        side_effect=AssertionError("unexpected network call")):
            res = self.w.chat("what can you do?")
        self.assertFalse(res["used_llm"])
        self.assertIn("Model answers are turned off", res["answer"])


# ---------------------------------------------------------------------------
# HTTP /chat endpoint (loopback, deterministic mode).
# ---------------------------------------------------------------------------

class TestChatEndpoint(unittest.TestCase):
    def setUp(self):
        from src.web.server import _build_server
        self.w = Workshop(use_model=False)
        self.server = _build_server("127.0.0.1", 0,
                                    os.path.join(REPO_ROOT, "report.json"),
                                    use_model=False, workshop=self.w)
        self.thread = threading.Thread(target=self.server.serve_forever,
                                       daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.server.server_port}"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    def _post(self, body):
        data = json.dumps(body).encode("utf-8")
        req = urllib.request.Request(self.base + "/chat", data=data,
                                     method="POST")
        req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                return int(resp.status), json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return int(exc.code), json.loads(exc.read().decode("utf-8"))

    def test_chat_returns_grounded_answer(self):
        status, body = self._post({"message": "what did we find?"})
        self.assertEqual(status, 200)
        self.assertIn("answer", body)
        self.assertIn("used_llm", body)
        self.assertFalse(body["used_llm"])
        self.assertIn("No scan has been run in this session yet",
                      body["answer"])
        # The exchange is retained in the workshop session.
        self.assertEqual([m["role"] for m in self.w.chat_history],
                         ["user", "assistant"])

    def test_chat_empty_message_returns_400(self):
        status, body = self._post({"message": "   "})
        self.assertEqual(status, 400)
        self.assertIn("error", body)

    def test_chat_missing_message_returns_400(self):
        status, body = self._post({})
        self.assertEqual(status, 400)
        self.assertIn("error", body)

    def test_chat_malformed_body_returns_400(self):
        req = urllib.request.Request(self.base + "/chat", data=b"not json",
                                     method="POST")
        req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                status = int(resp.status)
                resp.read()
        except urllib.error.HTTPError as exc:
            status = int(exc.code)
            exc.read()
        self.assertEqual(status, 400)


if __name__ == "__main__":
    unittest.main()