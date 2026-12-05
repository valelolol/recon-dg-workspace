"""Contextual session Q&A over the optional OpenAI-compatible endpoint.

Answers free-text questions about the *current workshop session* (what was
scanned, the findings, the remediation plan, the applied changes, the
verification result) via the same OpenAI-compatible ``/v1/chat/completions``
endpoint the per-finding explainer uses.  Credentials come only from the
environment (``OPENAI_BASE_URL`` / ``OPENAI_API_KEY`` / ``OPENAI_MODEL``);
they are never stored in the repo and never echoed back.

Safety invariants (the explanation layer's rules, applied to chat):

* The scanner/advisory facts are **authoritative**.  The grounded facts block
  is assembled by the caller (``Workshop._chat_context``) from the session's
  real scan report and remediation history; the model may only restate it.
* The model is explicitly instructed to **never invent** a finding, package,
  version, advisory identifier, severity score, or count, and to **never
  claim a fix was applied, verified, resolved, or approved** — approval and
  verification are deterministic facts recorded in the session, restated
  only as given.  It may never suggest bypassing the approval gate.
* **Deterministic fallback is guaranteed.**  With model answers disabled, no
  endpoint configured, or any request failure (network, timeout, non-2xx,
  malformed body, empty completion), the user gets a useful message plus the
  grounded session facts — chat never blocks and never fabricates.
* Requests are bounded: one request per call, a hard timeout, a hard
  ``max_tokens`` cap, and a sanitized, capped history window.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any, cast

from src.explanation.local_model import (
    _MIN_COMPLETION_TOKENS,
    LocalModelConfig,
    _chat_completions_request,
    _extract_completion,
)

# Hard cap on how many history messages are re-sent with a request (6 turns).
_HISTORY_MAX_MESSAGES = 12

# Chat answers need more room than a two-sentence finding explanation; never
# lower the configured budget below this for the chat call. Shares the
# explanation layer's completion-budget floor (src.explanation.local_model)
# so reasoning-model truncation cannot reappear on either path.
_CHAT_MIN_MAX_TOKENS = _MIN_COMPLETION_TOKENS

_CHAT_SYSTEM_PROMPT = (
    "You are RECON-DG's session assistant. You answer the user's questions "
    "about the current dependency-scan session using ONLY the grounded "
    "session facts provided with this request. Strict rules: "
    "- Restate only facts present in the session facts block. Never invent "
    "findings, package names, versions, CVE or advisory identifiers, "
    "severity scores, or counts. "
    "- Never claim a fix was applied, verified, resolved, or approved by the "
    "user unless the session facts say so; approval and verification are "
    "deterministic recorded facts you restate only as given. "
    "- Remediation changes require an explicit matching approval before they "
    "are applied; never suggest skipping, bypassing, or automating that "
    "approval gate. "
    "- If the session facts do not contain the answer, say so plainly and "
    "point the user to the dashboard's Findings, Remediation, or "
    "After-scan verification sections. "
    "- Answer in 2-6 sentences of plain language for a developer. No markdown "
    "fences, no headings, no extra commentary."
)

# The approval gate is a deterministic invariant of the session; it is stated
# in every facts block so the model can never imply it is optional.
_APPROVAL_NOTE = (
    "- Remediation requires an explicit matching approval line before any "
    "change is applied; the approval gate is deterministic and cannot be "
    "skipped."
)


def _context_facts(context: dict[str, Any] | None) -> str:
    """Render the grounded session facts block (never fabricates a value).

    ``context`` is the dict built by ``Workshop._chat_context`` from the
    session's real state.  Every key is optional: missing values are omitted
    from the block, and a session with no scan says so plainly instead of
    inventing findings.
    """
    if not isinstance(context, dict) or not context:
        return ("No session facts are available: nothing has been uploaded "
                "or scanned in this session yet.")
    lines: list[str] = []
    project = context.get("project_name")
    if project:
        lines.append(f"- project: {project}")
    scan_kind = context.get("scan_kind")
    if scan_kind:
        kind_label = {
            "lockfile": "lockfile (uv.lock)",
            "requirements": "pinned requirements file",
            "pyproject": "pyproject.toml (resolved with uv lock)",
        }.get(str(scan_kind), str(scan_kind))
        lines.append(f"- scan input: {kind_label}")
    source = context.get("source_path")
    if source:
        lines.append(f"- scanned file: {source}")

    if not context.get("has_scan"):
        lines.append("- No scan has been run in this session yet. "
                     "Upload a project and run a scan to populate the "
                     "findings, risk scores, and remediation plan.")
        lines.append(_APPROVAL_NOTE)
        return "\n".join(lines)

    count = context.get("findings_count")
    if count is not None:
        high = context.get("high_severity_count")
        high_s = f"; high severity (>=7.0): {high}" if high is not None else ""
        lines.append(f"- findings: {count}{high_s}")
    breakdown = context.get("severity_breakdown")
    if isinstance(breakdown, dict) and breakdown:
        parts = [f"{label} {n}" for label, n in breakdown.items()]
        lines.append("- severity breakdown: " + ", ".join(parts))
    packages = context.get("package_count")
    if packages is not None:
        lines.append(f"- packages with findings: {packages}")
    topo = context.get("topology_status")
    if topo:
        lines.append(f"- dependency topology: {topo}")
    phei_raw = context.get("phei")
    phei = phei_raw if isinstance(phei_raw, dict) else {}
    if phei.get("score") is not None:
        lines.append(f"- PHEI (topology-only) risk score: {phei['score']} "
                     f"(status: {phei.get('status', 'unknown')})")
    elif phei:
        lines.append("- PHEI (topology-only) risk: unavailable (a score is "
                     "reported only for a known topology)")
    systemic_raw = context.get("systemic_risk")
    systemic = systemic_raw if isinstance(systemic_raw, dict) else {}
    if systemic.get("score") is not None:
        lines.append(f"- systemic risk (severity-aware): {systemic['score']} "
                     f"(status: {systemic.get('status', 'unknown')})")
    elif systemic:
        lines.append("- systemic risk (severity-aware): unavailable")
    top_findings = context.get("top_findings")
    if isinstance(top_findings, list) and top_findings:
        lines.append("- highest-severity findings:")
        for item in top_findings:
            lines.append(f"  - {item}")
    plan = context.get("remediation_packages")
    if isinstance(plan, list) and plan:
        lines.append("- remediation plan (package-level proposals):")
        for item in plan:
            lines.append(f"  - {item}")
    elif plan == []:
        lines.append("- remediation plan: none (no package has a clean "
                     "scanner-provided fixed version)")
    applied = context.get("applied_changes")
    if isinstance(applied, list) and applied:
        lines.append("- applied changes (this session):")
        for item in applied:
            lines.append(f"  - {item}")
    verification = context.get("verification")
    if isinstance(verification, dict) and verification:
        summary_raw = verification.get("summary")
        summary = summary_raw if isinstance(summary_raw, dict) else {}
        counts = ", ".join(
            f"{k.replace('_count', '')} {summary[k]}"
            for k in ("new_count", "resolved_count", "unchanged_count",
                      "regression_count")
            if summary.get(k) is not None
        )
        before = verification.get("findings_before")
        after = verification.get("findings_after")
        span = f"; findings {before} -> {after}" \
            if before is not None and after is not None else ""
        lines.append(f"- verification: status {verification.get('status', 'unknown')}"
                     f"{span}" + (f"; {counts}" if counts else ""))
    else:
        lines.append("- verification: not run (no resolution claim is made)")
    if context.get("agent_analyzed"):
        lines.append("- agent investigation: run this session")
    lines.append(_APPROVAL_NOTE)
    return "\n".join(lines)


def _sanitize_history(history: list[dict[str, str]] | None) \
        -> list[dict[str, str]]:
    """Keep only well-formed user/assistant messages, capped to the window.

    Junk entries (wrong role, non-string or empty content, non-dicts) are
    dropped; the most recent ``_HISTORY_MAX_MESSAGES`` are kept, in order.
    """
    out: list[dict[str, str]] = []
    if isinstance(history, list):
        for item in history:
            if not isinstance(item, dict):
                continue
            role = item.get("role")
            content = item.get("content")
            if role in ("user", "assistant") \
                    and isinstance(content, str) and content.strip():
                out.append({"role": role, "content": content.strip()})
    return out[-_HISTORY_MAX_MESSAGES:]


def chat_answer(
    message: str,
    history: list[dict[str, str]] | None = None,
    context: dict[str, Any] | None = None,
    *,
    config: LocalModelConfig | None = None,
    model_enabled: bool = True,
    transport: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """Answer one free-text question about the current session.

    Returns ``{"answer": str, "used_llm": bool, "model": str, "error": str}``
    and **never raises**:

    * ``used_llm`` is True only when the configured endpoint returned a
      non-empty completion for this question.
    * When model answers are disabled, no endpoint is configured, or the
      request fails (network, timeout, non-2xx, malformed body, empty
      completion), ``answer`` is a useful deterministic message that still
      carries the grounded session facts, and ``error`` (when there was a
      failure) is a short reason that never contains the API key.

    ``transport`` is the test injection seam (called as ``transport(request)``
    and returning a raw response object); ``None`` uses real ``urllib``.
    """
    message = message.strip() if isinstance(message, str) else ""
    cfg = config if config is not None else LocalModelConfig()
    # The API key is optional: only the endpoint URL gates configuration
    # (unauthenticated local endpoints are common).  An empty key is sent
    # as an empty Bearer token.
    endpoint_configured = bool(cfg.base_url)
    model_name = cfg.model if endpoint_configured else ""

    if not message:
        return {
            "answer": "Type a question about the current session — the scan, "
                      "its findings, the remediation plan, or the "
                      "verification result — and send it.",
            "used_llm": False, "model": model_name, "error": "",
        }

    facts = _context_facts(context)

    if not model_enabled:
        return {
            "answer": "Model answers are turned off (deterministic mode), so "
                      "free-text questions cannot be answered by a model. "
                      "The grounded session facts are:\n\n" + facts,
            "used_llm": False, "model": model_name, "error": "",
        }
    if not endpoint_configured:
        return {
            "answer": "No model endpoint is configured, so free-text answers "
                      "are unavailable. Configure an endpoint (Settings tab: "
                      "endpoint URL; the API key is optional) to ask "
                      "questions. The deterministic session facts are:\n\n" + facts,
            "used_llm": False, "model": model_name, "error": "",
        }

    messages: list[dict[str, str]] = [{
        "role": "system",
        "content": _CHAT_SYSTEM_PROMPT
                   + "\n\nGrounded session facts (authoritative):\n" + facts,
    }]
    messages.extend(_sanitize_history(history))
    messages.append({"role": "user", "content": message})

    max_tokens = max(int(cfg.max_tokens or 0), _CHAT_MIN_MAX_TOKENS)
    try:
        payload = _chat_completions_request(
            base_url=cfg.base_url, api_key=cfg.api_key,
            model=cfg.model or "gpt-3.5-turbo",
            messages=messages,
            temperature=cfg.temperature, top_p=cfg.top_p,
            max_tokens=max_tokens, timeout_s=cast(float, cfg.timeout_s),
            transport=transport,
        )
        answer = _extract_completion(payload)
        return {"answer": answer, "used_llm": True,
                "model": cfg.model or "", "error": ""}
    except Exception as exc:  # noqa: BLE001 - any failure falls back, never raises
        reason = str(exc)[:200]
        # Defensive: the API key must never appear in the reason, even if an
        # exception message ever echoed the request (urllib does not).
        if cfg.api_key:
            reason = reason.replace(cfg.api_key, "[redacted]")
        return {
            "answer": "The model endpoint could not answer the question"
                      + (" (" + reason + ")" if reason else "")
                      + ". The scanner/advisory data remains authoritative; "
                        "here are the grounded session facts:\n\n" + facts,
            "used_llm": False, "model": cfg.model or "", "error": reason,
        }