"""Topology-aware risk reporting (T-DE-02: live topology-to-risk integration).

This module turns a *known* dependency topology (from a resolved ``uv.lock``)
into the two risk values the dashboard must show, keeping them strictly
separate:

* **PHEI (topology-only)** -- ``calculate_phei``: the path-maximum score over
  edge weights. It ignores severity entirely, so it is computable whenever the
  topology is known, with or without vulnerability data.
* **Systemic risk (severity-aware)** -- ``calculate_systemic_risk``: the
  centrality- and severity-weighted aggregate. It is computed only when
  scanner severity data is attached to the graph nodes (via
  :func:`src.engine.findings_client.attach_findings` and
  :class:`FindingsSeverityClient`); when severities are unavailable the value
  is reported as ``unavailable`` -- never a fabricated number, never a silent
  fallback to PHEI.

The report is built *additively* on top of the scanner-normalized base report:
the base report is never mutated, its findings/counts are preserved (scanner
output is authoritative), and the legacy ``risk`` field keeps its
``{status, score}`` shape with an additive ``message``.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime

from src.engine.findings_client import FindingsSeverityClient, attach_findings
from src.engine.nvd_client import clear_default_client, set_client
from src.engine.risk_analyzer import (
    UnavailableTopologyError,
    calculate_phei,
    calculate_systemic_risk,
)
from src.models.dependency_graph import DependencyGraph


def compute_scores(graph: DependencyGraph) -> dict[str, dict]:
    """Compute the PHEI (topology-only) and systemic (severity-aware) scores.

    The graph must already have scanner findings attached (see
    :func:`src.engine.findings_client.attach_findings`); the in-memory
    :class:`FindingsSeverityClient` serves them to the risk formulas. The
    client is always cleared again so no client lingers in global state.

    Returns:
        {
            "phei": {"status": "available"|"unavailable", "score": float|None},
            "systemic_risk": {"status": "available"|"unavailable",
                              "score": float|None},
        }
    """
    # PHEI is topology-only: no severity client involved.
    phei_score: float | None
    try:
        phei_score = calculate_phei(graph)
    except UnavailableTopologyError:
        phei_score = None

    # Systemic risk needs severity data. Serve the attached findings through
    # an in-memory client, compute, then clear the client.
    systemic_score: float | None = None
    if phei_score is not None:
        client = FindingsSeverityClient(graph)
        set_client(client)
        try:
            systemic_score = calculate_systemic_risk(graph)
        except UnavailableTopologyError:
            systemic_score = None
        finally:
            clear_default_client()

    return {
        "phei": {
            "status": "available" if phei_score is not None else "unavailable",
            "score": phei_score,
        },
        "systemic_risk": {
            "status": "available" if systemic_score is not None else "unavailable",
            "score": systemic_score,
        },
    }


def _source_path(graph: DependencyGraph, base_report: dict) -> str:
    """Best-effort source path: lockfile provenance, else scanner source."""
    prov = graph.provenance
    if prov is not None:
        src = getattr(prov, "source", None)
        if src:
            return str(src)
    for f in base_report.get("findings", []):
        if f.get("scan_source"):
            return f["scan_source"]
    return ""


def build_topology_report(
    base_report: dict,
    graph: DependencyGraph,
    osv_json: str | dict,
) -> dict:
    """Build the final T-DE-02 report on top of the scanner base report.

    Args:
        base_report: The scanner-normalized base report (see
            ``src.web.osv_normalizer.normalize``). Never mutated.
        graph: The dependency graph parsed from the lockfile (or a
            requirements-only graph with ``edge_availability`` != "known").
        osv_json: Raw OSV-Scanner JSON -- either a path or an already-loaded
            dict. Findings are attached to graph nodes by (package, version).

    Returns:
        A new report dict that preserves the base report's findings/counts
        (scanner output is authoritative) and adds:
            * ``phei`` / ``systemic_risk`` -- the two separated scores;
            * ``topology`` -- status, node/edge counts, edges and unresolved
              references;
            * ``risk`` -- the legacy field, populated with the severity-aware
              systemic risk when available (falling back to topology-only PHEI
              when severities are unavailable), or ``unavailable`` when the
              topology is unknown;
            * ``source_path`` / ``scan_mode`` / ``topology_status`` -- provenance.
    """
    # 1. Attach scanner findings to graph nodes (by name + version).
    if isinstance(osv_json, str):
        with open(osv_json, encoding="utf-8") as f:
            raw = json.load(f)
    else:
        raw = osv_json
    attach_findings(graph, raw)

    # 2. Compute both scores (never fabricates when inputs are missing).
    scores = compute_scores(graph)
    phei = scores["phei"]
    systemic = scores["systemic_risk"]

    # 3. Start from a copy of the base report (additive; base never mutated).
    report = dict(base_report)

    # 4. Topology block.
    known = phei["score"] is not None
    topology = {
        "status": "known" if known else "unavailable",
        "node_count": len(graph.nodes),
        "edge_count": len(graph.edge_weights),
        "edges": [
            {"source": [s[0], s[1]], "target": [t[0], t[1]], "weight": float(w)}
            for (s, t), w in graph.edge_weights.items()
        ],
        "unresolved": sorted(
            getattr(graph.provenance, "unresolved", []) or []
        ),
    }
    report["topology"] = topology
    report["topology_status"] = "known" if known else "unavailable"

    # 5. Score blocks.
    report["phei"] = phei
    report["systemic_risk"] = systemic

    # 6. Legacy risk field (shape preserved: status + score, + additive message).
    if known:
        if systemic["score"] is not None:
            report["risk"] = {
                "status": "available",
                "score": systemic["score"],
                "message": (
                    "Severity-aware systemic risk "
                    f"({systemic['score']:.2f}); topology-only PHEI is "
                    f"{phei['score']:.2f}."
                ),
            }
        else:
            report["risk"] = {
                "status": "available",
                "score": phei["score"],
                "message": (
                    "OSV severities unavailable; reporting topology-only PHEI "
                    f"({phei['score']:.2f}); no severity-aware score is "
                    "fabricated."
                ),
            }
    else:
        report["risk"] = {
            "status": "unavailable",
            "score": None,
            "message": (
                "No dependency relationships were reported (inventory-only "
                "input). No score is fabricated; PHEI requires a known "
                "topology."
            ),
        }

    # 7. Provenance.
    report["source_path"] = _source_path(graph, base_report)
    report["scan_mode"] = "dependency_graph" if known else "requirements"
    report["generated_at"] = datetime.now(UTC).isoformat()
    return report
