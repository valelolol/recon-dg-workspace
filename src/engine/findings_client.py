"""Feed REAL OSV-Scanner severities into the severity-aware risk formulas.

The risk engine (:func:`src.engine.risk_analyzer.calculate_systemic_risk`) pulls
per-node severity from the *default* client via
:func:`src.engine.risk_analyzer.get_cve_severity`, which consults
:func:`src.engine.nvd_client.get_client`. :class:`FindingsSeverityClient` is a
drop-in for :class:`src.engine.nvd_client.NVDClient` (it implements
``query_nvd_api`` / ``query_osv_api``) that serves the **already-attached,
scanner-grounded** severities of each graph node instead of issuing a network
call.

It never fabricates data: for a node it returns exactly the severities present
on ``node.vulnerabilities`` (an empty/``None`` result when the node has no
findings), and it normalizes the OSV CVSS base score (0–10) to the 0–1 range
the risk formulas expect.

Usage (see ``src.reporter.topology_report``)::

    client = FindingsSeverityClient(graph)
    set_client(client)
    try:
        systemic = calculate_systemic_risk(graph)
    finally:
        clear_default_client()
"""

from __future__ import annotations

from typing import Any

from src.models.dependency_graph import DependencyGraph, DependencyNode


def _sev01(raw: Any) -> float | None:
    """Convert an OSV ``max_severity`` (0–10 string/number) to a 0–1 float.

    Returns ``None`` when the value is absent or non-numeric (severity unknown)
    — callers treat that as "no numeric severity", never a fabricated number.
    """
    if raw is None:
        return None
    try:
        score = float(raw)
    except (TypeError, ValueError):
        return None
    if score < 0.0:
        score = 0.0
    if score > 10.0:
        score = 10.0
    return score / 10.0


def attach_findings(graph: DependencyGraph, osv_json: dict[str, Any]) -> int:
    """Map OSV-Scanner findings onto matching graph nodes (by name + version).

    For every package in the OSV scan that matches a node in ``graph``, each
    advisory id (``group.ids`` + ``group.aliases``) is recorded on
    ``node.vulnerabilities`` with the group's ``max_severity`` normalized to
    0–1 (the maximum across groups for the same advisory is kept).

    This is a pure mapping onto the graph — it does not add or remove nodes and
    does not fabricate versions. OSV packages with no matching node (e.g. the
    local project root, which is not a registry package) are skipped.

    Args:
        graph: The parsed dependency graph (mutated in place).
        osv_json: Parsed OSV-Scanner JSON output (``results[].packages[]...``).

    Returns:
        The number of graph nodes that received at least one finding.
    """
    attached_nodes = 0
    for result in osv_json.get("results", []):
        for pkg_entry in result.get("packages", []):
            pkg = pkg_entry.get("package", {})
            name = pkg.get("name", "")
            version = str(pkg.get("version", ""))
            node: DependencyNode | None = graph.nodes.get((name, version))
            if node is None:
                # Try canonicalized-name match (defensive; node keys are
                # already canonicalized by the lockfile parser).
                from src.parser.lockfile import canonical_name
                node = graph.nodes.get((canonical_name(name), version))
            if node is None:
                continue
            changed = False
            for group in pkg_entry.get("groups", []):
                ids: list[str] = list(group.get("ids", []))
                ids += [a for a in group.get("aliases", []) if a not in ids]
                sev = _sev01(group.get("max_severity"))
                if sev is None or not ids:
                    continue
                for advisory_id in ids:
                    prev = node.vulnerabilities.get(advisory_id)
                    if prev is None or sev > prev:
                        node.vulnerabilities[advisory_id] = sev
                        changed = True
            if changed:
                attached_nodes += 1
    return attached_nodes


class FindingsSeverityClient:
    """A severity client backed by the findings attached to a graph's nodes.

    Implements the ``NVDClient`` query surface used by
    :func:`src.engine.risk_analyzer.get_cve_severity`:

    * ``query_nvd_api`` returns the node's attached severities (0–1) — this is
      the path ``get_cve_severity`` checks first.
    * ``query_osv_api`` returns ``None`` (no separate network lookup).
    """

    def __init__(self, graph: DependencyGraph):
        self._graph = graph

    def query_nvd_api(self, ecosystem: str, package: str, version: str) -> dict[str, float] | None:
        node = self._graph.nodes.get((package, version))
        if node is None or not node.vulnerabilities:
            return None
        # Serve a copy so callers cannot mutate the graph through the client.
        return dict(node.vulnerabilities)

    def query_osv_api(self, ecosystem: str, package: str, version: str) -> dict[str, float] | None:
        return None
