"""Tests for the topology->risk integration (findings mapping + both scores).

Covers: OSV-finding attachment onto graph nodes, unknown-severity handling,
known-topology scoring, the unavailable-topology fallback, the PHEI-is-
topology-only regression (severity must not change PHEI), the systemic-risk
severity sensitivity, and that the report fields are additive (findings and the
base report are preserved; the existing risk field is populated, not repurposed).
"""

import json
import os
import tempfile
import unittest

from src.parser.lockfile import parse_uv_lock
from src.parser.parser import parse_requirements
from src.engine.findings_client import attach_findings, FindingsSeverityClient
from src.engine.risk_analyzer import calculate_phei, calculate_systemic_risk, UnavailableTopologyError
from src.reporter.topology_report import compute_scores, build_topology_report
from src.web.osv_normalizer import normalize
from src.engine.nvd_client import set_client, clear_default_client

HERE = os.path.dirname(__file__)
FIX_LOCK = os.path.join(HERE, "fixtures", "uv.lock")
FIX_OSV = os.path.join(HERE, "fixtures", "osv-scan-lockfile.json")


def _load_osv():
    with open(FIX_OSV, "r", encoding="utf-8") as f:
        return json.load(f)


def _osv_with_severities(alpha: str, gamma: str) -> dict:
    """A copy of the fixture OSV with the two groups' max_severity overridden."""
    osv = _load_osv()
    pkgs = osv["results"][0]["packages"]
    for p in pkgs:
        name = p["package"]["name"]
        sev = alpha if name == "alpha" else gamma
        p["groups"][0]["max_severity"] = sev
    return osv


def _normalize(osv: dict) -> dict:
    fd, path = tempfile.mkstemp(suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(osv, f)
        return normalize(path)
    finally:
        os.unlink(path)


class TestFindingsAttachment(unittest.TestCase):
    def test_attach_to_correct_nodes(self):
        g = parse_uv_lock(FIX_LOCK)
        n = attach_findings(g, _load_osv())
        self.assertEqual(n, 2)  # alpha and gamma
        self.assertAlmostEqual(g.nodes[("alpha", "1.0.0")].vulnerabilities["PYSEC-TEST-1"], 0.98)
        self.assertAlmostEqual(g.nodes[("gamma", "3.0.0")].vulnerabilities["PYSEC-TEST-2"], 0.40)
        # Aliases are also recorded on the same node.
        self.assertAlmostEqual(g.nodes[("alpha", "1.0.0")].vulnerabilities["CVE-1999-0001"], 0.98)

    def test_attach_ignores_nonmatching_packages(self):
        g = parse_uv_lock(FIX_LOCK)
        osv = _load_osv()
        # Add a finding for a package/version not in the graph -> must be skipped.
        osv["results"][0]["packages"].append({
            "package": {"name": "not-in-graph", "version": "9.9.9", "ecosystem": "PyPI"},
            "groups": [{"ids": ["PYSEC-X"], "max_severity": "9.9"}],
        })
        attach_findings(g, osv)
        self.assertNotIn(("not-in-graph", "9.9.9"), g.nodes)
        self.assertNotIn("PYSEC-X", g.nodes[("alpha", "1.0.0")].vulnerabilities)

    def test_unknown_severity_not_attached(self):
        g = parse_uv_lock(FIX_LOCK)
        osv = _load_osv()
        osv["results"][0]["packages"][0]["groups"][0]["max_severity"] = None
        attach_findings(g, osv)
        self.assertEqual(g.nodes[("alpha", "1.0.0")].vulnerabilities, {})

    def test_client_serves_attached_severities(self):
        g = parse_uv_lock(FIX_LOCK)
        attach_findings(g, _load_osv())
        client = FindingsSeverityClient(g)
        alpha_vulns = client.query_nvd_api("PyPI", "alpha", "1.0.0")
        self.assertIsNotNone(alpha_vulns)
        self.assertAlmostEqual(alpha_vulns["PYSEC-TEST-1"], 0.98)
        self.assertIsNone(client.query_nvd_api("PyPI", "beta", "2.0.0"))  # no findings
        self.assertIsNone(client.query_osv_api("PyPI", "alpha", "1.0.0"))


class TestKnownTopologyScoring(unittest.TestCase):
    def test_both_scores_available_when_known(self):
        g = parse_uv_lock(FIX_LOCK)
        attach_findings(g, _load_osv())
        scores = compute_scores(g)
        self.assertEqual(scores["phei"]["status"], "available")
        self.assertEqual(scores["systemic_risk"]["status"], "available")
        self.assertEqual(scores["phei"]["score"], 6.0)  # topology-only, hand-verified
        self.assertGreater(scores["systemic_risk"]["score"], 0.0)

    def test_client_cleared_after_compute(self):
        from src.engine.nvd_client import get_client
        g = parse_uv_lock(FIX_LOCK)
        attach_findings(g, _load_osv())
        compute_scores(g)
        self.assertIsNone(get_client())  # never leaves a client installed

    def test_empty_graph_topo_scores_are_zero_or_unavailable(self):
        # A known graph with a single node has no paths -> PHEI 0, systemic 0.
        from src.models.dependency_graph import DependencyGraph, DependencyNode
        g = DependencyGraph()
        g.add_node(DependencyNode("solo", "1.0"))
        g.edge_availability = "known"
        scores = compute_scores(g)
        self.assertEqual(scores["phei"]["score"], 0.0)
        self.assertEqual(scores["systemic_risk"]["score"], 0.0)


class TestUnavailableTopologyFallback(unittest.TestCase):
    def test_requirements_graph_is_unavailable(self):
        fd, path = tempfile.mkstemp(suffix=".txt")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write("requests==2.28.0\nurllib3==1.21.1\n")
            g = parse_requirements(path)
        finally:
            os.unlink(path)
        self.assertEqual(g.edge_availability, "unavailable")
        # The canonical formulas raise UnavailableTopologyError...
        with self.assertRaises(UnavailableTopologyError):
            calculate_phei(g)
        with self.assertRaises(UnavailableTopologyError):
            calculate_systemic_risk(g)
        # ...and compute_scores maps that to unavailable, never a fabricated score.
        scores = compute_scores(g)
        self.assertEqual(scores["phei"], {"status": "unavailable", "score": None})
        self.assertEqual(scores["systemic_risk"], {"status": "unavailable", "score": None})


class TestSeverityRegression(unittest.TestCase):
    """The core invariant: PHEI is topology-only, systemic risk is severity-aware."""

    def test_phei_invariant_to_severity(self):
        g_high = parse_uv_lock(FIX_LOCK); attach_findings(g_high, _osv_with_severities("9.8", "9.5"))
        g_low = parse_uv_lock(FIX_LOCK); attach_findings(g_low, _osv_with_severities("0.1", "0.2"))
        phei_high = compute_scores(g_high)["phei"]["score"]
        phei_low = compute_scores(g_low)["phei"]["score"]
        self.assertEqual(phei_high, phei_low,
                         "PHEI must not depend on vulnerability severity")

    def test_systemic_sensitive_to_severity(self):
        g_high = parse_uv_lock(FIX_LOCK); attach_findings(g_high, _osv_with_severities("9.8", "9.5"))
        g_low = parse_uv_lock(FIX_LOCK); attach_findings(g_low, _osv_with_severities("0.1", "0.2"))
        sys_high = compute_scores(g_high)["systemic_risk"]["score"]
        sys_low = compute_scores(g_low)["systemic_risk"]["score"]
        self.assertNotEqual(sys_high, sys_low,
                            "systemic risk must depend on vulnerability severity")
        self.assertGreater(sys_high, sys_low)


class TestAdditiveReport(unittest.TestCase):
    def _report(self, osv: dict):
        base = _normalize(osv)
        graph = parse_uv_lock(FIX_LOCK)
        return base, build_topology_report(base, graph, osv)

    def test_new_fields_present(self):
        base, rep = self._report(_load_osv())
        for key in ("phei", "systemic_risk", "topology"):
            self.assertIn(key, rep)
        self.assertEqual(rep["topology"]["status"], "known")
        self.assertEqual(rep["topology"]["node_count"], 4)
        self.assertEqual(rep["topology"]["edge_count"], 4)
        self.assertEqual(len(rep["topology"]["edges"]), 4)
        self.assertEqual(rep["topology"]["edges"][0]["source"], ["gamma", "3.0.0"])

    def test_findings_and_base_preserved(self):
        base, rep = self._report(_load_osv())
        self.assertEqual(rep["findings_count"], base["findings_count"])
        self.assertEqual(len(rep["findings"]), len(base["findings"]))
        # The base report must not be mutated.
        self.assertNotIn("phei", base)
        self.assertNotIn("topology", base)

    def test_risk_field_populated_with_systemic(self):
        base, rep = self._report(_load_osv())
        self.assertEqual(rep["risk"]["status"], "available")
        self.assertAlmostEqual(rep["risk"]["score"], rep["systemic_risk"]["score"])
        # The legacy field keeps its shape ({status, score}) plus an additive message.
        self.assertIn("status", rep["risk"])
        self.assertIn("score", rep["risk"])

    def test_unavailable_report_risk_unavailable(self):
        # A requirements-based (edgeless) report keeps risk unavailable.
        fd, req = tempfile.mkstemp(suffix=".txt")
        osv = _load_osv()
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write("alpha==1.0.0\n")
            g = parse_requirements(req)
        finally:
            os.unlink(req)
        base = _normalize(osv)
        rep = build_topology_report(base, g, osv)
        self.assertEqual(rep["topology"]["status"], "unavailable")
        self.assertEqual(rep["risk"], {"status": "unavailable", "score": None,
                                       "message": rep["risk"]["message"]})
        self.assertIsNone(rep["phei"]["score"])
        self.assertIsNone(rep["systemic_risk"]["score"])


if __name__ == "__main__":
    unittest.main()
