"""Tests for src.web.osv_normalizer — scan-to-report path."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

import pytest

from src.web.osv_normalizer import normalize, severity_label


# ── fixtures ───────────────────────────────────────────────────────────────────

def _write(tmp: Path, obj: object) -> Path:
    p = tmp / "osv.json"
    p.write_text(json.dumps(obj), encoding="utf-8")
    return p


def _clean_scan() -> dict:
    """Return a minimal OSV-Scanner v2.x JSON for a clean scan."""
    return {"results": [], "experimental_config": {"licenses": {"summary": False}}}


def _two_vulns() -> dict:
    """Return OSV-Scanner JSON with 2 grouped vulnerabilities."""
    return {
        "results": [
            {
                "packages": [
                    {
                        "package": {"name": "numpy", "version": "1.24.0", "ecosystem": "PyPI"},
                        "groups": [
                            {
                                "ids": ["CVE-2024-22195", "GHSA-abc123"],
                                "aliases": ["GHSA-abc123", "CVE-2024-22195"],
                                "max_severity": 7.5,
                                "published": "2024-03-15T00:00:00Z",
                                "vulnerability_spec": "numpy < 1.24.1 allows RCE via crafted array",
                                "fixed_versions": ["1.24.1"],
                            }
                        ],
                    },
                    {
                        "package": {"name": "requests", "version": "2.31.0", "ecosystem": "PyPI"},
                        "groups": [
                            {
                                "ids": ["CVE-2024-35195"],
                                "aliases": ["CVE-2024-35195"],
                                "max_severity": 9.8,
                                "published": "2024-04-01T00:00:00Z",
                                "vulnerability_spec": "requests < 2.32.0 SSRF via redirect",
                                "fixed_versions": ["2.32.0"],
                            }
                        ],
                    },
                ]
            }
        ],
        "experimental_config": {"licenses": {"summary": False}},
    }


def _aliases_same_vuln() -> dict:
    """Two groups referencing the same vulnerability via different IDs (aliases)."""
    return {
        "results": [
            {
                "packages": [
                    {
                        "package": {"name": "flask", "version": "3.0.0", "ecosystem": "PyPI"},
                        "groups": [
                            {
                                "ids": ["CVE-2024-12345"],
                                "aliases": ["GHSA-flask-abc"],
                                "max_severity": 5.0,
                                "fixed_versions": ["3.0.1"],
                            },
                            {
                                "ids": ["GHSA-flask-abc"],
                                "aliases": ["CVE-2024-12345"],
                                "max_severity": 7.0,
                                "fixed_versions": ["3.0.2"],
                            },
                        ],
                    }
                ]
            }
        ],
        "experimental_config": {"licenses": {"summary": False}},
    }


def _malformed_missing_ids() -> dict:
    """Groups without 'ids' — should be skipped."""
    return {
        "results": [
            {
                "packages": [
                    {
                        "package": {"name": "pkg", "version": "1.0", "ecosystem": "PyPI"},
                        "groups": [
                            {"aliases": ["GHSA-xxx"], "max_severity": 6.0},
                        ],
                    }
                ]
            }
        ],
        "experimental_config": {"licenses": {"summary": False}},
    }


def _empty_max_severity() -> dict:
    """OSV-Scanner 2.6.0 shape when an advisory has no CVSS score.

    Groups whose advisories carry only a qualitative rating (e.g.
    ``database_specific.severity: "LOW"`` with no numeric score) come back
    with ``max_severity: ""`` — the empty string, not ``None``. Mirrors the
    real cryptography 3.3.1 bundled-OpenSSL advisories
    (GHSA-5cpq-8wj7-hf2v and friends) that turned a demo scan into a 500.
    """
    return {
        "results": [
            {
                "packages": [
                    {
                        "package": {"name": "cryptography", "version": "3.3.1", "ecosystem": "PyPI"},
                        "groups": [
                            {
                                "ids": ["GHSA-5cpq-8wj7-hf2v"],
                                "aliases": ["GHSA-5cpq-8wj7-hf2v"],
                                "max_severity": "",
                            }
                        ],
                    }
                ]
            }
        ],
        "experimental_config": {"licenses": {"summary": False}},
    }


# ── tests ──────────────────────────────────────────────────────────────────────

class TestCleanScan:
    def test_empty_report_structure(self, tmp_path: Path) -> None:
        report = normalize(str(_write(tmp_path, _clean_scan())))
        assert report["findings"] == []
        assert report["findings_count"] == 0
        assert report["high_severity_count"] == 0
        assert report["total_unique_vulnerabilities"] == 0
        assert report["risk"]["status"] == "unavailable"
        assert report["risk"]["score"] is None
        assert report["summary"].startswith("OSV-Scanner scan")

    def test_no_fabricated_edges(self, tmp_path: Path) -> None:
        report = normalize(str(_write(tmp_path, _clean_scan())))
        # Must not invent PHEI scores or edges when topology unavailable
        assert report["risk"]["status"] == "unavailable"
        assert report["risk"]["score"] is None


class TestFindingsSchema:
    def test_dashboard_fields_present(self, tmp_path: Path) -> None:
        report = normalize(str(_write(tmp_path, _two_vulns())))
        assert len(report["findings"]) == 2
        for f in report["findings"]:
            assert "package_name" in f
            assert "version" in f
            assert "severity_score" in f
            assert "vulnerability_id" in f
            assert "aliases" in f
            assert "ecosystem" in f
            assert "published" in f
            assert "vulnerability_spec" in f
            assert "fixed_versions" in f
            assert "ai_explanations" in f
            assert "risk_level" not in f  # no categorical label

    def test_severity_score_is_numeric(self, tmp_path: Path) -> None:
        report = normalize(str(_write(tmp_path, _two_vulns())))
        for f in report["findings"]:
            if f["severity_score"] is not None:
                assert isinstance(f["severity_score"], float)

    def test_no_categorical_severity_labels(self, tmp_path: Path) -> None:
        report = normalize(str(_write(tmp_path, _two_vulns())))
        for f in report["findings"]:
            assert "risk_level" not in f
            assert "severity" not in f  # old field name gone


class TestGrouping:
    def test_aliases_merged_one_finding(self, tmp_path: Path) -> None:
        """Two groups with overlapping IDs → exactly one finding with merged aliases."""
        report = normalize(str(_write(tmp_path, _aliases_same_vuln())))
        assert len(report["findings"]) == 1
        f = report["findings"][0]
        assert f["vulnerability_id"] == "CVE-2024-12345"
        assert "GHSA-flask-abc" in f["aliases"]
        assert "CVE-2024-12345" in f["aliases"]
        # highest severity wins
        assert f["severity_score"] == 7.0
        assert f["fixed_versions"] == ["3.0.2"]

    def test_empty_ids_skipped(self, tmp_path: Path) -> None:
        report = normalize(str(_write(tmp_path, _malformed_missing_ids())))
        assert len(report["findings"]) == 0


class TestUnparseableMaxSeverity:
    """Regression: osv-scanner 2.6.0 emits max_severity "" for advisories
    with no CVSS score; float("") used to raise ValueError and turn the
    whole scan into an HTTP 500."""

    def test_empty_string_becomes_none(self, tmp_path: Path) -> None:
        report = normalize(str(_write(tmp_path, _empty_max_severity())))
        assert len(report["findings"]) == 1
        f = report["findings"][0]
        # Never fabricate a numeric score for an unparseable severity.
        assert f["severity_score"] is None
        assert f["package_name"] == "cryptography"
        assert f["vulnerability_id"] == "GHSA-5cpq-8wj7-hf2v"

    def test_none_and_whitespace_become_none(self, tmp_path: Path) -> None:
        for raw in (None, "   ", ""):
            obj = _empty_max_severity()
            obj["results"][0]["packages"][0]["groups"][0]["max_severity"] = raw
            report = normalize(str(_write(tmp_path, obj)))
            assert report["findings"][0]["severity_score"] is None, repr(raw)

    def test_numeric_severity_still_converted(self, tmp_path: Path) -> None:
        """The guard must not regress the normal path (string or float)."""
        for raw, expected in (("7.5", 7.5), (9.8, 9.8)):
            obj = _empty_max_severity()
            obj["results"][0]["packages"][0]["groups"][0]["max_severity"] = raw
            report = normalize(str(_write(tmp_path, obj)))
            assert report["findings"][0]["severity_score"] == expected

    def test_report_counts_survive(self, tmp_path: Path) -> None:
        """A finding with no score must not poison report-level counts."""
        report = normalize(str(_write(tmp_path, _empty_max_severity())))
        assert report["findings_count"] == 1
        assert report["total_unique_vulnerabilities"] >= 1
        # No fabricated severity: high-severity count stays 0.
        assert report["high_severity_count"] == 0


class TestSeverityLabel:
    def test_critical(self) -> None:
        assert severity_label(9.0) == "critical"
        assert severity_label(9.9) == "critical"

    def test_high(self) -> None:
        assert severity_label(7.0) == "high"
        assert severity_label(8.9) == "high"

    def test_medium(self) -> None:
        assert severity_label(4.0) == "medium"
        assert severity_label(6.9) == "medium"

    def test_low(self) -> None:
        assert severity_label(0.0) == "low"
        assert severity_label(3.9) == "low"


class TestReportJsonValid:
    def test_returned_dict_has_schema(self, tmp_path: Path) -> None:
        report = normalize(str(_write(tmp_path, _two_vulns())))
        assert "findings" in report
        assert "risk" in report
        assert isinstance(report["risk"], dict)
        assert "vulnerability_id" in report["findings"][0]


def _v260_shape() -> dict:
    """OSV-Scanner 2.6.0 shape for one package.

    Fixed versions live in the package-level ``vulnerabilities`` entries
    (``affected[].ranges[].events[].fixed``), NOT on the group summary. This
    mirrors the real scan output, where ``group["fixed_versions"]`` is absent.
    """
    return {
        "results": [
            {
                "packages": [
                    {
                        "package": {"name": "pyyaml", "version": "5.1", "ecosystem": "PyPI"},
                        "groups": [
                            {
                                "ids": ["PYSEC-2020-176", "GHSA-3pqx-4fqf-j49f"],
                                "aliases": ["CVE-2019-20477", "GHSA-3pqx-4fqf-j49f", "PYSEC-2020-176"],
                                "max_severity": 9.8,
                            }
                        ],
                        "vulnerabilities": [
                            {
                                "id": "PYSEC-2020-176",
                                "aliases": ["CVE-2019-20477", "GHSA-3pqx-4fqf-j49f"],
                                "affected": [
                                    {
                                        "package": {"ecosystem": "PyPI", "name": "pyyaml", "purl": "pkg:pypi/pyyaml"},
                                        "ranges": [
                                            {
                                                "events": [{"introduced": "5.1"}, {"fixed": "5.2b1"}],
                                                "type": "ECOSYSTEM",
                                            },
                                        ],
                                    }
                                ],
                            },
                            {
                                "id": "GHSA-3pqx-4fqf-j49f",
                                "aliases": ["CVE-2019-20477", "PYSEC-2020-176"],
                                "affected": [
                                    {
                                        "package": {"ecosystem": "PyPI", "name": "pyyaml", "purl": "pkg:pypi/pyyaml"},
                                        "ranges": [
                                            {"events": [{"introduced": "5.1"}, {"fixed": "5.2"}], "type": "ECOSYSTEM"},
                                        ],
                                    }
                                ],
                            },
                        ],
                    }
                ]
            }
        ],
        "experimental_config": {"licenses": {"summary": False}},
    }


class TestV260FixedVersions:
    def test_fixed_versions_from_vulnerabilities(self, tmp_path: Path) -> None:
        """2.6.0 shape: fixed versions are resolved from package-level vulnerabilities."""
        report = normalize(str(_write(tmp_path, _v260_shape())))
        assert len(report["findings"]) == 1
        f = report["findings"][0]
        # Union of fixed versions across the group's advisory ids (PYSEC + GHSA alias).
        assert f["fixed_versions"] == ["5.2b1", "5.2"]
        assert f["vulnerability_id"] == "PYSEC-2020-176"

    def test_no_fixed_version_not_invented(self, tmp_path: Path) -> None:
        """A group with no ``fixed`` events anywhere stays empty — never invented."""
        obj = _v260_shape()
        for v in obj["results"][0]["packages"][0]["vulnerabilities"]:
            for r in v["affected"][0]["ranges"]:
                r["events"] = [{"introduced": "5.1"}]
        report = normalize(str(_write(tmp_path, obj)))
        assert report["findings"][0]["fixed_versions"] == []

    def test_group_and_vulnerabilities_are_unioned(self, tmp_path: Path) -> None:
        """Group-level fixed_versions and vulnerabilities-based are unioned (no dupes)."""
        obj = _v260_shape()
        obj["results"][0]["packages"][0]["groups"][0]["fixed_versions"] = ["5.1.1"]
        report = normalize(str(_write(tmp_path, obj)))
        assert report["findings"][0]["fixed_versions"] == ["5.1.1", "5.2b1", "5.2"]

    def test_no_temp_key_leaks_into_report(self, tmp_path: Path) -> None:
        report = normalize(str(_write(tmp_path, _v260_shape())))
        for f in report["findings"]:
            assert "_vuln_fixed_versions" not in f

    def test_versions_taken_verbatim(self, tmp_path: Path) -> None:
        """Fix versions are preserved verbatim (no "latest" coercion, order kept)."""
        obj = _v260_shape()
        # A git-SHA-like fixed version is preserved here (filtering to real
        # versions is the remediation module's responsibility, not the normalizer's).
        for v in obj["results"][0]["packages"][0]["vulnerabilities"]:
            if v["id"] == "GHSA-3pqx-4fqf-j49f":
                v["affected"][0]["ranges"][0]["events"] = [
                    {"introduced": "5.1"},
                    {"fixed": "1dd69c5c5982fae7c87a620d487c2ebf7a6b436b"},
                ]
        report = normalize(str(_write(tmp_path, obj)))
        assert report["findings"][0]["fixed_versions"] == [
            "5.2b1", "1dd69c5c5982fae7c87a620d487c2ebf7a6b436b",
        ]
