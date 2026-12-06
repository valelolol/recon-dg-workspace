"""Tests for the workshop (working-copy) dashboard flow.

Covers the interactive demo path implemented in ``src/web/workshop.py``
(upload -> scan -> agent -> remediation -> verify) and the dashboard page
itself:

* upload validation (missing / malformed base64, path traversal, manifest)
* scan (state errors, scanner failure, non-JSON scanner output, progress labels)
* agent invocation (state error before scan; deterministic agent report)
* remediation approval gating (missing / mismatched / wrong-version approval,
  case-insensitivity, successful apply with mocked ``uv lock``, backups)
* verify (state error before baseline; re-scan + baseline comparison)
* dashboard page (wired endpoints, core controls, severity colors,
  progress polling)
"""

import base64
import io
import json
import os
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
import zipfile
from unittest import mock

import src.web.server
from src.web.workshop import Workshop, WorkshopError, WorkshopStateError

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURE_LOCKFILE = os.path.join(REPO_ROOT, "tests", "fixtures", "uv.lock")
DASHBOARD_PATH = os.path.join(REPO_ROOT, "src", "web", "dashboard.html")

with open(FIXTURE_LOCKFILE, encoding="utf-8") as f:
    LOCKFILE_TEXT = f.read()

# The manifest must pin the exact versions the OSV findings reference;
# ``apply_manifest_pin`` requires exactly one match for the old pin.
MANIFEST_TEXT = '''[project]
name = "demo-app"
version = "0.1.0"

[dependency-groups]
dev = [
    "alpha==1.0.0",
    "beta==2.0.0",
]
'''

# Pinned requirements inventory matching the OSV fixtures (alpha 1.0.0 is
# the vulnerable package). ``package==version`` lines are what both
# ``parse_requirements`` and OSV-Scanner's source mode read.
REQUIREMENTS_TEXT = "alpha==1.0.0\nbeta==2.0.0\n"
# A second requirements file (dev pins only) used to exercise selection:
# when several requirements*.txt exist, the scan picks one and reports it.
REQUIREMENTS_DEV_TEXT = "requests==2.0.0\n"

# OSV-Scanner shaped payload: alpha 1.0.0 is vulnerable, fixed in 1.1.0.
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

# After the fix: no findings.
OSV_JSON_AFTER_FIX = {
    "results": [
        {
            "source": {"path": "uv.lock", "type": "lockfile"},
            "packages": [],
        }
    ]
}

# Two packages (alpha 1.0.0, beta 2.0.0), each with one advisory and one
# clean fixed version. Used to exercise the batch apply path (multiple
# packages updated together, single lock regeneration).
OSV_JSON_TWO_PACKAGES = {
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
                                {"ecosystem": "PyPI", "ranges": [
                                    {"events": [
                                        {"introduced": "1.0.0"},
                                        {"fixed": "1.1.0"},
                                    ]}
                                ]},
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
                },
                {
                    "package": {"name": "beta", "version": "2.0.0",
                                "ecosystem": "PyPI"},
                    "vulnerabilities": [
                        {
                            "id": "PYSEC-TEST-2",
                            "aliases": ["CVE-1999-0002"],
                            "type": "VULNERABILITY",
                            "severity": {"score": 8.1,
                                          "vector": "AV:N/AC:L/PR:N"},
                            "affected": [
                                {"ecosystem": "PyPI", "ranges": [
                                    {"events": [
                                        {"introduced": "2.0.0"},
                                        {"fixed": "2.1.0"},
                                    ]}
                                ]},
                            ],
                        }
                    ],
                    "groups": [
                        {
                            "ids": ["PYSEC-TEST-2"],
                            "aliases": ["CVE-1999-0002"],
                            "max_severity": "8.1",
                            "fixed_versions": ["2.1.0"],
                        }
                    ],
                },
            ],
        }
    ]
}

# A single package (alpha 1.0.0) with two advisories, each fixed in a different
# version. The package-level target must be the HIGHEST clean fixed version
# (1.2.0), not the first advisory's fixed version (1.1.0).
OSV_JSON_MULTI_ADVISORY = {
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
                                {"ecosystem": "PyPI", "ranges": [
                                    {"events": [{"introduced": "1.0.0"},
                                                {"fixed": "1.1.0"}]}
                                ]},
                            ],
                        },
                        {
                            "id": "PYSEC-TEST-2",
                            "aliases": ["CVE-1999-0002"],
                            "type": "VULNERABILITY",
                            "severity": {"score": 7.5,
                                          "vector": "AV:N/AC:L/PR:N"},
                            "affected": [
                                {"ecosystem": "PyPI", "ranges": [
                                    {"events": [{"introduced": "1.0.0"},
                                                {"fixed": "1.2.0"}]}
                                ]},
                            ],
                        },
                    ],
                    "groups": [
                        {
                            "ids": ["PYSEC-TEST-1", "PYSEC-TEST-2"],
                            "aliases": ["CVE-1999-0001", "CVE-1999-0002"],
                            "max_severity": "9.8",
                            "fixed_versions": ["1.1.0", "1.2.0"],
                        }
                    ],
                }
            ],
        }
    ]
}


def b64(text):
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


class WorkshopUploadTests(unittest.TestCase):
    def setUp(self):
        self.w = Workshop()

    def test_missing_lockfile(self):
        with self.assertRaises(WorkshopStateError):
            self.w.upload(None, None)

    def test_empty_lockfile(self):
        with self.assertRaises(WorkshopStateError):
            self.w.upload("uv.lock", "")

    def test_invalid_base64(self):
        with self.assertRaises(WorkshopStateError):
            self.w.upload("uv.lock", "!!!not-base64!!!")

    def test_invalid_utf8(self):
        bad = base64.b64encode(b"\xff\xfe\x00").decode("ascii")
        with self.assertRaises(WorkshopStateError):
            self.w.upload("uv.lock", bad)

    def test_valid_upload_writes_lockfile_into_workdir(self):
        res = self.w.upload("uv.lock", b64(LOCKFILE_TEXT))
        self.assertTrue(os.path.isfile(res["lockfile"]))
        self.assertEqual(os.path.dirname(res["lockfile"]), self.w.workdir)
        self.assertEqual(self.w.lockfile_name, "uv.lock")
        self.assertIsNone(self.w.manifest)

    def test_path_traversal_rejected(self):
        res = self.w.upload("../evil.lock", b64(LOCKFILE_TEXT))
        self.assertEqual(os.path.basename(res["lockfile"]), "evil.lock")
        self.assertEqual(os.path.dirname(res["lockfile"]), self.w.workdir)

    def test_manifest_upload(self):
        res = self.w.upload("uv.lock", b64(LOCKFILE_TEXT),
                            "pyproject.toml", b64(MANIFEST_TEXT))
        self.assertTrue(os.path.isfile(res["manifest"]))
        self.assertEqual(os.path.dirname(res["manifest"]), self.w.workdir)
        self.assertEqual(self.w.manifest_name, "pyproject.toml")

    def test_crlf_upload_is_written_unchanged(self):
        # Windows-originated uploads carry CRLF line endings. The working copy
        # must preserve them byte-for-byte: writing in plain text mode would
        # translate "\n" -> "\r\n" on Windows, doubling the CR ("\r\r\n") and
        # making the file invalid TOML.
        import tomllib
        crlf_lockfile = LOCKFILE_TEXT.replace("\n", "\r\n")
        crlf_manifest = MANIFEST_TEXT.replace("\n", "\r\n")
        res = self.w.upload("uv.lock", b64(crlf_lockfile),
                            "pyproject.toml", b64(crlf_manifest))
        with open(res["lockfile"], "rb") as f:
            raw = f.read()
        self.assertEqual(raw, crlf_lockfile.encode("utf-8"))
        self.assertNotIn(b"\r\r\n", raw)
        # The CRLF file must remain valid TOML.
        tomllib.loads(raw.decode("utf-8"))
        with open(res["manifest"], "rb") as f:
            self.assertEqual(f.read(), crlf_manifest.encode("utf-8"))

    def test_reset_clears_state(self):
        self.w.upload("uv.lock", b64(LOCKFILE_TEXT))
        self.w.reset()
        self.assertIsNone(self.w.lockfile)
        self.assertIsNone(self.w.manifest)
        self.assertEqual(self.w.progress, "")
        self.assertFalse(self.w.snapshot()["has_lockfile"])

    def _zip_bytes(self, nested, with_dir_entry):
        """Build an in-memory ZIP of the lockfile + manifest.

        ``nested`` puts the files under a single top-level directory;
        ``with_dir_entry`` additionally records an explicit directory entry.
        The combination ``nested and not with_dir_entry`` is the layout that
        many ZIP tools produce and that previously broke the scan.
        """
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            if nested:
                if with_dir_entry:
                    zf.writestr("controlled-project/", "")
                zf.writestr("controlled-project/uv.lock", LOCKFILE_TEXT)
                zf.writestr("controlled-project/pyproject.toml", MANIFEST_TEXT)
            else:
                zf.writestr("uv.lock", LOCKFILE_TEXT)
                zf.writestr("pyproject.toml", MANIFEST_TEXT)
        return buf.getvalue()

    def _zip_b64(self, nested, with_dir_entry):
        """Base64-encode an in-memory ZIP (the payload is binary, so the
        string-oriented ``b64`` helper is not applicable here)."""
        return base64.b64encode(
            self._zip_bytes(nested, with_dir_entry)).decode("ascii")

    def test_upload_zip_nested_without_dir_entry_reroots_workdir(self):
        # The regression case: a project nested one level deep in the ZIP,
        # with no explicit directory entry. The old root-detection required a
        # directory entry and fell back to the extraction root, leaving the
        # manifest one level too deep for osv-scanner ("no package sources
        # found") -> 500. The working copy must be re-rooted to the directory
        # that actually holds the dependency files.
        res = self.w.upload_zip(self._zip_b64(nested=True,
                                              with_dir_entry=False),
                                "project.zip")
        self.assertTrue(res["ready"])
        self.assertEqual(res["lockfile_name"], "uv.lock")
        self.assertEqual(res["manifest_name"], "pyproject.toml")
        # The invariant that fixes the scan: the manifest and lockfile are at
        # the top level of the working directory (not one level below it).
        self.assertEqual(os.path.dirname(res["lockfile"]), self.w.workdir)
        self.assertEqual(os.path.dirname(res["manifest"]), self.w.workdir)
        # A scan targets this (correctly re-rooted) working directory.
        with mock.patch("src.pipeline.run_osv_scanner",
                        return_value=OSV_JSON) as mock_scan:
            self.w.scan()
        self.assertEqual(mock_scan.call_args[0][0], self.w.workdir)

    def test_upload_zip_nested_with_dir_entry_reroots_workdir(self):
        # Nested project with an explicit directory entry (the layout that
        # previously worked) must keep working.
        res = self.w.upload_zip(self._zip_b64(nested=True,
                                              with_dir_entry=True),
                                "project.zip")
        self.assertTrue(res["ready"])
        self.assertEqual(os.path.dirname(res["lockfile"]), self.w.workdir)
        self.assertEqual(os.path.dirname(res["manifest"]), self.w.workdir)

    def test_upload_zip_flat_reroots_to_extraction_root(self):
        # A flat ZIP (files at the archive root) uses the extraction root
        # itself as the working directory; the lockfile sits at its top level.
        res = self.w.upload_zip(self._zip_b64(nested=False,
                                              with_dir_entry=False),
                                "project.zip")
        self.assertTrue(res["ready"])
        self.assertEqual(os.path.dirname(res["lockfile"]), self.w.workdir)
        self.assertEqual(os.path.dirname(res["manifest"]), self.w.workdir)

    def test_reset_removes_full_zip_extraction_root(self):
        # A ZIP upload extracts into an extraction root that contains the
        # (re-rooted) working copy. Reset must remove the whole extraction
        # root (so nothing accumulates) and start a fresh working directory.
        self.w.upload_zip(self._zip_b64(nested=True,
                                        with_dir_entry=False),
                          "project.zip")
        extraction_root = self.w._zip_root
        self.assertIsNotNone(extraction_root)
        assert extraction_root is not None  # narrow for the type checker
        self.assertTrue(os.path.isdir(extraction_root))
        self.w.reset()
        self.assertFalse(os.path.exists(extraction_root))
        self.assertIsNotNone(self.w.workdir)
        self.assertNotEqual(self.w.workdir, extraction_root)
        self.assertIsNone(self.w._zip_root)



class WorkshopRequirementsScanTests(unittest.TestCase):
    """ZIP uploads without a lockfile: a pinned requirements*.txt must be
    detected, selected and scanned (GitHub repo ZIPs), with scanning kept
    separate from remediation -- a requirements project has no lockfile to
    regenerate, so no dependency changes are ever applied automatically."""

    def setUp(self):
        self.w = Workshop()

    def _zip_b64(self, files, nested=True):
        """Build an in-memory ZIP whose entries carry ``files`` text.

        ``nested`` wraps everything in one top-level directory, the layout
        GitHub's "Download ZIP" produces for a repository.
        """
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            prefix = "my-project/" if nested else ""
            for name, text in files.items():
                zf.writestr(prefix + name, text)
        return base64.b64encode(buf.getvalue()).decode("ascii")

    # -- upload: detection, selection, reported status --------------------

    def test_zip_requirements_only_selected_as_scan_input(self):
        res = self.w.upload_zip(
            self._zip_b64({"requirements.txt": REQUIREMENTS_TEXT}),
            "project.zip")
        self.assertEqual(res["scan_kind"], "requirements")
        self.assertEqual(res["scan_input"], "requirements.txt")
        self.assertTrue(res["scan_available"])
        self.assertFalse(res["remediation_available"])
        self.assertEqual(res["selected_requirements"], "requirements.txt")
        self.assertEqual(res["found"]["requirements"], ["requirements.txt"])
        # No lockfile / manifest in the archive: nothing is invented.
        self.assertIsNone(res["lockfile"])
        self.assertEqual(res["manifest_name"], "")
        notes = "\n".join(res["notes"])
        self.assertIn("No uv.lock found", notes)
        self.assertIn("Remediation is unavailable", notes)
        # The working copy is re-rooted at the directory holding the file
        # (the ZIP nests the project one level deep).
        assert self.w.requirements is not None
        self.assertEqual(os.path.dirname(self.w.requirements), self.w.workdir)
        with open(self.w.requirements, encoding="utf-8") as f:
            self.assertEqual(f.read(), REQUIREMENTS_TEXT)

    def test_zip_requirements_nested_deeply_reroots_workdir(self):
        res = self.w.upload_zip(
            self._zip_b64({"outer/inner/requirements.txt": REQUIREMENTS_TEXT},
                          nested=False),
            "project.zip")
        self.assertEqual(res["scan_kind"], "requirements")
        assert self.w.requirements is not None
        self.assertEqual(os.path.dirname(self.w.requirements), self.w.workdir)

    def test_multiple_requirements_files_canonical_preferred(self):
        res = self.w.upload_zip(
            self._zip_b64({"requirements.txt": REQUIREMENTS_TEXT,
                           "requirements-dev.txt": REQUIREMENTS_DEV_TEXT}),
            "project.zip")
        self.assertEqual(res["selected_requirements"], "requirements.txt")
        self.assertEqual(res["found"]["requirements"],
                         ["requirements.txt", "requirements-dev.txt"])
        # The selection is reported, including which file was not scanned.
        notes = "\n".join(res["notes"])
        self.assertIn("Multiple requirements files found", notes)
        self.assertIn("Not scanned: requirements-dev.txt", notes)

    def test_shallower_requirements_file_preferred_over_deeper(self):
        # Depth wins over the canonical name: the shallowest requirements
        # file is the scan input (it is the project's own pin list).
        res = self.w.upload_zip(
            self._zip_b64({"requirements-dev.txt": REQUIREMENTS_DEV_TEXT,
                           "src/requirements.txt": REQUIREMENTS_TEXT},
                          nested=False),
            "project.zip")
        self.assertEqual(res["selected_requirements"], "requirements-dev.txt")
        notes = "\n".join(res["notes"])
        self.assertIn("Not scanned: src/requirements.txt", notes)

    def test_lockfile_takes_precedence_over_requirements(self):
        # The existing uv.lock flow is unchanged: with a lockfile present,
        # the scan input stays the lockfile even when requirements files
        # exist, and the requirements state is not marked as the scan input.
        res = self.w.upload_zip(
            self._zip_b64({"uv.lock": LOCKFILE_TEXT,
                           "requirements.txt": REQUIREMENTS_TEXT}),
            "project.zip")
        self.assertEqual(res["scan_kind"], "lockfile")
        self.assertEqual(res["scan_input"], "uv.lock")
        self.assertTrue(res["scan_available"])
        self.assertIsNone(self.w.requirements)
        self.assertEqual(self.w.requirements_name, "")
        # The requirements files are still listed as found.
        self.assertEqual(res["found"]["requirements"], ["requirements.txt"])
        notes = "\n".join(res["notes"])
        self.assertIn("not used", notes)

    def test_zip_source_only_reports_no_dependency_declaration(self):
        res = self.w.upload_zip(
            self._zip_b64({"src/app.py": "import os\n",
                           "README.md": "demo project"}),
            "project.zip")
        self.assertIsNone(res["scan_input"])
        self.assertIsNone(res["scan_kind"])
        self.assertFalse(res["scan_available"])
        self.assertFalse(res["remediation_available"])
        self.assertIn("dependency declarations", res["missing"])
        notes = "\n".join(res["notes"])
        self.assertIn("cannot infer dependencies", notes)
        # Scanning a source-only upload fails with a clear state error.
        with self.assertRaises(WorkshopStateError):
            self.w.scan()

    def test_zip_pyproject_only_marks_resolvable_scan(self):
        res = self.w.upload_zip(
            self._zip_b64({"pyproject.toml": MANIFEST_TEXT}),
            "project.zip")
        self.assertEqual(res["scan_kind"], "pyproject")
        self.assertTrue(res["scan_available"])
        self.assertTrue(res["remediation_available"])
        self.assertIn("pyproject.toml", res["scan_input"])
        notes = "\n".join(res["notes"])
        self.assertIn("uv lock", notes)

    # -- scan: requirements flow builds an inventory-only report ----------

    def test_scan_requirements_flow_reports_findings_without_phei(self):
        self.w.upload_zip(
            self._zip_b64({"requirements.txt": REQUIREMENTS_TEXT}),
            "project.zip")
        with mock.patch("src.pipeline.run_osv_scanner",
                        return_value=OSV_JSON) as mock_scan:
            report = self.w.scan()
        # The scan targets the working directory in source mode, exactly as
        # the lockfile flow does: the scanner analyzes the real upload.
        self.assertEqual(mock_scan.call_args[0][0], self.w.workdir)
        self.assertTrue(mock_scan.call_args[1].get("source", False))
        # Scanner findings stay authoritative.
        self.assertEqual(self.w.baseline_osv, OSV_JSON)
        self.assertEqual(self.w.progress, "scan complete")
        assert self.w.scan_result is not None
        self.assertEqual(len(self.w.scan_result.findings), 1)
        self.assertEqual(self.w.scan_result.findings[0].fixed_versions,
                         ("1.1.0",))
        # Inventory-only graph: both packages are nodes, but no topology is
        # known, so no score is fabricated.
        self.assertEqual(report["topology"]["node_count"], 2)
        self.assertEqual(report["topology_status"], "unavailable")
        self.assertEqual(report["phei"]["status"], "unavailable")
        self.assertIsNone(report["phei"]["score"])
        self.assertEqual(report["risk"]["status"], "unavailable")
        self.assertEqual(report["scan_mode"], "requirements")

    def test_scan_pyproject_only_resolves_lock_then_scans(self):
        self.w.upload_zip(
            self._zip_b64({"pyproject.toml": MANIFEST_TEXT}),
            "project.zip")
        workdir = self.w.workdir

        def fake_uv_lock(args, **kwargs):
            # Stand in for `uv lock`: write the fixture lockfile next to the
            # manifest, exactly where _resolve_pyproject_lock expects it.
            with open(os.path.join(kwargs["cwd"], "uv.lock"), "w",
                      encoding="utf-8") as f:
                f.write(LOCKFILE_TEXT)
            return mock.Mock(returncode=0, stdout="", stderr="")

        with mock.patch("src.web.workshop.run_tool_subprocess",
                        side_effect=fake_uv_lock):
            with mock.patch("src.pipeline.run_osv_scanner",
                            return_value=OSV_JSON):
                report = self.w.scan()
        # The manifest was resolved to a lockfile; the scan then runs the
        # existing lockfile flow on it (known topology -> PHEI available).
        self.assertTrue(self.w.pyproject_lock_generated)
        self.assertEqual(self.w.scan_kind, "lockfile")
        self.assertEqual(self.w.lockfile_name, "uv.lock")
        self.assertEqual(self.w.lockfile, os.path.join(workdir, "uv.lock"))
        self.assertEqual(report["phei"]["status"], "available")
        self.assertEqual(report["scan_mode"], "dependency_graph")

    def test_scan_pyproject_resolve_failure_reports_why(self):
        self.w.upload_zip(
            self._zip_b64({"pyproject.toml": MANIFEST_TEXT}),
            "project.zip")

        def fail_uv_lock(args, **kwargs):
            return mock.Mock(returncode=1, stdout="",
                             stderr="could not resolve alpha==1.0.0")

        with mock.patch("src.web.workshop.run_tool_subprocess",
                        side_effect=fail_uv_lock):
            with self.assertRaises(WorkshopError) as ctx:
                self.w.scan()
        # Dependency data is never invented: the scan fails with the
        # resolver's own reason, not a fabricated report.
        self.assertIn("could not resolve", str(ctx.exception))
        self.assertIsNone(self.w.report)

    # -- remediation gating: scanning does not imply fixing ---------------

    def test_apply_blocked_for_requirements_project(self):
        self.w.upload_zip(
            self._zip_b64({"requirements.txt": REQUIREMENTS_TEXT}),
            "project.zip")
        with mock.patch("src.pipeline.run_osv_scanner",
                        return_value=OSV_JSON):
            self.w.scan()
        with self.assertRaises(WorkshopStateError) as ctx:
            self.w.apply("alpha", "1.1.0", approval="alpha")
        self.assertIn("remediation is unavailable", str(ctx.exception))
        # Nothing was written: no lockfile may appear in the working copy.
        self.assertIsNone(self.w.lockfile)
        self.assertEqual(os.listdir(self.w.workdir), ["requirements.txt"])

    def test_verify_blocked_for_requirements_project(self):
        self.w.upload_zip(
            self._zip_b64({"requirements.txt": REQUIREMENTS_TEXT}),
            "project.zip")
        with mock.patch("src.pipeline.run_osv_scanner",
                        return_value=OSV_JSON):
            self.w.scan()
        with self.assertRaises(WorkshopStateError) as ctx:
            self.w.verify()
        self.assertIn("verification needs a lockfile", str(ctx.exception))

    # -- session state ------------------------------------------------------

    def test_snapshot_reports_scan_and_remediation_availability(self):
        before = self.w.snapshot()
        self.assertFalse(before["scan_available"])
        self.assertIsNone(before["scan_kind"])
        self.w.upload_zip(
            self._zip_b64({"requirements.txt": REQUIREMENTS_TEXT}),
            "project.zip")
        snap = self.w.snapshot()
        self.assertEqual(snap["scan_kind"], "requirements")
        self.assertTrue(snap["scan_available"])
        self.assertFalse(snap["remediation_available"])
        self.assertEqual(snap["requirements_name"], "requirements.txt")
        self.assertEqual(snap["requirements_files"], ["requirements.txt"])
        self.assertFalse(snap["has_lockfile"])

    def test_advanced_upload_clears_requirements_state(self):
        # The advanced (lockfile upload) path replaces the session's scan
        # input: requirements state from a previous ZIP upload must not
        # leak into the new session.
        self.w.upload_zip(
            self._zip_b64({"requirements.txt": REQUIREMENTS_TEXT}),
            "project.zip")
        self.w.upload("uv.lock", b64(LOCKFILE_TEXT))
        self.assertIsNone(self.w.requirements)
        self.assertEqual(self.w.requirements_name, "")
        self.assertEqual(self.w.requirements_files, [])
        self.assertEqual(self.w.scan_kind, "lockfile")
        snap = self.w.snapshot()
        self.assertIsNone(snap["requirements_name"])
        self.assertTrue(snap["scan_available"])

    def test_reset_clears_requirements_state(self):
        self.w.upload_zip(
            self._zip_b64({"requirements.txt": REQUIREMENTS_TEXT}),
            "project.zip")
        self.w.reset()
        self.assertIsNone(self.w.requirements)
        self.assertEqual(self.w.requirements_name, "")
        self.assertEqual(self.w.requirements_files, [])
        self.assertIsNone(self.w.scan_kind)
        self.assertFalse(self.w.pyproject_lock_generated)
        snap = self.w.snapshot()
        self.assertFalse(snap["scan_available"])
        self.assertFalse(snap["remediation_available"])


class WorkshopScanTests(unittest.TestCase):
    def setUp(self):
        self.w = Workshop()
        self.w.upload("uv.lock", b64(LOCKFILE_TEXT))

    def test_scan_before_upload(self):
        w = Workshop()
        with self.assertRaises(WorkshopStateError):
            w.scan()

    def test_scan_success_sets_report_and_progress(self):
        with mock.patch("src.pipeline.run_osv_scanner",
                        return_value=OSV_JSON):
            self.w.scan()
        self.assertIsNotNone(self.w.report)
        self.assertIsNotNone(self.w.scan_result)
        self.assertEqual(self.w.baseline_osv, OSV_JSON)
        self.assertEqual(self.w.progress, "scan complete")
        self.assertEqual(len(self.w.scan_result.findings), 1)
        self.assertEqual(self.w.scan_result.findings[0].fixed_versions,
                         ("1.1.0",))

    def test_scan_error_wraps_scanner_failure(self):
        with mock.patch("src.pipeline.run_osv_scanner",
                        side_effect=RuntimeError("osv-scanner crashed")):
            with self.assertRaises(WorkshopError):
                self.w.scan()

    def test_scan_non_dict_scanner_output(self):
        with mock.patch("src.pipeline.run_osv_scanner", return_value="garbage"):
            with self.assertRaises(WorkshopError):
                self.w.scan()

    def test_upload_lockfile_and_manifest_into_same_scan_directory(self):
        # The lockfile and the optional manifest must be staged in the same
        # working directory so the scan sees them together.
        res = self.w.upload("uv.lock", b64(LOCKFILE_TEXT),
                            "pyproject.toml", b64(MANIFEST_TEXT))
        self.assertEqual(os.path.dirname(res["lockfile"]), self.w.workdir)
        self.assertEqual(os.path.dirname(res["manifest"]), self.w.workdir)
        self.assertIn(os.path.basename(res["lockfile"]),
                      os.listdir(self.w.workdir))
        self.assertIn(os.path.basename(res["manifest"]),
                      os.listdir(self.w.workdir))

    def test_scan_invokes_scanner_on_directory_not_lockfile(self):
        self.w.upload("uv.lock", b64(LOCKFILE_TEXT),
                      "pyproject.toml", b64(MANIFEST_TEXT))
        with mock.patch("src.pipeline.run_osv_scanner",
                        return_value=OSV_JSON) as mock_scan:
            self.w.scan()
        self.assertTrue(mock_scan.called)
        args, kwargs = mock_scan.call_args
        target = args[0] if args else kwargs.get("target")
        # The scan targets the working directory in source mode, not the bare
        # lockfile path (a bare path is rejected by some osv-scanner builds).
        self.assertEqual(target, self.w.workdir)
        self.assertNotEqual(target, self.w.lockfile)
        self.assertTrue(kwargs.get("source", False))

    def test_scan_scanner_failure_is_reported_clearly(self):
        err = ("osv-scanner failed (exit 128):\n"
               "No package sources found, --help for usage information.")
        with mock.patch("src.pipeline.run_osv_scanner",
                        side_effect=RuntimeError(err)):
            with self.assertRaises(WorkshopError) as ctx:
                self.w.scan()
        # The message surfaced to the dashboard must carry the scanner's own
        # stderr so the cause is visible, not a bare, generic error. The
        # dashboard renders "scan failed: <message>", so the server-side
        # message is the root cause alone.
        self.assertIn("osv-scanner failed", str(ctx.exception))
        self.assertIn("No package sources found", str(ctx.exception))
        # The dashboard prefixes with "scan failed: "; the server-side
        # message must not repeat that prefix.
        self.assertFalse(str(ctx.exception).startswith("scan failed"))

    def test_upload_scan_workflow_stays_isolated_from_repository(self):
        res = self.w.upload("uv.lock", b64(LOCKFILE_TEXT),
                            "pyproject.toml", b64(MANIFEST_TEXT))
        workdir = self.w.workdir
        workdir_real = os.path.realpath(workdir)
        temp_root = os.path.realpath(tempfile.gettempdir())
        repo_real = os.path.realpath(REPO_ROOT)
        # The working copy is staged in the system temp dir, never under the
        # repository.
        self.assertTrue(workdir_real == temp_root
                        or workdir_real.startswith(temp_root + os.sep))
        self.assertFalse(workdir_real.startswith(repo_real + os.sep))
        # Both files live in the working directory and carry the uploaded
        # bytes verbatim (the originals are never modified in place).
        self.assertEqual(res["lockfile"], os.path.join(workdir, "uv.lock"))
        self.assertEqual(res["manifest"],
                         os.path.join(workdir, "pyproject.toml"))
        with open(res["lockfile"], encoding="utf-8") as f:
            self.assertEqual(f.read(), LOCKFILE_TEXT)
        with open(res["manifest"], encoding="utf-8") as f:
            self.assertEqual(f.read(), MANIFEST_TEXT)


class WorkshopAgentTests(unittest.TestCase):
    def setUp(self):
        self.w = Workshop()
        self.w.upload("uv.lock", b64(LOCKFILE_TEXT))
        with mock.patch("src.pipeline.run_osv_scanner",
                        return_value=OSV_JSON):
            self.w.scan()

    def test_analyze_before_scan(self):
        w = Workshop()
        w.upload("uv.lock", b64(LOCKFILE_TEXT))
        with self.assertRaises(WorkshopStateError):
            w.analyze()

    def test_analyze_returns_agent_report(self):
        report = self.w.analyze()
        self.assertEqual(report["findings_count"], 1)
        self.assertEqual(report["high_severity_count"], 1)
        self.assertEqual(report["severity_threshold"], 7.0)
        self.assertEqual(report["used_llm"], False)
        self.assertGreater(report["turns_used"], 0)
        self.assertLessEqual(report["turns_used"], report["max_turns"])
        self.assertIn("narrative", report)
        self.assertIn("evidence", report)
        self.assertEqual(len(report["findings"]), 1)
        self.assertIn("explanation", report["findings"][0])
        self.assertEqual(self.w.agent_report, report)


class WorkshopRemediationTests(unittest.TestCase):
    def setUp(self):
        self.w = Workshop()
        self.w.upload("uv.lock", b64(LOCKFILE_TEXT),
                      "pyproject.toml", b64(MANIFEST_TEXT))
        with mock.patch("src.pipeline.run_osv_scanner",
                        return_value=OSV_JSON):
            self.w.scan()

    def test_apply_requires_manifest(self):
        w = Workshop()
        w.upload("uv.lock", b64(LOCKFILE_TEXT))
        with mock.patch("src.pipeline.run_osv_scanner",
                        return_value=OSV_JSON):
            w.scan()
        with self.assertRaises(WorkshopStateError):
            w.apply("alpha", "1.1.0", "APPROVED alpha==1.1.0")

    def test_apply_requires_all_args(self):
        for package, target, approval in [
            (None, "1.1.0", "APPROVED alpha==1.1.0"),
            ("alpha", None, "APPROVED alpha==1.1.0"),
            ("alpha", "1.1.0", None),
        ]:
            with self.assertRaises(WorkshopStateError):
                self.w.apply(package, target, approval)

    def test_apply_rejects_missing_approval(self):
        with self.assertRaises(WorkshopStateError):
            self.w.apply("alpha", "1.1.0", "")

    def test_apply_rejects_mismatched_approval(self):
        with self.assertRaises(WorkshopStateError):
            self.w.apply("alpha", "1.1.0", "APPROVED alpha==1.2.0")

    def test_apply_rejects_wrong_target_version(self):
        with self.assertRaises(WorkshopStateError):
            self.w.apply("alpha", "1.2.0", "APPROVED alpha==1.2.0")

    def test_apply_rejects_package_without_remediation(self):
        # beta has no finding -> no scanner-provided fixed version.
        with self.assertRaises(WorkshopStateError):
            self.w.apply("beta", "2.1.0", "APPROVED beta==2.1.0")

    def test_apply_success_updates_manifest_and_backs_up(self):
        with mock.patch("src.web.workshop.run_tool_subprocess") as run:
            run.return_value = mock.Mock(returncode=0, stderr="")
            res = self.w.apply("alpha", "1.1.0", "APPROVED alpha==1.1.0")
        self.assertEqual(res["status"], "applied")
        self.assertEqual(res["installed_version"], "1.0.0")
        self.assertEqual(res["target_version"], "1.1.0")
        self.assertTrue(res["lockfile_regenerated"])
        self.assertIn("APPROVED alpha==1.1.0", res["approval"])
        manifest_text = open(self.w.manifest, encoding="utf-8").read()
        self.assertIn("alpha==1.1.0", manifest_text)
        self.assertNotIn("alpha==1.0.0", manifest_text)
        # Backups created so the change is recoverable.
        self.assertTrue(os.path.exists(self.w.manifest + ".orig"))
        self.assertTrue(os.path.exists(self.w.lockfile + ".orig"))

    def test_apply_approval_package_is_case_insensitive(self):
        with mock.patch("src.web.workshop.run_tool_subprocess") as run:
            run.return_value = mock.Mock(returncode=0, stderr="")
            self.w.apply("alpha", "1.1.0", "APPROVED Alpha==1.1.0")

    def test_apply_preserves_crlf_line_endings(self):
        # A CRLF manifest must come out of apply() with CRLF line endings
        # intact (no "\r\r\n" doubling, no silent normalization to LF), and
        # the .orig backup must be an exact copy of the uploaded file.
        crlf_manifest = MANIFEST_TEXT.replace("\n", "\r\n")
        self.w.upload("uv.lock", b64(LOCKFILE_TEXT),
                      "pyproject.toml", b64(crlf_manifest))
        self.assertIsNotNone(self.w.manifest)
        with mock.patch("src.web.workshop.run_tool_subprocess") as run:
            run.return_value = mock.Mock(returncode=0, stderr="")
            self.w.apply("alpha", "1.1.0", "APPROVED alpha==1.1.0")
        expected = crlf_manifest.replace("alpha==1.0.0", "alpha==1.1.0")
        with open(self.w.manifest, "rb") as f:
            self.assertEqual(f.read(), expected.encode("utf-8"))
        with open(self.w.manifest + ".orig", "rb") as f:
            self.assertEqual(f.read(), crlf_manifest.encode("utf-8"))

    def test_apply_rejects_uv_lock_failure(self):
        with mock.patch("src.web.workshop.run_tool_subprocess") as run:
            run.return_value = mock.Mock(returncode=1, stderr="uv: not found")
            with self.assertRaises(WorkshopError):
                self.w.apply("alpha", "1.1.0", "APPROVED alpha==1.1.0")


class WorkshopVerifyTests(unittest.TestCase):
    def setUp(self):
        self.w = Workshop()
        self.w.upload("uv.lock", b64(LOCKFILE_TEXT),
                      "pyproject.toml", b64(MANIFEST_TEXT))

    def test_verify_before_scan(self):
        with self.assertRaises(WorkshopStateError):
            self.w.verify()

    def test_verify_rescans_and_compares_baseline(self):
        with mock.patch("src.pipeline.run_osv_scanner",
                        return_value=OSV_JSON):
            self.w.scan()
        self.assertIsNotNone(self.w.baseline_osv)
        with mock.patch("src.pipeline.run_osv_scanner",
                        return_value=OSV_JSON_AFTER_FIX):
            self.w.verify()
        self.assertIsNotNone(self.w.report)
        self.assertEqual(self.w.progress, "verification complete")
        self.assertEqual(len(self.w.scan_result.findings), 0)
        # The report must carry a remediation verification section.
        self.assertIn("verification", self.w.report["remediation"])


class WorkshopMultiAdvisoryTests(unittest.TestCase):
    """A package with two advisories, each fixed in a different version.

    The package-level target must be the HIGHEST scanner-provided clean
    fixed version (1.2.0), not the first advisory's fixed version (1.1.0).
    """

    def setUp(self):
        self.w = Workshop()
        self.w.upload("uv.lock", b64(LOCKFILE_TEXT),
                      "pyproject.toml", b64(MANIFEST_TEXT))

    def test_scan_plan_package_target_is_highest_clean_fixed_version(self):
        with mock.patch("src.pipeline.run_osv_scanner",
                        return_value=OSV_JSON_MULTI_ADVISORY):
            self.w.scan()
        self.assertIsNotNone(self.w.report)
        packages = self.w.report["remediation"]["plan"]["packages"]
        self.assertEqual(len(packages), 1)
        pkg = packages[0]
        self.assertEqual(pkg["package_name"], "alpha")
        self.assertEqual(pkg["installed_version"], "1.0.0")
        self.assertEqual(pkg["affected_count"], 2)
        self.assertEqual(pkg["fixed_versions"], ["1.1.0", "1.2.0"])
        self.assertTrue(pkg["has_fixed_version"])
        # The target must address BOTH advisories: the highest clean fixed
        # version, not the first advisory's fixed version.
        self.assertEqual(pkg["target_version"], "1.2.0")
        self.assertIn("1.2.0", pkg["recommended_action"])

    def test_propose_multi_advisory_package_uses_highest_clean_version(self):
        with mock.patch("src.pipeline.run_osv_scanner",
                        return_value=OSV_JSON_MULTI_ADVISORY):
            self.w.scan()
        proposal = self.w.propose(package="alpha")
        self.assertIsNotNone(proposal)
        self.assertEqual(proposal["package_name"], "alpha")
        self.assertEqual(proposal["installed_version"], "1.0.0")
        self.assertEqual(proposal["target_version"], "1.2.0")
        # Both advisories are addressed by this single target.
        self.assertEqual(len(proposal["advisories"]), 2)

    def test_apply_rejects_first_advisory_version_as_target(self):
        # Applying 1.1.0 would only fix the first advisory; the proposal
        # targets 1.2.0, so this must be rejected (no silent partial fix).
        with mock.patch("src.pipeline.run_osv_scanner",
                        return_value=OSV_JSON_MULTI_ADVISORY):
            self.w.scan()
        with self.assertRaises(WorkshopStateError):
            self.w.apply("alpha", "1.1.0", "APPROVED alpha==1.1.0")

    def test_apply_multi_advisory_to_highest_version_updates_manifest(self):
        with mock.patch("src.pipeline.run_osv_scanner",
                        return_value=OSV_JSON_MULTI_ADVISORY):
            self.w.scan()
        with mock.patch("src.web.workshop.run_tool_subprocess") as run:
            run.return_value = mock.Mock(returncode=0, stderr="")
            res = self.w.apply("alpha", "1.2.0", "APPROVED alpha==1.2.0")
        self.assertEqual(res["status"], "applied")
        self.assertEqual(res["target_version"], "1.2.0")
        self.assertTrue(res["lockfile_regenerated"])
        self.assertIsNotNone(self.w.manifest)
        manifest_text = open(self.w.manifest, encoding="utf-8").read()
        self.assertIn("alpha==1.2.0", manifest_text)
        self.assertNotIn("alpha==1.0.0", manifest_text)


class WorkshopBatchApplyTests(unittest.TestCase):
    """Batch apply: multiple packages updated together with a single
    lock regeneration (required for interdependent packages)."""

    def setUp(self):
        self.w = Workshop()
        self.w.upload("uv.lock", b64(LOCKFILE_TEXT),
                      "pyproject.toml", b64(MANIFEST_TEXT))
        with mock.patch("src.pipeline.run_osv_scanner",
                        return_value=OSV_JSON_TWO_PACKAGES):
            self.w.scan()

    def test_batch_apply_updates_both_pins_and_regenerates_lockfile_once(self):
        with mock.patch("src.web.workshop.run_tool_subprocess") as run:
            run.return_value = mock.Mock(returncode=0, stderr="")
            res = self.w.apply(
                ["alpha", "beta"],
                approval="APPROVED alpha==1.1.0\nAPPROVED beta==2.1.0")
        self.assertEqual(res["status"], "applied")
        self.assertEqual(res["package"], ["alpha", "beta"])
        self.assertEqual(res["installed_versions"], ["1.0.0", "2.0.0"])
        self.assertEqual(res["target_versions"], ["1.1.0", "2.1.0"])
        self.assertTrue(res["lockfile_regenerated"])
        # Exactly one lock regeneration for the whole batch.
        self.assertEqual(run.call_count, 1)
        self.assertIsNotNone(self.w.manifest)
        manifest_text = open(self.w.manifest, encoding="utf-8").read()
        self.assertIn("alpha==1.1.0", manifest_text)
        self.assertIn("beta==2.1.0", manifest_text)
        self.assertNotIn("alpha==1.0.0", manifest_text)
        self.assertNotIn("beta==2.0.0", manifest_text)

    def test_batch_apply_requires_approval_for_every_package(self):
        # Missing the beta approval line must be rejected (fail closed).
        with self.assertRaises(WorkshopStateError):
            self.w.apply(["alpha", "beta"],
                         approval="APPROVED alpha==1.1.0")

    def test_batch_apply_rejects_package_without_remediation(self):
        # "nope" has no findings -> no scanner-provided fixed version.
        with self.assertRaises(WorkshopStateError):
            self.w.apply(["alpha", "nope"],
                         approval="APPROVED alpha==1.1.0\nAPPROVED nope==1.0.0")

    def test_batch_apply_rejects_explicit_target_version_mismatch(self):
        with self.assertRaises(WorkshopStateError):
            self.w.apply(["alpha", "beta"], "1.1.0",
                         approval="APPROVED alpha==1.1.0\nAPPROVED beta==2.1.0")

    def test_batch_apply_rejects_missing_approval(self):
        with self.assertRaises(WorkshopStateError):
            self.w.apply(["alpha", "beta"], None, None)


class WorkshopFailedApplyRollbackTests(unittest.TestCase):
    """A failed ``uv lock`` must roll the working copy back to its pre-apply
    state.

    ``apply`` edits the manifest before regenerating the lockfile, so without
    a rollback a failed apply leaves the manifest on the new pin while the
    lockfile still resolves the old one. Every later apply then rejects the
    change ("expected exactly one '<pkg>==<installed>' pin in the manifest;
    found 0") — the reported HTTP 500 chain after a failed individual apply.
    """

    def setUp(self):
        self.w = Workshop()
        self.w.upload("uv.lock", b64(LOCKFILE_TEXT),
                      "pyproject.toml", b64(MANIFEST_TEXT))
        with mock.patch("src.pipeline.run_osv_scanner",
                        return_value=OSV_JSON_TWO_PACKAGES):
            self.w.scan()

    def _files(self):
        assert self.w.manifest is not None and self.w.lockfile is not None
        with open(self.w.manifest, "rb") as f:
            manifest = f.read()
        with open(self.w.lockfile, "rb") as f:
            lockfile = f.read()
        return manifest, lockfile

    def _manifest_text(self):
        assert self.w.manifest is not None
        return self.w._read(self.w.manifest)

    def test_failed_uv_lock_rolls_back_manifest_and_lockfile(self):
        before = self._files()
        with mock.patch("src.web.workshop.run_tool_subprocess") as run:
            run.return_value = mock.Mock(returncode=1, stderr="resolution failed")
            with self.assertRaises(WorkshopError):
                self.w.apply("alpha", "1.1.0", "APPROVED alpha==1.1.0")
        self.assertEqual(self._files(), before)
        manifest_text = self._manifest_text()
        self.assertIn("alpha==1.0.0", manifest_text)
        self.assertNotIn("alpha==1.1.0", manifest_text)

    def test_failed_apply_then_batch_apply_still_works(self):
        # The reported failure chain: an individual apply fails at `uv lock`
        # (interdependent packages cannot be bumped alone), then a batch
        # apply of the same packages must still find the expected pins and
        # succeed instead of failing with "ambiguous change" (HTTP 500).
        with mock.patch("src.web.workshop.run_tool_subprocess") as run:
            run.return_value = mock.Mock(returncode=1, stderr="resolution failed")
            with self.assertRaises(WorkshopError):
                self.w.apply("alpha", "1.1.0", "APPROVED alpha==1.1.0")
            run.return_value = mock.Mock(returncode=0, stderr="")
            res = self.w.apply(
                ["alpha", "beta"],
                approval="APPROVED alpha==1.1.0\nAPPROVED beta==2.1.0")
        self.assertEqual(res["status"], "applied")
        self.assertEqual(res["target_versions"], ["1.1.0", "2.1.0"])
        manifest_text = self._manifest_text()
        self.assertIn("alpha==1.1.0", manifest_text)
        self.assertIn("beta==2.1.0", manifest_text)

    def test_unlaunchable_uv_raises_clear_error_and_rolls_back(self):
        # `uv` missing from PATH (the frozen Windows build on a machine
        # without uv) must surface a plain, actionable error — not an opaque
        # launch failure — and must roll the working copy back like any
        # other failed apply.
        before = self._files()
        with mock.patch("src.web.workshop.run_tool_subprocess",
                        side_effect=FileNotFoundError("uv not found")):
            with self.assertRaises(WorkshopError) as ctx:
                self.w.apply("alpha", "1.1.0", "APPROVED alpha==1.1.0")
        self.assertIn("uv", str(ctx.exception).lower())
        self.assertIn("rolled back", str(ctx.exception))
        self.assertEqual(self._files(), before)


class WorkshopCliStartupTests(unittest.TestCase):
    """CLI startup modes: the workshop session is attached by default
    (the dashboard starts blank until the first scan); ``--read-only`` serves
    the static report only; ``--workshop`` and ``--read-only`` are mutually
    exclusive. ``--model`` stays OFF by default (deterministic)."""

    def _run_main(self, argv):
        # Hermetic against host state: a saved ~/.recon-dg/settings.json
        # (written by the Settings tab) is legitimately restored by main() in
        # production, but these startup-mode tests must not pick it up.
        with mock.patch("src.web.server.Workshop") as workshop_cls, \
             mock.patch("src.web.server._build_server") as build, \
             mock.patch("src.web.server._load_settings", return_value={}):
            build.return_value = mock.Mock(
                serve_forever=mock.Mock(), server_close=mock.Mock())
            rc = src.web.server.main(["--report", "/dev/null"] + argv)
        return rc, workshop_cls, build

    def test_default_attaches_workshop_deterministic(self):
        rc, workshop_cls, build = self._run_main([])
        self.assertEqual(rc, 0)
        self.assertTrue(workshop_cls.called,
                        "the workshop session must be attached by default")
        self.assertEqual(workshop_cls.call_args.kwargs["use_model"], False)
        self.assertIsNotNone(build.call_args.kwargs["workshop"])

    def test_read_only_serves_static_report_only(self):
        rc, workshop_cls, build = self._run_main(["--read-only"])
        self.assertEqual(rc, 0)
        self.assertFalse(workshop_cls.called,
                         "--read-only must not attach a workshop session")
        self.assertIsNone(build.call_args.kwargs["workshop"])

    def test_explicit_workshop_flag(self):
        rc, workshop_cls, build = self._run_main(["--workshop"])
        self.assertEqual(rc, 0)
        self.assertTrue(workshop_cls.called)
        self.assertIsNotNone(build.call_args.kwargs["workshop"])

    def test_workshop_and_read_only_are_mutually_exclusive(self):
        with self.assertRaises(SystemExit) as ctx:
            self._run_main(["--workshop", "--read-only"])
        self.assertEqual(ctx.exception.code, 2)


def _zip_bytes(entries):
    """Build a base64-encoded ZIP from ``(name, text)`` entries (in memory)."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, text in entries:
            zf.writestr(name, text)
    return base64.b64encode(buf.getvalue()).decode("ascii")


class WorkshopSessionHistoryTests(unittest.TestCase):
    """Feature 1: the remediation plan, the applied package/version bumps,
    and the verification result are retained for the session. A re-scan
    never rebuilds the plan from the after-scan report; reset or uploading
    a different project starts a fresh session."""

    def setUp(self):
        self.w = Workshop()
        self.w.upload("uv.lock", b64(LOCKFILE_TEXT),
                      "pyproject.toml", b64(MANIFEST_TEXT))
        with mock.patch("src.pipeline.run_osv_scanner",
                        return_value=OSV_JSON):
            self.w.scan()
        self.history = self.w.remediation_history

    def _apply_alpha(self):
        with mock.patch("src.web.workshop.run_tool_subprocess") as run:
            run.return_value = mock.Mock(returncode=0, stderr="")
            return self.w.apply("alpha", "1.1.0",
                                "APPROVED alpha==1.1.0")

    def _verify_clean(self):
        with mock.patch("src.pipeline.run_osv_scanner",
                        return_value=OSV_JSON_AFTER_FIX):
            return self.w.verify()

    def test_first_scan_seeds_history_with_the_original_plan(self):
        self.assertIsNotNone(self.history)
        plan = self.history["plan"]
        self.assertIsNotNone(plan)
        packages = plan["packages"]
        self.assertEqual(len(packages), 1)
        self.assertEqual(packages[0]["package_name"], "alpha")
        self.assertEqual(packages[0]["target_version"], "1.1.0")
        self.assertEqual(self.history["baseline_findings_count"],
                         self.w.report.get("findings_count"))
        self.assertEqual(self.history["applied"], [])
        self.assertIsNone(self.history["verification"])
        # The report itself carries the retained history.
        self.assertIs(self.w.report["remediation"]["history"], self.history)

    def test_apply_and_verify_recorded_in_history(self):
        self._apply_alpha()
        applied = self.history["applied"]
        self.assertEqual(len(applied), 1)
        self.assertEqual(applied[0]["package_name"], "alpha")
        self.assertEqual(applied[0]["installed_version"], "1.0.0")
        self.assertEqual(applied[0]["target_version"], "1.1.0")
        self.assertTrue(applied[0]["applied_at"])
        # The original plan survives the apply untouched.
        self.assertEqual(self.history["plan"]["packages"][0]["target_version"],
                         "1.1.0")
        self._verify_clean()
        verification = self.history["verification"]
        self.assertIsNotNone(verification)
        self.assertEqual(verification["status"], "verified")
        self.assertEqual(verification["findings_before"],
                         self.history["baseline_findings_count"])
        self.assertEqual(verification["findings_after"], 0)
        # The verified report carries the retained history.
        self.assertIs(self.w.report["remediation"]["history"], self.history)

    def test_rescan_keeps_plan_applied_and_verification(self):
        # The regression this guards: a re-scan used to rebuild the report
        # from the after-scan data and drop the plan / verification. The
        # retained history must survive any later scan().
        self._apply_alpha()
        self._verify_clean()
        plan_before = self.history["plan"]
        applied_before = list(self.history["applied"])
        verification_before = self.history["verification"]
        with mock.patch("src.pipeline.run_osv_scanner",
                        return_value=OSV_JSON_AFTER_FIX):
            report = self.w.scan()
        self.assertIs(self.history, self.w.remediation_history)
        self.assertIs(plan_before, self.history["plan"])
        self.assertEqual(applied_before, self.history["applied"])
        self.assertIs(verification_before, self.history["verification"])
        self.assertIs(report["remediation"]["history"], self.history)

    def test_reset_clears_history(self):
        self._apply_alpha()
        self._verify_clean()
        self.w.reset()
        self.assertIsNone(self.w.remediation_history)

    def test_different_lockfile_upload_clears_history(self):
        self._apply_alpha()
        self._verify_clean()
        other = LOCKFILE_TEXT + "\n# a different project\n"
        self.w.upload("uv.lock", b64(other),
                      "pyproject.toml", b64(MANIFEST_TEXT))
        self.assertIsNone(self.w.remediation_history)

    def test_same_lockfile_reupload_keeps_history(self):
        self._apply_alpha()
        self._verify_clean()
        # Re-uploading the SAME lockfile keeps the session (retained scan),
        # so the remediation history stays.
        self.w.upload("uv.lock", b64(LOCKFILE_TEXT),
                      "pyproject.toml", b64(MANIFEST_TEXT))
        self.assertIsNotNone(self.w.remediation_history)


class WorkshopExportTests(unittest.TestCase):
    """Feature 2: export the updated working copy as a SEPARATE copy.
    The original upload is never modified; RECON-DG temp files, scan
    reports, caches, and virtual environments are excluded; nested GitHub
    ZIP layouts export with the project root at the top level."""

    def setUp(self):
        self.w = Workshop()
        zip_b64 = _zip_bytes([
            ("demo-project/uv.lock", LOCKFILE_TEXT),
            ("demo-project/pyproject.toml", MANIFEST_TEXT),
            ("demo-project/src/app.py", "print('hello')\n"),
            ("demo-project/README.md", "# demo\n"),
        ])
        self.w.upload_zip(zip_b64, zip_name="demo-project.zip")
        with mock.patch("src.pipeline.run_osv_scanner",
                        return_value=OSV_JSON):
            self.w.scan()
        with mock.patch("src.web.workshop.run_tool_subprocess") as run:
            run.return_value = mock.Mock(returncode=0, stderr="")
            self.w.apply("alpha", "1.1.0", "APPROVED alpha==1.1.0")
        with mock.patch("src.pipeline.run_osv_scanner",
                        return_value=OSV_JSON_AFTER_FIX):
            self.w.verify()

    def test_export_contains_updated_manifest_lockfile_and_sources(self):
        data, count = self.w.export_zip_bytes()
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            names = zf.namelist()
            self.assertEqual(count, len(names))
            for name in names:
                self.assertTrue(name.startswith("demo-project/"), name)
            self.assertIn("demo-project/uv.lock", names)
            self.assertIn("demo-project/src/app.py", names)
            self.assertIn("demo-project/README.md", names)
            manifest = zf.read("demo-project/pyproject.toml").decode("utf-8")
            self.assertIn("alpha==1.1.0", manifest)
            self.assertNotIn("alpha==1.0.0", manifest)
            app = zf.read("demo-project/src/app.py").decode("utf-8")
            self.assertEqual(app, "print('hello')\n")

    def test_export_excludes_temp_report_cache_and_venv(self):
        # Apply created .orig backups; add RECON-DG-style artifacts.
        pycache = os.path.join(self.w.workdir, "__pycache__")
        os.makedirs(pycache, exist_ok=True)
        with open(os.path.join(pycache, "mod.cpython-312.pyc"), "wb") as f:
            f.write(b"\x00")
        venv = os.path.join(self.w.workdir, ".venv", "lib")
        os.makedirs(venv, exist_ok=True)
        with open(os.path.join(venv, "x.py"), "w") as f:
            f.write("x\n")
        with open(os.path.join(self.w.workdir, "report.json"), "w") as f:
            f.write("{}")
        data, _ = self.w.export_zip_bytes()
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            names = zf.namelist()
        for name in names:
            base = os.path.basename(name)
            self.assertFalse(base.endswith(".orig"), name)
            self.assertFalse(name.endswith(".pyc"), name)
            self.assertNotIn("__pycache__", name)
            self.assertNotIn(".venv", name)
            self.assertNotEqual(base, "report.json")
        # The user's project files are all still there.
        self.assertIn("demo-project/uv.lock", names)
        self.assertIn("demo-project/src/app.py", names)

    def test_export_does_not_modify_working_copy(self):
        def snapshot():
            out = {}
            for dirpath, dirnames, filenames in os.walk(self.w.workdir):
                for fn in filenames:
                    full = os.path.join(dirpath, fn)
                    with open(full, "rb") as f:
                        out[os.path.relpath(full, self.w.workdir)] = f.read()
            return out
        before = snapshot()
        self.w.export_zip_bytes()
        self.w.export_to_path(os.path.join(tempfile.mkdtemp(), "out.zip"))
        self.assertEqual(before, snapshot())

    def test_export_twice_is_deterministic(self):
        a, _ = self.w.export_zip_bytes()
        b, _ = self.w.export_zip_bytes()
        self.assertEqual(a, b)

    def test_export_to_path_writes_a_separate_copy(self):
        dest = os.path.join(tempfile.mkdtemp(), "copy.zip")
        res = self.w.export_to_path(dest)
        self.assertEqual(res["status"], "exported")
        self.assertEqual(res["path"], os.path.abspath(dest))
        self.assertTrue(os.path.exists(dest))
        with zipfile.ZipFile(dest) as zf:
            self.assertIn("demo-project/uv.lock", zf.namelist())
        # The working copy is untouched by the export.
        with open(self.w.manifest, encoding="utf-8") as f:
            self.assertIn("alpha==1.1.0", f.read())

    def test_export_default_name_uses_project_name(self):
        self.assertEqual(self.w.export_default_name(), "demo-project.zip")

    def test_export_without_session_raises(self):
        # No working copy (fresh Workshop with a non-existent dir): a clear
        # state error, not an empty archive.
        w = Workshop(workdir=os.path.join(
            tempfile.gettempdir(), "recon-dg-no-such-workdir"))
        with self.assertRaises(WorkshopStateError):
            w.export_zip_bytes()
        with self.assertRaises(WorkshopStateError):
            w.export_to_path("")

    def test_nested_github_zip_exports_clean_project_root(self):
        # No zip_name: the single top-level directory names the export.
        w = Workshop()
        zip_b64 = _zip_bytes([
            ("my-repo-1.2.3/uv.lock", LOCKFILE_TEXT),
            ("my-repo-1.2.3/pyproject.toml", MANIFEST_TEXT),
            ("my-repo-1.2.3/docs/readme.md", "# repo\n"),
        ])
        w.upload_zip(zip_b64)
        data, _ = w.export_zip_bytes()
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            names = zf.namelist()
        self.assertTrue(names)
        for name in names:
            self.assertTrue(name.startswith("my-repo-1.2.3/"), name)
        self.assertIn("my-repo-1.2.3/uv.lock", names)
        self.assertIn("my-repo-1.2.3/docs/readme.md", names)


class WorkshopHttpEndToEndTests(unittest.TestCase):
    """Full workflow through the real HTTP server (upload -> scan ->
    propose -> apply -> verify), with the OSV scanner and ``uv lock`` mocked.

    Verifies the session-aware /report.json endpoint: a fresh session returns
    an empty report, and after scanning it returns the freshly built report
    with the package-level remediation plan (not a static report file).
    """

    def setUp(self):
        from src.web.server import _build_server
        self.w = Workshop()
        self.server = _build_server("127.0.0.1", 0,
                                    os.path.join(REPO_ROOT, "report.json"),
                                    use_model=False, workshop=self.w)
        self.thread = threading.Thread(target=self.server.serve_forever,
                                       daemon=True)
        self.thread.start()
        self.base = "http://127.0.0.1:%d" % self.server.server_port

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    def _request(self, method, path, body=None):
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(
            self.base + path, data=data, method=method)
        if data is not None:
            req.add_header("Content-Type", "application/json")
        with urllib.request.urlopen(req) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))

    def test_report_json_empty_before_scan(self):
        status, body = self._request("GET", "/report.json")
        self.assertEqual(status, 200)
        self.assertEqual(body, {})
        self.assertNotIn("remediation", body)

    def test_settings_save_activates_model_for_chat(self):
        # Regression (Windows demo): the saved, checked model setting still
        # reached /chat as deterministic mode. POST /settings must flip the
        # exact flag Workshop.chat passes to chat_answer (self.use_model),
        # and GET /model — which drives the Settings checkbox — must agree
        # with the server's actual active state after save.
        with mock.patch("src.web.server._save_settings") as save, \
             mock.patch.dict(os.environ):
            status, body = self._request("POST", "/settings", {
                "base_url": "http://127.0.0.1:9/v1",
                "model": "qwen4-35b",
                "api_key": "",
                "use_model": True,
            })
            self.assertEqual(status, 200)
            self.assertTrue(body["use_model"])
            self.assertTrue(body["model_active"])
            # The flag chat actually reads is on.
            self.assertTrue(self.w.use_model)
            # The checkbox state (GET /model) matches the server state.
            status, model_body = self._request("GET", "/model")
            self.assertEqual(status, 200)
            self.assertTrue(model_body["use_model"])
            self.assertTrue(model_body["model_active"])
            # Unchecking and saving flips it back: newest explicit intent
            # wins, so a deliberately disabled model stays disabled.
            status, body = self._request("POST", "/settings", {
                "base_url": "http://127.0.0.1:9/v1",
                "model": "qwen4-35b",
                "api_key": "",
                "use_model": False,
            })
            self.assertEqual(status, 200)
            self.assertFalse(body["model_active"])
            self.assertFalse(self.w.use_model)
            save.assert_called()

    def test_full_workflow_scan_propose_apply_verify(self):
        # Upload lockfile + manifest.
        status, body = self._request("POST", "/upload", {
            "lockfile_name": "uv.lock",
            "lockfile_b64": b64(LOCKFILE_TEXT),
            "manifest_name": "pyproject.toml",
            "manifest_b64": b64(MANIFEST_TEXT),
        })
        self.assertEqual(status, 200)
        self.assertTrue(body["lockfile"])
        self.assertTrue(body["manifest"])

        # Scan (first scanner call returns the multi-advisory findings).
        with mock.patch("src.pipeline.run_osv_scanner",
                        side_effect=[OSV_JSON_MULTI_ADVISORY,
                                     OSV_JSON_AFTER_FIX]):
            status, body = self._request("POST", "/scan")
            self.assertEqual(status, 200)
            self.assertIsNotNone(body.get("remediation"))

        # The live session report is served, with the package-level plan.
        status, body = self._request("GET", "/report.json")
        self.assertEqual(status, 200)
        packages = body["remediation"]["plan"]["packages"]
        self.assertEqual(len(packages), 1)
        self.assertEqual(packages[0]["target_version"], "1.2.0")
        self.assertEqual(packages[0]["affected_count"], 2)

        # Propose the bounded remediation for the package.
        status, body = self._request("POST", "/propose",
                                     {"package": "alpha"})
        self.assertEqual(status, 200)
        self.assertEqual(body["proposal"]["target_version"], "1.2.0")

        # Apply with a mismatched approval must be rejected (400).
        try:
            self._request("POST", "/apply", {
                "package": "alpha",
                "target_version": "1.2.0",
                "approval": "APPROVED alpha==1.1.0",
            })
            self.fail("expected 400 for mismatched approval")
        except urllib.error.HTTPError as e:
            self.assertEqual(e.code, 400)

        # Apply with the correct approval.
        with mock.patch("src.web.workshop.run_tool_subprocess") as run:
            run.return_value = mock.Mock(returncode=0, stderr="")
            status, body = self._request("POST", "/apply", {
                "package": "alpha",
                "target_version": "1.2.0",
                "approval": "APPROVED alpha==1.2.0",
            })
        self.assertEqual(status, 200)
        self.assertEqual(body["status"], "applied")
        self.assertTrue(body["lockfile_regenerated"])
        self.assertIsNotNone(self.w.manifest)
        manifest_text = open(self.w.manifest, encoding="utf-8").read()
        self.assertIn("alpha==1.2.0", manifest_text)

        # Verify: the second scanner call returns a clean scan; both
        # baseline advisories are resolved (never asserted otherwise).
        status, body = self._request("POST", "/verify")
        self.assertEqual(status, 200)
        verification = body["remediation"]["verification"]
        self.assertEqual(verification["status"], "verified")
        self.assertEqual(verification["summary"]["resolved_count"], 2)
        self.assertEqual(verification["summary"]["unchanged_count"], 0)
        self.assertEqual(verification["summary"]["regression_count"], 0)

    def test_batch_apply_then_verify_resolves_all_advisories(self):
        # The dashboard's primary path for interdependent packages: a batch
        # apply (single lock regeneration) followed by a re-scan that reconciles
        # the baseline. This mirrors the "Approve and apply selected" + "Verify"
        # buttons and guards the full apply -> verify path end to end.
        status, body = self._request("POST", "/upload", {
            "lockfile_name": "uv.lock",
            "lockfile_b64": b64(LOCKFILE_TEXT),
            "manifest_name": "pyproject.toml",
            "manifest_b64": b64(MANIFEST_TEXT),
        })
        self.assertEqual(status, 200)

        # Scan (first scanner call: two packages, one advisory each).
        with mock.patch("src.pipeline.run_osv_scanner",
                        side_effect=[OSV_JSON_TWO_PACKAGES,
                                     OSV_JSON_AFTER_FIX]):
            status, body = self._request("POST", "/scan")
            self.assertEqual(status, 200)

            # Batch-apply both packages with an explicit approval.
            with mock.patch("src.web.workshop.run_tool_subprocess") as run:
                run.return_value = mock.Mock(returncode=0, stderr="")
                status, body = self._request("POST", "/apply", {
                    "packages": ["alpha", "beta"],
                    "approve": True,
                })
            self.assertEqual(status, 200)
            self.assertEqual(body["status"], "applied")
            self.assertEqual(body["package"], ["alpha", "beta"])
            self.assertEqual(body["target_versions"], ["1.1.0", "2.1.0"])
            self.assertTrue(body["lockfile_regenerated"])
            # Exactly one lock regeneration for the whole batch.
            self.assertEqual(run.call_count, 1)

            # Verify: the second scanner call returns a clean scan, so both
            # baseline advisories are resolved (never asserted otherwise).
            status, body = self._request("POST", "/verify")
            self.assertEqual(status, 200)
            verification = body["remediation"]["verification"]
            self.assertEqual(verification["status"], "verified")
            self.assertEqual(verification["summary"]["resolved_count"], 2)
            self.assertEqual(verification["summary"]["unchanged_count"], 0)
            self.assertEqual(verification["summary"]["regression_count"], 0)

    def test_failed_apply_does_not_break_subsequent_apply(self):
        # Reported regression: an individual apply whose `uv lock` fails
        # returned HTTP 500 and left the working copy inconsistent (manifest
        # on the new pin, lockfile stale), so every later apply rejected the
        # change ("ambiguous change") — also HTTP 500. With the rollback the
        # failed apply returns 500 once, and the next apply succeeds.
        self._request("POST", "/upload", {
            "lockfile_name": "uv.lock",
            "lockfile_b64": b64(LOCKFILE_TEXT),
            "manifest_name": "pyproject.toml",
            "manifest_b64": b64(MANIFEST_TEXT),
        })
        with mock.patch("src.pipeline.run_osv_scanner",
                        return_value=OSV_JSON_TWO_PACKAGES):
            self._request("POST", "/scan")
        # Individual apply fails at `uv lock` -> 500, working copy rolled back.
        with mock.patch("src.web.workshop.run_tool_subprocess") as run:
            run.return_value = mock.Mock(returncode=1, stderr="resolution failed")
            try:
                self._request("POST", "/apply", {
                    "package": "alpha",
                    "target_version": "1.1.0",
                    "approval": "APPROVED alpha==1.1.0",
                })
                self.fail("expected 500 for a failed uv lock")
            except urllib.error.HTTPError as e:
                self.assertEqual(e.code, 500)
        # The next apply (batch, lock regeneration succeeding) must work.
        with mock.patch("src.web.workshop.run_tool_subprocess") as run:
            run.return_value = mock.Mock(returncode=0, stderr="")
            status, body = self._request("POST", "/apply", {
                "packages": ["alpha", "beta"],
                "approve": True,
            })
        self.assertEqual(status, 200)
        self.assertEqual(body["status"], "applied")
        assert self.w.manifest is not None
        manifest_text = open(self.w.manifest, encoding="utf-8").read()
        self.assertIn("alpha==1.1.0", manifest_text)
        self.assertIn("beta==2.1.0", manifest_text)

    def test_original_repository_files_untouched_after_workflow(self):
        # The originals in the repository (test fixtures) must be byte-for-byte
        # unchanged after the full upload/scan/apply/verify workflow runs on
        # the server-side working copy.
        import hashlib
        def digest(path):
            with open(path, "rb") as f:
                return hashlib.sha256(f.read()).hexdigest()
        lock_before = digest(FIXTURE_LOCKFILE)
        manifest_before = digest(os.path.join(REPO_ROOT, "tests", "fixtures",
                                              "pyproject.toml")) if os.path.exists(
            os.path.join(REPO_ROOT, "tests", "fixtures", "pyproject.toml")) else None
        with mock.patch("src.pipeline.run_osv_scanner",
                        side_effect=[OSV_JSON_MULTI_ADVISORY,
                                     OSV_JSON_AFTER_FIX]):
            self._request("POST", "/upload", {
                "lockfile_name": "uv.lock",
                "lockfile_b64": b64(LOCKFILE_TEXT),
                "manifest_name": "pyproject.toml",
                "manifest_b64": b64(MANIFEST_TEXT),
            })
            self._request("POST", "/scan")
            with mock.patch("src.web.workshop.run_tool_subprocess") as run:
                run.return_value = mock.Mock(returncode=0, stderr="")
                self._request("POST", "/apply", {
                    "package": "alpha",
                    "target_version": "1.2.0",
                    "approval": "APPROVED alpha==1.2.0",
                })
                self._request("POST", "/verify")
        self.assertEqual(digest(FIXTURE_LOCKFILE), lock_before)
        if manifest_before is not None:
            self.assertEqual(digest(os.path.join(REPO_ROOT, "tests", "fixtures",
                                                 "pyproject.toml")),
                             manifest_before)

    def test_upload_preserves_crlf_through_http(self):
        # A Windows-originated CRLF manifest must survive the HTTP upload
        # round-trip byte-for-byte (no CRLF doubling, no LF normalization).
        crlf_manifest = MANIFEST_TEXT.replace("\n", "\r\n")
        self._request("POST", "/upload", {
            "lockfile_name": "uv.lock",
            "lockfile_b64": b64(LOCKFILE_TEXT),
            "manifest_name": "pyproject.toml",
            "manifest_b64": b64(crlf_manifest),
        })
        self.assertIsNotNone(self.w.manifest)
        with open(self.w.manifest, "rb") as f:
            self.assertEqual(f.read(), crlf_manifest.encode("utf-8"))

    def test_batch_apply_through_http(self):
        with mock.patch("src.pipeline.run_osv_scanner",
                        return_value=OSV_JSON_TWO_PACKAGES):
            self._request("POST", "/upload", {
                "lockfile_name": "uv.lock",
                "lockfile_b64": b64(LOCKFILE_TEXT),
                "manifest_name": "pyproject.toml",
                "manifest_b64": b64(MANIFEST_TEXT),
            })
            self._request("POST", "/scan")
        # Mismatched approval (missing the beta line) must be rejected (400).
        try:
            self._request("POST", "/apply", {
                "packages": ["alpha", "beta"],
                "approval": "APPROVED alpha==1.1.0",
            })
            self.fail("expected 400 for partial approval")
        except urllib.error.HTTPError as e:
            self.assertEqual(e.code, 400)
        # Correct approvals for both packages.
        with mock.patch("src.web.workshop.run_tool_subprocess") as run:
            run.return_value = mock.Mock(returncode=0, stderr="")
            status, body = self._request("POST", "/apply", {
                "packages": ["alpha", "beta"],
                "approval": "APPROVED alpha==1.1.0\nAPPROVED beta==2.1.0",
            })
        self.assertEqual(status, 200)
        self.assertEqual(body["status"], "applied")
        self.assertEqual(body["package"], ["alpha", "beta"])
        self.assertTrue(body["lockfile_regenerated"])
        self.assertIsNotNone(self.w.manifest)
        manifest_text = open(self.w.manifest, encoding="utf-8").read()
        self.assertIn("alpha==1.1.0", manifest_text)
        self.assertIn("beta==2.1.0", manifest_text)

    def test_snapshot_tracks_session_state(self):
        # Fresh session: nothing uploaded, nothing scanned.
        status, body = self._request("POST", "/snapshot")
        self.assertEqual(status, 200)
        self.assertFalse(body["has_lockfile"])
        self.assertFalse(body["has_manifest"])
        self.assertFalse(body["has_scan"])
        self.assertFalse(body["has_agent"])
        # After upload.
        self._request("POST", "/upload", {
            "lockfile_name": "uv.lock",
            "lockfile_b64": b64(LOCKFILE_TEXT),
            "manifest_name": "pyproject.toml",
            "manifest_b64": b64(MANIFEST_TEXT),
        })
        status, body = self._request("POST", "/snapshot")
        self.assertTrue(body["has_lockfile"])
        self.assertTrue(body["has_manifest"])
        self.assertFalse(body["has_scan"])
        # After scan.
        with mock.patch("src.pipeline.run_osv_scanner", return_value=OSV_JSON):
            self._request("POST", "/scan")
        status, body = self._request("POST", "/snapshot")
        self.assertTrue(body["has_scan"])
        self.assertFalse(body["has_agent"])
        # After analyze.
        self._request("POST", "/analyze")
        status, body = self._request("POST", "/snapshot")
        self.assertTrue(body["has_agent"])

    def test_analyze_through_http(self):
        self._request("POST", "/upload", {
            "lockfile_name": "uv.lock",
            "lockfile_b64": b64(LOCKFILE_TEXT),
        })
        with mock.patch("src.pipeline.run_osv_scanner", return_value=OSV_JSON):
            self._request("POST", "/scan")
        # The agent runs on the live scan (deterministic; no LLM).
        status, body = self._request("POST", "/analyze")
        self.assertEqual(status, 200)
        self.assertIn("narrative", body)
        self.assertEqual(body["used_llm"], False)
        self.assertGreater(body["turns_used"], 0)
        self.assertLessEqual(body["turns_used"], body["max_turns"])

    def test_reset_returns_to_blank(self):
        self._request("POST", "/upload", {
            "lockfile_name": "uv.lock",
            "lockfile_b64": b64(LOCKFILE_TEXT),
            "manifest_name": "pyproject.toml",
            "manifest_b64": b64(MANIFEST_TEXT),
        })
        with mock.patch("src.pipeline.run_osv_scanner", return_value=OSV_JSON):
            self._request("POST", "/scan")
        status, body = self._request("GET", "/report.json")
        self.assertEqual(status, 200)
        self.assertIn("findings", body)
        # Reset: back to blank — the session report is empty again.
        status, body = self._request("POST", "/reset")
        self.assertEqual(status, 200)
        status, body = self._request("GET", "/report.json")
        self.assertEqual(status, 200)
        self.assertEqual(body, {})
        status, body = self._request("POST", "/snapshot")
        self.assertFalse(body["has_lockfile"])
        self.assertFalse(body["has_manifest"])
        self.assertFalse(body["has_scan"])
        self.assertFalse(body["has_agent"])
        # Scanning after reset fails with a clear state error (400), not 500.
        try:
            self._request("POST", "/scan")
            self.fail("expected 400 for scan after reset")
        except urllib.error.HTTPError as e:
            self.assertEqual(e.code, 400)

    def test_export_zip_through_http_returns_a_separate_copy(self):
        # The /export endpoint returns the updated working copy as a
        # base64 ZIP (downloadable; the user chooses the save location).
        # The original upload / working copy is never modified.
        self._request("POST", "/upload", {
            "lockfile_name": "uv.lock",
            "lockfile_b64": b64(LOCKFILE_TEXT),
            "manifest_name": "pyproject.toml",
            "manifest_b64": b64(MANIFEST_TEXT),
        })
        with mock.patch("src.pipeline.run_osv_scanner",
                        return_value=OSV_JSON):
            self._request("POST", "/scan")
        with mock.patch("src.web.workshop.run_tool_subprocess") as run:
            run.return_value = mock.Mock(returncode=0, stderr="")
            self._request("POST", "/apply", {
                "package": "alpha",
                "target_version": "1.1.0",
                "approval": "APPROVED alpha==1.1.0",
            })
        status, body = self._request("POST", "/export")
        self.assertEqual(status, 200)
        self.assertEqual(body["filename"], "project.zip")
        data = base64.b64decode(body["zip_b64"])
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            names = zf.namelist()
            self.assertEqual(body["files"], len(names))
            self.assertEqual(body["size_bytes"], len(data))
            for name in names:
                self.assertTrue(name.startswith("project/"), name)
            self.assertIn("project/uv.lock", names)
            self.assertIn("project/pyproject.toml", names)
            # The exported manifest carries the remediated pin.
            manifest = zf.read("project/pyproject.toml").decode("utf-8")
        self.assertIn("alpha==1.1.0", manifest)
        self.assertNotIn("alpha==1.0.0", manifest)
        # The working copy itself was not modified by the export.
        with open(self.w.manifest, encoding="utf-8") as f:
            self.assertIn("alpha==1.1.0", f.read())

    def test_export_dest_path_writes_a_separate_file(self):
        # The desktop shell's native Save-As mode: dest_path writes the
        # archive straight to that location.
        self._request("POST", "/upload", {
            "lockfile_name": "uv.lock",
            "lockfile_b64": b64(LOCKFILE_TEXT),
        })
        dest = os.path.join(tempfile.mkdtemp(), "saved-copy.zip")
        status, body = self._request("POST", "/export", {"dest_path": dest})
        self.assertEqual(status, 200)
        self.assertEqual(body["status"], "exported")
        self.assertEqual(body["path"], os.path.abspath(dest))
        self.assertTrue(os.path.exists(dest))
        with zipfile.ZipFile(dest) as zf:
            self.assertIn("project/uv.lock", zf.namelist())

    def test_export_without_session_returns_an_error(self):
        # No upload yet: a clear 4xx, not a 500.
        try:
            self._request("POST", "/export")
            self.fail("expected an error for export without a session")
        except urllib.error.HTTPError as e:
            self.assertGreaterEqual(e.code, 400)
            self.assertLess(e.code, 500)


class WorkshopModelConfigTests(unittest.TestCase):
    """The /model endpoint exposes the model-endpoint configuration. The endpoint
    URL and model name are returned so the dashboard can show the configured
    endpoint, but the API key is never echoed to the client. ``model_active`` is
    true when the local model is enabled and an endpoint URL is configured; the
    API key is OPTIONAL (unauthenticated local endpoints such as a llama.cpp
    server are the common case)."""

    def _serve_with_env(self, use_model, env):
        from src.web.server import _build_server
        # Hermetic: the process environment may carry OPENAI_* values (host
        # shell exports, or main() restoring ~/.recon-dg/settings.json in an
        # earlier test of the same pytest process).  This test controls the
        # endpoint configuration explicitly through ``env``, so neutralize
        # anything not passed in.
        clean = {"OPENAI_BASE_URL": "", "OPENAI_MODEL": "", "OPENAI_API_KEY": ""}
        clean.update(env)
        with mock.patch.dict(os.environ, clean, clear=False):
            server = _build_server("127.0.0.1", 0,
                                   os.path.join(REPO_ROOT, "report.json"),
                                   use_model=use_model, workshop=Workshop())
        loop = threading.Thread(target=server.serve_forever, daemon=True)
        loop.start()
        return server, loop

    def _get_json(self, server, path):
        with urllib.request.urlopen(
                "http://127.0.0.1:%d%s" % (server.server_port, path),
                timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))

    def _stop(self, server, loop):
        server.shutdown()
        loop.join(timeout=5)
        server.server_close()

    def test_model_endpoint_reports_booleans_only(self):
        server, loop = self._serve_with_env(False, {})
        try:
            status, body = self._get_json(server, "/model")
            self.assertEqual(status, 200)
            self.assertFalse(body["use_model"])
            self.assertFalse(body["base_url_set"])
            self.assertFalse(body["api_key_set"])
            self.assertFalse(body["model_active"])
        finally:
            self._stop(server, loop)

    def test_workshop_mode_does_not_refresh_static_report_explanations(self):
        # Workshop-mode regression: there /report.json serves the live
        # session, never the static report, so the static report's background
        # model pass must never start — it would spend the endpoint's
        # inference capacity (single-slot llama-swap) on bytes that are never
        # served, competing with the user's own scan and chat requests.
        from src.web import server as srv
        started = []
        orig = srv._start_report_explanation_refresh
        srv._start_report_explanation_refresh = lambda *a, **kw: started.append((a, kw))
        try:
            server, loop = self._serve_with_env(
                True, {"OPENAI_BASE_URL": "http://127.0.0.1:9999",
                       "OPENAI_MODEL": "test-model"})
            try:
                status, body = self._get_json(server, "/model")
                self.assertEqual(status, 200)
                self.assertTrue(body["model_active"])
                self.assertEqual(body["report_explanations"], "not_needed")
                self.assertEqual(started, [])
            finally:
                self._stop(server, loop)
        finally:
            srv._start_report_explanation_refresh = orig

    def test_model_active_requires_flag_and_endpoint_key_is_optional(self):
        secret = "top-secret"
        endpoint = "http://127.0.0.1:9999"
        # Flag ON but no endpoint -> not active.
        server, loop = self._serve_with_env(True, {})
        try:
            status, body = self._get_json(server, "/model")
            self.assertTrue(body["use_model"])
            self.assertFalse(body["base_url_set"])
            self.assertFalse(body["api_key_set"])
            self.assertFalse(body["model_active"])
            self.assertEqual(body["base_url"], "")
        finally:
            self._stop(server, loop)
        # Endpoint but flag OFF -> not active.
        server, loop = self._serve_with_env(
            False, {"OPENAI_BASE_URL": endpoint, "OPENAI_API_KEY": secret})
        try:
            status, body = self._get_json(server, "/model")
            self.assertFalse(body["model_active"])
            self.assertTrue(body["base_url_set"])
            self.assertTrue(body["api_key_set"])
        finally:
            self._stop(server, loop)
        # Flag ON + endpoint + key -> active. The endpoint URL is returned so
        # the UI can show "Model endpoint: ...", but the API key is never echoed.
        server, loop = self._serve_with_env(
            True, {"OPENAI_BASE_URL": endpoint, "OPENAI_API_KEY": secret})
        try:
            status, body = self._get_json(server, "/model")
            self.assertTrue(body["model_active"])
            self.assertTrue(body["base_url_set"])
            self.assertTrue(body["api_key_set"])
            self.assertEqual(body["base_url"], endpoint)
            text = json.dumps(body)
            self.assertNotIn(secret, text)
        finally:
            self._stop(server, loop)
        # Regression (Settings showed "Model active: no" with an endpoint set):
        # flag ON + endpoint WITHOUT a key -> still active. Unauthenticated
        # local endpoints (llama.cpp server, llama-swap) need no API key.
        server, loop = self._serve_with_env(
            True, {"OPENAI_BASE_URL": endpoint, "OPENAI_API_KEY": ""})
        try:
            status, body = self._get_json(server, "/model")
            self.assertTrue(body["model_active"])
            self.assertTrue(body["base_url_set"])
            self.assertFalse(body["api_key_set"])
            self.assertEqual(body["base_url"], endpoint)
        finally:
            self._stop(server, loop)

    def test_post_models_fetches_endpoint_model_list(self):
        """POST /models fetches the endpoint's /v1/models list and returns the ids.

        The base URL is pointed at a loopback /v1/models stand-in so the real
        urllib path runs; the API key is sent in the Authorization header and
        never echoed back in the response.
        """
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

        recorded = []

        class _Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                recorded.append({"path": self.path, "headers": dict(self.headers)})
                body = json.dumps({"object": "list",
                                    "data": [{"id": "model-a"}, {"id": "model-b"}]}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, fmt: str, *args: object) -> None:
                pass

        model_srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        model_loop = threading.Thread(target=model_srv.serve_forever, daemon=True)
        model_loop.start()
        model_port = model_srv.socket.getsockname()[1]
        try:
            server, loop = self._serve_with_env(False, {})
            try:
                req = urllib.request.Request(
                    "http://127.0.0.1:%d/models" % server.server_port,
                    data=json.dumps({
                        "base_url": "http://127.0.0.1:%d" % model_port,
                        "api_key": "sk-test",
                    }).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=5) as resp:
                    status = resp.status
                    body = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(status, 200)
                self.assertTrue(body["connected"])
                self.assertEqual(body["models"], ["model-a", "model-b"])
                # The API key must never be echoed back to the client.
                self.assertNotIn("sk-test", json.dumps(body))
                # The mock endpoint actually received a GET /v1/models with the bearer key.
                self.assertEqual(len(recorded), 1)
                self.assertEqual(recorded[0]["path"], "/v1/models")
                self.assertEqual(recorded[0]["headers"]["Authorization"], "Bearer sk-test")
            finally:
                self._stop(server, loop)
        finally:
            model_srv.shutdown()
            model_srv.server_close()
            model_loop.join(timeout=5)

    def test_post_models_unreachable_endpoint_returns_not_connected(self):
        """POST /models with an unreachable base_url -> 200 + not connected (no 500)."""
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

        class _Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.end_headers()

            def log_message(self, fmt: str, *args: object) -> None:
                pass

        # Start the model endpoint on an ephemeral port, then stop it so the
        # port is free (connection refused) by the time the client fetches it.
        model_srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        model_loop = threading.Thread(target=model_srv.serve_forever, daemon=True)
        model_loop.start()
        model_port = model_srv.socket.getsockname()[1]
        model_srv.shutdown()
        model_srv.server_close()
        model_loop.join(timeout=5)

        server, loop = self._serve_with_env(False, {})
        try:
            req = urllib.request.Request(
                "http://127.0.0.1:%d/models" % server.server_port,
                data=json.dumps({"base_url": "http://127.0.0.1:%d" % model_port,
                                 "api_key": "sk-test"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                status = resp.status
                body = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(status, 200)
            self.assertFalse(body["connected"])
            self.assertEqual(body["models"], [])
        finally:
            self._stop(server, loop)


class DashboardHtmlTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(DASHBOARD_PATH, encoding="utf-8") as f:
            cls.html = f.read()

    def test_progress_polling_wired(self):
        self.assertIn("/progress", self.html)

    def test_core_controls_present(self):
        for el_id in ("lockfile-file", "manifest-file", "upload-btn",
                      "scan-btn", "upload-status", "session-status",
                      "findings", "remediation", "agent-panel"):
            self.assertIn('id="%s"' % el_id, self.html,
                          "missing dashboard control: %s" % el_id)

    def test_post_endpoints_wired(self):
        for endpoint in ("/upload", "/scan", "/analyze", "/propose", "/apply",
                         "/verify", "/snapshot", "/reset"):
            self.assertIn("'%s'" % endpoint, self.html,
                          "missing endpoint: %s" % endpoint)

    def test_analyze_with_agent_button(self):
        self.assertIn("Analyze with agent", self.html)

    def test_severity_colors_present(self):
        for kind in ("high", "medium", "low", "unknown", "clean"):
            self.assertIn("sev-%s" % kind, self.html)

    def test_findings_grouped_by_severity_and_all_rendered(self):
        # Grouped by plain-language severity label, in a fixed order.
        self.assertIn("const order=['critical','high','medium','low','unknown']",
                      self.html)
        self.assertIn("finding-group", self.html)
        # Every finding is rendered — no per-group cap, no "View all".
        self.assertIn("items.forEach(({f, idx})=>{", self.html)
        self.assertIn("group.appendChild(renderFindingCard(f, idx));", self.html)
        self.assertNotIn("View all", self.html)
        self.assertNotIn("VIEW_LIMIT", self.html)

    def test_expand_collapse_toggles_update_their_labels(self):
        self.assertIn("c.classList.toggle('open')", self.html)
        self.assertIn("toggle.textContent=c.classList.contains('open')?"
                      "'hide details':'show details'", self.html)
        self.assertIn("toggle.textContent=c.classList.contains('open')?"
                      "'hide evidence':'show evidence'", self.html)

    def test_blank_state_rendered_without_wiping_session(self):
        # A blank (pre-scan / reset) report renders the empty state while
        # keeping the session controls (no full-app wipe).
        self.assertIn("if(!report || !Object.keys(report).length){", self.html)
        self.assertIn("No scan yet — upload a project ZIP and run a scan to begin.",
                      self.html)
        self.assertIn("No findings yet. Upload a project ZIP, then run a scan "
                      "to populate this section.", self.html)
        # The session controls must survive render() on the blank path.
        self.assertIn("renderSession();", self.html)

    def test_model_config_visible_in_agent_section(self):
        # The Settings tab exposes the model endpoint as: endpoint URL, API key,
        # a model dropdown (populated by /v1/models via "Fetch models"), and a
        # toggle, with save/test actions, and the Agent section shows the
        # configuration state (including a missing endpoint/key) instead of
        # silently doing nothing. The endpoint URL is shown so the user can see
        # what is configured; the API key is never displayed. Old env-var /
        # "--model ON" instructions are gone — settings persist locally and take
        # effect without a relaunch.
        self.assertIn("fetchWithTimeout('/model'", self.html)
        self.assertIn("function modelNoteText()", self.html)
        self.assertIn("Endpoint URL (base URL)", self.html)
        self.assertIn("API key", self.html)
        self.assertIn("Use local model for explanations", self.html)
        self.assertIn("Save settings", self.html)
        self.assertIn("Test connection", self.html)
        self.assertIn("The endpoint is shown; the API key is never displayed",
                      self.html)
        # The model field is now a dropdown populated from the endpoint's
        # /v1/models list, with a "Fetch models" action that calls /models.
        self.assertIn("el('select',", self.html)
        self.assertIn("Fetch models", self.html)
        self.assertIn("'/models'", self.html)
        self.assertIn("modelSelect.value", self.html)
        # The selected model is saved and re-selected (re-inserted if absent).
        self.assertIn("populateModels", self.html)
        self.assertIn("hasOption", self.html)
        self.assertNotIn("Model name", self.html)
        # No env-var or relaunch instructions remain in the UI.
        self.assertNotIn("OPENAI_BASE_URL", self.html)
        self.assertNotIn("OPENAI_API_KEY", self.html)
        self.assertNotIn("--model ON", self.html)

    def test_progress_polling_cannot_overwrite_final_message(self):
        # An in-flight /progress response must not clobber the final status
        # (e.g. the scan error) shown after stopPoll() — the stop flag must be
        # checked both at poll start and before writing to the status element.
        self.assertIn("let stopped=false", self.html)
        self.assertIn("if(stopped) return;", self.html)
        self.assertIn("if(!stopped && j && j.progress)", self.html)

    def test_scan_failure_is_visible_in_status(self):
        # A failed scan keeps its error text visible: the status element gets
        # the 'error' class so it renders in red, not the muted progress text.
        self.assertIn("statusEl.classList.add('error')", self.html)
        self.assertIn(
            "statusEl.textContent='scan failed: '+e.message;", self.html)


class WorkshopModelBackendTests(unittest.TestCase):
    """The saved model configuration drives real completions: with only an
    endpoint URL + model set (no API key — the common local-endpoint case),
    the scan's explanation layer and the agent narrative both issue real
    /v1/chat/completions requests; when the endpoint fails, every layer falls
    back to the clear deterministic output."""

    NARRATIVE = "Grounded model narrative: one high-severity finding."

    def _run_with_endpoint(self, status, body):
        """Run upload -> scan -> analyze against a loopback OpenAI-compatible
        endpoint configured ONLY via environment (no API key). Returns
        ``(agent_report, recorded_requests)``."""
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

        recorded = []

        class _Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length", 0))
                raw = self.rfile.read(length)
                recorded.append({"path": self.path,
                                 "headers": dict(self.headers),
                                 "json": json.loads(raw.decode("utf-8"))})
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: object) -> None:
                pass

        srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        loop = threading.Thread(target=srv.serve_forever, daemon=True)
        loop.start()
        try:
            env = {"OPENAI_BASE_URL":
                   "http://127.0.0.1:%d" % srv.socket.getsockname()[1],
                   "OPENAI_MODEL": "qwen4-35b",
                   "OPENAI_API_KEY": ""}
            with mock.patch.dict(os.environ, env, clear=False):
                w = Workshop(use_model=True)
                w.upload("uv.lock", b64(LOCKFILE_TEXT))
                with mock.patch("src.pipeline.run_osv_scanner",
                                return_value=OSV_JSON):
                    w.scan()
                report = w.analyze()
            return report, recorded
        finally:
            srv.shutdown()
            srv.server_close()
            loop.join(timeout=5)

    def test_configured_endpoint_model_used_without_api_key(self):
        body = json.dumps({"choices": [{"message": {"role": "assistant",
                          "content": self.NARRATIVE}}]}).encode("utf-8")
        report, recorded = self._run_with_endpoint(200, body)
        # Real completion requests were issued to the configured endpoint...
        self.assertGreaterEqual(len(recorded), 1)
        for entry in recorded:
            self.assertEqual(entry["path"], "/v1/chat/completions")
            # ...with the model selected in Settings...
            self.assertEqual(entry["json"]["model"], "qwen4-35b")
            # ...and without an API key (empty bearer, which unauthenticated
            # local endpoints accept).
            self.assertEqual(entry["headers"].get("Authorization"), "Bearer ")
        # The agent narrative came from the model and is labelled as such.
        self.assertEqual(report["narrative_source"], "model")
        self.assertEqual(report["narrative"], self.NARRATIVE)
        self.assertTrue(report["model_active"])

    def test_failing_endpoint_yields_clear_deterministic_fallback(self):
        report, recorded = self._run_with_endpoint(
            500, b'{"error": "model not loaded"}')
        # The endpoint was actually tried (real requests, not a silent skip)...
        self.assertGreaterEqual(len(recorded), 1)
        for entry in recorded:
            self.assertEqual(entry["path"], "/v1/chat/completions")
        # ...and the narrative fell back to the grounded deterministic summary.
        self.assertEqual(report["narrative_source"], "deterministic")
        self.assertIn("RECON-DG investigation summary", report["narrative"])
        # The endpoint is still configured — the failure is runtime, not config.
        self.assertTrue(report["model_active"])


if __name__ == "__main__":
    unittest.main()
