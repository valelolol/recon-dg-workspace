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
import json
import os
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from unittest import mock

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
        # stderr so the cause is visible, not just a bare "scan failed".
        self.assertIn("scan failed", str(ctx.exception))
        self.assertIn("No package sources found", str(ctx.exception))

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
        with mock.patch("src.web.workshop.subprocess.run") as run:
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
        with mock.patch("src.web.workshop.subprocess.run") as run:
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
        with mock.patch("src.web.workshop.subprocess.run") as run:
            run.return_value = mock.Mock(returncode=0, stderr="")
            self.w.apply("alpha", "1.1.0", "APPROVED alpha==1.1.0")
        expected = crlf_manifest.replace("alpha==1.0.0", "alpha==1.1.0")
        with open(self.w.manifest, "rb") as f:
            self.assertEqual(f.read(), expected.encode("utf-8"))
        with open(self.w.manifest + ".orig", "rb") as f:
            self.assertEqual(f.read(), crlf_manifest.encode("utf-8"))

    def test_apply_rejects_uv_lock_failure(self):
        with mock.patch("src.web.workshop.subprocess.run") as run:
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
        with mock.patch("src.web.workshop.subprocess.run") as run:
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
        with mock.patch("src.web.workshop.subprocess.run") as run:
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
        with mock.patch("src.web.workshop.subprocess.run") as run:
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
            with mock.patch("src.web.workshop.subprocess.run") as run:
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
        with mock.patch("src.web.workshop.subprocess.run") as run:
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


if __name__ == "__main__":
    unittest.main()
