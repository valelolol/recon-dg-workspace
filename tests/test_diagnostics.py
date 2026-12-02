"""Regression tests for ``src/diagnostics.py`` — the single launch point for
external tools (OSV-Scanner, uv).

Covers the root cause of the Windows desktop scan failure (HTTP 500 on
``/scan``): a bare ``subprocess.run(text=True)`` decodes with the platform
locale codec (cp1252 on many Windows installs), while OSV-Scanner emits
UTF-8 — the scan crashes with ``UnicodeDecodeError`` (or silently corrupts
the output) before the dashboard ever sees it. The shared wrapper
(``run_tool_subprocess``) forces UTF-8 decoding and, on Windows, hides the
child's console via ``CREATE_NO_WINDOW`` so the windowed (no-console)
executable never flashes a CMD window.

Also covers the diagnostic log (``log_subprocess_failure``) that records the
redacted command, exception traceback, exit code, and captured stdout/stderr
to ``%LOCALAPPDATA%/recon-dg/recon-dg.log`` on Windows (``log_path``).
"""

import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from src.diagnostics import log_path, log_subprocess_failure, redact_command, run_tool_subprocess


class TestRunToolSubprocess(unittest.TestCase):
    """The wrapper must always force UTF-8 capture and hide the console on Windows."""

    def test_forces_utf8_and_forwards_caller_kwargs(self):
        with mock.patch("subprocess.run") as mock_run:
            mock_run.return_value = subprocess.CompletedProcess([], 0, "", "")
            run_tool_subprocess(["osv-scanner", "source", "--format", "json"],
                                capture_output=True, timeout=180)
        _, kwargs = mock_run.call_args
        self.assertTrue(kwargs.get("text"))
        self.assertEqual(kwargs.get("encoding"), "utf-8")
        self.assertTrue(kwargs.get("capture_output"))
        self.assertEqual(kwargs.get("timeout"), 180)

    def test_windows_hides_child_console(self):
        # Under the windowed executable the child must not create a console
        # (CREATE_NO_WINDOW) — otherwise every scan flashes a CMD window.
        with mock.patch("subprocess.run") as mock_run, \
                mock.patch("src.diagnostics.platform.system",
                           return_value="Windows"), \
                mock.patch.object(subprocess, "CREATE_NO_WINDOW",
                                  0x08000000, create=True):
            mock_run.return_value = subprocess.CompletedProcess([], 0, "", "")
            run_tool_subprocess(["osv-scanner", "source"])
        _, kwargs = mock_run.call_args
        self.assertEqual(kwargs.get("creationflags"), 0x08000000)

    def test_non_windows_does_not_set_creationflags(self):
        # creationflags is Windows-only; passing it on Linux would raise.
        with mock.patch("subprocess.run") as mock_run, \
                mock.patch("src.diagnostics.platform.system",
                           return_value="Linux"):
            mock_run.return_value = subprocess.CompletedProcess([], 0, "", "")
            run_tool_subprocess(["osv-scanner", "source"])
        _, kwargs = mock_run.call_args
        self.assertNotIn("creationflags", kwargs)

    def test_decodes_utf8_output_that_locale_codecs_reject(self):
        # U+0801 encodes as 0xE2 0xA0 0x81 in UTF-8; 0x81 is undefined in
        # cp1252, so a bare ``text=True`` subprocess under a cp1252 locale
        # raises UnicodeDecodeError — the Windows root cause. The child writes
        # raw bytes so its own locale is irrelevant; the wrapper must decode
        # the parent side as UTF-8.
        code = ("import sys; "
                "sys.stdout.buffer.write('\\u0801'.encode('utf-8'))")
        proc = run_tool_subprocess([sys.executable, "-c", code],
                                   capture_output=True)
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout, "\u0801")


class TestRedactCommand(unittest.TestCase):
    """Secret-like values must never reach the log file. The flag names are
    kept (they are not secrets); only the values are redacted."""

    def test_space_separated_secret_flag(self):
        self.assertEqual(
            redact_command(["osv-scanner", "--api-key", "sk-abc123", "src"]),
            ["osv-scanner", "--api-key", "<redacted>", "src"])

    def test_equals_form_secret_flag(self):
        self.assertEqual(
            redact_command(["uv", "--token=secret-1234", "lock"]),
            ["uv", "--token=<redacted>", "lock"])

    def test_regular_args_untouched(self):
        self.assertEqual(
            redact_command(["osv-scanner", "source", "src", "--format", "json"]),
            ["osv-scanner", "source", "src", "--format", "json"])

    def test_secret_flag_with_no_value(self):
        self.assertEqual(
            redact_command(["tool", "--api-key"]),
            ["tool", "--api-key"])

    def test_non_flag_args_containing_secret_words_untouched(self):
        # "token.json" as a plain argument is a filename, not a credential.
        self.assertEqual(
            redact_command(["osv-scanner", "--format", "token.json"]),
            ["osv-scanner", "--format", "token.json"])


class TestLogSubprocessFailure(unittest.TestCase):
    """Failure records must be complete, redacted, bounded, and non-fatal."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.tmp.cleanup()

    def _record(self, **kwargs):
        log_file = os.path.join(self.tmp.name, "recon-dg.log")
        with mock.patch("src.diagnostics.log_path", return_value=log_file):
            log_subprocess_failure("osv-scanner",
                                   ["osv-scanner", "--api-key", "sk-123", "src"],
                                   **kwargs)
        with open(log_file, encoding="utf-8") as f:
            return f.read()

    def test_records_command_exit_code_stdout_stderr_traceback(self):
        proc = subprocess.CompletedProcess(
            ["osv-scanner"], 1, "some stdout", "no package sources found")
        record = self._record(proc=proc)
        self.assertIn("subprocess failure: osv-scanner", record)
        self.assertIn("exit code: 1", record)
        self.assertIn("some stdout", record)
        self.assertIn("no package sources found", record)

    def test_records_exception_traceback_when_launch_failed(self):
        try:
            raise RuntimeError("boom")
        except RuntimeError as exc:
            record = self._record(error=exc)
        self.assertIn("exception: RuntimeError: boom", record)
        self.assertIn("Traceback", record)

    def test_redacts_secrets_in_command(self):
        record = self._record(proc=subprocess.CompletedProcess([], 0, "", ""))
        self.assertIn("<redacted>", record)
        self.assertNotIn("sk-123", record)

    def test_truncates_long_output(self):
        proc = subprocess.CompletedProcess(
            ["osv-scanner"], 1, "x" * 20000, "y" * 20000)
        record = self._record(proc=proc)
        self.assertIn("characters truncated", record)
        self.assertLess(len(record), 20000 * 2)

    def test_never_raises_when_log_is_unwritable(self):
        # In the frozen windowed build the log write must never break the
        # scan flow itself.
        with mock.patch("os.makedirs", side_effect=PermissionError("ro")):
            self.assertIsNone(
                log_subprocess_failure("osv-scanner", ["osv-scanner"],
                                       proc=subprocess.CompletedProcess([], 1, "", "err")))


class TestLogPath(unittest.TestCase):
    """The log lives in the user data directory: %LOCALAPPDATA% on Windows,
    XDG_DATA_HOME elsewhere."""

    def test_windows_localappdata(self):
        old = os.environ.get("LOCALAPPDATA")
        os.environ["LOCALAPPDATA"] = "C:/Users/vale/AppData/Local"
        try:
            with mock.patch("src.desktop.config.platform.system",
                            return_value="Windows"):
                self.assertEqual(
                    log_path(),
                    os.path.join("C:/Users/vale/AppData/Local",
                                 "recon-dg", "recon-dg.log"))
        finally:
            if old is None:
                os.environ.pop("LOCALAPPDATA", None)
            else:
                os.environ["LOCALAPPDATA"] = old

    def test_xdg_data_home_elsewhere(self):
        old = os.environ.get("XDG_DATA_HOME")
        os.environ["XDG_DATA_HOME"] = "/home/vale/.local/share"
        try:
            with mock.patch("src.desktop.config.platform.system",
                            return_value="Linux"):
                self.assertEqual(
                    log_path(),
                    os.path.join("/home/vale/.local/share",
                                 "recon-dg", "recon-dg.log"))
        finally:
            if old is None:
                os.environ.pop("XDG_DATA_HOME", None)
            else:
                os.environ["XDG_DATA_HOME"] = old


if __name__ == "__main__":
    unittest.main()
