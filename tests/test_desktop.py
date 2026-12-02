"""Regression tests for the RECON-DG desktop launcher.

These guard the ``webview.create_window`` call in ``src.desktop.app``. The real
``python-webview`` backend needs a GUI/display, which is unavailable in headless
CI, so the ``webview`` module is swapped in via ``sys.modules`` and the calls are
asserted on the mock. This catches the two classes of bug that previously broke
the Windows launcher:

* the title being passed twice (once positionally and once as ``title=``), which
  raises ``TypeError: create_window() got multiple values for argument 'title'``;
* the misspelled ``resizeable`` keyword (the correct pywebview argument is
  ``resizable``).
"""

import sys
import unittest
from unittest import mock

from src.desktop import app


class TestRunWindow(unittest.TestCase):
    """The app window must be created with a valid pywebview signature."""

    def _run_window_with_fake_webview(self, url: str):
        """Run ``_run_window`` against a mocked webview module and return the mock."""
        fake_webview = mock.MagicMock()
        # start() blocks in the real backend; make it return immediately.
        fake_webview.start.return_value = None
        with mock.patch.dict(sys.modules, {"webview": fake_webview}):
            app._run_window(url)
        return fake_webview

    def test_create_window_title_passed_once_and_resizable_spelled_correctly(self):
        url = "http://127.0.0.1:8000"
        fake_webview = self._run_window_with_fake_webview(url)

        # create_window must be called exactly once.
        fake_webview.create_window.assert_called_once()
        args, kwargs = fake_webview.create_window.call_args

        # The title must appear exactly once across positional + keyword args.
        # A regression that passes it as both the first positional argument and
        # a ``title=`` keyword would produce two occurrences and crash the app.
        title_count = sum(1 for a in args if a == "RECON-DG") + (
            1 if kwargs.get("title") == "RECON-DG" else 0
        )
        self.assertEqual(
            title_count,
            1,
            f"title 'RECON-DG' passed {title_count} times: args={args!r}, kwargs={kwargs!r}",
        )

        # The dashboard URL must be present as the second positional argument.
        self.assertIn(url, args)

        # The correct pywebview keyword is ``resizable`` (with the "i").
        self.assertEqual(kwargs.get("resizable"), False)
        # And the misspelled ``resizeable`` must not be used.
        self.assertNotIn("resizeable", kwargs)

        # start() must be called to enter the blocking window loop.
        fake_webview.start.assert_called_once()


if __name__ == "__main__":
    unittest.main()
