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

import json
import os
import sys
import tempfile
import unittest
from unittest import mock

from src.desktop import app


class TestRestoreSavedModelSettings(unittest.TestCase):
    """Regression: settings saved from the dashboard (~/.recon-dg/settings.json)
    were ignored on desktop start-up, so model activation silently reset to
    "off" on every restart and Session Q&A fell back to deterministic mode
    even though the user had saved — and the dashboard had shown — an active
    endpoint."""

    ENV_KEYS = ("OPENAI_BASE_URL", "OPENAI_MODEL", "OPENAI_API_KEY")

    def setUp(self):
        self._saved_env = {k: os.environ.get(k) for k in self.ENV_KEYS}
        for k in self.ENV_KEYS:
            os.environ.pop(k, None)

    def tearDown(self):
        for k, v in self._saved_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def test_saved_settings_override_disabled_default(self):
        with tempfile.TemporaryDirectory() as d:
            settings = os.path.join(d, "settings.json")
            with open(settings, "w", encoding="utf-8") as f:
                json.dump({"base_url": "http://127.0.0.1:9/v1",
                           "model": "qwen4-35b", "api_key": "",
                           "use_model": True}, f)
            with mock.patch("src.web.server._settings_path",
                            return_value=settings):
                use_model = app._restore_saved_model_settings(False)
        self.assertTrue(use_model)
        self.assertEqual(os.environ.get("OPENAI_BASE_URL"),
                         "http://127.0.0.1:9/v1")
        self.assertEqual(os.environ.get("OPENAI_MODEL"), "qwen4-35b")

    def test_no_saved_settings_keeps_default(self):
        with tempfile.TemporaryDirectory() as d:
            missing = os.path.join(d, "settings.json")
            with mock.patch("src.web.server._settings_path",
                            return_value=missing):
                use_model = app._restore_saved_model_settings(True)
        self.assertTrue(use_model)
        self.assertIsNone(os.environ.get("OPENAI_BASE_URL"))

    def test_saved_use_model_false_overrides_enabled_default(self):
        # The newest explicit user intent wins: unchecking the box in the
        # dashboard and saving must also survive a restart.
        with tempfile.TemporaryDirectory() as d:
            settings = os.path.join(d, "settings.json")
            with open(settings, "w", encoding="utf-8") as f:
                json.dump({"base_url": "http://127.0.0.1:9/v1",
                           "model": "m", "api_key": "",
                           "use_model": False}, f)
            with mock.patch("src.web.server._settings_path",
                            return_value=settings):
                use_model = app._restore_saved_model_settings(True)
        self.assertFalse(use_model)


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
        title_count = sum(1 for a in args if a == "RECON-DG") + (1 if kwargs.get("title") == "RECON-DG" else 0)
        self.assertEqual(
            title_count,
            1,
            f"title 'RECON-DG' passed {title_count} times: args={args!r}, kwargs={kwargs!r}",
        )

        # The dashboard URL must be present as the second positional argument.
        self.assertIn(url, args)

        # The window must be resizable (the previous fix pinned it to False,
        # which made the window non-resizable and un-maximizable).
        self.assertEqual(kwargs.get("resizable"), True)
        # And the misspelled ``resizeable`` must not be used.
        self.assertNotIn("resizeable", kwargs)

        # A Window menu with the Maximize / Full Screen / Restore actions must
        # be provided so the user can resize, maximize, and toggle fullscreen.
        self.assertIn("menu", kwargs)
        self.assertIsInstance(kwargs["menu"], list)
        self.assertTrue(kwargs["menu"])

        # start() must be called to enter the blocking window loop.
        fake_webview.start.assert_called_once()

    def test_window_menu_contains_fullscreen_and_maximize(self):
        """The Window menu must expose a fullscreen toggle and a maximize action."""
        # Same convention as the rest of this file: the real pywebview backend
        # needs a GUI, so the module is swapped for a fake. Real (non-MagicMock)
        # classes are required here because the menu items are checked with
        # isinstance(item, MenuAction).
        class FakeMenuAction:
            def __init__(self, title, function=None):
                self.title = title
                self.function = function

        class FakeMenuSeparator:
            def __init__(self):
                self.title = None

        class FakeMenu:
            def __init__(self, title, items):
                self.title = title
                self.items = items

        fake_webview = mock.MagicMock()
        fake_webview.Menu = FakeMenu
        fake_webview.menu.MenuAction = FakeMenuAction
        fake_webview.menu.MenuSeparator = FakeMenuSeparator

        menu = app._build_window_menu(fake_webview)

        # Exactly one top-level menu, titled "Window".
        self.assertEqual(len(menu), 1)
        self.assertEqual(menu[0].title, "Window")

        # The action titles present (separators excluded).
        action_titles = [item.title for item in menu[0].items
                         if isinstance(item, FakeMenuAction)]
        self.assertIn("Maximize", action_titles)
        self.assertIn("Full Screen", action_titles)
        self.assertIn("Restore", action_titles)

        # The fullscreen action must carry a callable that toggles fullscreen.
        full_screen_action = next(
            item for item in menu[0].items
            if isinstance(item, FakeMenuAction) and item.title == "Full Screen"
        )
        self.assertTrue(callable(full_screen_action.function))


if __name__ == "__main__":
    unittest.main()
