"""RECON-DG desktop application.

The desktop app packages the existing interactive dashboard as a double-click
executable for Windows. It:

* starts and stops the local dashboard backend with the app lifecycle,
* locates (and, if missing, provisions) the pinned external tools (OSV-Scanner
  and uv),
* opens the dashboard in an app window (python-webview) with a browser fallback,
* persists the optional OpenAI-compatible model endpoint settings.

The runtime needs no third-party dependencies beyond the stdlib; python-webview
is only used for the app window and is imported lazily so the server can run
without it (and so the frozen binary can fall back to the default browser if
WebView2 is unavailable).

The entry points are:

* ``python -m src.desktop``  (development / source runs)
* the PyInstaller-frozen executable (Windows double-click launch).
"""

from __future__ import annotations

__all__ = ["main"]
