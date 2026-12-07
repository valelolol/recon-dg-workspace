"""Entry point and lifecycle for the RECON-DG desktop application.

The desktop app wraps the existing interactive dashboard (``src.web.server``)
so that on Windows a user can double-click a single executable:

* It starts the local dashboard backend in a background thread and stops it
  cleanly when the app window is closed (the backend lifecycle is tied to the
  app, not to a terminal).
* It locates the two pinned external tools (OSV-Scanner and uv) and, when
  missing, downloads the exact pinned release into the user data directory.
* It opens the dashboard in an app window via ``python-webview`` (a real,
  resizable, titled window tied to the process). Closing the window stops the
  backend and exits the app. If the window cannot be opened, an error is
  reported and the app exits cleanly instead of leaving a dangling server.
* It persists the optional OpenAI-compatible model endpoint settings (no model
  is bundled; a local llama.cpp / llama-swap server is reached when configured).

The dashboard is bound to ``127.0.0.1`` (local only). Scanning requires network
access to the OSV API; the app checks reachability at startup and reports it.

Entry points:

* ``python -m src.desktop``  (development / source runs)
* the PyInstaller-frozen executable (Windows double-click launch).

No console is shown for the frozen GUI build; startup output goes to the log
file, and critical errors are surfaced via a message box.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import sys
import threading
import time
import urllib.request

from src.desktop import config, tools

# The dashboard server and its interactive workshop session. Imported at the top
# (rather than lazily) so the frozen build's static import analysis reliably
# bundles the whole server chain.
from src.web.server import _build_server
from src.web.workshop import Workshop


def _resource_path(name: str) -> str:
    """Path to a bundled resource file.

    Frozen (PyInstaller): resources are extracted into ``sys._MEIPASS/resources``.
    Source runs: the package's own ``resources`` directory.
    """
    if getattr(sys, "frozen", False):
        mepass = getattr(sys, "_MEIPASS", "")
        return os.path.join(mepass, "resources", name)
    return os.path.join(os.path.dirname(__file__), "resources", name)


def _log_path() -> str:
    return config.log_path()


def _print(msg: str) -> None:
    """Print to stdout (visible in source runs / CI) and append to the log file."""
    print(msg, flush=True)
    try:
        os.makedirs(os.path.dirname(_log_path()), exist_ok=True)
        with open(_log_path(), "a", encoding="utf-8") as f:
            f.write(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {msg}\n")
    except Exception:
        pass


def _show_error(title: str, msg: str) -> None:
    """Surface a startup error: log it and (when possible) show a message box."""
    # Always log so the failure is diagnosable even without a GUI popup.
    try:
        os.makedirs(os.path.dirname(_log_path()), exist_ok=True)
        with open(_log_path(), "a", encoding="utf-8") as f:
            f.write(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] ERROR: {title}: {msg}\n")
    except Exception:
        pass
    try:
        import tkinter
        from tkinter import messagebox

        root = tkinter.Tk()
        root.withdraw()
        messagebox.showerror(title, msg)
        root.destroy()
    except Exception:
        # No display / no tkinter: the log file is the fallback.
        pass


def _start_server(host: str, port: int, report_path: str, use_model: bool):
    """Build the dashboard server and start it in a daemon thread.

    Returns ``(server, url)``. The server serves the interactive workshop
    session (upload / scan / agent / remediation / verify / reset) by default.
    """
    workshop = Workshop(use_model=use_model)
    server = _build_server(host, port, report_path, use_model, workshop=workshop)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    url = f"http://{host}:{port}"
    return server, url


def _build_window_menu(webview) -> list:
    """Build the app-window menu: Maximize, Full Screen toggle, Restore.

    The menu actions resolve the active window lazily (at click time) via
    ``webview.active_window()``. The ``Window`` object is only created by
    ``webview.create_window`` after the menu is constructed, so the window must
    not be captured up front.
    """

    def _toggle_fullscreen():
        window = webview.active_window()
        if window is not None:
            window.toggle_fullscreen()

    def _maximize():
        window = webview.active_window()
        if window is not None:
            window.maximize()

    def _restore():
        window = webview.active_window()
        if window is not None:
            window.restore()

    return [
        webview.Menu(
            "Window",
            [
                webview.menu.MenuAction("Maximize", _maximize),
                webview.menu.MenuAction("Full Screen", _toggle_fullscreen),
                webview.menu.MenuAction("Restore", _restore),
                webview.menu.MenuSeparator(),
            ],
        )
    ]


class _DesktopBridge:
    """js_api object exposed to the dashboard page as ``window.pywebview.api``.

    The dashboard's "Export updated project" button calls ``save_project`` so
    the native Save As dialog can choose the destination — the browser/ZIP
    download path is only a fallback for non-desktop (plain browser) runs.
    The original uploaded project is never touched: the archive written here
    is the remediated *working copy*, exported as a separate file.
    """

    def save_project(self, zip_b64: str, filename: str) -> dict:
        """Write the base64 ZIP archive via a native Save As dialog.

        Returns ``{"saved": <path>}`` on success, ``{"cancelled": True}`` when
        the user dismisses the dialog, or ``{"error": <message>}`` when the
        dialog or the write fails.
        """
        try:
            data = base64.b64decode(zip_b64)
        except Exception:
            return {"error": "The export archive could not be decoded."}
        dest = None
        # Preferred path: pywebview's own dialog. The API moved between
        # major versions — v5 exposes a module-level ``create_file_dialog``
        # (``webview.SAVE_DIALOG``); v6 makes it a method on the active
        # ``Window`` (``webview.FileDialog.SAVE``). Support both: the Windows
        # workflow installs pywebview unpinned, so either major may be present.
        try:
            import webview
            filename = filename or "recon-dg-export.zip"
            file_types = ("ZIP archive (*.zip)", "All files (*.*)")
            result = None
            module_fn = getattr(webview, "create_file_dialog", None)
            if callable(module_fn):
                save_type = getattr(webview, "SAVE_DIALOG", 30)
                result = module_fn(save_type, save_filename=filename,
                                   file_types=file_types)
            else:
                window = webview.active_window()
                if window is not None:
                    save_type = getattr(
                        getattr(webview, "FileDialog", None), "SAVE", 30)
                    result = window.create_file_dialog(
                        save_type, save_filename=filename,
                        file_types=file_types)
            if result:
                if isinstance(result, str):
                    dest = result
                elif isinstance(result, (list, tuple)) and result:
                    dest = result[0]
        except Exception:
            dest = None
        # Fallback: a Tk file dialog (the frozen build already ships Tk for the
        # error message boxes).
        if not dest:
            try:
                import tkinter
                from tkinter import filedialog

                root = tkinter.Tk()
                root.withdraw()
                try:
                    dest = filedialog.asksaveasfilename(
                        title="Save updated project",
                        defaultextension=".zip",
                        initialfile=filename or "recon-dg-export.zip",
                        filetypes=[("ZIP archive", "*.zip")],
                    )
                finally:
                    root.destroy()
            except Exception:
                dest = None
        if not dest:
            return {"cancelled": True}
        try:
            with open(dest, "wb") as f:
                f.write(data)
        except Exception as exc:
            return {"error": f"Could not write the archive: {exc}"}
        return {"saved": dest}


def _run_window(url: str) -> bool:
    """Open the dashboard in an app window and block until the user quits.

    Uses a python-webview app window: a real, resizable, titled window tied to
    the process. Closing the window makes ``webview.start()`` return, so the
    caller can stop the backend and the process can exit cleanly. The window
    also exposes a Window menu with Maximize / Full Screen / Restore. The
    ``_DesktopBridge`` js_api gives the page a native Save As dialog for the
    "Export updated project" action.

    Returns ``True`` if the window ran and was closed, or ``False`` if the
    window could not be opened. We deliberately do NOT fall back to the default
    browser: in the frozen Windows build there is no console, so an indefinite
    browser + server would leave a hidden process and its port running after
    the user closes the browser. On failure the error is surfaced and the
    caller shuts down and exits.
    """
    try:
        import webview

        # The title is the first positional argument of webview.create_window;
        # passing it again as a ``title=`` keyword raises
        # "got multiple values for argument 'title'". ``resizable`` (with the
        # "i") is the correct pywebview keyword -- ``resizeable`` is not.
        webview.create_window(
            "RECON-DG",
            url,
            resizable=True,
            menu=_build_window_menu(webview),
            js_api=_DesktopBridge(),
        )
        webview.start()  # blocks until the window is closed
        return True
    except Exception as exc:
        _show_error(
            "RECON-DG",
            f"Could not open the app window: {exc}. The application is exiting; "
            "the dashboard will not be kept running.",
        )
        return False


def _http_get(url: str) -> int:
    """GET a URL; return the HTTP status code (0 on failure)."""
    try:
        with urllib.request.urlopen(url, timeout=10) as resp:
            return resp.status
    except Exception:
        return 0


def _http_post(url: str, payload: dict) -> int:
    """POST a JSON payload to a URL; return the HTTP status code (0 on failure)."""
    try:
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=300) as resp:
            return resp.status
    except Exception:
        return 0


def _get_json(url: str):
    """GET a JSON endpoint; return the parsed dict (or None on failure)."""
    try:
        with urllib.request.urlopen(url, timeout=30) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except Exception:
        return None


def _self_test(url: str, tool_info: dict, require_scan: bool = False) -> int:
    """Exercise the endpoints against an already-started server.

    Checks the static endpoints (no network) and, when the tools and OSV are
    both available, runs a full scan of the bundled lockfile. Returns 0 on
    success, 1 on failure. When ``require_scan`` is set, the self-test fails if
    the full scan was skipped (tools or OSV unavailable).
    """
    failures: list[str] = []

    def check(name: str, ok: bool, detail: str = "") -> None:
        status = "PASS" if ok else "FAIL"
        _print(f"  [{status}] {name} {detail}")
        if not ok:
            failures.append(name)

    # Static endpoints (no network).
    check("GET / (dashboard page)", _http_get(url + "/") == 200)
    check("GET /report.json", _http_get(url + "/report.json") == 200)
    check("GET /model", _http_get(url + "/model") == 200)
    # Bundled dashboard assets must be served offline (fonts for the visual
    # refresh + the header banner image). A wrong --add-data path in the
    # packaging step would 404 here, on both the source tree and the frozen
    # executable.
    for asset in ("UAV-OSD-Sans-Mono.ttf", "UAV-OSD-Mono.ttf", "Maratype.otf",
                  "NuCore-Condensed.otf", "banner.jpg"):
        check(f"GET /assets/{asset} (bundled asset)",
              _http_get(url + "/assets/" + asset) == 200)
    check("POST /snapshot", _http_post(url + "/snapshot", {}) == 200)

    # Tool availability. A tool is usable when it has a resolved path — either
    # found on the system (bundled / user dir / PATH) or just provisioned. On a
    # fresh machine the tools are "provisioned" (not "found"), so checking for
    # status == "found" would skip the scan even when the tools are available.
    # A "missing" tool has no path and the scan cannot run.
    tools_found = all(t.get("path") for t in tool_info["tools"])
    _print(f"  [INFO] tools: {', '.join(t['name'] + '=' + t['status'] for t in tool_info['tools'])}")
    _print(f"  [INFO] OSV reachable: {tool_info['osv_reachable']}")

    # Full end-to-end scan (only when tools + OSV are available).
    scan_ran = False
    if tools_found and tool_info["osv_reachable"]:
        scan_ran = True
        lockfile_path = _resource_path("uv.lock")
        with open(lockfile_path, "rb") as f:
            lock_b64 = base64.b64encode(f.read()).decode("ascii")
        # A manifest is required to apply a change, so upload it alongside the
        # lockfile: this lets the self-test exercise the full
        # upload -> scan -> apply -> verify pipeline, not just the scan.
        upload_body = {"lockfile_name": "uv.lock", "lockfile_b64": lock_b64}
        manifest_path = _resource_path("pyproject.toml")
        if os.path.isfile(manifest_path):
            with open(manifest_path, "rb") as f:
                upload_body["manifest_name"] = "pyproject.toml"
                upload_body["manifest_b64"] = base64.b64encode(f.read()).decode("ascii")
        up = _http_post(url + "/upload", upload_body)
        check("POST /upload (uv.lock + pyproject.toml)", up == 200, f"(status {up})")
        if up == 200:
            scan = _http_post(url + "/scan", {})
            check("POST /scan", scan == 200, f"(status {scan})")
            # Remediation proposal for the first finding (if the scan found any).
            report = _get_json(url + "/report.json") or {}
            findings = report.get("findings") or []
            if findings:
                pkg = findings[0].get("package_name")
                prop = _http_post(url + "/propose", {"package": pkg})
                check("POST /propose", prop == 200, f"(status {prop}, package={pkg})")
                # Apply the full batch of remediable packages (a single lock
                # regeneration) and then verify the fix with a re-scan. This is
                # exactly the path the dashboard's "Approve and apply" +
                # "Verify" buttons take, so it proves the whole apply -> verify
                # pipeline works on the packaged binary.
                plan = (report.get("remediation") or {}).get("plan") or {}
                targets = [p for p in plan.get("packages") or [] if p.get("target_version")]
                if targets:
                    packages = [p["package_name"] for p in targets]
                    applied = _http_post(url + "/apply",
                                         {"packages": packages, "approve": True})
                    check("POST /apply (batch)", applied == 200,
                          f"(status {applied}, packages={packages})")
                    if applied == 200:
                        verif = _http_post(url + "/verify", {})
                        check("POST /verify (re-scan)", verif == 200,
                              f"(status {verif})")
                else:
                    _print("  [SKIP] apply/verify (no remediable packages)")
            else:
                _print("  [SKIP] propose (no findings in scan)")
    else:
        _print("  [SKIP] full scan (tools or OSV not available)")
    if require_scan and not scan_ran:
        failures.append("full scan ran")

    if failures:
        _print(f"self-test FAILED: {len(failures)} check(s) failed: {failures}")
        return 1
    _print("self-test PASSED")
    return 0


def _parse_args(argv: list | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="RECON-DG desktop application (Windows double-click launcher).")
    ap.add_argument(
        "--port", type=int, default=None, help="Override the dashboard port (default: from config or 8000)."
    )
    ap.add_argument(
        "--no-provision", action="store_true", help="Do not auto-download missing tools (report them as missing)."
    )
    ap.add_argument("--self-test", action="store_true", help="Run a headless self-test (no GUI) and exit.")
    ap.add_argument(
        "--require-scan",
        action="store_true",
        help="With --self-test, fail unless the full scan actually ran (tools + OSV available).",
    )
    ap.add_argument("--version", action="store_true", help="Print the pinned tool versions and exit.")
    return ap.parse_args(argv)


def _restore_saved_model_settings(use_model: bool) -> bool:
    """Let dashboard-saved model settings override the desktop defaults.

    The dashboard's Settings tab persists model settings to
    ``~/.recon-dg/settings.json`` (``src.web.server._save_settings``).
    Without this restore, the desktop app always started its server from the
    ``config.json`` defaults (model disabled, no endpoint), so settings saved
    in an earlier run were silently lost on restart: Session Q&A fell back to
    deterministic mode and the agent note claimed model answers were off even
    though the user had saved — and the dashboard had shown — an active
    endpoint. Mirrors the restore ``server.main()`` performs for the
    standalone server. Returns the (possibly updated) ``use_model`` flag.
    """
    from src.web.server import _apply_model_settings, _load_settings

    saved = _load_settings()
    if not saved:
        return use_model
    _apply_model_settings(
        saved.get("base_url"), saved.get("model"),
        saved.get("api_key"), use_model,
    )
    if "use_model" in saved:
        use_model = bool(saved["use_model"])
    return use_model


def main(argv: list | None = None) -> int:
    args = _parse_args(argv)

    if args.version:
        _print(f"recon-dg desktop: osv-scanner {tools.OSV_SCANNER_VERSION}, uv {tools.UV_VERSION}")
        return 0

    # Load config and apply the (optional) model endpoint environment.
    cfg = config.load_config()
    config.apply_model_env(cfg)
    use_model = bool(cfg["model"].get("enabled"))
    # Dashboard-saved settings (Settings tab) win when present, so model
    # activation survives an app restart. config.json remains the fallback.
    use_model = _restore_saved_model_settings(use_model)
    port = args.port or cfg.get("port") or 8000
    host = "127.0.0.1"

    # Locate (and, if missing, provision) the tools.
    tool_info = tools.ensure_tools(provision=not args.no_provision)

    _print("RECON-DG desktop starting")
    _print(f"  host: {host}  port: {port}")
    for t in tool_info["tools"]:
        detail = t["path"] if t["path"] else (t["error"] or "not found")
        _print(f"  {t['name']} {t['version']}: {t['status']} -> {detail}")
    _print(f"  OSV reachable: {tool_info['osv_reachable']}")
    if not tool_info["osv_reachable"]:
        _print("  WARNING: OSV API not reachable; scanning requires network access")
    if any(t["status"] == "missing" for t in tool_info["tools"]):
        _print("  WARNING: a required tool is missing; scanning is unavailable until provisioned")

    # Headless self-test path: start the server, run endpoint checks, stop.
    if args.self_test:
        server, url = _start_server(host, port, _resource_path("report.json"), use_model)
        try:
            return _self_test(url, tool_info, require_scan=args.require_scan)
        finally:
            server.shutdown()
            server.server_close()

    # Normal path: start the server, open the window, wait, then shut down.
    try:
        server, url = _start_server(host, port, _resource_path("report.json"), use_model)
    except Exception as exc:
        _show_error("RECON-DG", f"Could not start the dashboard server: {exc}")
        return 1

    _print(f"RECON-DG dashboard -> {url}/")

    # Surface a friendly warning (message box) if a tool is missing, so the
    # user understands why a later scan might fail.
    missing = [t for t in tool_info["tools"] if t["status"] == "missing"]
    if missing and getattr(sys, "frozen", False):
        names = ", ".join(t["name"] for t in missing)
        _show_error(
            "RECON-DG — missing tools",
            f"The following tools could not be found or downloaded: {names}. "
            "Scanning requires these. Check your network connection and relaunch, "
            "or install them manually. The dashboard is still available.",
        )

    try:
        window_opened = _run_window(url)
    finally:
        server.shutdown()
        server.server_close()
        _print("RECON-DG dashboard stopped")
    return 0 if window_opened else 1


if __name__ == "__main__":
    sys.exit(main())
