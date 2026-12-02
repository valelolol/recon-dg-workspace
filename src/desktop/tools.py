"""Locate and provision the external tools the desktop app depends on.

The app shells out to two pinned executables at scan/apply time:

* ``osv-scanner`` — runs the dependency vulnerability scan (pinned to a
  specific release).
* ``uv`` — regenerates the lockfile during remediation (pinned).

Resolution order for each tool:

1. Bundled tools directory (next to the executable when frozen, or the package
   ``resources`` dir when running from source).
2. The user data directory (``%LOCALAPPDATA%/recon-dg/tools`` on Windows,
   ``~/.local/share/recon-dg/tools`` elsewhere).
3. The system ``PATH`` (e.g. the user already has the tool installed).

If a tool is not found anywhere and ``provision`` is requested, the exact
pinned release is downloaded into the user data directory. The resolved
directory is then prepended to ``PATH`` so the bare command names used by the
pipeline resolve correctly on Windows (where ``subprocess`` appends ``.exe``
automatically).
"""

from __future__ import annotations

import os
import platform
import shutil
import sys
import tarfile
import tempfile
import urllib.request
import zipfile

# ---------------------------------------------------------------------------
# Pinned tool versions and release URLs (verified against the GitHub API).
# ---------------------------------------------------------------------------
OSV_SCANNER_VERSION = "2.6.0"
UV_VERSION = "0.12.17"

_OSV_SCANNER_WINDOWS_EXE = (
    "https://github.com/google/osv-scanner/releases/download/v2.6.0/osv-scanner_windows_amd64.exe"
)
_OSV_SCANNER_LINUX_BINARY = "https://github.com/google/osv-scanner/releases/download/v2.6.0/osv-scanner_linux_amd64"
_UV_WINDOWS_ZIP = "https://github.com/astral-sh/uv/releases/download/0.12.17/uv-x86_64-pc-windows-msvc.zip"
_UV_LINUX_BINARY = "https://github.com/astral-sh/uv/releases/download/0.12.17/uv-x86_64-unknown-linux-gnu.tar.gz"

_IS_WINDOWS = platform.system() == "Windows"


def _binary_name(name: str) -> str:
    """Binary filename for the current platform (.exe on Windows)."""
    if _IS_WINDOWS:
        return name + ".exe"
    return name


def _tool_specs():
    """The list of tools the app depends on, with their pinned release URLs."""
    if _IS_WINDOWS:
        return [
            {
                "name": "osv-scanner",
                "binary": "osv-scanner.exe",
                "version": OSV_SCANNER_VERSION,
                "url": _OSV_SCANNER_WINDOWS_EXE,
                "is_archive": False,
            },
            {
                "name": "uv",
                "binary": "uv.exe",
                "version": UV_VERSION,
                "url": _UV_WINDOWS_ZIP,
                "is_archive": True,
            },
        ]
    return [
        {
            "name": "osv-scanner",
            "binary": "osv-scanner",
            "version": OSV_SCANNER_VERSION,
            "url": _OSV_SCANNER_LINUX_BINARY,
            "is_archive": False,
        },
        {
            "name": "uv",
            "binary": "uv",
            "version": UV_VERSION,
            "url": _UV_LINUX_BINARY,
            "is_archive": True,
        },
    ]


def _app_dir() -> str:
    """Directory the app is running from.

    For a frozen PyInstaller executable this is the directory containing the
    executable (where the bundled ``tools/`` dir lives). For source runs it is
    the repository root (the ``src/desktop`` package parent's parent).
    """
    # PyInstaller one-dir builds set sys._MEIPASS to a temp dir holding the
    # frozen resources; the real app dir is the executable's directory.
    if getattr(sys, "frozen", False):
        exe = getattr(sys, "executable", "")
        return os.path.dirname(os.path.abspath(exe))
    # Source run: src/desktop/tools.py -> repo root is two levels up.
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return os.path.dirname(here)


def _bundled_tools_dir() -> str:
    return os.path.join(_app_dir(), "tools")


def _user_tools_dir() -> str:
    if _IS_WINDOWS:
        base = os.environ.get(
            "LOCALAPPDATA",
            os.path.join(os.path.expanduser("~"), "AppData", "Local"),
        )
    else:
        base = os.environ.get(
            "XDG_DATA_HOME",
            os.path.join(os.path.expanduser("~"), ".local", "share"),
        )
    return os.path.join(base, "recon-dg", "tools")


def _search_dirs():
    """Directories to search for a tool binary, in priority order."""
    dirs = [_bundled_tools_dir(), _user_tools_dir()]
    # System PATH (de-duplicated against the dirs above).
    path_entries = (os.environ.get("PATH") or "").split(os.pathsep)
    for p in path_entries:
        if p and p not in dirs:
            dirs.append(p)
    return dirs


def find_tool(spec: dict):
    """Locate a tool binary. Returns ``(path, source)`` or ``(None, None)``.

    ``source`` is one of ``"bundled"``, ``"user"``, or ``"path"``.
    """
    binary = spec["binary"]
    dirs = _search_dirs()
    for idx, d in enumerate(dirs):
        candidate = os.path.join(d, binary)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate, ("bundled" if idx == 0 else "user" if idx == 1 else "path")
    # Fall back to shutil.which (which also handles PATH and .exe).
    found = shutil.which(binary)
    if found:
        return found, "path"
    return None, None


def _extract_archive(archive_path: str, dest_dir: str) -> None:
    """Extract a zip or tar.gz archive into ``dest_dir``."""
    if archive_path.endswith(".zip"):
        with zipfile.ZipFile(archive_path) as zf:
            zf.extractall(dest_dir)
    elif archive_path.endswith(".tar.gz"):
        with tarfile.open(archive_path, "r:gz") as tf:
            tf.extractall(dest_dir)
    else:
        raise ValueError(f"unsupported archive format: {archive_path}")


def _find_binary_in_tree(root: str, binary: str) -> str | None:
    """Return the path of ``binary`` anywhere under ``root`` (or None).

    Some release archives nest the binary in a subdirectory (e.g. the uv Linux
    tarball ships ``uv`` under ``uv-<platform>/``), so search the whole tree
    rather than assuming the binary sits at the archive root.
    """
    for dirpath, _dirnames, filenames in os.walk(root):
        if binary in filenames:
            return os.path.join(dirpath, binary)
    return None


def _provision_tool(spec: dict, dest_dir: str) -> None:
    """Download and install a single pinned tool into ``dest_dir``."""
    os.makedirs(dest_dir, exist_ok=True)
    target = os.path.join(dest_dir, spec["binary"])
    if spec["is_archive"]:
        # Archive (zip or tar.gz): download into a temp dir, extract it, and
        # copy the binary out. The binary may be nested in a subdirectory, so
        # locate it in the extracted tree rather than assuming the archive root.
        with tempfile.TemporaryDirectory() as tmp:
            archive_path = os.path.join(tmp, os.path.basename(spec["url"]))
            with urllib.request.urlopen(spec["url"], timeout=180) as resp:
                with open(archive_path, "wb") as f:
                    shutil.copyfileobj(resp, f)
            _extract_archive(archive_path, tmp)
            found = _find_binary_in_tree(tmp, spec["binary"])
            if not found:
                raise RuntimeError(f"{spec['binary']} not found inside {spec['url']}")
            shutil.copy2(found, target)
    else:
        with urllib.request.urlopen(spec["url"], timeout=180) as resp:
            with open(target, "wb") as f:
                shutil.copyfileobj(resp, f)
    # Make the binary executable (no-op on Windows, needed on Linux).
    try:
        os.chmod(target, 0o755)
    except OSError:
        pass


def provision_tools(provision: bool = True) -> list:
    """Locate (and optionally provision) every required tool.

    Returns a list of status dicts, one per tool:
    ``{"name", "version", "path", "source", "status", "error"}`` where
    ``status`` is ``"found"``, ``"provisioned"``, or ``"missing"``.
    """
    results = []
    user_dir = _user_tools_dir()
    for spec in _tool_specs():
        path, source = find_tool(spec)
        if path:
            results.append(
                {
                    "name": spec["name"],
                    "version": spec["version"],
                    "path": path,
                    "source": source,
                    "status": "found",
                    "error": None,
                }
            )
            continue
        if not provision:
            results.append(
                {
                    "name": spec["name"],
                    "version": spec["version"],
                    "path": None,
                    "source": None,
                    "status": "missing",
                    "error": f"{spec['name']} {spec['version']} not found",
                }
            )
            continue
        try:
            _provision_tool(spec, user_dir)
            path, source = find_tool(spec)
            results.append(
                {
                    "name": spec["name"],
                    "version": spec["version"],
                    "path": path,
                    "source": source or "user",
                    "status": "provisioned",
                    "error": None,
                }
            )
        except Exception as exc:  # noqa: BLE001 - report, don't crash the app
            results.append(
                {
                    "name": spec["name"],
                    "version": spec["version"],
                    "path": None,
                    "source": None,
                    "status": "missing",
                    "error": f"could not provision {spec['name']}: {exc}",
                }
            )
    return results


def ensure_tools(provision: bool = True) -> dict:
    """Locate/provision tools and prepend their directory to ``PATH``.

    Returns the status dict from :func:`provision_tools` plus an ``osv_reachable``
    boolean (best-effort connectivity check to the OSV API).
    """
    results = provision_tools(provision=provision)
    # Prepend the user tools dir so bare command names resolve.
    user_dir = _user_tools_dir()
    if os.path.isdir(user_dir):
        os.environ["PATH"] = user_dir + os.pathsep + os.environ.get("PATH", "")
    # OSV reachability (best-effort). The scanner talks to api.osv.dev.
    osv_reachable = _osv_reachable()
    return {
        "tools": results,
        "osv_reachable": osv_reachable,
    }


def _osv_reachable(timeout: int = 8) -> bool:
    """Best-effort check that the OSV API host is reachable.

    Treats any HTTP response (including 4xx/5xx) as "reachable" — the goal is to
    confirm the network path to the OSV API works, not that a specific endpoint
    returns 200. Connection failures (DNS, timeout, refused) are reported as
    unreachable.
    """
    import urllib.error
    import urllib.request

    try:
        req = urllib.request.Request("https://api.osv.dev/", method="GET")
        urllib.request.urlopen(req, timeout=timeout)
        return True
    except urllib.error.HTTPError:
        return True  # the server responded (any status): reachable
    except Exception:
        return False


def tools_summary() -> str:
    """A human-readable summary of tool status (for startup logging)."""
    lines = []
    for t in provision_tools(provision=False):
        status = t["status"]
        detail = t["path"] if t["path"] else (t["error"] or "not found")
        lines.append(f"  {t['name']} {t['version']}: {status} -> {detail}")
    return "\n".join(lines)
