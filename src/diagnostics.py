"""Diagnostic logging for RECON-DG subprocess operations.

The desktop app runs as a *windowed* executable with no console, so when an
external tool (OSV-Scanner, uv) fails the only place the root exception can
be seen is a log file. This module provides:

* :func:`run_tool_subprocess` — the single place where external tools are
  launched. It forces UTF-8 decoding of the captured output (the OSV-Scanner
  and uv output is UTF-8; decoding it with the *platform locale* codec, which
  is what bare ``text=True`` does, either corrupts the output or raises
  ``UnicodeDecodeError`` on non-ASCII bytes under a Windows code page that
  cannot decode them — the root cause of the Windows desktop scan failure)
  and, on Windows, hides the child's console via ``CREATE_NO_WINDOW`` so the
  subprocess of a windowed executable never flashes a CMD window.
* :func:`log_subprocess_failure` — appends a full diagnostic record
  (timestamp, redacted command, exception traceback, exit code, stdout,
  stderr) to the app log file: ``%LOCALAPPDATA%/recon-dg/recon-dg.log`` on
  Windows, ``$XDG_DATA_HOME/recon-dg/recon-dg.log`` elsewhere (see
  :func:`log_path`).
"""

from __future__ import annotations

import os
import platform
import re
import subprocess
import time
import traceback

from src.desktop.config import log_path

# Command arguments that may carry credentials; the value is redacted from the
# log (the log file is user-readable and must never contain an API key).
_SECRET_KEYS = ("api-key", "apikey", "token", "secret", "password", "authorization", "auth")

# Truncation bounds for captured output in the log (keeps the log bounded).
_MAX_OUTPUT_CHARS = 5000


def run_tool_subprocess(args, **kwargs):
    """Run an external tool with the platform-safe defaults.

    ``text=True`` is always set with an explicit ``encoding="utf-8"``: the
    scanner's JSON output is UTF-8 (it contains non-ASCII characters such as
    the ellipsis in advisory text), and letting Python pick the locale
    encoding (the ``text=True`` default) is what broke the Windows scan.
    On Windows, ``creationflags=CREATE_NO_WINDOW`` keeps the child's console
    hidden under the windowed (no-console) executable.
    """
    kwargs.setdefault("text", True)
    kwargs.setdefault("encoding", "utf-8")
    if platform.system() == "Windows":
        # CREATE_NO_WINDOW only exists on Windows; getattr keeps the import
        # clean on other platforms (and satisfies the type checker).
        kwargs.setdefault("creationflags", getattr(subprocess, "CREATE_NO_WINDOW", 0))
    return subprocess.run(args, **kwargs)


def redact_command(command):
    """Return a copy of ``command`` with secret-like values redacted.

    Handles both forms: the flag itself (``--api-key <value>`` or
    ``--api-key=<value>``) and, for the space-separated form, the value
    immediately following a secret-like flag.
    """
    redacted = []
    prev_was_secret_flag = False
    for arg in command:
        low = arg.lower()
        if prev_was_secret_flag and not arg.startswith("-"):
            redacted.append("<redacted>")
            prev_was_secret_flag = False
            continue
        # --flag=value form: only the value is the secret — the flag name is
        # kept so the log still shows which option carried it.
        match = re.match(r"^--?([A-Za-z0-9_-]+)=(.+)$", arg)
        if match and any(key in match.group(1).lower() for key in _SECRET_KEYS):
            redacted.append("--{}=<redacted>".format(match.group(1)))
            prev_was_secret_flag = False
            continue
        # --flag value form: the flag itself is not a secret, but the
        # argument following it is.
        if arg.startswith("-") and any(key in low for key in _SECRET_KEYS):
            redacted.append(arg)
            prev_was_secret_flag = True
            continue
        redacted.append(arg)
        prev_was_secret_flag = False
    return redacted


def _truncate(text, limit=_MAX_OUTPUT_CHARS):
    if text is None:
        return ""
    text = text.strip()
    if len(text) > limit:
        text = text[:limit] + "… [%d characters truncated]" % (len(text) - limit)
    return text


def log_subprocess_failure(label, command, proc=None, error=None):
    """Append a diagnostic record for a failed subprocess to the app log.

    The record contains the redacted command, the exception and traceback
    (when the launch itself failed), and — when ``proc`` is given — the exit
    code plus the captured stdout/stderr. The log file is written directly
    (not via the ``logging`` module) so it is always written even in the
    frozen windowed build, where the default logging handlers have no console.
    """
    lines = []
    lines.append("[{}] subprocess failure: {}".format(
        time.strftime("%Y-%m-%d %H:%M:%S"), label))
    lines.append("  command: {}".format(" ".join(redact_command(command))))
    if error is not None:
        lines.append("  exception: {}: {}".format(type(error).__name__, error))
        lines.append("  traceback:")
        for line in traceback.format_exception(type(error), error, error.__traceback__):
            lines.append("    " + line.rstrip("\n"))
    if proc is not None:
        lines.append("  exit code: {}".format(proc.returncode))
        lines.append("  stdout ({} bytes):".format(len(proc.stdout or "")))
        for line in _truncate(proc.stdout or "").splitlines():
            lines.append("    " + line)
        lines.append("  stderr ({} bytes):".format(len(proc.stderr or "")))
        for line in _truncate(proc.stderr or "").splitlines():
            lines.append("    " + line)
    try:
        path = log_path()
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "a", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n\n")
    except Exception:  # logging must never break the scan flow itself
        pass
