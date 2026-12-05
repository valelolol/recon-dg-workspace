"""In-memory, working-copy operations for the RECON-DG dashboard.

This module turns the read-only dashboard into a *working* dashboard for the
December demo flow:

    upload project ZIP (or lockfile + manifest)  ->  scan  ->  report
    report  ->  "Analyze with agent"  ->  bounded agent investigation
    report  ->  Remediation tab  ->  propose / approve / apply / verify

It holds a single working copy (a temp directory) for the session and runs the
operations against it, always reusing the already-tested, evidence-grounded
pipeline / agent / remediation code:

* ``src.pipeline``        -- ``build_report`` + ``run_osv_scanner``
* ``src.agent.normalizer`` -- ``normalize_scan`` (feeds the agent)
* ``src.agent.agent``      -- ``Agent`` (bounded decision loop),
                              ``build_remediation_plan``, ``verify_remediation``
* ``src.remediation``      -- ``pick_remediation`` (proposal),
                              ``apply_manifest_pin`` (approval-gated edit),
                              ``render_manifest_diff``, ``expected_approval``,
                              ``approval_matches``

Hard rules (the "no invention" + "severity honesty" contract, inherited from
the remediation module):

* Only scanner-provided fixed versions are ever used as targets. A git-SHA or
  an absent fixed version is rejected (never "latest"/"best").
* A manifest is never modified without an explicit, matching approval. The
  approval must name the exact package and target version from the proposal.
* The original manifest and lockfile are backed up (``.orig``) so they are
  always recoverable.
* A finding is reported ``resolved`` only when the after scan confirms its
  ``(package, version, vulnerability_id)`` key is absent. No resolution claim
  is made without a user-supplied after scan.

The dashboard is a single-user, loopback tool, so a single in-memory
:class:`Workshop` instance is shared across the server's requests (matching the
existing class-attribute pattern in ``src.web.server``). It is safe to test
directly: every operation is a plain method, and the scanner / agent can be
monkeypatched so tests never touch the network.
"""
from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import shutil
import subprocess
import tempfile
import zipfile
from typing import Any, Optional, Union

from src.agent.agent import Agent, build_remediation_plan, verify_remediation
from src.agent.normalizer import normalize_scan, ScanResult
from src.diagnostics import run_tool_subprocess
from src.explanation import add_explanations
from src.remediation import (
    RemediationError,
    apply_manifest_pin,
    approval_matches,
    expected_approval,
    pick_remediation,
    render_manifest_diff,
)
from src.web.osv_normalizer import severity_label


class WorkshopError(Exception):
    """Raised when a working-dashboard operation cannot be completed safely.

    The server translates this into an HTTP 500 (scan / remediation failure)
    response with a human-readable message.

    Use :class:`WorkshopStateError` for bad input / missing state (HTTP 400).
    """


class WorkshopStateError(WorkshopError):
    """Raised when the request is bad or the session is in the wrong state.

    The server translates this into an HTTP 400 (bad input / missing state)
    response with a human-readable message. These are not scan or remediation
    failures: the user supplied a missing/malformed lockfile, called scan before
    upload, or attempted to apply without a matching approval.
    """


# Limits for ZIP uploads (safety of the isolated working copy).
_MAX_ZIP_ENTRIES = 10_000
_MAX_ZIP_UNCOMPRESSED = 50 * 1024 * 1024  # 50 MB after extraction

# Cap on the retained chat history (messages, not turns) for the contextual
# session Q&A; the most recent exchanges are kept and reset() clears them.
_CHAT_HISTORY_MAX_MESSAGES = 20


def _decode_b64(text: Optional[str]) -> str:
    """Decode a base64 file payload to UTF-8 text; raise on bad input."""
    if text is None or not isinstance(text, str) or not text.strip():
        raise WorkshopStateError("missing file content")
    try:
        raw = base64.b64decode(text, validate=True)
    except Exception as exc:
        raise WorkshopStateError("file content is not valid base64") from exc
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise WorkshopStateError("file content is not valid UTF-8 text") from exc


def _utc_now() -> str:
    """Timestamp for session-history records (retained remediation state)."""
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _project_export_name(zip_name: Optional[str], tops) -> str:
    """Top-level folder name used when exporting the updated project.

    Preference order: the uploaded ZIP's name (minus extension), then the
    archive's single top-level directory (the GitHub-ZIP layout), then
    ``"project"``. The name is sanitised to a single path component.
    """
    name = ""
    if zip_name:
        stem = os.path.splitext(os.path.basename(str(zip_name)))[0].strip()
        if stem:
            name = stem
    if not name:
        single = {t for t in tops if t}
        if len(single) == 1:
            name = os.path.basename(next(iter(single)))
    # Never allow path components or traversal in the export folder name.
    name = os.path.basename(name).replace("\\", "_").strip() or "project"
    return name


# Export exclusions (Feature 2): RECON-DG temp files (``*.orig`` backups),
# the scan-report artifacts RECON-DG produces, caches, and virtual
# environments. The user's own project files are always included; the
# original upload is never modified (the export is a separate copy).
_EXPORT_EXCLUDED_DIRS = frozenset({
    "__pycache__", ".venv", "venv", ".pytest_cache", ".mypy_cache",
    ".ruff_cache", ".tox", ".eggs",
})
_EXPORT_EXCLUDED_FILES = frozenset({
    "report.json", "osvscan.json",
})


def _export_excluded_file(name: str) -> bool:
    """True when a file name must not appear in the export ZIP."""
    return (name in _EXPORT_EXCLUDED_FILES
            or name.endswith(".orig") or name.endswith(".pyc"))


class Workshop:
    """Holds the working copy and runs the scan -> agent -> remediation flow.

    All files are written into a single working directory (created in a temp
    dir by default) so the user's original project is never touched. The
    working copy is what remediation edits and verifies.
    """

    def __init__(self, workdir: Optional[str] = None,
                 use_model: bool = False) -> None:
        self.workdir = workdir or tempfile.mkdtemp(prefix="recon-dg-workshop-")
        # Top-level temp dir created by the most recent ZIP upload (it
        # contains the working copy). Used for cleanup so the whole extracted
        # tree is removed, not just the working sub-directory.
        self._zip_root: Optional[str] = None
        # Working-copy file paths (None until uploaded).
        self.lockfile: Optional[str] = None
        self.manifest: Optional[str] = None
        # Pinned requirements file selected as the scan input when the
        # project has no lockfile (None until a ZIP upload finds one).
        self.requirements: Optional[str] = None
        self.requirements_name: str = ""
        # Every requirements*.txt found in the uploaded project (relative
        # to the project root), so the dashboard can show what exists and
        # which file the scan actually used.
        self.requirements_files: list = []
        # Which dependency declaration the session scans: "lockfile"
        # (uv.lock), "requirements" (requirements*.txt), or "pyproject"
        # (resolved via `uv lock` at scan time). None until upload.
        self.scan_kind: Optional[str] = None
        # True when the lockfile was generated by RECON-DG (`uv lock`) from
        # an uploaded pyproject.toml instead of uploaded by the user.
        self.pyproject_lock_generated: bool = False
        self.lockfile_name: str = ""
        self.manifest_name: str = ""
        # Optional local-model explanation backend (mirrors the server's
        # --model ON flag). Only used to add the additive ai_explanations
        # layer; the agent loop itself always runs the grounded deterministic
        # policy. Defaults to False (deterministic, no network I/O).
        self.use_model: bool = bool(use_model)
        # Session state (None until the corresponding step has run).
        self.baseline_osv: Optional[dict] = None
        self.scan_result: Optional[ScanResult] = None
        self.report: Optional[dict] = None
        self.agent_report: Optional[dict] = None
        # SHA-256 of the lockfile content that the current scan_result was
        # produced from (None until the first scan). A re-upload keeps the
        # scan only when the lockfile is byte-identical to the one scanned.
        self._scan_lockfile_hash: Optional[str] = None
        # Remediation history retained for the session (Feature 1): the
        # original scan's plan, every applied package bump, and the latest
        # verification result. A re-scan never rebuilds the plan from the
        # after-scan report and never erases this record; a reset or a
        # different-project upload starts a fresh session (history -> None).
        self.remediation_history: Optional[dict] = None
        # Top-level folder name for the project export (Feature 2): set at
        # ZIP upload (the ZIP name or the archive's single top-level
        # directory); "" until a project is uploaded.
        self.project_name: str = ""
        # Human-readable step label for the dashboard (pollable via /progress).
        self.progress: str = ""
        # Retained chat history for the contextual session Q&A (capped;
        # cleared by reset()).
        self.chat_history: list = []

    # ------------------------------------------------------------------
    # Upload
    # ------------------------------------------------------------------
    def upload(
        self,
        lockfile_name: Optional[str],
        lockfile_b64: Optional[str],
        manifest_name: Optional[str] = None,
        manifest_b64: Optional[str] = None,
    ) -> dict:
        """Write the uploaded lockfile (required) and optional manifest to the
        working copy.

        Returns a small summary dict (paths + names). Raises
        :class:`WorkshopError` when the lockfile is missing or malformed.
        """
        if lockfile_b64 is None or not str(lockfile_b64).strip():
            raise WorkshopStateError("a lockfile (e.g. uv.lock) is required to scan")
        lock_text = _decode_b64(lockfile_b64)
        name = (lockfile_name or "uv.lock").strip()
        if not name:
            name = "uv.lock"
        self.lockfile = self._write(name, lock_text)
        self.lockfile_name = name

        self.manifest = None
        self.manifest_name = ""
        if manifest_b64 is not None:
            manifest_name = (manifest_name or "pyproject.toml").strip() or "pyproject.toml"
            manifest_text = _decode_b64(manifest_b64)
            self.manifest = self._write(manifest_name, manifest_text)
            self.manifest_name = manifest_name

        # The advanced path replaces the session's scan input with the
        # uploaded lockfile: clear any requirements-based state left by a
        # previous ZIP upload (those files are no longer the scan input).
        self.requirements = None
        self.requirements_name = ""
        self.requirements_files = []
        self.pyproject_lock_generated = False
        self.scan_kind = "lockfile"

        # A new upload is a new session: any report / analysis derived from
        # a previous upload must not be shown (no stale data). The scan
        # stays valid only for the lockfile it scanned — re-uploading the
        # same lockfile keeps the baseline; a different lockfile invalidates
        # it. A genuinely new session (different lockfile or first upload)
        # also starts a fresh remediation history and export name.
        retained_scan = False
        if self.scan_result is not None:
            new_hash = hashlib.sha256(lock_text.encode("utf-8")).hexdigest()
            if new_hash != self._scan_lockfile_hash:
                self._clear_scan_state()
            else:
                retained_scan = True
        if not retained_scan:
            self.remediation_history = None
            self.project_name = "project"

        return {
            "lockfile": self.lockfile,
            "manifest": self.manifest,
            "lockfile_name": self.lockfile_name,
            "manifest_name": self.manifest_name,
        }

    def _write(self, name: str, text: str) -> str:
        # Never write outside the working directory (reject path traversal).
        safe = os.path.basename(name) or "unnamed"
        path = os.path.join(self.workdir, safe)
        # newline="" disables platform newline translation: uploads from
        # Windows carry CRLF line endings; in plain text mode the write would
        # translate "\n" -> "\r\n" on Windows, turning CRLF into "\r\r\n" and
        # making the file invalid TOML. Write the text byte-for-byte as is.
        with open(path, "w", encoding="utf-8", newline="") as f:
            f.write(text)
        return path

    def _write_to(self, path: str, text: str) -> None:
        """Write ``text`` to an absolute path, byte-for-byte (no newline
        translation), so the file keeps its original line endings.

        Used by :meth:`apply` for the manifest / lockfile and their ``.orig``
        backups: these are edited in place at their REAL paths (which may be
        nested below the working directory root in an uploaded project tree),
        never re-rooted through :meth:`_write`'s workdir+basename scheme.
        """
        with open(path, "w", encoding="utf-8", newline="") as f:
            f.write(text)

    def _backup_path(self, path: str) -> str:
        """The ``.orig`` backup path that sits next to ``path``."""
        return path + ".orig"

    def _rollback_apply(self) -> list:
        """Restore the manifest and lockfile from the ``.orig`` backups taken
        at the start of :meth:`apply`.

        ``apply`` edits the manifest before regenerating the lockfile, so a
        failed ``uv lock`` would otherwise leave the working copy inconsistent
        (manifest on the new pin, lockfile still resolving the old one) and
        every later apply/verify would fail against that state. The backups
        sit next to the real files (``<path>.orig``); they are kept after the
        rollback so the pre-apply state stays recoverable.

        Returns the list of files that could NOT be restored (empty when the
        rollback fully succeeded) so the caller can tell the user exactly
        which files need manual recovery instead of silently leaving an
        inconsistent working copy.
        """
        failed = []
        for path in (self.manifest, self.lockfile):
            if path is None:
                continue
            backup = self._backup_path(path)
            if os.path.exists(backup):
                try:
                    shutil.copyfile(backup, path)
                except OSError:
                    failed.append(path)
        return failed

    def upload_zip(self, zip_b64: Optional[str],
                   zip_name: Optional[str] = None) -> dict:
        """Safely extract an uploaded project ZIP into an isolated working copy.

        The archive is validated entry-by-entry before anything is written:
        no symlinks or special files, no absolute or ``..`` (path traversal)
        entries, bounded entry count and bounded uncompressed size. The
        extracted project becomes the new working copy: the old working
        directory is removed, and any report / analysis derived from a
        previous upload is cleared, so the session never shows stale data.

        Dependency files in the extracted project are identified (``uv.lock``
        lockfile, ``pyproject.toml`` manifest, other dependency files).
        Anything missing is reported with a plain-language note so the user
        knows exactly what to do next.

        Returns a summary dict (``found`` / ``missing`` / ``ready`` /
        ``notes``). Raises :class:`WorkshopStateError` when the archive is
        missing, malformed, or contains unsafe entries.
        """
        if zip_b64 is None or not str(zip_b64).strip():
            raise WorkshopStateError("a ZIP archive is required")
        try:
            raw = base64.b64decode(zip_b64, validate=True)
        except Exception as exc:
            raise WorkshopStateError("file content is not valid base64") from exc
        try:
            zf = zipfile.ZipFile(io.BytesIO(raw))
        except Exception as exc:
            raise WorkshopStateError("file is not a valid ZIP archive") from exc

        with zf:
            infos = zf.infolist()
            if not infos:
                raise WorkshopStateError("ZIP archive contains no files")
            if len(infos) > _MAX_ZIP_ENTRIES:
                raise WorkshopStateError(
                    "ZIP archive has too many entries (%d)" % len(infos))
            total = 0
            for info in infos:
                total += info.file_size
                # Only regular files and directories are allowed; reject
                # symlinks, devices, sockets, and FIFOs (external_attr carries
                # the Unix mode in the high bits; 0 means unknown and is
                # treated as a regular file).
                mode = (info.external_attr >> 16) & 0o170000
                if mode in (0o120000, 0o020000, 0o060000, 0o140000, 0o010000):
                    raise WorkshopStateError(
                        "ZIP contains an unsupported file type: %s" % info.filename)
                name = info.filename
                if os.path.isabs(name) or name.startswith("/"):
                    raise WorkshopStateError(
                        "ZIP contains an absolute path: %s" % name)
                norm = os.path.normpath(name)
                if norm.startswith("..") or norm.startswith("/"):
                    raise WorkshopStateError(
                        "ZIP contains a path traversal entry: %s" % name)
            if total > _MAX_ZIP_UNCOMPRESSED:
                raise WorkshopStateError(
                    "ZIP archive is too large after extraction (>%d bytes)"
                    % _MAX_ZIP_UNCOMPRESSED)
            dest = tempfile.mkdtemp(prefix="recon-dg-zip-")
            zf.extractall(dest)

        # Determine the project root: a typical project ZIP has exactly one
        # top-level directory (which becomes the working root); a flat ZIP
        # (files at the archive root) uses the extraction directory itself.
        # This is only a first guess: the authoritative working root is the
        # directory that actually contains the dependency files (recomputed
        # below), because osv-scanner's source mode only recognises manifests
        # at the scanned directory's top level — a project nested one level
        # deeper (common when the archive omits its directory entry) would
        # otherwise fail with "no package sources found".
        tops = {n.split("/")[0] for n in (i.filename for i in infos) if n}
        if len(tops) == 1:
            top = next(iter(tops))
            # A single top-level name is the project directory when entries
            # live under it — GitHub ZIPs often record no directory entries,
            # so ``is_dir()`` alone would miss that layout — or the only
            # file in a flat archive (then the extraction dir is the root).
            if any(n.startswith(top + "/") for n in (i.filename for i in infos) if n):
                root = os.path.join(dest, top)
            else:
                root = dest
        else:
            root = dest

        # The new working copy replaces the old one (both live in the system
        # temp dir; the old one is removed so nothing accumulates). Remove the
        # previous extraction root (which contains the old working copy), or,
        # before the first ZIP upload, the initial working directory.
        old_zip_root = self._zip_root
        shutil.rmtree(
            old_zip_root if old_zip_root is not None else self.workdir,
            ignore_errors=True,
        )

        # Identify the dependency files in the extracted project.
        lockfile, manifest, others, requirements_files = \
            self._find_dependency_files(root)
        selected_requirements = (requirements_files[0]
                                 if requirements_files else None)
        # requirements*.txt is the session's scan input only when there is
        # no lockfile: with a lockfile the resolved graph is authoritative,
        # and the requirements files stay listed for information only.
        if lockfile is not None:
            selected_requirements = None

        # Re-root the working copy at the directory that holds the dependency
        # declarations so the scanner always sees them at its top level,
        # regardless of how deeply the project was nested in the ZIP (a
        # GitHub ZIP wraps the project in one top-level folder and often
        # records no directory entries). When the files are already at the
        # extraction root this is a no-op and matches the plain lockfile
        # upload path.
        re_root = lockfile or selected_requirements or manifest
        if re_root is not None:
            self.workdir = os.path.dirname(re_root)
        else:
            self.workdir = root
        self._zip_root = dest

        self.lockfile = lockfile
        self.lockfile_name = os.path.basename(lockfile) if lockfile else ""
        self.manifest = manifest
        self.manifest_name = os.path.basename(manifest) if manifest else ""
        self.requirements = selected_requirements
        self.requirements_name = (os.path.basename(selected_requirements)
                                  if selected_requirements else "")
        self.requirements_files = [os.path.relpath(p, root)
                                   for p in requirements_files]
        if lockfile is not None:
            self.scan_kind = "lockfile"
        elif selected_requirements is not None:
            self.scan_kind = "requirements"
        elif manifest is not None:
            self.scan_kind = "pyproject"
        else:
            self.scan_kind = None
        self.pyproject_lock_generated = False
        # Export folder name for this project (Feature 2): the uploaded
        # ZIP's name when given, else the archive's single top-level
        # directory (the GitHub-ZIP layout), else "project".
        self.project_name = _project_export_name(zip_name, tops)

        # A new project is a new session: clear anything derived from the
        # previous upload so no stale report data is shown.
        self._clear_scan_state()

        # What the scan will use, and whether scanning / remediation are
        # available at all. The two are reported separately: a
        # requirements.txt project scans fine (OSV-Scanner reads its pins)
        # but has no lockfile for remediation to regenerate, and a
        # source-only project cannot be scanned at all (dependencies are
        # never inferred).
        notes = []
        missing = []
        if lockfile is not None:
            scan_input = self.lockfile_name
            notes.append(
                "Scanning uv.lock (the resolved dependency graph); findings "
                "and risk scores use its resolved versions.")
            if self.requirements_files:
                notes.append(
                    "requirements*.txt found but not used (uv.lock is the "
                    "scan input): " + ", ".join(self.requirements_files) + ".")
        elif selected_requirements is not None:
            scan_input = self.requirements_name
            notes.append(
                "No uv.lock found — scanning " + self.requirements_name +
                " directly (OSV-Scanner reads pinned package==version "
                "entries from requirements files). Risk scores stay "
                "unavailable: a requirements file lists packages but does "
                "not encode their relationships.")
            skipped = self.requirements_files[1:]
            if skipped:
                notes.append(
                    "Multiple requirements files found; scanning " +
                    self.requirements_name + ". Not scanned: " +
                    ", ".join(skipped) + ".")
        elif manifest is not None:
            scan_input = "pyproject.toml (resolved with uv lock)"
            notes.append(
                "No lockfile or requirements file found — RECON-DG will "
                "resolve this pyproject.toml with `uv lock` when you run "
                "the scan (needs network access and uv installed). "
                "Dependency data is never invented; if resolution fails "
                "the scan reports why.")
        else:
            scan_input = None
            missing.append("dependency declarations")
            notes.append(
                "No dependency declarations found (uv.lock, "
                "requirements*.txt, pyproject.toml). RECON-DG cannot "
                "infer dependencies from source code alone — add a pinned "
                "requirements.txt (package==version) or a pyproject.toml "
                "to the project and re-upload.")

        remediation_available = manifest is not None
        if not remediation_available:
            if selected_requirements is not None:
                notes.append(
                    "Remediation is unavailable for this upload: RECON-DG "
                    "applies fixes by editing the pinned declarations in a "
                    "uv project (pyproject.toml) and regenerating its "
                    "lockfile. A requirements.txt project has no lockfile "
                    "to regenerate, so no dependency changes are ever "
                    "applied automatically.")
            elif lockfile is not None:
                notes.append(
                    "No manifest (pyproject.toml) found. Applying "
                    "remediation needs a manifest (it pins the package "
                    "versions): re-upload with a manifest, or use the "
                    "advanced path to upload the manifest directly.")
        if others:
            notes.append(
                "Other dependency files found (not used by this flow): "
                + ", ".join(others))

        return {
            "status": "uploaded",
            "zip_name": zip_name,
            "project_root": self.workdir,
            "lockfile": self.lockfile,
            "manifest": self.manifest,
            "lockfile_name": self.lockfile_name,
            "manifest_name": self.manifest_name,
            "scan_input": scan_input,
            "scan_kind": self.scan_kind,
            "scan_available": bool(lockfile or selected_requirements
                                   or manifest),
            "remediation_available": remediation_available,
            "selected_requirements": self.requirements_name or None,
            "found": {
                "lockfile": self.lockfile_name or None,
                "manifest": self.manifest_name or None,
                "requirements": list(self.requirements_files),
                "other": others,
            },
            "missing": missing,
            "ready": lockfile is not None and manifest is not None,
            "notes": notes,
        }

    def _find_dependency_files(self, root: str):
        """Find the dependency declarations in an extracted project.

        Returns ``(lockfile, manifest, others, requirements_files)``:

        * ``lockfile`` / ``manifest``: absolute paths to the first
          ``uv.lock`` / ``pyproject.toml`` found (or ``None``).
        * ``others``: root-relative paths of other dependency files
          (Pipfile, package.json, poetry.lock, ...) — informational only.
        * ``requirements_files``: absolute paths of every ``requirements*.txt``
          in the project, ordered by scan preference — shallowest first, then
          the canonical ``requirements.txt``, then path order. The first
          entry is the file the scan uses when there is no lockfile.
        """
        lockfile = None
        manifest = None
        others = []
        requirements_files = []
        known_other = (
            "Pipfile", "Pipfile.lock", "package.json", "package-lock.json",
            "poetry.lock",
        )
        for dirpath, _dirnames, filenames in os.walk(root):
            for fn in sorted(filenames):
                path = os.path.join(dirpath, fn)
                if fn == "uv.lock" and lockfile is None:
                    lockfile = path
                elif fn == "pyproject.toml" and manifest is None:
                    manifest = path
                elif fn.startswith("requirements") and fn.endswith(".txt"):
                    requirements_files.append(path)
                elif fn in known_other:
                    others.append(os.path.relpath(path, root))

        def _pref(p: str):
            rel = os.path.relpath(p, root)
            return (rel.count(os.sep),
                    0 if os.path.basename(p) == "requirements.txt" else 1,
                    rel)

        requirements_files.sort(key=_pref)
        return lockfile, manifest, others, requirements_files

    def _clear_scan_state(self) -> None:
        """Clear everything derived from a previous scan / analysis.

        A new upload must never show stale report data: the session is a
        working copy for a single project, so any earlier scan, report, and
        agent analysis are discarded — including the retained remediation
        history (a different project starts a fresh session).
        """
        self.baseline_osv = None
        self.scan_result = None
        self.report = None
        self.agent_report = None
        self.progress = ""
        self._scan_lockfile_hash = None
        self.remediation_history = None
        self.chat_history = []

    # ------------------------------------------------------------------
    # Scan
    # ------------------------------------------------------------------
    def scan(self) -> dict:
        """Run OSV-Scanner on the working project directory and build the report.

        The scan input is whichever dependency declaration the upload found:

        * ``uv.lock`` — the resolved dependency graph (existing flow);
        * ``requirements*.txt`` — OSV-Scanner's source mode reads pinned
          ``package==version`` entries directly; the graph is inventory-only,
          so PHEI stays unavailable and no score is fabricated;
        * ``pyproject.toml`` alone — resolved to a ``uv.lock`` with
          ``uv lock`` first (package-manager-native; never invents data).

        Scanning the working directory in source mode finds the declarations
        together, which is portable across osv-scanner versions (a bare
        lockfile path is not always accepted). Stores the baseline OSV JSON,
        the normalized :class:`ScanResult` (for the agent) and the report.
        Returns the report.
        """
        if self.lockfile is None and self.requirements is None:
            if self.manifest is not None:
                # pyproject.toml-only project: resolve it to a lockfile.
                self._resolve_pyproject_lock(self.manifest)
            else:
                raise WorkshopStateError(
                    "no dependency declaration to scan: upload a project "
                    "with uv.lock, a pinned requirements*.txt, or "
                    "pyproject.toml")
        # After the guard the session has a scan input: a lockfile (uploaded
        # or just resolved) or a pinned requirements file selected at upload.
        lockfile = self.lockfile
        requirements = self.requirements
        if lockfile is None:
            if requirements is None:
                raise WorkshopStateError("scan input missing after resolution")
            scan_input = requirements
        else:
            scan_input = lockfile
        # Lazy import: src.pipeline imports src.web.osv_normalizer, which
        # triggers src.web.__init__ -> server -> this module; a module-level
        # import would be circular (same pattern as src.remediation).
        from src.pipeline import (build_report, build_report_from_graph,
                                  run_osv_scanner)
        self.progress = "scanning project (OSV-Scanner)…"
        try:
            osv_json = run_osv_scanner(self.workdir, source=True)
        except Exception as exc:
            # No "scan failed" prefix here: the dashboard renders
            # "scan failed: <message>" for this endpoint, and API consumers
            # get a self-describing root-cause message.
            raise WorkshopError(str(exc)) from exc
        if not isinstance(osv_json, dict):
            raise WorkshopError("osv-scanner did not return a JSON object")

        self.progress = "building risk report…"
        self.baseline_osv = osv_json
        if lockfile is not None:
            # build_report re-attaches the same raw findings to the graph
            # (graph + scan share the lockfile's resolved versions).
            self.report = build_report(
                lockfile, osv_json, tool="uv", osv_path=lockfile)
        else:
            # requirements.txt flow: inventory-only graph
            # (edge_availability "unavailable") — the scanner findings are
            # authoritative, but PHEI is not computed (never fabricated
            # from an inventory-only input).
            from src.parser.parser import parse_requirements
            graph = parse_requirements(scan_input)
            self.report = build_report_from_graph(
                graph, osv_json, source_label=scan_input)
        # Add the additive explanation layer (model or deterministic). Never
        # touches findings / remediation / verification / PHEI.
        add_explanations(self.report, use_model=self.use_model)
        self.scan_result = normalize_scan(osv_json)
        self._scan_lockfile_hash = hashlib.sha256(
            self._read(scan_input).encode("utf-8")).hexdigest()
        # Feature 1: retain the remediation history for the session. The
        # FIRST scan of a session seeds it with the original plan; a later
        # re-scan keeps the existing history — the plan is never rebuilt
        # from an after-scan report, and applied bumps / the verification
        # result survive a re-scan.
        if self.remediation_history is None:
            self.remediation_history = {
                "plan": (self.report.get("remediation") or {}).get("plan"),
                "baseline_findings_count": self.report.get("findings_count"),
                "created_at": _utc_now(),
                "applied": [],
                "verification": None,
            }
        self.report.setdefault("remediation", {})["history"] = \
            self.remediation_history
        self.progress = "scan complete"
        return self.report

    def _resolve_pyproject_lock(self, manifest: str) -> None:
        """Resolve an uploaded ``pyproject.toml`` to a ``uv.lock`` with
        ``uv lock`` (the package-manager-native resolver RECON-DG already
        uses for remediation).

        Only called when the project has a manifest but neither a lockfile
        nor a pinned requirements file. If resolution fails (no network,
        unresolvable pins, uv missing) a :class:`WorkshopError` explains
        why — dependency data is never invented.
        """
        self.progress = "resolving dependencies (uv lock)…"
        try:
            proc = run_tool_subprocess(
                ["uv", "lock"],
                capture_output=True,
                cwd=os.path.dirname(manifest),
                timeout=300,
            )
        except Exception as exc:
            raise WorkshopError(
                "could not run `uv lock` to resolve pyproject.toml (is uv "
                "installed and on PATH?): " + str(exc)) from exc
        if proc.returncode != 0:
            stderr = (proc.stderr or "").strip()
            raise WorkshopError(
                "`uv lock` could not resolve the dependencies in "
                "pyproject.toml (resolution may need network access). "
                "RECON-DG does not invent dependency data.\n" + stderr)
        generated = os.path.join(os.path.dirname(manifest), "uv.lock")
        if not os.path.exists(generated):
            raise WorkshopError(
                "`uv lock` completed but produced no uv.lock file")
        self.lockfile = generated
        self.lockfile_name = "uv.lock"
        self.pyproject_lock_generated = True
        self.scan_kind = "lockfile"

    # ------------------------------------------------------------------
    # Agent
    # ------------------------------------------------------------------
    def analyze(self) -> dict:
        """Run the bounded agent investigation over the current scan.

        Uses the grounded deterministic investigation policy (the sequence of
        tool calls is never invented by the model).  When the model endpoint is
        configured (``use_model`` and OPENAI_BASE_URL set; the API key is
        optional), the
        model writes the plain-language *narrative* from grounded facts only;
        otherwise the deterministic narrative is used.  The report carries
        ``narrative_source`` (``"model"`` / ``"deterministic"``) and
        ``model_active`` so the dashboard can label provenance.
        """
        if self.scan_result is None:
            raise WorkshopStateError("no scan yet; upload a lockfile and scan first")
        # Build the model client at call time so runtime setting changes (via
        # the in-app settings screen / POST /settings) are picked up. The
        # client reads OPENAI_BASE_URL/OPENAI_MODEL from the environment (the
        # API key is optional); when the endpoint is unset it is simply not
        # configured (deterministic).
        model_client = None
        if self.use_model:
            from src.explanation.local_model import OpenAILocalClient
            model_client = OpenAILocalClient()
        agent = Agent(self.scan_result, max_turns=25, severity_threshold=7.0,
                      model_client=model_client)
        self.agent_report = agent.run()
        return self.agent_report

    # ------------------------------------------------------------------
    # Session Q&A chat (contextual questions over the session facts)
    # ------------------------------------------------------------------
    def _chat_context(self) -> dict:
        """Build the grounded session facts for the chat answer (never invents).

        Assembles everything the model may restate — the scan input, the
        findings and their severity breakdown, the PHEI / systemic scores,
        the remediation plan, the applied changes, and the verification
        result — from the session's real state. Every key is optional; the
        facts renderer omits what is missing instead of fabricating it.
        """
        from src.explanation import chat as _chat_module  # noqa: F401 (lazy)
        ctx: dict = {
            "project_name": self.project_name or "",
            "scan_kind": self.scan_kind,
            "has_scan": self.report is not None,
            "agent_analyzed": self.agent_report is not None,
        }
        if self.report is None:
            return ctx
        report = self.report
        ctx["source_path"] = report.get("scan_source") or report.get("source_path") or ""
        ctx["findings_count"] = report.get("findings_count")
        ctx["high_severity_count"] = report.get("high_severity_count")
        findings = report.get("findings") or []
        # Severity breakdown (reuse the normalizer's label mapping so the
        # chat facts match the dashboard badges exactly).
        breakdown: dict = {}
        for f in findings:
            if not isinstance(f, dict):
                continue
            score = f.get("severity_score")
            if isinstance(score, (int, float)):
                label = severity_label(float(score))
            else:
                label = "unknown"
            breakdown[label] = breakdown.get(label, 0) + 1
        if breakdown:
            ctx["severity_breakdown"] = breakdown
        # Distinct packages affected (a finding's package@version).
        pkgs = set()
        for f in findings:
            if isinstance(f, dict) and f.get("package_name"):
                pkgs.add(str(f["package_name"]))
        if pkgs:
            ctx["package_count"] = len(pkgs)
        # Topology + risk scores (the phei / systemic_risk blocks carry
        # status + score; a None score is rendered as unavailable).
        topo = report.get("topology") or {}
        if topo.get("status"):
            ctx["topology_status"] = str(topo["status"])
        for key in ("phei", "systemic_risk"):
            block = report.get(key)
            if isinstance(block, dict):
                ctx[key] = {"score": block.get("score"),
                            "status": block.get("status")}
        # Highest-severity findings (up to 5, plain one-line summaries).
        top: list = []
        for f in findings[:5]:
            if not isinstance(f, dict):
                continue
            sev = f.get("severity_score")
            label = severity_label(float(sev)) if isinstance(sev, (int, float)) \
                else "unknown"
            top.append(
                "%s@%s — %s (%s severity)%s" % (
                    f.get("package_name", "?"), f.get("version", "?"),
                    f.get("vulnerability_id", "?"), label,
                    ("; fixed in " + ", ".join(f["fixed_versions"]))
                    if f.get("fixed_versions") else ""))
        if top:
            ctx["top_findings"] = top
        # Remediation plan (package-level proposals) — prefer the retained
        # session history's baseline plan over an after-scan report's plan.
        remediation = report.get("remediation") or {}
        history = (self.remediation_history
                   or remediation.get("history") or {})
        plan = history.get("plan") or remediation.get("plan")
        if isinstance(plan, dict):
            pkg_items = []
            for p in plan.get("packages") or []:
                if not isinstance(p, dict):
                    continue
                target = p.get("target_version")
                pkg_items.append(
                    "%s: %s → %s (%d advisories)" % (
                        p.get("package_name", "?"),
                        p.get("installed_version", "?"),
                        target if target else "no stable target",
                        p.get("affected_count", 0)))
            ctx["remediation_packages"] = pkg_items
        # Applied changes (this session) + the latest verification result.
        applied = history.get("applied") or []
        if applied:
            ctx["applied_changes"] = [
                "%s: %s → %s (applied %s)" % (
                    a.get("package_name", "?"),
                    a.get("installed_version", "?"),
                    a.get("target_version", "?"),
                    a.get("applied_at", ""))
                for a in applied if isinstance(a, dict)]
        verification = history.get("verification") \
            or remediation.get("verification")
        if isinstance(verification, dict):
            ctx["verification"] = {
                "status": verification.get("status"),
                "summary": verification.get("summary"),
                "findings_before": verification.get("findings_before"),
                "findings_after": verification.get("findings_after"),
            }
        return ctx

    def chat(self, message: Optional[str]) -> dict:
        """Answer a free-text question about the current session.

        Grounded session facts (from :meth:`_chat_context`) are attached to
        every model request; the model may only restate them. With model
        answers disabled (``use_model=False``), no endpoint configured, or
        any request failure, the deterministic grounded facts are returned
        instead — chat never blocks and never fabricates. The exchange is
        appended to the retained (capped) session history so follow-up
        questions keep their context.
        """
        text = message.strip() if isinstance(message, str) else ""
        if not text:
            raise WorkshopStateError("a question is required")
        # Lazy import mirrors the pipeline import in scan(): keeps the
        # module import graph acyclic.
        from src.explanation.chat import chat_answer
        result = chat_answer(
            text,
            history=self.chat_history,
            context=self._chat_context(),
            model_enabled=self.use_model,
        )
        # Retain the exchange (capped): the most recent messages are the
        # context window; old ones are dropped, never grown without bound.
        self.chat_history.append({"role": "user", "content": text})
        answer = result.get("answer") or ""
        if answer:
            self.chat_history.append({"role": "assistant",
                                      "content": answer})
        if len(self.chat_history) > _CHAT_HISTORY_MAX_MESSAGES:
            self.chat_history = self.chat_history[-_CHAT_HISTORY_MAX_MESSAGES:]
        return result

    # ------------------------------------------------------------------
    # Remediation
    # ------------------------------------------------------------------
    def _graph(self):
        """Parse the working lockfile into a graph (for leaf detection)."""
        from src.parser.lockfile import parse_uv_lock
        if self.lockfile is None:
            return None
        try:
            return parse_uv_lock(self.lockfile, tool="uv")
        except Exception:
            # Leaf detection is a convenience; an unparseable lockfile means
            # the graph is unknown. Fall back to "no graph" (all packages).
            return None

    def propose(self, package: Optional[str] = None) -> Optional[dict]:
        """Pick a single bounded package bump from the baseline scan.

        Returns the proposal dict (package, installed/target versions, clean
        fixed versions, affected advisories) or ``None`` when no package can be
        remediated safely.
        """
        if self.scan_result is None:
            raise WorkshopStateError("no scan yet; upload a lockfile and scan first")
        return pick_remediation(self.scan_result, package=package, graph=self._graph())

    def apply(
        self,
        package: Optional[Union[str, list]],
        target_version: Optional[str] = None,
        approval: Optional[str] = None,
        approve: bool = False,
    ) -> dict:
        """Apply one or more approved package bumps to the working copy.

        ``package`` is a single package name, or a list of package names
        (batch apply). The batch path is required for interdependent packages
        that cannot be bumped individually: e.g. ``requests`` and ``urllib3``
        have cross-version constraints, so bumping either one alone makes the
        lockfile unsatisfiable.  A batch apply updates all selected pins and
        regenerates the lockfile exactly once.

        Approval is explicit and checked by the server (the UI gate is not the
        only one): either the approval text must equal
        ``APPROVED <package>==<target_version>`` (package compared
        case-insensitively, version exact) — for a batch, one such line for
        every package in the batch — or the caller may pass ``approve=True``,
        which is the explicit user confirmation sent by the dashboard's
        "Approve and apply" button. When ``approve`` is False, a matching
        approval text is required. On success the manifest pins are updated,
        the manifest + lockfile are backed up (``.orig``), and the lockfile is
        regenerated via ``uv lock``. If ``uv lock`` fails or cannot be
        launched, the manifest and lockfile are rolled back from the ``.orig``
        backups, so a failed apply never leaves the working copy inconsistent
        (new manifest pin + stale lockfile) and later applies keep working.
        Returns a summary dict.

        Raises :class:`WorkshopError` when there is no manifest, a package has
        no bounded remediation, the target version does not match, the
        approval does not match (when ``approve`` is not set), or ``uv lock``
        fails (the change is rolled back before the error is raised).
        """
        if not approval and not approve:
            raise WorkshopStateError("package, target_version and approval are required")
        if self.manifest is None:
            if self.requirements is not None:
                raise WorkshopStateError(
                    "remediation is unavailable for this upload: RECON-DG "
                    "applies fixes by editing the pinned declarations in a "
                    "uv project (pyproject.toml) and regenerating its "
                    "lockfile. A requirements.txt project has no lockfile "
                    "to regenerate, so RECON-DG never applies guessed "
                    "dependency changes. Upload a project with "
                    "pyproject.toml + uv.lock to enable remediation.")
            raise WorkshopStateError(
                "no manifest uploaded; a manifest (pyproject.toml) is required "
                "to apply a change")
        # Normalize to a list of package names (single name or batch).
        if isinstance(package, str):
            packages = [package]
        elif isinstance(package, (list, tuple)):
            packages = [str(p) for p in package]
        else:
            raise WorkshopStateError("package (a name or list of names) is required")
        if not packages:
            raise WorkshopStateError("package (a name or list of names) is required")

        # Feature 1 guard: a package already applied this session cannot be
        # applied a second time. The manifest pin has moved to the applied
        # version, so re-resolving the stale baseline proposal would fail
        # with an opaque pin mismatch — reject with a clean, actionable
        # state error (400) instead of re-editing the manifest for it.
        history = self.remediation_history
        applied = (history.get("applied")
                   if isinstance(history, dict) else None)
        for a in (applied or []):
            if not isinstance(a, dict):
                continue
            if str(a.get("package_name", "")).lower() not in \
                    {p.lower() for p in packages}:
                continue
            raise WorkshopStateError(
                f"'{a.get('package_name')}' was already applied this "
                f"session ({a.get('installed_version', '?')} -> "
                f"{a.get('target_version', '?')}); it cannot be applied a "
                "second time. Verify the applied state, or reset to start "
                "a new project.")

        # Resolve each package's proposal (scanner-provided targets only).
        proposals = []
        for pkg in packages:
            proposal = self.propose(package=pkg)
            if proposal is None:
                raise WorkshopStateError(
                    f"no bounded remediation for '{pkg}': no clean "
                    "scanner-provided fixed version")
            proposals.append(proposal)

        if len(packages) == 1:
            proposal = proposals[0]
            if not target_version:
                raise WorkshopStateError(
                    "package, target_version and approval are required")
            if proposal["target_version"] != target_version:
                raise WorkshopStateError(
                    f"target version '{target_version}' does not match the proposal "
                    f"'{proposal['target_version']}'")
        elif target_version is not None:
            for proposal in proposals:
                if proposal["target_version"] != target_version:
                    raise WorkshopStateError(
                        f"target version '{target_version}' does not match the proposal "
                        f"for '{proposal['package_name']}' '{proposal['target_version']}'")

        # The approval must match every proposal in the batch: an exact
        # ``APPROVED <pkg>==<version>`` line for each (package compared
        # case-insensitively, version exact). Fails closed on any mismatch.
        # ``approve=True`` (the dashboard's explicit "Approve and apply"
        # confirmation) replaces the text check; the target-version check
        # above still runs against the server-side proposal.
        if not approve:
            for proposal in proposals:
                if not approval_matches(proposal, approval):
                    raise WorkshopStateError(
                        "approval does not match the proposal. Expected exactly: "
                        f"{expected_approval(proposal)!r}")

        manifest_text = self._read(self.manifest)
        # Back up the manifest (and lockfile if present) before any edit so
        # they are always recoverable. Backups sit NEXT TO the real files
        # (the exact paths _rollback_apply restores from), never re-rooted
        # through workdir+basename — that would miss a file nested below
        # the working directory root in an uploaded project tree.
        self._write_to(self._backup_path(self.manifest), manifest_text)
        new_text = manifest_text
        diffs = []
        for proposal in proposals:
            try:
                diff = render_manifest_diff(
                    new_text, proposal["package_name"], proposal["installed_version"],
                    proposal["target_version"])
            except RemediationError as exc:
                # Session-state conflict: the manifest pin no longer matches
                # the baseline plan (a pin was moved or edited since the
                # scan). Answer 400 with an actionable message, never a
                # bare 500.
                raise WorkshopStateError(
                    f"cannot apply: {exc}. The working copy no longer "
                    "matches the baseline plan; re-scan or reset to "
                    "refresh it.") from exc
            diffs.append(diff)
            try:
                new_text = apply_manifest_pin(
                    new_text, proposal["package_name"], proposal["installed_version"],
                    proposal["target_version"])
            except RemediationError as exc:
                # Session-state conflict: the manifest pin no longer matches
                # the baseline plan (a pin was moved or edited since the
                # scan). Answer 400 with an actionable message, never a
                # bare 500.
                raise WorkshopStateError(
                    f"cannot apply: {exc}. The working copy no longer "
                    "matches the baseline plan; re-scan or reset to "
                    "refresh it.") from exc
        self.progress = "applying changes…"
        self._write_to(self.manifest, new_text)

        # Regenerate the lockfile (package-manager-native). The manifest has
        # already been edited above, so a failure here MUST roll the working
        # copy back: leaving the manifest on the new pin while the lockfile
        # still resolves the old one makes every later apply/verify fail
        # against the inconsistent state (the next apply cannot find the pin
        # it expects and rejects the change -> HTTP 500). The .orig backups
        # taken before the edit are the rollback source; they are kept after
        # the rollback so the pre-apply state stays recoverable either way.
        lockregenerated = False
        if self.lockfile is not None and os.path.exists(self.lockfile):
            self._write_to(self._backup_path(self.lockfile),
                           self._read(self.lockfile))
            self.progress = "regenerating lockfile (uv lock)…"
            try:
                proc = run_tool_subprocess(
                    ["uv", "lock"],
                    capture_output=True,
                    cwd=os.path.dirname(self.manifest),
                )
            except OSError as exc:
                # uv missing from PATH / not launchable (e.g. the frozen
                # Windows build on a machine without uv): surface a plain,
                # actionable error instead of an opaque launch failure — and
                # roll the manifest back like any other failed apply.
                self._rollback_apply()
                raise WorkshopError(
                    "`uv lock` could not be launched, so the apply was rolled "
                    "back (manifest and lockfile restored from their .orig "
                    "backups). RECON-DG regenerates lockfiles with uv — make "
                    "sure uv is installed and on PATH.\n" + str(exc)) from exc
            if proc.returncode != 0:
                self._rollback_apply()
                raise WorkshopError(
                    "`uv lock` failed, so the apply was rolled back: the "
                    "manifest and lockfile were restored to their pre-apply "
                    "state (.orig backups kept). The target versions may not "
                    "be resolvable together — interdependent packages often "
                    "need a batch apply.\n"
                    + (proc.stderr or "").strip())
            lockregenerated = True
        else:
            lockregenerated = False

        self.progress = "apply complete"
        # Feature 1: record the applied bumps in the retained session
        # history (the original plan and any verification result stay
        # intact; a later re-scan must not erase this record).
        self._record_applied(proposals)
        if len(packages) == 1:
            proposal = proposals[0]
            return {
                "status": "applied",
                "package": package,
                "installed_version": proposal["installed_version"],
                "target_version": proposal["target_version"],
                "manifest": self.manifest,
                "lockfile": self.lockfile,
                "lockfile_regenerated": lockregenerated,
                "diff": diffs[0],
                "approval": expected_approval(proposal),
            }
        return {
            "status": "applied",
            "package": packages,
            "installed_versions": [p["installed_version"] for p in proposals],
            "target_versions": [p["target_version"] for p in proposals],
            "manifest": self.manifest,
            "lockfile": self.lockfile,
            "lockfile_regenerated": lockregenerated,
            "diff": "\n\n".join(diffs),
            "approval": " ".join(expected_approval(p) for p in proposals),
        }

    def verify(self) -> dict:
        """Re-scan the (possibly updated) working project directory and build the
        before/after report.

        The plan is built from the baseline scan; verification reconciles the
        baseline against the new scan. Returns the report (its
        ``remediation.verification`` carries ``status``, counts and the
        resolution claim).
        """
        if self.lockfile is None:
            if self.requirements is not None:
                raise WorkshopStateError(
                    "verification needs a lockfile to regenerate: RECON-DG "
                    "applies remediation in uv projects (pyproject.toml + "
                    "uv.lock), which a requirements.txt project does not "
                    "have.")
            raise WorkshopStateError("no lockfile to verify")
        if self.baseline_osv is None:
            raise WorkshopStateError("no baseline scan yet; scan first")
        from src.pipeline import build_report, run_osv_scanner
        self.progress = "re-scanning project (verification)…"
        try:
            osv_after = run_osv_scanner(self.workdir, source=True)
        except Exception as exc:
            raise WorkshopError(str(exc)) from exc
        if not isinstance(osv_after, dict):
            raise WorkshopError("osv-scanner did not return a JSON object")
        self.progress = "comparing against baseline…"
        self.report = build_report(
            self.lockfile, osv_after, tool="uv", osv_path=self.lockfile,
            before_osv_json=self.baseline_osv)
        # Re-add the additive explanation layer to the verified report (model
        # or deterministic), matching the baseline scan report.
        add_explanations(self.report, use_model=self.use_model)
        # Feature 1: retain the verification result in the session history
        # (the original plan and the applied record are never erased, and a
        # later re-scan keeps showing this verification).
        self._record_verification()
        verification = self.report.setdefault("remediation", {})
        verification_obj = verification.get("verification")
        if not isinstance(verification_obj, dict):
            verification_obj = {}
            verification["verification"] = verification_obj
        # The before/after counts live in the retained history record;
        # backfill them onto the report's verification object so the
        # verify response is self-contained (status, counts, claim).
        recorded = (self.remediation_history or {}).get("verification") or {}
        for key in ("findings_before", "findings_after"):
            if recorded.get(key) is not None:
                verification_obj[key] = recorded[key]
        verification["history"] = self.remediation_history
        self.scan_result = normalize_scan(osv_after)
        self.progress = "verification complete"
        return self.report

    # ------------------------------------------------------------------
    # Retained session history (Feature 1)
    # ------------------------------------------------------------------
    def _ensure_history(self) -> dict:
        """Return the session history, seeding an empty one if needed.

        The history is normally seeded by the first :meth:`scan`; these
        defensive seeds keep apply/verify recording correct even if they
        are ever reached without a prior scan in the same session.
        """
        if self.remediation_history is None:
            self.remediation_history = {
                "plan": None,
                "baseline_findings_count": None,
                "created_at": _utc_now(),
                "applied": [],
                "verification": None,
            }
        return self.remediation_history

    def _record_applied(self, proposals: list) -> None:
        """Append the just-applied package bumps to the session history."""
        history = self._ensure_history()
        now = _utc_now()
        for proposal in proposals:
            history["applied"].append({
                "package_name": proposal["package_name"],
                "installed_version": proposal["installed_version"],
                "target_version": proposal["target_version"],
                "approval": expected_approval(proposal),
                "applied_at": now,
            })
        if self.report is not None:
            self.report.setdefault("remediation", {})["history"] = history

    def _record_verification(self) -> None:
        """Record the latest verification result in the session history."""
        history = self._ensure_history()
        verification = ((self.report or {}).get("remediation") or {}).get(
            "verification") or {}
        baseline_count = history.get("baseline_findings_count")
        if baseline_count is None and self.baseline_osv is not None:
            try:
                baseline_count = len(
                    normalize_scan(self.baseline_osv).findings)
            except Exception:
                baseline_count = None
        history["verification"] = {
            "verified_at": _utc_now(),
            "status": verification.get("status"),
            "summary": verification.get("summary"),
            "findings_before": baseline_count,
            "findings_after": (self.report or {}).get("findings_count"),
        }
        if self.report is not None:
            self.report.setdefault("remediation", {})["history"] = history

    # ------------------------------------------------------------------
    # Export (Feature 2): the updated working copy as a separate copy
    # ------------------------------------------------------------------
    def export_zip_bytes(self) -> tuple:
        """Build a ZIP of the updated working copy; return ``(bytes, count)``.

        The export is always a SEPARATE copy: the original upload and the
        working copy are never modified. Every entry is placed under one
        top-level folder (``project_name``), so nested GitHub-ZIP layouts
        export with the project root at the top level. RECON-DG temp files
        (``*.orig`` backups), scan reports, caches (``__pycache__`` and
        friends), and virtual environments are excluded; the user's project
        source files are always included.
        """
        if self.lockfile is None and self.manifest is None \
                and self.requirements is None:
            raise WorkshopStateError(
                "no project to export; upload a project first")
        if not os.path.isdir(self.workdir):
            raise WorkshopStateError(
                "no working copy to export; upload a project first")
        root_name = self.project_name or "project"
        buf = io.BytesIO()
        count = 0
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            for dirpath, dirnames, filenames in os.walk(self.workdir):
                # Prune cache / virtual-environment directories in place so
                # os.walk never descends into them.
                dirnames[:] = sorted(
                    d for d in dirnames if d not in _EXPORT_EXCLUDED_DIRS)
                for fn in sorted(filenames):
                    if _export_excluded_file(fn):
                        continue
                    full = os.path.join(dirpath, fn)
                    rel = os.path.relpath(full, self.workdir)
                    zf.write(full, os.path.join(root_name, rel))
                    count += 1
        return buf.getvalue(), count

    def export_default_name(self) -> str:
        """Suggested download / Save-As filename for the export ZIP."""
        return (self.project_name or "project") + ".zip"

    def export_to_path(self, file_path: str) -> dict:
        """Write the export ZIP to ``file_path`` (native Save-As destination).

        Returns a summary dict. The original upload and the working copy
        are never modified — the export is a separate copy.
        """
        if not file_path or not str(file_path).strip():
            raise WorkshopStateError("export destination path is required")
        data, count = self.export_zip_bytes()
        parent = os.path.dirname(os.path.abspath(file_path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(file_path, "wb") as f:
            f.write(data)
        return {
            "status": "exported",
            "path": os.path.abspath(file_path),
            "files": count,
            "bytes": len(data),
            "project_name": self.project_name or "project",
        }

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------
    def _read(self, path: str) -> str:
        # newline="" preserves the original line endings so backups (.orig)
        # and apply round-trips keep the uploaded bytes exactly (no
        # CRLF -> LF normalization).
        with open(path, "r", encoding="utf-8", newline="") as f:
            return f.read()

    def reset(self) -> None:
        """Clear all session state (a fresh workshop)."""
        self.lockfile = None
        self.manifest = None
        self.requirements = None
        self.requirements_name = ""
        self.requirements_files = []
        self.scan_kind = None
        self.pyproject_lock_generated = False
        self.lockfile_name = ""
        self.manifest_name = ""
        self.baseline_osv = None
        self.scan_result = None
        self.report = None
        self.agent_report = None
        self.progress = ""
        self._scan_lockfile_hash = None
        # A reset is a fresh session: the retained remediation history and
        # the export name belong to the previous project and are cleared.
        self.remediation_history = None
        self.project_name = ""
        self.chat_history = []
        # Remove the working copy (and, for a ZIP upload, the full extraction
        # root that contains it) and start a fresh one: the session is truly
        # blank (no leftover files in the isolated working copy).
        shutil.rmtree(
            self._zip_root if self._zip_root is not None else self.workdir,
            ignore_errors=True,
        )
        self.workdir = tempfile.mkdtemp(prefix="recon-dg-workshop-")
        self._zip_root = None

    def snapshot(self) -> dict:
        """A small, serialisable summary of the current session state (for the
        dashboard to know which steps are available)."""
        return {
            "has_lockfile": self.lockfile is not None,
            "has_manifest": self.manifest is not None,
            "has_scan": self.report is not None,
            "has_agent": self.agent_report is not None,
            # Which declaration the session scans and what is available:
            # scanning works for lockfile / requirements / (resolvable)
            # pyproject uploads; remediation needs a manifest (pyproject.toml)
            # because that is the declaration RECON-DG edits and regenerates
            # the lockfile from.
            "scan_kind": self.scan_kind,
            "scan_available": bool(self.lockfile or self.requirements
                                   or self.manifest),
            "remediation_available": self.manifest is not None,
            "requirements_name": self.requirements_name or None,
            "requirements_files": list(self.requirements_files),
        }
