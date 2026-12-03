"""Bounded, approval-gated dependency remediation workflow.

This module orchestrates the *remediation* half of RECON-DG: given a baseline
OSV-Scanner scan and a manifest, propose a single bounded package bump (to a
scanner-provided fixed version), apply it **only after explicit human
approval**, and verify the fix by re-scanning and reconciling the before/after
scans.

Hard rules (the "no invention" + "severity honesty" contract):

* Only scanner-provided fixed versions are ever used as targets.  A git-SHA or
  an absent fixed version is rejected (never "latest"/"best").  A target is the
  highest *clean* fixed version reported by the scanner for the package.
* A manifest is never modified without an explicit, matching approval.  The
  approval must name the exact package and target version from the proposal.
* The original manifest and lockfile are backed up so they are always recoverable.
* A finding is reported ``resolved`` only when the after scan confirms its
  ``(package, version, vulnerability_id)`` key is absent.  Unchanged findings are
  never counted as fixed; a finding persisting at a different version is flagged
  ``regressed``.

The plan / verification helpers reuse the tested, evidence-grounded functions in
``src.agent.agent`` (``build_remediation_plan`` / ``verify_remediation``) so the
report and the dashboard stay consistent with the existing contract.  This module
is pure except for the three subcommands that touch disk / subprocess
(``propose`` writes a proposal file; ``apply`` edits the manifest + lockfile;
``verify`` runs the scanner and writes the report).
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from typing import Any, Optional

from src.agent.agent import build_remediation_plan, verify_remediation
from src.agent.normalizer import normalize_scan, ScanResult
from src.diagnostics import run_tool_subprocess

# A git-SHA is a long (40+) all-lowercase-hex string; real versions are not.
_SHA_RE = re.compile(r"^[0-9a-f]{40,}$")


class RemediationError(Exception):
    """Raised when a remediation step cannot be completed safely."""


# ---------------------------------------------------------------------------
# Version handling (scanner-provided fixed versions only)
# ---------------------------------------------------------------------------
def is_git_sha(version: str) -> bool:
    """True when ``version`` looks like a git SHA (long all-hex), not a version."""
    return bool(_SHA_RE.match(str(version).strip().lower()))


def clean_fixed_versions(fixed_versions) -> list:
    """Return the scanner-provided fixed versions that are real versions.

    Git-SHAs (and blanks) are dropped.  Order is preserved and duplicates are
    collapsed, so the result is deterministic.  Returns ``[]`` when the scanner
    gives no clean fixed version.
    """
    out: list = []
    seen: set = set()
    for v in fixed_versions or []:
        v = str(v).strip()
        if not v or is_git_sha(v):
            continue
        if v not in seen:
            seen.add(v)
            out.append(v)
    return out


def max_version(versions: list) -> Optional[str]:
    """Return the highest version string, using ``packaging`` when available."""
    if not versions:
        return None
    try:
        from packaging.version import Version
        return max(versions, key=Version)
    except Exception:
        # Fallback: plain string max (deterministic; not semver-aware).
        return max(versions)


# ---------------------------------------------------------------------------
# Proposal
# ---------------------------------------------------------------------------
def _leaf_packages(graph) -> Optional[set]:
    """Return the set of leaf package names (depend on nothing), or None if no
    graph is available.

    Edge direction is ``dependency -> dependent``, so a package that only ever
    appears as an edge *source* and never as a *target* depends on nothing.
    """
    if graph is None:
        return None
    sources: set = set()
    targets: set = set()
    for src, tgt in graph.get_edges_list():
        sources.add(src[0])
        targets.add(tgt[0])
    return sources - targets


def pick_remediation(
    scan: ScanResult,
    package: Optional[str] = None,
    graph=None,
) -> Optional[dict]:
    """Pick a single bounded package bump from the baseline scan.

    Returns a proposal dict, or ``None`` when no package can be remediated
    safely (the requested package is unknown, or no package has a clean
    scanner-provided fixed version).

    When ``package`` is omitted, leaf packages (no outgoing dependency edges)
    are preferred — they are the safest single-package bumps — then all packages,
    in deterministic (sorted) order.
    """
    by_pkg: dict = {}
    for f in scan.findings:
        entry = by_pkg.setdefault(
            f.package_name,
            {"version": f.version, "clean": [], "advisories": []},
        )
        entry["clean"].extend(clean_fixed_versions(f.fixed_versions))
        entry["advisories"].append({
            "vulnerability_id": f.vulnerability_id,
            "fixed_versions": list(f.fixed_versions),
            "affected_range": f.vulnerability_spec,
        })
    for entry in by_pkg.values():
        seen = set()
        uniq = []
        for v in entry["clean"]:
            if v not in seen:
                seen.add(v)
                uniq.append(v)
        entry["clean"] = uniq

    if package is not None:
        candidates = [package]
    else:
        leaves = _leaf_packages(graph)
        all_names = sorted(by_pkg.keys())
        if leaves is not None:
            # Leaf packages first (safe), then the rest — deterministic order.
            candidates = [n for n in all_names if n in leaves]
            candidates += [n for n in all_names if n not in leaves]
        else:
            candidates = all_names

    for name in candidates:
        entry = by_pkg.get(name)
        if entry is None:
            continue
        clean = entry["clean"]
        if not clean:
            continue  # no scanner-provided clean fixed version -> reject
        target = max_version(clean)
        if target is None:
            continue
        return {
            "package_name": name,
            "installed_version": entry["version"],
            "target_version": target,
            "clean_fixed_versions": clean,
            "advisories": entry["advisories"],
        }
    return None


def render_manifest_diff(
    manifest_text: str,
    package: str,
    old_version: str,
    new_version: str,
) -> str:
    """Return a unified diff of the manifest change for ``package``.

    Raises :class:`RemediationError` if the pin ``package==old_version`` is not
    found exactly once in the manifest (a missing or ambiguous pin is rejected).
    """
    pattern = re.compile(
        r"(?<![A-Za-z0-9._-])(" + re.escape(package) + r"==)"
        + re.escape(old_version) + r"(?![0-9A-Za-z.\-])",
        re.IGNORECASE,
    )
    matches = list(pattern.finditer(manifest_text))
    if len(matches) != 1:
        raise RemediationError(
            f"expected exactly one '{package}=={old_version}' pin in the "
            f"manifest; found {len(matches)}. Refusing to apply an ambiguous change."
        )
    # Rebuild the text with the version swapped, then diff old vs new.
    new_text = pattern.sub(lambda m: m.group(1) + new_version, manifest_text)
    import difflib
    old_lines = manifest_text.splitlines()
    new_lines = new_text.splitlines()
    diff = list(
        difflib.unified_diff(
            old_lines, new_lines, fromfile="pyproject.toml", tofile="pyproject.toml",
            lineterm="",
        )
    )
    return "\n".join(diff)


def apply_manifest_pin(
    manifest_text: str,
    package: str,
    old_version: str,
    new_version: str,
) -> str:
    """Return the manifest text with the single pin updated.

    Raises :class:`RemediationError` on a missing or ambiguous pin.
    """
    pattern = re.compile(
        r"(?<![A-Za-z0-9._-])(" + re.escape(package) + r"==)"
        + re.escape(old_version) + r"(?![0-9A-Za-z.\-])",
        re.IGNORECASE,
    )
    new_text, n = pattern.subn(lambda m: m.group(1) + new_version, manifest_text)
    if n != 1:
        raise RemediationError(
            f"expected exactly one '{package}=={old_version}' pin in the "
            f"manifest; found {n}. Refusing to apply an ambiguous change."
        )
    return new_text


# ---------------------------------------------------------------------------
# Approval gate
# ---------------------------------------------------------------------------
def expected_approval(proposal: dict) -> str:
    """The exact approval line the user must write: ``APPROVED <pkg>==<version>``."""
    return f"APPROVED {proposal['package_name']}=={proposal['target_version']}"


def approval_matches(proposal: dict, approval_text: Optional[str]) -> bool:
    """True when the approval file contains the exact expected approval line.

    The package name is compared case-insensitively (``PyYAML`` == ``pyyaml``);
    the version must match exactly.  An empty / missing / mismatched approval
    fails closed.
    """
    if not approval_text:
        return False
    expected = expected_approval(proposal).upper()
    for line in approval_text.splitlines():
        if line.strip().upper() == expected:
            return True
    return False


def read_approval(path: str) -> str:
    """Read the approval file; raises :class:`RemediationError` if missing."""
    if not os.path.exists(path):
        raise RemediationError(
            f"approval file not found: {path} (explicit approval is required)"
        )
    with open(path, "r", encoding="utf-8") as f:
        return f.read()


# ---------------------------------------------------------------------------
# Subcommand actions
# ---------------------------------------------------------------------------
def _load_json(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def _write_json(path: str, payload: dict) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)


def cmd_propose(args: argparse.Namespace) -> int:
    """Propose a single bounded package bump; write proposal.json and print the diff."""
    with open(args.manifest, "r", encoding="utf-8") as f:
        manifest_text = f.read()
    scan = normalize_scan(_load_json(args.osv))

    graph = None
    if args.lock:
        from src.parser.lockfile import parse_uv_lock
        graph = parse_uv_lock(args.lock, tool="uv")

    proposal = pick_remediation(scan, package=args.package, graph=graph)
    if proposal is None:
        print(
            "No bounded remediation available: no package has a clean "
            "scanner-provided fixed version (git-SHAs and missing fixed "
            "versions are rejected). Nothing was changed.",
            file=sys.stderr,
        )
        return 1

    proposal["manifest_path"] = args.manifest
    proposal["lockfile_path"] = args.lock or ""
    diff = render_manifest_diff(manifest_text, proposal["package_name"],
                                proposal["installed_version"],
                                proposal["target_version"])
    proposal["diff"] = diff

    _write_json(args.out, proposal)

    print(f"Proposed: {proposal['package_name']} {proposal['installed_version']}"
          f" -> {proposal['target_version']}")
    print(f"  fixes {len(proposal['advisories'])} advisory(ies):")
    for a in proposal["advisories"]:
        print(f"    - {a['vulnerability_id']}  (fixed versions: "
              f"{', '.join(a['fixed_versions']) or 'none reported'})")
    print("\nProposed manifest diff:")
    print(diff)
    print(f"\nWrote proposal: {args.out}")
    print("To apply, write the approval line to an approval file, e.g.:"
          f"\n  echo {expected_approval(proposal)!r} > approval.txt")
    print("  then run: python -m src.remediation apply "
          f"--proposal {args.out} --approval approval.txt")
    return 0


def cmd_apply(args: argparse.Namespace) -> int:
    """Apply the proposed pin after verifying explicit approval."""
    proposal = _load_json(args.proposal)
    approval_text = read_approval(args.approval)
    if not approval_matches(proposal, approval_text):
        raise RemediationError(
            "approval does not match the proposal. Expected exactly: "
            f"{expected_approval(proposal)!r}. Refusing to apply."
        )

    with open(proposal["manifest_path"], "r", encoding="utf-8") as f:
        manifest_text = f.read()

    # Back up the manifest and lockfile (recoverable originals).
    manifest_backup = proposal["manifest_path"] + ".orig"
    with open(manifest_backup, "w", encoding="utf-8") as f:
        f.write(manifest_text)
    print(f"Backed up manifest: {manifest_backup}")

    new_text = apply_manifest_pin(
        manifest_text,
        proposal["package_name"],
        proposal["installed_version"],
        proposal["target_version"],
    )
    with open(proposal["manifest_path"], "w", encoding="utf-8") as f:
        f.write(new_text)
    print(f"Updated manifest: {proposal['manifest_path']} "
          f"({proposal['package_name']} {proposal['installed_version']} "
          f"-> {proposal['target_version']})")

    # Regenerate the lockfile (package-manager-native).
    lock = proposal.get("lockfile_path")
    if lock and os.path.exists(lock):
        lock_backup = lock + ".orig"
        with open(lock_backup, "w", encoding="utf-8") as f:
            f.write(open(lock, "r", encoding="utf-8").read())
        print(f"Backed up lockfile: {lock_backup}")
        # uv 0.12.17: `uv lock` always writes uv.lock in the project root, so
        # run it in the lockfile's directory without a path flag.
        proc = run_tool_subprocess(
            ["uv", "lock"],
            capture_output=True, cwd=os.path.dirname(os.path.abspath(lock))
            or ".",
        )
        if proc.returncode != 0:
            raise RemediationError(
                "uv lock failed; the manifest was updated but the lockfile was "
                "not regenerated. Restore from the .orig backups if needed.\n"
                + proc.stderr.strip()
            )
        print("Regenerated lockfile via: uv lock")
    else:
        print("No lockfile present; only the manifest was updated.")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    """Re-scan the (new) lockfile and build the report with before/after verification."""
    from src.pipeline import build_report

    if args.osv_after:
        osv_after = _load_json(args.osv_after)
        print(f"Using after-scan file: {args.osv_after}")
    else:
        print(f"running: osv-scanner scan {args.lock} --format json")
        osv_after = _run_scanner(args.lock)

    report = build_report(
        args.lock,
        osv_after,
        tool="uv",
        osv_path=args.osv_after or "",
        before_osv_json=_load_json(args.before_osv) if args.before_osv else None,
    )
    _write_json(args.report, report)

    v = report.get("remediation", {}).get("verification", {})
    print(f"report: {args.report}")
    print(f"verification status: {v.get('status')}")
    if v.get("status") == "verified":
        s = v.get("summary", {})
        print(f"  new={s.get('new_count')} resolved={s.get('resolved_count')} "
              f"unchanged={s.get('unchanged_count')} regressed={s.get('regression_count')}")
    return 0


def _run_scanner(lockfile: str) -> dict:
    """Run osv-scanner on the lockfile and return the parsed JSON."""
    from src.pipeline import run_osv_scanner
    return run_osv_scanner(lockfile)


def main(argv: Optional[list] = None) -> int:
    ap = argparse.ArgumentParser(
        description="RECON-DG bounded, approval-gated dependency remediation workflow.")
    sub = ap.add_subparsers(dest="command", required=True)

    # propose
    p = sub.add_parser("propose", help="Propose a single bounded package bump.")
    p.add_argument("--manifest", required=True, help="Path to pyproject.toml")
    p.add_argument("--osv", required=True, help="Path to baseline OSV-Scanner JSON")
    p.add_argument("--lock", default=None, help="Optional lockfile (for leaf detection)")
    p.add_argument("--package", default=None, help="Package to remediate (default: auto)")
    p.add_argument("--out", default="proposal.json", help="Output proposal path")
    p.set_defaults(func=cmd_propose)

    # apply
    a = sub.add_parser("apply", help="Apply the proposed pin after approval.")
    a.add_argument("--proposal", required=True, help="Path to proposal.json")
    a.add_argument("--approval", required=True, help="Path to approval file")
    a.set_defaults(func=cmd_apply)

    # verify
    v = sub.add_parser("verify", help="Re-scan and build the verified report.")
    v.add_argument("--lock", required=True, help="Path to the (new) uv.lock")
    v.add_argument("--before-osv", required=True, help="Path to baseline OSV-Scanner JSON")
    v.add_argument("--osv-after", default=None, help="Optional after-scan JSON (skip rescan)")
    v.add_argument("--report", default="report.json", help="Output report path")
    v.set_defaults(func=cmd_verify)

    args = ap.parse_args(argv)
    try:
        return args.func(args)
    except RemediationError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
