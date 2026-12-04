"""End-to-end topology -> risk pipeline for the RECON-DG demo.

Flow::

    uv.lock (known topology)  +  osvscan.json (real OSV-Scanner findings)
        -> parse_uv_lock()                 (graph with verified edges + provenance)
        -> osv_normalizer.normalize()      (findings, counts, base report)
        -> build_topology_report()         (PHEI topology-only + systemic severity-aware)
        -> report.json                     (additive; served by src.web dashboard)

Reproducible, package-manager-native source (the same ``uv.lock`` feeds BOTH the
graph and the OSV scan, so graph and scan use the identical resolved versions)::

    # 1. resolve the controlled project to a lockfile (package-manager-native)
    cd examples/controlled-project && uv lock

    # 2. scan that SAME lockfile (graph + scan share resolved versions)
    osv-scanner scan uv.lock --format json > /tmp/osvscan.json

    # 3. build the additive report
    python -m src.pipeline --lock uv.lock --osv /tmp/osvscan.json --report /tmp/report.json

    # 4. view it
    python -m src.web --report /tmp/report.json
"""

from __future__ import annotations

import argparse
import json
import sys

from src.parser.lockfile import parse_uv_lock
from src.reporter.topology_report import build_topology_report
from src.web.osv_normalizer import normalize
from src.diagnostics import log_subprocess_failure, run_tool_subprocess


def run_osv_scanner(target: str, timeout_s: int = 180, source: bool = False) -> dict:
    """Run osv-scanner and return the parsed JSON.

    ``target`` is a lockfile path by default (``osv-scanner scan <lockfile>``).
    When ``source`` is True, ``target`` is a project directory and the scan runs
    in source mode (``osv-scanner scan source <dir>``), so a lockfile and an
    optional manifest are scanned together. Source mode is the portable path:
    some osv-scanner builds reject a bare lockfile path, while it always finds
    the lockfile by its name regardless of the exact filename.

    A return code of 1 means "findings present" (not an error); 0 means clean.
    Any other code is treated as a failure.
    """
    args = ["osv-scanner", "scan"]
    if source:
        args.append("source")
    args += [target, "--format", "json"]
    try:
        proc = run_tool_subprocess(args, capture_output=True, timeout=timeout_s)
    except Exception as exc:
        log_subprocess_failure("osv-scanner", args, error=exc)
        raise RuntimeError(f"osv-scanner failed to run: {exc}") from exc
    if proc.returncode not in (0, 1):
        log_subprocess_failure("osv-scanner", args, proc=proc)
        raise RuntimeError(
            f"osv-scanner failed (exit {proc.returncode}):\n{proc.stderr.strip()}"
        )
    return json.loads(proc.stdout)


def build_report(
    lockfile: str,
    osv_json: dict,
    tool: str = "uv",
    osv_path: str = "",
    before_osv_json: dict | None = None,
) -> dict:
    """Parse the lockfile, attach findings, compute scores, return the report.

    The report always carries a ``remediation`` section (``plan`` +
    ``verification``) built from scanner-provided evidence:

    * ``before_osv_json`` is ``None`` (baseline report): the plan is built from
      the current scan and verification is ``not_run`` (no after scan, so no
      resolution claim is made).
    * ``before_osv_json`` is provided (post-remediation report): the plan is
      built from the baseline (before) scan and verification reconciles the
      baseline against the current (after) scan.
    """
    graph = parse_uv_lock(lockfile, tool=tool)
    return build_report_from_graph(
        graph, osv_json,
        source_label=osv_path or lockfile,
        before_osv_json=before_osv_json,
    )


def build_report_from_graph(
    graph,
    osv_json: dict,
    source_label: str = "",
    before_osv_json: dict | None = None,
) -> dict:
    """Build the report from an already-parsed dependency graph.

    Used when the graph does not come from a lockfile -- e.g. a pinned
    ``requirements.txt`` inventory (``src.parser.parser.parse_requirements``)
    whose ``edge_availability`` is ``"unavailable"`` by contract: PHEI stays
    unavailable and no score is fabricated, while the scanner findings remain
    authoritative. Same additive contract as :func:`build_report`.
    """
    # Reuse the OSV findings already in osv_json (avoids re-reading a file and
    # keeps graph + scan on the identical resolved versions).
    base_report = _normalize_from_json(osv_json, source_label=source_label)
    # build_topology_report re-attaches the same raw findings to the graph
    # (scanner output is authoritative; graph + scan share the input's
    # resolved versions).
    report = build_topology_report(base_report, graph, osv_json)
    report["remediation"] = _build_remediation(osv_json, before_osv_json)
    return report


def _build_remediation(osv_json: dict, before_osv_json: dict | None) -> dict:
    """Build the ``remediation`` section (plan + verification) for a report.

    Reuses the tested, evidence-grounded helpers from ``src.agent.agent``.  The
    plan is always built from baseline findings; verification is reconciled
    against the after scan only when a before (baseline) scan is supplied.
    """
    from src.agent.agent import build_remediation_plan, verify_remediation
    from src.agent.normalizer import normalize_scan

    current_scan = normalize_scan(osv_json)
    if before_osv_json is None:
        # Baseline: plan from the current scan, no after scan -> not_run.
        plan = build_remediation_plan(current_scan)
        verification = verify_remediation(current_scan, plan, after_scan=None)
    else:
        # Post-remediation: plan from the baseline, verify baseline -> current.
        before_scan = normalize_scan(before_osv_json)
        plan = build_remediation_plan(before_scan)
        verification = verify_remediation(
            before_scan, plan, after_scan=current_scan)
    return {"plan": plan, "verification": verification}


def _normalize_from_json(osv_json: dict, source_label: str) -> dict:
    """Normalize an in-memory OSV-Scanner dict (mirrors osv_normalizer.normalize).

    ``osv_normalizer.normalize`` reads from a path; here we already hold the
    parsed dict. We write it to a temp file so the well-tested normalize() is
    reused unchanged rather than duplicated.
    """
    import tempfile
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tf:
        json.dump(osv_json, tf)
        tmp_path = tf.name
    try:
        report = normalize(tmp_path)
    finally:
        import os
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
    report["scan_source"] = source_label
    return report


def main(argv: list | None = None) -> int:
    ap = argparse.ArgumentParser(description="RECON-DG topology -> risk pipeline.")
    ap.add_argument("--lock", required=True, help="Path to the uv.lock file")
    ap.add_argument("--osv", default=None,
                    help="Path to OSV-Scanner JSON (from 'osv-scanner scan <lock> --format json'). "
                         "If omitted, runs osv-scanner on --lock automatically.")
    ap.add_argument("--report", default="report.json", help="Output report path")
    ap.add_argument("--tool", default="uv", help="Tool identifier for provenance")
    args = ap.parse_args(argv)

    if args.osv:
        with open(args.osv, encoding="utf-8") as f:
            osv_json = json.load(f)
    else:
        print(f"running: osv-scanner scan {args.lock} --format json", file=sys.stderr)
        osv_json = run_osv_scanner(args.lock)

    report = build_report(args.lock, osv_json, tool=args.tool, osv_path=args.osv or "")

    with open(args.report, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)

    topo = report["topology"]
    phei = report["phei"]
    systemic = report["systemic_risk"]

    print(f"report: {args.report}")
    print(f"topology: {topo['status']} "
          f"({len(topo['edges'])} edges; source {report['source_path'] or 'n/a'})")
    print(f"findings: {report['findings_count']} "
          f"(high/critical {report['high_severity_count']})")
    _print("PHEI (topology-only)", phei)
    _print("Systemic risk (severity-aware)", systemic)
    return 0


def _print(label: str, block: dict) -> None:
    score = block["score"]
    shown = "unavailable" if score is None else f"{score:.3f}"
    print(f"{label}: {shown}  (status={block['status']})")


if __name__ == "__main__":
    sys.exit(main())
