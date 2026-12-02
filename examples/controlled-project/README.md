# RECON-DG Example Project

A small, fully resolved dependency tree with **known CVEs**, used to exercise
the full RECON-DG flow: scan → dependency graph → risk report → dashboard.

The dependency versions are intentionally old so the scanner finds real,
scanner-verified vulnerabilities:

| Package   | Version   |
|-----------|-----------|
| PyYAML    | 5.1       |
| requests  | 2.28.0    |
| urllib3   | 1.21.1    |

## How to load it in the app

1. Download and extract this archive (or use the ZIP directly).
2. In the RECON-DG dashboard, use the **Upload project** step and select the
   `controlled-project` folder (or this ZIP).
3. The app picks up `uv.lock` (lockfile) and `pyproject.toml` (manifest)
   automatically — no other configuration is needed.
4. Run the scan to see the dependency graph and risk report, then use the
   remediation step to see suggested fixes.

This project contains no application code — it exists purely to produce a
deterministic, scanner-verified set of findings for demonstrations and testing.
