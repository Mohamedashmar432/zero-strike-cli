from __future__ import annotations

import json
from pathlib import Path

from src.scanners.base import BaseScanner
from src.schemas.finding import RawFinding
from src.utils.logger import get_logger

logger = get_logger(__name__)

_SEVERITY_MAP = {
    "CRITICAL": "CRITICAL",
    "HIGH": "HIGH",
    "MODERATE": "MEDIUM",
    "MEDIUM": "MEDIUM",
    "LOW": "LOW",
}


class OSVScanner(BaseScanner):
    name = "osv-scanner"

    def _run(self, repo_path: Path) -> list[RawFinding]:
        repo_path = repo_path.resolve()   # absolute path required
        # OSV-scanner 1.4+ uses a `scan` subcommand; older versions don't.
        # Try the modern syntax first, fall back to legacy if it fails.
        result = self._execute(
            ["osv-scanner", "scan", "--format", "json", "--recursive", str(repo_path)],
            cwd=repo_path,
        )

        # If the `scan` subcommand is unknown (older osv-scanner), retry with legacy syntax
        if result.returncode not in (0, 1) and (
            "unknown command" in result.stderr.lower()
            or "flag provided but not defined" in result.stderr.lower()
            or not result.stdout.strip()
        ):
            logger.debug("Retrying OSV-scanner with legacy syntax (no 'scan' subcommand)")
            result = self._execute(
                ["osv-scanner", "--format", "json", "--recursive", str(repo_path)],
                cwd=repo_path,
            )

        # rc=127 = OSV-scanner "ScanFailed" — typically means no lockfiles/manifests found
        if result.returncode == 127:
            logger.info(
                "OSV-scanner found no dependency manifests in %s "
                "(no requirements.txt / package.json / go.mod etc.). "
                "This is expected for repos without explicit dependency files.",
                repo_path,
            )
            return []

        if result.returncode > 1:
            logger.error(
                "OSV-scanner exited with error (rc=%d).\nstderr: %s\nstdout: %s",
                result.returncode,
                result.stderr[:400],
                result.stdout[:200],
            )
            return []

        if result.stderr.strip():
            logger.debug("OSV-scanner stderr: %s", result.stderr[:300])

        raw = result.stdout.strip()
        if not raw:
            return []

        json_start = raw.find("{")
        if json_start == -1:
            logger.warning("OSV-scanner stdout has no JSON. Raw: %s", raw[:200])
            return []

        try:
            data = json.loads(raw[json_start:])
        except json.JSONDecodeError as exc:
            logger.error("OSV-scanner JSON parse failed: %s\nRaw: %s", exc, raw[:300])
            return []

        findings: list[RawFinding] = []
        for result_item in data.get("results", []):
            for package in result_item.get("packages", []):
                pkg_name = package.get("package", {}).get("name", "unknown")
                pkg_version = package.get("package", {}).get("version", "")
                for vuln in package.get("vulnerabilities", []):
                    raw_sev = vuln.get("database_specific", {}).get("severity", "MEDIUM").upper()
                    severity = _SEVERITY_MAP.get(raw_sev, "MEDIUM")

                    # Collect all fixed versions from affected ranges
                    fixed_versions: list[str] = []
                    for affected in vuln.get("affected", []):
                        for rng in affected.get("ranges", []):
                            for event in rng.get("events", []):
                                fv = event.get("fixed")
                                if fv and fv not in fixed_versions:
                                    fixed_versions.append(fv)

                    summary = vuln.get("summary", "")
                    if fixed_versions:
                        fix_note = f" Fix: upgrade {pkg_name} to {fixed_versions[0]}."
                        description = f"{summary}{fix_note}"
                    else:
                        description = summary

                    findings.append(RawFinding(
                        scanner=self.name,
                        severity=severity,
                        title=f"{vuln.get('id', 'Unknown')} in {pkg_name}@{pkg_version}",
                        description=description,
                        file=result_item.get("source", {}).get("path", ""),
                        line=None,
                    ))
        return findings
