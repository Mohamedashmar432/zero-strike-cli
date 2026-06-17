from __future__ import annotations

from pathlib import Path

from src.scanners.config_secrets import ConfigSecretScanner
from src.scanners.gitleaks import GitleaksScanner
from src.scanners.osv import OSVScanner
from src.scanners.semgrep import SemgrepScanner
from src.schemas.finding import RawFinding
from src.schemas.tech_stack import TechStack

# Max findings returned per scanner to keep LLM context manageable.
# Findings are severity-sorted so CRITICAL/HIGH are always included first.
_MAX_FINDINGS_PER_SCANNER = 50

_SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


def _prioritize(findings: list[RawFinding], limit: int) -> list[RawFinding]:
    """Return up to `limit` findings, CRITICAL/HIGH first."""
    return sorted(findings, key=lambda f: _SEVERITY_ORDER.get(f.severity, 9))[:limit]


class ScannerTools:
    """Wraps the existing scanner classes as callable agent tools.

    repo_path and tech_stack are bound at construction time.
    tech_stack enables language-specific Semgrep rule packs.
    max_findings caps results per scanner to protect local-model context windows.
    """

    def __init__(
        self,
        repo_path: Path,
        max_findings: int = _MAX_FINDINGS_PER_SCANNER,
        tech_stack: TechStack | None = None,
    ) -> None:
        self._repo_path = repo_path
        self._max = max_findings
        language = tech_stack.language if tech_stack else None
        self._semgrep = SemgrepScanner(language=language)
        self._gitleaks = GitleaksScanner()
        self._osv = OSVScanner()
        self._config_secrets = ConfigSecretScanner()

    def run_semgrep(self) -> dict:
        try:
            findings = self._semgrep.scan(self._repo_path)
            total = len(findings)
            trimmed = _prioritize(findings, self._max)
            result = {
                "scanner": "semgrep",
                "total_found": total,
                "returned": len(trimmed),
                "findings": [f.model_dump() for f in trimmed],
            }
            if total > self._max:
                result["note"] = (
                    f"Showing top {self._max} of {total} findings by severity. "
                    "CRITICAL and HIGH findings are included first."
                )
            return result
        except Exception as exc:
            return {"scanner": "semgrep", "error": str(exc), "findings": []}

    def run_gitleaks(self) -> dict:
        try:
            findings = self._gitleaks.scan(self._repo_path)
            total = len(findings)
            trimmed = _prioritize(findings, self._max)
            return {
                "scanner": "gitleaks",
                "total_found": total,
                "returned": len(trimmed),
                "findings": [f.model_dump() for f in trimmed],
            }
        except Exception as exc:
            return {"scanner": "gitleaks", "error": str(exc), "findings": []}

    def run_osv_scanner(self) -> dict:
        try:
            findings = self._osv.scan(self._repo_path)
            total = len(findings)
            trimmed = _prioritize(findings, self._max)
            return {
                "scanner": "osv-scanner",
                "total_found": total,
                "returned": len(trimmed),
                "findings": [f.model_dump() for f in trimmed],
            }
        except Exception as exc:
            return {"scanner": "osv-scanner", "error": str(exc), "findings": []}

    def run_config_secrets(self) -> dict:
        try:
            findings = self._config_secrets.scan(self._repo_path)
            total = len(findings)
            trimmed = _prioritize(findings, self._max)
            return {
                "scanner": "config-secrets",
                "total_found": total,
                "returned": len(trimmed),
                "findings": [f.model_dump() for f in trimmed],
            }
        except Exception as exc:
            return {"scanner": "config-secrets", "error": str(exc), "findings": []}
