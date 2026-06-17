from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from src.scanners.base import BaseScanner
from src.scanners.config_secrets import ConfigSecretScanner
from src.scanners.gitleaks import GitleaksScanner
from src.scanners.osv import OSVScanner
from src.scanners.semgrep import SemgrepScanner
from src.schemas.finding import RawFinding
from src.utils.logger import get_logger

logger = get_logger(__name__)

_DEFAULT_SCANNERS: list[BaseScanner] = [
    SemgrepScanner(),
    GitleaksScanner(),
    OSVScanner(),
    ConfigSecretScanner(),
]


class ScannerRunner:
    def __init__(self, scanners: list[BaseScanner] | None = None) -> None:
        self._scanners = scanners if scanners is not None else _DEFAULT_SCANNERS

    def run_all(self, repo_path: Path, scan_id: str = "") -> list[RawFinding]:
        _log = get_logger(__name__, scan_id)
        all_findings: list[RawFinding] = []
        scanner_names = [s.name for s in self._scanners]
        _log.info("Running %d scanners in parallel: %s", len(self._scanners), scanner_names)

        with ThreadPoolExecutor(max_workers=len(self._scanners)) as executor:
            futures = {
                executor.submit(s.scan, repo_path, scan_id): s.name
                for s in self._scanners
            }
            for future in as_completed(futures):
                scanner_name = futures[future]
                try:
                    findings = future.result()
                    _log.info("%s returned %d findings", scanner_name, len(findings))
                    all_findings.extend(findings)
                except Exception as exc:
                    _log.error("Scanner %s failed: %s", scanner_name, exc)

        return all_findings
