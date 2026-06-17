from __future__ import annotations

import subprocess
from abc import ABC, abstractmethod
from pathlib import Path

from src.schemas.finding import RawFinding
from src.utils.logger import get_logger

logger = get_logger(__name__)


class BaseScanner(ABC):
    name: str = ""

    def scan(self, repo_path: Path, scan_id: str = "") -> list[RawFinding]:
        from src.utils.path_utils import relativize_path
        _log = get_logger(__name__, scan_id)
        _log.info("Starting %s scanner on %s", self.name, repo_path)
        findings = self._run(repo_path)
        for f in findings:
            f.file = relativize_path(f.file, repo_path)
        _log.info("%s scanner found %d findings", self.name, len(findings))
        return findings

    @abstractmethod
    def _run(self, repo_path: Path) -> list[RawFinding]:
        ...

    def _execute(self, cmd: list[str], cwd: Path) -> subprocess.CompletedProcess:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",   # scanners output UTF-8; Windows default (cp1252) can't decode it
            errors="replace",   # replace undecodable bytes with ? rather than crashing
            cwd=str(cwd),
            timeout=300,
        )
        if result.returncode not in (0, 1) and result.stderr.strip():
            logger.warning(
                "%s exited rc=%d. stderr: %s",
                self.name or cmd[0],
                result.returncode,
                result.stderr[:400],
            )
        return result
