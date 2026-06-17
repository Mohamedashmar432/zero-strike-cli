from __future__ import annotations

import json
from pathlib import Path

from src.scanners.base import BaseScanner
from src.schemas.finding import RawFinding
from src.utils.logger import get_logger

logger = get_logger(__name__)


class GitleaksScanner(BaseScanner):
    name = "gitleaks"

    def _run(self, repo_path: Path) -> list[RawFinding]:
        repo_path = repo_path.resolve()   # absolute path required

        # Always use --no-git: we want to scan the current filesystem (SAST mode),
        # not git history. Git-history mode misses gitignored files and uncommitted
        # changes, which is where secrets in config files commonly live.
        cmd = [
            "gitleaks",
            "detect",
            "--source", str(repo_path),
            "--report-format", "json",
            "--no-git",
            "--exit-code", "1",
        ]

        result = self._execute(cmd, cwd=repo_path)

        if result.returncode > 1:
            logger.error(
                "Gitleaks exited with error (rc=%d).\nstderr: %s",
                result.returncode,
                result.stderr[:500],
            )
            return []

        if result.stderr.strip():
            logger.debug("Gitleaks stderr: %s", result.stderr[:300])

        raw = result.stdout.strip()
        if not raw:
            return []

        # Gitleaks sometimes outputs a JSON array directly or wraps in an object
        json_start = raw.find("[") if raw.startswith("[") else raw.find("{")
        if json_start == -1:
            logger.warning("Gitleaks stdout contains no JSON. Raw: %s", raw[:200])
            return []
        raw = raw[json_start:]

        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            logger.error("Gitleaks JSON parse failed: %s\nRaw: %s", exc, raw[:300])
            return []

        items = data if isinstance(data, list) else data.get("leaks", [])
        findings: list[RawFinding] = []
        for item in items:
            findings.append(RawFinding(
                scanner=self.name,
                severity="CRITICAL",
                title=f"Secret detected: {item.get('RuleID', item.get('ruleid', 'unknown'))}",
                description=item.get("Description", item.get("description", "")),
                file=item.get("File", item.get("file", "")),
                line=item.get("StartLine", item.get("startLine")),
            ))
        return findings
