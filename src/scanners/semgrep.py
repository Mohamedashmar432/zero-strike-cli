from __future__ import annotations

import json
import os
from pathlib import Path

from src.scanners.base import BaseScanner
from src.schemas.finding import RawFinding
from src.utils.logger import get_logger

logger = get_logger(__name__)


def _semgrep_logged_in() -> bool:
    """Return True if the user has run `semgrep login` and a token is stored."""
    candidates = [
        Path.home() / ".semgrep" / "settings.yml",
        # Windows AppData path used by newer Semgrep versions
        Path(os.environ.get("LOCALAPPDATA", "")) / "semgrep" / "semgrep" / "settings.yml",
    ]
    for path in candidates:
        try:
            if path.exists():
                content = path.read_text(encoding="utf-8", errors="ignore")
                if "api_token:" in content:
                    token_part = content.split("api_token:")[-1].strip().split()[0]
                    return len(token_part) > 10 and token_part not in ("null", "~", "")
        except OSError:
            pass
    return False

# Semgrep < 1.0 uses ERROR/WARNING/INFO; Semgrep >= 1.0 also emits HIGH/MEDIUM/LOW/CRITICAL directly.
_SEVERITY_MAP: dict[str, str] = {
    "CRITICAL": "CRITICAL",
    "ERROR":    "HIGH",
    "HIGH":     "HIGH",
    "WARNING":  "MEDIUM",
    "MEDIUM":   "MEDIUM",
    "LOW":      "LOW",
    "INFO":     "INFO",
}

# ── Free rule packs (no login required) ──────────────────────────────────────
# These are stable Semgrep community packs. All free, no account needed.
# ~600+ rules combined vs ~340 from --config auto.
_BASE_CONFIGS = [
    "p/default",
    "p/security-audit",
    "p/owasp-top-ten",
    "p/cwe-top-25",
    "p/secrets",
    "p/command-injection",
    "p/sql-injection",
    "p/xss",
]

# Language-specific rule packs added when tech stack is known
_LANG_CONFIGS: dict[str, list[str]] = {
    "python":                ["p/python", "p/flask", "p/django"],
    "javascript":            ["p/javascript", "p/nodejs"],
    "javascript/typescript": ["p/javascript", "p/typescript", "p/nodejs", "p/react"],
    "typescript":            ["p/typescript", "p/react"],
    "java":                  ["p/java", "p/spring"],
    "go":                    ["p/golang"],
    ".net":                  ["p/csharp"],
    "php":                   ["p/php"],
    "ruby":                  ["p/ruby"],
}


def _build_configs(language: str | None) -> list[str]:
    configs = list(_BASE_CONFIGS)
    if language:
        lang_lower = language.lower()
        for key, extra in _LANG_CONFIGS.items():
            if key in lang_lower or lang_lower in key:
                for cfg in extra:
                    if cfg not in configs:
                        configs.append(cfg)
                break
    return configs


class SemgrepScanner(BaseScanner):
    name = "semgrep"

    def __init__(self, language: str | None = None) -> None:
        self._language = language

    def _run(self, repo_path: Path) -> list[RawFinding]:
        repo_path = repo_path.resolve()   # must be absolute — Semgrep rejects relative paths
        cmd = ["semgrep", "--json", "--timeout", "60"]

        logged_in = _semgrep_logged_in()
        if logged_in:
            # Logged-in users: --config auto downloads their full account ruleset
            # (community + any configured policies). Do NOT add --metrics=off here —
            # auto requires the metrics endpoint to resolve which rules to download.
            cmd.extend(["--config", "auto"])
            logger.info("Semgrep: using --config auto (logged in — full account ruleset)")
        else:
            configs = _build_configs(self._language)
            for cfg in configs:
                cmd.extend(["--config", cfg])
            logger.info(
                "Semgrep: using %d free rule packs (%s%s). "
                "Run 'semgrep login' for full ruleset.",
                len(configs),
                ", ".join(configs[:3]),
                f" +{len(configs)-3} more" if len(configs) > 3 else "",
            )

        cmd.append(str(repo_path))

        result = self._execute(cmd, cwd=repo_path)

        # returncode 0 = no findings, 1 = findings found, 2 = internal error
        if result.returncode == 2:
            logger.error(
                "Semgrep exited with error (rc=2).\nstderr: %s\nstdout: %s",
                result.stderr[:500],
                result.stdout[:200],
            )
            return []

        if result.stderr.strip():
            logger.debug("Semgrep stderr: %s", result.stderr[:300])

        if not result.stdout.strip():
            logger.warning(
                "Semgrep produced no stdout. stderr: %s",
                result.stderr[:300],
            )
            return []

        # Semgrep sometimes prepends non-JSON warning lines before the JSON blob
        stdout = result.stdout.strip()
        json_start = stdout.find("{")
        if json_start == -1:
            logger.warning("Semgrep stdout has no JSON. Raw: %s", stdout[:200])
            return []
        stdout = stdout[json_start:]

        try:
            data = json.loads(stdout)
        except json.JSONDecodeError as exc:
            logger.error("Semgrep JSON parse failed: %s\nRaw: %s", exc, stdout[:300])
            return []

        for err in data.get("errors", []):
            msg = err.get("message", str(err))
            # Rule pack not found is a soft error — log as warning, not error
            if "No rules found" in msg or "not found" in msg.lower():
                logger.warning("Semgrep rule pack unavailable (skipping): %s", msg[:120])
            else:
                logger.warning("Semgrep rule error: %s", msg[:120])

        findings: list[RawFinding] = []
        for item in data.get("results", []):
            extra = item.get("extra", {})
            raw_sev = (extra.get("severity") or "INFO").upper()
            severity = _SEVERITY_MAP.get(raw_sev, "INFO")
            findings.append(RawFinding(
                scanner=self.name,
                severity=severity,
                title=item.get("check_id", "Unknown rule"),
                description=extra.get("message", ""),
                file=item.get("path", ""),
                line=item.get("start", {}).get("line"),
            ))

        return findings
