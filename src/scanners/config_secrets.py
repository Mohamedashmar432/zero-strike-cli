"""Config-file secret scanner.

Walks the repository looking for JSON, YAML, XML, properties and other config
files, then applies regex patterns to detect Azure connection strings, embedded
passwords, API keys, private keys, and other secrets.

Why this scanner exists
-----------------------
Semgrep's p/secrets pack targets source code, not structured config files.
Gitleaks covers many patterns but its default ruleset has gaps around Azure SQL,
Service Bus, and Cosmos DB connection strings embedded in JSON.  OSV Scanner
only checks dependency manifests for known CVEs — it never inspects config files.
This scanner fills that gap.
"""
from __future__ import annotations

import re
from pathlib import Path

from src.scanners.base import BaseScanner
from src.schemas.finding import RawFinding
from src.utils.logger import get_logger

logger = get_logger(__name__)

# ── Directories to skip ───────────────────────────────────────────────────────

_SKIP_DIRS: frozenset[str] = frozenset({
    "node_modules", ".git", ".venv", "venv", "env", ".env",
    "__pycache__", ".pytest_cache", "bin", "obj", "dist", "build",
    "packages", ".nuget", "target", ".gradle", ".idea", ".vs",
})

# ── Config file extensions ────────────────────────────────────────────────────

_CONFIG_EXTENSIONS: frozenset[str] = frozenset({
    ".json", ".yaml", ".yml", ".xml",
    ".env", ".config", ".properties", ".ini", ".toml", ".cfg",
})

# ── Secret detection rules ────────────────────────────────────────────────────
# Each rule is (compiled_pattern, rule_name, severity).
# Patterns use re.I where case-insensitivity helps; some are left case-sensitive
# intentionally (e.g., AWS key IDs are always uppercase).

_RULES: list[tuple[re.Pattern[str], str, str]] = [

    # ── Azure Storage ─────────────────────────────────────────────────────────
    # Full connection string: DefaultEndpointsProtocol=https;AccountName=x;AccountKey=<base64>
    (
        re.compile(
            r"DefaultEndpointsProtocol=https?;AccountName=[^;\"'\s]+;"
            r"AccountKey=[A-Za-z0-9+/]{40,}={0,2}",
            re.I,
        ),
        "Azure Storage Connection String",
        "CRITICAL",
    ),
    # Standalone storage account key (88-char base64, often seen without the full CS)
    (
        re.compile(
            r"[\"']?AccountKey[\"']?\s*[:=]\s*[\"']?[A-Za-z0-9+/]{80,}={0,2}[\"']?",
            re.I,
        ),
        "Azure Storage Account Key",
        "CRITICAL",
    ),

    # ── Azure Service Bus / Event Hub ─────────────────────────────────────────
    (
        re.compile(
            r"Endpoint=sb://[^;\"'\s]+\.servicebus\.windows\.net/;"
            r"[^\"'\n]{0,120}SharedAccessKey=[A-Za-z0-9+/]{30,}={0,2}",
            re.I,
        ),
        "Azure Service Bus / Event Hub Connection String",
        "CRITICAL",
    ),

    # ── Azure Cosmos DB ───────────────────────────────────────────────────────
    (
        re.compile(
            r"AccountEndpoint=https://[^;\"'\s]+\.documents\.azure\.com"
            r"[^\"'\n]{0,100}AccountKey=[A-Za-z0-9+/]{40,}={0,2}",
            re.I,
        ),
        "Azure Cosmos DB Connection String",
        "CRITICAL",
    ),

    # ── Azure SQL ─────────────────────────────────────────────────────────────
    # Server=*.database.windows.net + Password= somewhere in the same string
    (
        re.compile(
            r"Server=[^;\"'\s]*\.database\.windows\.net[^\"'\n]{0,200}"
            r"[Pp]assword=[^;\"'\s\n]{4,}",
            re.I,
        ),
        "Azure SQL Connection String",
        "CRITICAL",
    ),

    # ── Azure Application Insights ────────────────────────────────────────────
    # Handles JSON ("Key": "uuid"), YAML (Key: uuid), and ini (Key=uuid) forms.
    (
        re.compile(
            r"InstrumentationKey[\"']?\s*[:=]\s*[\"']?"
            r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
            re.I,
        ),
        "Azure Application Insights Instrumentation Key",
        "HIGH",
    ),

    # ── Azure SAS Token ───────────────────────────────────────────────────────
    (
        re.compile(
            r"sig=[A-Za-z0-9%+/]{40,}(?:&|$|[\"'\s])",
            re.I,
        ),
        "Azure SAS Token Signature",
        "CRITICAL",
    ),

    # ── AWS ───────────────────────────────────────────────────────────────────
    (
        re.compile(r"(?:AKIA|AIPA|AIAA|ASIA)[0-9A-Z]{16}"),
        "AWS Access Key ID",
        "CRITICAL",
    ),
    (
        re.compile(
            r"(?:aws[_\-]?secret[_\-]?access[_\-]?key|aws[_\-]?secret)"
            r"\s*[:=]\s*[\"']?[A-Za-z0-9+/]{40}[\"']?",
            re.I,
        ),
        "AWS Secret Access Key",
        "CRITICAL",
    ),

    # ── Private / PEM keys ────────────────────────────────────────────────────
    (
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
        "Private Key",
        "CRITICAL",
    ),

    # ── Password in config ────────────────────────────────────────────────────
    # Matches quoted values ("password": "value") AND unquoted (password=value in .properties)
    # Excludes obvious placeholders: YOUR_, example, dummy, placeholder, ***
    (
        re.compile(
            r"[\"']?\b(?:password|passwd|pwd)\b[\"']?\s*[:=]\s*"
            r"(?:"
            r"[\"'](?!(?:your_|my_|example|dummy|placeholder|test|change|secret|xxx|\*+|<|\$\{))[^\"'\n]{8,}[\"']"
            r"|(?!(?:your_|my_|example|dummy|placeholder|test|change|secret|xxx|\*+|<|\$\{))[^\s\"'\n;,}{]{8,}"
            r")",
            re.I,
        ),
        "Password Exposed in Config File",
        "HIGH",
    ),

    # ── Generic API key / client secret ──────────────────────────────────────
    (
        re.compile(
            r"[\"'](?:api[_\-]?key|apikey|client[_\-]?secret|access[_\-]?token"
            r"|auth[_\-]?token|bearer[_\-]?token)[\"']\s*[:=]\s*"
            r"[\"'][A-Za-z0-9\-_.+/]{20,}[\"']",
            re.I,
        ),
        "API Key / Secret in Config File",
        "HIGH",
    ),
]


def _should_skip(rel_path: Path) -> bool:
    """Return True if any path component is in the skip-dirs set."""
    return any(part in _SKIP_DIRS for part in rel_path.parts)


class ConfigSecretScanner(BaseScanner):
    """Scans configuration files for exposed secrets using regex pattern matching."""

    name = "config-secrets"

    def _run(self, repo_path: Path) -> list[RawFinding]:
        repo_path = repo_path.resolve()
        findings: list[RawFinding] = []

        for ext in _CONFIG_EXTENSIONS:
            for file_path in repo_path.rglob(f"*{ext}"):
                try:
                    rel = file_path.relative_to(repo_path)
                except ValueError:
                    continue
                if _should_skip(rel):
                    continue
                try:
                    text = file_path.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue

                for pattern, rule_name, severity in _RULES:
                    for match in pattern.finditer(text):
                        line_num = text[: match.start()].count("\n") + 1
                        matched_text = match.group(0)
                        preview = matched_text[:80] + ("..." if len(matched_text) > 80 else "")
                        findings.append(
                            RawFinding(
                                scanner=self.name,
                                severity=severity,
                                title=f"Secret exposed: {rule_name}",
                                description=(
                                    f"Potential secret found in configuration file.\n"
                                    f"Rule: {rule_name}\n"
                                    f"Match preview: {preview}"
                                ),
                                file=str(rel),
                                line=line_num,
                            )
                        )

        logger.info(
            "ConfigSecretScanner: %d findings in %s",
            len(findings),
            repo_path,
        )
        return findings
