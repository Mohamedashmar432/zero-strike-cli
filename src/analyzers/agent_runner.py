from __future__ import annotations

import json
import time
from pathlib import Path

import litellm

from src.analyzers.security_analyzer import SecurityAnalyzer
from src.analyzers.tools.code_reader import read_code_context
from src.analyzers.tools.cve_lookup import lookup_cve
from src.analyzers.tools.cvss_calculator import calculate_cvss
from src.analyzers.tools.fix_examples import get_fix_example
from src.analyzers.tools.scanner_tools import ScannerTools
from src.schemas.finding import EnrichedFinding, RawFinding
from src.schemas.tech_stack import TechStack
from src.utils.logger import get_logger

_PROVIDER_MODEL_MAP: dict[str, str] = {
    "anthropic": "claude-sonnet-4-6",
    "openai": "gpt-4o",
    "lmstudio": "openai/loaded-model",
    "kimi": "openai/moonshot-v1-32k",
    "nvidia-nim": "nvidia_nim/meta/llama-3.1-70b-instruct",
}

# ── Enrichment-only system prompt ────────────────────────────────────────────
# Scanners have already run. The AI's job is ONLY to add metadata to the
# findings that already exist — it cannot add or remove any finding.
_ENRICH_PROMPT = """\
You are a senior application security engineer. Automated scanners have already run and produced \
{count} confirmed security findings. Your job is to ENRICH each finding — do NOT add new findings \
and do NOT drop or skip any.

Technology stack: {tech_stack}
Repository: {repo_path}

For each finding you SHOULD (where possible):
- Call read_code_context to see the actual vulnerable code before writing a recommendation
- Call lookup_cve if a CVE ID is referenced in the finding title/description
- Call calculate_cvss to produce a precise risk score
- Call get_fix_example for a language-specific code fix

RULES (must follow):
1. Your final JSON MUST contain exactly {count} findings — one per scanner finding below.
2. Do NOT change the scanner, severity, title, file, or line fields.
3. Severity comes from the scanner — do not override it.
4. If you cannot enrich a finding (tool failed, no data), still include it with empty/null fields.

Scanner findings to enrich (indexed 0 to {last_idx}):
{findings_json}

When ALL enrichment tool calls are done, return ONLY this JSON (no prose, no markdown):
{{
  "executive_summary": "3-5 sentences on overall risk posture",
  "findings": [
    {{
      "index": 0,
      "cwe": "CWE-89",
      "owasp": "A05:2025 – Injection",
      "cvss_score": 8.1,
      "recommendation": "Specific fix based on the code you read",
      "fix_example": "corrected code snippet"
    }}
  ]
}}
"""

# Enrichment tools — no scanner tools (scanners already ran in Phase 1)
ENRICH_TOOL_SCHEMAS = [
    {
        "type": "function",
        "function": {
            "name": "read_code_context",
            "description": "Read the actual source code around a vulnerability finding.",
            "parameters": {
                "type": "object",
                "properties": {
                    "file_path": {"type": "string", "description": "Relative file path from repo root"},
                    "line_number": {"type": "integer", "description": "Line number of the vulnerability"},
                    "context_lines": {"type": "integer", "description": "Lines of context before/after (default 5)"},
                },
                "required": ["file_path", "line_number"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "lookup_cve",
            "description": "Query NVD for CVE details including CVSS score and severity.",
            "parameters": {
                "type": "object",
                "properties": {
                    "cve_id": {"type": "string", "description": "CVE identifier e.g. CVE-2024-1234"},
                },
                "required": ["cve_id"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "calculate_cvss",
            "description": "Calculate CVSS v3.1 base score from vulnerability metrics.",
            "parameters": {
                "type": "object",
                "properties": {
                    "attack_vector": {"type": "string", "enum": ["NETWORK", "ADJACENT", "LOCAL", "PHYSICAL"]},
                    "attack_complexity": {"type": "string", "enum": ["LOW", "HIGH"]},
                    "privileges_required": {"type": "string", "enum": ["NONE", "LOW", "HIGH"]},
                    "user_interaction": {"type": "string", "enum": ["NONE", "REQUIRED"]},
                    "scope": {"type": "string", "enum": ["UNCHANGED", "CHANGED"]},
                    "confidentiality": {"type": "string", "enum": ["NONE", "LOW", "HIGH"]},
                    "integrity": {"type": "string", "enum": ["NONE", "LOW", "HIGH"]},
                    "availability": {"type": "string", "enum": ["NONE", "LOW", "HIGH"]},
                },
                "required": [
                    "attack_vector", "attack_complexity", "privileges_required",
                    "user_interaction", "scope", "confidentiality", "integrity", "availability",
                ],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_fix_example",
            "description": "Get a language-specific code fix pattern for a CWE vulnerability.",
            "parameters": {
                "type": "object",
                "properties": {
                    "cwe_id": {"type": "string", "description": "CWE identifier e.g. CWE-89"},
                    "language": {"type": "string", "description": "Programming language e.g. Python, Java"},
                },
                "required": ["cwe_id", "language"],
            },
        },
    },
]

MAX_ITERATIONS = 30
_LOCAL_PROVIDERS = {"lmstudio", "custom"}
_LOCAL_MAX_ITERATIONS = 15

# Providers with strict RPM limits — add a delay between iterations to avoid timeouts.
# NVIDIA NIM free tier is 40 RPM → minimum 1.5s between requests.
_RATE_LIMITED_PROVIDERS: dict[str, float] = {
    "nvidia-nim": 1.6,  # seconds to sleep between litellm calls
    "kimi": 1.1,
}
_MAX_RETRIES = 3         # retry on timeout before giving up
_RETRY_BASE_DELAY = 5.0  # seconds — doubles on each retry


class SecurityAgentRunner:
    def __init__(
        self,
        ai_provider: str = "anthropic",
        model: str | None = None,
        api_key: str | None = None,
        api_base: str | None = None,
        nvd_api_key: str | None = None,
        debug: bool = False,
    ) -> None:
        import os
        self._provider = ai_provider.lower()
        resolved = model or _PROVIDER_MODEL_MAP.get(self._provider, "claude-sonnet-4-6")
        # Migrate old configs: nvidia-nim models saved with openai/ prefix → nvidia_nim/
        if self._provider == "nvidia-nim" and resolved.startswith("openai/"):
            resolved = "nvidia_nim/" + resolved[len("openai/"):]
        self._model = resolved
        self._api_key = api_key
        # api_base not needed for nvidia_nim/ prefix — litellm resolves it automatically
        self._api_base = None if self._provider == "nvidia-nim" else api_base
        self._nvd_api_key = nvd_api_key
        self._max_iter = _LOCAL_MAX_ITERATIONS if self._provider in _LOCAL_PROVIDERS else MAX_ITERATIONS
        self._max_findings = 30 if self._provider in _LOCAL_PROVIDERS else 50

        # Enable verbose litellm debug logging when --debug flag is set or LITELLM_DEBUG=1
        if debug or os.environ.get("LITELLM_DEBUG", "").strip() == "1":
            litellm._turn_on_debug()
            get_logger(__name__).info(
                "litellm debug mode ON — model=%s provider=%s api_base=%s",
                self._model, self._provider, self._api_base or "(default)",
            )

    def run(
        self,
        repo_path: Path,
        tech_stack: TechStack | None = None,
        scan_id: str = "",
    ) -> tuple[list[EnrichedFinding], str]:
        log = get_logger(__name__, scan_id)
        log.info(
            "Agent config: provider=%s model=%s max_iter=%d max_findings=%d",
            self._provider, self._model, self._max_iter, self._max_findings,
        )

        # ── Phase 1: Run all scanners directly (deterministic) ────────────────
        log.info("Phase 1: running scanners directly (deterministic)")
        scanner_tools = ScannerTools(
            repo_path,
            max_findings=self._max_findings,
            tech_stack=tech_stack,
        )
        raw_findings: list[RawFinding] = []
        for label, run_fn in [
            ("semgrep", scanner_tools.run_semgrep),
            ("gitleaks", scanner_tools.run_gitleaks),
            ("osv-scanner", scanner_tools.run_osv_scanner),
            ("config-secrets", scanner_tools.run_config_secrets),
        ]:
            result = run_fn()
            for f in result.get("findings", []):
                try:
                    raw_findings.append(RawFinding(**f))
                except Exception:
                    pass
            if result.get("error"):
                log.warning("Scanner %s error: %s", label, result["error"])
            else:
                log.info("Scanner %s: %d/%d findings", label, result.get("returned", 0), result.get("total_found", 0))

        log.info("Phase 1 complete: %d total raw findings", len(raw_findings))

        if not raw_findings:
            return [], "No security findings were identified by any scanner."

        # Deterministic deduplication: same scanner + file + line = duplicate
        raw_findings = _deduplicate(raw_findings)
        log.info("After deduplication: %d unique findings", len(raw_findings))

        # ── Pre-fetch CVE data for OSV findings before AI enrichment ─────────
        import re as _re
        osv_cves: list[str] = []
        for f in raw_findings:
            if f.scanner == "osv-scanner":
                for match in _re.findall(r"CVE-\d{4}-\d+", f.title + " " + f.description, _re.IGNORECASE):
                    osv_cves.append(match.upper())
        if osv_cves:
            unique_cves = list(dict.fromkeys(osv_cves))
            log.info("Pre-fetching %d CVE(s) from NVD before AI enrichment", len(unique_cves))
            try:
                from src.analyzers.tools.cve_lookup import prefetch_cves
                prefetch_cves(unique_cves, api_key=self._nvd_api_key)
            except Exception as exc:
                log.warning("CVE prefetch failed (continuing without): %s", exc)

        # ── Phase 2: AI enrichment (adds metadata, cannot change finding count) ──
        log.info("Phase 2: enriching %d findings with AI", len(raw_findings))
        return self._enrich(raw_findings, repo_path, tech_stack, scan_id)

    def _enrich(
        self,
        raw_findings: list[RawFinding],
        repo_path: Path,
        tech_stack: TechStack | None,
        scan_id: str,
    ) -> tuple[list[EnrichedFinding], str]:
        log = get_logger(__name__, scan_id)

        findings_json = json.dumps(
            [
                {
                    "index": i,
                    "scanner": f.scanner,
                    "severity": f.severity,
                    "title": f.title,
                    "description": f.description[:200],
                    "file": f.file,
                    "line": f.line,
                }
                for i, f in enumerate(raw_findings)
            ],
            indent=2,
        )

        messages = [
            {
                "role": "user",
                "content": _ENRICH_PROMPT.format(
                    count=len(raw_findings),
                    last_idx=len(raw_findings) - 1,
                    tech_stack=tech_stack.model_dump_json() if tech_stack else "Unknown",
                    repo_path=str(repo_path),
                    findings_json=findings_json,
                ),
            }
        ]

        _nvd_key = self._nvd_api_key
        tool_registry = {
            "read_code_context": lambda args: read_code_context(**args, repo_path=repo_path),
            "lookup_cve": lambda args: lookup_cve(**args, api_key=_nvd_key),
            "calculate_cvss": lambda args: calculate_cvss(**args),
            "get_fix_example": lambda args: get_fix_example(**args),
        }

        litellm_kwargs: dict = {
            "model": self._model,
            "tools": ENRICH_TOOL_SCHEMAS,
            "tool_choice": "auto",
        }
        if self._api_key:
            litellm_kwargs["api_key"] = self._api_key
        if self._api_base:
            litellm_kwargs["api_base"] = self._api_base

        inter_call_delay = _RATE_LIMITED_PROVIDERS.get(self._provider, 0.0)

        ai_response_text = ""
        for iteration in range(self._max_iter):
            response = self._completion_with_retry(messages, litellm_kwargs, log)
            if inter_call_delay > 0:
                time.sleep(inter_call_delay)
            choice = response.choices[0]
            message = choice.message
            messages.append(message)

            if choice.finish_reason == "stop" or not getattr(message, "tool_calls", None):
                log.info("Enrichment agent finished after %d iterations", iteration + 1)
                ai_response_text = message.content or ""
                break

            for tool_call in message.tool_calls:
                name = tool_call.function.name
                try:
                    args = json.loads(tool_call.function.arguments or "{}")
                except json.JSONDecodeError:
                    args = {}
                log.info("Enrichment tool: %s(%s)", name, list(args.keys()))
                try:
                    result = tool_registry.get(name, lambda _: {"error": f"Unknown tool: {name}"})(args)
                except (TypeError, ValueError, KeyError) as exc:
                    result = {"error": f"Tool {name} called with invalid arguments: {exc}"}
                messages.append({
                    "role": "tool",
                    "tool_call_id": tool_call.id,
                    "content": json.dumps(result),
                })
        else:
            log.warning("Enrichment hit MAX_ITERATIONS — using fallback enrichment")

        return self._merge_enrichment(raw_findings, ai_response_text, repo_path)

    def _merge_enrichment(
        self, raw_findings: list[RawFinding], ai_text: str, repo_path: Path
    ) -> tuple[list[EnrichedFinding], str]:
        """Merge AI enrichment back onto raw findings.

        The raw_findings list is the authoritative source of truth for what
        findings exist and their severity. AI output only provides metadata.
        Missing AI entries get fallback values — the finding is never dropped.
        """
        enrichment_map: dict[int, dict] = {}
        executive_summary = ""

        if ai_text:
            start = ai_text.find("{")
            end = ai_text.rfind("}") + 1
            if start != -1 and end > start:
                try:
                    data = json.loads(ai_text[start:end])
                    executive_summary = data.get("executive_summary", "")
                    for item in data.get("findings", []):
                        idx = item.get("index")
                        if isinstance(idx, int) and 0 <= idx < len(raw_findings):
                            enrichment_map[idx] = item
                except json.JSONDecodeError:
                    pass

        if not executive_summary:
            crits = sum(1 for f in raw_findings if f.severity == "CRITICAL")
            highs = sum(1 for f in raw_findings if f.severity == "HIGH")
            executive_summary = (
                f"Scan identified {len(raw_findings)} security findings "
                f"({crits} CRITICAL, {highs} HIGH). Manual review recommended."
            )

        enriched: list[EnrichedFinding] = []
        for i, raw in enumerate(raw_findings):
            meta = enrichment_map.get(i, {})
            cvss = meta.get("cvss_score")
            risk = self._cvss_to_risk(cvss) if cvss else _severity_to_risk(raw.severity)

            snippet: str | None = None
            if raw.file and raw.line:
                try:
                    ctx = read_code_context(
                        file_path=raw.file,
                        line_number=raw.line,
                        context_lines=3,
                        repo_path=repo_path,
                    )
                    snippet = ctx.get("context")
                except Exception:
                    pass

            ai_rec = meta.get("recommendation")
            if ai_rec:
                recommendation = ai_rec
            elif raw.scanner == "osv-scanner":
                # description already contains the fix version extracted by the scanner
                recommendation = raw.description or "Upgrade this dependency to the latest patched version."
            else:
                recommendation = "Manual review required."

            enriched.append(EnrichedFinding(
                **raw.model_dump(),
                cwe=meta.get("cwe"),
                owasp=meta.get("owasp"),
                cvss_score=cvss,
                fix_example=meta.get("fix_example"),
                recommendation=recommendation,
                risk_score=max(1, min(10, risk)),
                is_duplicate=False,
                code_snippet=snippet,
            ))

        return enriched, executive_summary

    def _completion_with_retry(self, messages: list, kwargs: dict, log) -> object:
        """Call litellm.completion with exponential-backoff retry on timeout.

        Retries up to _MAX_RETRIES times. On each retry the wait doubles.
        Re-raises on the final attempt so the caller's error handling takes over.
        """
        delay = _RETRY_BASE_DELAY
        for attempt in range(_MAX_RETRIES):
            try:
                return litellm.completion(messages=messages, **kwargs)
            except litellm.Timeout:
                if attempt == _MAX_RETRIES - 1:
                    log.error(
                        "litellm timeout after %d retries — provider=%s model=%s. "
                        "Consider switching to LM Studio (local) with: "
                        "zero-strike config llm → option 3",
                        _MAX_RETRIES, self._provider, self._model,
                    )
                    raise
                log.warning(
                    "litellm timeout (attempt %d/%d) — waiting %.1fs then retrying. "
                    "Tip: NVIDIA free tier is 40 RPM; reduce parallel scans or switch to LM Studio.",
                    attempt + 1, _MAX_RETRIES, delay,
                )
                time.sleep(delay)
                delay *= 2

    def _cvss_to_risk(self, cvss: float) -> int:
        if cvss >= 9.0:
            return 10
        if cvss >= 7.0:
            return 8
        if cvss >= 4.0:
            return 5
        return 2

    def _fallback(self, raw: list[RawFinding]) -> list[EnrichedFinding]:
        return [
            EnrichedFinding(**f.model_dump(), recommendation="Manual review required.")
            for f in raw
        ]


def _deduplicate(findings: list[RawFinding]) -> list[RawFinding]:
    """Remove exact duplicates: same scanner + file + line + title.

    Keeps the highest-severity copy when the same location appears multiple times.
    """
    _SEV = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    seen: dict[tuple, RawFinding] = {}
    for f in findings:
        key = (f.scanner, f.file, f.line, f.title)
        if key not in seen or _SEV.get(f.severity, 9) < _SEV.get(seen[key].severity, 9):
            seen[key] = f
    return list(seen.values())


def _severity_to_risk(severity: str) -> int:
    return {"CRITICAL": 10, "HIGH": 8, "MEDIUM": 5, "LOW": 2, "INFO": 1}.get(severity.upper(), 5)
