from __future__ import annotations

import json

import litellm

from src.schemas.finding import EnrichedFinding, RawFinding
from src.schemas.tech_stack import TechStack
from src.utils.logger import get_logger

logger = get_logger(__name__)

_SCANNER_OWASP_DEFAULT: dict[str, str] = {
    "gitleaks": "A07:2025 – Identification and Authentication Failures",
    "config-secrets": "A07:2025 – Identification and Authentication Failures",
    "osv-scanner": "A03:2025 – Software Supply Chain Failures",
}

_PROVIDER_MODEL_MAP: dict[str, str] = {
    "anthropic": "claude-sonnet-4-6",
    "openai": "gpt-4o",
    "lmstudio": "openai/loaded-model",   # openai/ prefix = OpenAI-compatible routing
    "kimi": "openai/moonshot-v1-32k",
    "nvidia-nim": "openai/meta/llama-3.1-70b-instruct",
}

_ANALYSIS_PROMPT = """\
You are a senior application security engineer performing triage on SAST scan results.

Tech stack: {tech_stack}

You have {count} raw findings from automated scanners. Your tasks:
1. Deduplicate findings that describe the same vulnerability in the same location.
2. Map each unique finding to a CWE identifier (e.g. "CWE-89").
3. Map each unique finding to an OWASP Top 10 2025 category (e.g. "A05:2025 – Injection").
4. Assign a risk score 1–10 (10 = most severe, considering severity + exploitability).
5. Write a specific remediation recommendation for each finding (2–4 sentences).
6. Write a concise executive summary (3–5 sentences) covering overall risk posture.

Return ONLY valid JSON with this structure:
{{
  "executive_summary": "...",
  "findings": [
    {{
      "original_index": 0,
      "cwe": "CWE-89",
      "owasp": "A05:2025 – Injection",
      "risk_score": 8,
      "recommendation": "...",
      "is_duplicate": false
    }},
    ...
  ]
}}

Raw findings:
{findings_json}
"""


class SecurityAnalyzer:
    def __init__(
        self,
        ai_provider: str = "anthropic",
        model: str | None = None,
        api_key: str | None = None,
        api_base: str | None = None,
    ) -> None:
        self._provider = ai_provider.lower()
        self._model = model or _PROVIDER_MODEL_MAP.get(self._provider, "claude-sonnet-4-6")
        self._api_key = api_key
        self._api_base = api_base

    def analyze(
        self,
        raw_findings: list[RawFinding],
        tech_stack: TechStack | None,
        scan_id: str = "",
    ) -> tuple[list[EnrichedFinding], str]:
        _log = get_logger(__name__, scan_id)

        if not raw_findings:
            _log.info("No findings to analyze.")
            return [], "No security findings were identified during this scan."

        _log.info("Sending %d findings to AI (%s / %s)", len(raw_findings), self._provider, self._model)

        prompt = _ANALYSIS_PROMPT.format(
            tech_stack=tech_stack.model_dump_json() if tech_stack else "Unknown",
            count=len(raw_findings),
            findings_json=json.dumps([f.model_dump() for f in raw_findings], indent=2),
        )

        kwargs: dict = {
            "model": self._model,
            "messages": [{"role": "user", "content": prompt}],
            "temperature": 0,
        }
        if self._api_key:
            kwargs["api_key"] = self._api_key
        if self._api_base:
            kwargs["api_base"] = self._api_base

        response = litellm.completion(**kwargs)

        raw_response = response.choices[0].message.content or ""
        return self._parse_response(raw_response, raw_findings)

    def _parse_response(
        self, response_text: str, raw_findings: list[RawFinding]
    ) -> tuple[list[EnrichedFinding], str]:
        json_start = response_text.find("{")
        json_end = response_text.rfind("}") + 1
        if json_start == -1 or json_end == 0:
            logger.error("AI response did not contain valid JSON.")
            return self._fallback_enrichment(raw_findings), "AI analysis failed — raw findings included without enrichment."

        try:
            data = json.loads(response_text[json_start:json_end])
        except json.JSONDecodeError as exc:
            logger.error("Failed to parse AI response JSON: %s", exc)
            return self._fallback_enrichment(raw_findings), "AI analysis failed — raw findings included without enrichment."

        executive_summary = data.get("executive_summary", "")
        enriched: list[EnrichedFinding] = []

        for ai_item in data.get("findings", []):
            idx = ai_item.get("original_index", 0)
            if idx >= len(raw_findings):
                continue
            raw = raw_findings[idx]
            owasp = ai_item.get("owasp") or _SCANNER_OWASP_DEFAULT.get(raw.scanner)
            enriched.append(EnrichedFinding(
                **raw.model_dump(),
                cwe=ai_item.get("cwe"),
                owasp=owasp,
                risk_score=max(1, min(10, int(ai_item.get("risk_score", 5)))),
                recommendation=ai_item.get("recommendation", ""),
                is_duplicate=bool(ai_item.get("is_duplicate", False)),
            ))

        return enriched, executive_summary

    def _fallback_enrichment(self, raw_findings: list[RawFinding]) -> list[EnrichedFinding]:
        return [
            EnrichedFinding(
                **f.model_dump(),
                owasp=_SCANNER_OWASP_DEFAULT.get(f.scanner),
                recommendation="Manual review required.",
            )
            for f in raw_findings
        ]
