from __future__ import annotations

import uuid
from typing import Literal

from pydantic import BaseModel, Field, field_validator

# Translate any OWASP 2021 code the AI returns into its 2025 equivalent.
# Numbers shifted between editions; this map keeps compliance checks accurate.
_OWASP_2021_TO_2025: dict[str, str] = {
    "A01:2021": "A01:2025",  # Broken Access Control         → same slot
    "A02:2021": "A04:2025",  # Cryptographic Failures        → #4
    "A03:2021": "A05:2025",  # Injection                     → #5
    "A04:2021": "A06:2025",  # Insecure Design               → #6
    "A05:2021": "A02:2025",  # Security Misconfiguration     → #2
    "A06:2021": "A03:2025",  # Vulnerable & Outdated Comps   → Supply Chain #3
    "A07:2021": "A07:2025",  # Identification & Auth Failures → same slot
    "A08:2021": "A08:2025",  # Software & Data Integrity     → same slot
    "A09:2021": "A09:2025",  # Security Logging & Monitoring → same slot
    "A10:2021": "A10:2025",  # SSRF                          → Exceptional Conditions
}


class RawFinding(BaseModel):
    scanner: str
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    title: str
    description: str
    file: str
    line: int | None = None


class EnrichedFinding(RawFinding):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    cwe: str | None = None
    owasp: str | None = None
    recommendation: str = ""
    risk_score: int = Field(ge=1, le=10, default=5)
    cvss_score: float | None = None
    fix_example: str | None = None
    is_duplicate: bool = False
    code_snippet: str | None = None

    @field_validator("owasp", mode="before")
    @classmethod
    def _normalize_owasp(cls, v: str | None) -> str | None:
        if not v:
            return v
        for old, new in _OWASP_2021_TO_2025.items():
            if old in v:
                return v.replace(old, new)
        return v
