from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, Field

from src.schemas.finding import EnrichedFinding, RawFinding
from src.schemas.tech_stack import TechStack


class ScanResult(BaseModel):
    scan_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    repo_url: str
    branch: str
    ai_provider: str
    tech_stack: TechStack | None = None
    raw_findings: list[RawFinding] = []
    enriched_findings: list[EnrichedFinding] = []
    executive_summary: str = ""
    scanned_at: datetime = Field(default_factory=datetime.utcnow)
    scanners_used: list[str] = []

    @property
    def critical_count(self) -> int:
        return sum(1 for f in self.enriched_findings if f.severity == "CRITICAL" and not f.is_duplicate)

    @property
    def high_count(self) -> int:
        return sum(1 for f in self.enriched_findings if f.severity == "HIGH" and not f.is_duplicate)

    @property
    def medium_count(self) -> int:
        return sum(1 for f in self.enriched_findings if f.severity == "MEDIUM" and not f.is_duplicate)

    @property
    def low_count(self) -> int:
        return sum(1 for f in self.enriched_findings if f.severity == "LOW" and not f.is_duplicate)

    @property
    def unique_findings(self) -> list[EnrichedFinding]:
        return [f for f in self.enriched_findings if not f.is_duplicate]

    @property
    def repo_name(self) -> str:
        """Extract the repository name from repo_url.

        Handles Azure DevOps, GitHub, and local paths.
        """
        url = self.repo_url.rstrip("/").replace("\\", "/")
        return url.rsplit("/", 1)[-1] or self.repo_url

    @property
    def project_name(self) -> str:
        """Extract the project/organization name from repo_url.

        For Azure DevOps (…/org/project/_git/repo) returns the project segment.
        For GitHub/GitLab (…/org/repo) returns the org segment.
        Falls back to repo_name if no project segment can be identified.
        """
        url = self.repo_url.rstrip("/").replace("\\", "/")
        parts = url.split("/")
        # Azure DevOps: …/org/project/_git/RepoName → parts[-3] is project
        if "_git" in parts:
            git_idx = parts.index("_git")
            if git_idx >= 1:
                return parts[git_idx - 1]
        # GitHub/GitLab: …/org/repo → org is parts[-2]
        if len(parts) >= 2:
            candidate = parts[-2]
            if candidate not in ("https:", "http:", "", "git"):
                return candidate
        return self.repo_name

    @property
    def overall_risk(self) -> str:
        if self.critical_count > 0:
            return "CRITICAL"
        if self.high_count > 0:
            return "HIGH"
        if self.medium_count > 0:
            return "MEDIUM"
        if self.low_count > 0:
            return "LOW"
        return "NONE"
