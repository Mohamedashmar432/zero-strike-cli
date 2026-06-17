import pytest
from pydantic import ValidationError

from src.schemas.finding import EnrichedFinding, RawFinding
from src.schemas.scan_result import ScanResult
from src.schemas.tech_stack import TechStack


def test_raw_finding_valid():
    f = RawFinding(scanner="semgrep", severity="HIGH", title="SQLi", description="SQL Injection", file="app.py", line=42)
    assert f.scanner == "semgrep"
    assert f.line == 42


def test_raw_finding_invalid_severity():
    with pytest.raises(ValidationError):
        RawFinding(scanner="semgrep", severity="UNKNOWN", title="x", description="x", file="x.py")


def test_enriched_finding_defaults():
    f = EnrichedFinding(scanner="semgrep", severity="MEDIUM", title="XSS", description="Cross-site scripting", file="x.js")
    assert f.id != ""
    assert f.is_duplicate is False
    assert 1 <= f.risk_score <= 10


def test_enriched_finding_risk_score_bounds():
    with pytest.raises(ValidationError):
        EnrichedFinding(scanner="s", severity="LOW", title="t", description="d", file="f", risk_score=11)


def test_tech_stack_defaults():
    ts = TechStack(language="Python")
    assert ts.framework is None
    assert ts.additional_languages == []


def test_scan_result_counts():
    findings = [
        EnrichedFinding(scanner="s", severity="CRITICAL", title="a", description="d", file="f", risk_score=10),
        EnrichedFinding(scanner="s", severity="HIGH", title="b", description="d", file="f", risk_score=8),
        EnrichedFinding(scanner="s", severity="HIGH", title="c", description="d", file="f", risk_score=7, is_duplicate=True),
        EnrichedFinding(scanner="s", severity="MEDIUM", title="d2", description="d", file="f", risk_score=5),
        EnrichedFinding(scanner="s", severity="LOW", title="e", description="d", file="f", risk_score=2),
    ]
    result = ScanResult(repo_url="https://example.com", branch="main", ai_provider="anthropic", enriched_findings=findings)
    assert result.critical_count == 1
    assert result.high_count == 1  # duplicate excluded
    assert result.medium_count == 1
    assert result.low_count == 1
    assert len(result.unique_findings) == 4
