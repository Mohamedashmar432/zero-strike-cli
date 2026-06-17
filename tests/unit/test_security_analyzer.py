import json
from unittest.mock import MagicMock, patch

import pytest

from src.analyzers.security_analyzer import SecurityAnalyzer
from src.schemas.finding import RawFinding
from src.schemas.tech_stack import TechStack


def _mock_litellm_response(response_json: dict):
    mock_response = MagicMock()
    mock_response.choices[0].message.content = json.dumps(response_json)
    return mock_response


@pytest.fixture()
def analyzer():
    return SecurityAnalyzer(ai_provider="anthropic")


@pytest.fixture()
def sample_findings():
    return [
        RawFinding(scanner="semgrep", severity="HIGH", title="SQLi", description="SQL injection", file="app.py", line=10),
        RawFinding(scanner="gitleaks", severity="CRITICAL", title="API Key", description="Exposed key", file="config.py", line=3),
    ]


def test_analyze_empty_findings(analyzer: SecurityAnalyzer):
    enriched, summary = analyzer.analyze([], None)
    assert enriched == []
    assert "No security findings" in summary


def test_analyze_returns_enriched_findings(analyzer: SecurityAnalyzer, sample_findings):
    ai_response = {
        "executive_summary": "Two high-severity issues found.",
        "findings": [
            {"original_index": 0, "cwe": "CWE-89", "owasp": "A03:2021", "risk_score": 8, "recommendation": "Use parameterized queries.", "is_duplicate": False},
            {"original_index": 1, "cwe": "CWE-798", "owasp": "A02:2021", "risk_score": 9, "recommendation": "Rotate the key.", "is_duplicate": False},
        ],
    }
    with patch("litellm.completion", return_value=_mock_litellm_response(ai_response)):
        enriched, summary = analyzer.analyze(sample_findings, TechStack(language="Python"))

    assert len(enriched) == 2
    assert enriched[0].cwe == "CWE-89"
    assert enriched[1].risk_score == 9
    assert "Two high-severity" in summary


def test_analyze_falls_back_on_invalid_json(analyzer: SecurityAnalyzer, sample_findings):
    mock_response = MagicMock()
    mock_response.choices[0].message.content = "not json at all"

    with patch("litellm.completion", return_value=mock_response):
        enriched, summary = analyzer.analyze(sample_findings, None)

    assert len(enriched) == 2  # fallback enrichment
    assert "Manual review required" in enriched[0].recommendation


def test_risk_score_clamped(analyzer: SecurityAnalyzer, sample_findings):
    ai_response = {
        "executive_summary": "ok",
        "findings": [
            {"original_index": 0, "cwe": None, "owasp": None, "risk_score": 99, "recommendation": "fix it", "is_duplicate": False},
        ],
    }
    with patch("litellm.completion", return_value=_mock_litellm_response(ai_response)):
        enriched, _ = analyzer.analyze([sample_findings[0]], None)

    assert enriched[0].risk_score == 10
