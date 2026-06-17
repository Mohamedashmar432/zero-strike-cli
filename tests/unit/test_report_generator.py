from pathlib import Path
from unittest.mock import patch

from src.reporting.generator import ReportGenerator
from src.schemas.finding import EnrichedFinding
from src.schemas.scan_result import ScanResult
from src.schemas.tech_stack import TechStack


def _make_result() -> ScanResult:
    return ScanResult(
        repo_url="https://dev.azure.com/org/proj/_git/myrepo",
        branch="main",
        ai_provider="anthropic",
        tech_stack=TechStack(language="Python", framework=None, package_manager="pip"),
        enriched_findings=[
            EnrichedFinding(
                scanner="semgrep",
                severity="HIGH",
                title="SQL Injection",
                description="Raw query used",
                file="app.py",
                line=42,
                cwe="CWE-89",
                owasp="A03:2021",
                risk_score=8,
                recommendation="Use parameterized queries.",
            ),
        ],
        executive_summary="One high severity finding was identified.",
        scanners_used=["semgrep", "gitleaks", "osv-scanner"],
    )


def test_render_html_contains_key_sections():
    gen = ReportGenerator()
    html = gen._render_html(_make_result())
    assert "Executive Summary" in html
    assert "SQL Injection" in html
    assert "CWE-89" in html
    assert "A03:2021" in html
    assert "Technology Stack" in html
    assert "Remediation Plan" in html


def test_generate_creates_pdf_file(tmp_path: Path):
    gen = ReportGenerator()
    result = _make_result()

    with patch.object(gen, "_html_to_pdf") as mock_pdf:
        report_path = gen.generate(result, tmp_path)

    mock_pdf.assert_called_once()
    assert report_path.suffix == ".pdf"
    assert report_path.parent == tmp_path
