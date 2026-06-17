"""
Integration tests — mock all external calls but exercise the full pipeline end-to-end.
"""
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from src.schemas.finding import EnrichedFinding
from src.services.scan_service import ScanConfig, ScanService


def _agent_result(cwe: str = "CWE-89") -> tuple:
    finding = EnrichedFinding(
        scanner="semgrep",
        severity="HIGH",
        title="SQLi",
        description="SQL injection",
        file="app.py",
        line=42,
        cwe=cwe,
        owasp="A03:2021",
        cvss_score=8.1,
        recommendation="Use parameterized queries.",
        risk_score=8,
    )
    return [finding], "Integration test summary."


def test_full_pipeline_succeeds(tmp_path: Path, mocker):
    clone_path = tmp_path / "scan_test" / "myrepo"
    clone_path.mkdir(parents=True)

    mocker.patch("src.services.scan_service.AzureDevOpsIntegration.clone", return_value=clone_path)
    mocker.patch("src.analyzers.agent_runner.SecurityAgentRunner.run", return_value=_agent_result())
    mocker.patch("src.reporting.generator.ReportGenerator._html_to_pdf")
    mocker.patch("src.services.scan_service.ToolValidator.assert_all_present")
    mocker.patch("src.services.history_service.HistoryService.save_scan")
    mocker.patch("src.services.history_service.HistoryService.log_audit")
    mocker.patch.dict("os.environ", {"AZURE_PAT": "test-pat"})

    config = ScanConfig(
        source="azure-devops",
        repo_url="https://dev.azure.com/org/proj/_git/myrepo",
        branch="main",
        ai_provider="anthropic",
        output_dir=tmp_path / "reports",
    )

    result = ScanService().execute(config)

    assert result.repo_url == config.repo_url
    assert len(result.enriched_findings) == 1
    assert result.enriched_findings[0].cwe == "CWE-89"
    assert result.executive_summary == "Integration test summary."
    assert not clone_path.exists()


def test_pipeline_cleans_up_on_agent_failure(tmp_path: Path, mocker):
    clone_path = tmp_path / "scan_test" / "myrepo"
    clone_path.mkdir(parents=True)

    mocker.patch("src.services.scan_service.AzureDevOpsIntegration.clone", return_value=clone_path)
    mocker.patch("src.analyzers.agent_runner.SecurityAgentRunner.run", side_effect=RuntimeError("agent crashed"))
    mocker.patch("src.services.scan_service.ToolValidator.assert_all_present")
    mocker.patch.dict("os.environ", {"AZURE_PAT": "test-pat"})

    config = ScanConfig(
        source="azure-devops",
        repo_url="https://dev.azure.com/org/proj/_git/myrepo",
        branch="main",
        ai_provider="anthropic",
        output_dir=tmp_path / "reports",
    )

    with pytest.raises(RuntimeError, match="agent crashed"):
        ScanService().execute(config)

    assert not clone_path.exists()
