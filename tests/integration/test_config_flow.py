"""
Integration test: config → scan flow with all external calls mocked.
Verifies that saved credentials are used automatically by the scan pipeline.
"""
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from src.schemas.finding import EnrichedFinding


def _agent_result(count: int = 1):
    findings = [
        EnrichedFinding(
            scanner="semgrep", severity="HIGH", title="SQLi",
            description="d", file="app.py", cwe="CWE-89",
            owasp="A03:2021", cvss_score=7.0, risk_score=7,
        )
        for _ in range(count)
    ]
    return findings, "Config flow test."


def test_scan_uses_saved_credentials_from_db(tmp_path: Path, mocker):
    """When no env var is set, scan_service loads PAT from ConfigService."""
    mock_sc = MagicMock()
    mock_sc.platform = "azure-devops"

    mock_config_svc = MagicMock()
    mock_config_svc.get_default_source_control.return_value = mock_sc
    mock_config_svc.get_pat.return_value = "saved-pat-from-db"
    mocker.patch("src.services.config_service.ConfigService", return_value=mock_config_svc)

    clone_path = tmp_path / "scan_test" / "myrepo"
    clone_path.mkdir(parents=True)

    mocker.patch("src.services.scan_service.AzureDevOpsIntegration.clone", return_value=clone_path)
    mocker.patch("src.analyzers.agent_runner.SecurityAgentRunner.run", return_value=_agent_result(1))
    mocker.patch("src.reporting.generator.ReportGenerator._html_to_pdf")
    mocker.patch("src.services.scan_service.ToolValidator.assert_all_present")
    mocker.patch("src.services.history_service.HistoryService.save_scan")
    mocker.patch("src.services.history_service.HistoryService.log_audit")
    mocker.patch.dict("os.environ", {}, clear=True)

    from src.services.scan_service import ScanConfig, ScanService
    result = ScanService().execute(ScanConfig(
        source="azure-devops",
        repo_url="https://dev.azure.com/org/proj/_git/myrepo",
        branch="main",
        ai_provider="anthropic",
        output_dir=tmp_path / "reports",
    ))

    assert len(result.enriched_findings) == 1
    assert not clone_path.exists()


def test_history_saved_after_scan(tmp_path: Path, mocker):
    """Verify HistoryService.save_scan is called after a successful scan."""
    clone_path = tmp_path / "scan_test2" / "repo"
    clone_path.mkdir(parents=True)

    mocker.patch("src.services.scan_service.AzureDevOpsIntegration.clone", return_value=clone_path)
    mocker.patch("src.analyzers.agent_runner.SecurityAgentRunner.run", return_value=_agent_result(1))
    mocker.patch("src.reporting.generator.ReportGenerator._html_to_pdf")
    mocker.patch("src.services.scan_service.ToolValidator.assert_all_present")
    mocker.patch.dict("os.environ", {"AZURE_PAT": "test-pat"})

    history_mock = mocker.patch("src.services.history_service.HistoryService.save_scan")
    mocker.patch("src.services.history_service.HistoryService.log_audit")

    from src.services.scan_service import ScanConfig, ScanService
    ScanService().execute(ScanConfig(
        source="azure-devops",
        repo_url="https://dev.azure.com/org/proj/_git/repo",
        branch="main",
        ai_provider="anthropic",
        output_dir=tmp_path / "reports",
    ))

    history_mock.assert_called_once()
