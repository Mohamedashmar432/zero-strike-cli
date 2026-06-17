from pathlib import Path
from unittest.mock import MagicMock

import pytest

from src.schemas.finding import EnrichedFinding
from src.schemas.scan_result import ScanResult
from src.schemas.tech_stack import TechStack


def _mock_session(mocker, query_results=None):
    session = MagicMock()
    query_mock = MagicMock()
    query_mock.order_by.return_value.limit.return_value.all.return_value = query_results or []
    session.query.return_value = query_mock
    mocker.patch("src.services.history_service.init_db")
    mocker.patch("src.services.history_service.get_session_factory", return_value=lambda: session)
    return session


def _make_result(severity="HIGH") -> ScanResult:
    return ScanResult(
        repo_url="https://dev.azure.com/org/proj/_git/myrepo",
        branch="main",
        ai_provider="anthropic",
        enriched_findings=[
            EnrichedFinding(
                scanner="semgrep", severity=severity, title="Test", description="d", file="f", risk_score=7
            )
        ],
        scanners_used=["semgrep"],
    )


def test_save_scan_adds_record(mocker):
    session = _mock_session(mocker)
    from src.services.history_service import HistoryService
    HistoryService().save_scan(_make_result(), Path("./reports/test.pdf"), "completed")
    session.add.assert_called_once()
    session.commit.assert_called_once()


def test_save_scan_critical_risk_score(mocker):
    session = _mock_session(mocker)
    from src.services.history_service import HistoryService
    svc = HistoryService()
    result = _make_result("CRITICAL")
    score = svc._compute_risk_score(result)
    assert score == 4


def test_save_scan_high_risk_score(mocker):
    from src.services.history_service import HistoryService
    result = _make_result("HIGH")
    score = HistoryService()._compute_risk_score(result)
    assert score == 3


def test_list_scans_returns_results(mocker):
    from src.database.models import ScanHistory
    mock_records = [MagicMock(spec=ScanHistory)]
    _mock_session(mocker, query_results=mock_records)
    from src.services.history_service import HistoryService
    results = HistoryService().list_scans(limit=10)
    assert len(results) == 1


def test_log_audit_adds_record(mocker):
    session = _mock_session(mocker)
    from src.services.history_service import HistoryService
    HistoryService().log_audit("scan_started", "scan", "scan-123", "detail text")
    session.add.assert_called_once()
    session.commit.assert_called_once()
