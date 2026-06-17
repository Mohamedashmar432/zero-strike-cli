from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from src.analyzers.tools.scanner_tools import ScannerTools
from src.schemas.finding import RawFinding


def _make_finding(**kwargs) -> RawFinding:
    defaults = dict(scanner="semgrep", severity="HIGH", title="Test", description="d", file="f.py")
    defaults.update(kwargs)
    return RawFinding(**defaults)


def test_run_semgrep_returns_serialized_findings(tmp_path: Path):
    findings = [_make_finding(scanner="semgrep")]
    with patch("src.analyzers.tools.scanner_tools.SemgrepScanner.scan", return_value=findings):
        result = ScannerTools(tmp_path).run_semgrep()
    assert result["scanner"] == "semgrep"
    assert result["total_found"] == 1
    assert result["returned"] == 1
    assert result["findings"][0]["scanner"] == "semgrep"


def test_run_gitleaks_returns_serialized_findings(tmp_path: Path):
    findings = [_make_finding(scanner="gitleaks", severity="CRITICAL")]
    with patch("src.analyzers.tools.scanner_tools.GitleaksScanner.scan", return_value=findings):
        result = ScannerTools(tmp_path).run_gitleaks()
    assert result["scanner"] == "gitleaks"
    assert result["total_found"] == 1


def test_run_osv_scanner_returns_serialized_findings(tmp_path: Path):
    findings = [_make_finding(scanner="osv-scanner", severity="MEDIUM")]
    with patch("src.analyzers.tools.scanner_tools.OSVScanner.scan", return_value=findings):
        result = ScannerTools(tmp_path).run_osv_scanner()
    assert result["scanner"] == "osv-scanner"


def test_scanner_failure_returns_error_dict(tmp_path: Path):
    with patch("src.analyzers.tools.scanner_tools.SemgrepScanner.scan", side_effect=RuntimeError("crashed")):
        result = ScannerTools(tmp_path).run_semgrep()
    assert "error" in result
    assert result["findings"] == []


def test_empty_findings_returns_zero_count(tmp_path: Path):
    with patch("src.analyzers.tools.scanner_tools.GitleaksScanner.scan", return_value=[]):
        result = ScannerTools(tmp_path).run_gitleaks()
    assert result["total_found"] == 0
    assert result["findings"] == []


def test_truncation_keeps_top_severity_first(tmp_path: Path):
    """Findings over the limit should be trimmed; CRITICAL/HIGH survive the cut."""
    low_findings = [_make_finding(severity="LOW") for _ in range(60)]
    critical = _make_finding(severity="CRITICAL", title="CriticalBug")
    all_findings = low_findings + [critical]

    with patch("src.analyzers.tools.scanner_tools.SemgrepScanner.scan", return_value=all_findings):
        result = ScannerTools(tmp_path, max_findings=10).run_semgrep()

    assert result["total_found"] == 61
    assert result["returned"] == 10
    # CRITICAL should be in the returned set (sorted first)
    titles = [f["title"] for f in result["findings"]]
    assert "CriticalBug" in titles
    assert "note" in result


def test_truncation_note_absent_when_under_limit(tmp_path: Path):
    findings = [_make_finding() for _ in range(5)]
    with patch("src.analyzers.tools.scanner_tools.SemgrepScanner.scan", return_value=findings):
        result = ScannerTools(tmp_path, max_findings=50).run_semgrep()
    assert "note" not in result


def test_run_config_secrets_returns_serialized_findings(tmp_path: Path):
    findings = [_make_finding(scanner="config-secrets", severity="CRITICAL", title="Secret exposed: Azure Storage Connection String")]
    with patch("src.analyzers.tools.scanner_tools.ConfigSecretScanner.scan", return_value=findings):
        result = ScannerTools(tmp_path).run_config_secrets()
    assert result["scanner"] == "config-secrets"
    assert result["total_found"] == 1
    assert result["returned"] == 1
    assert result["findings"][0]["title"] == "Secret exposed: Azure Storage Connection String"


def test_run_config_secrets_error_returns_error_dict(tmp_path: Path):
    with patch("src.analyzers.tools.scanner_tools.ConfigSecretScanner.scan", side_effect=RuntimeError("crashed")):
        result = ScannerTools(tmp_path).run_config_secrets()
    assert "error" in result
    assert result["findings"] == []
