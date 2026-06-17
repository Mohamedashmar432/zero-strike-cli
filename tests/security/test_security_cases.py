"""
Security tests — validate hardening and edge-case behavior.
"""
import os
from unittest.mock import MagicMock, patch

import pytest

from src.integrations.azure_devops import AzureDevOpsIntegration
from src.services.scan_service import ScanConfig, ScanService
from src.utils.logger import get_logger
from src.utils.tool_validator import ToolValidator


def test_invalid_repo_url_raises(tmp_path):
    mock_result = MagicMock()
    mock_result.returncode = 128
    mock_result.stderr = "fatal: repository not found"

    with patch("subprocess.run", return_value=mock_result):
        with pytest.raises(RuntimeError, match="git clone failed"):
            AzureDevOpsIntegration().clone(
                repo_url="https://dev.azure.com/invalid/repo",
                branch="main",
                pat="test",
                target_dir=tmp_path,
            )


def test_pat_not_leaked_in_clone_error(tmp_path):
    secret_pat = "super_secret_pat_12345"
    mock_result = MagicMock()
    mock_result.returncode = 128
    mock_result.stderr = f"fatal: auth failed for :{secret_pat}@dev.azure.com"

    with patch("subprocess.run", return_value=mock_result):
        with pytest.raises(RuntimeError) as exc_info:
            AzureDevOpsIntegration().clone(
                repo_url="https://dev.azure.com/org/proj/_git/repo",
                branch="main",
                pat=secret_pat,
                target_dir=tmp_path,
            )

    assert secret_pat not in str(exc_info.value)


def test_missing_pat_raises_before_clone(mocker):
    mocker.patch("src.services.scan_service.ToolValidator.assert_all_present")
    mocker.patch.dict(os.environ, {}, clear=True)
    # Ensure DB fallback also returns nothing so the error is always raised
    mock_cfg = mocker.MagicMock()
    mock_cfg.get_default_source_control.return_value = None
    mocker.patch("src.services.config_service.ConfigService", return_value=mock_cfg)

    config = ScanConfig(
        source="azure-devops",
        repo_url="https://dev.azure.com/org/proj/_git/repo",
        branch="main",
        ai_provider="anthropic",
        output_dir="/tmp/reports",
    )

    with pytest.raises(RuntimeError, match="AZURE_PAT"):
        ScanService().execute(config)


def test_missing_scanner_raises(mocker):
    with patch("shutil.which", return_value=None):
        with pytest.raises(RuntimeError, match="Missing required scanner"):
            ToolValidator().assert_all_present()


def test_malformed_branch_propagates_to_git_error(tmp_path):
    mock_result = MagicMock()
    mock_result.returncode = 128
    mock_result.stderr = "error: pathspec 'invalid branch!!' did not match"

    with patch("subprocess.run", return_value=mock_result):
        with pytest.raises(RuntimeError, match="git clone failed"):
            AzureDevOpsIntegration().clone(
                repo_url="https://dev.azure.com/org/proj/_git/repo",
                branch="invalid branch!!",
                pat="test",
                target_dir=tmp_path,
            )
