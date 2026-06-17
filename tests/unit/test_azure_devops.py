from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from src.integrations.azure_devops import AzureDevOpsIntegration


@pytest.fixture()
def integration():
    return AzureDevOpsIntegration()


def test_mask_url(integration: AzureDevOpsIntegration):
    masked = integration._mask_url("https://:supersecret@dev.azure.com/org/project/_git/repo")
    assert "supersecret" not in masked
    assert "***" in masked


def test_extract_repo_name(integration: AzureDevOpsIntegration):
    assert integration._extract_repo_name("https://dev.azure.com/org/project/_git/myrepo") == "myrepo"
    assert integration._extract_repo_name("https://github.com/org/repo.git") == "repo"


def test_extract_repo_name_decodes_url_encoding(integration: AzureDevOpsIntegration):
    # Azure DevOps repos with spaces in the name appear as %20 in the URL.
    # The folder on disk must NOT contain %20 — scanners (Semgrep, OSV) reject it.
    name = integration._extract_repo_name(
        "https://dev.azure.com/org/proj/_git/Productive%20Tracking"
    )
    assert name == "Productive Tracking"
    assert "%" not in name


def test_extract_repo_name_decodes_other_encoding(integration: AzureDevOpsIntegration):
    name = integration._extract_repo_name(
        "https://dev.azure.com/org/proj/_git/My%20Cool%20App"
    )
    assert name == "My Cool App"


def test_mask_pat_in_text(integration: AzureDevOpsIntegration):
    result = integration._mask_pat_in_text("error: auth failed for pat=abc123", "abc123")
    assert "abc123" not in result
    assert "***REDACTED***" in result


def test_clone_success(integration: AzureDevOpsIntegration, tmp_path: Path):
    mock_result = MagicMock()
    mock_result.returncode = 0
    mock_result.stderr = ""

    with patch("subprocess.run", return_value=mock_result):
        clone_path = integration.clone(
            repo_url="https://dev.azure.com/org/proj/_git/myrepo",
            branch="main",
            pat="testpat",
            target_dir=tmp_path,
            scan_id="test-scan",
        )
    assert clone_path == tmp_path / "myrepo"


def test_clone_failure_raises(integration: AzureDevOpsIntegration, tmp_path: Path):
    mock_result = MagicMock()
    mock_result.returncode = 128
    mock_result.stderr = "fatal: repository not found"

    with patch("subprocess.run", return_value=mock_result):
        with pytest.raises(RuntimeError, match="git clone failed"):
            integration.clone(
                repo_url="https://dev.azure.com/org/proj/_git/missing",
                branch="main",
                pat="testpat",
                target_dir=tmp_path,
            )
