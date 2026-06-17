from __future__ import annotations

import subprocess
from pathlib import Path
from unittest.mock import MagicMock, call, patch

import pytest

from src.integrations.github import GitHubIntegration


@pytest.fixture()
def gh():
    return GitHubIntegration()


def _mock_response(json_data, status_code: int = 200, links: dict | None = None):
    resp = MagicMock()
    resp.json.return_value = json_data
    resp.status_code = status_code
    resp.links = links or {}
    resp.raise_for_status = MagicMock()
    if status_code >= 400:
        from requests import HTTPError
        resp.raise_for_status.side_effect = HTTPError(f"HTTP {status_code}")
    return resp


# ─── Clone tests ──────────────────────────────────────────────────────────────


def test_clone_with_token_injects_credentials(gh: GitHubIntegration, tmp_path: Path):
    mock_result = MagicMock()
    mock_result.returncode = 0
    mock_result.stderr = ""

    with patch("subprocess.run", return_value=mock_result) as mock_run:
        result = gh.clone(
            repo_url="https://github.com/owner/myrepo.git",
            branch="main",
            token="mytoken123",
            target_dir=tmp_path,
        )

    assert result == tmp_path / "myrepo"
    args = mock_run.call_args[0][0]
    assert any("x-access-token:mytoken123@github.com" in arg for arg in args)


def test_clone_public_no_token_does_not_inject_credentials(gh: GitHubIntegration, tmp_path: Path):
    mock_result = MagicMock()
    mock_result.returncode = 0
    mock_result.stderr = ""

    with patch("subprocess.run", return_value=mock_result) as mock_run:
        gh.clone(
            repo_url="https://github.com/owner/myrepo",
            branch="main",
            token="",
            target_dir=tmp_path,
        )

    args = mock_run.call_args[0][0]
    assert not any("x-access-token:" in arg for arg in args)
    assert any("github.com/owner/myrepo" in arg for arg in args)


def test_clone_failure_raises_runtime_error(gh: GitHubIntegration, tmp_path: Path):
    mock_result = MagicMock()
    mock_result.returncode = 128
    mock_result.stderr = "fatal: repository not found"

    with patch("subprocess.run", return_value=mock_result):
        with pytest.raises(RuntimeError, match="git clone failed"):
            gh.clone("https://github.com/owner/repo", "main", "", tmp_path)


def test_clone_masks_token_in_error_message(gh: GitHubIntegration, tmp_path: Path):
    mock_result = MagicMock()
    mock_result.returncode = 128
    mock_result.stderr = "error: authentication failed for 'https://x-access-token:supersecret@github.com/owner/repo'"

    with patch("subprocess.run", return_value=mock_result):
        with pytest.raises(RuntimeError) as exc_info:
            gh.clone("https://github.com/owner/repo", "main", "supersecret", tmp_path)

    assert "supersecret" not in str(exc_info.value)
    assert "***REDACTED***" in str(exc_info.value)


def test_extract_repo_name_strips_dot_git(gh: GitHubIntegration):
    assert gh._extract_repo_name("https://github.com/owner/myrepo.git") == "myrepo"


def test_extract_repo_name_no_dot_git(gh: GitHubIntegration):
    assert gh._extract_repo_name("https://github.com/owner/myrepo") == "myrepo"


def test_mask_url_hides_token(gh: GitHubIntegration):
    url = "https://x-access-token:supersecret@github.com/owner/repo"
    masked = gh._mask_url(url)
    assert "supersecret" not in masked
    assert "***" in masked


# ─── Auth header tests ────────────────────────────────────────────────────────


def test_auth_headers_with_token(gh: GitHubIntegration):
    headers = gh._auth_headers("mytoken")
    assert headers["Authorization"] == "Bearer mytoken"
    assert "Accept" in headers


def test_auth_headers_without_token_omits_authorization(gh: GitHubIntegration):
    headers = gh._auth_headers("")
    assert "Authorization" not in headers
    assert "Accept" in headers


# ─── Build authenticated URL tests ────────────────────────────────────────────


def test_build_authenticated_url_with_token(gh: GitHubIntegration):
    url = gh._build_authenticated_url("https://github.com/owner/repo.git", "tok123")
    assert "x-access-token:tok123@github.com" in url


def test_build_authenticated_url_without_token_unchanged(gh: GitHubIntegration):
    original = "https://github.com/owner/repo.git"
    assert gh._build_authenticated_url(original, "") == original


# ─── list_repositories tests ─────────────────────────────────────────────────


def test_list_repositories_returns_repos(gh: GitHubIntegration):
    payload = [
        {"name": "repo-one", "clone_url": "https://github.com/owner/repo-one.git"},
        {"name": "repo-two", "clone_url": "https://github.com/owner/repo-two.git"},
    ]
    with patch("requests.get", return_value=_mock_response(payload)):
        repos = gh.list_repositories("owner", "mytoken")

    assert len(repos) == 2
    assert repos[0]["name"] == "repo-one"


def test_list_repositories_paginates(gh: GitHubIntegration):
    page1 = [{"name": "repo-a", "clone_url": "https://github.com/owner/repo-a.git"}]
    page2 = [{"name": "repo-b", "clone_url": "https://github.com/owner/repo-b.git"}]

    resp1 = _mock_response(page1, links={"next": {"url": "https://api.github.com/user/repos?page=2"}})
    resp2 = _mock_response(page2, links={})

    with patch("requests.get", side_effect=[resp1, resp2]):
        repos = gh.list_repositories("owner", "mytoken")

    assert len(repos) == 2
    assert {r["name"] for r in repos} == {"repo-a", "repo-b"}


def test_list_repositories_empty(gh: GitHubIntegration):
    with patch("requests.get", return_value=_mock_response([])):
        repos = gh.list_repositories("owner", "mytoken")
    assert repos == []


def test_list_repositories_raises_on_401(gh: GitHubIntegration):
    with patch("requests.get", return_value=_mock_response({}, status_code=401)):
        with pytest.raises(Exception):
            gh.list_repositories("owner", "badtoken")


# ─── list_branches tests ──────────────────────────────────────────────────────


def test_list_branches_returns_names(gh: GitHubIntegration):
    payload = [{"name": "main"}, {"name": "develop"}, {"name": "feature/x"}]
    with patch("requests.get", return_value=_mock_response(payload)):
        branches = gh.list_branches("owner", "repo", "mytoken")

    assert branches == ["main", "develop", "feature/x"]


def test_list_branches_public_no_token_sends_no_auth_header(gh: GitHubIntegration):
    payload = [{"name": "main"}]
    with patch("requests.get", return_value=_mock_response(payload)) as mock_get:
        gh.list_branches("owner", "repo", "")

    _, kwargs = mock_get.call_args
    headers = kwargs.get("headers", {})
    assert "Authorization" not in headers


def test_list_branches_empty(gh: GitHubIntegration):
    with patch("requests.get", return_value=_mock_response([])):
        branches = gh.list_branches("owner", "repo", "tok")
    assert branches == []
