import base64
from unittest.mock import MagicMock, patch

import pytest

from src.integrations.azure_devops import AzureDevOpsIntegration


@pytest.fixture()
def azdo():
    return AzureDevOpsIntegration()


def _mock_response(json_data: dict, status_code: int = 200):
    resp = MagicMock()
    resp.json.return_value = json_data
    resp.status_code = status_code
    resp.raise_for_status = MagicMock()
    if status_code >= 400:
        from requests import HTTPError
        resp.raise_for_status.side_effect = HTTPError(f"HTTP {status_code}")
    return resp


def test_list_repositories_parses_response(azdo: AzureDevOpsIntegration):
    payload = {
        "value": [
            {"id": "repo-1", "name": "Portal", "remoteUrl": "https://dev.azure.com/org/proj/_git/Portal"},
            {"id": "repo-2", "name": "Backend", "remoteUrl": "https://dev.azure.com/org/proj/_git/Backend"},
        ]
    }
    with patch("requests.get", return_value=_mock_response(payload)):
        repos = azdo.list_repositories("myorg", "myproject", "mypat")

    assert len(repos) == 2
    assert repos[0]["name"] == "Portal"


def test_list_repositories_raises_on_auth_failure(azdo: AzureDevOpsIntegration):
    with patch("requests.get", return_value=_mock_response({}, status_code=401)):
        with pytest.raises(Exception):
            azdo.list_repositories("myorg", "myproject", "badpat")


def test_list_branches_strips_refs_prefix(azdo: AzureDevOpsIntegration):
    payload = {
        "value": [
            {"name": "refs/heads/main"},
            {"name": "refs/heads/develop"},
            {"name": "refs/heads/release/1.0"},
        ]
    }
    with patch("requests.get", return_value=_mock_response(payload)):
        branches = azdo.list_branches("myorg", "myproject", "repo-1", "mypat")

    assert branches == ["main", "develop", "release/1.0"]


def test_auth_header_uses_basic_auth(azdo: AzureDevOpsIntegration):
    header = azdo._auth_header("mypat")
    expected = base64.b64encode(b":mypat").decode()
    assert header["Authorization"] == f"Basic {expected}"


def test_list_repositories_empty_value(azdo: AzureDevOpsIntegration):
    with patch("requests.get", return_value=_mock_response({"value": []})):
        repos = azdo.list_repositories("org", "proj", "pat")
    assert repos == []
