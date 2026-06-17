from unittest.mock import MagicMock, patch

import pytest

from src.analyzers.tools.cve_lookup import lookup_cve, prefetch_cves, clear_cache


@pytest.fixture(autouse=True)
def reset_cache():
    clear_cache()
    yield
    clear_cache()


def _mock_nvd_response(vulns: list) -> MagicMock:
    resp = MagicMock()
    resp.json.return_value = {"vulnerabilities": vulns}
    resp.raise_for_status = MagicMock()
    return resp


def test_returns_cvss_score_for_valid_cve():
    vuln = {
        "cve": {
            "descriptions": [{"lang": "en", "value": "A critical vulnerability"}],
            "metrics": {
                "cvssMetricV31": [{
                    "cvssData": {
                        "baseScore": 9.8,
                        "baseSeverity": "CRITICAL",
                        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    }
                }]
            },
            "published": "2024-01-01",
            "references": [{"url": "https://example.com"}],
        }
    }
    with patch("requests.get", return_value=_mock_nvd_response([vuln])):
        result = lookup_cve("CVE-2024-1234")

    assert result["cvss_score"] == 9.8
    assert result["severity"] == "CRITICAL"
    assert result["id"] == "CVE-2024-1234"


def test_returns_error_on_timeout():
    import requests
    with patch("requests.get", side_effect=requests.Timeout()):
        result = lookup_cve("CVE-2024-9999")
    assert "error" in result
    assert "timeout" in result["error"].lower()


def test_returns_error_for_unknown_cve():
    with patch("requests.get", return_value=_mock_nvd_response([])):
        result = lookup_cve("CVE-0000-0000")
    assert "error" in result


def test_invalid_cve_format_rejected():
    result = lookup_cve("not-a-cve")
    assert "error" in result


def test_falls_back_to_v30_when_v31_missing():
    vuln = {
        "cve": {
            "descriptions": [{"lang": "en", "value": "A vulnerability"}],
            "metrics": {
                "cvssMetricV30": [{
                    "cvssData": {
                        "baseScore": 7.5,
                        "baseSeverity": "HIGH",
                        "vectorString": "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                    }
                }]
            },
            "published": "2023-06-01",
            "references": [],
        }
    }
    with patch("requests.get", return_value=_mock_nvd_response([vuln])):
        result = lookup_cve("CVE-2023-5678")
    assert result["cvss_score"] == 7.5


# ── New tests for API key, caching, rate limiting, prefetch ──────────────────

def _full_nvd_response(cve_id: str) -> dict:
    return {
        "vulnerabilities": [{
            "cve": {
                "id": cve_id,
                "descriptions": [{"lang": "en", "value": "Test description"}],
                "published": "2021-12-10T00:00:00.000",
                "lastModified": "2022-01-01T00:00:00.000",
                "weaknesses": [{"description": [{"value": "CWE-502"}]}],
                "metrics": {
                    "cvssMetricV31": [{
                        "cvssData": {
                            "baseScore": 10.0,
                            "baseSeverity": "CRITICAL",
                            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                        }
                    }]
                },
                "references": [{"url": "https://example.com"}],
            }
        }]
    }


def test_lookup_cve_without_key_no_apikey_header(mocker):
    mock_resp = MagicMock()
    mock_resp.raise_for_status.return_value = None
    mock_resp.json.return_value = _full_nvd_response("CVE-2021-44228")
    mock_get = mocker.patch("requests.get", return_value=mock_resp)
    mocker.patch("src.analyzers.tools.cve_lookup.time.sleep")

    result = lookup_cve("CVE-2021-44228")
    assert result["cvss_score"] == 10.0
    call_headers = mock_get.call_args[1]["headers"]
    assert "apiKey" not in call_headers


def test_lookup_cve_with_api_key_sends_header(mocker):
    mock_resp = MagicMock()
    mock_resp.raise_for_status.return_value = None
    mock_resp.json.return_value = _full_nvd_response("CVE-2021-44228")
    mock_get = mocker.patch("requests.get", return_value=mock_resp)
    mocker.patch("src.analyzers.tools.cve_lookup.time.sleep")

    lookup_cve("CVE-2021-44228", api_key="test-nvd-key")
    call_headers = mock_get.call_args[1]["headers"]
    assert call_headers["apiKey"] == "test-nvd-key"


def test_lookup_cve_uses_cache_on_second_call(mocker):
    mock_resp = MagicMock()
    mock_resp.raise_for_status.return_value = None
    mock_resp.json.return_value = _full_nvd_response("CVE-2021-44228")
    mock_get = mocker.patch("requests.get", return_value=mock_resp)
    mocker.patch("src.analyzers.tools.cve_lookup.time.sleep")

    lookup_cve("CVE-2021-44228")
    lookup_cve("CVE-2021-44228")
    assert mock_get.call_count == 1  # second call served from cache


def test_prefetch_cves_populates_cache(mocker):
    mock_resp = MagicMock()
    mock_resp.raise_for_status.return_value = None
    mock_resp.json.return_value = _full_nvd_response("CVE-2021-44228")
    mocker.patch("requests.get", return_value=mock_resp)
    mocker.patch("src.analyzers.tools.cve_lookup.time.sleep")

    prefetch_cves(["CVE-2021-44228"], api_key="test-key")
    mock_get2 = mocker.patch("requests.get")
    lookup_cve("CVE-2021-44228")
    mock_get2.assert_not_called()


def test_prefetch_skips_non_cve_ids(mocker):
    mock_resp = MagicMock()
    mock_resp.raise_for_status.return_value = None
    mock_resp.json.return_value = _full_nvd_response("CVE-2021-44228")
    mock_get = mocker.patch("requests.get", return_value=mock_resp)
    mocker.patch("src.analyzers.tools.cve_lookup.time.sleep")

    prefetch_cves(["GHSA-1234-5678-abcd", "CVE-2021-44228"], api_key=None)
    assert mock_get.call_count == 1


def test_cwe_extracted_from_weaknesses(mocker):
    mock_resp = MagicMock()
    mock_resp.raise_for_status.return_value = None
    mock_resp.json.return_value = _full_nvd_response("CVE-2021-44228")
    mocker.patch("requests.get", return_value=mock_resp)
    mocker.patch("src.analyzers.tools.cve_lookup.time.sleep")

    result = lookup_cve("CVE-2021-44228")
    assert result["cwe"] == "CWE-502"
