import pytest

from src.analyzers.tools.cvss_calculator import calculate_cvss


def test_critical_score_network_no_auth():
    # CVE-2017-5638 (Apache Struts) style: AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H = 10.0
    result = calculate_cvss("NETWORK", "LOW", "NONE", "NONE", "CHANGED", "HIGH", "HIGH", "HIGH")
    assert result["base_score"] == 10.0
    assert result["severity"] == "CRITICAL"


def test_medium_score():
    # AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N → score in MEDIUM range
    result = calculate_cvss("NETWORK", "LOW", "LOW", "NONE", "UNCHANGED", "LOW", "LOW", "NONE")
    assert 4.0 <= result["base_score"] < 7.0
    assert result["severity"] == "MEDIUM"


def test_low_score_local():
    result = calculate_cvss("LOCAL", "HIGH", "HIGH", "REQUIRED", "UNCHANGED", "LOW", "NONE", "NONE")
    assert result["base_score"] < 4.0


def test_none_impact_returns_zero():
    result = calculate_cvss("NETWORK", "LOW", "NONE", "NONE", "UNCHANGED", "NONE", "NONE", "NONE")
    assert result["base_score"] == 0.0
    assert result["severity"] == "NONE"


def test_vector_string_format():
    result = calculate_cvss("NETWORK", "LOW", "NONE", "NONE", "UNCHANGED", "HIGH", "HIGH", "HIGH")
    assert "CVSS:3.1" in result["vector"]


def test_invalid_metric_returns_error():
    result = calculate_cvss("WIRELESS", "LOW", "NONE", "NONE", "UNCHANGED", "HIGH", "HIGH", "HIGH")
    assert "error" in result


def test_score_is_rounded_to_one_decimal():
    result = calculate_cvss("NETWORK", "LOW", "LOW", "NONE", "UNCHANGED", "HIGH", "LOW", "LOW")
    score = result["base_score"]
    assert score == round(score, 1)
