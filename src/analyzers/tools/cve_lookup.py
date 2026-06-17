from __future__ import annotations

import time

import requests

_NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
_TIMEOUT = 15

# Module-level cache: cve_id (upper) → result dict
_cve_cache: dict[str, dict] = {}

# Rate limiting state
_request_times: list[float] = []
_RATE_WINDOW = 30.0
_RATE_LIMIT_ANON = 5
_RATE_LIMIT_KEY = 50


def clear_cache() -> None:
    """Clear the CVE lookup cache (used in tests)."""
    _cve_cache.clear()
    _request_times.clear()


def _rate_limit(api_key: str | None) -> None:
    """Block until a request slot is available within the NVD rate limit."""
    limit = _RATE_LIMIT_KEY if api_key else _RATE_LIMIT_ANON
    now = time.monotonic()
    cutoff = now - _RATE_WINDOW
    while _request_times and _request_times[0] < cutoff:
        _request_times.pop(0)

    if len(_request_times) >= limit:
        wait = _RATE_WINDOW - (now - _request_times[0]) + 0.1
        if wait > 0:
            time.sleep(wait)
        cutoff = time.monotonic() - _RATE_WINDOW
        while _request_times and _request_times[0] < cutoff:
            _request_times.pop(0)

    _request_times.append(time.monotonic())


def _extract_cwe(cve: dict) -> str | None:
    for weakness in cve.get("weaknesses", []):
        for desc in weakness.get("description", []):
            val = desc.get("value", "")
            if val.startswith("CWE-"):
                return val
    return None


def _fetch_cve(cve_id: str, api_key: str | None) -> dict:
    """Make one NVD API request and return parsed result (no caching)."""
    headers: dict[str, str] = {"Accept": "application/json"}
    if api_key:
        headers["apiKey"] = api_key

    _rate_limit(api_key)
    try:
        response = requests.get(
            _NVD_URL,
            params={"cveId": cve_id.upper()},
            timeout=_TIMEOUT,
            headers=headers,
        )
        response.raise_for_status()
        data = response.json()
    except requests.Timeout:
        return {"error": "NVD API timeout — proceeding without CVE data"}
    except requests.RequestException as exc:
        return {"error": f"NVD API unavailable: {exc}"}

    vulns = data.get("vulnerabilities", [])
    if not vulns:
        return {"error": f"CVE not found: {cve_id}"}

    cve = vulns[0].get("cve", {})
    descriptions = cve.get("descriptions", [])
    description = next((d["value"] for d in descriptions if d.get("lang") == "en"), "")

    metrics = cve.get("metrics", {})
    cvss_v31 = metrics.get("cvssMetricV31", [])
    cvss_v30 = metrics.get("cvssMetricV30", [])
    cvss_v2 = metrics.get("cvssMetricV2", [])

    score = severity = vector = None
    if cvss_v31:
        d = cvss_v31[0].get("cvssData", {})
        score, severity, vector = d.get("baseScore"), d.get("baseSeverity"), d.get("vectorString")
    elif cvss_v30:
        d = cvss_v30[0].get("cvssData", {})
        score, severity, vector = d.get("baseScore"), d.get("baseSeverity"), d.get("vectorString")
    elif cvss_v2:
        d = cvss_v2[0].get("cvssData", {})
        score = d.get("baseScore")
        severity = cvss_v2[0].get("baseSeverity")

    return {
        "id": cve_id.upper(),
        "description": description[:500] if description else "",
        "cvss_score": score,
        "severity": severity,
        "vector": vector,
        "published": cve.get("published", ""),
        "last_modified": cve.get("lastModified", ""),
        "cwe": _extract_cwe(cve),
        "references": [r.get("url", "") for r in cve.get("references", [])[:5]],
    }


def lookup_cve(cve_id: str, api_key: str | None = None) -> dict:
    """Look up a CVE from NVD, using module-level cache to avoid duplicate requests."""
    if not cve_id.upper().startswith("CVE-"):
        return {"error": f"Invalid CVE ID format: {cve_id}"}

    key = cve_id.upper()
    if key in _cve_cache:
        return _cve_cache[key]

    result = _fetch_cve(key, api_key)
    _cve_cache[key] = result
    return result


def prefetch_cves(cve_ids: list[str], api_key: str | None) -> None:
    """Pre-populate the cache for a list of CVE IDs before AI enrichment.

    Skips non-CVE IDs (e.g. GHSA-*) and IDs already in cache.
    Respects NVD rate limits automatically.
    """
    for cve_id in cve_ids:
        if not isinstance(cve_id, str):
            continue
        cve_upper = cve_id.upper()
        if not cve_upper.startswith("CVE-"):
            continue
        if cve_upper in _cve_cache:
            continue
        result = _fetch_cve(cve_upper, api_key)
        _cve_cache[cve_upper] = result
