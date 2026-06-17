# NVD Integration + PDF Report Improvements Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add NVD API key support with live CVE enrichment, normalize all file paths in reports to repo-relative, capture code snippets into findings, and redesign the PDF/HTML template to include a cover page, OWASP compliance page, and code evidence in findings.

**Architecture:** NVD key stored encrypted in `UserPreferences`; prefetch all CVEs after OSV scan (Phase 1) before AI enrichment (Phase 2). Path normalization lives in `BaseScanner.scan()` so all scanners benefit automatically. A single `report.html.j2` serves both HTML and PDF — print CSS handles pagination.

**Tech Stack:** Python 3.11+, SQLAlchemy, Jinja2, litellm, requests, weasyprint/xhtml2pdf

---

## File Map

| Action | File | Responsibility |
|--------|------|----------------|
| Create | `src/utils/path_utils.py` | `relativize_path()` — strip repo root from absolute scanner paths |
| Modify | `src/scanners/base.py` | Call `relativize_path` in `scan()` after `_run()` |
| Modify | `src/services/config_service.py` | `set_nvd_api_key()` / `get_nvd_api_key()` encrypted via `UserPreferences` |
| Modify | `src/main.py` | Add `config nvd` command; update config menu |
| Modify | `src/analyzers/tools/cve_lookup.py` | Add `api_key` param, module cache, rate limiter, `prefetch_cves()` |
| Modify | `src/schemas/finding.py` | Add `code_snippet: str \| None` to `EnrichedFinding` |
| Modify | `src/schemas/scan_result.py` | Add `repo_name` / `project_name` properties |
| Modify | `src/analyzers/agent_runner.py` | Prefetch CVEs after Phase 1; populate `code_snippet` in `_merge_enrichment` |
| Modify | `src/reporting/templates/report.html.j2` | Cover page redesign, OWASP compliance page, code evidence |
| Create | `tests/unit/test_path_utils.py` | Unit tests for `relativize_path` |
| Create | `tests/unit/test_cve_lookup.py` | Unit tests for API key, caching, rate limiting, prefetch |
| Modify | `tests/unit/test_config_service.py` | Add NVD key storage tests |

---

## Task 1: Path Normalization Utility

**Files:**
- Create: `src/utils/path_utils.py`
- Create: `tests/unit/test_path_utils.py`

- [ ] **Step 1: Write failing tests**

```python
# tests/unit/test_path_utils.py
from pathlib import Path
from src.utils.path_utils import relativize_path

def test_strips_repo_root_windows_absolute():
    repo = Path("C:/Users/user/temp/scan_abc/myrepo")
    result = relativize_path("C:/Users/user/temp/scan_abc/myrepo/backend/app.py", repo)
    assert result == "backend/app.py"

def test_strips_repo_root_posix_absolute():
    repo = Path("/tmp/scan_abc/myrepo")
    result = relativize_path("/tmp/scan_abc/myrepo/src/main.py", repo)
    assert result == "src/main.py"

def test_already_relative_passthrough():
    repo = Path("/tmp/scan_abc/myrepo")
    result = relativize_path("backend/app.py", repo)
    assert result == "backend/app.py"

def test_empty_path_returns_empty():
    repo = Path("/tmp/scan_abc/myrepo")
    result = relativize_path("", repo)
    assert result == ""

def test_path_outside_repo_returns_basename():
    repo = Path("/tmp/scan_abc/myrepo")
    result = relativize_path("/completely/different/path/file.py", repo)
    assert result == "file.py"

def test_uses_forward_slashes():
    repo = Path("C:/Users/user/temp/scan_abc/myrepo")
    result = relativize_path("C:\\Users\\user\\temp\\scan_abc\\myrepo\\backend\\app.py", repo)
    assert "/" in result
    assert "\\" not in result
```

- [ ] **Step 2: Run tests — expect FAIL (ImportError)**

```
pytest tests/unit/test_path_utils.py -v
```
Expected: `ModuleNotFoundError: No module named 'src.utils.path_utils'`

- [ ] **Step 3: Implement path_utils.py**

```python
# src/utils/path_utils.py
from __future__ import annotations
from pathlib import Path, PurePosixPath, PureWindowsPath


def relativize_path(file_path: str, repo_root: Path) -> str:
    """Return file_path relative to repo_root, using forward slashes.

    Falls back to basename if the path is outside repo_root.
    Already-relative paths are returned as-is (normalized to forward slashes).
    """
    if not file_path:
        return ""

    # Normalize to forward slashes for cross-platform consistency
    normalized = file_path.replace("\\", "/")
    repo_str = str(repo_root.resolve()).replace("\\", "/")

    if not normalized.startswith("/") and ":" not in normalized:
        # Already relative
        return normalized

    if normalized.startswith(repo_str + "/"):
        return normalized[len(repo_str) + 1:]

    # Outside repo root — return just the filename
    return normalized.rsplit("/", 1)[-1]
```

- [ ] **Step 4: Run tests — expect PASS**

```
pytest tests/unit/test_path_utils.py -v
```
Expected: 6 passed

- [ ] **Step 5: Commit**

```
git add src/utils/path_utils.py tests/unit/test_path_utils.py
git commit -m "feat: add relativize_path utility for repo-relative file paths"
```

---

## Task 2: Apply Path Normalization in BaseScanner

**Files:**
- Modify: `src/scanners/base.py`

- [ ] **Step 1: Update `BaseScanner.scan()` to normalize paths**

Current `scan()` at `src/scanners/base.py:16-21`:
```python
def scan(self, repo_path: Path, scan_id: str = "") -> list[RawFinding]:
    _log = get_logger(__name__, scan_id)
    _log.info("Starting %s scanner on %s", self.name, repo_path)
    findings = self._run(repo_path)
    _log.info("%s scanner found %d findings", self.name, len(findings))
    return findings
```

Replace with:
```python
def scan(self, repo_path: Path, scan_id: str = "") -> list[RawFinding]:
    from src.utils.path_utils import relativize_path
    _log = get_logger(__name__, scan_id)
    _log.info("Starting %s scanner on %s", self.name, repo_path)
    findings = self._run(repo_path)
    for f in findings:
        f.file = relativize_path(f.file, repo_path)
    _log.info("%s scanner found %d findings", self.name, len(findings))
    return findings
```

- [ ] **Step 2: Verify existing scanner tests still pass**

```
pytest tests/unit/test_scanner_runner.py -v
```
Expected: all pass (scanner tests use relative/mock paths)

- [ ] **Step 3: Commit**

```
git add src/scanners/base.py
git commit -m "feat: normalize scanner finding paths to repo-relative in BaseScanner"
```

---

## Task 3: NVD API Key Storage in ConfigService

**Files:**
- Modify: `src/services/config_service.py`
- Modify: `tests/unit/test_config_service.py`

- [ ] **Step 1: Write failing tests**

Add to `tests/unit/test_config_service.py`:
```python
def test_set_nvd_api_key_stores_encrypted(mocker):
    session = _make_session_mock(mocker, return_value=None)
    from src.services.config_service import ConfigService
    ConfigService().set_nvd_api_key("nvd-test-key-123")
    session.add.assert_called_once()
    # Verify value stored is encrypted (not plaintext)
    added_obj = session.add.call_args[0][0]
    assert added_obj.value != "nvd-test-key-123"
    assert added_obj.value.startswith("ENC(")


def test_get_nvd_api_key_returns_decrypted(mocker):
    from src.database.models import UserPreferences
    pref = UserPreferences(key="nvd_api_key", value="ENC(nvd-test-key-123)")
    mocker.patch("src.services.config_service.init_db")
    mocker.patch("src.services.config_service._enc.decrypt", return_value="nvd-test-key-123")
    session = MagicMock()
    session.query.return_value.filter_by.return_value.first.return_value = pref
    mocker.patch("src.services.config_service.get_session_factory", return_value=lambda: session)
    from src.services.config_service import ConfigService
    result = ConfigService().get_nvd_api_key()
    assert result == "nvd-test-key-123"


def test_get_nvd_api_key_returns_none_when_not_set(mocker):
    _make_session_mock(mocker, return_value=None)
    from src.services.config_service import ConfigService
    result = ConfigService().get_nvd_api_key()
    assert result is None
```

- [ ] **Step 2: Run tests — expect FAIL**

```
pytest tests/unit/test_config_service.py::test_set_nvd_api_key_stores_encrypted -v
```
Expected: `AttributeError: 'ConfigService' object has no attribute 'set_nvd_api_key'`

- [ ] **Step 3: Add NVD methods to ConfigService**

Add after the `get_preference` method in `src/services/config_service.py`:
```python
# ─── NVD Configuration ───────────────────────────────────────────────

def set_nvd_api_key(self, api_key: str) -> None:
    """Store NVD API key encrypted in UserPreferences."""
    encrypted = _enc.encrypt(api_key)
    session = _session()
    try:
        existing = session.query(UserPreferences).filter_by(key="nvd_api_key").first()
        if existing:
            existing.value = encrypted
            existing.updated_at = datetime.utcnow()
        else:
            session.add(UserPreferences(key="nvd_api_key", value=encrypted))
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()

def get_nvd_api_key(self) -> str | None:
    """Return decrypted NVD API key, or None if not configured."""
    session = _session()
    try:
        pref = session.query(UserPreferences).filter_by(key="nvd_api_key").first()
        if not pref:
            return None
        return _enc.decrypt(pref.value)
    finally:
        session.close()
```

- [ ] **Step 4: Run NVD tests — expect PASS**

```
pytest tests/unit/test_config_service.py -v
```
Expected: all pass

- [ ] **Step 5: Commit**

```
git add src/services/config_service.py tests/unit/test_config_service.py
git commit -m "feat: add encrypted NVD API key storage to ConfigService"
```

---

## Task 4: NVD Configuration CLI Command

**Files:**
- Modify: `src/main.py`

- [ ] **Step 1: Add `config nvd` command and update config menu**

In `src/main.py`, update the `config_menu` callback (around line 234):
```python
@config_app.callback(invoke_without_command=True)
def config_menu(ctx: typer.Context) -> None:
    """Interactive configuration menu."""
    if ctx.invoked_subcommand:
        return
    console.print("\n[bold]Zero-Strike Configuration[/bold]\n")
    console.print("  configure  → [dim]zero-strike config llm[/dim]         Add LLM provider")
    console.print("  configure  → [dim]zero-strike config azure[/dim]       Add Azure DevOps")
    console.print("  configure  → [dim]zero-strike config nvd[/dim]         Configure NVD API key")
    console.print("  view       → [dim]zero-strike config show[/dim]        View all config")
    console.print("  test       → [dim]zero-strike config test[/dim]        Test connections")
    console.print("  remove     → [dim]zero-strike config remove-llm[/dim]   Remove an LLM entry")
    console.print("  remove     → [dim]zero-strike config remove-azure[/dim]  Remove an Azure entry")
    console.print()
```

Then add the new command after `config_azure` (after line ~366):
```python
@config_app.command("nvd")
def config_nvd() -> None:
    """Configure NVD (National Vulnerability Database) API key for enriched CVE data."""
    from src.services.config_service import ConfigService
    import requests

    console.print("\n[bold]Configure NVD API Key[/bold]")
    console.print("[dim]Get a free API key at https://nvd.nist.gov/developers/request-an-api-key[/dim]")
    console.print("[dim]Without a key: 5 requests/30s  |  With a key: 50 requests/30s[/dim]\n")

    api_key = Prompt.ask("NVD API Key", password=True).strip()
    if not api_key:
        console.print("[red]API key cannot be empty.[/red]")
        raise typer.Exit(1)

    console.print("\n[dim]Testing NVD connection…[/dim]")
    try:
        resp = requests.get(
            "https://services.nvd.nist.gov/rest/json/cves/2.0",
            params={"cveId": "CVE-2021-44228"},
            headers={"apiKey": api_key, "Accept": "application/json"},
            timeout=15,
        )
        if resp.status_code == 403:
            console.print("[red]NVD rejected the API key (403 Forbidden). Check key and try again.[/red]")
            raise typer.Exit(1)
        resp.raise_for_status()
        vulns = resp.json().get("vulnerabilities", [])
        if vulns:
            console.print("[green]Connection successful — NVD API key is valid.[/green]")
        else:
            console.print("[yellow]Connected but CVE-2021-44228 not found — key may be valid.[/yellow]")
    except requests.Timeout:
        console.print("[yellow]NVD API timed out. Saving key anyway — NVD may be temporarily slow.[/yellow]")
    except requests.RequestException as exc:
        console.print(f"[red]Connection failed: {exc}[/red]")
        if not Confirm.ask("Save key anyway?", default=False):
            raise typer.Exit(1)

    ConfigService().set_nvd_api_key(api_key)
    console.print("[green]NVD API key saved (encrypted).[/green]")
```

Also update `config_show` to display NVD key status. Inside `config_show`, after the Source Control table, add:
```python
    # NVD Configuration
    nvd_key = svc.get_nvd_api_key()
    if nvd_key:
        masked_nvd = f"{'*' * (len(nvd_key) - 4)}{nvd_key[-4:]}" if len(nvd_key) > 4 else "****"
        console.print(f"\n[bold]NVD API Key:[/bold] {masked_nvd} [green](configured)[/green]")
    else:
        console.print("\n[bold]NVD API Key:[/bold] [yellow]not configured (anonymous rate limit: 5 req/30s)[/yellow]")
```

- [ ] **Step 2: Verify CLI is importable (no syntax errors)**

```
python -c "from src.main import app; print('OK')"
```
Expected: `OK`

- [ ] **Step 3: Commit**

```
git add src/main.py
git commit -m "feat: add zero-strike config nvd command with connection test"
```

---

## Task 5: CVE Lookup with API Key, Caching, Rate Limiting, and Prefetch

**Files:**
- Modify: `src/analyzers/tools/cve_lookup.py`
- Create: `tests/unit/test_cve_lookup.py`

- [ ] **Step 1: Write failing tests**

```python
# tests/unit/test_cve_lookup.py
from unittest.mock import MagicMock, patch
import pytest
from src.analyzers.tools.cve_lookup import lookup_cve, prefetch_cves, clear_cache


@pytest.fixture(autouse=True)
def reset_cache():
    clear_cache()
    yield
    clear_cache()


def _mock_nvd_response(cve_id: str) -> dict:
    return {
        "vulnerabilities": [{
            "cve": {
                "id": cve_id,
                "descriptions": [{"lang": "en", "value": "Test description"}],
                "published": "2021-12-10T00:00:00.000",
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
    mock_resp.json.return_value = _mock_nvd_response("CVE-2021-44228")
    mock_get = mocker.patch("src.analyzers.tools.cve_lookup.requests.get", return_value=mock_resp)

    result = lookup_cve("CVE-2021-44228")
    assert result["cvss_score"] == 10.0
    call_headers = mock_get.call_args[1]["headers"]
    assert "apiKey" not in call_headers


def test_lookup_cve_with_api_key_sends_header(mocker):
    mock_resp = MagicMock()
    mock_resp.raise_for_status.return_value = None
    mock_resp.json.return_value = _mock_nvd_response("CVE-2021-44228")
    mock_get = mocker.patch("src.analyzers.tools.cve_lookup.requests.get", return_value=mock_resp)

    lookup_cve("CVE-2021-44228", api_key="test-nvd-key")
    call_headers = mock_get.call_args[1]["headers"]
    assert call_headers["apiKey"] == "test-nvd-key"


def test_lookup_cve_uses_cache_on_second_call(mocker):
    mock_resp = MagicMock()
    mock_resp.raise_for_status.return_value = None
    mock_resp.json.return_value = _mock_nvd_response("CVE-2021-44228")
    mock_get = mocker.patch("src.analyzers.tools.cve_lookup.requests.get", return_value=mock_resp)

    lookup_cve("CVE-2021-44228")
    lookup_cve("CVE-2021-44228")
    assert mock_get.call_count == 1  # second call served from cache


def test_prefetch_cves_populates_cache(mocker):
    mock_resp = MagicMock()
    mock_resp.raise_for_status.return_value = None
    mock_resp.json.return_value = _mock_nvd_response("CVE-2021-44228")
    mocker.patch("src.analyzers.tools.cve_lookup.requests.get", return_value=mock_resp)
    mocker.patch("src.analyzers.tools.cve_lookup.time.sleep")  # skip rate limit delay

    prefetch_cves(["CVE-2021-44228"], api_key="test-key")
    # Now lookup should not make a network call
    mock_get2 = mocker.patch("src.analyzers.tools.cve_lookup.requests.get")
    lookup_cve("CVE-2021-44228")
    mock_get2.assert_not_called()


def test_invalid_cve_format_returns_error():
    result = lookup_cve("NOT-A-CVE")
    assert "error" in result


def test_prefetch_skips_non_cve_ids(mocker):
    mock_get = mocker.patch("src.analyzers.tools.cve_lookup.requests.get")
    mocker.patch("src.analyzers.tools.cve_lookup.time.sleep")
    prefetch_cves(["GHSA-1234-5678-abcd", "CVE-2021-44228"], api_key=None)
    # Only CVE-2021-44228 should trigger a real request
    assert mock_get.call_count == 1
```

- [ ] **Step 2: Run tests — expect FAIL**

```
pytest tests/unit/test_cve_lookup.py -v
```
Expected: `ImportError: cannot import name 'prefetch_cves'` or similar

- [ ] **Step 3: Rewrite cve_lookup.py**

```python
# src/analyzers/tools/cve_lookup.py
from __future__ import annotations

import time
import requests

_NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
_TIMEOUT = 15

# Module-level cache: cve_id (upper) → result dict
_cve_cache: dict[str, dict] = {}

# Rate limiting state
_request_times: list[float] = []
_RATE_WINDOW = 30.0        # seconds
_RATE_LIMIT_ANON = 5       # requests per window without key
_RATE_LIMIT_KEY = 50       # requests per window with key


def clear_cache() -> None:
    """Clear the CVE lookup cache (used in tests)."""
    _cve_cache.clear()
    _request_times.clear()


def _rate_limit(api_key: str | None) -> None:
    """Block until a request slot is available within the NVD rate limit."""
    limit = _RATE_LIMIT_KEY if api_key else _RATE_LIMIT_ANON
    now = time.monotonic()
    # Drop entries outside the rolling window
    cutoff = now - _RATE_WINDOW
    while _request_times and _request_times[0] < cutoff:
        _request_times.pop(0)

    if len(_request_times) >= limit:
        wait = _RATE_WINDOW - (now - _request_times[0]) + 0.1
        if wait > 0:
            time.sleep(wait)
        # Re-prune after sleeping
        cutoff = time.monotonic() - _RATE_WINDOW
        while _request_times and _request_times[0] < cutoff:
            _request_times.pop(0)

    _request_times.append(time.monotonic())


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


def _extract_cwe(cve: dict) -> str | None:
    for weakness in cve.get("weaknesses", []):
        for desc in weakness.get("description", []):
            val = desc.get("value", "")
            if val.startswith("CWE-"):
                return val
    return None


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
```

- [ ] **Step 4: Run tests — expect PASS**

```
pytest tests/unit/test_cve_lookup.py -v
```
Expected: 7 passed

- [ ] **Step 5: Commit**

```
git add src/analyzers/tools/cve_lookup.py tests/unit/test_cve_lookup.py
git commit -m "feat: add NVD API key support, module-level caching, rate limiting, and prefetch_cves"
```

---

## Task 6: NVD Prefetch Integration in Agent Runner

**Files:**
- Modify: `src/analyzers/agent_runner.py`

- [ ] **Step 1: Extract CVE IDs from OSV findings and prefetch before Phase 2**

In `agent_runner.py`, update the `run()` method. After `raw_findings = _deduplicate(raw_findings)` (around line 203) and before `return self._enrich(...)`, add the prefetch block:

```python
        # ── Pre-fetch CVE data for OSV findings ──────────────────────────────
        nvd_api_key = self._nvd_api_key  # set in __init__ below
        if raw_findings:
            import re
            osv_cves = []
            for f in raw_findings:
                if f.scanner == "osv-scanner":
                    for match in re.findall(r"CVE-\d{4}-\d+", f.title + " " + f.description, re.IGNORECASE):
                        osv_cves.append(match.upper())
            if osv_cves:
                unique_cves = list(dict.fromkeys(osv_cves))  # deduplicate, preserve order
                log.info("Pre-fetching %d CVE(s) from NVD before AI enrichment", len(unique_cves))
                try:
                    from src.analyzers.tools.cve_lookup import prefetch_cves
                    prefetch_cves(unique_cves, api_key=nvd_api_key)
                except Exception as exc:
                    log.warning("CVE prefetch failed (continuing without): %s", exc)
```

- [ ] **Step 2: Load NVD API key in `__init__` and pass to `lookup_cve` tool**

Update `SecurityAgentRunner.__init__` to accept and load the NVD key:
```python
    def __init__(
        self,
        ai_provider: str = "anthropic",
        model: str | None = None,
        api_key: str | None = None,
        api_base: str | None = None,
        nvd_api_key: str | None = None,
    ) -> None:
        self._provider = ai_provider.lower()
        resolved = model or _PROVIDER_MODEL_MAP.get(self._provider, "claude-sonnet-4-6")
        if self._provider == "nvidia-nim" and resolved.startswith("openai/"):
            resolved = "nvidia_nim/" + resolved[len("openai/"):]
        self._model = resolved
        self._api_key = api_key
        self._api_base = None if self._provider == "nvidia-nim" else api_base
        self._nvd_api_key = nvd_api_key
        self._max_iter = _LOCAL_MAX_ITERATIONS if self._provider in _LOCAL_PROVIDERS else MAX_ITERATIONS
        self._max_findings = 30 if self._provider in _LOCAL_PROVIDERS else 50
```

Update the `tool_registry` in `_enrich()` to pass `api_key` to `lookup_cve`:
```python
        tool_registry = {
            "read_code_context": lambda args: read_code_context(**args, repo_path=repo_path),
            "lookup_cve": lambda args: lookup_cve(**args, api_key=self._nvd_api_key),
            "calculate_cvss": lambda args: calculate_cvss(**args),
            "get_fix_example": lambda args: get_fix_example(**args),
        }
```

- [ ] **Step 3: Load NVD key in scan_service and pass it through**

In `src/services/scan_service.py`, update the `_get_llm_credentials` return type or add a separate method. Add inside `ScanService.execute()`, just before creating `SecurityAgentRunner`:

```python
                # Load NVD API key if configured
                nvd_api_key: str | None = None
                try:
                    from src.services.config_service import ConfigService as _CS
                    nvd_api_key = _CS().get_nvd_api_key()
                    if nvd_api_key:
                        log.info("NVD API key loaded — enriched CVE data enabled")
                    else:
                        log.info("No NVD API key configured — using anonymous NVD access (5 req/30s)")
                except Exception:
                    pass

                api_key, api_base, model_name = self._get_llm_credentials(config.ai_provider)
                enriched_findings, executive_summary = SecurityAgentRunner(
                    ai_provider=config.ai_provider,
                    model=model_name,
                    api_key=api_key,
                    api_base=api_base,
                    nvd_api_key=nvd_api_key,
                ).run(repo_path=scan_path, tech_stack=tech_stack, scan_id=scan_id)
```

- [ ] **Step 4: Smoke test import**

```
python -c "from src.analyzers.agent_runner import SecurityAgentRunner; print('OK')"
```
Expected: `OK`

- [ ] **Step 5: Commit**

```
git add src/analyzers/agent_runner.py src/services/scan_service.py
git commit -m "feat: prefetch CVE data from NVD after OSV scan, pass NVD key through scan pipeline"
```

---

## Task 7: Code Snippet in EnrichedFinding

**Files:**
- Modify: `src/schemas/finding.py`
- Modify: `src/analyzers/agent_runner.py`

- [ ] **Step 1: Add `code_snippet` to EnrichedFinding**

In `src/schemas/finding.py`, update `EnrichedFinding`:
```python
class EnrichedFinding(RawFinding):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    cwe: str | None = None
    owasp: str | None = None
    recommendation: str = ""
    risk_score: int = Field(ge=1, le=10, default=5)
    cvss_score: float | None = None
    fix_example: str | None = None
    is_duplicate: bool = False
    code_snippet: str | None = None  # populated from read_code_context during enrichment
```

- [ ] **Step 2: Populate code_snippet in `_merge_enrichment`**

In `src/analyzers/agent_runner.py`, update `_merge_enrichment`. After building each `EnrichedFinding`, call `read_code_context` to populate the snippet:

```python
    def _merge_enrichment(
        self, raw_findings: list[RawFinding], ai_text: str, repo_path: Path
    ) -> tuple[list[EnrichedFinding], str]:
```

Update the signature and pass `repo_path` in the call from `_enrich`:
```python
        return self._merge_enrichment(raw_findings, ai_response_text, repo_path)
```

Inside `_merge_enrichment`, after building `enriched`, populate snippets:
```python
        enriched: list[EnrichedFinding] = []
        for i, raw in enumerate(raw_findings):
            meta = enrichment_map.get(i, {})
            cvss = meta.get("cvss_score")
            risk = self._cvss_to_risk(cvss) if cvss else _severity_to_risk(raw.severity)

            snippet: str | None = None
            if raw.file and raw.line:
                try:
                    ctx = read_code_context(
                        file_path=raw.file,
                        line_number=raw.line,
                        context_lines=3,
                        repo_path=repo_path,
                    )
                    snippet = ctx.get("context")
                except Exception:
                    pass

            enriched.append(EnrichedFinding(
                **raw.model_dump(),
                cwe=meta.get("cwe"),
                owasp=meta.get("owasp"),
                cvss_score=cvss,
                fix_example=meta.get("fix_example"),
                recommendation=meta.get("recommendation") or "Manual review required.",
                risk_score=max(1, min(10, risk)),
                is_duplicate=False,
                code_snippet=snippet,
            ))

        return enriched, executive_summary
```

Also update the existing `_merge_enrichment` signature definition to add `repo_path: Path`:
```python
    def _merge_enrichment(
        self, raw_findings: list[RawFinding], ai_text: str, repo_path: Path
    ) -> tuple[list[EnrichedFinding], str]:
```

And update `_fallback` to keep compatibility:
```python
    def _fallback(self, raw: list[RawFinding]) -> list[EnrichedFinding]:
        return [
            EnrichedFinding(**f.model_dump(), recommendation="Manual review required.")
            for f in raw
        ]
```

- [ ] **Step 3: Run schema tests — expect PASS**

```
pytest tests/unit/test_schemas.py -v
```
Expected: all pass (code_snippet defaults to None)

- [ ] **Step 4: Commit**

```
git add src/schemas/finding.py src/analyzers/agent_runner.py
git commit -m "feat: capture code snippet into EnrichedFinding via read_code_context"
```

---

## Task 8: ScanResult Repository Metadata Properties

**Files:**
- Modify: `src/schemas/scan_result.py`

- [ ] **Step 1: Add `repo_name` and `project_name` properties**

In `src/schemas/scan_result.py`, add after the `unique_findings` property:

```python
    @property
    def repo_name(self) -> str:
        """Extract the repository name from repo_url.

        Handles:
        - Azure DevOps: https://dev.azure.com/org/project/_git/RepoName
        - GitHub:       https://github.com/org/RepoName
        - Local path:   C:\\Users\\user\\projects\\RepoName
        """
        url = self.repo_url.rstrip("/").replace("\\", "/")
        return url.rsplit("/", 1)[-1] or self.repo_url

    @property
    def project_name(self) -> str:
        """Extract the project/organization name from repo_url.

        Returns the segment before the repository name.
        For Azure DevOps (org/project/_git/repo), returns the project segment.
        Falls back to repo_name if no project segment can be identified.
        """
        url = self.repo_url.rstrip("/").replace("\\", "/")
        parts = url.split("/")
        # Azure DevOps: …/org/project/_git/RepoName → parts[-3] = project
        if "_git" in parts:
            git_idx = parts.index("_git")
            if git_idx >= 1:
                return parts[git_idx - 1]
        # GitHub/GitLab: …/org/repo → org is parts[-2]
        if len(parts) >= 2:
            candidate = parts[-2]
            if candidate not in ("https:", "http:", "", "git"):
                return candidate
        return self.repo_name

    @property
    def overall_risk(self) -> str:
        if self.critical_count > 0:
            return "CRITICAL"
        if self.high_count > 0:
            return "HIGH"
        if self.medium_count > 0:
            return "MEDIUM"
        if self.low_count > 0:
            return "LOW"
        return "NONE"
```

- [ ] **Step 2: Run schema tests — expect PASS**

```
pytest tests/unit/test_schemas.py -v
```
Expected: all pass

- [ ] **Step 3: Commit**

```
git add src/schemas/scan_result.py
git commit -m "feat: add repo_name, project_name, overall_risk properties to ScanResult"
```

---

## Task 9: Report Template Redesign

**Files:**
- Modify: `src/reporting/templates/report.html.j2`

This task replaces the entire template. The new template adds:
1. Improved cover page (project name, all severity counts, scanner list)
2. Executive summary page with severity cards and AI assessment
3. OWASP compliance page (all 10 A01–A10 categories, pass/fail)
4. Finding cards with code snippet blocks
5. Path-clean dependency section
6. Print CSS for proper PDF pagination

- [ ] **Step 1: Replace report.html.j2 with the new template**

Replace the entire content of `src/reporting/templates/report.html.j2` with:

```html
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<style>
/* ─── Reset & Base ──────────────────────────────────────────── */
* { box-sizing: border-box; margin: 0; padding: 0; }
body { font-family: 'Helvetica Neue', Arial, sans-serif; font-size: 13px; color: #1a1a2e; background: #fff; }

/* ─── Cover Page ────────────────────────────────────────────── */
.cover {
  page-break-after: always;
  background: linear-gradient(150deg, #0d1b2a 0%, #1b2838 50%, #0f3460 100%);
  color: #fff;
  min-height: 100vh;
  padding: 72px 64px;
  display: flex;
  flex-direction: column;
  justify-content: space-between;
}
.cover-header { margin-bottom: 48px; }
.cover-eyebrow { font-size: 11px; letter-spacing: 3px; text-transform: uppercase; color: #7ec8e3; margin-bottom: 12px; }
.cover-title { font-size: 44px; font-weight: 800; letter-spacing: -1.5px; line-height: 1.1; margin-bottom: 8px; }
.cover-subtitle { font-size: 16px; color: #a8dadc; font-weight: 400; }

.cover-meta { display: grid; grid-template-columns: 1fr 1fr; gap: 20px 40px; margin-bottom: 48px; }
.meta-item label { font-size: 10px; text-transform: uppercase; letter-spacing: 1.5px; color: #7ec8e3; display: block; margin-bottom: 4px; }
.meta-item span { font-size: 15px; font-weight: 600; }

.cover-stats { display: grid; grid-template-columns: repeat(5, 1fr); gap: 12px; margin-bottom: 48px; }
.stat-box { background: rgba(255,255,255,0.07); border: 1px solid rgba(255,255,255,0.12); border-radius: 8px; padding: 16px; text-align: center; }
.stat-box .num { font-size: 32px; font-weight: 800; display: block; }
.stat-box .lbl { font-size: 10px; text-transform: uppercase; letter-spacing: 1px; color: #a8dadc; margin-top: 4px; display: block; }
.stat-total .num { color: #fff; }
.stat-crit .num  { color: #ff4d6d; }
.stat-high .num  { color: #ff9a3c; }
.stat-med .num   { color: #ffd166; }
.stat-low .num   { color: #06d6a0; }

.cover-scanners { margin-bottom: 40px; }
.cover-scanners label { font-size: 10px; text-transform: uppercase; letter-spacing: 1.5px; color: #7ec8e3; display: block; margin-bottom: 10px; }
.scanner-pill { display: inline-block; background: rgba(255,255,255,0.1); border: 1px solid rgba(255,255,255,0.2); border-radius: 20px; padding: 5px 14px; font-size: 12px; margin-right: 8px; margin-bottom: 6px; }

.risk-banner { display: inline-flex; align-items: center; gap: 12px; padding: 12px 24px; border-radius: 6px; font-weight: 700; font-size: 14px; }
.risk-CRITICAL { background: #e63946; color: #fff; }
.risk-HIGH     { background: #f4a261; color: #1a1a2e; }
.risk-MEDIUM   { background: #e9c46a; color: #1a1a2e; }
.risk-LOW      { background: #2a9d8f; color: #fff; }
.risk-NONE     { background: #2a9d8f; color: #fff; }
.risk-dot { width: 10px; height: 10px; border-radius: 50%; background: currentColor; opacity: 0.7; }

/* ─── Page Layout ───────────────────────────────────────────── */
.page { padding: 48px 56px; }
.page-break { page-break-before: always; }

h2 { font-size: 20px; font-weight: 700; color: #0f3460; border-bottom: 3px solid #e63946; padding-bottom: 8px; margin-bottom: 20px; margin-top: 40px; }
h3 { font-size: 14px; font-weight: 700; color: #16213e; margin-bottom: 8px; margin-top: 20px; }
p  { line-height: 1.7; margin-bottom: 10px; color: #333; }

/* ─── Severity Cards ────────────────────────────────────────── */
.summary-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 14px; margin-bottom: 28px; }
.summary-card { border-radius: 8px; padding: 18px; text-align: center; }
.summary-card .count { font-size: 34px; font-weight: 800; display: block; }
.summary-card .label { font-size: 11px; text-transform: uppercase; letter-spacing: 1px; margin-top: 4px; display: block; }
.card-critical { background: #fde8ea; color: #e63946; }
.card-high     { background: #fdf0e4; color: #e76f51; }
.card-medium   { background: #fdf8e4; color: #e9a825; }
.card-low      { background: #e4f5f3; color: #2a9d8f; }

/* ─── Tables ────────────────────────────────────────────────── */
table { width: 100%; border-collapse: collapse; margin-bottom: 24px; font-size: 12px; }
th { background: #0f3460; color: #fff; padding: 9px 12px; text-align: left; font-weight: 600; }
td { padding: 8px 12px; border-bottom: 1px solid #e8e8e8; vertical-align: top; }
tr:nth-child(even) td { background: #f8f9fa; }

/* ─── Badges ────────────────────────────────────────────────── */
.badge { display: inline-block; padding: 3px 10px; border-radius: 12px; font-size: 11px; font-weight: 700; }
.badge-CRITICAL { background: #fde8ea; color: #e63946; }
.badge-HIGH     { background: #fdf0e4; color: #e76f51; }
.badge-MEDIUM   { background: #fdf8e4; color: #e9a825; }
.badge-LOW      { background: #e4f5f3; color: #2a9d8f; }
.badge-INFO     { background: #eef2ff; color: #6366f1; }
.pass-badge { display: inline-block; padding: 3px 10px; border-radius: 12px; font-size: 11px; font-weight: 700; background: #e4f5f3; color: #2a9d8f; }
.fail-badge { display: inline-block; padding: 3px 10px; border-radius: 12px; font-size: 11px; font-weight: 700; background: #fde8ea; color: #e63946; }

/* ─── Finding Cards ─────────────────────────────────────────── */
.finding-card { border: 1px solid #e8e8e8; border-radius: 8px; padding: 20px; margin-bottom: 16px; page-break-inside: avoid; }
.finding-card.sev-CRITICAL { border-left: 4px solid #e63946; }
.finding-card.sev-HIGH     { border-left: 4px solid #e76f51; }
.finding-card.sev-MEDIUM   { border-left: 4px solid #e9a825; }
.finding-card.sev-LOW      { border-left: 4px solid #2a9d8f; }
.finding-header { display: flex; justify-content: space-between; align-items: flex-start; margin-bottom: 10px; }
.finding-title  { font-weight: 700; font-size: 14px; color: #1a1a2e; flex: 1; margin-right: 12px; }
.finding-meta   { display: grid; grid-template-columns: 1fr 1fr; gap: 6px; font-size: 12px; margin-bottom: 10px; }
.finding-meta span   { color: #666; }
.finding-meta strong { color: #1a1a2e; }
.finding-loc { grid-column: 1 / -1; font-family: 'Courier New', monospace; font-size: 11px; background: #f0f4ff; padding: 4px 8px; border-radius: 4px; color: #2c3e6b; }
.rec { background: #f0f7ff; border-left: 3px solid #0f3460; padding: 10px 14px; border-radius: 0 6px 6px 0; font-size: 12px; line-height: 1.6; color: #333; margin-top: 10px; }
pre.code-block { background: #0d1b2a; color: #e2e8f0; font-family: 'Courier New', monospace; font-size: 11px; line-height: 1.6; padding: 14px 16px; border-radius: 6px; overflow-x: auto; margin-top: 10px; white-space: pre-wrap; word-break: break-all; }
pre.code-block .vuln-line { background: rgba(230,57,70,0.25); display: block; margin: 0 -16px; padding: 0 16px; }

/* ─── Tech Stack Grid ───────────────────────────────────────── */
.tech-grid { display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 14px; }
.tech-item { background: #f8f9fa; border-radius: 8px; padding: 14px; }
.tech-item label { font-size: 10px; text-transform: uppercase; letter-spacing: 1px; color: #666; display: block; margin-bottom: 4px; }
.tech-item span  { font-size: 14px; font-weight: 700; color: #0f3460; }

/* ─── OWASP Compliance ──────────────────────────────────────── */
.owasp-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; margin-bottom: 28px; }
.owasp-card { border: 1px solid #e8e8e8; border-radius: 8px; padding: 14px 16px; display: flex; justify-content: space-between; align-items: center; }
.owasp-card.fail-card { border-left: 4px solid #e63946; background: #fff8f8; }
.owasp-card.pass-card { border-left: 4px solid #2a9d8f; background: #f8fffd; }
.owasp-name { font-weight: 700; font-size: 12px; color: #1a1a2e; }
.owasp-code { font-size: 11px; color: #666; margin-top: 2px; }
.owasp-count { font-size: 13px; font-weight: 700; color: #e63946; }

/* ─── Conclusion ────────────────────────────────────────────── */
.conclusion { background: linear-gradient(135deg, #1a1a2e, #0f3460); color: #fff; border-radius: 10px; padding: 28px 32px; margin-top: 32px; }
.conclusion p { color: #a8dadc; margin-bottom: 8px; }

/* ─── Print / PDF CSS ───────────────────────────────────────── */
@page { margin: 0; size: A4; }
@media print {
  .cover  { min-height: 297mm; page-break-after: always; }
  .page-break { page-break-before: always; }
  .finding-card { page-break-inside: avoid; }
  pre.code-block { page-break-inside: avoid; }
  h2 { page-break-after: avoid; }
}
</style>
</head>
<body>

{# ══════════════════════════════════════════════════════════════
   PAGE 1 — COVER
══════════════════════════════════════════════════════════════ #}
<div class="cover">
  <div class="cover-header">
    <div class="cover-eyebrow">Security Assessment Report</div>
    <div class="cover-title">Zero-Strike SAST<br>Security Assessment</div>
    <div class="cover-subtitle">AI-Powered Static Application Security Testing</div>
  </div>

  <div>
    <div class="cover-meta">
      <div class="meta-item"><label>Project</label><span>{{ result.project_name }}</span></div>
      <div class="meta-item"><label>Repository</label><span>{{ result.repo_name }}</span></div>
      <div class="meta-item"><label>Branch</label><span>{{ result.branch }}</span></div>
      <div class="meta-item"><label>Scan Date</label><span>{{ result.scanned_at.strftime('%Y-%m-%d') }}</span></div>
      <div class="meta-item"><label>AI Provider</label><span>{{ result.ai_provider }}</span></div>
      <div class="meta-item"><label>Scan ID</label><span style="font-size:11px;font-family:monospace;">{{ result.scan_id[:8] }}</span></div>
    </div>

    <div class="cover-scanners">
      <label>Scanners Executed</label>
      {% for s in result.scanners_used %}
      <span class="scanner-pill">{{ s }}</span>
      {% endfor %}
    </div>

    <div class="cover-stats">
      <div class="stat-box stat-total"><span class="num">{{ result.unique_findings | length }}</span><span class="lbl">Total</span></div>
      <div class="stat-box stat-crit"><span class="num">{{ result.critical_count }}</span><span class="lbl">Critical</span></div>
      <div class="stat-box stat-high"><span class="num">{{ result.high_count }}</span><span class="lbl">High</span></div>
      <div class="stat-box stat-med"><span class="num">{{ result.medium_count }}</span><span class="lbl">Medium</span></div>
      <div class="stat-box stat-low"><span class="num">{{ result.low_count }}</span><span class="lbl">Low</span></div>
    </div>

    <div class="risk-banner risk-{{ result.overall_risk }}">
      <span class="risk-dot"></span>
      Overall Risk: {{ result.overall_risk }}
    </div>
  </div>
</div>

{# ══════════════════════════════════════════════════════════════
   PAGE 2 — EXECUTIVE SUMMARY
══════════════════════════════════════════════════════════════ #}
<div class="page page-break">

<h2>1. Executive Summary</h2>
<p>{{ result.executive_summary }}</p>

<div class="summary-grid">
  <div class="summary-card card-critical"><span class="count">{{ result.critical_count }}</span><span class="label">Critical</span></div>
  <div class="summary-card card-high"><span class="count">{{ result.high_count }}</span><span class="label">High</span></div>
  <div class="summary-card card-medium"><span class="count">{{ result.medium_count }}</span><span class="label">Medium</span></div>
  <div class="summary-card card-low"><span class="count">{{ result.low_count }}</span><span class="label">Low</span></div>
</div>

<h2>2. Technology Stack</h2>
{% if result.tech_stack %}
<div class="tech-grid">
  <div class="tech-item"><label>Primary Language</label><span>{{ result.tech_stack.language }}</span></div>
  <div class="tech-item"><label>Framework</label><span>{{ result.tech_stack.framework or 'N/A' }}</span></div>
  <div class="tech-item"><label>Package Manager</label><span>{{ result.tech_stack.package_manager or 'N/A' }}</span></div>
</div>
{% if result.tech_stack.additional_languages %}
<p style="margin-top:10px;"><strong>Additional languages:</strong> {{ result.tech_stack.additional_languages | join(', ') }}</p>
{% endif %}
{% else %}
<p>Technology stack detection was not performed.</p>
{% endif %}

<h2>3. Scanner Coverage</h2>
<table>
  <tr><th>Scanner</th><th>Purpose</th><th>Findings</th><th>Status</th></tr>
  {% for scanner in result.scanners_used %}
  {% set s_count = result.unique_findings | selectattr('scanner', 'eq', scanner) | list | length %}
  <tr>
    <td><strong>{{ scanner }}</strong></td>
    <td>{% if scanner == 'semgrep' %}Static code analysis (SAST){% elif scanner == 'gitleaks' %}Secret / credential detection{% elif scanner == 'osv-scanner' %}Open-source dependency vulnerabilities{% else %}Security scanning{% endif %}</td>
    <td>{{ s_count }}</td>
    <td><span style="color:#2a9d8f;font-weight:700;">✓ Completed</span></td>
  </tr>
  {% endfor %}
</table>

</div>{# end page 2 #}

{# ══════════════════════════════════════════════════════════════
   PAGE 3 — OWASP TOP 10 COMPLIANCE
══════════════════════════════════════════════════════════════ #}
<div class="page page-break">

<h2>4. OWASP Top 10 Compliance</h2>

{% set owasp_all = [
  ("A01:2021", "Broken Access Control"),
  ("A02:2021", "Cryptographic Failures"),
  ("A03:2021", "Injection"),
  ("A04:2021", "Insecure Design"),
  ("A05:2021", "Security Misconfiguration"),
  ("A06:2021", "Vulnerable and Outdated Components"),
  ("A07:2021", "Identification and Authentication Failures"),
  ("A08:2021", "Software and Data Integrity Failures"),
  ("A09:2021", "Security Logging and Monitoring Failures"),
  ("A10:2021", "Server-Side Request Forgery (SSRF)"),
] %}

{% set ns = namespace(total_fail=0) %}
<div class="owasp-grid">
{% for code, name in owasp_all %}
  {% set cat_findings = result.unique_findings | selectattr('owasp', 'defined') | selectattr('owasp') | selectattr('owasp', 'contains', code) | list %}
  {% set fail = cat_findings | length > 0 %}
  {% if fail %}{% set ns.total_fail = ns.total_fail + 1 %}{% endif %}
  <div class="owasp-card {{ 'fail-card' if fail else 'pass-card' }}">
    <div>
      <div class="owasp-name">{{ name }}</div>
      <div class="owasp-code">{{ code }}</div>
    </div>
    <div style="text-align:right;">
      {% if fail %}
        <div><span class="fail-badge">FAIL</span></div>
        <div class="owasp-count">{{ cat_findings | length }} finding{{ 's' if cat_findings | length != 1 }}</div>
        {% set sevs = cat_findings | map(attribute='severity') | list %}
        {% if 'CRITICAL' in sevs %}<div style="margin-top:4px;"><span class="badge badge-CRITICAL">CRITICAL</span></div>
        {% elif 'HIGH' in sevs %}<div style="margin-top:4px;"><span class="badge badge-HIGH">HIGH</span></div>
        {% elif 'MEDIUM' in sevs %}<div style="margin-top:4px;"><span class="badge badge-MEDIUM">MEDIUM</span></div>
        {% else %}<div style="margin-top:4px;"><span class="badge badge-LOW">LOW</span></div>{% endif %}
      {% else %}
        <div><span class="pass-badge">PASS</span></div>
        <div style="font-size:11px;color:#2a9d8f;margin-top:4px;">No findings</div>
      {% endif %}
    </div>
  </div>
{% endfor %}
</div>

<p style="margin-top:12px;color:#333;"><strong>OWASP Summary:</strong>
  {{ ns.total_fail }} of 10 categories have findings.
  {% if ns.total_fail == 0 %}No OWASP Top 10 violations detected.
  {% elif ns.total_fail <= 3 %}Low OWASP exposure — address findings by priority.
  {% elif ns.total_fail <= 6 %}Moderate OWASP exposure — security review recommended.
  {% else %}High OWASP exposure — security remediation required before release.{% endif %}
</p>

</div>{# end page 3 #}

{# ══════════════════════════════════════════════════════════════
   PAGES 4+ — DETAILED FINDINGS BY SEVERITY
══════════════════════════════════════════════════════════════ #}
<div class="page page-break">

{% set section_num = namespace(n=5) %}
{% for severity in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] %}
{% set sev_findings = result.unique_findings | selectattr('severity', 'eq', severity) | list %}
{% if sev_findings %}
<h2>{{ section_num.n }}. {{ severity | title }} Findings ({{ sev_findings | length }})</h2>
{% set section_num.n = section_num.n + 1 %}
{% for f in sev_findings %}
<div class="finding-card sev-{{ f.severity }}">
  <div class="finding-header">
    <div class="finding-title">{{ f.title }}</div>
    <span class="badge badge-{{ f.severity }}">{{ f.severity }}</span>
  </div>
  <div class="finding-meta">
    <div><span>Scanner: </span><strong>{{ f.scanner }}</strong></div>
    <div><span>Risk Score: </span><strong>{{ f.risk_score }}/10</strong></div>
    {% if f.cwe %}<div><span>CWE: </span><strong>{{ f.cwe }}</strong></div>{% endif %}
    {% if f.cvss_score %}<div><span>CVSS: </span><strong>{{ f.cvss_score }}</strong></div>{% endif %}
    {% if f.owasp %}<div style="grid-column:1/-1"><span>OWASP: </span><strong>{{ f.owasp }}</strong></div>{% endif %}
    {% if f.file %}
    <div class="finding-loc">{{ f.file }}{% if f.line %}:{{ f.line }}{% endif %}</div>
    {% endif %}
  </div>
  {% if f.description %}<p style="font-size:12px;margin-bottom:8px;">{{ f.description }}</p>{% endif %}
  {% if f.code_snippet %}
  <pre class="code-block">{{ f.code_snippet | e }}</pre>
  {% endif %}
  {% if f.recommendation %}<div class="rec"><strong>Recommendation:</strong> {{ f.recommendation }}</div>{% endif %}
  {% if f.fix_example %}
  <pre class="code-block" style="margin-top:8px;"><span style="color:#06d6a0;font-size:10px;">// Suggested Fix</span>
{{ f.fix_example | e }}</pre>
  {% endif %}
</div>
{% endfor %}
{% endif %}
{% endfor %}

{# ─── Secrets Exposure ──────────────────────────────────────── #}
{% set secret_findings = result.unique_findings | selectattr('scanner', 'eq', 'gitleaks') | list %}
<h2>{{ section_num.n }}. Secrets Exposure</h2>
{% set section_num.n = section_num.n + 1 %}
{% if secret_findings %}
<p style="color:#e63946;font-weight:700;margin-bottom:12px;">{{ secret_findings | length }} secret(s) detected. Rotate all exposed credentials immediately.</p>
<table>
  <tr><th>Rule</th><th>File</th><th>Line</th><th>Severity</th></tr>
  {% for f in secret_findings %}
  <tr>
    <td>{{ f.title }}</td>
    <td style="font-family:monospace;font-size:11px;">{{ f.file }}</td>
    <td>{{ f.line or 'N/A' }}</td>
    <td><span class="badge badge-{{ f.severity }}">{{ f.severity }}</span></td>
  </tr>
  {% endfor %}
</table>
{% else %}
<p style="color:#2a9d8f;">No hardcoded secrets or credentials detected.</p>
{% endif %}

{# ─── Dependency Risks ──────────────────────────────────────── #}
{% set dep_findings = result.unique_findings | selectattr('scanner', 'eq', 'osv-scanner') | list %}
<h2>{{ section_num.n }}. Dependency Risks</h2>
{% set section_num.n = section_num.n + 1 %}
{% if dep_findings %}
<table>
  <tr><th>Vulnerability</th><th>Severity</th><th>Manifest File</th></tr>
  {% for f in dep_findings %}
  <tr>
    <td>{{ f.title }}</td>
    <td><span class="badge badge-{{ f.severity }}">{{ f.severity }}</span></td>
    <td style="font-family:monospace;font-size:11px;">{{ f.file }}</td>
  </tr>
  {% endfor %}
</table>
{% else %}
<p style="color:#2a9d8f;">No known vulnerable dependencies detected.</p>
{% endif %}

{# ─── CWE Mapping ──────────────────────────────────────────── #}
{% set cwe_findings = result.unique_findings | selectattr('cwe') | list %}
{% if cwe_findings %}
<h2>{{ section_num.n }}. CWE Mapping</h2>
{% set section_num.n = section_num.n + 1 %}
{% set cwe_map = {} %}
{% for f in cwe_findings %}
  {% if f.cwe not in cwe_map %}{% set _ = cwe_map.update({f.cwe: []}) %}{% endif %}
  {% set _ = cwe_map[f.cwe].append(f) %}
{% endfor %}
<table>
  <tr><th>CWE</th><th>Count</th><th>Max Severity</th></tr>
  {% for cwe, items in cwe_map.items() %}
  {% set sev_order = {'CRITICAL':0,'HIGH':1,'MEDIUM':2,'LOW':3,'INFO':4} %}
  {% set max_sev = items | sort(attribute='severity') | first %}
  <tr>
    <td><strong>{{ cwe }}</strong></td>
    <td>{{ items | length }}</td>
    <td><span class="badge badge-{{ max_sev.severity }}">{{ max_sev.severity }}</span></td>
  </tr>
  {% endfor %}
</table>
{% endif %}

{# ─── Remediation Plan ─────────────────────────────────────── #}
<h2>{{ section_num.n }}. Remediation Plan</h2>
{% set rem_findings = result.unique_findings | sort(attribute='risk_score', reverse=True) %}
{% if rem_findings %}
<p>Findings are ordered by risk score (highest first).</p>
<table>
  <tr><th>#</th><th>Finding</th><th>Score</th><th>OWASP</th><th>Action</th></tr>
  {% for f in rem_findings %}
  <tr>
    <td>{{ loop.index }}</td>
    <td>{{ f.title | truncate(55) }}</td>
    <td><strong>{{ f.risk_score }}/10</strong></td>
    <td style="font-size:11px;">{{ f.owasp | truncate(20) if f.owasp else '—' }}</td>
    <td style="font-size:11px;">{{ f.recommendation | truncate(100) }}</td>
  </tr>
  {% endfor %}
</table>
{% endif %}

{# ─── Conclusion ──────────────────────────────────────────── #}
<div class="conclusion">
  <p>This report was generated by Zero-Strike, an AI-powered SAST CLI tool. All findings should be reviewed by a qualified security engineer before remediation. This report covers a point-in-time snapshot and does not replace a full manual penetration test.</p>
  <p style="margin-top:12px;font-size:11px;color:#6c7a8d;">
    Scan ID: {{ result.scan_id }} &nbsp;|&nbsp; Generated: {{ result.scanned_at.strftime('%Y-%m-%d %H:%M UTC') }} &nbsp;|&nbsp; AI: {{ result.ai_provider }}
  </p>
</div>

</div>{# end findings page #}
</body>
</html>
```

- [ ] **Step 2: Verify template renders without error (dry run)**

```python
# Run from repo root
python -c "
from src.schemas.scan_result import ScanResult
from src.reporting.generator import ReportGenerator
from pathlib import Path
import datetime

result = ScanResult(
    repo_url='https://dev.azure.com/myorg/MyProject/_git/backend',
    branch='main',
    ai_provider='anthropic',
    scanners_used=['semgrep', 'gitleaks', 'osv-scanner'],
    scanned_at=datetime.datetime(2026, 6, 15, 10, 0, 0),
)
html = ReportGenerator()._render_html(result)
print('Template OK — rendered', len(html), 'chars')
"
```
Expected: `Template OK — rendered NNNNN chars` (no exceptions)

- [ ] **Step 3: Commit**

```
git add src/reporting/templates/report.html.j2
git commit -m "feat: redesign report template — cover page, OWASP compliance page, code evidence, print CSS"
```

---

## Self-Review Checklist

### Spec Coverage

| Requirement | Task |
|-------------|------|
| NVD API key configuration | Tasks 3, 4 |
| NVD key encrypted storage | Task 3 |
| NVD key validation + test | Task 4 |
| `zero-strike config nvd` command | Task 4 |
| Config menu updated | Task 4 |
| CVE IDs collected from OSV findings | Task 6 |
| NVD enrichment with rate limiting | Task 5 |
| API key passed through pipeline | Task 6 |
| Graceful missing key handling | Task 5 (returns `None`, anonymous fallback) |
| PDF cover page — all required fields | Task 9 |
| Project / repo name extracted from URL | Task 8 |
| Executive summary page | Task 9 |
| OWASP compliance page (all 10 categories) | Task 9 |
| Findings with code evidence | Tasks 7, 9 |
| Path normalization (no temp paths) | Tasks 1, 2 |
| HTML = PDF consistency (same template) | Task 9 |
| `config show` shows NVD key status | Task 4 |

### No Placeholders

All steps contain complete code. No TBD/TODO markers.

### Type Consistency

- `prefetch_cves(cve_ids: list[str], api_key: str | None)` — used in Task 6 exactly as defined in Task 5
- `lookup_cve(cve_id: str, api_key: str | None = None)` — backward-compatible; existing callers with no `api_key` continue to work
- `SecurityAgentRunner.__init__` `nvd_api_key` param added in Task 6; used in same task
- `_merge_enrichment(self, raw_findings, ai_text, repo_path)` — signature updated and call-site updated in same task (Task 7)
- `EnrichedFinding.code_snippet` added in Task 7; referenced in template (Task 9)
- `ScanResult.repo_name`, `.project_name`, `.overall_risk` added in Task 8; used in template (Task 9)
