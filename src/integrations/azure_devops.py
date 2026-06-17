from __future__ import annotations

import base64
import re
import subprocess
from pathlib import Path
from urllib.parse import unquote, urlparse

import requests

from src.utils.logger import get_logger

logger = get_logger(__name__)


class AzureDevOpsIntegration:
    def clone(self, repo_url: str, branch: str, pat: str, target_dir: Path, scan_id: str = "") -> Path:
        _log = get_logger(__name__, scan_id)

        authenticated_url = self._build_authenticated_url(repo_url, pat)
        repo_name = self._extract_repo_name(repo_url)
        clone_path = target_dir / repo_name

        _log.info("Cloning %s (branch: %s) → %s", self._mask_url(repo_url), branch, clone_path)

        result = subprocess.run(
            ["git", "clone", "--depth", "1", "--branch", branch, authenticated_url, str(clone_path)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=120,
        )

        if result.returncode != 0:
            sanitized_error = self._mask_pat_in_text(result.stderr, pat)
            raise RuntimeError(f"git clone failed: {sanitized_error}")

        _log.info("Clone complete: %s", clone_path)
        return clone_path

    def _build_authenticated_url(self, repo_url: str, pat: str) -> str:
        parsed = urlparse(repo_url)
        return parsed._replace(netloc=f":{pat}@{parsed.hostname}").geturl()

    def _extract_repo_name(self, repo_url: str) -> str:
        raw = repo_url.rstrip("/").split("/")[-1].replace(".git", "") or "repo"
        # Decode URL-encoded names (e.g. "Productive%20Tracking" → "Productive Tracking")
        # so scanners never receive a path containing literal % characters.
        return unquote(raw)

    def _mask_url(self, url: str) -> str:
        return re.sub(r":[^@]+@", ":***@", url)

    def _mask_pat_in_text(self, text: str, pat: str) -> str:
        if pat:
            return text.replace(pat, "***REDACTED***")
        return text

    # ─── REST API ─────────────────────────────────────────────────────

    def list_repositories(self, org: str, project: str, pat: str) -> list[dict]:
        url = f"https://dev.azure.com/{org}/{project}/_apis/git/repositories?api-version=7.0"
        response = requests.get(url, headers=self._auth_header(pat), timeout=30)
        response.raise_for_status()
        return response.json().get("value", [])

    def list_branches(self, org: str, project: str, repo_id: str, pat: str) -> list[str]:
        url = (
            f"https://dev.azure.com/{org}/{project}/_apis/git/repositories"
            f"/{repo_id}/refs?filter=heads&api-version=7.0"
        )
        response = requests.get(url, headers=self._auth_header(pat), timeout=30)
        response.raise_for_status()
        refs = response.json().get("value", [])
        return [r["name"].replace("refs/heads/", "") for r in refs]

    def _auth_header(self, pat: str) -> dict[str, str]:
        token = base64.b64encode(f":{pat}".encode()).decode()
        return {"Authorization": f"Basic {token}"}
