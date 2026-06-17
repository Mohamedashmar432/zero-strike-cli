from __future__ import annotations

import re
import subprocess
from pathlib import Path
from urllib.parse import unquote, urlparse

import requests

from src.utils.logger import get_logger

logger = get_logger(__name__)


class GitHubIntegration:
    def clone(self, repo_url: str, branch: str, token: str, target_dir: Path, scan_id: str = "") -> Path:
        _log = get_logger(__name__, scan_id)

        url = self._build_authenticated_url(repo_url, token)
        repo_name = self._extract_repo_name(repo_url)
        clone_path = target_dir / repo_name

        _log.info("Cloning %s (branch: %s) → %s", self._mask_url(repo_url), branch, clone_path)

        result = subprocess.run(
            ["git", "clone", "--depth", "1", "--branch", branch, url, str(clone_path)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=120,
        )

        if result.returncode != 0:
            sanitized = self._mask_token_in_text(result.stderr, token)
            raise RuntimeError(f"git clone failed: {sanitized}")

        _log.info("Clone complete: %s", clone_path)
        return clone_path

    def list_repositories(self, owner: str, token: str) -> list[dict]:
        url: str | None = "https://api.github.com/user/repos"
        params = {"per_page": 100, "sort": "updated", "type": "owner"}
        repos: list[dict] = []

        while url:
            response = requests.get(url, headers=self._auth_headers(token), params=params, timeout=30)
            response.raise_for_status()
            repos.extend(response.json())
            url = response.links.get("next", {}).get("url")
            params = {}  # pagination URL already contains query params

        return repos

    def list_branches(self, owner: str, repo: str, token: str) -> list[str]:
        url = f"https://api.github.com/repos/{owner}/{repo}/branches"
        response = requests.get(url, headers=self._auth_headers(token), timeout=30)
        response.raise_for_status()
        return [b["name"] for b in response.json()]

    def _auth_headers(self, token: str) -> dict[str, str]:
        headers: dict[str, str] = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if token:
            headers["Authorization"] = f"Bearer {token}"
        return headers

    def _build_authenticated_url(self, repo_url: str, token: str) -> str:
        if not token:
            return repo_url
        parsed = urlparse(repo_url)
        authed = parsed._replace(netloc=f"x-access-token:{token}@{parsed.hostname}")
        return authed.geturl()

    def _extract_repo_name(self, repo_url: str) -> str:
        raw = repo_url.rstrip("/").split("/")[-1].replace(".git", "") or "repo"
        return unquote(raw)

    def _mask_url(self, url: str) -> str:
        return re.sub(r"x-access-token:[^@]+@", "x-access-token:***@", url)

    def _mask_token_in_text(self, text: str, token: str) -> str:
        if token:
            return text.replace(token, "***REDACTED***")
        return text
