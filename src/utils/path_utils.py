from __future__ import annotations

from pathlib import Path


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

    # Try resolved path first, then the literal string (handles cross-platform cases)
    for prefix in [repo_str, str(repo_root).replace("\\", "/")]:
        if normalized.startswith(prefix + "/"):
            return normalized[len(prefix) + 1:]

    # Outside repo root — return just the filename
    return normalized.rsplit("/", 1)[-1]
