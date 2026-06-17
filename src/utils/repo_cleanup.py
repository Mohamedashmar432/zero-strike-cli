from __future__ import annotations

import os
import shutil
import stat
import time
from pathlib import Path

from src.utils.logger import get_logger

logger = get_logger(__name__)

_MAX_RETRIES = 3
_RETRY_DELAY = 1.0


def _clear_readonly(func, path, _exc_info):
    """onerror handler: strip read-only bit from the file then retry.

    Git marks every object in .git/objects/ as read-only on Windows.
    shutil.rmtree fails with WinError 5 (Access Denied) on those files
    without this handler.
    """
    try:
        os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
        func(path)
    except Exception:
        pass  # best-effort; outer retry loop handles persistent failures


class RepoCleanup:
    def destroy(self, path: Path) -> None:
        if not path.exists():
            return

        for attempt in range(1, _MAX_RETRIES + 1):
            try:
                shutil.rmtree(path, onerror=_clear_readonly)
                logger.info("Deleted temp directory: %s", path)
                return
            except PermissionError as exc:
                if attempt == _MAX_RETRIES:
                    logger.error(
                        "Failed to delete %s after %d attempts: %s",
                        path, _MAX_RETRIES, exc,
                    )
                    raise
                logger.warning(
                    "PermissionError deleting %s (attempt %d/%d), retrying…",
                    path, attempt, _MAX_RETRIES,
                )
                time.sleep(_RETRY_DELAY)
