from __future__ import annotations

import logging
import sys
from datetime import datetime, timezone


class _SecureFormatter(logging.Formatter):
    """Strip common secret patterns before emitting log records."""

    _MASK = "***REDACTED***"
    _PATTERNS = ("AZURE_PAT", "api_key", "API_KEY", "password", "token", "secret")

    def format(self, record: logging.LogRecord) -> str:
        msg = super().format(record)
        for pattern in self._PATTERNS:
            if pattern.lower() in msg.lower():
                import re
                msg = re.sub(
                    rf'({re.escape(pattern)}\s*[=:]\s*)[^\s,\'"]+',
                    rf'\1{self._MASK}',
                    msg,
                    flags=re.IGNORECASE,
                )
        return msg


def get_logger(name: str, scan_id: str = "") -> logging.Logger:
    logger = logging.getLogger(name)
    if logger.handlers:
        return logger

    handler = logging.StreamHandler(sys.stdout)
    fmt = f"%(asctime)s [%(levelname)s] scan_id={scan_id or 'n/a'} %(name)s — %(message)s"
    handler.setFormatter(_SecureFormatter(fmt, datefmt="%Y-%m-%dT%H:%M:%SZ"))
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    return logger
