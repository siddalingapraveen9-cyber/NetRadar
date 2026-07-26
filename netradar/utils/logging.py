"""
Anthardrishti v5 — Centralised logging configuration.

Provides rotating file + console logging via a single helper.
Call ``configure_logging()`` once at startup; use ``get_logger()`` everywhere else.
"""
from __future__ import annotations

import logging
import logging.handlers
from pathlib import Path

_configured: bool = False
_LOG_DIR = Path("~/.netradar/logs").expanduser()
_LOG_FILE = _LOG_DIR / "netradar.log"
_FMT = "%(asctime)s  %(levelname)-8s  %(name)s  %(message)s"
_DATE = "%Y-%m-%dT%H:%M:%S"


def configure_logging(
    level: int = logging.INFO,
    log_file: Path | None = None,
    max_bytes: int = 5 * 1024 * 1024,
    backup_count: int = 3,
    console: bool = True,
) -> None:
    """
    Configure the root ``netradar`` logger.

    Safe to call multiple times — subsequent calls are no-ops.

    Args:
        level: Root log level (default ``INFO``).
        log_file: Override default log file path (``~/.netradar/logs/netradar.log``).
        max_bytes: Maximum size per log file before rotation (default 5 MB).
        backup_count: Number of rotated backup files to retain.
        console: If ``True``, also emit log records to stdout.
    """
    global _configured
    if _configured:
        return

    root = logging.getLogger("netradar")
    root.setLevel(level)
    formatter = logging.Formatter(_FMT, datefmt=_DATE)

    path = log_file or _LOG_FILE
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fh = logging.handlers.RotatingFileHandler(
            path, maxBytes=max_bytes, backupCount=backup_count, encoding="utf-8"
        )
        fh.setFormatter(formatter)
        root.addHandler(fh)
    except OSError:
        pass  # read-only filesystem — file logging silently skipped

    if console:
        ch = logging.StreamHandler()
        ch.setFormatter(formatter)
        root.addHandler(ch)

    _configured = True


def get_logger(name: str) -> logging.Logger:
    """
    Return a child logger under the ``netradar`` namespace.

    Args:
        name: Dotted sub-name, e.g. ``"storage.database"``.

    Returns:
        A :class:`logging.Logger` instance.
    """
    return logging.getLogger(f"netradar.{name}")
