"""Logging: Rich console on stderr + optional plain-text file log.

Collected content is untrusted, so Rich markup is disabled for log records (a feed title like
``[link=...]`` must not be interpreted). The ``hounder.audit`` logger carries collection and
network events; the file handler always records it at INFO and above.
"""

import logging
import os
from pathlib import Path

from rich.console import Console
from rich.logging import RichHandler

from hounder.textsafe import safe_text

AUDIT_LOGGER = "hounder.audit"
_FILE_FORMAT = "%(asctime)s %(levelname)-7s %(name)s: %(message)s"


class SafeTextFilter(logging.Filter):
    """Neutralise terminal escape sequences that hostile URLs/headers could smuggle into logs
    (``tail -f hounder.log`` is a terminal too)."""

    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = safe_text(record.getMessage())
        record.args = None
        return True


def secure_mkdir(path: Path) -> Path:
    """Create a private (0700) directory for research data, logs and the database."""
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    return path


def setup_logging(
    level: str = "INFO",
    log_file: Path | None = None,
    *,
    verbose: bool = False,
    quiet: bool = False,
) -> None:
    root = logging.getLogger("hounder")
    for handler in list(root.handlers):
        root.removeHandler(handler)
        handler.close()
    root.setLevel(logging.DEBUG)
    root.propagate = False

    console_level = logging.DEBUG if verbose else logging.WARNING if quiet else level.upper()
    console = RichHandler(
        console=Console(stderr=True),
        show_path=False,
        markup=False,
        rich_tracebacks=False,
        log_time_format="%H:%M:%S",
    )
    console.setLevel(console_level)
    console.addFilter(SafeTextFilter())
    root.addHandler(console)

    if log_file is not None:
        secure_mkdir(log_file.parent)
        log_file.touch(mode=0o600, exist_ok=True)
        os.chmod(log_file, 0o600)
        file_handler = logging.FileHandler(log_file, encoding="utf-8")
        file_handler.setFormatter(logging.Formatter(_FILE_FORMAT, datefmt="%Y-%m-%dT%H:%M:%S%z"))
        file_handler.setLevel(logging.DEBUG if verbose else logging.INFO)
        file_handler.addFilter(SafeTextFilter())
        root.addHandler(file_handler)


def audit_log() -> logging.Logger:
    return logging.getLogger(AUDIT_LOGGER)
