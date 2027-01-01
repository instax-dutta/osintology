"""Per-module file loggers. Log timestamps are UTC; reports render IST."""

from __future__ import annotations

import hashlib
import logging
import time
from pathlib import Path


def get_module_logger(module: str, logs_dir: str | Path) -> logging.Logger:
    logs_path = Path(logs_dir)
    logs_path.mkdir(parents=True, exist_ok=True)
    token = hashlib.sha1(str(logs_path.resolve()).encode("utf-8")).hexdigest()[:8]
    logger = logging.getLogger(f"osint.{module}.{token}")
    logger.setLevel(logging.INFO)
    logger.propagate = False
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        try:
            handler.close()
        except Exception:
            pass
    file_handler = logging.FileHandler(logs_path / f"{module}.log", mode="w", encoding="utf-8")
    file_handler.setLevel(logging.INFO)
    formatter = logging.Formatter(
        fmt="%(asctime)s UTC %(levelname)s %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    formatter.converter = time.gmtime
    file_handler.setFormatter(formatter)
    logger.addHandler(file_handler)
    return logger
