"""Configure rotating local application logs without recording evidence data."""
from __future__ import annotations

import logging
from logging.handlers import TimedRotatingFileHandler
from pathlib import Path

from smartwatch_fw.settings import AppSettings

LOGGER_NAME = "wearable_parser"


def configure_logging(settings: AppSettings, log_directory) -> logging.Logger:
    logger = logging.getLogger(LOGGER_NAME)
    logger.setLevel(getattr(logging, settings.log_level.upper(), logging.INFO))
    logger.propagate = False
    for handler in logger.handlers[:]:
        logger.removeHandler(handler)
        handler.close()
    handler = TimedRotatingFileHandler(
        log_directory / "wearable-parser.log",
        when="midnight",
        backupCount=max(0, settings.log_retention_days),
        encoding="utf-8",
    )
    for expired_log in handler.getFilesToDelete():
        Path(expired_log).unlink()
    handler.setFormatter(
        logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
    )
    logger.addHandler(handler)
    return logger
