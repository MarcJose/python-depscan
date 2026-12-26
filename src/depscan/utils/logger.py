# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""
Logging utility for the dependency scanner.

This module provides a custom logging implementation that supports both console and file output,
with configurable log levels. It ensures consistent logging across all components of the application
and provides error handling for log file creation.
"""

import logging
import sys
from pathlib import Path

from depscan.utils.text import printable
from depscan.utils.urls import strip_queries


def _to_number(level: int | str) -> int:
    """Convert the name of a log level to its number"""
    if isinstance(level, int):
        return level
    # Unknown names are returned as text
    number: object = logging.getLevelName(level.upper())
    if not isinstance(number, int):
        raise ValueError(f"Invalid log level: {level}")
    return number


def _clean(message: str) -> str:
    """Remove control characters and access data, since messages can contain foreign text"""
    return strip_queries(printable(message))


class Logger:
    """Custom logger for the dependency scanner"""

    def __init__(
        self,
        log_level: int | str = logging.INFO,
        log_file: Path | None = None,
        log_format: str = "[%(asctime)s][%(levelname)s] - %(message)s",
        is_quiet: bool = False,
    ) -> None:
        """
        Initialize the logger

        Args:
            log_level: Logging level as string or constant (DEBUG, INFO, WARNING, ERROR, CRITICAL)
            log_file: Path to log file, if None, logs to console only
            log_format: Format string for log messages
            is_quiet: Whether messages are only written to the log file
        """
        log_level = _to_number(log_level)

        # Create logger with a unique name based on timestamp to avoid duplicate handlers
        self.logger = logging.getLogger(f"depscan.{id(self)}")
        self.logger.setLevel(log_level)

        # Remove any existing handlers
        if self.logger.hasHandlers():
            self.logger.handlers.clear()

        # Create formatter
        formatter = logging.Formatter(log_format)

        # Create console handler
        console_handler = logging.StreamHandler(sys.stdout)
        console_handler.setLevel(log_level)
        console_handler.setFormatter(formatter)
        if not is_quiet:
            self.logger.addHandler(console_handler)
        else:
            # Otherwise logging prints warnings itself
            self.logger.propagate = False
            self.logger.addHandler(logging.NullHandler())

        # Add file handler if log_file is specified
        if log_file:
            # Create parent directory if it doesn't exist
            log_file.parent.mkdir(parents=True, exist_ok=True)

            try:
                file_handler = logging.FileHandler(log_file, encoding="utf-8")
                file_handler.setLevel(log_level)
                file_handler.setFormatter(formatter)
                self.logger.addHandler(file_handler)
            except (PermissionError, OSError) as e:
                sys.stderr.write(f"Warning: Could not create log file at {log_file}: {e}\n")
                sys.stderr.flush()

    def debug(self, message: str) -> None:
        """Log a debug message"""
        self.logger.debug(_clean(message))

    def info(self, message: str) -> None:
        """Log an info message"""
        self.logger.info(_clean(message))

    def warning(self, message: str) -> None:
        """Log a warning message"""
        self.logger.warning(_clean(message))

    def error(self, message: str) -> None:
        """Log an error message"""
        self.logger.error(_clean(message))

    def critical(self, message: str) -> None:
        """Log a critical message"""
        self.logger.critical(_clean(message))

    def set_level(self, level: int | str) -> None:
        """
        Set the logging level for this logger

        Args:
            level: Logging level as string or constant (DEBUG, INFO, WARNING, ERROR, CRITICAL)
        """
        level = _to_number(level)
        self.logger.setLevel(level)
        for handler in self.logger.handlers:
            handler.setLevel(level)
