"""Logging and console output using Rich."""

from __future__ import annotations

import sys
from enum import Enum
from typing import NoReturn, TypeVar

from rich.console import Console
from rich.theme import Theme

from .exceptions import DeployerError

# Custom theme matching bash colors
custom_theme = Theme(
    {
        "info": "blue",
        "step": "blue",
        "success": "green",
        "warning": "yellow",
        "error": "red bold",
    }
)

console = Console(theme=custom_theme)
console_stderr = Console(theme=custom_theme, stderr=True)


class LogLevel(Enum):
    """Log level enumeration."""

    INFO = "info"
    STEP = "step"
    SUCCESS = "success"
    WARNING = "warning"
    ERROR = "error"


def log_info(message: str) -> None:
    """Log informational message."""
    console.print(f"ℹ {message}", style="info")


def log_step(message: str) -> None:
    """Log step in deployment process."""
    console.print(f"▶ {message}", style="step")


def log_success(message: str) -> None:
    """Log successful operation."""
    console.print(f"✓ {message}", style="success")


def log_warn(message: str) -> None:
    """Log warning message."""
    console.print(f"⚠ {message}", style="warning")


E = TypeVar("E", bound=DeployerError)


def log_error(message: str) -> NoReturn:
    """Log error message and exit."""
    console_stderr.print(f"✗ {message}", style="error")
    raise SystemExit(1)


def log_error_no_exit(message: str) -> None:
    """Log error message without exiting."""
    console_stderr.print(f"✗ {message}", style="error")


def fatal(message: str, exception_class: type[E] = DeployerError) -> NoReturn:  # type: ignore[assignment]
    """Log error and raise a DeployerError subclass.

    Use this instead of log_error() when you want callers to be able to catch
    and handle the error rather than immediately exiting.

    Args:
        message: Error message to log and include in exception
        exception_class: Exception class to raise (default: DeployerError)

    Raises:
        DeployerError (or subclass): Always raises
    """
    console_stderr.print(f"✗ {message}", style="error")
    raise exception_class(message)
