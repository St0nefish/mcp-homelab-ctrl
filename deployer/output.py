"""Logging and console output using Rich."""

from __future__ import annotations

import sys
from enum import Enum
from typing import NoReturn

from rich.console import Console
from rich.theme import Theme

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


def log_error(message: str) -> NoReturn:
    """Log error message and exit."""
    console_stderr.print(f"✗ {message}", style="error")
    raise SystemExit(1)


def log_error_no_exit(message: str) -> None:
    """Log error message without exiting."""
    console_stderr.print(f"✗ {message}", style="error")
