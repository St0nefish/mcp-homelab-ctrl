"""Tests for output logging functions."""

from __future__ import annotations

from io import StringIO
from unittest.mock import patch

import pytest

from deployer.output import (
    LogLevel,
    log_error,
    log_error_no_exit,
    log_info,
    log_step,
    log_success,
    log_warn,
)


class TestLogLevel:
    """Tests for LogLevel enum."""

    def test_log_level_values(self) -> None:
        """Test LogLevel enum has expected values."""
        assert LogLevel.INFO.value == "info"
        assert LogLevel.STEP.value == "step"
        assert LogLevel.SUCCESS.value == "success"
        assert LogLevel.WARNING.value == "warning"
        assert LogLevel.ERROR.value == "error"

    def test_log_level_members(self) -> None:
        """Test LogLevel enum has all expected members."""
        members = [level.name for level in LogLevel]
        assert "INFO" in members
        assert "STEP" in members
        assert "SUCCESS" in members
        assert "WARNING" in members
        assert "ERROR" in members


class TestLogInfo:
    """Tests for log_info function."""

    def test_log_info_outputs_message(self) -> None:
        """Test log_info outputs message with info prefix."""
        with patch("deployer.output.console") as mock_console:
            log_info("Test message")
            mock_console.print.assert_called_once()
            call_args = mock_console.print.call_args
            assert "Test message" in call_args[0][0]
            assert call_args[1]["style"] == "info"


class TestLogStep:
    """Tests for log_step function."""

    def test_log_step_outputs_message(self) -> None:
        """Test log_step outputs message with step prefix."""
        with patch("deployer.output.console") as mock_console:
            log_step("Step message")
            mock_console.print.assert_called_once()
            call_args = mock_console.print.call_args
            assert "Step message" in call_args[0][0]
            assert call_args[1]["style"] == "step"


class TestLogSuccess:
    """Tests for log_success function."""

    def test_log_success_outputs_message(self) -> None:
        """Test log_success outputs message with success prefix."""
        with patch("deployer.output.console") as mock_console:
            log_success("Success message")
            mock_console.print.assert_called_once()
            call_args = mock_console.print.call_args
            assert "Success message" in call_args[0][0]
            assert call_args[1]["style"] == "success"


class TestLogWarn:
    """Tests for log_warn function."""

    def test_log_warn_outputs_message(self) -> None:
        """Test log_warn outputs message with warning prefix."""
        with patch("deployer.output.console") as mock_console:
            log_warn("Warning message")
            mock_console.print.assert_called_once()
            call_args = mock_console.print.call_args
            assert "Warning message" in call_args[0][0]
            assert call_args[1]["style"] == "warning"


class TestLogError:
    """Tests for log_error function."""

    def test_log_error_outputs_to_stderr(self) -> None:
        """Test log_error outputs to stderr console."""
        with patch("deployer.output.console_stderr") as mock_console:
            with pytest.raises(SystemExit) as exc_info:
                log_error("Error message")

            mock_console.print.assert_called_once()
            call_args = mock_console.print.call_args
            assert "Error message" in call_args[0][0]
            assert call_args[1]["style"] == "error"

    def test_log_error_raises_system_exit(self) -> None:
        """Test log_error raises SystemExit with code 1."""
        with patch("deployer.output.console_stderr"):
            with pytest.raises(SystemExit) as exc_info:
                log_error("Fatal error")

            assert exc_info.value.code == 1


class TestLogErrorNoExit:
    """Tests for log_error_no_exit function."""

    def test_log_error_no_exit_outputs_to_stderr(self) -> None:
        """Test log_error_no_exit outputs to stderr console."""
        with patch("deployer.output.console_stderr") as mock_console:
            log_error_no_exit("Non-fatal error")

            mock_console.print.assert_called_once()
            call_args = mock_console.print.call_args
            assert "Non-fatal error" in call_args[0][0]
            assert call_args[1]["style"] == "error"

    def test_log_error_no_exit_does_not_raise(self) -> None:
        """Test log_error_no_exit does not raise SystemExit."""
        with patch("deployer.output.console_stderr"):
            # Should not raise
            log_error_no_exit("Non-fatal error")
            # If we get here, test passes
