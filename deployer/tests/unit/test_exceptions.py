"""Tests for custom exceptions."""

from __future__ import annotations

import pytest

from deployer.exceptions import (
    BtrfsError,
    ConfigError,
    DeployerError,
    DeploymentError,
    DockerError,
    SSHCommandError,
    SSHConnectionError,
    SSHError,
    ValidationError,
    ZFSError,
)


class TestDeployerError:
    """Tests for the base DeployerError exception."""

    def test_is_base_exception(self) -> None:
        """DeployerError inherits from Exception."""
        assert issubclass(DeployerError, Exception)

    def test_can_instantiate_with_message(self) -> None:
        """DeployerError can be created with a message."""
        err = DeployerError("something went wrong")
        assert str(err) == "something went wrong"

    def test_can_be_raised_and_caught(self) -> None:
        """DeployerError can be raised and caught."""
        with pytest.raises(DeployerError, match="test error"):
            raise DeployerError("test error")


class TestSSHError:
    """Tests for SSHError and its subclasses."""

    def test_inherits_from_deployer_error(self) -> None:
        """SSHError is a DeployerError."""
        assert issubclass(SSHError, DeployerError)

    def test_init_with_message_only(self) -> None:
        """SSHError can be created with just a message."""
        err = SSHError("connection failed")
        assert str(err) == "connection failed"
        assert err.returncode == 1
        assert err.stderr == ""

    def test_init_with_returncode(self) -> None:
        """SSHError preserves returncode."""
        err = SSHError("command failed", returncode=127)
        assert err.returncode == 127

    def test_init_with_stderr(self) -> None:
        """SSHError preserves stderr output."""
        err = SSHError("command failed", returncode=1, stderr="Permission denied")
        assert err.stderr == "Permission denied"

    def test_init_with_all_params(self) -> None:
        """SSHError preserves all parameters."""
        err = SSHError("failed", returncode=255, stderr="Connection timed out")
        assert str(err) == "failed"
        assert err.returncode == 255
        assert err.stderr == "Connection timed out"


class TestSSHConnectionError:
    """Tests for SSHConnectionError."""

    def test_inherits_from_ssh_error(self) -> None:
        """SSHConnectionError is an SSHError."""
        assert issubclass(SSHConnectionError, SSHError)

    def test_inherits_from_deployer_error(self) -> None:
        """SSHConnectionError is also a DeployerError."""
        assert issubclass(SSHConnectionError, DeployerError)

    def test_can_instantiate(self) -> None:
        """SSHConnectionError can be created with SSHError params."""
        err = SSHConnectionError("host unreachable", returncode=255, stderr="timed out")
        assert str(err) == "host unreachable"
        assert err.returncode == 255
        assert err.stderr == "timed out"

    def test_caught_as_ssh_error(self) -> None:
        """SSHConnectionError can be caught as SSHError."""
        with pytest.raises(SSHError):
            raise SSHConnectionError("connection refused")


class TestSSHCommandError:
    """Tests for SSHCommandError."""

    def test_inherits_from_ssh_error(self) -> None:
        """SSHCommandError is an SSHError."""
        assert issubclass(SSHCommandError, SSHError)

    def test_inherits_from_deployer_error(self) -> None:
        """SSHCommandError is also a DeployerError."""
        assert issubclass(SSHCommandError, DeployerError)

    def test_can_instantiate(self) -> None:
        """SSHCommandError can be created with SSHError params."""
        err = SSHCommandError("command not found", returncode=127, stderr="bash: foo: command not found")
        assert str(err) == "command not found"
        assert err.returncode == 127
        assert err.stderr == "bash: foo: command not found"

    def test_caught_as_ssh_error(self) -> None:
        """SSHCommandError can be caught as SSHError."""
        with pytest.raises(SSHError):
            raise SSHCommandError("exit code 1")


class TestExceptionHierarchy:
    """Tests verifying the exception inheritance hierarchy."""

    @pytest.mark.parametrize(
        "exception_class",
        [
            SSHError,
            SSHConnectionError,
            SSHCommandError,
            DockerError,
            ZFSError,
            BtrfsError,
            ConfigError,
            ValidationError,
            DeploymentError,
        ],
    )
    def test_all_exceptions_inherit_from_deployer_error(
        self, exception_class: type[DeployerError]
    ) -> None:
        """All custom exceptions inherit from DeployerError."""
        assert issubclass(exception_class, DeployerError)

    @pytest.mark.parametrize(
        "exception_class",
        [
            SSHError,
            SSHConnectionError,
            SSHCommandError,
            DockerError,
            ZFSError,
            BtrfsError,
            ConfigError,
            ValidationError,
            DeploymentError,
        ],
    )
    def test_all_exceptions_inherit_from_exception(
        self, exception_class: type[Exception]
    ) -> None:
        """All custom exceptions are proper Python exceptions."""
        assert issubclass(exception_class, Exception)

    def test_ssh_subclasses(self) -> None:
        """SSHConnectionError and SSHCommandError are SSHError subclasses."""
        assert issubclass(SSHConnectionError, SSHError)
        assert issubclass(SSHCommandError, SSHError)

    def test_catching_deployer_error_catches_all(self) -> None:
        """Catching DeployerError catches any custom exception."""
        exceptions_to_test = [
            SSHError("ssh"),
            SSHConnectionError("conn"),
            SSHCommandError("cmd"),
            DockerError("docker"),
            ZFSError("zfs"),
            BtrfsError("btrfs"),
            ConfigError("config"),
            ValidationError("validation"),
            DeploymentError("deployment"),
        ]

        for exc in exceptions_to_test:
            with pytest.raises(DeployerError):
                raise exc


class TestSimpleExceptions:
    """Tests for exceptions without custom __init__."""

    @pytest.mark.parametrize(
        ("exception_class", "message"),
        [
            (DockerError, "container failed to start"),
            (ZFSError, "dataset not found"),
            (BtrfsError, "subvolume creation failed"),
            (ConfigError, "missing deploy.json"),
            (ValidationError, "invalid compose file"),
            (DeploymentError, "rollback failed"),
        ],
    )
    def test_simple_exception_message(
        self, exception_class: type[DeployerError], message: str
    ) -> None:
        """Simple exceptions preserve their message."""
        err = exception_class(message)
        assert str(err) == message

    @pytest.mark.parametrize(
        "exception_class",
        [
            DockerError,
            ZFSError,
            BtrfsError,
            ConfigError,
            ValidationError,
            DeploymentError,
        ],
    )
    def test_simple_exception_can_be_raised(
        self, exception_class: type[DeployerError]
    ) -> None:
        """Simple exceptions can be raised and caught."""
        with pytest.raises(exception_class, match="test"):
            raise exception_class("test message")
