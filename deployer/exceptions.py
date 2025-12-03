"""Custom exceptions for homelab-deployer."""

from __future__ import annotations


class DeployerError(Exception):
    """Base exception for all deployer errors."""

    pass


class SSHError(DeployerError):
    """SSH connection or command execution failed."""

    def __init__(self, message: str, returncode: int = 1, stderr: str = "") -> None:
        super().__init__(message)
        self.returncode = returncode
        self.stderr = stderr


class SSHConnectionError(SSHError):
    """SSH connection failed (typically exit code 255)."""

    pass


class SSHCommandError(SSHError):
    """Remote command execution failed."""

    pass


class DockerError(DeployerError):
    """Docker operation failed."""

    pass


class ZFSError(DeployerError):
    """ZFS operation failed."""

    pass


class BtrfsError(DeployerError):
    """Btrfs operation failed."""

    pass


class ConfigError(DeployerError):
    """Configuration error (missing file, invalid format, etc.)."""

    pass


class ValidationError(DeployerError):
    """Compose file validation failed."""

    pass


class DeploymentError(DeployerError):
    """Deployment operation failed."""

    pass
