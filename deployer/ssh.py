"""SSH operations using subprocess."""

from __future__ import annotations

import shlex
import subprocess
import tempfile
from pathlib import Path

from .output import log_error, log_info, log_step


class SSHClient:
    """SSH client using subprocess to call system SSH."""

    def __init__(self, host: str, user: str, port: int = 22) -> None:
        """
        Initialize SSH client.

        Args:
            host: Target hostname or IP
            user: SSH username
            port: SSH port (default: 22)
        """
        self._host: str = host
        self._user: str = user
        self._port: int = port
        self._target: str = f"{user}@{host}"

    @property
    def target(self) -> str:
        """Get formatted target (user@host)."""
        return self._target

    def run_remote(self, command: str | list[str], hide_output: bool = False) -> str:
        """
        Execute command on remote host via SSH.

        Args:
            command: Shell command string or list of arguments to execute
            hide_output: Whether to hide command output

        Returns:
            Command stdout as string

        Raises:
            SystemExit: If command fails
        """
        # Build SSH command with port
        ssh_base: list[str] = ["ssh", "-p", str(self._port), self._target]

        if isinstance(command, str):
            ssh_cmd: list[str] = ssh_base + [command]
        else:
            # If list, properly quote each argument for remote shell
            quoted_cmd = " ".join(shlex.quote(arg) for arg in command)
            ssh_cmd = ssh_base + [quoted_cmd]

        try:
            result = subprocess.run(
                ssh_cmd,
                check=True,
                capture_output=True,
                text=True,
            )

            if not hide_output and result.stdout:
                print(result.stdout, end="")

            return result.stdout.strip()

        except subprocess.CalledProcessError as e:
            log_error(
                f"Remote command failed on {self.target}\n"
                f"Command: {command}\n"
                f"Exit code: {e.returncode}\n"
                f"Stderr: {e.stderr}"
            )

    def rsync(
        self,
        source: Path,
        destination: Path,
        exclude: list[str] | None = None,
    ) -> None:
        """
        Sync files using rsync.

        Args:
            source: Local source path
            destination: Remote destination path
            exclude: List of patterns to exclude

        Raises:
            SystemExit: If rsync fails
        """
        log_step(f"Syncing files to {self.target}:{destination}")

        # Build rsync command with port
        rsync_cmd: list[str] = ["rsync", "-a", "-e", f"ssh -p {self._port}"]

        # Add exclusions
        for pattern in exclude or []:
            rsync_cmd.extend(["--exclude", pattern])

        # Add source and destination
        rsync_cmd.append(f"{source}/")
        rsync_cmd.append(f"{self.target}:{destination}/")

        try:
            subprocess.run(
                rsync_cmd,
                check=True,
                capture_output=True,
                text=True,
            )
            log_info("Files synced successfully")

        except subprocess.CalledProcessError as e:
            log_error(
                f"rsync failed\n"
                f"Command: {' '.join(rsync_cmd)}\n"
                f"Exit code: {e.returncode}\n"
                f"Stderr: {e.stderr}"
            )

    def write_remote_file(
        self,
        content: str,
        remote_path: Path,
        mode: int = 0o600,
    ) -> None:
        """
        Write content to remote file securely.

        Uses a temp file and scp to transfer, then sets permissions.

        Args:
            content: File content to write
            remote_path: Remote file path
            mode: File permissions (default: 0o600)

        Raises:
            SystemExit: If write fails
        """
        log_step(f"Writing {remote_path} on {self.target}")

        # Create temp file with content
        with tempfile.NamedTemporaryFile(
            mode='w',
            encoding='utf-8',
            delete=False,
            prefix='homelab_',
        ) as tmp:
            tmp.write(content)
            tmp_path = Path(tmp.name)

        try:
            # Transfer via scp with port
            subprocess.run(
                ["scp", "-P", str(self._port), str(tmp_path), f"{self.target}:{remote_path}"],
                check=True,
                capture_output=True,
                text=True,
            )

            # Set permissions
            mode_str: str = oct(mode)[2:]
            self.run_remote(f"chmod {mode_str} {remote_path}", hide_output=True)

            log_info(f"Written {remote_path} on {self.target}")

        except subprocess.CalledProcessError as e:
            log_error(
                f"Failed to write {remote_path} on {self.target}\n"
                f"Exit code: {e.returncode}\n"
                f"Stderr: {e.stderr}"
            )
        finally:
            # Clean up temp file
            tmp_path.unlink(missing_ok=True)

    def prepare_directory(
        self,
        path: Path,
        owner: str,
        group: str,
    ) -> None:
        """
        Prepare deployment directory on remote host.

        Args:
            path: Directory path
            owner: Directory owner
            group: Directory group

        Raises:
            SystemExit: If preparation fails
        """
        log_step(f"Preparing directory {path} on {self.target}")

        mkdir_cmd = f"sudo mkdir -p '{path}' && sudo chown {owner}:{group} '{path}'"
        self.run_remote(mkdir_cmd, hide_output=True)

        log_info(f"Directory prepared: {path} ({owner}:{group})")

    def sync_remote_utilities(self, local_utils_dir: Path, remote_utils_dir: str) -> None:
        """
        Sync remote utilities to target host.

        Args:
            local_utils_dir: Local directory containing utilities
            remote_utils_dir: Remote directory path (e.g., /opt/homelab/bin)

        Raises:
            SystemExit: If sync fails
        """
        log_step(f"Syncing remote utilities to {self.target}:{remote_utils_dir}")

        # Ensure remote directory exists and is writable by connecting user
        self.run_remote(
            f"sudo mkdir -p {remote_utils_dir} && sudo chown {self._user}:{self._user} {remote_utils_dir} && sudo chmod 755 {remote_utils_dir}",
            hide_output=True,
        )

        # Sync utilities
        self.rsync(local_utils_dir, Path(remote_utils_dir), exclude=["__pycache__", "*.pyc"])

        # Make utilities executable
        self.run_remote(f"sudo chmod +x {remote_utils_dir}/*.py", hide_output=True)

        log_info("Remote utilities synced successfully")

    def close(self) -> None:
        """Close SSH connection (no-op for subprocess-based client)."""
        pass
