"""SSH operations using subprocess."""

from __future__ import annotations

import os
import shlex
import subprocess
import tempfile
from pathlib import Path

from .exceptions import SSHCommandError, SSHConnectionError, SSHError
from .output import fatal, log_info, log_step


class SSHClient:
    """SSH client using subprocess to call system SSH with connection multiplexing."""

    def __init__(
        self,
        host: str,
        user: str,
        port: int = 22,
        identity_file: Path | str | None = None,
        strict_host_checking: bool = True,
    ) -> None:
        """
        Initialize SSH client with ControlMaster multiplexing.

        Args:
            host: Target hostname or IP
            user: SSH username
            port: SSH port (default: 22)
            identity_file: Path to SSH private key file
            strict_host_checking: Whether to verify host keys (default: True)
        """
        self._host: str = host
        self._user: str = user
        self._port: int = port
        self._target: str = f"{user}@{host}"

        # Set up control socket for connection multiplexing
        self._control_dir: Path = Path(tempfile.gettempdir()) / "homelab-deployer-ssh"
        self._control_dir.mkdir(parents=True, exist_ok=True)
        # Include PID to avoid conflicts between concurrent deployments
        self._control_path: Path = self._control_dir / f"cm-{user}@{host}:{port}-{os.getpid()}"

        # SSH options for connection multiplexing
        self._ssh_opts: list[str] = [
            "-o", "ControlMaster=auto",
            "-o", f"ControlPath={self._control_path}",
            "-o", "ControlPersist=60",  # Keep connection alive for 60s after last use
        ]

        # Add identity file if specified
        if identity_file:
            self._ssh_opts.extend(["-i", str(identity_file)])

        # Disable strict host key checking if requested (useful for testing)
        if not strict_host_checking:
            self._ssh_opts.extend([
                "-o", "StrictHostKeyChecking=no",
                "-o", "UserKnownHostsFile=/dev/null",
            ])

    @property
    def target(self) -> str:
        """Get formatted target (user@host)."""
        return self._target

    def run_remote(
        self,
        command: str | list[str],
        hide_output: bool = False,
        check: bool = True,
    ) -> str:
        """
        Execute command on remote host via SSH.

        Args:
            command: Shell command string or list of arguments to execute
            hide_output: Whether to hide command output
            check: Whether to raise on non-zero exit code (default True)

        Returns:
            Command stdout as string

        Raises:
            SystemExit: If command fails and check=True
            subprocess.CalledProcessError: If command fails and check=False
        """
        # Build SSH command with port and multiplexing options
        ssh_base: list[str] = ["ssh"] + self._ssh_opts + ["-p", str(self._port), self._target]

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
            if not check:
                raise
            # Exit code 255 typically means SSH connection failed
            exc_class = SSHConnectionError if e.returncode == 255 else SSHCommandError
            fatal(
                f"Remote command failed on {self.target}\n"
                f"Command: {command}\n"
                f"Exit code: {e.returncode}\n"
                f"Stderr: {e.stderr}",
                exc_class,
            )

    def rsync(
        self,
        source: Path,
        destination: Path,
        exclude: list[str] | None = None,
        dir_mode: str = "755",
        file_mode: str = "644",
        owner: str | None = None,
        group: str | None = None,
    ) -> None:
        """
        Sync files using rsync with explicit permissions.

        Uses sudo rsync on the remote side to allow setting ownership.
        Only sets ownership on files that rsync actually transfers -
        pre-existing files (like container data) are not touched.

        Args:
            source: Local source path
            destination: Remote destination path
            exclude: List of patterns to exclude
            dir_mode: Directory permissions (default: "755")
            file_mode: File permissions (default: "644")
            owner: Owner for synced files (optional, requires sudo rsync)
            group: Group for synced files (optional, requires sudo rsync)

        Raises:
            SystemExit: If rsync fails
        """
        log_step(f"Syncing files to {self.target}:{destination}")

        # Build rsync command with port and multiplexing options
        # Use -rl (recursive, links) instead of -a to avoid preserving source permissions
        # Use --checksum to compare file contents (not just size/mtime)
        # Use --chmod to set explicit permissions
        ssh_opts_str = " ".join(self._ssh_opts)
        rsync_cmd: list[str] = [
            "rsync", "-rl", "--checksum",
            f"--chmod=D{dir_mode},F{file_mode}",
            "-e", f"ssh {ssh_opts_str} -p {self._port}",
        ]

        # If owner/group specified, use sudo rsync on remote and set ownership
        # This only affects files rsync transfers, not pre-existing container data
        if owner or group:
            rsync_cmd.append("--rsync-path=sudo rsync")
            ownership = f"{owner or ''}:{group or ''}"
            rsync_cmd.append(f"--chown={ownership}")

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
            fatal(
                f"rsync failed\n"
                f"Command: {' '.join(rsync_cmd)}\n"
                f"Exit code: {e.returncode}\n"
                f"Stderr: {e.stderr}",
                SSHError,
            )

    def apply_ownership(
        self,
        path: Path | str,
        owner: str,
        group: str,
        recursive: bool = True,
    ) -> None:
        """
        Apply ownership to remote path.

        Args:
            path: Remote path
            owner: Owner name
            group: Group name
            recursive: Whether to apply recursively (default: True)

        Raises:
            SystemExit: If chown fails
        """
        path_quoted = shlex.quote(str(path))
        owner_quoted = shlex.quote(owner)
        group_quoted = shlex.quote(group)

        r_flag = "-R " if recursive else ""
        cmd = f"sudo chown {r_flag}{owner_quoted}:{group_quoted} {path_quoted}"
        self.run_remote(cmd, hide_output=True)

    def apply_file_permissions(
        self,
        base_path: Path | str,
        file_configs: list[tuple[str, str | None, str | None, str | None]],
    ) -> None:
        """
        Apply per-file permission overrides.

        Args:
            base_path: Base deployment path on remote
            file_configs: List of (relative_path, owner, group, mode) tuples.
                         None values are skipped.

        Raises:
            SystemExit: If any chmod/chown fails
        """
        if not file_configs:
            return

        for rel_path, owner, group, mode in file_configs:
            full_path = f"{base_path}/{rel_path}"
            path_quoted = shlex.quote(full_path)

            # Apply ownership if specified
            if owner or group:
                owner_str = owner or ""
                group_str = group or ""
                if owner_str or group_str:
                    ownership = f"{owner_str}:{group_str}" if group_str else owner_str
                    cmd = f"sudo chown {shlex.quote(ownership)} {path_quoted}"
                    self.run_remote(cmd, hide_output=True)

            # Apply mode if specified
            if mode:
                cmd = f"sudo chmod {shlex.quote(mode)} {path_quoted}"
                self.run_remote(cmd, hide_output=True)

    def write_remote_file(
        self,
        content: str,
        remote_path: Path,
        mode: int = 0o600,
    ) -> None:
        """
        Write content to remote file securely.

        Pipes content directly via SSH - single connection, no temp files.

        Args:
            content: File content to write
            remote_path: Remote file path
            mode: File permissions (default: 0o600)

        Raises:
            SystemExit: If write fails
        """
        log_step(f"Writing {remote_path} on {self.target}")

        # Quote path and build remote command to write file and set permissions
        path_quoted = shlex.quote(str(remote_path))
        mode_str = oct(mode)[2:]
        remote_cmd = f"cat > {path_quoted} && chmod {mode_str} {path_quoted}"

        # Build SSH command with multiplexing options
        ssh_cmd = ["ssh"] + self._ssh_opts + ["-p", str(self._port), self._target, remote_cmd]

        try:
            subprocess.run(
                ssh_cmd,
                input=content,
                check=True,
                capture_output=True,
                text=True,
            )
            log_info(f"Written {remote_path} on {self.target}")

        except subprocess.CalledProcessError as e:
            fatal(
                f"Failed to write {remote_path} on {self.target}\n"
                f"Exit code: {e.returncode}\n"
                f"Stderr: {e.stderr}",
                SSHError,
            )

    def prepare_directory(
        self,
        path: Path | str,
        owner: str,
        group: str,
        mode: str | None = None,
    ) -> bool:
        """
        Prepare deployment directory on remote host.

        If directory exists, validates ownership/mode and logs warnings for
        any deltas but does NOT modify. This prevents breaking running
        containers or services that own these directories.

        If directory doesn't exist, creates it with specified ownership/mode.

        Args:
            path: Directory path
            owner: Directory owner
            group: Directory group
            mode: Optional directory permissions (octal string, e.g., "755")

        Returns:
            True if directory was created, False if it already existed

        Raises:
            SystemExit: If preparation fails
        """
        from .output import log_warn

        path_quoted = shlex.quote(str(path))

        # Check if directory exists and get current state
        check_cmd = f"stat -c '%U\\t%G\\t%a' {path_quoted} 2>/dev/null"
        try:
            output = self.run_remote(check_cmd, hide_output=True, check=False)
            # Directory exists - validate but don't modify
            parts = output.strip().split("\t")
            if len(parts) == 3:
                current_owner, current_group, current_mode = parts

                # Log warnings for any mismatches
                if current_owner != owner:
                    log_warn(
                        f"  Directory {path} owner mismatch: "
                        f"{current_owner} (config: {owner})"
                    )
                if current_group != group:
                    log_warn(
                        f"  Directory {path} group mismatch: "
                        f"{current_group} (config: {group})"
                    )
                if mode and current_mode != mode:
                    log_warn(
                        f"  Directory {path} mode mismatch: "
                        f"{current_mode} (config: {mode})"
                    )

                log_info(f"Directory exists: {path} ({current_owner}:{current_group})")
                return False

        except subprocess.CalledProcessError:
            # Directory doesn't exist - create it
            pass

        # Create directory with specified ownership
        log_step(f"Creating directory {path} on {self.target}")
        owner_quoted = shlex.quote(owner)
        group_quoted = shlex.quote(group)
        mkdir_cmd = (
            f"sudo mkdir -p {path_quoted} && "
            f"sudo chown {owner_quoted}:{group_quoted} {path_quoted}"
        )

        # Add chmod if mode specified
        if mode:
            mode_quoted = shlex.quote(mode)
            mkdir_cmd += f" && sudo chmod {mode_quoted} {path_quoted}"

        self.run_remote(mkdir_cmd, hide_output=True)

        mode_str = f", mode {mode}" if mode else ""
        log_info(f"Directory created: {path} ({owner}:{group}{mode_str})")
        return True

    def close(self) -> None:
        """Close SSH ControlMaster connection and clean up socket."""
        if self._control_path.exists():
            try:
                subprocess.run(
                    ["ssh", "-O", "exit", "-o", f"ControlPath={self._control_path}", self._target],
                    capture_output=True,
                    timeout=5,
                )
            except (subprocess.TimeoutExpired, subprocess.SubprocessError):
                # Best effort cleanup - socket may already be gone
                pass
            # Clean up socket file if it still exists
            self._control_path.unlink(missing_ok=True)

    def __enter__(self) -> "SSHClient":
        """Enter context manager."""
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: object,
    ) -> None:
        """Exit context manager and close connection."""
        self.close()
