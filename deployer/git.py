"""Git operations for deployment state tracking."""

from __future__ import annotations

import subprocess
from pathlib import Path

from .exceptions import DeployerError


class GitError(DeployerError):
    """Git operation failed."""

    pass


def tree_changed(path: str, from_sha: str, to_sha: str, cwd: Path | None = None) -> bool:
    """
    Check if any files changed in path between two commits.

    Args:
        path: Path to check (relative to repo root, e.g., "nodes/charlie/project1")
        from_sha: Source commit SHA
        to_sha: Destination commit SHA
        cwd: Working directory (defaults to current directory)

    Returns:
        True if files changed, False otherwise

    Raises:
        GitError: If git command fails
    """
    try:
        result = subprocess.run(
            ["git", "diff", "--quiet", from_sha, to_sha, "--", path],
            capture_output=True,
            cwd=cwd,
        )
        # Exit code 0 = no changes, 1 = changes, other = error
        if result.returncode == 0:
            return False
        elif result.returncode == 1:
            return True
        else:
            raise GitError(
                f"git diff failed with exit code {result.returncode}: {result.stderr.decode()}"
            )
    except FileNotFoundError:
        raise GitError("git command not found")
    except subprocess.SubprocessError as e:
        raise GitError(f"git diff failed: {e}")


def get_current_sha(cwd: Path | None = None) -> str:
    """
    Get the current git HEAD SHA.

    Args:
        cwd: Working directory (defaults to current directory)

    Returns:
        Git SHA string

    Raises:
        GitError: If not in a git repository or command fails
    """
    try:
        result = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            check=True,
            cwd=cwd,
        )
        return result.stdout.strip()
    except FileNotFoundError:
        raise GitError("git command not found")
    except subprocess.CalledProcessError as e:
        raise GitError(f"Failed to get current SHA: {e.stderr}")


def get_parent_sha(sha: str = "HEAD", cwd: Path | None = None) -> str | None:
    """
    Get the parent commit SHA.

    Args:
        sha: Commit SHA (default: HEAD)
        cwd: Working directory (defaults to current directory)

    Returns:
        Parent SHA string, or None if no parent (initial commit)

    Raises:
        GitError: If command fails
    """
    try:
        result = subprocess.run(
            ["git", "rev-parse", f"{sha}^"],
            capture_output=True,
            text=True,
            cwd=cwd,
        )
        if result.returncode == 0:
            return result.stdout.strip()
        else:
            # No parent (initial commit or invalid ref)
            return None
    except FileNotFoundError:
        raise GitError("git command not found")
    except subprocess.SubprocessError as e:
        raise GitError(f"Failed to get parent SHA: {e}")


def get_changed_files(from_sha: str, to_sha: str, cwd: Path | None = None) -> list[str]:
    """
    Get list of files changed between two commits.

    Args:
        from_sha: Source commit SHA
        to_sha: Destination commit SHA
        cwd: Working directory (defaults to current directory)

    Returns:
        List of changed file paths

    Raises:
        GitError: If git command fails
    """
    try:
        result = subprocess.run(
            ["git", "diff", "--name-only", from_sha, to_sha],
            capture_output=True,
            text=True,
            check=True,
            cwd=cwd,
        )
        return [f for f in result.stdout.strip().split("\n") if f]
    except FileNotFoundError:
        raise GitError("git command not found")
    except subprocess.CalledProcessError as e:
        raise GitError(f"git diff --name-only failed: {e.stderr}")


def checkout_path(sha: str, path: str, cwd: Path | None = None) -> None:
    """
    Checkout a specific path from a commit (sparse checkout for rollback).

    This restores files at the given path to their state at the specified commit,
    without affecting other files in the working tree.

    Args:
        sha: Commit SHA to checkout from
        path: Path to checkout (relative to repo root, e.g., "nodes/charlie/project1")
        cwd: Working directory (defaults to current directory)

    Raises:
        GitError: If git command fails
    """
    try:
        result = subprocess.run(
            ["git", "checkout", sha, "--", path],
            capture_output=True,
            text=True,
            cwd=cwd,
        )
        if result.returncode != 0:
            raise GitError(f"git checkout failed: {result.stderr}")
    except FileNotFoundError:
        raise GitError("git command not found")
    except subprocess.SubprocessError as e:
        raise GitError(f"git checkout failed: {e}")
