"""Tests for git operations."""

from __future__ import annotations

import subprocess
from pathlib import Path
from unittest.mock import patch, MagicMock

import pytest

from deployer.git import (
    tree_changed,
    get_current_sha,
    get_parent_sha,
    get_changed_files,
    checkout_path,
    GitError,
)


class TestTreeChanged:
    """Tests for tree_changed function."""

    def test_tree_changed_returns_true_when_files_changed(self) -> None:
        """Test that tree_changed returns True when git diff exits with 1."""
        with patch("deployer.git.subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=1)

            result = tree_changed("nodes/charlie/myapp", "abc123", "def456")

            assert result is True
            mock_run.assert_called_once()
            call_args = mock_run.call_args[0][0]
            assert call_args == ["git", "diff", "--quiet", "abc123", "def456", "--", "nodes/charlie/myapp"]

    def test_tree_changed_returns_false_when_no_changes(self) -> None:
        """Test that tree_changed returns False when git diff exits with 0."""
        with patch("deployer.git.subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0)

            result = tree_changed("nodes/charlie/myapp", "abc123", "def456")

            assert result is False

    def test_tree_changed_raises_on_error(self) -> None:
        """Test that tree_changed raises GitError on unexpected exit code."""
        with patch("deployer.git.subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=128, stderr=b"fatal: bad revision")

            with pytest.raises(GitError) as exc_info:
                tree_changed("nodes/charlie/myapp", "abc123", "def456")

            assert "exit code 128" in str(exc_info.value)

    def test_tree_changed_raises_when_git_not_found(self) -> None:
        """Test that tree_changed raises GitError when git is not installed."""
        with patch("deployer.git.subprocess.run") as mock_run:
            mock_run.side_effect = FileNotFoundError()

            with pytest.raises(GitError) as exc_info:
                tree_changed("nodes/charlie/myapp", "abc123", "def456")

            assert "git command not found" in str(exc_info.value)

    def test_tree_changed_passes_cwd(self) -> None:
        """Test that tree_changed passes cwd to subprocess."""
        with patch("deployer.git.subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0)
            cwd = Path("/some/repo")

            tree_changed("path", "from", "to", cwd=cwd)

            assert mock_run.call_args[1]["cwd"] == cwd


class TestGetCurrentSha:
    """Tests for get_current_sha function."""

    def test_get_current_sha_returns_sha(self) -> None:
        """Test that get_current_sha returns the HEAD SHA."""
        with patch("deployer.git.subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(
                returncode=0,
                stdout="abc123def456\n",
            )

            result = get_current_sha()

            assert result == "abc123def456"
            call_args = mock_run.call_args[0][0]
            assert call_args == ["git", "rev-parse", "HEAD"]

    def test_get_current_sha_raises_when_not_in_repo(self) -> None:
        """Test that get_current_sha raises GitError when not in a git repo."""
        with patch("deployer.git.subprocess.run") as mock_run:
            mock_run.side_effect = subprocess.CalledProcessError(
                128, "git", stderr="fatal: not a git repository"
            )

            with pytest.raises(GitError):
                get_current_sha()

    def test_get_current_sha_raises_when_git_not_found(self) -> None:
        """Test that get_current_sha raises GitError when git is not installed."""
        with patch("deployer.git.subprocess.run") as mock_run:
            mock_run.side_effect = FileNotFoundError()

            with pytest.raises(GitError) as exc_info:
                get_current_sha()

            assert "git command not found" in str(exc_info.value)


class TestGetParentSha:
    """Tests for get_parent_sha function."""

    def test_get_parent_sha_returns_parent(self) -> None:
        """Test that get_parent_sha returns the parent SHA."""
        with patch("deployer.git.subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(
                returncode=0,
                stdout="parent123\n",
            )

            result = get_parent_sha("abc123")

            assert result == "parent123"
            call_args = mock_run.call_args[0][0]
            assert call_args == ["git", "rev-parse", "abc123^"]

    def test_get_parent_sha_returns_none_for_initial_commit(self) -> None:
        """Test that get_parent_sha returns None for initial commit."""
        with patch("deployer.git.subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=128)

            result = get_parent_sha("abc123")

            assert result is None

    def test_get_parent_sha_defaults_to_head(self) -> None:
        """Test that get_parent_sha defaults to HEAD."""
        with patch("deployer.git.subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0, stdout="parent\n")

            get_parent_sha()

            call_args = mock_run.call_args[0][0]
            assert call_args == ["git", "rev-parse", "HEAD^"]


class TestGetChangedFiles:
    """Tests for get_changed_files function."""

    def test_get_changed_files_returns_list(self) -> None:
        """Test that get_changed_files returns list of changed files."""
        with patch("deployer.git.subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(
                returncode=0,
                stdout="file1.py\nfile2.py\ndir/file3.py\n",
            )

            result = get_changed_files("abc123", "def456")

            assert result == ["file1.py", "file2.py", "dir/file3.py"]

    def test_get_changed_files_returns_empty_for_no_changes(self) -> None:
        """Test that get_changed_files returns empty list when no changes."""
        with patch("deployer.git.subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0, stdout="")

            result = get_changed_files("abc123", "def456")

            assert result == []

    def test_get_changed_files_raises_on_error(self) -> None:
        """Test that get_changed_files raises GitError on failure."""
        with patch("deployer.git.subprocess.run") as mock_run:
            mock_run.side_effect = subprocess.CalledProcessError(
                128, "git", stderr="error"
            )

            with pytest.raises(GitError):
                get_changed_files("abc123", "def456")


class TestCheckoutPath:
    """Tests for checkout_path function."""

    def test_checkout_path_calls_git_checkout(self) -> None:
        """Test that checkout_path calls git checkout with correct args."""
        with patch("deployer.git.subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0)

            checkout_path("abc123", "nodes/charlie/myapp")

            mock_run.assert_called_once()
            call_args = mock_run.call_args[0][0]
            assert call_args == ["git", "checkout", "abc123", "--", "nodes/charlie/myapp"]

    def test_checkout_path_passes_cwd(self) -> None:
        """Test that checkout_path passes cwd to subprocess."""
        with patch("deployer.git.subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0)
            cwd = Path("/some/repo")

            checkout_path("abc123", "nodes/charlie/myapp", cwd=cwd)

            assert mock_run.call_args[1]["cwd"] == cwd

    def test_checkout_path_raises_on_failure(self) -> None:
        """Test that checkout_path raises GitError on non-zero exit."""
        with patch("deployer.git.subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(
                returncode=1,
                stderr="error: pathspec 'nodes/charlie/myapp' did not match any file(s)"
            )

            with pytest.raises(GitError) as exc_info:
                checkout_path("abc123", "nodes/charlie/myapp")

            assert "git checkout failed" in str(exc_info.value)

    def test_checkout_path_raises_when_git_not_found(self) -> None:
        """Test that checkout_path raises GitError when git is not installed."""
        with patch("deployer.git.subprocess.run") as mock_run:
            mock_run.side_effect = FileNotFoundError()

            with pytest.raises(GitError) as exc_info:
                checkout_path("abc123", "nodes/charlie/myapp")

            assert "git command not found" in str(exc_info.value)
