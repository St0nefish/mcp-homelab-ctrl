"""Tests for CLI commands."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch, call

import pytest
from click.testing import CliRunner

from deployer.cli import cli, deploy_project, deploy_node, validate, setup_ssh


class TestCliGroup:
    """Tests for main CLI group."""

    def test_cli_help(self) -> None:
        """Test CLI help displays."""
        runner = CliRunner()
        result = runner.invoke(cli, ["--help"])

        assert result.exit_code == 0
        assert "Homelab deployment tools" in result.output

    def test_cli_version(self) -> None:
        """Test CLI version displays."""
        runner = CliRunner()
        result = runner.invoke(cli, ["--version"])

        assert result.exit_code == 0
        assert "0.1.0" in result.output


class TestDeployProjectCommand:
    """Tests for deploy project command."""

    def test_deploy_project_fast_mode(self) -> None:
        """Test deploy project with default fast mode."""
        runner = CliRunner()

        with patch("deployer.cli.Deployer") as mock_deployer_class:
            mock_deployer = MagicMock()
            mock_deployer_class.return_value = mock_deployer

            result = runner.invoke(cli, ["deploy", "project", "testnode", "myapp"])

            # Check Deployer was instantiated correctly
            mock_deployer_class.assert_called_once()
            call_args = mock_deployer_class.call_args[0]
            assert call_args[0] == "testnode"
            assert call_args[1] == "myapp"

            # Check deploy was called with fast mode and pull_override=None (use project config)
            mock_deployer.deploy.assert_called_once_with(mode="fast", pull_override=None)

    def test_deploy_project_blue_green_mode(self) -> None:
        """Test deploy project with blue-green mode."""
        runner = CliRunner()

        with patch("deployer.cli.Deployer") as mock_deployer_class:
            mock_deployer = MagicMock()
            mock_deployer_class.return_value = mock_deployer

            result = runner.invoke(
                cli, ["deploy", "project", "testnode", "myapp", "--mode", "blue-green"]
            )

            mock_deployer.deploy.assert_called_once_with(mode="blue-green", pull_override=None)

    def test_deploy_project_no_pull(self) -> None:
        """Test deploy project with --no-pull flag."""
        runner = CliRunner()

        with patch("deployer.cli.Deployer") as mock_deployer_class:
            mock_deployer = MagicMock()
            mock_deployer_class.return_value = mock_deployer

            result = runner.invoke(
                cli, ["deploy", "project", "testnode", "myapp", "--no-pull"]
            )

            mock_deployer.deploy.assert_called_once_with(mode="fast", pull_override=False)

    def test_deploy_project_pull_flag(self) -> None:
        """Test deploy project with --pull flag (explicit override)."""
        runner = CliRunner()

        with patch("deployer.cli.Deployer") as mock_deployer_class:
            mock_deployer = MagicMock()
            mock_deployer_class.return_value = mock_deployer

            result = runner.invoke(
                cli, ["deploy", "project", "testnode", "myapp", "--pull"]
            )

            mock_deployer.deploy.assert_called_once_with(mode="fast", pull_override=True)

    def test_deploy_project_invalid_mode(self) -> None:
        """Test deploy project rejects invalid mode."""
        runner = CliRunner()

        result = runner.invoke(
            cli, ["deploy", "project", "testnode", "myapp", "--mode", "invalid"]
        )

        assert result.exit_code != 0
        assert "Invalid value for '--mode'" in result.output

    def test_deploy_project_missing_arguments(self) -> None:
        """Test deploy project requires node and project arguments."""
        runner = CliRunner()

        # Missing both
        result = runner.invoke(cli, ["deploy", "project"])
        assert result.exit_code != 0

        # Missing project
        result = runner.invoke(cli, ["deploy", "project", "testnode"])
        assert result.exit_code != 0


class TestDeployNodeCommand:
    """Tests for deploy node command."""

    def test_deploy_node_calls_node_deployer(self) -> None:
        """Test deploy node creates NodeDeployer and calls deploy_all."""
        runner = CliRunner()

        with patch("deployer.cli.NodeDeployer") as mock_deployer_class:
            mock_deployer = MagicMock()
            mock_deployer_class.return_value = mock_deployer

            result = runner.invoke(cli, ["deploy", "node", "testnode"])

            mock_deployer_class.assert_called_once()
            call_args = mock_deployer_class.call_args[0]
            assert call_args[0] == "testnode"

            mock_deployer.deploy_all.assert_called_once()

    def test_deploy_node_missing_argument(self) -> None:
        """Test deploy node requires node argument."""
        runner = CliRunner()

        result = runner.invoke(cli, ["deploy", "node"])
        assert result.exit_code != 0


class TestValidateCommand:
    """Tests for validate command."""

    def test_validate_calls_validator(self) -> None:
        """Test validate creates ComposeValidator and calls validate."""
        runner = CliRunner()

        with patch("deployer.cli.ComposeValidator") as mock_validator_class:
            mock_validator = MagicMock()
            mock_validator_class.return_value = mock_validator

            result = runner.invoke(cli, ["validate", "testnode", "myapp"])

            mock_validator_class.assert_called_once()
            call_args = mock_validator_class.call_args[0]
            assert call_args[0] == "testnode"
            assert call_args[1] == "myapp"

            mock_validator.validate.assert_called_once()

    def test_validate_missing_arguments(self) -> None:
        """Test validate requires node and project arguments."""
        runner = CliRunner()

        result = runner.invoke(cli, ["validate"])
        assert result.exit_code != 0

        result = runner.invoke(cli, ["validate", "testnode"])
        assert result.exit_code != 0


class TestSetupSshCommand:
    """Tests for setup-ssh command."""

    def test_setup_ssh_with_key(self, tmp_path: Path) -> None:
        """Test setup-ssh writes SSH key when provided."""
        runner = CliRunner()

        with runner.isolated_filesystem(temp_dir=tmp_path):
            # Create nodes dir in isolated filesystem
            Path("nodes/testnode").mkdir(parents=True)
            Path("nodes/testnode/deploy.json").write_text(
                '{"host": "192.168.1.100", "user": "deploy", "port": 22}'
            )
            Path("remote").mkdir()
            ssh_dir = Path("ssh_test")
            ssh_dir.mkdir()

            with patch("deployer.cli.subprocess.run") as mock_run:
                mock_run.return_value = MagicMock(stdout="ssh-rsa AAAA...", returncode=0)

                with patch("deployer.cli.SSHClient") as mock_ssh_class:
                    mock_ssh = MagicMock()
                    mock_ssh_class.return_value = mock_ssh

                    result = runner.invoke(
                        cli,
                        ["setup-ssh", "testnode", "--key", "my-secret-key", "--ssh-dir", str(ssh_dir)],
                    )

                    assert result.exit_code == 0

                    # Should write key file
                    key_path = ssh_dir / "id_rsa"
                    assert key_path.exists()
                    assert key_path.read_text() == "my-secret-key\n"

    def test_setup_ssh_without_key_uses_agent(self, tmp_path: Path) -> None:
        """Test setup-ssh uses SSH agent when no key provided."""
        runner = CliRunner()

        with runner.isolated_filesystem(temp_dir=tmp_path):
            Path("nodes/testnode").mkdir(parents=True)
            Path("nodes/testnode/deploy.json").write_text(
                '{"host": "192.168.1.100", "user": "deploy", "port": 22}'
            )
            Path("remote").mkdir()
            ssh_dir = Path("ssh_test")
            ssh_dir.mkdir()

            with patch("deployer.cli.subprocess.run") as mock_run:
                mock_run.return_value = MagicMock(stdout="ssh-rsa AAAA...", returncode=0)

                with patch("deployer.cli.SSHClient") as mock_ssh_class:
                    mock_ssh = MagicMock()
                    mock_ssh_class.return_value = mock_ssh

                    result = runner.invoke(cli, ["setup-ssh", "testnode", "--ssh-dir", str(ssh_dir)])

                    # Check output mentions SSH agent
                    assert "SSH agent" in result.output
                    assert result.exit_code == 0

    def test_setup_ssh_multiple_nodes(self, tmp_path: Path) -> None:
        """Test setup-ssh configures multiple nodes."""
        runner = CliRunner()

        with runner.isolated_filesystem(temp_dir=tmp_path):
            # Create two nodes
            for node, host in [("node1", "192.168.1.1"), ("node2", "192.168.1.2")]:
                Path(f"nodes/{node}").mkdir(parents=True)
                Path(f"nodes/{node}/deploy.json").write_text(
                    f'{{"host": "{host}", "user": "deploy", "port": 22}}'
                )
            Path("remote").mkdir()
            ssh_dir = Path("ssh_test")
            ssh_dir.mkdir()

            with patch("deployer.cli.subprocess.run") as mock_run:
                mock_run.return_value = MagicMock(stdout="ssh-rsa AAAA...", returncode=0)

                with patch("deployer.cli.SSHClient") as mock_ssh_class:
                    mock_ssh = MagicMock()
                    mock_ssh_class.return_value = mock_ssh

                    result = runner.invoke(cli, ["setup-ssh", "node1", "node2", "--ssh-dir", str(ssh_dir)])

                    assert result.exit_code == 0, f"Exit code: {result.exit_code}, Output: {result.output}"

                    # ssh-keyscan should be called twice
                    assert mock_run.call_count == 2

                    # SSHClient should be created twice
                    assert mock_ssh_class.call_count == 2

    def test_setup_ssh_missing_node_config(self, tmp_path: Path) -> None:
        """Test setup-ssh fails gracefully when node config missing."""
        runner = CliRunner()

        with runner.isolated_filesystem(temp_dir=tmp_path):
            # Don't create node config
            Path("remote").mkdir()

            result = runner.invoke(cli, ["setup-ssh", "nonexistent"])

            # Should fail (log_error raises SystemExit)
            assert result.exit_code != 0

    def test_setup_ssh_keyscan_failure(self, tmp_path: Path) -> None:
        """Test setup-ssh handles ssh-keyscan failure."""
        runner = CliRunner()

        with runner.isolated_filesystem(temp_dir=tmp_path):
            Path("nodes/testnode").mkdir(parents=True)
            Path("nodes/testnode/deploy.json").write_text(
                '{"host": "192.168.1.100", "user": "deploy", "port": 22}'
            )
            Path("remote").mkdir()

            with patch("deployer.cli.subprocess.run") as mock_run:
                import subprocess
                error = subprocess.CalledProcessError(1, "ssh-keyscan")
                error.stderr = "Connection refused"
                mock_run.side_effect = error

                result = runner.invoke(cli, ["setup-ssh", "testnode"])

                # Should fail (log_error raises SystemExit)
                assert result.exit_code != 0

    def test_setup_ssh_requires_at_least_one_node(self) -> None:
        """Test setup-ssh requires at least one node argument."""
        runner = CliRunner()

        result = runner.invoke(cli, ["setup-ssh"])

        assert result.exit_code != 0


class TestUnlockSecretsCommand:
    """Tests for unlock-secrets command."""

    def test_unlock_secrets_success(self, tmp_path: Path) -> None:
        """Test unlock-secrets successfully unlocks git-crypt."""
        import base64

        runner = CliRunner()

        # Create a fake base64-encoded key
        fake_key = base64.b64encode(b"fake-git-crypt-key-content").decode()

        with runner.isolated_filesystem(temp_dir=tmp_path):
            with patch("deployer.cli.subprocess.run") as mock_run:
                # Mock successful git-crypt unlock and status
                mock_run.return_value = MagicMock(
                    stdout="secrets/charlie/node.env: encrypted\n",
                    stderr="",
                    returncode=0,
                )

                result = runner.invoke(cli, ["unlock-secrets", "--key", fake_key])

                assert result.exit_code == 0
                assert "Secrets unlocked" in result.output

                # Verify git-crypt unlock was called
                calls = mock_run.call_args_list
                assert any("git-crypt" in str(call) and "unlock" in str(call) for call in calls)

    def test_unlock_secrets_from_env_var(self, tmp_path: Path) -> None:
        """Test unlock-secrets reads key from GIT_CRYPT_KEY env var."""
        import base64

        runner = CliRunner()

        fake_key = base64.b64encode(b"fake-key").decode()

        with runner.isolated_filesystem(temp_dir=tmp_path):
            with patch("deployer.cli.subprocess.run") as mock_run:
                mock_run.return_value = MagicMock(stdout="", stderr="", returncode=0)

                result = runner.invoke(
                    cli,
                    ["unlock-secrets"],
                    env={"GIT_CRYPT_KEY": fake_key},
                )

                assert result.exit_code == 0

    def test_unlock_secrets_invalid_base64(self) -> None:
        """Test unlock-secrets fails with invalid base64 key."""
        runner = CliRunner()

        result = runner.invoke(cli, ["unlock-secrets", "--key", "not-valid-base64!!!"])

        # Should fail due to base64 decode error
        assert result.exit_code != 0

    def test_unlock_secrets_git_crypt_failure(self, tmp_path: Path) -> None:
        """Test unlock-secrets handles git-crypt failure."""
        import base64
        import subprocess

        runner = CliRunner()

        fake_key = base64.b64encode(b"wrong-key").decode()

        with runner.isolated_filesystem(temp_dir=tmp_path):
            with patch("deployer.cli.subprocess.run") as mock_run:
                error = subprocess.CalledProcessError(1, "git-crypt")
                error.stderr = "Error: key is invalid"
                mock_run.side_effect = error

                result = runner.invoke(cli, ["unlock-secrets", "--key", fake_key])

                # Should fail (log_error raises SystemExit)
                assert result.exit_code != 0

    def test_unlock_secrets_requires_key(self) -> None:
        """Test unlock-secrets requires key argument or env var."""
        runner = CliRunner()

        result = runner.invoke(cli, ["unlock-secrets"])

        assert result.exit_code != 0
        assert "Missing option" in result.output or "required" in result.output.lower()

    def test_unlock_secrets_cleans_up_temp_file(self, tmp_path: Path) -> None:
        """Test unlock-secrets removes temporary key file after use."""
        import base64

        runner = CliRunner()

        fake_key = base64.b64encode(b"fake-key").decode()

        with runner.isolated_filesystem(temp_dir=tmp_path):
            # Track what temp files exist before/after
            temp_dir = Path("/tmp")

            with patch("deployer.cli.subprocess.run") as mock_run:
                mock_run.return_value = MagicMock(stdout="", stderr="", returncode=0)

                result = runner.invoke(cli, ["unlock-secrets", "--key", fake_key])

                # Command should succeed
                assert result.exit_code == 0

                # The key file should have been cleaned up - verify by checking
                # that no file in /tmp contains our fake key content
                for f in temp_dir.iterdir():
                    if f.is_file():
                        try:
                            content = f.read_bytes()
                            assert b"fake-key" not in content, f"Key not cleaned up from {f}"
                        except (PermissionError, OSError):
                            pass  # Skip files we can't read
