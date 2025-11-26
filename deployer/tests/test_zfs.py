"""Tests for ZFS dataset management."""

from __future__ import annotations

from unittest.mock import MagicMock, patch, call

import pytest

from deployer.config import DatasetConfig
from deployer.zfs import ZFSManager, REMOTE_UTILS_PATH


class TestZFSManagerInit:
    """Tests for ZFSManager initialization."""

    def test_init_stores_ssh_client(self) -> None:
        """Test that SSH client is stored."""
        mock_ssh = MagicMock()
        manager = ZFSManager(ssh=mock_ssh)

        assert manager._ssh is mock_ssh


class TestPrepareDatasets:
    """Tests for prepare_datasets method."""

    def test_prepare_datasets_empty_list(self) -> None:
        """Test that empty dataset list is a no-op."""
        mock_ssh = MagicMock()
        manager = ZFSManager(ssh=mock_ssh)

        # Should not call SSH at all
        manager.prepare_datasets([])

        mock_ssh.run_remote.assert_not_called()

    def test_prepare_datasets_single(self) -> None:
        """Test preparing a single dataset."""
        mock_ssh = MagicMock()
        mock_ssh.run_remote.return_value = ""
        manager = ZFSManager(ssh=mock_ssh)

        dataset = DatasetConfig(
            name="fast/media",
            mountpoint="/fast/media",
            owner="stonefish",
            group="stonefish",
            properties={"compression": "lz4"},
        )

        manager.prepare_datasets([dataset])

        # Should have called run_remote once
        mock_ssh.run_remote.assert_called_once()

        # Verify command structure
        call_args = mock_ssh.run_remote.call_args[0][0]
        assert call_args[0] == "python3"
        assert f"{REMOTE_UTILS_PATH}/zfs_manager.py" in call_args[1]
        assert "create" in call_args
        assert "fast/media" in call_args
        assert "--mountpoint" in call_args
        assert "/fast/media" in call_args
        assert "--owner" in call_args
        assert "stonefish" in call_args
        assert "--group" in call_args
        assert "--properties" in call_args

    def test_prepare_datasets_multiple(self) -> None:
        """Test preparing multiple datasets."""
        mock_ssh = MagicMock()
        mock_ssh.run_remote.return_value = ""
        manager = ZFSManager(ssh=mock_ssh)

        datasets = [
            DatasetConfig(
                name="fast/media",
                mountpoint="/fast/media",
            ),
            DatasetConfig(
                name="fast/config",
                mountpoint="/fast/config",
            ),
            DatasetConfig(
                name="fast/data",
                mountpoint="/fast/data",
            ),
        ]

        manager.prepare_datasets(datasets)

        # Should have called run_remote three times
        assert mock_ssh.run_remote.call_count == 3

    def test_prepare_datasets_with_properties(self) -> None:
        """Test that properties are passed as JSON."""
        mock_ssh = MagicMock()
        mock_ssh.run_remote.return_value = ""
        manager = ZFSManager(ssh=mock_ssh)

        dataset = DatasetConfig(
            name="tank/data",
            mountpoint="/tank/data",
            properties={
                "compression": "zstd",
                "quota": "1T",
                "recordsize": "128k",
            },
        )

        manager.prepare_datasets([dataset])

        # Get the properties argument
        call_args = mock_ssh.run_remote.call_args[0][0]
        props_index = call_args.index("--properties") + 1
        props_json = call_args[props_index]

        # Should contain JSON with properties
        import json
        props = json.loads(props_json)
        assert props["compression"] == "zstd"
        assert props["quota"] == "1T"
        assert props["recordsize"] == "128k"

    def test_prepare_datasets_default_owner_group(self) -> None:
        """Test that default owner/group (root:root) is used."""
        mock_ssh = MagicMock()
        mock_ssh.run_remote.return_value = ""
        manager = ZFSManager(ssh=mock_ssh)

        dataset = DatasetConfig(
            name="tank/default",
            mountpoint="/tank/default",
        )

        manager.prepare_datasets([dataset])

        call_args = mock_ssh.run_remote.call_args[0][0]
        owner_index = call_args.index("--owner") + 1
        group_index = call_args.index("--group") + 1

        assert call_args[owner_index] == "root"
        assert call_args[group_index] == "root"

    def test_prepare_datasets_empty_properties(self) -> None:
        """Test that empty properties are passed as empty JSON object."""
        mock_ssh = MagicMock()
        mock_ssh.run_remote.return_value = ""
        manager = ZFSManager(ssh=mock_ssh)

        dataset = DatasetConfig(
            name="tank/simple",
            mountpoint="/tank/simple",
        )

        manager.prepare_datasets([dataset])

        call_args = mock_ssh.run_remote.call_args[0][0]
        props_index = call_args.index("--properties") + 1
        props_json = call_args[props_index]

        import json
        props = json.loads(props_json)
        assert props == {}

    def test_prepare_datasets_failure_propagates(self) -> None:
        """Test that SSH failure propagates (raises SystemExit)."""
        mock_ssh = MagicMock()
        mock_ssh.run_remote.side_effect = SystemExit(1)
        manager = ZFSManager(ssh=mock_ssh)

        dataset = DatasetConfig(
            name="tank/fail",
            mountpoint="/tank/fail",
        )

        with pytest.raises(SystemExit):
            manager.prepare_datasets([dataset])

    def test_prepare_datasets_output_not_hidden(self) -> None:
        """Test that remote utility output is shown (hide_output=False)."""
        mock_ssh = MagicMock()
        mock_ssh.run_remote.return_value = ""
        manager = ZFSManager(ssh=mock_ssh)

        dataset = DatasetConfig(
            name="tank/visible",
            mountpoint="/tank/visible",
        )

        manager.prepare_datasets([dataset])

        # Verify hide_output=False was passed
        call_kwargs = mock_ssh.run_remote.call_args[1]
        assert call_kwargs.get("hide_output") is False


class TestRemoteUtilsPath:
    """Tests for REMOTE_UTILS_PATH constant."""

    def test_remote_utils_path_value(self) -> None:
        """Test that REMOTE_UTILS_PATH has expected value."""
        assert REMOTE_UTILS_PATH == "/opt/homelab/bin"
