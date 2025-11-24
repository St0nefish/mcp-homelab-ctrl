"""Tests for environment file merging."""

from __future__ import annotations

import tempfile
from pathlib import Path

from deployer.env_merger import EnvMerger


class TestEnvMerger:
    """Tests for EnvMerger."""

    def test_merge_single_file(self) -> None:
        """Test merging a single environment file."""
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".env", delete=False
        ) as f:
            f.write("FOO=bar\nBAZ=qux")
            global_env = Path(f.name)

        try:
            merger = EnvMerger()
            result = merger.merge(
                global_env=global_env,
                node_env=None,
                project_env=None,
                project_path="/opt/app",
                global_secrets=None,
                node_secrets=None,
                project_secrets=None,
            )

            assert "# Global environment variables" in result
            assert "FOO=bar" in result
            assert "BAZ=qux" in result
            assert "PROJECT_BASE_PATH=/opt/app" in result
        finally:
            global_env.unlink()

    def test_merge_hierarchy(self) -> None:
        """Test that files are merged in correct order."""
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".env", delete=False
        ) as f:
            f.write("SHARED=global\nGLOBAL_ONLY=value1")
            global_env = Path(f.name)

        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".env", delete=False
        ) as f:
            f.write("SHARED=node\nNODE_ONLY=value2")
            node_env = Path(f.name)

        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".env", delete=False
        ) as f:
            f.write("SHARED=project\nPROJECT_ONLY=value3")
            project_env = Path(f.name)

        try:
            merger = EnvMerger()
            result = merger.merge(
                global_env=global_env,
                node_env=node_env,
                project_env=project_env,
                project_path="/opt/app",
                global_secrets=None,
                node_secrets=None,
                project_secrets=None,
            )

            # Check all sections are present
            assert "# Global environment variables" in result
            assert "# Node-specific environment variables" in result
            assert "# Project-specific environment variables" in result
            assert "PROJECT_BASE_PATH=/opt/app" in result

            # Check all values are present
            # Note: Later values don't override in the file content itself
            # (that's handled by Docker Compose), we just merge sections
            assert "GLOBAL_ONLY=value1" in result
            assert "NODE_ONLY=value2" in result
            assert "PROJECT_ONLY=value3" in result

        finally:
            global_env.unlink()
            node_env.unlink()
            project_env.unlink()

    def test_merge_with_secrets(self) -> None:
        """Test merging with secret files."""
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".env", delete=False
        ) as f:
            f.write("PUBLIC=value")
            public_env = Path(f.name)

        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".env", delete=False
        ) as f:
            f.write("SECRET=supersecret")
            secret_env = Path(f.name)

        try:
            merger = EnvMerger()
            result = merger.merge(
                global_env=public_env,
                node_env=None,
                project_env=None,
                project_path="/opt/app",
                global_secrets=None,
                node_secrets=None,
                project_secrets=secret_env,
            )

            assert "PUBLIC=value" in result
            assert "SECRET=supersecret" in result
            assert "# Project secrets" in result

        finally:
            public_env.unlink()
            secret_env.unlink()

    def test_merge_missing_files(self) -> None:
        """Test that missing files are handled gracefully."""
        merger = EnvMerger()
        result = merger.merge(
            global_env=None,
            node_env=None,
            project_env=None,
            project_path="/opt/app",
            global_secrets=None,
            node_secrets=None,
            project_secrets=None,
        )

        # Should only have project path
        assert "PROJECT_BASE_PATH=/opt/app" in result

    def test_section_separation(self) -> None:
        """Test that sections are separated by double newlines."""
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".env", delete=False
        ) as f1:
            f1.write("VAR1=val1")
            file1 = Path(f1.name)

        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".env", delete=False
        ) as f2:
            f2.write("VAR2=val2")
            file2 = Path(f2.name)

        try:
            merger = EnvMerger()
            result = merger.merge(
                global_env=file1,
                node_env=file2,
                project_env=None,
                project_path="/opt/app",
                global_secrets=None,
                node_secrets=None,
                project_secrets=None,
            )

            # Sections should be separated by double newlines
            assert "\n\n" in result

        finally:
            file1.unlink()
            file2.unlink()
