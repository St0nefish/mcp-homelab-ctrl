"""Tests for Docker Compose validation."""

from __future__ import annotations

import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from deployer.config import NodeName, ProjectName
from deployer.exceptions import ValidationError
from deployer.validation import ComposeValidator


class TestComposeValidatorInit:
    """Tests for ComposeValidator initialization."""

    def test_init_sets_compose_path(self) -> None:
        """Test that compose file path is set correctly."""
        validator = ComposeValidator(
            node=NodeName("charlie"),
            project=ProjectName("media"),
        )

        assert validator._node == "charlie"
        assert validator._project == "media"
        assert validator._compose_file == Path("nodes/charlie/media/docker-compose.yml")


class TestValidate:
    """Tests for validate method."""

    def test_validate_success(self, tmp_path: Path) -> None:
        """Test successful validation of compose file."""
        # Create a temporary compose file
        compose_dir = tmp_path / "nodes" / "testnode" / "testproject"
        compose_dir.mkdir(parents=True)
        compose_file = compose_dir / "docker-compose.yml"
        compose_file.write_text("version: '3'\nservices:\n  web:\n    image: nginx\n")

        validator = ComposeValidator(
            node=NodeName("testnode"),
            project=ProjectName("testproject"),
        )

        # Patch the compose file path to use our temp file
        validator._compose_file = compose_file

        mock_result = MagicMock()
        mock_result.returncode = 0
        mock_result.stderr = ""
        mock_result.stdout = "services:\n  web:\n    image: nginx\n"

        with patch("deployer.validation.subprocess.run", return_value=mock_result) as mock_run:
            # Should not raise
            validator.validate()

            mock_run.assert_called_once()
            call_args = mock_run.call_args[0][0]
            assert call_args[0] == "docker"
            assert call_args[1] == "compose"
            assert "-f" in call_args

    def test_validate_file_not_found(self) -> None:
        """Test validation fails when compose file doesn't exist."""
        validator = ComposeValidator(
            node=NodeName("nonexistent"),
            project=ProjectName("project"),
        )

        with pytest.raises(ValidationError):
            validator.validate()

    def test_validate_filters_variable_warnings(self, tmp_path: Path) -> None:
        """Test that 'variable is not set' warnings are filtered out."""
        compose_dir = tmp_path / "nodes" / "testnode" / "testproject"
        compose_dir.mkdir(parents=True)
        compose_file = compose_dir / "docker-compose.yml"
        compose_file.write_text("version: '3'\nservices:\n  web:\n    image: nginx\n")

        validator = ComposeValidator(
            node=NodeName("testnode"),
            project=ProjectName("testproject"),
        )
        validator._compose_file = compose_file

        # Simulate stderr with variable warnings but no real errors
        mock_result = MagicMock()
        mock_result.returncode = 0
        mock_result.stderr = (
            "WARN[0000] The \"DB_PASSWORD\" variable is not set. Defaulting to a blank string.\n"
            "WARN[0000] The \"API_KEY\" variable is not set. Defaulting to a blank string.\n"
        )
        mock_result.stdout = "services:\n  web:\n    image: nginx\n"

        with patch("deployer.validation.subprocess.run", return_value=mock_result):
            # Should not raise - variable warnings are filtered
            validator.validate()

    def test_validate_catches_syntax_errors(self, tmp_path: Path) -> None:
        """Test that syntax errors cause validation to fail."""
        compose_dir = tmp_path / "nodes" / "testnode" / "testproject"
        compose_dir.mkdir(parents=True)
        compose_file = compose_dir / "docker-compose.yml"
        compose_file.write_text("invalid yaml content: [\n")

        validator = ComposeValidator(
            node=NodeName("testnode"),
            project=ProjectName("testproject"),
        )
        validator._compose_file = compose_file

        mock_result = MagicMock()
        mock_result.returncode = 1
        mock_result.stderr = "Error: yaml: line 1: did not find expected ',' or ']'"
        mock_result.stdout = ""

        with patch("deployer.validation.subprocess.run", return_value=mock_result):
            with pytest.raises(ValidationError):
                validator.validate()

    def test_validate_catches_structural_errors(self, tmp_path: Path) -> None:
        """Test that structural errors cause validation to fail."""
        compose_dir = tmp_path / "nodes" / "testnode" / "testproject"
        compose_dir.mkdir(parents=True)
        compose_file = compose_dir / "docker-compose.yml"
        compose_file.write_text("version: '3'\nservices:\n  web:\n    image: nginx\n")

        validator = ComposeValidator(
            node=NodeName("testnode"),
            project=ProjectName("testproject"),
        )
        validator._compose_file = compose_file

        # Return code 0 but with critical error in stderr
        mock_result = MagicMock()
        mock_result.returncode = 0
        mock_result.stderr = "Error: service 'web' has invalid key 'notakey'"
        mock_result.stdout = ""

        with patch("deployer.validation.subprocess.run", return_value=mock_result):
            with pytest.raises(ValidationError):
                validator.validate()

    def test_validate_catches_invalid_keyword(self, tmp_path: Path) -> None:
        """Test that 'invalid' keyword in stderr triggers failure."""
        compose_dir = tmp_path / "nodes" / "testnode" / "testproject"
        compose_dir.mkdir(parents=True)
        compose_file = compose_dir / "docker-compose.yml"
        compose_file.write_text("version: '3'\nservices:\n  web:\n    image: nginx\n")

        validator = ComposeValidator(
            node=NodeName("testnode"),
            project=ProjectName("testproject"),
        )
        validator._compose_file = compose_file

        mock_result = MagicMock()
        mock_result.returncode = 0
        mock_result.stderr = "invalid configuration: port binding is not supported"
        mock_result.stdout = ""

        with patch("deployer.validation.subprocess.run", return_value=mock_result):
            with pytest.raises(ValidationError):
                validator.validate()

    def test_validate_catches_unknown_keyword(self, tmp_path: Path) -> None:
        """Test that 'unknown' keyword in stderr triggers failure."""
        compose_dir = tmp_path / "nodes" / "testnode" / "testproject"
        compose_dir.mkdir(parents=True)
        compose_file = compose_dir / "docker-compose.yml"
        compose_file.write_text("version: '3'\nservices:\n  web:\n    image: nginx\n")

        validator = ComposeValidator(
            node=NodeName("testnode"),
            project=ProjectName("testproject"),
        )
        validator._compose_file = compose_file

        mock_result = MagicMock()
        mock_result.returncode = 0
        mock_result.stderr = "unknown field 'foobar' in service configuration"
        mock_result.stdout = ""

        with patch("deployer.validation.subprocess.run", return_value=mock_result):
            with pytest.raises(ValidationError):
                validator.validate()

    def test_validate_catches_deprecated_keyword(self, tmp_path: Path) -> None:
        """Test that 'deprecated' keyword in stderr triggers failure."""
        compose_dir = tmp_path / "nodes" / "testnode" / "testproject"
        compose_dir.mkdir(parents=True)
        compose_file = compose_dir / "docker-compose.yml"
        compose_file.write_text("version: '3'\nservices:\n  web:\n    image: nginx\n")

        validator = ComposeValidator(
            node=NodeName("testnode"),
            project=ProjectName("testproject"),
        )
        validator._compose_file = compose_file

        mock_result = MagicMock()
        mock_result.returncode = 0
        mock_result.stderr = "deprecated: links is deprecated, use networks instead"
        mock_result.stdout = ""

        with patch("deployer.validation.subprocess.run", return_value=mock_result):
            with pytest.raises(ValidationError):
                validator.validate()

    def test_validate_docker_not_found(self, tmp_path: Path) -> None:
        """Test validation fails when docker command is not found."""
        compose_dir = tmp_path / "nodes" / "testnode" / "testproject"
        compose_dir.mkdir(parents=True)
        compose_file = compose_dir / "docker-compose.yml"
        compose_file.write_text("version: '3'\nservices:\n  web:\n    image: nginx\n")

        validator = ComposeValidator(
            node=NodeName("testnode"),
            project=ProjectName("testproject"),
        )
        validator._compose_file = compose_file

        with patch("deployer.validation.subprocess.run", side_effect=FileNotFoundError()):
            with pytest.raises(ValidationError):
                validator.validate()

    def test_validate_general_exception(self, tmp_path: Path) -> None:
        """Test validation handles general exceptions."""
        compose_dir = tmp_path / "nodes" / "testnode" / "testproject"
        compose_dir.mkdir(parents=True)
        compose_file = compose_dir / "docker-compose.yml"
        compose_file.write_text("version: '3'\nservices:\n  web:\n    image: nginx\n")

        validator = ComposeValidator(
            node=NodeName("testnode"),
            project=ProjectName("testproject"),
        )
        validator._compose_file = compose_file

        with patch("deployer.validation.subprocess.run", side_effect=RuntimeError("Unexpected error")):
            with pytest.raises(ValidationError):
                validator.validate()

    def test_validate_nonzero_return_code(self, tmp_path: Path) -> None:
        """Test validation fails on non-zero return code."""
        compose_dir = tmp_path / "nodes" / "testnode" / "testproject"
        compose_dir.mkdir(parents=True)
        compose_file = compose_dir / "docker-compose.yml"
        compose_file.write_text("version: '3'\nservices:\n  web:\n    image: nginx\n")

        validator = ComposeValidator(
            node=NodeName("testnode"),
            project=ProjectName("testproject"),
        )
        validator._compose_file = compose_file

        mock_result = MagicMock()
        mock_result.returncode = 1
        mock_result.stderr = "Something went wrong"
        mock_result.stdout = ""

        with patch("deployer.validation.subprocess.run", return_value=mock_result):
            with pytest.raises(ValidationError):
                validator.validate()
