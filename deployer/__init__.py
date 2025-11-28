"""Homelab deployment system."""

from pathlib import Path


def _get_version() -> str:
    """Get version from VERSION file or package metadata."""
    # Try VERSION file first (development/source)
    version_file = Path(__file__).parent.parent / "VERSION"
    if version_file.exists():
        return version_file.read_text().strip()

    # Fall back to package metadata (installed package)
    try:
        from importlib.metadata import version

        return version("homelab-deployer")
    except Exception:
        return "0.0.0"


__version__ = _get_version()
