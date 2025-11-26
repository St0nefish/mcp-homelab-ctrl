"""Configuration models using Pydantic for validation."""

from __future__ import annotations

import json
from pathlib import Path
from typing import NewType

from pydantic import BaseModel, ConfigDict, Field, field_validator

# Domain types for type safety
NodeName = NewType("NodeName", str)
ProjectName = NewType("ProjectName", str)

# ZFS properties are always strings (quota="1T", compression="lz4")
ZFSProperties = dict[str, str]


class NodeConfig(BaseModel):
    """Node deployment configuration from nodes/{node}/deploy.json."""

    model_config = ConfigDict(strict=True, frozen=True)

    host: str = Field(..., description="Target host IP or hostname")
    user: str = Field(..., description="SSH user for deployment")
    port: int = Field(default=22, description="SSH port (default: 22)")

    @classmethod
    def from_file(cls, path: Path) -> NodeConfig:
        """Load node config from JSON file."""
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
            return cls(**data)


class DatasetConfig(BaseModel):
    """ZFS dataset configuration."""

    model_config = ConfigDict(strict=True, frozen=True)

    name: str = Field(..., description="ZFS dataset name (e.g., 'fast/media')")
    mountpoint: str = Field(..., description="Mount path (e.g., '/fast/media')")
    owner: str = Field(default="root", description="Directory owner")
    group: str = Field(default="root", description="Directory group")
    properties: ZFSProperties = Field(
        default_factory=dict,
        description="ZFS properties (compression, quota, etc.)",
    )


class ProjectConfig(BaseModel):
    """Project deployment configuration from nodes/{node}/{project}/deploy.json."""

    model_config = ConfigDict(strict=True, frozen=True)

    enabled: bool = Field(
        default=True, description="Whether project should be deployed"
    )
    pull: bool = Field(
        default=True, description="Whether to pull latest images before deploying"
    )
    path: str = Field(..., description="Deployment path on target host")
    owner: str = Field(..., description="Directory owner")
    group: str = Field(..., description="Directory group")
    priority: int = Field(
        default=1,
        description="Deployment priority (lower = earlier, 0=infrastructure, 1=apps)",
    )
    services: list[str] = Field(
        default_factory=list, description="Specific services to deploy (empty = all)"
    )
    datasets: list[DatasetConfig] = Field(
        default_factory=list, description="ZFS datasets to prepare"
    )

    @field_validator("priority")
    @classmethod
    def validate_priority(cls, v: int) -> int:
        """Ensure priority is non-negative."""
        if v < 0:
            raise ValueError("Priority must be non-negative")
        return v

    @classmethod
    def from_file(cls, path: Path) -> ProjectConfig:
        """Load project config from JSON file."""
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
            # Pydantic will validate the types at runtime
            return cls(**data)
