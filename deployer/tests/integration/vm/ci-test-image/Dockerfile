# CI Test Runner Image
# docker-cli provides the CLI, docker.io only has the daemon
#
# Pre-built image for running VM integration tests.
# Includes all dependencies so tests start immediately without apt-get/pip install.
#
# Build from repo root:
#   docker build -t git.example.org/stonefish/homelab-deployer/ci-test:latest \
#     -f deployer/tests/integration/vm/ci-test-image/Dockerfile .
#
# Publish:
#   docker push git.example.org/stonefish/homelab-deployer/ci-test:latest

FROM python:3.10-slim

# Install system dependencies
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        openssh-client \
        docker-cli \
    && rm -rf /var/lib/apt/lists/*

# Set working directory
WORKDIR /workspace

# Copy just pyproject.toml first for dependency caching
COPY pyproject.toml .

# Install Python dependencies (dev extras for pytest etc)
RUN pip install --no-cache-dir --root-user-action=ignore --disable-pip-version-check -e .[dev] \
    && rm -rf ~/.cache/pip

# Note: The actual project code is mounted at runtime via volume
