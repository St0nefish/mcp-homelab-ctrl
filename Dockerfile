FROM python:3.10-slim

WORKDIR /workspace

# Install system dependencies
RUN apt-get update && apt-get install -y \
    openssh-client \
    rsync \
    git \
    && rm -rf /var/lib/apt/lists/*

# Copy Python package files
COPY pyproject.toml .
COPY deployer/ deployer/
COPY remote/ remote/

# Install Python package
RUN pip install --no-cache-dir -e .

# Set working directory
WORKDIR /workspace

# Default command
CMD ["homelab-deploy", "--help"]
