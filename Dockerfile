FROM python:3.10-slim

WORKDIR /workspace

# Install system dependencies
RUN apt-get update && apt-get install -y \
    openssh-client \
    rsync \
    git \
    git-crypt \
    curl \
    ca-certificates \
    nodejs \
    npm \
    && rm -rf /var/lib/apt/lists/*

# Install Docker CLI and Compose plugin from official Docker repo
RUN install -m 0755 -d /etc/apt/keyrings \
    && curl -fsSL https://download.docker.com/linux/debian/gpg -o /etc/apt/keyrings/docker.asc \
    && chmod a+r /etc/apt/keyrings/docker.asc \
    && echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/debian $(. /etc/os-release && echo "$VERSION_CODENAME") stable" > /etc/apt/sources.list.d/docker.list \
    && apt-get update \
    && apt-get install -y docker-ce-cli docker-compose-plugin \
    && rm -rf /var/lib/apt/lists/*

# Create .ssh directory for root user
RUN mkdir -p /root/.ssh && chmod 700 /root/.ssh

# Copy Python package files
COPY pyproject.toml .
COPY deployer/ deployer/

# Copy remote utilities to a fixed location (not in /workspace which gets mounted)
COPY remote/ /opt/deployer/remote/

# Install Python package (not editable, so it survives /workspace mounts)
RUN pip install --no-cache-dir .

# Set working directory
WORKDIR /workspace

# Default command
CMD ["homelab-deploy", "--help"]
