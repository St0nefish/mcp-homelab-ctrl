# CI Test Runner Image — runs Rust integration tests
#
# Minimal Debian image with:
# - openssh-client for SSH connections
# - docker-cli for exec'ing into the deployer container
# - curl for healthcheck testing
#
# Uses Debian (glibc) so the test binary built by cargo in the CI build job
# can run without cross-compilation to musl.
#
# The test binary is placed in the workspace volume at /workspace/integration
# by the CI pipeline (uploaded as artifact from the build job, then copied
# into the workspace before docker-compose starts).
#
# Run with: /workspace/integration --ignored --test-threads=1

FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    openssh-client \
    curl \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Install Docker CLI only (static binary, avoids pulling full docker.io package)
RUN curl -fsSL https://download.docker.com/linux/static/stable/x86_64/docker-27.5.1.tgz | \
    tar -xz --strip-components=1 -C /usr/local/bin docker/docker

WORKDIR /workspace

# The test binary is copied into the workspace volume at runtime
# Run with: /workspace/integration --ignored --test-threads=1
