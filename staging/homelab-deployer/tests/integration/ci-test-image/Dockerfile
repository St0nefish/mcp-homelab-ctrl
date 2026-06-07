# CI Test Runner Image — runs Rust integration tests
#
# Minimal Ubuntu image with:
# - openssh-client for SSH connections
# - docker-cli for exec'ing into the deployer container
# - curl for healthcheck testing
#
# Uses Ubuntu 24.04 (glibc 2.39) to match the CI build host
# (catthehacker/ubuntu:act-latest) so the test binary runs without
# glibc version mismatches.
#
# The test binary is built by the integration-tests CI job (cargo test
# --test integration --no-run) and placed in the workspace volume at
# /workspace/integration before docker-compose starts.
#
# Run with: /workspace/integration --ignored --test-threads=1

# Fetch the Docker CLI from the official multi-arch image so TARGETARCH is
# respected automatically; no x86_64 hard-coding (#157 R6#8).
FROM docker:27.5.1-cli AS docker-cli

FROM ubuntu:24.04

RUN apt-get update && apt-get install -y --no-install-recommends \
    openssh-client \
    curl \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Copy the statically-linked docker binary from the multi-arch stage above.
COPY --from=docker-cli /usr/local/bin/docker /usr/local/bin/docker

WORKDIR /workspace

# The test binary is copied into the workspace volume at runtime
# Run with: /workspace/integration --ignored --test-threads=1
