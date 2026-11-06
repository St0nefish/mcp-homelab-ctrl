# CI Test Runner Image — runs the Rust integration test binaries (the core, mcp,
# compose and cli suites)
#
# Minimal Ubuntu image with:
# - openssh-client for SSH connections to the test VM
# - curl for HTTP healthcheck assertions (hlctrl-mcp suite)
# - ca-certificates for TLS (curl)
# - git, plus rsync, git-crypt, hostname and the docker CLI + compose plugin
#   (client-side `docker compose config`; no daemon or socket)
#
# Uses Ubuntu 24.04 (glibc 2.39) to match the CI build host
# (catthehacker/ubuntu:act-latest) so the pre-built test binaries run without
# glibc version mismatches.
#
# Volume contract (populated by vm-test.sh compose_up before docker compose run):
#   /workspace/integration-{core,mcp,compose,cli} — stripped integration test binaries
#   /workspace/target/debug/hlctrl-mcp   — hlctrl-mcp binary (HLCTRL_MCP_BIN)
#   /workspace/target/debug/hlctrl      — hlctrl binary (HLCTRL_BIN)
#   /workspace/.vm_ssh_keys/id_ed25519  — SSH private key for the test VM
#
# Run with (vm-test.sh --compose-test runs all four):
#   /workspace/integration-core --ignored --test-threads=1 --nocapture

# Pull the docker CLI + compose plugin from the official multi-arch image so
# TARGETARCH is respected automatically (no x86_64 hard-coding).
FROM docker:27.5.1-cli AS docker-cli

FROM ubuntu:24.04

# The ci-test container runs the hlctrl-mcp / hlctrl binaries DIRECTLY, so it needs
# every external tool they spawn.
RUN apt-get update && apt-get install -y --no-install-recommends \
    openssh-client \
    rsync \
    git \
    git-crypt \
    hostname \
    curl \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# docker CLI + the v2 `docker compose` subcommand (cli-plugin). Only the compose
# plugin is needed for `docker compose config`; buildx is intentionally omitted
# to keep the image lean. Validation is client-side — no daemon/socket required.
COPY --from=docker-cli /usr/local/bin/docker /usr/local/bin/docker
COPY --from=docker-cli /usr/local/libexec/docker/cli-plugins/docker-compose /usr/local/libexec/docker/cli-plugins/docker-compose

WORKDIR /workspace

# Test binaries and fixtures are provided via the ci-workspace volume at runtime.
