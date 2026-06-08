# CI Test Runner Image — runs Rust integration tests for hlctl-deploy and hlctl-mcp
#
# Minimal Ubuntu image with:
# - openssh-client for SSH connections to the test VM
# - curl for HTTP healthcheck assertions (hlctl-mcp suite)
# - ca-certificates for TLS (curl)
# - docker CLI + compose plugin for hlctl-deploy's LOCAL pre-deploy validation
#
# Why docker is needed locally (it wasn't obvious): the hlctl tests invoke the
# hlctl-deploy binary DIRECTLY as a subprocess (unlike the homelab-deployer
# harness, which `docker exec`'d into a separate deployer container that already
# had docker). hlctl-deploy's deploy path runs `docker compose -f <file> config`
# LOCALLY to validate the compose file before pushing
# (crates/hlctl-deploy/src/validation.rs). That validation is client-side only —
# it parses/renders the compose file and needs NO docker daemon or socket. The
# real `docker compose up` still runs on the VM guest over SSH (SSH-first), but
# without `docker compose` on PATH here the validation aborts every deploy with
# "docker command not found", failing the deploy integration suite.
#
# Uses Ubuntu 24.04 (glibc 2.39) to match the CI build host
# (catthehacker/ubuntu:act-latest) so the pre-built test binaries run without
# glibc version mismatches.
#
# Volume contract (populated by vm-test.sh compose_up before docker compose run):
#   /workspace/integration-deploy   — hlctl-deploy integration test binary (stripped)
#   /workspace/integration-mcp      — hlctl-mcp integration test binary (stripped)
#   /workspace/target/debug/hlctl-deploy — hlctl-deploy binary (HLCTL_DEPLOY_BIN)
#   /workspace/target/debug/hlctl-mcp   — hlctl-mcp binary (HLCTL_MCP_BIN)
#   /workspace/.vm_ssh_keys/id_ed25519  — SSH private key for the test VM
#   /workspace/crates/hlctl-deploy/tests/integration/fixtures/
#                                    — fixture trees (HLCTL_FIXTURES_DIR)
#
# Run with:
#   /workspace/integration-deploy --ignored --test-threads=1 --nocapture
#   /workspace/integration-mcp    --ignored --test-threads=1 --nocapture

# Pull the docker CLI + compose plugin from the official multi-arch image so
# TARGETARCH is respected automatically (no x86_64 hard-coding).
FROM docker:27.5.1-cli AS docker-cli

FROM ubuntu:24.04

# The ci-test container runs the hlctl-deploy / hlctl-mcp binaries DIRECTLY, so
# it needs every external tool those binaries spawn. hlctl-deploy execs:
# docker (added below), git, git-crypt, rsync, ssh/ssh-keygen/ssh-keyscan
# (openssh-client), and hostname. This mirrors the docker/deploy runtime image's
# package set (openssh-client + rsync + git-crypt + docker-cli + compose).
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
