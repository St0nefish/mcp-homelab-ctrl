# CI Test Runner Image — runs Rust integration tests for hlctl-deploy and hlctl-mcp
#
# Minimal Ubuntu image with:
# - openssh-client for SSH connections to the test VM
# - curl for HTTP healthcheck assertions (hlctl-mcp suite)
# - ca-certificates for TLS (curl)
#
# NOTE: No docker-cli is included.  Unlike the homelab-deployer harness (which
# exec'd into a deployer container), the hlctl tests invoke hlctl-deploy and
# hlctl-mcp DIRECTLY as subprocesses.  All `docker` commands in the test code
# are run via SSH to the VM guest — there is no local docker socket needed.
# Confirmed by: all occurrences of "docker" in crates/hlctl-deploy/tests/ and
# crates/hlctl-mcp/tests/ are inside ssh::ssh(vm, "docker ...") calls, never
# std::process::Command::new("docker").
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

FROM ubuntu:24.04

RUN apt-get update && apt-get install -y --no-install-recommends \
    openssh-client \
    curl \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /workspace

# Test binaries and fixtures are provided via the ci-workspace volume at runtime.
