# CI Test Runner Image — runs the Rust integration test binaries (the core, mcp,
# compose and cli suites)
#
# Minimal Ubuntu image with:
# - openssh-client for SSH connections to the test VM
# - git, for the config and state clones the hlctrl and hlctrl-mcp binaries make
# - curl for HTTP healthcheck assertions (hlctrl-mcp suite)
# - ca-certificates for TLS (curl)
#
# The suites run the hlctrl-mcp and hlctrl binaries DIRECTLY, so the image carries
# every external tool those binaries spawn. Every operation on a node goes through
# the helper over SSH, so the image has no docker CLI.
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

FROM ubuntu:24.04

RUN apt-get update && apt-get install -y --no-install-recommends \
    openssh-client \
    git \
    curl \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /workspace

# Test binaries and fixtures are provided via the ci-workspace volume at runtime.
