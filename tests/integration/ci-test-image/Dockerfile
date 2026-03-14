# CI Test Runner Image — runs Rust integration tests
#
# Minimal Alpine image with:
# - Pre-compiled static Rust test binary
# - openssh-client for SSH connections
# - docker-cli for exec'ing into the deployer container
#
# The test binary is built externally and copied in.
# Build from repo root:
#   cargo test --test integration --no-run --release --target x86_64-unknown-linux-musl
#   docker build -t git.example.org/stonefish/homelab-deployer/ci-test:latest \
#     -f tests/integration/ci-test-image/Dockerfile .

FROM alpine:3.21

RUN apk add --no-cache \
    openssh-client \
    docker-cli \
    curl

WORKDIR /workspace

# The test binary is mounted at runtime via volume at /workspace
# Run with: /workspace/integration --ignored --test-threads=1
