# Linux build/test environment for working on this workspace from a Mac.
#
# `hlctrl-priv` (the node-side helper, which `hlctrl-core` and everything above
# it depend on) uses Linux-only filesystem APIs and does not compile on macOS.
# This image gives a Linux toolchain to run fmt, clippy and the unit tests in;
# `docker/dev/run.sh` builds and drives it. It holds no source: the workspace is
# bind-mounted at run time, and the cargo registry and target dir live in named
# volumes.
#
# The VM-backed integration suites (`#[ignore]`d) need QEMU and are not run here.
#
# Build (run.sh does this):
#   docker build --build-arg RUST_VERSION="$(.github/scripts/rust-version.sh)" \
#     -f docker/dev/Dockerfile docker/dev
ARG RUST_VERSION
FROM rust:${RUST_VERSION}-bookworm

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      build-essential pkg-config libssl-dev git openssh-client ca-certificates \
 && rm -rf /var/lib/apt/lists/*

RUN rustup component add clippy rustfmt

# The workspace is mounted from the host, whose uid differs from the image's.
RUN git config --system --add safe.directory '*'

WORKDIR /work
