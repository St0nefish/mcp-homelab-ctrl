# --- Builder: compile workspace dependencies then source ---
# Rust version is pinned to match rust-toolchain.toml exactly, so the compiler
# that ships these binaries is the same one CI validates against. It previously
# read 1.88 while CI tested on 1.98 — ten minor versions apart, meaning nothing
# verified what actually shipped. Update this together with rust-toolchain.toml
# and the dtolnay/rust-toolchain refs in .gitea/workflows/.
#
# The alpine series is pinned to 3.21 to match the runtime stage below. The
# builder must not use a newer Alpine than the runtime: the binary links musl
# dynamically, so building against a newer musl than the runtime provides is an
# ABI mismatch waiting to happen.
FROM rust:1.98.0-alpine3.21 AS builder

# `make` is required by tikv-jemalloc-sys, which builds jemalloc from C source
# via an autotools makefile and panics with "failed to execute command: No such
# file or directory" without it.  It arrives transitively: hlctrl-core depends on
# rumdl (changelog markdown auto-fix), and rumdl declares tikv-jemallocator as a
# non-optional, target-gated dependency for every non-msvc, non-wasm target.
#
# Nothing here USES jemalloc — rumdl registers it as a #[global_allocator] only
# in its binary's main.rs, not in the library we link — but cargo builds
# dependencies per package, so the C build runs regardless. The cost is build
# time in this stage, not image size.
RUN apk add --no-cache \
        musl-dev \
        pkgconfig \
        openssl-dev \
        openssl-libs-static \
        perl \
        clang \
        mold \
        make

ENV RUSTFLAGS="-C link-arg=-fuse-ld=mold"

WORKDIR /build

# --- Dependency-cache layer ---
# Copy workspace manifests and per-crate Cargo.toml files so Cargo can resolve
# the full dependency graph. Stub out every workspace member's source so
# `cargo build` can compile all external crates without the real source.
# hlctrl-deploy depends on hlctrl-core and hlctrl-compose; all other members are
# stubbed too so the workspace resolver doesn't fail.
COPY Cargo.toml Cargo.lock ./
# Defines the `gitea` registry referenced by the intra-workspace deps'
# `registry = "gitea"`. Needed only to PARSE the manifests — path deps build
# from the local path, so no registry network access or token is required here.
COPY .cargo/config.toml .cargo/config.toml
COPY crates/hlctrl-core/Cargo.toml    crates/hlctrl-core/Cargo.toml
COPY crates/hlctrl-compose/Cargo.toml crates/hlctrl-compose/Cargo.toml
COPY crates/hlctrl-deploy/Cargo.toml  crates/hlctrl-deploy/Cargo.toml
COPY crates/hlctrl-cli/Cargo.toml     crates/hlctrl-cli/Cargo.toml
COPY crates/hlctrl-mcp/Cargo.toml     crates/hlctrl-mcp/Cargo.toml
COPY crates/hlctrl-tui/Cargo.toml     crates/hlctrl-tui/Cargo.toml
# Dev-only harness crate: a workspace member, so its manifest must be present
# for the workspace to resolve, even though it is never built for the release
# binary (it is a dev-dependency only).
COPY crates/hlctrl-test-harness/Cargo.toml crates/hlctrl-test-harness/Cargo.toml

# Stub sources: lib crates need lib.rs; binary crates need main.rs; the deploy
# crate has both a lib and a [[bin]], so both stubs are required.
RUN mkdir -p \
        crates/hlctrl-core/src \
        crates/hlctrl-compose/src \
        crates/hlctrl-deploy/src/bin \
        crates/hlctrl-cli/src \
        crates/hlctrl-mcp/src \
        crates/hlctrl-tui/src \
        crates/hlctrl-test-harness/src && \
    echo 'pub fn _stub() {}' > crates/hlctrl-core/src/lib.rs && \
    echo 'pub fn _stub() {}' > crates/hlctrl-compose/src/lib.rs && \
    echo 'pub fn _stub() {}' > crates/hlctrl-deploy/src/lib.rs && \
    echo 'fn main() {}' > crates/hlctrl-deploy/src/bin/hlctrl_deploy.rs && \
    echo 'fn main() {}' > crates/hlctrl-cli/src/main.rs && \
    echo 'fn main() {}' > crates/hlctrl-mcp/src/main.rs && \
    echo 'pub fn _stub() {}' > crates/hlctrl-tui/src/lib.rs && \
    echo 'pub fn _stub() {}' > crates/hlctrl-test-harness/src/lib.rs

# Also stub build.rs for hlctrl-deploy so the dep build doesn't fail trying to
# run the real build script (which calls `git rev-parse`).
RUN echo 'fn main() {}' > crates/hlctrl-deploy/build.rs

RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,id=hlctrl-deploy-target,target=/build/target \
    cargo build --release -p hlctrl-deploy && \
    rm -rf crates/*/src crates/hlctrl-deploy/build.rs

# --- Real build ---
COPY crates/ crates/

# Inject the git SHA so build.rs can embed it in the binary. build.rs embeds it at
# compile time, so it must precede the final cargo build; it sits after COPY so a
# change that leaves crates/ untouched still reuses the COPY layer.
ARG HLCTRL_DEPLOY_GIT_SHA=unknown
ENV HLCTRL_DEPLOY_GIT_SHA=${HLCTRL_DEPLOY_GIT_SHA}

RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,id=hlctrl-deploy-target,target=/build/target \
    touch crates/hlctrl-core/src/lib.rs \
          crates/hlctrl-compose/src/lib.rs \
          crates/hlctrl-deploy/src/lib.rs \
          crates/hlctrl-deploy/src/bin/hlctrl_deploy.rs \
          crates/hlctrl-deploy/build.rs && \
    cargo build --release -p hlctrl-deploy && \
    cp target/release/hlctrl-deploy /usr/local/bin/hlctrl-deploy

# --- Runtime: minimal Alpine image ---
# Floating tag: alpine:3.21 picks up patch updates on each build (intentional —
# we prioritize upstream CVE fixes over digest-pin reproducibility).
FROM alpine:3.21

# Alpine ships /var/run as a symlink -> /run. When this image is used as a
# Gitea Actions job container, `act` copies its helper to /var/run/act and the
# Docker >=25 daemon rejects extraction through the symlink
# (mkdirat var/run/act: path escapes from parent). Make it a real directory.
# See infra-tracker#33.
RUN rm -f /var/run && mkdir -p /var/run && chmod 755 /var/run

RUN apk add --no-cache \
    openssh-client \
    rsync \
    git \
    git-crypt \
    curl \
    ca-certificates \
    docker-cli \
    docker-cli-compose

# Create .ssh directory for root user (SSH key is mounted at runtime)
RUN mkdir -p /root/.ssh && chmod 700 /root/.ssh

# /root/.ssh holds known_hosts, the SSH trust store.  Without a volume it
# lives in the container's writable layer and is discarded on every image
# update, at which point the default accept-new policy silently re-TOFUs
# every node -- erasing exactly the MITM protection accept-new provides.
#
# This VOLUME makes the requirement visible, but it is NOT durability on its
# own: an anonymous volume does not survive `docker rm -v`, `compose down -v`
# or a prune.  A durable deployment MUST bind-mount a host path or a named
# volume here, or point SSH_KNOWN_HOSTS_FILE at a persistent path elsewhere.
# ControlMaster sockets live under /tmp, not here, so this path carries
# known_hosts (and the mounted key) only.  See DESIGN.md §6.6.
VOLUME ["/root/.ssh"]

COPY --from=builder /usr/local/bin/hlctrl-deploy /usr/local/bin/hlctrl-deploy

WORKDIR /workspace

# Re-expose the build-time SHA as a runtime env var so the binary can surface
# it in version/status output without re-reading the binary.
ARG HLCTRL_DEPLOY_GIT_SHA=unknown
ENV HLCTRL_DEPLOY_GIT_SHA=${HLCTRL_DEPLOY_GIT_SHA}

ENTRYPOINT ["hlctrl-deploy"]
CMD ["--help"]
