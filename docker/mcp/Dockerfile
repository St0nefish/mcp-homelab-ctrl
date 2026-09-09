# hlctl-mcp container image.
#
# Runtime environment variables:
#   HOMELAB_MCP_TOKEN           Bearer token required on every request (unset → loopback-only, no auth)
#   MCP_BIND                    Override bind address (default: 0.0.0.0:8080 if token set, else 127.0.0.1:8080)
#   HL_DATA_REPO                Filesystem PATH to an existing homelab-admin working tree
#                               (default: $HOME/homelab-admin).  NOT a URL: nothing in
#                               hlctl clones it.  The clone must be created and mounted
#                               by the operator before first start; the Gitea webhook
#                               only runs `git pull --ff-only` on an existing checkout.
#   HL_SSH_USER                 SSH user for node operations (default: deployer)
#   SSH_IDENTITY_FILE           Path to the SSH private key (e.g. /run/secrets/id_ed25519)
#   SSH_PORT                    SSH port for node connections (default: 22)
#   HOMELAB_MCP_OTP_SECRET      TOTP base32 secret for the write-gate (unset → write tools locked)
#   HOMELAB_MCP_WRITE_IDLE_TTL_SECS     Write window idle timeout in seconds (default: 300)
#   HOMELAB_MCP_WRITE_ABSOLUTE_CAP_SECS Write window absolute cap in seconds (default: 1800)
#   HL_DATA_WEBHOOK_SECRET      HMAC-SHA256 secret for Gitea push webhook (unset → webhook returns 503)
#   HL_DATA_WEBHOOK_BRANCH      Branch that triggers git pull (default: master)
#
# Secret delivery: each of HOMELAB_MCP_TOKEN, HOMELAB_MCP_OTP_SECRET and
# HL_DATA_WEBHOOK_SECRET also accepts a `_FILE` variant naming a file to read
# the value from. Docker Compose `secrets:` mount files under /run/secrets/
# rather than setting env vars, so the _FILE form is what a compose deployment
# should use. Values are trimmed (a secret file ends with a newline). Setting
# both forms of one secret is an error and the container refuses to start.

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
# file or directory" without it.  It arrives transitively: hlctl-core depends on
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
# hlctl-mcp depends on hlctl-core and hlctl-compose; all other members are
# stubbed too so the workspace resolver doesn't fail.
COPY Cargo.toml Cargo.lock ./
# Defines the `gitea` registry referenced by the intra-workspace deps'
# `registry = "gitea"`. Needed only to PARSE the manifests — path deps build
# from the local path, so no registry network access or token is required here.
COPY .cargo/config.toml .cargo/config.toml
COPY crates/hlctl-core/Cargo.toml    crates/hlctl-core/Cargo.toml
COPY crates/hlctl-compose/Cargo.toml crates/hlctl-compose/Cargo.toml
COPY crates/hlctl-deploy/Cargo.toml  crates/hlctl-deploy/Cargo.toml
COPY crates/hlctl-cli/Cargo.toml     crates/hlctl-cli/Cargo.toml
COPY crates/hlctl-mcp/Cargo.toml     crates/hlctl-mcp/Cargo.toml
COPY crates/hlctl-tui/Cargo.toml     crates/hlctl-tui/Cargo.toml
# Dev-only harness crate: a workspace member, so its manifest must be present
# for the workspace to resolve, even though it is never built for the release
# binary (it is a dev-dependency only).
COPY crates/hlctl-test-harness/Cargo.toml crates/hlctl-test-harness/Cargo.toml

# Stub sources: lib crates need lib.rs; binary crates need main.rs; the deploy
# crate has both a lib and a [[bin]], so both stubs are required.
# hlctl-mcp is a pure binary crate (only main.rs, no lib.rs, no build.rs).
RUN mkdir -p \
        crates/hlctl-core/src \
        crates/hlctl-compose/src \
        crates/hlctl-deploy/src/bin \
        crates/hlctl-cli/src \
        crates/hlctl-mcp/src \
        crates/hlctl-tui/src \
        crates/hlctl-test-harness/src && \
    echo 'pub fn _stub() {}' > crates/hlctl-core/src/lib.rs && \
    echo 'pub fn _stub() {}' > crates/hlctl-compose/src/lib.rs && \
    echo 'pub fn _stub() {}' > crates/hlctl-deploy/src/lib.rs && \
    echo 'fn main() {}' > crates/hlctl-deploy/src/bin/hlctl_deploy.rs && \
    echo 'fn main() {}' > crates/hlctl-cli/src/main.rs && \
    echo 'fn main() {}' > crates/hlctl-mcp/src/main.rs && \
    echo 'pub fn _stub() {}' > crates/hlctl-tui/src/lib.rs && \
    echo 'pub fn _stub() {}' > crates/hlctl-test-harness/src/lib.rs

# Also stub build.rs for hlctl-deploy so the dep build doesn't fail trying to
# run the real build script (which calls `git rev-parse`).
RUN echo 'fn main() {}' > crates/hlctl-deploy/build.rs

RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,id=hlctl-mcp-target,target=/build/target \
    cargo build --release -p hlctl-mcp && \
    rm -rf crates/*/src crates/hlctl-deploy/build.rs

# --- Real build ---
# Inject the git SHA so it can be embedded or surfaced in version/status output.
# This ARG must be declared before the COPY/touch steps that trigger a rebuild
# when source changes.
ARG HLCTL_MCP_GIT_SHA=unknown
ENV HLCTL_MCP_GIT_SHA=${HLCTL_MCP_GIT_SHA}

COPY crates/ crates/
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,id=hlctl-mcp-target,target=/build/target \
    touch crates/hlctl-core/src/lib.rs \
          crates/hlctl-compose/src/lib.rs \
          crates/hlctl-deploy/src/lib.rs \
          crates/hlctl-deploy/src/bin/hlctl_deploy.rs \
          crates/hlctl-deploy/build.rs \
          crates/hlctl-mcp/src/main.rs && \
    cargo build --release -p hlctl-mcp && \
    cp target/release/hlctl-mcp /usr/local/bin/hlctl-mcp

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

# Runtime package set — intentionally leaner than hlctl-deploy:
#   openssh-client  — hlctl-mcp SSHes to nodes to run docker compose ops
#   git             — local homelab-admin clone + webhook-triggered `git pull`
#   git-crypt       — homelab-admin may be git-crypt'd (data repo)
#   ca-certificates — TLS verification for Gitea API calls and webhook HTTPS
#   curl            — healthcheck probes and debug
#
# Omitted vs. hlctl-deploy:
#   rsync           — deploy-push only; mcp has no file-transfer path
#   docker-cli      — all compose ops are executed on remote nodes over SSH via
#                     SshRunner; no local docker socket is ever accessed.
#                     Verified in crates/hlctl-mcp/src/main.rs and
#                     crates/hlctl-compose/src/ — no std::process::Command
#                     shells out to docker locally.
RUN apk add --no-cache \
    openssh-client \
    git \
    git-crypt \
    ca-certificates \
    curl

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

COPY --from=builder /usr/local/bin/hlctl-mcp /usr/local/bin/hlctl-mcp

WORKDIR /workspace

# Re-expose the build-time SHA as a runtime env var so the binary can surface
# it in version/status output without re-reading the binary.
ARG HLCTL_MCP_GIT_SHA=unknown
ENV HLCTL_MCP_GIT_SHA=${HLCTL_MCP_GIT_SHA}

EXPOSE 8080

ENTRYPOINT ["hlctl-mcp"]
