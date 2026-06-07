# --- Builder: compile dependencies then source ---
# Floating tag: rust:1-alpine pulls the latest Rust 1.x on Alpine.
FROM rust:1-alpine AS builder

RUN apk add --no-cache \
        musl-dev \
        pkgconfig \
        openssl-dev \
        openssl-libs-static \
        perl \
        clang \
        mold

ENV RUSTFLAGS="-C link-arg=-fuse-ld=mold"

WORKDIR /build

# Cache dependencies
COPY Cargo.toml Cargo.lock ./
RUN mkdir src && echo 'fn main() {}' > src/main.rs && echo '' > src/lib.rs
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,id=homelab-deployer-target,target=/build/target \
    cargo build --release && \
    rm -rf src

# Build application
ARG HOMELAB_DEPLOY_GIT_SHA=unknown
ENV HOMELAB_DEPLOY_GIT_SHA=${HOMELAB_DEPLOY_GIT_SHA}
COPY src/ src/
COPY build.rs ./
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,id=homelab-deployer-target,target=/build/target \
    touch src/main.rs src/lib.rs build.rs && cargo build --release && \
    cp target/release/homelab-deploy /usr/local/bin/homelab-deploy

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

# Create .ssh directory for root user
RUN mkdir -p /root/.ssh && chmod 700 /root/.ssh

COPY --from=builder /usr/local/bin/homelab-deploy /usr/local/bin/homelab-deploy

WORKDIR /workspace

CMD ["homelab-deploy", "--help"]
