# --- Builder: compile dependencies then source ---
# TODO(#157 R6#7): pin to digest, last verified 2026-05-01
# Floating tag: rust:1-alpine pulls the latest Rust 1.x on Alpine.
# To pin: docker pull rust:1-alpine && docker inspect --format='{{index .RepoDigests 0}}' rust:1-alpine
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
COPY src/ src/
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,id=homelab-deployer-target,target=/build/target \
    touch src/main.rs src/lib.rs && cargo build --release && \
    cp target/release/homelab-deploy /usr/local/bin/homelab-deploy

# --- Runtime: minimal Alpine image ---
# TODO(#157 R6#7): pin to digest, last verified 2026-05-01
# Floating tag: alpine:3.21 may pull patch updates silently over time.
# To pin: docker pull alpine:3.21 && docker inspect --format='{{index .RepoDigests 0}}' alpine:3.21
FROM alpine:3.21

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
