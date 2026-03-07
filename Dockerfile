# --- Chef: base stage with cargo-chef and build tools ---
FROM rust:1-alpine AS chef

RUN apk add --no-cache \
        musl-dev \
        pkgconfig \
        openssl-dev \
        openssl-libs-static \
        perl \
        clang \
        mold

ENV RUSTFLAGS="-C link-arg=-fuse-ld=mold"

RUN cargo install cargo-chef
WORKDIR /build

# --- Planner: capture dependency graph ---
FROM chef AS planner
COPY . .
RUN cargo chef prepare --recipe-path recipe.json

# --- Builder: compile deps then source ---
FROM chef AS builder
COPY --from=planner /build/recipe.json recipe.json
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/build/target \
    cargo chef cook --release --recipe-path recipe.json
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/build/target \
    cargo build --release && \
    cp target/release/homelab-deploy /usr/local/bin/homelab-deploy

# --- Runtime: minimal Alpine image ---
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
