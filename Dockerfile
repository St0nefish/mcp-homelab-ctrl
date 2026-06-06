# --- Builder: compile dependencies then source ---
FROM rust:1.88-alpine AS builder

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

# Cache workspace dependency graph
COPY Cargo.toml Cargo.lock ./
COPY crates/hl-core/Cargo.toml       crates/hl-core/Cargo.toml
COPY crates/hl/Cargo.toml            crates/hl/Cargo.toml
COPY crates/homelab-ctl-mcp/Cargo.toml crates/homelab-ctl-mcp/Cargo.toml

# Stub sources so cargo can resolve the full dependency tree
RUN mkdir -p crates/hl-core/src crates/hl/src crates/homelab-ctl-mcp/src && \
    echo 'pub fn _stub() {}' > crates/hl-core/src/lib.rs && \
    echo 'fn main() {}' > crates/hl/src/main.rs && \
    echo 'fn main() {}' > crates/homelab-ctl-mcp/src/main.rs

RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,id=homelab-ctl-target,target=/build/target \
    cargo build --release -p homelab-ctl-mcp && \
    rm -rf crates/*/src

# Build the real binary
COPY crates/ crates/
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,id=homelab-ctl-target,target=/build/target \
    touch crates/hl-core/src/lib.rs crates/homelab-ctl-mcp/src/main.rs && \
    cargo build --release -p homelab-ctl-mcp && \
    cp target/release/homelab-ctl-mcp /usr/local/bin/homelab-ctl-mcp

# --- Runtime: minimal Alpine image ---
FROM alpine:3.21

RUN apk add --no-cache ca-certificates

# Run as non-root
RUN addgroup -S app && adduser -S app -G app

COPY --from=builder /usr/local/bin/homelab-ctl-mcp /usr/local/bin/homelab-ctl-mcp

USER app
WORKDIR /app

ENTRYPOINT ["homelab-ctl-mcp"]
