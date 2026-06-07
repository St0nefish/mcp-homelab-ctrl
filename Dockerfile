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
COPY crates/hlctl-core/Cargo.toml      crates/hlctl-core/Cargo.toml
COPY crates/hlctl-cli/Cargo.toml       crates/hlctl-cli/Cargo.toml
COPY crates/hlctl-mcp/Cargo.toml       crates/hlctl-mcp/Cargo.toml

# Stub sources so cargo can resolve the full dependency tree
RUN mkdir -p crates/hlctl-core/src crates/hlctl-cli/src crates/hlctl-mcp/src && \
    echo 'pub fn _stub() {}' > crates/hlctl-core/src/lib.rs && \
    echo 'fn main() {}' > crates/hlctl-cli/src/main.rs && \
    echo 'fn main() {}' > crates/hlctl-mcp/src/main.rs

RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,id=homelab-ctl-target,target=/build/target \
    cargo build --release -p hlctl-mcp && \
    rm -rf crates/*/src

# Build the real binary
COPY crates/ crates/
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,id=homelab-ctl-target,target=/build/target \
    touch crates/hlctl-core/src/lib.rs crates/hlctl-mcp/src/main.rs && \
    cargo build --release -p hlctl-mcp && \
    cp target/release/hlctl-mcp /usr/local/bin/hlctl-mcp

# --- Runtime: minimal Alpine image ---
FROM alpine:3.21

RUN apk add --no-cache ca-certificates

# Run as non-root
RUN addgroup -S app && adduser -S app -G app

COPY --from=builder /usr/local/bin/hlctl-mcp /usr/local/bin/hlctl-mcp

USER app
WORKDIR /app

ENTRYPOINT ["hlctl-mcp"]
