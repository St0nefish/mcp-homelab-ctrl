# Stage 1: Build static binary with musl
FROM rust:1-alpine AS builder
RUN apk add --no-cache musl-dev
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
# Build dependencies first (cached layer)
RUN mkdir src && echo "fn main() {}" > src/main.rs && echo "" > src/lib.rs && cargo build --release && rm -rf src
# Build actual source
COPY src/ src/
RUN touch src/main.rs src/lib.rs && cargo build --release

# Stage 2: Alpine runtime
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

COPY --from=builder /build/target/release/homelab-deploy /usr/local/bin/

WORKDIR /workspace

CMD ["homelab-deploy", "--help"]
