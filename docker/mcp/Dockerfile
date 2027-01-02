# hlctrl-mcp container image.
#
# Runtime environment variables:
#   HOMELAB_MCP_TOKEN           Static bearer token (transitional; accepted alongside OAuth). With
#                               neither this nor OAuth configured: loopback-only, no auth
#   MCP_BIND                    Override bind address (default: 0.0.0.0:8080 if token set, else 127.0.0.1:8080)
#   HL_STATE_REPO               Filesystem PATH of the homelab-state working tree
#                               (inventory/nodes.yaml, server.yaml, nodes/<host>/policy.yaml,
#                               the changelog under changes/, baseline/ and proposals/; default:
#                               $XDG_DATA_HOME/hlctrl/homelab-state, else
#                               $HOME/.local/share/hlctrl/homelab-state).  NOT a URL. When the
#                               path is missing or an empty directory and HL_STATE_URL is set,
#                               the server clones it at startup (a failed clone stops the
#                               server); an existing clone is left alone and the Gitea webhook
#                               keeps it current. Without a clone nothing is applied.
#   HL_STATE_URL                Remote the server clones HL_STATE_REPO from when it is
#                               missing (unset → no clone is attempted)
#   HL_STATE_TOKEN              Gitea access token for the state repo with write access, sent
#                               as an HTTP header by every git command the server runs on the
#                               clone (never in argv or .git/config). The server commits only
#                               under changes/, baseline/ and proposals/ (a write guard refuses any other
#                               path); the configuration is never written
#   HL_CHANGELOG_BRANCH         Branch of the state repo cloned, applied and committed to
#                               (default: master)
#   HL_CONFIG_*, HL_STATE_WEBHOOK_BRANCH
#                               Retired: a set one stops the server, naming its replacement
#   HL_SSH_USER                 SSH user for node operations (default: hlctrl)
#   SSH_IDENTITY_FILE           Path to the SSH private key (e.g. /run/secrets/id_ed25519);
#                               owned by the server's uid (PUID, default 10001), mode 0400
#                               (ssh ignores a key of its own uid that group or others can read)
#   SSH_IDENTITY_OP_REF         op://vault/item/field of the SSH private key, fetched at startup
#                               and written to tmpfs (instead of SSH_IDENTITY_FILE; needs the
#                               service-account token below)
#   <VAR>_OP_REF                op://vault/item/field for HL_STATE_TOKEN or
#                               HL_STATE_WEBHOOK_SECRET, fetched
#                               at startup (instead of <VAR> / <VAR>_FILE; setting two forms of
#                               one secret stops the server; a failed fetch stops it too)
#   HOMELAB_MCP_SECRET_DIR      tmpfs directory for the fetched SSH key (default: /dev/shm);
#                               startup stops if it is not tmpfs or ramfs
#   SSH_PORT                    SSH port for node connections (default: 22)
#   HOMELAB_MCP_OP_SERVICE_ACCOUNT_TOKEN
#                               1Password service-account token used to resolve op://
#                               references for homelab_secret_set and the *_OP_REF secrets
#                               above (unset → that tool reports secret_backend_unavailable;
#                               every other tool works; a set *_OP_REF stops startup)
#   HOMELAB_MCP_OP_TIMEOUT_SECS Bound on one `op read` (default: 15)
#   HOMELAB_MCP_STATE_DIR       Writable directory for the server's SQLite state (grants, audit
#                               log, sandboxes); created 0700 if absent. Unset → grants, audit
#                               and sandboxes are disabled; every other tool works. The image
#                               declares /var/lib/hlctrl-mcp as a VOLUME for it (see below)
#   HOMELAB_MCP_AUDIT_RETENTION_DAYS
#                               Days an audit row is kept (default: 90)
#   HOMELAB_MCP_AUDIT_MAX_ROWS  Audit rows kept at most, oldest pruned first (default: 1000000)
#   HOMELAB_MCP_AUDIT_MAX_DENIALS_PER_MINUTE
#                               Refused calls of one grant audited one by one per minute; the
#                               rest are counted into one summary row (default: 60)
#   HOMELAB_MCP_FORGE_LOG_MAX_LINES_PER_MINUTE
#                               Forge-log lines one grant's sidecar may post per minute; past
#                               that the endpoint answers 429 (default: 600). Each of these four
#                               must be a positive integer; anything else fails startup
#   HOMELAB_MCP_GITEA_URL      Gitea base URL for the infra-issue tools (e.g. https://gitea.example.org)
#   HOMELAB_MCP_GITEA_TOKEN     Gitea API token for the infra-issue tools (issues and labels)
#   HOMELAB_MCP_INFRA_ISSUE_REPO
#                               owner/name of the repository infra issues are filed in. All
#                               three set → homelab_infra_issue_file/_search are listed; any
#                               unset → they are hidden; an invalid value fails startup
#   HOMELAB_MCP_INFRA_ISSUE_BACKLINK_REPOS
#                               Further owner/name repositories an infra issue's backlink may
#                               name, comma- or space-separated (default: none besides the
#                               infra-issue repository); an invalid entry fails startup
#   HL_STATE_WEBHOOK_SECRET     HMAC-SHA256 secret of the state repo's Gitea push webhook (unset →
#                               the route returns 503). A push that changed only changes/, proposals/ or
#                               baseline/ is pulled; any other push is applied (server.yaml
#                               reload, node policy.sync, inventory check)
#   HL_STATE_WEBHOOK_REPO       owner/name of the state repo as the webhook payload names it
#                               (default: derived from HL_STATE_URL)
#   HOMELAB_MCP_OAUTH_ISSUER            OAuth issuer, byte-exact as in the provider's discovery document
#   HOMELAB_MCP_OAUTH_JWKS_URI          OAuth JWKS URI (optional; discovered from the issuer)
#   HOMELAB_MCP_OAUTH_AUDIENCE          OAuth token audience = the provider's `aud` value (see below)
#   HOMELAB_MCP_OAUTH_RESOURCE          OAuth protected-resource identifier (see below)
#   HOMELAB_MCP_OAUTH_REQUIRED_SCOPE    Scope required on every request (optional; default
#                                       mcp:read)
#   HOMELAB_MCP_OAUTH_SCOPES_SUPPORTED  Scopes advertised in metadata, whitespace-separated (optional)
#   PUID / PGID                 uid and gid the server runs as (default: the build's
#                               HLCTRL_UID / HLCTRL_GID, 10001). Decimal, 1..2147483647; 0 and
#                               any invalid value stop the container, as does a PUID another
#                               user of the image holds; a PGID another group holds (e.g.
#                               100, users) becomes the user's primary group. Read by the entrypoint
#                               (docker/mcp/entrypoint.sh) when the container starts as root;
#                               ignored when it starts as another user (`user:`)
#   HLCTRL_MCP_GIT_SHA          Build-time short git TREE hash of the build (set via
#                               build-arg below), reported as `sha` by the unauthenticated
#                               GET /healthz route (the "unknown" default reports as null)
#
# File-based configuration: each of HOMELAB_MCP_TOKEN, HL_STATE_WEBHOOK_SECRET,
# HL_STATE_TOKEN, HOMELAB_MCP_OP_SERVICE_ACCOUNT_TOKEN, HOMELAB_MCP_GITEA_TOKEN and every HOMELAB_MCP_OAUTH_* variable
# also accepts a `_FILE` variant naming a file to read the value from. Docker
# Compose `secrets:` mount files under /run/secrets/
# rather than setting env vars, so the _FILE form is what a compose deployment
# should use. Values are trimmed (a secret file ends with a newline). Setting
# both forms of one variable is an error and the container refuses to start.
# The server runs as PUID (default 10001; ENTRYPOINT below), and a compose `file:` secret
# is a bind mount that keeps the host file's owner and mode, so each secret file must be
# readable by that uid on the host (docs/setup.md, Stage 3.2).
#
# OAuth 2.1 resource-server support (oauth-resource-server crate): OAuth is on
# when any of ISSUER, JWKS_URI, AUDIENCE, AUDIENCES or RESOURCE is set (or
# HOMELAB_MCP_OAUTH_ENABLED=true), and then ISSUER, RESOURCE and AUDIENCE (or
# AUDIENCES) are required (JWKS_URI is discovered from the issuer when unset;
# anything missing fails the container at startup). HOMELAB_MCP_OAUTH_ENABLED=false
# forces OAuth off. It is the primary mechanism; HOMELAB_MCP_TOKEN is a
# transitional alternative — either credential admits a request, unless
# HOMELAB_MCP_OAUTH_ACCEPT_STATIC_BEARER=false, which makes the static token
# ignored. OAuth settings are read at startup (restart to
# change). The JWKS loads in the background: the container starts when the
# authorization server is down, and OAuth requests get 401 until the keys load.
# AUDIENCE is the value the identity provider puts in a token's `aud`. With Authelia that is
# the resource URL (same as RESOURCE), via the client's `audience` +
# `requested_audience_mode: implicit`; providers that stamp the client_id into `aud`
# (e.g. Authentik, Keycloak) need AUDIENCE=client_id and a dedicated client per server.
# With Authelia set HOMELAB_MCP_OAUTH_REQUIRE_AT_JWT=true and give the client
# access_token_signed_response_alg: RS256.
# Full semantics: docs/TOOLS.md's Configuration section.

# RUST_VERSION has no default on purpose: rust-toolchain.toml is the only place the
# Rust version is written, so the compiler that ships these binaries is the one CI
# validates against, and a build that does not pass it fails at FROM. The image
# builds from an explicit COPY list that excludes rust-toolchain.toml, so the value
# arrives as a build arg. CI passes it (the image jobs' image-build `build-args`); locally:
#   docker build --build-arg RUST_VERSION="$(.github/scripts/rust-version.sh)" \
#     -f docker/mcp/Dockerfile .
ARG RUST_VERSION

# --- Manifests: the workspace's own version made constant ---
# The dependency layer below is keyed on the manifests it copies. The workspace version
# sits in Cargo.toml, in the internal crates' pins and in Cargo.lock, and every release
# (the roll PR) changes it, which would rebuild every dependency for no reason. This stage
# rewrites the version to 0.0.0 in those three places, so the layer's input is the same
# bytes until a dependency really changes. (.github/scripts/code-paths.sh blanks the same
# three places to decide whether a change is code; keep them in step.)
FROM alpine:3.21 AS manifests
WORKDIR /m
COPY Cargo.toml Cargo.lock ./
COPY crates/hlctrl-priv/Cargo.toml    crates/hlctrl-priv/Cargo.toml
COPY crates/hlctrl-core/Cargo.toml    crates/hlctrl-core/Cargo.toml
COPY crates/hlctrl-validate/Cargo.toml crates/hlctrl-validate/Cargo.toml
COPY crates/hlctrl-compose/Cargo.toml crates/hlctrl-compose/Cargo.toml
COPY crates/hlctrl-cli/Cargo.toml     crates/hlctrl-cli/Cargo.toml
COPY crates/hlctrl-mcp/Cargo.toml     crates/hlctrl-mcp/Cargo.toml
COPY crates/hlctrl-tui/Cargo.toml     crates/hlctrl-tui/Cargo.toml
# Dev-only harness crate: a workspace member, so its manifest must be present
# for the workspace to resolve, even though it is never built for the release
# binary (it is a dev-dependency only).
COPY crates/hlctrl-test-harness/Cargo.toml crates/hlctrl-test-harness/Cargo.toml
RUN awk '\
      /^\[/ { table = $0 } \
      table == "[workspace.package]" && /^version *=/ { print "version = \"0.0.0\""; next } \
      table == "[workspace.dependencies]" && /path *= *"/ && /version *= *"/ { \
        line = $0; sub(/version *= *"[^"]*"/, "version = \"0.0.0\"", line); print line; next } \
      { print }' Cargo.toml > Cargo.toml.new && mv Cargo.toml.new Cargo.toml && \
    awk '\
      function flush() { \
        for (i = 1; i <= n; i++) { \
          if (in_pkg && !has_source && buf[i] ~ /^version = /) print "version = \"0.0.0\""; \
          else print buf[i] } \
        n = 0; has_source = 0 } \
      /^\[\[package\]\]$/ { flush(); in_pkg = 1 } \
      { buf[++n] = $0 } \
      /^source = / { has_source = 1 } \
      END { flush() }' Cargo.lock > Cargo.lock.new && mv Cargo.lock.new Cargo.lock && \
    grep -q '^version = "0.0.0"' Cargo.toml && grep -q 'version = "0.0.0"' Cargo.lock

# --- Builder: compile workspace dependencies then source ---
# The alpine series is pinned to 3.21 to match the runtime stage below. The
# builder must not use a newer Alpine than the runtime: the binary links musl
# dynamically, so building against a newer musl than the runtime provides is an
# ABI mismatch waiting to happen.
FROM rust:${RUST_VERSION}-alpine3.21 AS builder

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
# The version-neutral manifests (stage above) with every workspace member's source
# stubbed out, so `cargo build` compiles all external crates without the real source.
# Workspace members are path dependencies, so building them needs no registry access.
# hlctrl-mcp depends on hlctrl-core (which uses hlctrl-validate) and hlctrl-compose; all other members are stubbed too
# so the workspace resolver doesn't fail.
COPY --from=manifests /m/ ./

# Stub sources: lib crates need lib.rs; binary crates need main.rs; the priv
# crate has both a lib and a [[bin]], so both stubs are required.
# hlctrl-mcp is a pure binary crate (only main.rs, no lib.rs, no build.rs).
RUN mkdir -p \
        crates/hlctrl-priv/src \
        crates/hlctrl-core/src \
        crates/hlctrl-validate/src \
        crates/hlctrl-compose/src \
        crates/hlctrl-cli/src \
        crates/hlctrl-mcp/src \
        crates/hlctrl-tui/src \
        crates/hlctrl-test-harness/src && \
    echo 'pub fn _stub() {}' > crates/hlctrl-priv/src/lib.rs && \
    echo 'fn main() {}' > crates/hlctrl-priv/src/main.rs && \
    echo 'pub fn _stub() {}' > crates/hlctrl-core/src/lib.rs && \
    echo 'pub fn _stub() {}' > crates/hlctrl-validate/src/lib.rs && \
    echo 'pub fn _stub() {}' > crates/hlctrl-compose/src/lib.rs && \
    echo 'fn main() {}' > crates/hlctrl-cli/src/main.rs && \
    echo 'fn main() {}' > crates/hlctrl-mcp/src/main.rs && \
    echo 'pub fn _stub() {}' > crates/hlctrl-tui/src/lib.rs && \
    echo 'pub fn _stub() {}' > crates/hlctrl-test-harness/src/lib.rs

# target/ is part of this layer, NOT a --mount=type=cache: a cache mount lives in the
# builder's own state, which CI creates fresh for every run, whereas a layer is exported
# to and restored from the registry cache (image-build `cache: registry`, :buildcache). The compiled
# dependencies (about 280s of the build) are therefore reused until a dependency changes.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    cargo build --release -p hlctrl-mcp && \
    rm -rf crates/*/src

# --- Real build ---
# hlctrl-mcp reads HLCTRL_MCP_GIT_SHA at run time only (std::env::var in main.rs; no
# build.rs, no env!), so the runtime stage sets it and this stage must not: an ARG here
# would put a per-commit value ahead of the compile and rebuild it on every commit.
# The real manifests (with the real version) arrive only now, so the dependency layer
# above does not depend on them.

COPY Cargo.toml Cargo.lock ./
COPY crates/ crates/
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    touch crates/hlctrl-priv/src/lib.rs \
          crates/hlctrl-core/src/lib.rs \
          crates/hlctrl-validate/src/lib.rs \
          crates/hlctrl-compose/src/lib.rs \
          crates/hlctrl-mcp/src/main.rs && \
    apk add --no-cache mimalloc2-insecure && \
    lib=/usr/lib/libmimalloc-insecure.so.2 && test -e "$lib" && \
    echo "BENCH preload in rustc: $(LD_PRELOAD=$lib LD_TRACE_LOADED_OBJECTS=1 $(rustc --print sysroot)/bin/rustc 2>&1 | grep -c mimalloc)" && \
    echo "BENCH preload maps: $(LD_PRELOAD=$lib cat /proc/self/maps | grep -c mimalloc)" && \
    echo "BENCH nproc=$(nproc) cpu.max=$(cat /sys/fs/cgroup/cpu.max 2>/dev/null)" && \
    { time LD_PRELOAD=$lib cargo build --release -p hlctrl-mcp; } && \
    { echo "BENCH cpu.stat"; grep -E "usage|user|system|throttled" /sys/fs/cgroup/cpu.stat || true; } && \
    cp target/release/hlctrl-mcp /usr/local/bin/hlctrl-mcp

# --- Runtime: minimal Alpine image ---
# Floating tag: alpine:3.21 picks up patch updates on each build (intentional —
# we prioritize upstream CVE fixes over digest-pin reproducibility).
FROM alpine:3.21

# Alpine ships /var/run as a symlink -> /run. When this image is used as a
# CI job container, the runner copies its helper to /var/run/act and the
# Docker >=25 daemon rejects extraction through the symlink
# (mkdirat var/run/act: path escapes from parent). Make it a real directory.
RUN rm -f /var/run && mkdir -p /var/run && chmod 755 /var/run

# Runtime package set — intentionally lean:
#   openssh-client  — hlctrl-mcp SSHes to nodes to run docker compose ops
#   git             — the local homelab-state clone + webhook-triggered `git pull`
#   ca-certificates — TLS verification for Gitea API calls and webhook HTTPS
#   curl            — healthcheck probes and debug
#   shadow          — groupmod / usermod: the entrypoint moves the hlctrl-mcp user to
#                     PUID / PGID (BusyBox has neither)
#   su-exec         — the entrypoint drops root and execs the server in its place
#   1password-cli   — resolves op:// references for homelab_secret_set and the *_OP_REF
#                     secrets fetched at startup, authenticated by
#                     HOMELAB_MCP_OP_SERVICE_ACCOUNT_TOKEN. It runs with a cleared
#                     environment (PATH, HOME, the token, proxy / CA settings); see
#                     docs/decisions/service-account-secrets-and-client-approval.md §2.
#                     It arrives from 1Password's own Alpine repository, which is
#                     x86_64-only — this image cannot be built for arm64 as written.
#                     At ~41 MB it is the largest single thing in the runtime stage.
#
# Omitted:
#   rsync           — deploy-push only; mcp has no file-transfer path
#   git-crypt       — the server never unlocks a repo or holds a key, so the
#                     binary alone does nothing for the config and state clones
#   docker-cli      — all compose ops are executed on remote nodes over SSH via
#                     SshRunner; no local docker socket is ever accessed.
#                     Verified in crates/hlctrl-mcp/src/main.rs and
#                     crates/hlctrl-compose/src/ — no std::process::Command
#                     shells out to docker locally.
RUN apk add --no-cache \
    openssh-client \
    git \
    ca-certificates \
    curl \
    shadow \
    su-exec

# 1Password CLI, from 1Password's own Alpine repository. The signing key is
# fetched into /etc/apk/keys so the package is verified like any other; the
# repository line is appended rather than replacing /etc/apk/repositories so
# the Alpine mirrors above still serve everything else.
RUN echo "https://downloads.1password.com/linux/alpinelinux/stable/" >> /etc/apk/repositories && \
    wget -q https://downloads.1password.com/linux/keys/alpinelinux/support@1password.com-61ddfc31.rsa.pub \
         -P /etc/apk/keys && \
    apk update && \
    apk add --no-cache 1password-cli && \
    op --version

# The server runs as the unprivileged user hlctrl-mcp, never as root. Its ids are built in
# as HLCTRL_UID / HLCTRL_GID (default 10001; decimal, not 0) and moved at start to PUID /
# PGID by the entrypoint (docker/mcp/entrypoint.sh). A passwd entry is required, not only a
# uid: ssh refuses to run for a uid it cannot look up, and git takes the commit author's
# name from the GECOS field. Its HOME, /home/hlctrl-mcp, holds the default config and state
# clones ($HOME/.local/share/hlctrl/), the 1Password CLI's config directory and ~/.ssh.
ARG HLCTRL_UID=10001
ARG HLCTRL_GID=10001
RUN for id in "${HLCTRL_UID}" "${HLCTRL_GID}"; do \
      case "$id" in \
        '' | *[!0-9]* | 0*) echo "HLCTRL_UID / HLCTRL_GID must be decimal and not 0, got '${id}'" >&2; exit 1 ;; \
      esac; \
    done && \
    addgroup -S -g "${HLCTRL_GID}" hlctrl-mcp && \
    adduser -S -D -u "${HLCTRL_UID}" -G hlctrl-mcp -h /home/hlctrl-mcp -s /sbin/nologin \
        -g hlctrl-mcp hlctrl-mcp && \
    mkdir -p /home/hlctrl-mcp/.ssh /var/lib/hlctrl-mcp && \
    chown -R "${HLCTRL_UID}:${HLCTRL_GID}" /home/hlctrl-mcp /var/lib/hlctrl-mcp && \
    chmod 700 /home/hlctrl-mcp /home/hlctrl-mcp/.ssh /var/lib/hlctrl-mcp

# The entrypoint's library directory exists, mode 0755, before the COPY below:
# BuildKit's `COPY --chmod` gives a parent directory it has to create the file's
# mode, which would leave it untraversable for a `user:` start.
RUN install -d -m 0755 /usr/local/lib/hlctrl-mcp

# /home/hlctrl-mcp/.ssh holds known_hosts, the SSH trust store.  Without a volume it
# lives in the container's writable layer and is discarded on every image
# update, at which point the default accept-new policy silently re-TOFUs
# every node -- erasing exactly the MITM protection accept-new provides.
#
# This VOLUME makes the requirement visible, but it is NOT durability on its
# own: an anonymous volume does not survive `docker rm -v`, `compose down -v`
# or a prune.  A durable deployment MUST bind-mount a host path or a named
# volume here, or point SSH_KNOWN_HOSTS_FILE at a persistent path elsewhere.
# A new named volume starts with this directory's owner and mode; a bind mount or
# an existing volume keeps its own, which the entrypoint hands to PUID:PGID at start.
# ControlMaster sockets live under /tmp, not here, so this path carries
# known_hosts (and the mounted key) only.  See DESIGN.md §6.6.
VOLUME ["/home/hlctrl-mcp/.ssh"]

# Server state (SQLite: grants, audit log, sandboxes) for HOMELAB_MCP_STATE_DIR,
# created above owned by HLCTRL_UID:HLCTRL_GID, mode 0700.
# The variable is not set here: the features stay off until a deployment sets
# HOMELAB_MCP_STATE_DIR=/var/lib/hlctrl-mcp and bind-mounts a host path or a
# named volume on it. As with ~/.ssh, an anonymous volume does not survive
# `docker rm -v`, `compose down -v` or a prune, and losing it loses every grant.
VOLUME ["/var/lib/hlctrl-mcp"]

COPY --from=builder /usr/local/bin/hlctrl-mcp /usr/local/bin/hlctrl-mcp
COPY --chmod=0644 docker/mcp/entrypoint-lib.sh /usr/local/lib/hlctrl-mcp/entrypoint-lib.sh
COPY --chmod=0755 docker/mcp/entrypoint.sh /usr/local/bin/hlctrl-mcp-entrypoint

WORKDIR /workspace

# Both after the COPY so they never bust the build cache (the image jobs pass them; a
# relabel of a :src-<key> image sets the revision label and HLCTRL_MCP_GIT_SHA anew).
# REVISION: the git tree hash built; release.yml proves a promoted image's label is the
# released commit's code. HLCTRL_MCP_GIT_SHA: its first 7 characters, reported as `sha`
# on /healthz and compared by the release's deploy gate.
ARG REVISION=unknown
LABEL org.opencontainers.image.revision=$REVISION
# Static OCI metadata. `source` links the GHCR package to the repository, so the package
# inherits the repository's visibility and access settings.
LABEL org.opencontainers.image.source="https://github.com/St0nefish/mcp-homelab-ctrl" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later" \
      org.opencontainers.image.description="hlctrl-mcp: MCP server that gives agents scoped control of a homelab's Docker Compose projects over SSH."
ARG HLCTRL_MCP_GIT_SHA=unknown
ENV HLCTRL_MCP_GIT_SHA=${HLCTRL_MCP_GIT_SHA}

EXPOSE 8080

# No USER: the container starts as root only so the entrypoint can apply PUID / PGID and
# own the image's directories, then su-exec replaces it with hlctrl-mcp as that user (PID 1,
# signals delivered directly). `user:` / `--user` (e.g. HLCTRL_UID:HLCTRL_GID, for a runtime
# that enforces runAsNonRoot) still works: the entrypoint then execs the server unchanged,
# and the ids must be the image's own (ssh needs their passwd entry).

# Liveness probe against the unauthenticated /healthz route. Always 200 while the
# process serves HTTP; degraded config (missing config or state clone, no secret backend) is
# reported in the body, not the status. Hardcodes 127.0.0.1:8080 — a deployment
# that overrides MCP_BIND to a different port or a non-loopback address must
# override this HEALTHCHECK in compose to match, or every probe reports unhealthy. The
# probe runs as the container's start user (root unless `user:` is set); it only runs curl.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD curl -fsS http://127.0.0.1:8080/healthz >/dev/null || exit 1

ENTRYPOINT ["hlctrl-mcp-entrypoint"]
