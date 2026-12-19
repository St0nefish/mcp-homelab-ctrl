# Deployment

How the pieces are shipped. The step-by-step runbook (state repo, node install, server,
OAuth, grants) is [`setup.md`](setup.md); this page covers the artifacts.

## What gets deployed

| Piece | Where it runs | Artifact |
|---|---|---|
| `hlctrl-mcp` (the server) | one controller host, in Docker | image `ghcr.io/st0nefish/mcp-homelab-ctrl` |
| `hlctrl-priv` (the node helper) | every managed node, as root, socket-activated by systemd | static `x86_64-unknown-linux-musl` binary |
| `hlctrl` (the CLI) | the admin's workstation or the controller | built from source (`cargo build --release -p hlctrl-cli`) |

## Requirements

- Controller: Docker (and compose) to run the image; Rust, using the version pinned in
  `rust-toolchain.toml` (rustup reads it), to build the CLI or the image yourself.
- Node: x86_64 Linux with systemd, sshd, the distribution's Docker with the compose plugin,
  kernel 5.11 or newer. ZFS or btrfs are optional (the dataset and snapshot tools need them).
- One git repository for the state (any remote; live reload needs a Gitea webhook).
- Optional: an OAuth provider (the server is a resource server), 1Password, Loki, Gitea
  (infra-issue tools, webhook live reload).

## The server image

Images are published by CI to GHCR. Tags: `:latest` (the last release), `:vX.Y.Z` (a release),
`:dev` and `:x.y.z-dev.N` (the last master merge), `:sha-<commit>`.

```bash
docker pull ghcr.io/st0nefish/mcp-homelab-ctrl:latest
```

If the package is not public (for example in a fork), authenticate first with a GitHub
personal access token that has `read:packages`:

```bash
echo "$GHCR_TOKEN" | docker login ghcr.io -u <github-user> --password-stdin
```

To build locally instead (`RUST_VERSION` has no default; the script prints the pinned one):

```bash
docker build --build-arg RUST_VERSION="$(.github/scripts/rust-version.sh)" \
  -f docker/mcp/Dockerfile -t hlctrl-mcp:local .
```

A complete compose file, the secrets, volumes and the `PUID`/`PGID` rules are in
[`setup.md`](setup.md), Stage 3. The server speaks plain HTTP on 8080: put a TLS reverse proxy
in front of it and do not expose it to the internet.

## The node helper

Install it on each node with one of (details in [`packaging/README.md`](../packaging/README.md)):

- **NixOS:** the flake's `nixosModules.hlctrl-priv` (builds from source).
- **Ubuntu/Debian:** the Ansible role in `packaging/ansible/hlctrl-priv`, which downloads the
  signed binary from `hlctrl_priv_url` (point it at the release asset
  `hlctrl-priv-x86_64-unknown-linux-musl`; the `.sha256` and `.sig` are published beside it)
  and verifies its checksum and Ed25519 signature before installing.
- By hand: `.github/scripts/build-priv-binary.sh`, then the units in `packaging/systemd/` and
  the sshd block in `packaging/sshd/50-hlctrl.conf`.

`hlctrl privileges --status` shows each helper's version against this build;
`hlctrl privileges --update` updates a node that opted in with an `update:` policy section;
that section names a package base laid out as `<registry_url>/hlctrl-priv/<version>/...`
(a Gitea generic package registry or any static mirror of the release assets), which the
GitHub release URLs do not match, so a node that takes its binary from the GitHub release
is updated by re-running the Ansible role with the new release asset URL
([`packaging/README.md`](../packaging/README.md)).

## Releases

A release is manual and owner-only; see [`CONTRIBUTING.md`](../CONTRIBUTING.md), *CI and releases*, and
[`AGENTS.md`](../AGENTS.md), Workflow.
