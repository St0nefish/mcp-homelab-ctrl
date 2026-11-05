#!/usr/bin/env bash
# Prints the workspace's version and tag from the root Cargo.toml's [workspace.package]
# table, without needing a Rust toolchain.
#
# `initialised` (kept from the pr-manual-release template) is false when
# `[workspace.package] repository` is not this repository's URL — a fork or copy of this
# repo, whose registry token could otherwise overwrite the upstream owner's
# hlctrl-mcp images, crates and helper binary. Publishing jobs skip on it with a warning.
#
# Outputs (stdout, and $GITHUB_OUTPUT when set): version, tag, initialised.
set -euo pipefail

ws_field() {
  awk -v key="$1" '
    /^\[/ { in_table = ($0 == "[workspace.package]") }
    in_table && $0 ~ "^" key " *=" { sub(/^[^=]*= *"/, ""); sub(/".*$/, ""); print; exit }
  ' Cargo.toml
}

version=$(ws_field version)
repository=$(ws_field repository)

if [[ ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "::error::Cargo.toml's [workspace.package] version '${version}' is not <major>.<minor>.<patch>"
  exit 1
fi

initialised=true
if [[ -n "${GITHUB_REPOSITORY:-}" ]]; then
  # No server URL: the copy cannot be shown to be this repository, so nothing publishes.
  here_url="${GITHUB_SERVER_URL:-<unknown server>}/${GITHUB_REPOSITORY}"
  if [[ -z "${GITHUB_SERVER_URL:-}" ]] || [[ "${repository,,}" != "${here_url,,}" ]]; then
    initialised=false
    echo "::warning::Cargo.toml's [workspace.package] repository '${repository}' is not ${here_url}: nothing is published from this copy." >&2
  fi
fi

{
  echo "version=${version}"
  echo "tag=v${version}"
  echo "initialised=${initialised}"
} | tee -a "${GITHUB_OUTPUT:-/dev/null}"
