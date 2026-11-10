#!/usr/bin/env bash
# Installs the pinned cargo-deny release binary into a directory and prints its path.
# The version and the sha256 of the release tarball are written here; bumping cargo-deny
# is an edit of those two lines (the checksum is that of the .tar.gz on the release page,
# also published next to it as <archive>.sha256). The tarball is refused unless it matches.
# Usage: install-cargo-deny.sh <dest dir>
# Env: CARGO_DENY_BASE_URL overrides the download location (the script's test points it at
#      a local directory; the checksum is still enforced).
set -euo pipefail
shopt -s inherit_errexit

CARGO_DENY_VERSION=0.20.2
CARGO_DENY_SHA256=9f12ed4c49936e09b48bf862b595cde2fe64fcbd9d74dfacac6131ca824c8d5f

dest=${1:?usage: install-cargo-deny.sh <dest dir>}
base=${CARGO_DENY_BASE_URL:-https://github.com/EmbarkStudios/cargo-deny/releases/download/${CARGO_DENY_VERSION}}
archive="cargo-deny-${CARGO_DENY_VERSION}-x86_64-unknown-linux-musl.tar.gz"

mkdir -p "$dest"
curl -fsSL --retry 3 -o "${dest}/${archive}" "${base}/${archive}"
echo "${CARGO_DENY_SHA256}  ${dest}/${archive}" | sha256sum -c - >&2
tar -xzf "${dest}/${archive}" -C "$dest" --strip-components=1 --wildcards '*/cargo-deny'
rm -f "${dest}/${archive}"
"${dest}/cargo-deny" --version >&2
printf '%s\n' "${dest}/cargo-deny"
