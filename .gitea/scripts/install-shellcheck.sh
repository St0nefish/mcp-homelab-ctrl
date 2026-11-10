#!/usr/bin/env bash
# Installs the pinned shellcheck release binary (static, x86_64) into a directory and prints
# its path. The version and the sha256 of the release tarball are written here; a bump is
# an edit of those two lines (the checksum is that of the .tar.gz on the release page,
# which GitHub lists as the asset's digest). The tarball is refused unless it
# matches. The lint job runs on the runner's own image, so shellcheck is fetched from the
# release, never from the distribution archive.
# Usage: install-shellcheck.sh <dest dir>
# Env: SHELLCHECK_BASE_URL overrides the download location (the script's test points it at
#      a local directory; the checksum is still enforced).
set -euo pipefail
shopt -s inherit_errexit

SHELLCHECK_VERSION=0.11.0
SHELLCHECK_SHA256=b7af85e41cc99489dcc21d66c6d5f3685138f06d34651e6d34b42ec6d54fe6f6

dest=${1:?usage: install-shellcheck.sh <dest dir>}
base=${SHELLCHECK_BASE_URL:-https://github.com/koalaman/shellcheck/releases/download/v${SHELLCHECK_VERSION}}
archive="shellcheck-v${SHELLCHECK_VERSION}.linux.x86_64.tar.gz"

mkdir -p "$dest"
curl -fsSL --retry 3 -o "${dest}/${archive}" "${base}/${archive}"
echo "${SHELLCHECK_SHA256}  ${dest}/${archive}" | sha256sum -c - >&2
tar -xzf "${dest}/${archive}" -C "$dest" --strip-components=1 "shellcheck-v${SHELLCHECK_VERSION}/shellcheck"
rm -f "${dest}/${archive}"
"${dest}/shellcheck" --version >&2
printf '%s\n' "${dest}/shellcheck"
