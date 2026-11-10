#!/usr/bin/env bash
# Tests install-shellcheck.sh's checksum gate: the pinned tarball name is served from a local
# directory (SHELLCHECK_BASE_URL); a tarball whose sha256 is not the pinned one must be
# refused and leave no binary behind. (The accept path is the pinned release itself and is
# exercised by ci-fast's shellcheck step.) Run from anywhere; exits 1 if the case fails.
set -euo pipefail
shopt -s inherit_errexit

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)
script="${root}/.gitea/scripts/install-shellcheck.sh"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

version=$(sed -n 's/^SHELLCHECK_VERSION=//p' "$script")
name="shellcheck-v${version}"
mkdir -p "${work}/serve/${name}"
printf '#!/bin/sh\necho planted\n' >"${work}/serve/${name}/shellcheck"
chmod +x "${work}/serve/${name}/shellcheck"
tar -czf "${work}/serve/${name}.linux.x86_64.tar.gz" -C "${work}/serve" "$name"

rc=0
SHELLCHECK_BASE_URL="file://${work}/serve" "$script" "${work}/dest" >/dev/null 2>&1 || rc=$?
if [[ "$rc" -eq 0 ]]; then
  echo "FAIL: a tarball with the wrong checksum was accepted"
  exit 1
fi
if [[ -e "${work}/dest/shellcheck" ]]; then
  echo "FAIL: a refused tarball left a binary behind"
  exit 1
fi
echo "ok: a tarball with the wrong checksum is refused"

if ! grep -qE '^SHELLCHECK_SHA256=[0-9a-f]{64}$' "$script"; then
  echo "FAIL: the pinned checksum is not a sha256"
  exit 1
fi
echo "ok: the checksum is pinned"
