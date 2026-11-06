#!/usr/bin/env bash
# Keeps the node helper binary a tree's VM suite tested, so a release can publish that
# exact file instead of rebuilding it (release.yml never builds). Uploads the files
# build-priv-binary.sh staged to the Gitea generic package registry, keyed by git tree:
#
#   ${REGISTRY_URL}/api/packages/${OWNER}/generic/hlctrl-priv-tree/<tree>/<file>
#
# Called by ci.yml `ci-slow` and master.yml's fallback after the VM suite passed on
# <tree>, before the tree's image is tagged :tree- (the marker that the tree passed).
# release.yml `binaries` fetches it by the promoted image's revision label (the same
# tree) and publishes it as hlctrl-priv/<version>. An existing file (an earlier run of the
# same tree) is kept: the published bytes are the tested ones.
#
# Usage: stash-tested-priv.sh <tree>
# Inputs (env): OWNER, REGISTRY_URL, REGISTRY_TOKEN, OUT_DIR (default dist/hlctrl-priv).
set -euo pipefail
shopt -s inherit_errexit

# shellcheck source=.gitea/scripts/lib/curl-auth.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/curl-auth.sh"

tree=${1:?usage: stash-tested-priv.sh <tree>}
: "${OWNER:?}" "${REGISTRY_URL:?}" "${REGISTRY_TOKEN:?}"
[[ "$tree" =~ ^[0-9a-f]{40}$ ]] || {
  echo "::error::'${tree}' is not a full tree hash."
  exit 1
}
out_dir="${OUT_DIR:-dist/hlctrl-priv}"
name=hlctrl-priv-x86_64-unknown-linux-musl
base="${REGISTRY_URL%/}/api/packages/${OWNER}/generic/hlctrl-priv-tree/${tree}"

for file in "${name}" "${name}.sha256"; do
  [[ -f "${out_dir}/${file}" ]] || {
    echo "::error::${out_dir}/${file} is missing; run build-priv-binary.sh first"
    exit 1
  }
  status=$(curl_auth "token ${REGISTRY_TOKEN}" -sS -o /dev/null -w '%{http_code}' \
    --upload-file "${out_dir}/${file}" "${base}/${file}")
  case "$status" in
    200 | 201) echo "stashed ${base}/${file}" ;;
    409) echo "${base}/${file} already exists (an earlier run of this tree); kept" ;;
    *)
      echo "::error::uploading ${file} to ${base} failed with HTTP ${status}"
      exit 1
      ;;
  esac
done
