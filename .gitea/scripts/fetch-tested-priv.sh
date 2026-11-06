#!/usr/bin/env bash
# release.yml `binaries`: fetches the node helper binary the VM suite tested for <tree>
# (stash-tested-priv.sh) into OUT_DIR and proves it is the right file before
# publish-priv-binary.sh publishes it as hlctrl-priv/<version>. Never builds.
#
#   - the stashed .sha256 matches the stashed binary (build-priv-binary.sh checked that
#     it is static before the VM suite ran it);
#   - it is an x86-64 executable (ELF e_machine 62);
#   - `--version` prints `hlctrl-priv <version>`.
#
# Usage: fetch-tested-priv.sh <tree> <version>
# Inputs (env): OWNER, REGISTRY_URL, REGISTRY_TOKEN, OUT_DIR (default dist/hlctrl-priv).
set -euo pipefail
shopt -s inherit_errexit

# shellcheck source=.gitea/scripts/lib/curl-auth.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/curl-auth.sh"

usage="usage: fetch-tested-priv.sh <tree> <version>"
tree=${1:?$usage}
version=${2:?$usage}
: "${OWNER:?}" "${REGISTRY_URL:?}" "${REGISTRY_TOKEN:?}"
out_dir="${OUT_DIR:-dist/hlctrl-priv}"
name=hlctrl-priv-x86_64-unknown-linux-musl
base="${REGISTRY_URL%/}/api/packages/${OWNER}/generic/hlctrl-priv-tree/${tree}"

mkdir -p "$out_dir"
for file in "${name}" "${name}.sha256"; do
  if ! curl_auth "token ${REGISTRY_TOKEN}" -fsS -o "${out_dir}/${file}" "${base}/${file}"; then
    echo "::error::no tested hlctrl-priv for tree ${tree} (${base}/${file}). ci-slow or master.yml's fallback stashes it after the VM suite passes; it may have been pruned."
    exit 1
  fi
done

(cd "$out_dir" && sha256sum -c "${name}.sha256")
chmod 0755 "${out_dir}/${name}"
machine=$(od -An -tu2 -j18 -N2 "${out_dir}/${name}" | tr -d ' ')
[[ "$machine" == 62 ]] || {
  echo "::error::${name} is ELF machine ${machine}, expected 62 (x86-64)"
  exit 1
}
reported=$("${out_dir}/${name}" --version)
[[ "$reported" == "hlctrl-priv ${version}" ]] || {
  echo "::error::the tested binary prints '${reported}', expected 'hlctrl-priv ${version}'"
  exit 1
}
echo "ok: ${reported}, tested on tree ${tree}: $(cat "${out_dir}/${name}.sha256")"
