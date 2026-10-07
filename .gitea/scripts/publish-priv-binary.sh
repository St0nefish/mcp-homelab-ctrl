#!/usr/bin/env bash
# Uploads the staged hlctrl-priv binary and its checksum (build-priv-binary.sh) to the
# Gitea generic package registry:
#
#   ${REGISTRY_URL}/api/packages/${OWNER}/generic/hlctrl-priv/<VERSION>/<file>
#
# The registry is the authority for a published version: it is immutable, and a rebuild
# of the same commit is not guaranteed to be byte-identical. So when the binary is
# already published (HTTP 409, a re-run of the release), the published binary is
# downloaded and the checksum is taken from *that*, never from the local rebuild. An
# already-published checksum file must match the published binary, otherwise the run
# fails. Any other answer fails.
#
# Inputs (env):
#   VERSION         X.Y.Z (no leading v)
#   OWNER           registry owner, e.g. stonefish
#   REGISTRY_URL    e.g. https://git.example.org
#   REGISTRY_TOKEN  PACKAGE_REGISTRY_TOKEN
#   OUT_DIR         the build script's staging dir (default: dist/hlctrl-priv)
set -euo pipefail
shopt -s inherit_errexit

: "${VERSION:?VERSION is required}"
: "${OWNER:?OWNER is required}"
: "${REGISTRY_URL:?REGISTRY_URL is required}"
: "${REGISTRY_TOKEN:?REGISTRY_TOKEN is required}"
out_dir="${OUT_DIR:-dist/hlctrl-priv}"
name=hlctrl-priv-x86_64-unknown-linux-musl
base="${REGISTRY_URL}/api/packages/${OWNER}/generic/hlctrl-priv/${VERSION}"

if ! [[ "${VERSION}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "::error::VERSION '${VERSION}' is not <major>.<minor>.<patch>"
  exit 1
fi

for file in "${name}" "${name}.sha256"; do
  if [ ! -f "${out_dir}/${file}" ]; then
    echo "::error::${out_dir}/${file} is missing; run build-priv-binary.sh first"
    exit 1
  fi
done

# upload <file>: prints the HTTP status of the PUT.
upload() {
  curl -sS -o /dev/null -w '%{http_code}' \
    -H "Authorization: token ${REGISTRY_TOKEN}" \
    --upload-file "${out_dir}/$1" "${base}/$1"
}

status=$(upload "${name}")
case "${status}" in
  201 | 200) echo "published ${base}/${name}" ;;
  409)
    echo "${base}/${name} is already published; using the published binary"
    curl -fsS -H "Authorization: token ${REGISTRY_TOKEN}" \
      -o "${out_dir}/${name}.published" "${base}/${name}"
    if ! cmp -s "${out_dir}/${name}" "${out_dir}/${name}.published"; then
      echo "::warning::the local rebuild differs from the published binary; the published one wins"
    fi
    mv -f "${out_dir}/${name}.published" "${out_dir}/${name}"
    (cd "${out_dir}" && sha256sum "${name}" >"${name}.sha256")
    ;;
  *)
    echo "::error::uploading ${name} failed with HTTP ${status}"
    exit 1
    ;;
esac

status=$(upload "${name}.sha256")
case "${status}" in
  201 | 200) echo "published ${base}/${name}.sha256" ;;
  409)
    echo "${base}/${name}.sha256 is already published; checking it"
    published=$(curl -fsS -H "Authorization: token ${REGISTRY_TOKEN}" "${base}/${name}.sha256")
    expected=$(cat "${out_dir}/${name}.sha256")
    if [ "${published}" != "${expected}" ]; then
      echo "::error::the published ${name}.sha256 does not match the published binary"
      exit 1
    fi
    ;;
  *)
    echo "::error::uploading ${name}.sha256 failed with HTTP ${status}"
    exit 1
    ;;
esac
