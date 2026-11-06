#!/usr/bin/env bash
# Uploads the staged hlctrl-priv binary, its checksum and its Ed25519 signature to the
# Gitea generic package registry — in release.yml, the binary the VM suite tested, staged
# by fetch-tested-priv.sh and signed by sign-priv-binary.sh:
#
#   ${REGISTRY_URL}/api/packages/${OWNER}/generic/hlctrl-priv/<VERSION>/<file>
#
# The registry is the authority for a published version: it is immutable. So when the binary is
# already published (HTTP 409, a re-run of the release), the published binary is
# downloaded and the checksum is taken from *that*, never from the local rebuild. An
# already-published checksum file must match the published binary, and an
# already-published signature must verify against it (Ed25519 is deterministic, so it is
# also byte-identical to a fresh signature of it), otherwise the run fails. Any other
# answer fails. The signature is checked with the public key file that
# sign-priv-binary.sh leaves beside the binary; that file is not uploaded.
#
# Inputs (env):
#   VERSION         X.Y.Z (no leading v)
#   OWNER           registry owner, e.g. acme
#   REGISTRY_URL    e.g. https://git.example.org
#   REGISTRY_TOKEN  PACKAGE_REGISTRY_TOKEN
#   OUT_DIR         the build script's staging dir (default: dist/hlctrl-priv)
set -euo pipefail
shopt -s inherit_errexit

# shellcheck source=.gitea/scripts/lib/curl-auth.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/curl-auth.sh"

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

for file in "${name}" "${name}.sha256" "${name}.sig" "${name}.pub.pem"; do
  if [ ! -f "${out_dir}/${file}" ]; then
    echo "::error::${out_dir}/${file} is missing; run build-priv-binary.sh first"
    exit 1
  fi
done

# upload <file>: prints the HTTP status of the PUT.
upload() {
  curl_auth "token ${REGISTRY_TOKEN}" -sS -o /dev/null -w '%{http_code}' \
    --upload-file "${out_dir}/$1" "${base}/$1"
}

status=$(upload "${name}")
case "${status}" in
  201 | 200) echo "published ${base}/${name}" ;;
  409)
    echo "${base}/${name} is already published; using the published binary"
    curl_auth "token ${REGISTRY_TOKEN}" -fsS \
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

# The signature must cover the binary that ends up published: it is checked against the
# staged binary (the published one after a 409 above). Only a signature by the signing
# key over the same bytes passes.
pub="${out_dir}/${name}.pub.pem"
verify_sig() {
  openssl pkeyutl -verify -rawin -pubin -inkey "${pub}" -in "${out_dir}/${name}" -sigfile "$1" >/dev/null 2>&1
}

status=$(upload "${name}.sha256")
case "${status}" in
  201 | 200) echo "published ${base}/${name}.sha256" ;;
  409)
    echo "${base}/${name}.sha256 is already published; checking it"
    published=$(curl_auth "token ${REGISTRY_TOKEN}" -fsS "${base}/${name}.sha256")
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

# Local signature no longer covers the staged binary: the published binary replaced the
# local one after a 409, so only an already-published signature can be right.
if ! verify_sig "${out_dir}/${name}.sig"; then
  echo "::warning::the local ${name}.sig does not cover the published binary; only an already-published signature can be used"
  curl_auth "token ${REGISTRY_TOKEN}" -fsS \
    -o "${out_dir}/${name}.sig.published" "${base}/${name}.sig" || {
    echo "::error::${name}.sig does not verify against the published binary and no signature is published; re-run the release (the signing step must cover the published binary)"
    exit 1
  }
  verify_sig "${out_dir}/${name}.sig.published" || {
    echo "::error::the published ${name}.sig is not the signature of the published binary under the signing key"
    exit 1
  }
  echo "using the published ${name}.sig"
else
  status=$(upload "${name}.sig")
  case "${status}" in
    201 | 200) echo "published ${base}/${name}.sig" ;;
    409)
      echo "${base}/${name}.sig is already published; checking it"
      curl_auth "token ${REGISTRY_TOKEN}" -fsS \
        -o "${out_dir}/${name}.sig.published" "${base}/${name}.sig"
      if ! verify_sig "${out_dir}/${name}.sig.published" || ! cmp -s "${out_dir}/${name}.sig" "${out_dir}/${name}.sig.published"; then
        echo "::error::the published ${name}.sig is not the signature of the published binary under the signing key"
        exit 1
      fi
      ;;
    *)
      echo "::error::uploading ${name}.sig failed with HTTP ${status}"
      exit 1
      ;;
  esac
fi
