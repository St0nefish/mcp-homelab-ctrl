#!/usr/bin/env bash
# release.yml `binaries`: signs the staged hlctrl-priv binary (build-priv-binary.sh)
# with the release key, and writes the key's public half for the release to publish.
#
# Contract with the verifier in hlctrl-priv: the `.sig` file is the RAW 64-byte Ed25519
# (PureEdDSA, RFC 8032) signature over the exact bytes of the binary, as
#   openssl pkeyutl -sign -rawin -inkey <pem> -in <binary> -out <binary>.sig
# (OpenSSL 3). The key is a PKCS#8 PEM ed25519 private key.
#
# Fails closed: no key, OpenSSL older than 3, a signature that does not verify under
# the key's own public half, or a .sig that is not 64 bytes all abort, so a release
# never publishes an unsigned or mis-signed helper. The key is written to a 0600 file in
# a temp dir that a trap removes; it is never printed or passed in argv. The public half
# is written to OUT_DIR/hlctrl-priv-release-key.pub, published beside the binary: one
# line, the standard base64 of the raw 32-byte Ed25519 public key, exactly the encoding
# of the node policy's update.public_key and the Ansible role's hlctrl_priv_public_key.
# It is also printed as a notice so the run shows which key signed.
#
# Inputs (env):
#   SIGNING_KEY  PKCS#8 PEM ed25519 private key (secrets.HLCTRL_SIGNING_KEY)
#   OUT_DIR      the staging dir (default: dist/hlctrl-priv)
set -euo pipefail
shopt -s inherit_errexit

out_dir="${OUT_DIR:-dist/hlctrl-priv}"
name=hlctrl-priv-x86_64-unknown-linux-musl
bin="${out_dir}/${name}"

if [[ -z "${SIGNING_KEY:-}" ]]; then
  echo "::error::SIGNING_KEY is empty: set the HLCTRL_SIGNING_KEY secret. A release does not publish an unsigned hlctrl-priv."
  exit 1
fi
if [[ ! -f "$bin" ]]; then
  echo "::error::${bin} is missing; run fetch-tested-priv.sh first"
  exit 1
fi

ossl_version=$(openssl version) || {
  echo "::error::openssl is not installed"
  exit 1
}
if ! [[ "$ossl_version" =~ ^OpenSSL\ ([0-9]+)\. ]] || ((BASH_REMATCH[1] < 3)); then
  echo "::error::OpenSSL 3 or newer is required (pkeyutl -rawin); found '${ossl_version}'"
  exit 1
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
umask 077
key="${tmp}/key.pem"
printf '%s\n' "$SIGNING_KEY" >"$key"
chmod 0600 "$key"

pub="${tmp}/pub.pem"
if ! openssl pkey -in "$key" -pubout -out "$pub" 2>/dev/null; then
  echo "::error::SIGNING_KEY is not a readable PKCS#8 PEM private key"
  exit 1
fi
if ! openssl pkey -in "$key" -noout -text 2>/dev/null | grep -q '^ED25519 Private-Key'; then
  echo "::error::SIGNING_KEY is not an ed25519 key"
  exit 1
fi

rm -f "${bin}.sig"
openssl pkeyutl -sign -rawin -inkey "$key" -in "$bin" -out "${bin}.sig"

size=$(wc -c <"${bin}.sig" | tr -d ' ')
if [[ "$size" != 64 ]]; then
  echo "::error::${name}.sig is ${size} bytes, expected 64"
  exit 1
fi
openssl pkeyutl -verify -rawin -pubin -inkey "$pub" -in "$bin" -sigfile "${bin}.sig" >/dev/null

# The raw key is the last 32 bytes of the DER SubjectPublicKeyInfo.
raw_pub=$(openssl pkey -pubin -in "$pub" -outform DER | tail -c 32 | base64 -w0)
if ! [[ "$raw_pub" =~ ^[A-Za-z0-9+/]{43}=$ ]]; then
  echo "::error::the public key did not encode to 44 characters of base64: '${raw_pub}'"
  exit 1
fi
printf '%s\n' "$raw_pub" >"${out_dir}/hlctrl-priv-release-key.pub"
chmod 0644 "${out_dir}/hlctrl-priv-release-key.pub"
echo "::notice::signed ${name} with ed25519 public key (base64, raw 32 bytes): ${raw_pub}"
