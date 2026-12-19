#!/bin/bash
# Verifies a downloaded hlctrl-priv release against its Ed25519 signature before the role
# (tasks/main.yml) or update-binary.yml installs it. Run on the node by
# ansible.builtin.script.
#
#   verify-signature.sh <binary> <signature> <public key>
#
# <signature> is the release's .sig: the raw 64-byte Ed25519 (PureEdDSA) signature over
# the exact bytes of <binary>, as .github/scripts/sign-priv-binary.sh makes it.
# <public key> is the standard base64 of the raw 32-byte public key, the format of the
# policy's update.public_key.
#
# Fails closed (exit 1, reason on stderr): a key that is not 32 bytes of base64, a
# signature that is not 64 bytes, no OpenSSL 3 (pkeyutl -rawin), or a signature that does
# not verify. Exit 0 only when OpenSSL verified it.
set -euo pipefail

die() {
  echo "verify-signature: $*" >&2
  exit 1
}

[[ $# -eq 3 ]] || die "usage: verify-signature.sh <binary> <signature> <public key>"
bin=$1
sig=$2
key=$3

[[ -f "$bin" ]] || die "${bin} is not a file"
[[ -f "$sig" ]] || die "${sig} is not a file"
[[ "$key" =~ ^[A-Za-z0-9+/]{43}=$ ]] || die "the public key is not 44 characters of standard base64"
[[ "$(wc -c <"$sig")" -eq 64 ]] || die "${sig} is not a 64-byte Ed25519 signature"

ossl=$(openssl version 2>/dev/null) || die "openssl is not installed"
if ! [[ "$ossl" =~ ^OpenSSL\ ([0-9]+)\. ]] || ((BASH_REMATCH[1] < 3)); then
  die "OpenSSL 3 or newer is required (pkeyutl -rawin); found '${ossl}'"
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
# SubjectPublicKeyInfo for Ed25519 (RFC 8410): this fixed 12-byte prefix, then the key.
{
  printf '\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00'
  base64 -d <<<"$key"
} >"${tmp}/pub.der"
[[ "$(wc -c <"${tmp}/pub.der")" -eq 44 ]] || die "the public key does not decode to 32 bytes"
openssl pkey -pubin -inform DER -in "${tmp}/pub.der" -out "${tmp}/pub.pem" 2>/dev/null ||
  die "the public key is not an Ed25519 key"

if ! openssl pkeyutl -verify -rawin -pubin -inkey "${tmp}/pub.pem" -in "$bin" -sigfile "$sig" >/dev/null 2>&1; then
  die "the signature of ${bin} does not verify under the release key"
fi
echo "signature of ${bin} verified"
