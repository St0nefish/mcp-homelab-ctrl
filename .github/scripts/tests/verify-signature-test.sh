#!/usr/bin/env bash
# Tests packaging/ansible/hlctrl-priv/files/verify-signature.sh, the check the Ansible role
# and update-binary.yml run before installing a downloaded hlctrl-priv: a release signed
# the way sign-priv-binary.sh signs it verifies; anything else is refused. Needs OpenSSL 3.
# Run from anywhere; exits 1 if any case fails. ci.yml `lint` runs it.
set -euo pipefail
shopt -s inherit_errexit

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)
verify="${root}/packaging/ansible/hlctrl-priv/files/verify-signature.sh"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# A release key, a "binary" and its signature, as sign-priv-binary.sh makes them.
openssl genpkey -algorithm ed25519 -out "${work}/key.pem" 2>/dev/null
pub=$(openssl pkey -in "${work}/key.pem" -pubout -outform DER | tail -c 32 | base64 -w0)
head -c 4096 /dev/urandom >"${work}/bin"
openssl pkeyutl -sign -rawin -inkey "${work}/key.pem" -in "${work}/bin" -out "${work}/bin.sig"
openssl genpkey -algorithm ed25519 -out "${work}/other.pem" 2>/dev/null
other=$(openssl pkey -in "${work}/other.pem" -pubout -outform DER | tail -c 32 | base64 -w0)
cp "${work}/bin" "${work}/tampered"
printf 'x' >>"${work}/tampered"
head -c 63 "${work}/bin.sig" >"${work}/short.sig"

failed=0
check() {
  local want=$1 name=$2 rc=0
  shift 2
  "$verify" "$@" >/dev/null 2>&1 || rc=$?
  if [[ "$want" == pass && $rc -ne 0 ]] || [[ "$want" == refuse && $rc -eq 0 ]]; then
    echo "FAIL: ${name}: expected ${want}, got exit ${rc}"
    failed=1
  else
    echo "ok: ${name}"
  fi
}

check pass "a release signed by the key" "${work}/bin" "${work}/bin.sig" "$pub"
check refuse "a binary changed after signing" "${work}/tampered" "${work}/bin.sig" "$pub"
check refuse "a signature by another key" "${work}/bin" "${work}/bin.sig" "$other"
check refuse "a truncated signature" "${work}/bin" "${work}/short.sig" "$pub"
check refuse "a key that is not base64 of 32 bytes" "${work}/bin" "${work}/bin.sig" "${pub%=}"
check refuse "an empty key" "${work}/bin" "${work}/bin.sig" ""
check refuse "a missing signature file" "${work}/bin" "${work}/none.sig" "$pub"

# sign-priv-binary.sh itself: its .sig verifies under the key it publishes as
# hlctrl-priv-release-key.pub, which is one line in the policy's update.public_key form.
rel="${work}/release"
mkdir "$rel"
cp "${work}/bin" "${rel}/hlctrl-priv-x86_64-unknown-linux-musl"
if ! SIGNING_KEY=$(cat "${work}/key.pem") OUT_DIR="$rel" "${root}/.github/scripts/sign-priv-binary.sh" >/dev/null 2>&1; then
  echo "FAIL: sign-priv-binary.sh failed"
  failed=1
fi
published=$(cat "${rel}/hlctrl-priv-release-key.pub" 2>/dev/null || true)
if [[ "$(wc -l <"${rel}/hlctrl-priv-release-key.pub" 2>/dev/null)" == 1 && "$published" == "$pub" ]]; then
  echo "ok: the published release key is the signing key's raw base64, one line"
else
  echo "FAIL: hlctrl-priv-release-key.pub is '${published}', expected '${pub}'"
  failed=1
fi
check pass "a release signed by sign-priv-binary.sh, under its published key" \
  "${rel}/hlctrl-priv-x86_64-unknown-linux-musl" "${rel}/hlctrl-priv-x86_64-unknown-linux-musl.sig" "$published"

exit "$failed"
