#!/usr/bin/env bash
# Tests docker/mcp/entrypoint-lib.sh, the checks the hlctrl-mcp image's entrypoint applies
# to PUID / PGID before it drops root: id validation, the lookup of an id another user or
# group already holds, and the skip/refuse rules of the directory hand-over. Runs without a
# container or root (hlctrl_own is exercised only on directories this user already owns,
# and on a symlink it must refuse). Run from anywhere; exits 1 if any case fails. ci.yml
# `lint` runs it.
set -euo pipefail
shopt -s inherit_errexit

# shellcheck source=docker/mcp/entrypoint-lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/../../../docker/mcp/entrypoint-lib.sh"

failed=0
pass() { echo "ok: $1"; }
fail() {
  echo "FAIL: $1"
  failed=1
}

# expect_id accepted|refused VALUE
expect_id() {
  local want=$1 value=$2 rc=0 err
  err=$(hlctrl_check_id PUID "$value" 2>&1) || rc=$?
  if [[ "$want" == accepted && $rc -eq 0 ]] || [[ "$want" == refused && $rc -ne 0 && -n "$err" ]]; then
    pass "PUID=$(printf '%q' "$value") ${want}"
  else
    fail "PUID=$(printf '%q' "$value"): expected ${want}, got exit ${rc}: ${err}"
  fi
}

for v in 1 9 1000 1500 10001 65533 2147483647; do
  expect_id accepted "$v"
done
for v in '' 0 00 01 007 -1 +1 ' 1' '1 ' 1e3 0x10 1.0 abc 2147483648 4294967296 \
  99999999999 18446744073709551617 $'1500\n' '1500;id' "\$(id)"; do
  expect_id refused "$v"
done

err=$(hlctrl_check_id PGID 0 2>&1) || true
if [[ "$err" == *root* && "$err" == *PGID=0* ]]; then
  pass "PGID=0 refusal names root"
else
  fail "PGID=0 refusal does not name root: ${err}"
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cat >"$tmp/passwd" <<'EOF'
root:x:0:0:root:/root:/bin/sh
nobody:x:65534:65534:nobody:/:/sbin/nologin
hlctrl-mcp:x:10001:10001:hlctrl-mcp:/home/hlctrl-mcp:/sbin/nologin
EOF
cat >"$tmp/group" <<'EOF'
root:x:0:root
users:x:100:
staff:x:100:
hlctrl-mcp:x:10001:
EOF

# expect_taken taken|free FILE ID [HOLDERS]
expect_taken() {
  local want=$1 file=$2 id=$3 holders=${4:-} out rc=0
  out=$(hlctrl_id_taken "$tmp/$file" "$id" hlctrl-mcp) || rc=$?
  if [[ "$want" == free && $rc -ne 0 && -z "$out" ]] ||
    [[ "$want" == taken && $rc -eq 0 && "$(tr '\n' ' ' <<<"$out")" == "$holders" ]]; then
    pass "${file} id ${id} ${want}"
  else
    fail "${file} id ${id}: expected ${want} ${holders}, got exit ${rc}: ${out}"
  fi
}

expect_taken free passwd 10001
expect_taken free passwd 1500
expect_taken taken passwd 65534 "nobody "
expect_taken free group 10001
expect_taken free group 1000
expect_taken taken group 100 "users staff "
expect_taken free group 10

# hlctrl_own: a directory already owned as asked is left alone, a missing one skipped, a
# symlink refused (never followed).
me="$(id -u):$(id -g)"
mkdir "$tmp/owned"
if out=$(hlctrl_own "$tmp/owned" "$(id -u)" "$(id -g)" 2>&1) && [[ -z "$out" ]]; then
  pass "own: a directory owned ${me} is left alone"
else
  fail "own: a directory owned ${me} was not left alone: ${out}"
fi
if hlctrl_own "$tmp/missing" 1500 1500; then
  pass "own: a missing directory is skipped"
else
  fail "own: a missing directory was not skipped"
fi
ln -s "$tmp/owned" "$tmp/link"
if out=$(hlctrl_own "$tmp/link" 1500 1500 2>&1); then
  fail "own: a symlink was accepted"
elif [[ "$out" == *symlink* ]]; then
  pass "own: a symlink is refused"
else
  fail "own: a symlink was refused without saying so: ${out}"
fi

exit "$failed"
