#!/usr/bin/env bash
# Tests check-action-pins.sh on canned workflow files in a throwaway git repository: a
# floating tag, a short SHA, a branch ref and a SHA without a comment are refused; an exact
# release tag, a commented full SHA, a local action and a ci-tools action by URL at an exact tag
# or at a commented full SHA are accepted (any other URL, or a URL at a floating ref or an
# uncommented SHA, is refused). Run from anywhere; exits 1
# if a case fails.
set -euo pipefail
shopt -s inherit_errexit

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)
script="${root}/.gitea/scripts/check-action-pins.sh"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

sha=0123456789abcdef0123456789abcdef01234567

# check <name> <expected: pass|fail> <uses line>: writes one workflow with that step.
check() {
  local name=$1 expect=$2 line=$3 rc=0
  local repo="${work}/${name}"
  mkdir -p "${repo}/.gitea/workflows"
  printf 'jobs:\n  j:\n    steps:\n      %s\n' "$line" >"${repo}/.gitea/workflows/w.yml"
  git -C "$repo" init -q
  git -C "$repo" add .gitea/workflows/w.yml
  (cd "$repo" && "$script") >/dev/null 2>&1 || rc=$?
  if [[ "$expect" == pass && "$rc" -ne 0 ]] || [[ "$expect" == fail && "$rc" -eq 0 ]]; then
    echo "FAIL: ${name}: expected ${expect}, exit ${rc}"
    exit 1
  fi
  echo "ok: ${name}"
}

check floating-tag fail "- uses: actions/checkout@v4"
check short-sha fail "- uses: actions/checkout@0123456 # v4"
check no-comment fail "- uses: actions/checkout@${sha}"
check branch-ref fail "- uses: actions/checkout@main # latest"
check floating-minor fail "- uses: actions/checkout@v4.4"
check exact-tag pass "- uses: actions/checkout@v4.4.0"
check exact-tag-subpath pass "- uses: owner/repo/sub/path@v1.2.3"
check pinned pass "- uses: actions/checkout@${sha} # v4.4.0"
check pinned-subpath pass "- uses: owner/repo/sub/path@${sha} # v1.0.0"
check local-action pass "- uses: ./.gitea/actions/thing"
check url-exact-tag pass "- uses: https://github.com/owner/ci-tools/actions/image-build@v0.5.0"
check url-exact-tag-comment pass "- uses: https://github.com/owner/ci-tools/actions/retag-image@v0.5.0 # shared"
check url-floating fail "- uses: https://github.com/owner/ci-tools/actions/image-build@v0"
check url-floating-minor fail "- uses: https://github.com/owner/ci-tools/actions/image-build@v0.5"
check url-branch fail "- uses: https://github.com/owner/ci-tools/actions/image-build@master"
check url-sha fail "- uses: https://github.com/owner/ci-tools/actions/image-build@${sha}"
check url-sha-comment pass "- uses: https://github.com/owner/ci-tools/actions/merge-gate@${sha} # master, no tag yet"
check url-short-sha-comment fail "- uses: https://github.com/owner/ci-tools/actions/merge-gate@0123456 # short"
check url-sha-other-repo fail "- uses: https://github.com/owner/other/actions/thing@${sha} # nope"
check url-other-repo fail "- uses: https://github.com/owner/other/actions/thing@v1.2.3"
check url-other-host fail "- uses: https://evil.example/owner/ci-tools/actions/image-build@v0.5.0"
check no-uses pass "- run: echo hi"
