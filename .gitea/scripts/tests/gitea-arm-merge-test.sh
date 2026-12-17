#!/usr/bin/env bash
# Tests lib/gitea.sh gitea_arm_merge against a stub curl: it reads the PR title, then POSTs
# pulls/<n>/merge with a merge commit titled "<title> (#<n>)", the branch deleted and
# merge_when_checks_succeed true (native auto-merge); a refused schedule returns non-zero.
# No network. Exits 1 if a case fails.
set -euo pipefail
shopt -s inherit_errexit

here=$(dirname "${BASH_SOURCE[0]}")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# The stub answers GET with a title; a POST gets $STUB_POST_CODE (default 200). Each call is logged.
cat >"${work}/curl" <<'STUB'
#!/usr/bin/env bash
out="" method=GET body="" url=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out=$2; shift ;;
    -X) method=$2; shift ;;
    --data) body=$2; shift ;;
    -w | --max-time | -H | -K) shift ;;
    http*) url=$1 ;;
  esac
  shift
done
echo "${method} ${url} ${body}" >>"${STUB_LOG}"
if [ "${method}" = GET ]; then echo '{"title":"fix: a thing"}' >"${out}"; else echo '{}' >"${out}"; fi
if [ "${method}" = POST ]; then printf '%s' "${STUB_POST_CODE:-200}"; else printf 200; fi
STUB
chmod +x "${work}/curl"

export STUB_LOG="${work}/log" PATH="${work}:${PATH}"
export GITEA_TOKEN=t GITHUB_SERVER_URL=https://git.example GITHUB_REPOSITORY=own/repo
# shellcheck source=.gitea/scripts/lib/gitea.sh
source "${here}/../lib/gitea.sh"

fail() {
  echo "FAIL: $1"
  exit 1
}

: >"$STUB_LOG"
gitea_arm_merge 7 || fail "arming a PR returned non-zero"
[[ "$(sed -n 1p "$STUB_LOG")" == "GET https://git.example/api/v1/repos/own/repo/pulls/7 " ]] || fail "did not read the PR first"
post=$(sed -n 2p "$STUB_LOG")
[[ "$post" == "POST https://git.example/api/v1/repos/own/repo/pulls/7/merge "* ]] || fail "no POST to pulls/7/merge: ${post}"
body=${post#* * }
[[ "$(jq -r '.Do' <<<"$body")" == merge ]] || fail "Do is not merge"
[[ "$(jq -r '.MergeTitleField' <<<"$body")" == "fix: a thing (#7)" ]] || fail "wrong merge title"
[[ "$(jq -r '.merge_when_checks_succeed' <<<"$body")" == true ]] || fail "not scheduled on checks"
[[ "$(jq -r '.delete_branch_after_merge' <<<"$body")" == true ]] || fail "branch not deleted after merge"
echo "ok: armed with the merge title and merge_when_checks_succeed"

rc=0
STUB_POST_CODE=405 gitea_arm_merge 7 2>/dev/null || rc=$?
[[ "$rc" -ne 0 ]] || fail "a refused schedule returned zero"
echo "ok: a refusal returns non-zero"
