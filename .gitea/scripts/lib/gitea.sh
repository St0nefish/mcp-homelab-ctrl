# shellcheck shell=bash
# Gitea REST helpers shared by the pipeline scripts. Source it; needs curl and jq.
# Inputs (env): GITEA_TOKEN (a user's token; ci-bot in CI), GITHUB_SERVER_URL,
# GITHUB_REPOSITORY (both set by Gitea Actions).

# shellcheck source=.gitea/scripts/lib/curl-auth.sh
source "$(dirname "${BASH_SOURCE[0]}")/curl-auth.sh"

# gitea_api <method> <path> [json body]
#   <path> is relative to /api/v1/repos/<owner>/<repo>/, or absolute when it starts with
#   /api/. Prints the response body; returns 1 on a transport error or any non-2xx
#   answer (printed to stderr), so a caller under `set -e` fails closed.
gitea_api() {
  local method=$1 path=$2 body=${3:-} url out code
  : "${GITEA_TOKEN:?GITEA_TOKEN is required}" "${GITHUB_SERVER_URL:?}" "${GITHUB_REPOSITORY:?}"
  if [[ "$path" == /api/* ]]; then
    url="${GITHUB_SERVER_URL%/}${path}"
  else
    url="${GITHUB_SERVER_URL%/}/api/v1/repos/${GITHUB_REPOSITORY}/${path#/}"
  fi
  out=$(mktemp)
  local -a args=(-sS -o "$out" -w '%{http_code}' --max-time 60 -X "$method")
  if [[ -n "$body" ]]; then
    args+=(-H 'Content-Type: application/json' --data "$body")
  fi
  if ! code=$(curl_auth "token ${GITEA_TOKEN}" "${args[@]}" "$url"); then
    rm -f "$out"
    echo "::error::${method} ${url}: transport error" >&2
    return 1
  fi
  if [[ "$code" != 2* ]]; then
    echo "::error::${method} ${url}: HTTP ${code}: $(head -c 500 "$out")" >&2
    rm -f "$out"
    return 1
  fi
  cat "$out"
  rm -f "$out"
}

# gitea_paged <path>
#   Every element of a paginated array endpoint, as one JSON array (50 per page).
gitea_paged() {
  local path=$1 sep='?' page=1 acc='[]' chunk
  [[ "$path" == *\?* ]] && sep='&'
  while :; do
    chunk=$(gitea_api GET "${path}${sep}limit=50&page=${page}") || return 1
    [[ "$(jq 'length' <<<"$chunk")" -gt 0 ]] || break
    acc=$(jq -c --argjson c "$chunk" '. + $c' <<<"$acc")
    page=$((page + 1))
    if ((page > 100)); then
      echo "::error::${path}: more than 100 pages" >&2
      return 1
    fi
  done
  printf '%s\n' "$acc"
}

# commit_status <sha> <context>
#   The current state (success, failure, pending, error, warning) of <context> on <sha>,
#   or nothing when the commit has no such status.
commit_status() {
  local combined
  combined=$(gitea_api GET "commits/$1/status") || return 1
  jq -r --arg c "$2" '[.statuses[]? | select(.context == $c)] | last | .status // empty' <<<"$combined"
}

# post_commit_status <sha> <context> <state> <description> [target url]
post_commit_status() {
  local body
  body=$(jq -nc --arg c "$2" --arg s "$3" --arg d "$4" --arg u "${5:-}" \
    '{context: $c, state: $s, description: $d} + (if $u == "" then {} else {target_url: $u} end)')
  gitea_api POST "statuses/$1" "$body" >/dev/null
}

# gitea_arm_merge <pr number>
#   Arms the forge's native auto-merge ("merge when checks succeed") on a PR: a merge commit
#   titled "<PR title> (#<n>)", the head branch deleted. Arming is not a trust signal: the
#   required checks, merge-gate included, decide when it fires. Returns 1 when the forge
#   refuses (an already scheduled merge answers 4xx too), so a caller that must not fail on
#   it writes `gitea_arm_merge N || echo "::warning::..."`.
gitea_arm_merge() {
  local pr=$1 title
  title=$(gitea_api GET "pulls/${pr}" | jq -r .title) || return 1
  [[ -n "$title" && "$title" != null ]] || {
    echo "::error::PR #${pr} has no title" >&2
    return 1
  }
  gitea_api POST "pulls/${pr}/merge" "$(jq -nc --arg t "${title} (#${pr})" \
    '{Do: "merge", MergeTitleField: $t, delete_branch_after_merge: true, merge_when_checks_succeed: true}')" >/dev/null
}
