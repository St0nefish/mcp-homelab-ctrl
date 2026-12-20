#!/usr/bin/env bash
# The provenance of the tested node helper: the artifact `hlctrl-priv-<tree>` that
# checks.yml's `vm` job uploads after the VM suite passed with it installed. release.yml
# signs those bytes with the release key, and the helper runs as root on every node, so
# an artifact is accepted only when ALL of these hold:
#
#   - its name is exactly hlctrl-priv-<tree> and it has not expired;
#   - the run that produced it belongs to this repository, and its head repository is this
#     repository (never a fork's run);
#   - that run is this repository's own .github/workflows/slow.yml (workflow_dispatch) or
#     .github/workflows/master.yml (push or workflow_dispatch), on branch master.
#
# master.yml `verified` pins the accepted artifact's id in the `verified` status
# ("... helper <id>"); release.yml re-checks that id and downloads only it.
#
# Usage:
#   tested-helper.sh find <tree>         the id of the newest acceptable artifact for <tree>
#                                        on stdout, or nothing
#   tested-helper.sh check <id> <tree>   exit 0 and print the producing run's id when
#                                        artifact <id> is acceptable for <tree>; else exit 1
# Env: GH_TOKEN (actions: read), GITHUB_REPOSITORY. Needs gh and jq.
set -euo pipefail
shopt -s inherit_errexit

: "${GITHUB_REPOSITORY:?}"
sha_re='^[0-9a-f]{40}$'

# check <id> <tree>: prints the run id; the reason for a refusal goes to stderr.
check() {
  local id=$1 tree=$2 art run_id run
  [[ "$id" =~ ^[0-9]+$ ]] || {
    echo "::error::artifact id '${id}' is not a number" >&2
    return 1
  }
  art=$(gh api "repos/${GITHUB_REPOSITORY}/actions/artifacts/${id}") || {
    echo "::error::artifact ${id} not found" >&2
    return 1
  }
  run_id=$(jq -r --arg name "hlctrl-priv-${tree}" \
    'select(.name == $name and .expired == false) | .workflow_run.id // empty' <<<"$art")
  [[ "$run_id" =~ ^[0-9]+$ ]] || {
    echo "::error::artifact ${id} is not an unexpired hlctrl-priv-${tree}" >&2
    return 1
  }
  run=$(gh api "repos/${GITHUB_REPOSITORY}/actions/runs/${run_id}")
  if ! jq -e --arg repo "$GITHUB_REPOSITORY" '
      .repository.full_name == $repo
      and (.head_repository.full_name // "") == $repo
      and .head_branch == "master"
      and ((.path == ".github/workflows/slow.yml" and .event == "workflow_dispatch")
        or (.path == ".github/workflows/master.yml" and (.event == "push" or .event == "workflow_dispatch")))' \
    <<<"$run" >/dev/null; then
    echo "::error::artifact ${id} comes from run ${run_id} ($(jq -r '"\(.path) \(.event) on \(.head_branch) of \(.head_repository.full_name // "?")"' <<<"$run")), not from this repository's slow.yml or master.yml on master" >&2
    return 1
  fi
  echo "$run_id"
}

cmd=${1:-}
case "$cmd" in
  find)
    tree=${2:-}
    [[ "$tree" =~ $sha_re ]] || {
      echo "::error::usage: tested-helper.sh find <tree> (got '${tree}')" >&2
      exit 1
    }
    # Newest first; the first that passes the check wins.
    gh api --paginate "repos/${GITHUB_REPOSITORY}/actions/artifacts?name=hlctrl-priv-${tree}&per_page=100" |
      jq -rs '[.[].artifacts[] | select(.expired == false)] | sort_by(.created_at) | reverse | .[].id' |
      while read -r id; do
        if check "$id" "$tree" >/dev/null 2>&1; then
          echo "$id"
          break
        fi
      done
    ;;
  check)
    id=${2:-} tree=${3:-}
    [[ "$tree" =~ $sha_re ]] || {
      echo "::error::usage: tested-helper.sh check <id> <tree> (got '${tree}')" >&2
      exit 1
    }
    check "$id" "$tree"
    ;;
  *)
    echo "usage: tested-helper.sh find <tree> | check <id> <tree>" >&2
    exit 1
    ;;
esac
