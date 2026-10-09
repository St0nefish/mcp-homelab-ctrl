#!/usr/bin/env bash
# Merges a PR head onto a pinned master commit, deterministically, in the current
# checkout, and prints the merge's tree hash. ci.yml `ci-slow` tests exactly this tree and
# names its image `:tree-<tree>`; Gitea's merge commit of the same head onto the same
# master has the same tree, which is how master.yml finds the tested image for a merge
# commit without rebuilding.
#
# Fixed author, committer, dates and message make the commit reproducible too. Signing,
# hooks, autocrlf and rerere are off, so a recorded resolution can never replay silently.
#
# Usage: merge-tree.sh <base-sha> <head-sha>   (full 40-hex shas, both in the clone)
# Leaves HEAD detached at the merge commit; diagnostics go to stderr.
# Exit 2: the head does not merge cleanly onto base (a conflict). Other non-zero: error.
#
# DESTRUCTIVE to the working copy (hard reset, clean): run it in a CI checkout only.
set -euo pipefail
shopt -s inherit_errexit

# Everything in main(): the merge below can rewrite this very file when the PR edits it,
# and bash reads a script as it runs it.
main() {
  local base=${1:-} head=${2:-} sha_re='^[0-9a-f]{40}$'
  if [[ ! "$base" =~ $sha_re || ! "$head" =~ $sha_re ]]; then
    echo "::error::usage: merge-tree.sh <base-sha> <head-sha> (got '${base}' '${head}')" >&2
    exit 1
  fi
  local sha
  for sha in "$base" "$head"; do
    git cat-file -e "${sha}^{commit}" 2>/dev/null || {
      echo "::error::commit ${sha} is not in this clone" >&2
      exit 1
    }
  done

  git merge --abort >/dev/null 2>&1 || true
  git reset --quiet --hard
  git clean -ffdxq
  git checkout --quiet --force --detach "$base"

  local -a det=(-c commit.gpgsign=false -c core.hooksPath=/dev/null -c core.autocrlf=false
    -c rerere.enabled=false -c merge.renames=true)
  export GIT_AUTHOR_NAME="ci-slow" GIT_AUTHOR_EMAIL="ci-slow@invalid"
  export GIT_COMMITTER_NAME="ci-slow" GIT_COMMITTER_EMAIL="ci-slow@invalid"
  export GIT_AUTHOR_DATE="@0 +0000" GIT_COMMITTER_DATE="@0 +0000"

  if ! git "${det[@]}" merge --no-ff --no-edit --quiet -m "ci-slow: merge ${head} onto ${base}" "$head" >&2; then
    echo "::error::${head} does not merge cleanly onto ${base} (conflict):" >&2
    git diff --name-only --diff-filter=U >&2 || true
    git merge --abort >/dev/null 2>&1 || git reset --quiet --hard
    exit 2
  fi
  local tree
  tree=$(git rev-parse 'HEAD^{tree}')
  echo "merge of ${head} onto ${base}: commit $(git rev-parse HEAD), tree ${tree}" >&2
  echo "$tree"
}

main "$@"
