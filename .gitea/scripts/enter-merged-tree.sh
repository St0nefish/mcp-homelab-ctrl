#!/usr/bin/env bash
# Puts the current checkout on the tree ci.yml `prepare` decided to test: the PR head
# merged onto the pinned master commit (merge-tree.sh), and fails unless that merge has
# the tree `prepare` reported. Every ci.yml job that tests or builds the merged tree
# (`test`, `vm`, `image`, and the `ci-slow` gate that promotes it) starts here, so they
# all act on one tree even though each has its own checkout.
#
# Usage: enter-merged-tree.sh <base-sha> <head-sha> <expected-tree>
#
# merge-tree.sh is run from a copy of the scripts as of the head: the merge rewrites the
# checkout, and a PR that edits .gitea/scripts would otherwise swap the running script.
set -euo pipefail
shopt -s inherit_errexit

# Everything in main(), which ends in `exit`: this file can be rewritten by the merge it
# performs, and bash reads a script as it runs it, so nothing may follow the call.
main() {
  local usage="usage: enter-merged-tree.sh <base-sha> <head-sha> <expected-tree>"
  local base=${1:?$usage} head=${2:?$usage} expected=${3:?$usage}
  local copy tree
  copy=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/ci-scripts.XXXXXX")
  cp -r "$(dirname "${BASH_SOURCE[0]}")/." "$copy"
  tree=$("${copy}/merge-tree.sh" "$base" "$head")
  if [[ "$tree" != "$expected" ]]; then
    echo "::error::merging ${head} onto ${base} gave tree ${tree}, but prepare tested ${expected}."
    exit 1
  fi
  exit 0
}

main "$@"
