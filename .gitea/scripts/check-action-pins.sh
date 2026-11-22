#!/usr/bin/env bash
# Fails if a workflow step uses an action that is not pinned to a full commit SHA with a
# trailing comment saying which release it is (`uses: owner/repo@<40 hex> # vX.Y.Z`; the
# comment's content is not checked, only that it is there). A floating tag (`@v4`) can move
# to attacker code in the jobs that hold secrets, and a PR defines its own workflow, so
# every third-party action is pinned. A local action (`uses: ./path`) is part of the tree
# and needs no pin. This is about CI supply chain, not the homelab image policy.
# Usage: check-action-pins.sh   (from the repository root)
set -euo pipefail
shopt -s inherit_errexit

# Tracked workflow files only; none tracked is nothing to check.
mapfile -d '' files < <(git ls-files -z -- '.gitea/workflows/*.yml' '.gitea/workflows/*.yaml')
if ((${#files[@]} == 0)); then
  echo "ok: no workflow files"
  exit 0
fi

# Every `uses:` line (a step key, with or without the list dash), whatever follows.
uses_re='^[[:space:]]*(-[[:space:]]+)?uses:[[:space:]]'
# The accepted forms: a local path, or owner/repo[/path]@<40 hex> followed by a `# comment`.
local_re='uses:[[:space:]]+\./[^[:space:]]*[[:space:]]*(#.*)?$'
pinned_re='uses:[[:space:]]+[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(/[A-Za-z0-9_./-]+)?@[0-9a-f]{40}[[:space:]]+#[[:space:]]*[^[:space:]].*$'

bad=()
for f in "${files[@]}"; do
  n=0
  while IFS= read -r line || [[ -n "$line" ]]; do
    n=$((n + 1))
    [[ "$line" =~ $uses_re ]] || continue
    [[ "$line" =~ $local_re ]] && continue
    [[ "$line" =~ $pinned_re ]] && continue
    bad+=("${f}:${n}:${line}")
  done <"$f"
done

if ((${#bad[@]} > 0)); then
  echo "::error::Action not pinned to a full commit SHA with a version comment (use owner/repo@<40 hex> # vX.Y.Z):"
  printf '%s\n' "${bad[@]}"
  exit 1
fi
echo "ok: every action is pinned to a full commit SHA"
