#!/usr/bin/env bash
# Fails if a workflow step uses an action by a floating ref. Every third-party action is
# pinned to an exact release tag (`uses: owner/repo@vX.Y.Z`), so a bump is a visible edit
# and a floating major tag (`@v4`) or branch (`@main`) cannot pick up new code unnoticed.
# An action that publishes no release tags (dtolnay/rust-toolchain, which is branch-only) is
# pinned to a full commit SHA with a trailing comment (`@<40 hex> # why`; the comment's
# content is not checked, only that it is there). A local action (`uses: ./path`) is part of
# the tree and needs no pin. The shared ci-tools actions are written as a full URL, as Gitea
# needs (`uses: https://github.com/<owner>/ci-tools/actions/<name>@vX.Y.Z`), and take the same
# exact-tag rule; until ci-tools tags a release of an action, the URL form may instead be pinned to
# a full commit SHA with a trailing comment (`@<40 hex> # why`). This is about CI supply chain,
# not the homelab image policy.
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
# The accepted forms: a local path; owner/repo[/path]@vX.Y.Z (an optional trailing comment);
# owner/repo[/path]@<40 hex> followed by a `# comment`; or a ci-tools action by URL at an
# exact tag, or by URL at a commented full SHA.
local_re='uses:[[:space:]]+\./[^[:space:]]*[[:space:]]*(#.*)?$'
tagged_re='uses:[[:space:]]+[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(/[A-Za-z0-9_./-]+)?@v[0-9]+\.[0-9]+\.[0-9]+[[:space:]]*(#.*)?$'
citools_re='uses:[[:space:]]+https://github\.com/[A-Za-z0-9_.-]+/ci-tools/actions/[A-Za-z0-9_.-]+@v[0-9]+\.[0-9]+\.[0-9]+[[:space:]]*(#.*)?$'
citools_sha_re='uses:[[:space:]]+https://github\.com/[A-Za-z0-9_.-]+/ci-tools/actions/[A-Za-z0-9_.-]+@[0-9a-f]{40}[[:space:]]+#[[:space:]]*[^[:space:]].*$'
pinned_re='uses:[[:space:]]+[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(/[A-Za-z0-9_./-]+)?@[0-9a-f]{40}[[:space:]]+#[[:space:]]*[^[:space:]].*$'

bad=()
for f in "${files[@]}"; do
  n=0
  while IFS= read -r line || [[ -n "$line" ]]; do
    n=$((n + 1))
    [[ "$line" =~ $uses_re ]] || continue
    [[ "$line" =~ $local_re ]] && continue
    [[ "$line" =~ $tagged_re ]] && continue
    [[ "$line" =~ $pinned_re ]] && continue
    [[ "$line" =~ $citools_re ]] && continue
    [[ "$line" =~ $citools_sha_re ]] && continue
    bad+=("${f}:${n}:${line}")
  done <"$f"
done

if ((${#bad[@]} > 0)); then
  echo "::error::Action not pinned (use owner/repo@vX.Y.Z or https://github.com/<owner>/ci-tools/actions/<name>@vX.Y.Z, or owner/repo@<40 hex> # comment (a ci-tools URL too) when it has no release tags):"
  printf '%s\n' "${bad[@]}"
  exit 1
fi
echo "ok: every action is pinned to an exact release tag or a full commit SHA"
