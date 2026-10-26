#!/usr/bin/env bash
# Fails when a workspace crate that `hlctrl-mcp` is built from is missing from
# image-src-key.sh's IMAGE_INPUTS. An omitted crate would let a tree that changed it reuse
# an older image: a stale binary under a new tree's label. Extra entries are harmless (they
# only cost a rebuild).
#
# Needs cargo and the workspace's dependencies resolved (run it after the build steps).
set -euo pipefail
shopt -s inherit_errexit

# shellcheck source=.gitea/scripts/image-src-key.sh
source "$(dirname "${BASH_SOURCE[0]}")/image-src-key.sh"

root=$(pwd)
# Workspace members (they print as `name vX.Y.Z (/abs/path)`) in the normal and build
# dependency closure of hlctrl-mcp, for every target.
closure=$(cargo tree --locked -p hlctrl-mcp --target all -e normal,build --prefix none -f '{p}' |
  sed -n "s|.* (${root}/\\(crates/[^)]*\\))\$|\\1|p" | sort -u)
if [[ -z "$closure" ]]; then
  echo "::error::could not read the workspace crates hlctrl-mcp depends on from cargo tree"
  exit 1
fi

rc=0
while read -r dir; do
  found=false
  for input in "${IMAGE_INPUTS[@]}"; do
    [[ "$input" == "$dir" ]] && found=true
  done
  if [[ "$found" != true ]]; then
    echo "::error::${dir} is in hlctrl-mcp's dependency closure but not in IMAGE_INPUTS (.gitea/scripts/image-src-key.sh)"
    rc=1
  fi
done <<<"$closure"
[[ "$rc" -eq 0 ]] && echo "image inputs cover: $(tr '\n' ' ' <<<"$closure")"
exit "$rc"
