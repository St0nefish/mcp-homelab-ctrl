#!/usr/bin/env bash
# Decides what master.yml does for one master commit. First match wins:
#
#   tag      `:sha-<commit>` exists (a re-run: re-apply its tags to THAT digest), or
#            `:tree-<commit's tree>` exists (ci-slow built and tested exactly this tree
#            before the merge): no build, no tests
#   build    a code path changed from the first parent (code-paths.sh) and no tested
#            image exists: the FALLBACK — the merged tree is one nobody tested (master
#            moved after ci-slow, or a merge bypassed the gate). Full tests and a build
#            on the commit before anything is tagged
#   inherit  no code path changed AND the manifest version equals the parent's AND the
#            parent has a tested artifact (image repos: `:sha-<parent>`; no image module:
#            a `verified` status): a docs-only merge reuses its parent's tested build, so
#            "release master's tip" works after a docs merge
#   none     no code path changed and nothing to inherit — e.g. a version-only commit
#            (the roll PR, a hand bump): its version names a build that does not exist
#            yet, so it gets no artifact and releasing it fails closed
#
# Inputs (env): COMMIT (full sha, checked out with full history), IMAGE (empty when the
#   repo has no image module), VERIFIED_CONTEXT, and the lib/gitea.sh inputs (only read
#   without an image module).
# Outputs (stdout, and $GITHUB_OUTPUT when set): mode, digest, tree, reason.
set -euo pipefail
shopt -s inherit_errexit

here=$(dirname "${BASH_SOURCE[0]}")
# shellcheck source=.gitea/scripts/lib/gitea.sh
source "${here}/lib/gitea.sh"

: "${COMMIT:?}"
IMAGE=${IMAGE:-}
if [[ -n "$IMAGE" ]]; then
  # shellcheck source=.gitea/scripts/lib/registry.sh
  source "${here}/lib/registry.sh"
fi
commit=$(git rev-parse --verify "${COMMIT}^{commit}")
tree=$(git rev-parse "${commit}^{tree}")
mode="" digest="" reason=""

if [[ -n "$IMAGE" ]]; then
  sha_digest=$(registry_digest "${IMAGE}:sha-${commit}")
  if [[ -n "$sha_digest" ]]; then
    mode=tag digest=$sha_digest reason=":sha-${commit} exists (a re-run): re-applying its tags"
  else
    tree_digest=$(registry_digest "${IMAGE}:tree-${tree}")
    if [[ -n "$tree_digest" ]]; then
      mode=tag digest=$tree_digest reason=":tree-${tree} is ci-slow's tested build of this exact tree"
    fi
  fi
fi

if [[ -z "$mode" ]]; then
  if ! parent=$(git rev-parse --verify --quiet "${commit}^1"); then
    mode=build reason="root commit"
  elif [[ "$("${here}/code-paths.sh" "$parent" "$commit")" == true ]]; then
    mode=build reason="code changed and no tested image for tree ${tree}: FALLBACK full test + build on the commit"
  elif [[ "$("${here}/manifest-version.sh" "$parent")" != "$("${here}/manifest-version.sh" "$commit")" ]]; then
    mode=none reason="version-only change: no artifact (its version names a build that does not exist yet)"
  elif [[ -n "$IMAGE" ]]; then
    parent_digest=$(registry_digest "${IMAGE}:sha-${parent}")
    if [[ -n "$parent_digest" ]]; then
      mode=inherit digest=$parent_digest reason="no code change, version unchanged: inheriting :sha-${parent}"
    else
      mode=none reason="no code change and the parent ${parent} has no :sha- image to inherit"
    fi
  else
    if [[ "$(commit_status "$parent" "${VERIFIED_CONTEXT:?}")" == success ]]; then
      mode=inherit reason="no code change, version unchanged: inheriting ${VERIFIED_CONTEXT} from ${parent}"
    else
      mode=none reason="no code change and the parent ${parent} is not ${VERIFIED_CONTEXT}"
    fi
  fi
fi

if [[ "$mode" == build ]]; then
  echo "::warning::${commit}: ${reason}"
else
  echo "${commit}: ${reason}"
fi
{
  echo "mode=${mode}"
  echo "digest=${digest}"
  echo "tree=${tree}"
  echo "reason=${reason}"
} | tee -a "${GITHUB_OUTPUT:-/dev/null}"
