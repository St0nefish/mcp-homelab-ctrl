#!/usr/bin/env bash
# Builds, smoke-tests and publishes the image of one git tree as `:tree-<tree>` — the
# only tag that says "this exact tree passed". Called by ci.yml `ci-slow` (the merge of a
# PR onto master) and by master.yml's fallback (a merge commit whose tree nobody tested).
#
#   :tree-<tree> already exists  re-run: prints its digest, builds nothing
#   otherwise                    build-image.sh push :build-<tree> (staging), smoke-test that
#                                digest, then retag it :tree-<tree> (retag-image.sh)
#   INITIALISED != true          an uninitialised template copy, whose image name is the
#                                template's: build into the local daemon, smoke-test,
#                                push nothing, print no digest
#
# The checkout must BE that tree (HEAD^{tree} == <tree>), and the registry login done.
# Usage: build-tested-image.sh <image> <tree> <version>
# Outputs (stdout, and $GITHUB_OUTPUT when set): digest (empty when nothing was pushed).
set -euo pipefail
shopt -s inherit_errexit

here=$(dirname "${BASH_SOURCE[0]}")
# shellcheck source=.gitea/scripts/lib/registry.sh
source "${here}/lib/registry.sh"

usage="usage: build-tested-image.sh <image> <tree> <version>"
image=${1:?$usage}
tree=${2:?$usage}
version=${3:?$usage}

if [[ "$(git rev-parse 'HEAD^{tree}')" != "$tree" ]]; then
  echo "::error::the checkout's tree is $(git rev-parse 'HEAD^{tree}'), not ${tree}; refusing to build a different tree."
  exit 1
fi

emit() { echo "digest=$1" | tee -a "${GITHUB_OUTPUT:-/dev/null}"; }

if [[ "${INITIALISED:-false}" != "true" ]]; then
  echo "::warning::uninitialised template copy: building and smoke-testing locally, pushing nothing."
  local_tag="local-${tree}"
  "${here}/build-image.sh" load "$image" "$local_tag" "$tree"
  "${here}/smoke-test-image.sh" "${image}:${local_tag}" "$version" "$tree"
  docker image rm -f "${image}:${local_tag}" >/dev/null || true
  emit ""
  exit 0
fi

existing=$(registry_digest "${image}:tree-${tree}")
if [[ -n "$existing" ]]; then
  echo "${image}:tree-${tree} already exists (${existing}): this tree was built and tested before."
  emit "$existing"
  exit 0
fi

"${here}/build-image.sh" push "$image" "build-${tree}" "$tree"
digest=$(registry_digest "${image}:build-${tree}")
if [[ ! "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]; then
  echo "::error::${image}:build-${tree} resolved to no usable digest: '${digest}'"
  exit 1
fi
"${here}/smoke-test-image.sh" "${image}@${digest}" "$version" "$tree"
"${here}/retag-image.sh" "$image" "$digest" "tree-${tree}"
emit "$digest"
