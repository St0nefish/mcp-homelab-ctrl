#!/usr/bin/env bash
# Builds, smoke-tests and publishes the image of one git tree as `:tree-<tree>` — the
# only tag that says "this exact tree passed". Called by ci.yml `ci-slow` (the merge of a
# PR onto master) and by master.yml's fallback (a merge commit whose tree nobody tested).
#
#   :tree-<tree> already exists  re-run: prints its digest, builds nothing
#   :src-<key> exists            the tree's hlctrl-mcp inputs (image-src-key.sh) are those of
#                                an image already built and tested: relabel-image.sh pushes
#                                that image with this tree's revision label as :build-<tree>
#                                (seconds, no compile), which is smoke-tested like a build
#   otherwise                    build-image.sh push :build-<tree> (staging), smoke-test that
#                                digest, then retag it :tree-<tree> (retag-image.sh), and
#                                :src-<key> too when no image holds that key yet
#   Any doubt (no key, a registry error, a failed relabel) builds from source.
#   INITIALISED != true          an uninitialised template copy, whose image name is the
#                                template's: build into the local daemon, smoke-test,
#                                push nothing, print no digest
#
# ci.yml builds and promotes in two jobs, so the image build runs beside the tests and the
# VM suite while :tree- is still only put on a tree every one of them passed:
#
#   --stage    everything above up to and including the smoke test; leaves the digest
#              under :build-<tree> and prints it (an existing :tree-<tree> short-circuits
#              as above)
#   --promote  retags the staged digest :tree-<tree> (a no-op when :tree-<tree> exists);
#              takes the digest as a fourth argument and builds nothing
#
# The checkout must BE that tree (HEAD^{tree} == <tree>), and the registry login done.
# Usage: build-tested-image.sh [--stage|--promote] <image> <tree> <version> [<digest>]
# Env: REUSED=true on --promote when the staged image was a reuse (its :src- tag is the
#   original, so this one does not take it).
# Outputs (stdout, and $GITHUB_OUTPUT when set): digest (empty when nothing was pushed);
#   with --stage/all also reused (true when the image is a relabelled earlier one).
set -euo pipefail
shopt -s inherit_errexit

here=$(dirname "${BASH_SOURCE[0]}")
# shellcheck source=.gitea/scripts/lib/registry.sh
source "${here}/lib/registry.sh"

usage="usage: build-tested-image.sh [--stage|--promote] <image> <tree> <version> [<digest>]"
phase=all
case "${1:-}" in
  --stage | --promote)
    phase=${1#--}
    shift
    ;;
esac
image=${1:?$usage}
tree=${2:?$usage}
version=${3:?$usage}
staged=${4:-}
if [[ "$phase" == promote ]]; then
  : "${staged:?${usage}}"
elif [[ -n "$staged" ]]; then
  echo "::error::only --promote takes a digest. ${usage}"
  exit 2
fi

if [[ "$(git rev-parse 'HEAD^{tree}')" != "$tree" ]]; then
  echo "::error::the checkout's tree is $(git rev-parse 'HEAD^{tree}'), not ${tree}; refusing to build a different tree."
  exit 1
fi

emit() { echo "digest=$1" | tee -a "${GITHUB_OUTPUT:-/dev/null}"; }
emit_reused() { echo "reused=$1" | tee -a "${GITHUB_OUTPUT:-/dev/null}"; }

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

reused=false
if [[ "$phase" != promote ]]; then
  src_key=$("${here}/image-src-key.sh" HEAD || true)
  base=""
  if [[ -n "$src_key" ]]; then
    base=$(registry_digest "${image}:src-${src_key}" || true)
  fi
  if [[ "$base" =~ ^sha256:[0-9a-f]{64}$ ]]; then
    echo "${image}:src-${src_key} exists (${base}): hlctrl-mcp's inputs are unchanged since that image, relabelling it instead of compiling."
    if "${here}/relabel-image.sh" "$image" "$base" "build-${tree}" "$tree"; then
      reused=true
    else
      echo "::warning::relabelling ${base} failed; building from source."
    fi
  fi
  if [[ "$reused" != true ]]; then
    "${here}/build-image.sh" push "$image" "build-${tree}" "$tree"
  fi
  digest=$(registry_digest "${image}:build-${tree}")
  if [[ ! "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]; then
    echo "::error::${image}:build-${tree} resolved to no usable digest: '${digest}'"
    exit 1
  fi
  "${here}/smoke-test-image.sh" "${image}@${digest}" "$version" "$tree"
  if [[ "$phase" == stage ]]; then
    emit_reused "$reused"
    emit "$digest"
    exit 0
  fi
else
  digest=$staged
  reused=${REUSED:-false}
fi

tags=("tree-${tree}")
# An image built from source becomes the source of later reuses of its key. A reused one
# does not: its :src- tag already names the original, and chains of relabels stay out.
if [[ "$reused" != true ]]; then
  src_key=$("${here}/image-src-key.sh" HEAD || true)
  if [[ -n "$src_key" && -z "$(registry_digest "${image}:src-${src_key}" || true)" ]]; then
    tags+=("src-${src_key}")
  fi
fi
"${here}/retag-image.sh" "$image" "$digest" "${tags[@]}"
[[ "$phase" == all ]] && emit_reused "$reused"
emit "$digest"
