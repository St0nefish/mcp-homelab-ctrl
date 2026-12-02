#!/usr/bin/env bash
# Smoke script for the ci-test image (the ci-tools image-build action's smoke script in
# master.yml `build-ci-test-image`): the tools the VM suite's test container runs must start.
#
# Usage: smoke-test-ci-test-image.sh <image ref>
set -euo pipefail
shopt -s inherit_errexit

ref=${1:?usage: smoke-test-ci-test-image.sh <image ref>}
for tool in ssh git curl; do
  case "${tool}" in
    ssh) args=(-V) ;;
    *) args=(--version) ;;
  esac
  docker run --rm --entrypoint "${tool}" "${ref}" "${args[@]}"
done
