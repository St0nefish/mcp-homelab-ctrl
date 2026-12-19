#!/usr/bin/env bash
# Gives a job its own docker client config, so a `docker login` lands in a per-job file
# under the job's temp dir rather than the runner's ~/.docker/config.json, and takes the
# credentials out again when the job ends.
#
#   docker-config.sh setup    makes $RUNNER_TEMP/docker-config.XXXXXX and exports
#                             DOCKER_CONFIG=<it> to the job's later steps ($GITHUB_ENV).
#                             Carries over the runner's docker context (currentContext and
#                             the contexts directory) and CLI plugins (buildx), never its
#                             credentials. Run it before setup-buildx-action, so the
#                             builder is recorded in the same config.
#   docker-config.sh cleanup  `docker logout` of REGISTRY and drops any credentials left in
#                             the file. Run it last, under `if: always()`. The directory
#                             stays (setup-buildx-action's post step reads its builder
#                             record from it) and goes with the job's temp dir.
#
# Inputs (env): RUNNER_TEMP, GITHUB_ENV (setup); DOCKER_CONFIG, REGISTRY (cleanup).
set -euo pipefail
shopt -s inherit_errexit

case "${1:-}" in
  setup)
    : "${RUNNER_TEMP:?}" "${GITHUB_ENV:?}"
    dir=$(mktemp -d "${RUNNER_TEMP%/}/docker-config.XXXXXX")
    chmod 0700 "$dir"
    home_config="${HOME}/.docker"
    for sub in cli-plugins contexts; do
      if [[ -d "${home_config}/${sub}" ]]; then
        ln -s "${home_config}/${sub}" "${dir}/${sub}"
      fi
    done
    context=""
    if [[ -f "${home_config}/config.json" ]]; then
      context=$(jq -r '.currentContext // empty' "${home_config}/config.json" 2>/dev/null || true)
    fi
    jq -n --arg c "$context" 'if $c == "" then {} else {currentContext: $c} end' >"${dir}/config.json"
    chmod 0600 "${dir}/config.json"
    echo "DOCKER_CONFIG=${dir}" >>"$GITHUB_ENV"
    echo "docker client config for this job: ${dir}"
    ;;
  cleanup)
    : "${DOCKER_CONFIG:?docker-config.sh setup did not run}"
    file="${DOCKER_CONFIG}/config.json"
    if [[ -n "${REGISTRY:-}" ]]; then
      docker logout "$REGISTRY" >/dev/null 2>&1 || true
    fi
    if [[ -f "$file" ]] && jq -e '(.auths // {}) != {}' "$file" >/dev/null 2>&1; then
      jq 'del(.auths)' "$file" >"${file}.tmp"
      mv -f "${file}.tmp" "$file"
    fi
    echo "docker credentials removed from ${DOCKER_CONFIG}"
    ;;
  *)
    echo "usage: docker-config.sh setup|cleanup" >&2
    exit 2
    ;;
esac
