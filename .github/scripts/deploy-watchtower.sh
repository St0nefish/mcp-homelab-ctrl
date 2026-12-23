#!/usr/bin/env bash
# Redeploys hlctrl-mcp through Watchtower and gates on the deployed /healthz.
#
# Watchtower is poked with `async=true` (HTTP 202, no summary), so a slow update or a
# proxy timeout in front of it cannot fail the job; /healthz alone decides whether the
# rollout happened. 401/403 is a configuration error and fails immediately. Any other
# answer (or none) only warns: the request may be waiting on Watchtower's update lock.
#
# Inputs (env):
#   WATCHTOWER_URL, WATCHTOWER_TOKEN  Watchtower /v1/update endpoint and API token;
#                                     either unset -> warn and skip (exit 0)
#   DEPLOY_CONTAINER                  optional; matched as the anchored regex ^name$
#   MCP_IMAGE                         used as image=<MCP_IMAGE>:latest without DEPLOY_CONTAINER
#   DEPLOY_HEALTHZ_URL                optional; unset -> warn that the rollout is unverified, pass
#   SHORT_SHA, VERSION                what /healthz must report (`.sha`, `.version`): the
#                                     promoted image's short tree and the release version
#   DEPLOY_DEADLINE_S / DEPLOY_POLL_S / DEPLOY_REPOKE_S
#                                     seconds; defaults 300 / 5 / 120
set -euo pipefail

# shellcheck source=.github/scripts/lib/curl-auth.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/curl-auth.sh"

WATCHTOWER_URL="${WATCHTOWER_URL:-}"
WATCHTOWER_TOKEN="${WATCHTOWER_TOKEN:-}"
DEPLOY_CONTAINER="${DEPLOY_CONTAINER:-}"
DEPLOY_HEALTHZ_URL="${DEPLOY_HEALTHZ_URL:-}"
deadline_s="${DEPLOY_DEADLINE_S:-300}"
poll_s="${DEPLOY_POLL_S:-5}"
repoke_s="${DEPLOY_REPOKE_S:-120}"

if [ -z "${WATCHTOWER_URL}" ] || [ -z "${WATCHTOWER_TOKEN}" ]; then
  echo "::warning::the WATCHTOWER_URL or WATCHTOWER_TOKEN secret is not set; redeploy skipped. :latest was moved; pull it manually."
  exit 0
fi

if [ -n "${DEPLOY_CONTAINER}" ]; then
  # Watchtower reads container= as a regex: escape the name and anchor it.
  escaped=$(sed -e 's/[][\.^$*+?(){}|/]/\\&/g' <<<"${DEPLOY_CONTAINER}")
  target="container=$(jq -rn --arg v "^${escaped}\$" '$v | @uri')"
else
  : "${MCP_IMAGE:?MCP_IMAGE is required without DEPLOY_CONTAINER}"
  target="image=$(jq -rn --arg v "${MCP_IMAGE}:latest" '$v | @uri')"
fi
url="${WATCHTOWER_URL}?${target}&async=true"

# This repo's logs are public. GitHub masks a secret only as a whole, and curl errors name
# the host alone, so mask the hosts too.
if [ "${GITHUB_ACTIONS:-}" = "true" ]; then
  for u in "${WATCHTOWER_URL}" "${DEPLOY_HEALTHZ_URL}"; do
    host="${u#*://}"
    host="${host%%[:/]*}"
    [ -z "${host}" ] || echo "::add-mask::${host}"
  done
fi

# The parts of a /healthz body that are safe in a public log. The rest names the nodes and
# the state repo's head, so never print the body itself.
health_summary() {
  jq -er 'objects | "status=\(.status) version=\(.version) sha=\(.sha)"' <<<"${1:-null}" 2>/dev/null || echo "no /healthz JSON"
}

# Sends the async poke. Returns 1 only on 401/403; everything else warns and returns 0.
poke() {
  local status rc=0
  status=$(curl_auth "Bearer ${WATCHTOWER_TOKEN}" -sS -o /dev/null -w '%{http_code}' \
    --connect-timeout 10 --max-time 20 -X POST "${url}") || rc=$?
  if [ "${rc}" -ne 0 ]; then
    echo "::warning::Watchtower request failed (curl exit ${rc}); it may be waiting on an update lock, /healthz decides."
    return 0
  fi
  case "${status}" in
    200 | 202) echo "Watchtower accepted the update request (HTTP ${status})." ;;
    401 | 403)
      echo "::error::Watchtower rejected the token (HTTP ${status}); check WATCHTOWER_TOKEN."
      return 1
      ;;
    *) echo "::warning::Watchtower answered HTTP ${status}; /healthz decides." ;;
  esac
}

poke || exit 1

if [ -z "${DEPLOY_HEALTHZ_URL}" ]; then
  echo "::warning::Deploy unverified: the DEPLOY_HEALTHZ_URL secret is not set; Watchtower was poked asynchronously and nothing confirms the rollout."
  exit 0
fi

: "${SHORT_SHA:?}" "${VERSION:?}"

# GET /healthz answers {"status", "version", "sha", "checks"}; `sha` is the 7-character
# HLCTRL_MCP_GIT_SHA build arg baked in, the built tree's short hash (null when unknown). 404/502/503 are expected
# while Traefik drops a container that is starting.
start=$SECONDS
repoked=false
last_status="none"
last_body=""
while :; do
  elapsed=$((SECONDS - start))
  body_file=$(mktemp)
  rc=0
  last_status=$(curl -sS -o "${body_file}" -w '%{http_code}' --connect-timeout 10 --max-time 10 \
    -H 'Cache-Control: no-cache' "${DEPLOY_HEALTHZ_URL}") || rc=$?
  if [ "${rc}" -ne 0 ]; then
    last_status="curl-error-${rc}"
    last_body=""
  else
    last_body=$(<"${body_file}")
  fi
  rm -f "${body_file}"

  if [ "${last_status}" = "200" ] &&
    jq -e --arg sha "${SHORT_SHA}" --arg v "${VERSION}" \
      '.sha == $sha and .version == $v' <<<"${last_body}" >/dev/null 2>&1; then
    if ! jq -e '.status == "ok"' <<<"${last_body}" >/dev/null 2>&1; then
      echo "::warning::Deployed ${VERSION} (${SHORT_SHA}) but /healthz status is not ok (degraded): $(health_summary "${last_body}"). See /healthz for the failing check."
    fi
    echo "Deployed after ${elapsed}s: $(health_summary "${last_body}")"
    exit 0
  fi

  if ((elapsed + poll_s > deadline_s)); then
    echo "::error::${DEPLOY_HEALTHZ_URL} did not report sha ${SHORT_SHA} / version ${VERSION} within ${deadline_s}s. Last answer: HTTP ${last_status}, $(health_summary "${last_body}")"
    exit 1
  fi
  if [ "${repoked}" = false ] && ((elapsed >= repoke_s)); then
    repoked=true
    echo "Not rolled out after ${elapsed}s; poking Watchtower again."
    poke || exit 1
  fi
  echo "Not rolled out yet (HTTP ${last_status}, $(health_summary "${last_body}")); next check in ${poll_s}s."
  sleep "${poll_s}"
done
