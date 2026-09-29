#!/usr/bin/env bash
# Smoke-tests a release image. dev.yaml runs it on every image it builds, after the push to
# the staging tag and before any tag that is read gets added.
#
# Usage:
#   smoke-test-image.sh mcp    <image ref> [expected short sha]
#   smoke-test-image.sh deploy <image ref>
# (the image is pulled by `docker run` if not present)
#
# mcp — starts `hlctrl-mcp` with nothing but a throwaway static bearer token
#   (HOMELAB_MCP_TOKEN; with it set the server binds 0.0.0.0:8080 and enforces auth) and
#   HL_DATA_REPO pointing at a path that does not exist. Neither a data repo, an SSH key,
#   an inventory, a secret backend nor OAuth is needed to start: those are reported as
#   degraded in the /healthz body or fail per tool call. Asserts:
#   - GET /healthz is 200 with a JSON body whose `version` is non-empty and, when an
#     expected short sha is given, whose `sha` equals it (the HLCTRL_MCP_GIT_SHA build
#     arg made it into the image).
#   - POST /mcp with no token, and with a wrong one, is 401.
#   - POST /mcp `initialize` with the token is 200.
# deploy — `hlctrl-deploy --help` exits 0 and names the binary, and the runtime tools the
#   deploy engine shells out to (ssh, rsync, git, git-crypt, docker compose) are present.
#
# Networking: the runner may itself be a container driving the host's Docker daemon, where
# a published port lands on the host's loopback, not the runner's. So nothing is published:
# every probe runs `curl` inside the app container itself (the mcp image ships curl) against
# its own loopback.
#
# Needs: docker, jq. The container is named per run and removed by a trap.
set -euo pipefail
shopt -s inherit_errexit

kind=${1:?usage: smoke-test-image.sh <mcp|deploy> <image ref> [expected short sha]}
image=${2:?usage: smoke-test-image.sh <mcp|deploy> <image ref> [expected short sha]}
expected_sha=${3:-}
name="hlctrl-smoke-${kind}-${GITHUB_RUN_ID:-local}-$$"
body=$(mktemp)
code=000

cleanup() {
  docker rm -f "$name" >/dev/null 2>&1 || true
  rm -f "$body"
}
trap cleanup EXIT

fail() {
  echo "::error::smoke test of ${image}: $*"
  echo "--- container logs (last 100 lines) ---"
  docker logs "$name" 2>&1 | tail -n 100 || true
  exit 1
}

smoke_deploy() {
  local out
  out=$(docker run --rm --name "$name" "$image" --help 2>&1) ||
    fail "hlctrl-deploy --help exited non-zero: ${out}"
  grep -q 'hlctrl-deploy' <<<"$out" || fail "hlctrl-deploy --help does not name the binary: ${out}"
  echo "ok: hlctrl-deploy --help"

  out=$(docker run --rm --name "$name" --entrypoint sh "$image" -c \
    'for t in ssh rsync git git-crypt docker; do command -v "$t" >/dev/null || { echo "missing: $t"; exit 1; }; done; docker compose version' 2>&1) ||
    fail "runtime tools check failed: ${out}"
  echo "ok: runtime tools present (${out})"
}

# Runs curl inside the app container. Leaves the body in $body (file) and the status in
# $code ("000" when curl could not connect or the exec failed).
request() {
  local out
  out=$(docker exec "$name" curl -s --max-time 10 -w '\n%{http_code}' "$@" 2>/dev/null || true)
  if [[ "$out" == *$'\n'* ]]; then
    code=${out##*$'\n'}
    printf '%s' "${out%$'\n'*}" >"$body"
  else
    code=${out:-000}
    : >"$body"
  fi
}

smoke_mcp() {
  local token base init
  token=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
  base="http://127.0.0.1:8080"

  docker run -d --name "$name" \
    -e HOMELAB_MCP_TOKEN="$token" \
    -e HL_DATA_REPO=/nonexistent/homelab-admin \
    "$image" >/dev/null || fail "docker run failed"

  for _ in $(seq 1 60); do
    if [[ "$(docker inspect -f '{{.State.Running}}' "$name")" != "true" ]]; then
      fail "container exited before serving /healthz"
    fi
    request "${base}/healthz"
    [[ "$code" == "200" ]] && break
    sleep 1
  done
  [[ "$code" == "200" ]] || fail "/healthz did not return 200 within 60s (last status ${code})"
  jq -e '(.version | type == "string" and length > 0)' "$body" >/dev/null ||
    fail "/healthz body has no version: $(cat "$body")"
  if [[ -n "$expected_sha" ]]; then
    jq -e --arg sha "$expected_sha" '.sha == $sha' "$body" >/dev/null ||
      fail "/healthz sha is not ${expected_sha}: $(cat "$body")"
  fi
  echo "ok: /healthz 200 $(cat "$body")"

  init='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"smoke-test","version":"0"}}}'
  post_mcp() {
    request "${base}/mcp" -X POST \
      -H 'Content-Type: application/json' \
      -H 'Accept: application/json, text/event-stream' \
      "$@" --data "$init"
  }

  post_mcp
  [[ "$code" == "401" ]] || fail "POST /mcp without a token returned ${code}, expected 401"
  echo "ok: POST /mcp without a token -> 401"

  post_mcp -H "Authorization: Bearer not-the-token-${token}"
  [[ "$code" == "401" ]] || fail "POST /mcp with a wrong token returned ${code}, expected 401"
  echo "ok: POST /mcp with a wrong token -> 401"

  post_mcp -H "Authorization: Bearer ${token}"
  [[ "$code" == "200" ]] ||
    fail "POST /mcp initialize with the token returned ${code}, expected 200: $(head -c 500 "$body")"
  echo "ok: POST /mcp initialize with the token -> 200"
}

case "$kind" in
  mcp) smoke_mcp ;;
  deploy) smoke_deploy ;;
  *)
    echo "::error::smoke-test-image.sh: unknown image kind '${kind}' (mcp|deploy)"
    exit 2
    ;;
esac

echo "smoke test passed: ${image}"
