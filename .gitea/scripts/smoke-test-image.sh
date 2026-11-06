#!/usr/bin/env bash
# Smoke-tests the hlctrl-mcp image before any tag a consumer reads is put on it
# (build-tested-image.sh, for ci.yml `ci-slow` and master.yml's fallback), and again on the
# digest a release promotes (release.yml `image`).
#
# Usage:
#   smoke-test-image.sh <image ref> <expected version> <expected revision>
# (the image is pulled by `docker run` if not present; <revision> is the git tree hash the
# image was built from, build-image.sh)
#
# Starts `hlctrl-mcp` with nothing but a throwaway static bearer token
#   (HOMELAB_MCP_TOKEN; with it set the server binds 0.0.0.0:8080 and enforces auth) and
#   HL_STATE_REPO and HL_CONFIG_REPO pointing at paths that do not exist. Neither a state
#   repo, a config repo, an SSH key, an inventory, a secret backend nor OAuth is needed to
#   start: those are reported as
#   degraded in the /healthz body or fail per tool call. Asserts:
#   - the image's org.opencontainers.image.revision label is <revision>;
#   - GET /healthz is 200 with a JSON body whose `version` is <version> (the workspace
#     version compiled in) and whose `sha` is the first 7 characters of <revision> (the
#     HLCTRL_MCP_GIT_SHA build arg made it into the image).
#   - POST /mcp with no token, and with a wrong one, is 401.
#   - POST /mcp `initialize` with the token is 200.
#   - the container runs as uid and gid 10001 (the image's USER), not root, with HOME
#     /home/hlctrl-mcp; HOME, ~/.ssh and the state directory (HOMELAB_MCP_STATE_DIR, set to
#     the image's /var/lib/hlctrl-mcp so the database is created there) are writable by it,
#     and ssh resolves its configuration as that user.
#
# Networking: the runner may itself be a container driving the host's Docker daemon, where
# a published port lands on the host's loopback, not the runner's. So nothing is published:
# every probe runs `curl` inside the app container itself (the mcp image ships curl) against
# its own loopback.
#
# Needs: docker, jq. The container is named per run and removed by a trap.
set -euo pipefail
shopt -s inherit_errexit

usage="usage: smoke-test-image.sh <image ref> <expected version> <expected revision>"
image=${1:?$usage}
expected_version=${2:?$usage}
revision=${3:?$usage}
expected_sha=${revision:0:7}
# The image's unprivileged user (docker/mcp/Dockerfile, USER) and its HOME.
expected_uid=10001
expected_home=/home/hlctrl-mcp
ci_job="$(printf '%s' "${GITHUB_JOB:-local}" | tr 'A-Z_' 'a-z-')"
ci_run="${GITHUB_RUN_ID:-local}"
name="ci-hlctrl-${ci_job}-smoke-${ci_run}"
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

# The server runs as the image's unprivileged user (docker/mcp/Dockerfile, USER), and what
# it writes at run time is writable by that user. Called once /healthz answers, so the
# state database has been opened (a state directory it cannot open stops the server).
smoke_user() {
  local user uid home
  user=$(docker inspect -f '{{.Config.User}}' "$name")
  [[ "$user" == "${expected_uid}:${expected_uid}" ]] ||
    fail "image USER is '${user}', expected ${expected_uid}:${expected_uid}"
  uid=$(docker exec "$name" id -u) || fail "id -u failed in the container"
  [[ "$uid" == "$expected_uid" ]] || fail "the container runs as uid ${uid}, expected ${expected_uid}"
  [[ "$(docker exec "$name" id -g)" == "$expected_uid" ]] ||
    fail "the container's gid is not ${expected_uid}"
  echo "ok: runs as uid ${uid}, not root"

  home=$(docker exec "$name" sh -c 'printf %s "$HOME"')
  [[ "$home" == "$expected_home" ]] || fail "HOME is '${home}', expected ${expected_home}"
  docker exec "$name" sh -c 'test -w "$HOME" && test -w "$HOME/.ssh"' ||
    fail "HOME or HOME/.ssh is not writable by the server's user"
  docker exec "$name" test -s /var/lib/hlctrl-mcp/hlctrl-mcp.sqlite3 ||
    fail "the state database was not created in /var/lib/hlctrl-mcp"
  # ssh refuses to run for a uid with no passwd entry; -G resolves the configuration
  # (user, home, known_hosts) without connecting.
  docker exec "$name" ssh -G smoke.invalid >/dev/null ||
    fail "ssh cannot resolve its configuration as the server's user"
  echo "ok: HOME ${home}, ~/.ssh and the state directory writable, ssh resolves its user"
}

smoke_mcp() {
  local token base init
  token=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
  base="http://127.0.0.1:8080"

  docker run -d --name "$name" \
    --label ci.repo=hlctrl --label "ci.job=${ci_job}" --label "ci.run=${ci_run}" \
    -e HOMELAB_MCP_TOKEN="$token" \
    -e HL_STATE_REPO=/nonexistent/homelab-state \
    -e HL_CONFIG_REPO=/nonexistent/homelab-ctrl-config \
    -e HOMELAB_MCP_STATE_DIR=/var/lib/hlctrl-mcp \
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
  jq -e --arg v "$expected_version" '.version == $v' "$body" >/dev/null ||
    fail "/healthz version is not ${expected_version}: $(cat "$body")"
  jq -e --arg sha "$expected_sha" '.sha == $sha' "$body" >/dev/null ||
    fail "/healthz sha is not ${expected_sha}: $(cat "$body")"
  echo "ok: /healthz 200 $(cat "$body")"

  smoke_user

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

label=$(docker image inspect -f '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$image" 2>/dev/null || true)
if [[ -z "$label" ]]; then
  docker pull --quiet "$image" >/dev/null || fail "docker pull failed"
  label=$(docker image inspect -f '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$image")
fi
[[ "$label" == "$revision" ]] || fail "revision label is '${label}', expected ${revision}"
echo "ok: revision label ${label}"

smoke_mcp

echo "smoke test passed: ${image}"
