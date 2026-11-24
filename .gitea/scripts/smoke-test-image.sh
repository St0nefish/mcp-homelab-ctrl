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
#   HL_STATE_REPO pointing at a path that does not exist. Neither a state repo, an SSH
#   key, an inventory, a secret backend nor OAuth is needed to
#   start: those are reported as
#   degraded in the /healthz body or fail per tool call. Asserts:
#   - the image's org.opencontainers.image.revision label is <revision>;
#   - GET /healthz is 200 with a JSON body whose `version` is <version> (the workspace
#     version compiled in) and whose `sha` is the first 7 characters of <revision> (the
#     HLCTRL_MCP_GIT_SHA build arg made it into the image).
#   - POST /mcp with no token, and with a wrong one, is 401.
#   - POST /mcp `initialize` with the token is 200, and so is a 2026-07-28 `server/discover`
#     (no session), with a result.
#   - the image has no USER, and its entrypoint (docker/mcp/entrypoint.sh) leaves the server
#     as PID 1 (no shell in between) running as uid and gid 10001 (the image's built-in
#     ids), not root, with no supplementary group and HOME /home/hlctrl-mcp; HOME, ~/.ssh
#     and the state directory (HOMELAB_MCP_STATE_DIR, set to the image's
#     /var/lib/hlctrl-mcp so the database is created there) are writable by it and owned
#     by it, and ssh resolves its configuration as that user.
#   - with PUID=1500 PGID=1500 the server runs as 1500:1500 and the state directory and
#     HOME are owned by 1500:1500; with PUID=1500 PGID=100 (gid 100 is Alpine's `users`
#     group) the server runs as 1500:100 and they are owned by 1500:100;
#   - with PUID=0, and with PGID=0, the container exits non-zero with the entrypoint's
#     refusal and never serves;
#   - started with `--user 10001:10001`, the server runs as 10001:10001.
#
# Networking: the runner may itself be a container driving the host's Docker daemon, where
# a published port lands on the host's loopback, not the runner's. So nothing is published:
# every probe runs `curl` inside the app container itself (the mcp image ships curl) against
# its own loopback.
#
# Needs: docker, jq. The containers are named per run and removed by a trap.
set -euo pipefail
shopt -s inherit_errexit

usage="usage: smoke-test-image.sh <image ref> <expected version> <expected revision>"
image=${1:?$usage}
expected_version=${2:?$usage}
revision=${3:?$usage}
expected_sha=${revision:0:7}
# The image's built-in ids (docker/mcp/Dockerfile, HLCTRL_UID / HLCTRL_GID defaults) and
# HOME.
expected_uid=10001
expected_home=/home/hlctrl-mcp
ci_job="$(printf '%s' "${GITHUB_JOB:-local}" | tr 'A-Z_' 'a-z-')"
ci_run="${GITHUB_RUN_ID:-local}"
name="ci-hlctrl-${ci_job}-smoke-${ci_run}"
# The container the probes and fail() address.
cur=$name
token=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
base="http://127.0.0.1:8080"
body=$(mktemp)
code=000

cleanup() {
  local suffix
  for suffix in "" -puid -root -user; do
    docker rm -f "${name}${suffix}" >/dev/null 2>&1 || true
  done
  rm -f "$body"
}
trap cleanup EXIT

fail() {
  echo "::error::smoke test of ${image}: $*"
  echo "--- container ${cur} logs (last 100 lines) ---"
  docker logs "$cur" 2>&1 | tail -n 100 || true
  exit 1
}

# Runs curl inside the app container. Leaves the body in $body (file) and the status in
# $code ("000" when curl could not connect or the exec failed).
request() {
  local out
  out=$(docker exec "$cur" curl -s --max-time 10 -w '\n%{http_code}' "$@" 2>/dev/null || true)
  if [[ "$out" == *$'\n'* ]]; then
    code=${out##*$'\n'}
    printf '%s' "${out%$'\n'*}" >"$body"
  else
    code=${out:-000}
    : >"$body"
  fi
}

# start <container> [docker run args...]: starts the server detached, as the smoke
# configuration, under the given name.
start() {
  local container=$1
  shift
  cur=$container
  docker run -d --name "$container" \
    --label ci.repo=hlctrl --label "ci.job=${ci_job}" --label "ci.run=${ci_run}" \
    -e HOMELAB_MCP_TOKEN="$token" \
    -e HL_STATE_REPO=/nonexistent/homelab-state \
    -e HOMELAB_MCP_STATE_DIR=/var/lib/hlctrl-mcp \
    "$@" "$image" >/dev/null || fail "docker run failed"
}

# Waits for /healthz on $cur to answer 200 (the state database is open by then: a state
# directory the server cannot open stops it).
wait_healthz() {
  for _ in $(seq 1 60); do
    if [[ "$(docker inspect -f '{{.State.Running}}' "$cur")" != "true" ]]; then
      fail "container exited before serving /healthz"
    fi
    request "${base}/healthz"
    [[ "$code" == "200" ]] && return 0
    sleep 1
  done
  fail "/healthz did not return 200 within 60s (last status ${code})"
}

# server_ids <uid> <gid>: PID 1 of $cur is hlctrl-mcp itself (the entrypoint exec'd it, no
# shell left), with real, effective, saved and filesystem ids <uid> / <gid>, no
# supplementary group but <gid>, and HOME /home/hlctrl-mcp.
server_ids() {
  local want_uid=$1 want_gid=$2 status comm home groups
  comm=$(docker exec "$cur" cat /proc/1/comm) || fail "cannot read PID 1's name"
  [[ "$comm" == hlctrl-mcp ]] || fail "PID 1 is '${comm}', expected hlctrl-mcp"
  status=$(docker exec "$cur" cat /proc/1/status) || fail "cannot read PID 1's status"
  local t=$'\t'
  grep -qxF "Uid:${t}${want_uid}${t}${want_uid}${t}${want_uid}${t}${want_uid}" <<<"$status" ||
    fail "the server's uids are not all ${want_uid}: $(grep '^Uid:' <<<"$status")"
  grep -qxF "Gid:${t}${want_gid}${t}${want_gid}${t}${want_gid}${t}${want_gid}" <<<"$status" ||
    fail "the server's gids are not all ${want_gid}: $(grep '^Gid:' <<<"$status")"
  groups=$(sed -n 's/^Groups:[[:space:]]*//p' <<<"$status" | tr -s ' \t' ' ')
  groups=${groups% }
  [[ -z "$groups" || "$groups" == "$want_gid" ]] ||
    fail "the server has supplementary groups '${groups}', expected none but ${want_gid}"
  # Read as the server's own uid: /proc/<pid>/environ of another uid needs
  # CAP_SYS_PTRACE, which docker drops, so a root exec reads nothing.
  home=$(docker exec -u "${want_uid}:${want_gid}" "$cur" sh -c "tr '\\0' '\\n' </proc/1/environ | sed -n 's/^HOME=//p'")
  [[ "$home" == "$expected_home" ]] || fail "the server's HOME is '${home}', expected ${expected_home}"
  echo "ok: ${cur}: the server is PID 1, runs as ${want_uid}:${want_gid}, HOME ${home}"
}

# owned_by <uid> <gid> <path>...: each path in $cur is owned by <uid>:<gid>.
owned_by() {
  local want="$1:$2" path owner
  shift 2
  for path in "$@"; do
    owner=$(docker exec "$cur" stat -c %u:%g "$path") || fail "cannot stat ${path}"
    [[ "$owner" == "$want" ]] || fail "${path} is owned by ${owner}, expected ${want}"
  done
  echo "ok: ${cur}: $* owned by ${want}"
}

# writable_as <uid> <gid>: what the server writes at run time is writable by that user,
# the state database was created, and ssh resolves its configuration as that user (ssh
# refuses to run for a uid with no passwd entry; -G resolves user, home and known_hosts
# without connecting).
writable_as() {
  local as="$1:$2"
  docker exec --user "$as" "$cur" sh -c 'test -w /home/hlctrl-mcp && test -w /home/hlctrl-mcp/.ssh && test -w /var/lib/hlctrl-mcp' ||
    fail "HOME, HOME/.ssh or the state directory is not writable by ${as}"
  docker exec "$cur" test -s /var/lib/hlctrl-mcp/hlctrl-mcp.sqlite3 ||
    fail "the state database was not created in /var/lib/hlctrl-mcp"
  docker exec --user "$as" "$cur" ssh -G smoke.invalid >/dev/null ||
    fail "ssh cannot resolve its configuration as ${as}"
  echo "ok: ${cur}: HOME, ~/.ssh and the state directory writable by ${as}, ssh resolves its user"
}

# The default start: no PUID / PGID, the entrypoint drops root to the built-in ids.
smoke_default() {
  local user
  user=$(docker image inspect -f '{{.Config.User}}' "$image")
  [[ -z "$user" ]] || fail "image USER is '${user}', expected none (the entrypoint drops root)"
  start "$name"
  wait_healthz
  jq -e --arg v "$expected_version" '.version == $v' "$body" >/dev/null ||
    fail "/healthz version is not ${expected_version}: $(cat "$body")"
  jq -e --arg sha "$expected_sha" '.sha == $sha' "$body" >/dev/null ||
    fail "/healthz sha is not ${expected_sha}: $(cat "$body")"
  echo "ok: /healthz 200 $(cat "$body")"

  server_ids "$expected_uid" "$expected_uid"
  owned_by "$expected_uid" "$expected_uid" "$expected_home" "$expected_home/.ssh" /var/lib/hlctrl-mcp
  writable_as "$expected_uid" "$expected_uid"
}

smoke_mcp() {
  local init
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

  # A 2026-07-28 client has no `initialize`: it discovers the server, declaring
  # itself in the request's own `_meta`, and gets no session.
  local meta discover
  meta='{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"smoke-test","version":"0"},"io.modelcontextprotocol/clientCapabilities":{}}'
  discover=$(jq -nc --argjson m "$meta" \
    '{jsonrpc:"2.0",id:2,method:"server/discover",params:{_meta:$m}}')
  request "${base}/mcp" -X POST \
    -H 'Content-Type: application/json' \
    -H 'Accept: application/json, text/event-stream' \
    -H 'MCP-Protocol-Version: 2026-07-28' \
    -H 'Mcp-Method: server/discover' \
    -H "Authorization: Bearer ${token}" \
    --data "$discover"
  [[ "$code" == "200" ]] ||
    fail "POST /mcp server/discover with the token returned ${code}, expected 200: $(head -c 500 "$body")"
  # The answer is a JSON body or one SSE `data:` event.
  local message
  message=$(sed -n 's/^data: *//p' "$body" | tail -n 1)
  [[ -n "$message" ]] || message=$(<"$body")
  jq -e '(.result | type == "object") and (has("error") | not)' <<<"$message" >/dev/null ||
    fail "POST /mcp server/discover carried no result, or an error: $(head -c 500 "$body")"
  echo "ok: POST /mcp server/discover (2026-07-28) with the token -> 200, a result"
}

# PUID / PGID move the user and hand it the image's directories.
smoke_puid() {
  start "${name}-puid" -e PUID=1500 -e PGID=1500
  wait_healthz
  server_ids 1500 1500
  owned_by 1500 1500 "$expected_home" "$expected_home/.ssh" /var/lib/hlctrl-mcp \
    /var/lib/hlctrl-mcp/hlctrl-mcp.sqlite3
  writable_as 1500 1500
  docker rm -f "$cur" >/dev/null 2>&1 || true

  # A PGID an image group already holds (100, Alpine's users) is joined, not refused.
  start "${name}-puid" -e PUID=1500 -e PGID=100
  wait_healthz
  server_ids 1500 100
  owned_by 1500 100 "$expected_home" /var/lib/hlctrl-mcp
}

# PUID=0 / PGID=0 are refused: the container stops with the refusal and never serves.
smoke_root_refused() {
  local var out rc
  cur="${name}-root"
  for var in PUID PGID; do
    rc=0
    out=$(timeout 120 docker run --rm --name "$cur" \
      --label ci.repo=hlctrl --label "ci.job=${ci_job}" --label "ci.run=${ci_run}" \
      -e HOMELAB_MCP_TOKEN="$token" -e "${var}=0" "$image" 2>&1) || rc=$?
    [[ $rc -ne 0 && $rc -ne 124 ]] ||
      fail "${var}=0: the container exited ${rc}, expected a refusal: ${out}"
    [[ "$out" == *"refusing to start"*"${var}=0"* ]] ||
      fail "${var}=0: the container exited ${rc} without the refusal: ${out}"
    echo "ok: ${var}=0 refused (exit ${rc})"
  done
}

# `--user` with the built-in ids still works: the entrypoint execs the server unchanged.
smoke_user_flag() {
  start "${name}-user" --user "${expected_uid}:${expected_uid}"
  wait_healthz
  server_ids "$expected_uid" "$expected_uid"
  writable_as "$expected_uid" "$expected_uid"
}

label=$(docker image inspect -f '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$image" 2>/dev/null || true)
if [[ -z "$label" ]]; then
  docker pull --quiet "$image" >/dev/null || fail "docker pull failed"
  label=$(docker image inspect -f '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$image")
fi
[[ "$label" == "$revision" ]] || fail "revision label is '${label}', expected ${revision}"
echo "ok: revision label ${label}"

smoke_default
smoke_mcp
smoke_puid
smoke_root_refused
smoke_user_flag

echo "smoke test passed: ${image}"
