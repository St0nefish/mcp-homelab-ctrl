#!/usr/bin/env bash
# Tests the scripts that keep CI credentials out of argv and out of the runner's home:
# lib/curl-auth.sh `curl_auth`, docker-config.sh and vm-host-ssh.sh. No network, no
# docker daemon. Run from anywhere; exits 1 if any case fails. ci.yml `lint` runs it.
set -euo pipefail
shopt -s inherit_errexit

scripts=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

failed=0
ok() { echo "ok: $1"; }
fail() {
  echo "FAIL: $1"
  failed=1
}

# ── curl_auth: the header goes to curl on stdin, never in its arguments ──
# shellcheck source=.gitea/scripts/lib/curl-auth.sh
source "${scripts}/lib/curl-auth.sh"
curl() {
  printf '%s\n' "$@" >"${work}/curl.args"
  cat >"${work}/curl.stdin"
}
curl_auth 'token s3cr3t"\x' -fsS https://example.invalid/api
unset -f curl
if grep -q s3cr3t "${work}/curl.args"; then
  fail "curl_auth: the token is in curl's arguments"
else
  ok "curl_auth: the token is not in curl's arguments"
fi
if [[ "$(head -n 2 "${work}/curl.args" | tr '\n' ' ')" == "-K - " ]]; then
  ok "curl_auth: curl reads its config from stdin"
else
  fail "curl_auth: curl was not given -K -: $(tr '\n' ' ' <"${work}/curl.args")"
fi
if [[ "$(cat "${work}/curl.stdin")" == 'header = "Authorization: token s3cr3t\"\\x"' ]]; then
  ok "curl_auth: the header is written as an escaped curl config value"
else
  fail "curl_auth: unexpected config on stdin: $(cat "${work}/curl.stdin")"
fi

# ── docker-config.sh: a job-local config, the runner's context kept, no credentials ──
home="${work}/home"
mkdir -p "${home}/.docker/cli-plugins" "${home}/.docker/contexts"
echo '{"currentContext":"runner-ctx","credsStore":"desktop","auths":{"r.example":{"auth":"eA=="}}}' >"${home}/.docker/config.json"
mkdir -p "${work}/runner-temp"
: >"${work}/github-env"
HOME="$home" RUNNER_TEMP="${work}/runner-temp" GITHUB_ENV="${work}/github-env" \
  "${scripts}/docker-config.sh" setup >/dev/null
dc=$(sed -n 's/^DOCKER_CONFIG=//p' "${work}/github-env")
if [[ "$dc" == "${work}/runner-temp/docker-config."* && -d "$dc" ]]; then
  ok "docker-config setup: DOCKER_CONFIG is a new dir under RUNNER_TEMP"
else
  fail "docker-config setup: DOCKER_CONFIG='${dc}'"
fi
if [[ "$(jq -c . "${dc}/config.json")" == '{"currentContext":"runner-ctx"}' ]]; then
  ok "docker-config setup: only the runner's current context is carried over"
else
  fail "docker-config setup: config.json is $(cat "${dc}/config.json")"
fi
if [[ -L "${dc}/cli-plugins" && -L "${dc}/contexts" ]]; then
  ok "docker-config setup: CLI plugins and contexts are linked"
else
  fail "docker-config setup: cli-plugins or contexts not linked"
fi
# A login's result, then cleanup (no docker on PATH: the logout is skipped, the file
# is emptied of credentials all the same).
jq '. + {auths: {"r.example": {auth: "dTpw"}}}' "${dc}/config.json" >"${dc}/c.tmp"
mv -f "${dc}/c.tmp" "${dc}/config.json"
DOCKER_CONFIG="$dc" REGISTRY=r.example PATH="/nonexistent:/usr/bin:/bin" \
  "${scripts}/docker-config.sh" cleanup >/dev/null
# A runner with docker on /usr/bin runs the real `docker logout`, which leaves an
# empty `auths` map; without docker the script drops the key. Either holds no
# credential.
if jq -e '(.auths // {}) == {}' "${dc}/config.json" >/dev/null &&
  [[ "$(jq -r .currentContext "${dc}/config.json")" == runner-ctx ]]; then
  ok "docker-config cleanup: credentials removed, context kept"
else
  fail "docker-config cleanup: config.json is $(cat "${dc}/config.json")"
fi
if jq -e '.auths["r.example"]' "${home}/.docker/config.json" >/dev/null; then
  ok "docker-config: the runner's own config is untouched"
else
  fail "docker-config: the runner's own config was changed"
fi

# ── vm-host-ssh.sh: key and pinned known_hosts in the given dir, strict checking ──
ssh-keygen -q -t ed25519 -N "" -f "${work}/hostkey" -C host
pin="vmhost.example $(cut -d' ' -f1,2 "${work}/hostkey.pub")"
sshdir="${work}/ssh"
mkdir "$sshdir"
HOME="$home" VM_HOST_SSH_KEY_CONTENT="PRIVATE-KEY" VM_HOST_ADDR=vmhost.example VM_HOST_KNOWN_HOSTS="$pin" \
  "${scripts}/vm-host-ssh.sh" "$sshdir"
if [[ "$(cat "${sshdir}/id")" == PRIVATE-KEY && "$(stat -c %a "${sshdir}/id")" == 600 ]]; then
  ok "vm-host-ssh: the key is written 0600 in the given dir"
else
  fail "vm-host-ssh: the key file is wrong"
fi
if [[ ! -e "${home}/.ssh" ]]; then
  ok "vm-host-ssh: nothing is written to ~/.ssh"
else
  fail "vm-host-ssh: ~/.ssh was created"
fi
if [[ "$(cat "${sshdir}/known_hosts")" == "$pin" ]] &&
  grep -qx '  StrictHostKeyChecking yes' "${sshdir}/config" &&
  grep -qx "  UserKnownHostsFile ${sshdir}/known_hosts" "${sshdir}/config" &&
  grep -qx '  IdentitiesOnly yes' "${sshdir}/config"; then
  ok "vm-host-ssh: the pinned keys are used with strict checking"
else
  fail "vm-host-ssh: known_hosts or config is wrong"
fi
sshdir2="${work}/ssh2"
mkdir "$sshdir2"
if HOME="$home" VM_HOST_SSH_KEY_CONTENT=k VM_HOST_ADDR=other.example VM_HOST_KNOWN_HOSTS="$pin" \
  "${scripts}/vm-host-ssh.sh" "$sshdir2" >/dev/null 2>&1; then
  fail "vm-host-ssh: a pin without a key for VM_HOST_ADDR was accepted"
else
  ok "vm-host-ssh: a pin without a key for VM_HOST_ADDR is refused"
fi
for state in unset empty; do
  sshdir3="${work}/ssh3-${state}"
  mkdir "$sshdir3"
  if [[ $state == unset ]]; then
    pin3=()
  else
    pin3=(VM_HOST_KNOWN_HOSTS=)
  fi
  if env -u VM_HOST_KNOWN_HOSTS HOME="$home" VM_HOST_SSH_KEY_CONTENT=k VM_HOST_ADDR=vmhost.example "${pin3[@]}" \
    "${scripts}/vm-host-ssh.sh" "$sshdir3" >"${work}/vmhost-${state}.out" 2>&1; then
    fail "vm-host-ssh: ${state} VM_HOST_KNOWN_HOSTS was accepted"
  elif [[ ! -e "${sshdir3}/id" && ! -e "${sshdir3}/known_hosts" ]] &&
    grep -q VM_HOST_KNOWN_HOSTS "${work}/vmhost-${state}.out"; then
    ok "vm-host-ssh: ${state} VM_HOST_KNOWN_HOSTS fails before anything is written (no scan, no trust on first use)"
  else
    fail "vm-host-ssh: ${state} VM_HOST_KNOWN_HOSTS failed oddly: $(cat "${work}/vmhost-${state}.out")"
  fi
done

exit "$failed"
