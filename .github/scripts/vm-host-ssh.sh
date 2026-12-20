#!/usr/bin/env bash
# Writes the SSH material for the VM host (VM_HOST_ADDR) into <dir>, a directory the
# caller creates under the job's temp dir and removes when it is done (vm-suite.sh's
# trap; master.yml `build-vm-base-image`'s always() step). Nothing is written to ~/.ssh.
#
#   <dir>/id           the private key (VM_HOST_SSH_KEY_CONTENT), mode 0600
#   <dir>/known_hosts  the VM host's pinned host keys
#   <dir>/config       an ssh_config for `ssh -F` / `scp -F`: that key only
#                      (IdentitiesOnly), that known_hosts only, StrictHostKeyChecking yes,
#                      BatchMode yes
#
# The host keys are the repository secret VM_HOST_KNOWN_HOSTS (known_hosts lines for
# VM_HOST_ADDR, e.g. the output of `ssh-keyscan <host>` checked against the host). It is
# required: unset or empty, this script fails, because keys scanned at the start of a job
# would trust whatever host answers the scan.
#
# Usage: vm-host-ssh.sh <dir>
# Inputs (env): VM_HOST_SSH_KEY_CONTENT, VM_HOST_ADDR, VM_HOST_KNOWN_HOSTS.
set -euo pipefail
shopt -s inherit_errexit

dir=${1:?usage: vm-host-ssh.sh <dir>}
: "${VM_HOST_SSH_KEY_CONTENT:?the VM_HOST_SSH_KEY secret is not set}"
: "${VM_HOST_ADDR:?set the VM_HOST_ADDR secret to the KVM host}"
: "${VM_HOST_KNOWN_HOSTS:?set the VM_HOST_KNOWN_HOSTS secret to the known_hosts lines of the KVM host (ssh-keyscan <host>, checked against the host)}"
[[ -d "$dir" ]] || {
  echo "::error::${dir} is not a directory"
  exit 1
}

umask 077
chmod 0700 "$dir"
printf '%s\n' "$VM_HOST_SSH_KEY_CONTENT" >"${dir}/id"
chmod 0600 "${dir}/id"

printf '%s\n' "$VM_HOST_KNOWN_HOSTS" >"${dir}/known_hosts"
# A multi-line secret is not reliably masked as a whole: mask each line, and each host
# name or address it lists, in case ssh ever prints one.
if [[ "${GITHUB_ACTIONS:-}" == true ]]; then
  while read -r hosts rest; do
    [[ -n "$hosts" && "$hosts" != \#* ]] || continue
    echo "::add-mask::${hosts} ${rest}"
    IFS=, read -ra names <<<"$hosts"
    for n in "${names[@]}"; do
      n=${n#[}
      n=${n%%]*}
      [[ "$n" == \|* || -z "$n" ]] || echo "::add-mask::${n}"
    done
  done <"${dir}/known_hosts"
fi
if ! ssh-keygen -F "$VM_HOST_ADDR" -f "${dir}/known_hosts" >/dev/null; then
  echo "::error::the known_hosts for the VM host has no key for ${VM_HOST_ADDR}"
  exit 1
fi

cat >"${dir}/config" <<EOF
Host *
  IdentityFile ${dir}/id
  IdentitiesOnly yes
  UserKnownHostsFile ${dir}/known_hosts
  GlobalKnownHostsFile /dev/null
  StrictHostKeyChecking yes
  BatchMode yes
EOF
