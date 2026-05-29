#!/usr/bin/env bash
#
# Preflight + run wrapper for the node bootstrap playbook.
#
# Checks that Ansible and the ansible.posix collection are installed and that
# your real (non-.example) configs exist, then forwards all arguments to
# `ansible-playbook bootstrap.yml`.
#
#   ./bootstrap.sh --ask-become-pass --check --diff   # dry run
#   ./bootstrap.sh --ask-become-pass                  # apply
#
set -euo pipefail

# Run from the script's own dir so relative paths (inventory, group_vars) resolve.
cd "$(dirname "$0")"

if [[ -t 2 ]]; then
  red=$'\033[31m'
  yellow=$'\033[33m'
  green=$'\033[32m'
  reset=$'\033[0m'
else
  red=''
  yellow=''
  green=''
  reset=''
fi
err() { echo "${red}error:${reset} $*" >&2; }
warn() { echo "${yellow}warning:${reset} $*" >&2; }
ok() { echo "${green}ok:${reset} $*" >&2; }

fail=0

# --- dependencies ---------------------------------------------------------
if ! command -v ansible-playbook >/dev/null 2>&1; then
  err "ansible-playbook not found. Install Ansible (e.g. 'pipx install ansible' or your package manager)."
  fail=1
else
  ok "ansible-playbook present ($(ansible-playbook --version | head -1))"
fi

if command -v ansible-galaxy >/dev/null 2>&1; then
  if ! ansible-galaxy collection list ansible.posix 2>/dev/null | grep -qi '^ansible.posix '; then
    err "ansible.posix collection not installed. Run: ansible-galaxy collection install ansible.posix"
    fail=1
  else
    ok "ansible.posix collection present"
  fi
elif [[ $fail -eq 0 ]]; then
  warn "ansible-galaxy not found; cannot verify the ansible.posix collection."
fi

# --- real (non-example) configs -------------------------------------------
for f in inventory.yml group_vars/all.yml; do
  if [[ ! -f "$f" ]]; then
    err "missing $f — copy it from the example: cp ${f}.example ${f}  (then edit)"
    fail=1
  else
    ok "$f present"
  fi
done

# --- best-effort: deployer public key exists ------------------------------
if [[ -f group_vars/all.yml ]]; then
  pubkey="$(sed -n 's/^[[:space:]]*deployer_pubkey_file[[:space:]]*:[[:space:]]*//p' group_vars/all.yml |
    sed -e 's/[[:space:]]*#.*$//' -e 's/^["'\'']//' -e 's/["'\'']$//' | head -1)"
  if [[ -n "$pubkey" ]]; then
    pubkey="${pubkey/#\~/$HOME}"
    if [[ -f "$pubkey" ]]; then
      ok "deployer pubkey found ($pubkey)"
    else
      err "deployer_pubkey_file points to '$pubkey' but that file does not exist."
      fail=1
    fi
  else
    warn "could not read deployer_pubkey_file from group_vars/all.yml — skipping pubkey check."
  fi
fi

if [[ $fail -ne 0 ]]; then
  err "preflight failed — fix the above and re-run."
  exit 1
fi

echo "${green}preflight passed — running playbook.${reset}" >&2
exec ansible-playbook bootstrap.yml "$@"
