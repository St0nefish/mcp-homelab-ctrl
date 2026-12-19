#!/usr/bin/env bash
# Roll the latest published hlctrl-priv binary (or --version X.Y.Z) out to the Ubuntu
# nodes with update-binary.yml, then show the controller's view of every helper.
#
#   packaging/ansible/update-binary.sh [--version X.Y.Z] [--check] [--diff] [--limit HOSTS]
#                                      [--no-become-pass]
#
# The version, when not given, is the latest GitHub release of HLCTRL_GITHUB_REPO
# (owner/repo, default St0nefish/mcp-homelab-ctrl): the tag github.com/<repo>/releases/latest
# redirects to, read anonymously. The playbook downloads from hlctrl_priv_releases_url (the
# role default, or the inventory's), as deploy.yml does.
# --no-become-pass skips the sudo password prompt, for nodes with passwordless sudo.
# The inventory is HLCTRL_ANSIBLE_INVENTORY, default $(hlctrl state path)/ansible/inventory
# (homelab-state).
set -euo pipefail
shopt -s inherit_errexit

here=$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")
inventory=${HLCTRL_ANSIBLE_INVENTORY:-}
repo=${HLCTRL_GITHUB_REPO:-St0nefish/mcp-homelab-ctrl}

usage() {
  sed -n '2,15p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

version=
play_args=()
become_args=(--ask-become-pass)
while [ $# -gt 0 ]; do
  case "$1" in
    --version)
      [ $# -ge 2 ] || {
        echo "--version needs X.Y.Z" >&2
        exit 2
      }
      version=$2
      shift 2
      ;;
    --check | --diff)
      play_args+=("$1")
      shift
      ;;
    --limit)
      [ $# -ge 2 ] || {
        echo "--limit needs a host pattern" >&2
        exit 2
      }
      play_args+=(--limit "$2")
      shift 2
      ;;
    --no-become-pass)
      become_args=()
      shift
      ;;
    -h | --help)
      usage
      exit 0
      ;;
    *)
      echo "unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

# The latest release's X.Y.Z: GitHub answers /releases/latest with a redirect to
# /releases/tag/vX.Y.Z (no API call, so no API rate limit). GitHub's latest release is never
# a draft or a prerelease; a tag that is not vX.Y.Z is reported, not used.
latest_version() {
  local target v
  for v in HLCTRL_REGISTRY_URL HLCTRL_REGISTRY_OWNER HLCTRL_REGISTRY_TOKEN HLCTRL_REGISTRY_TOKEN_OP; do
    if [ -n "${!v:-}" ]; then
      echo "${v} is retired: releases are GitHub releases; set HLCTRL_GITHUB_REPO (owner/repo) or pass --version X.Y.Z" >&2
      return 1
    fi
  done
  [[ "${repo}" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || {
    echo "HLCTRL_GITHUB_REPO '${repo}' is not owner/repo" >&2
    return 1
  }
  target=$(curl -fsS --proto =https -o /dev/null --max-redirs 0 -w '%{redirect_url}' \
    "https://github.com/${repo}/releases/latest")
  if [[ "${target}" =~ ^https://github\.com/[^/]+/[^/]+/releases/tag/v([0-9]+\.[0-9]+\.[0-9]+)$ ]]; then
    echo "${BASH_REMATCH[1]}"
  else
    echo "github.com/${repo}/releases/latest redirected to '${target}', not a vX.Y.Z release" >&2
  fi
}

if [ -z "${version}" ]; then
  version=$(latest_version)
  [ -n "${version}" ] || {
    echo "no published hlctrl-priv version found" >&2
    exit 1
  }
  echo "latest published hlctrl-priv: ${version}"
fi
if ! [[ "${version}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "version '${version}' is not X.Y.Z" >&2
  exit 2
fi

if [ -z "${inventory}" ]; then
  inventory="$(hlctrl state path)/ansible/inventory"
fi
[ -d "${inventory}" ] || {
  echo "ansible inventory not found: ${inventory} (set HLCTRL_ANSIBLE_INVENTORY or run hlctrl state sync)" >&2
  exit 1
}

# The playbook reads the checksum from the release's published .sha256 file.
ansible-playbook -i "${inventory}" "${here}/update-binary.yml" \
  -e "hlctrl_priv_version=${version}" "${become_args[@]}" "${play_args[@]}"

if [[ " ${play_args[*]} " == *" --check "* ]]; then
  echo "check mode: nothing changed"
  exit 0
fi
if command -v hlctrl >/dev/null; then
  hlctrl privileges --check --all-nodes
else
  echo "hlctrl is not on PATH; run: hlctrl privileges --check --all-nodes"
fi
