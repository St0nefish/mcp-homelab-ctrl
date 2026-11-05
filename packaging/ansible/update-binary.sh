#!/usr/bin/env bash
# Roll the latest published hlctrl-priv binary (or --version X.Y.Z) out to the Ubuntu
# nodes with update-binary.yml, then show the controller's view of every helper.
#
#   packaging/ansible/update-binary.sh [--version X.Y.Z] [--check] [--diff] [--limit HOSTS]
#                                      [--no-become-pass]
#
# The version, when not given, is the highest X.Y.Z of the generic package hlctrl-priv in
# the Gitea registry HLCTRL_REGISTRY_URL (e.g. https://git.example.org) under the owner
# HLCTRL_REGISTRY_OWNER, read with the token HLCTRL_REGISTRY_TOKEN, or with `op read` of
# the 1Password reference HLCTRL_REGISTRY_TOKEN_OP, or anonymously when neither is set.
# The playbook reads its own registry settings from the inventory, as deploy.yml does.
# --no-become-pass skips the sudo password prompt, for nodes with passwordless sudo.
# The inventory is HLCTRL_ANSIBLE_INVENTORY, default $(hlctrl config path)/ansible/inventory
# (homelab-ctrl-config).
set -euo pipefail
shopt -s inherit_errexit

here=$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")
inventory=${HLCTRL_ANSIBLE_INVENTORY:-}
registry=${HLCTRL_REGISTRY_URL:-}
owner=${HLCTRL_REGISTRY_OWNER:-}

usage() {
  sed -n '2,16p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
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

# Highest stable X.Y.Z among the published hlctrl-priv versions. The package search also
# matches hlctrl-priv-tree, so the name is matched exactly; the list is paged.
latest_version() {
  local token page body versions=""
  if [ -z "${registry}" ] || [ -z "${owner}" ]; then
    echo "set HLCTRL_REGISTRY_URL and HLCTRL_REGISTRY_OWNER to find the latest release, or pass --version X.Y.Z" >&2
    return 1
  fi
  token=${HLCTRL_REGISTRY_TOKEN:-}
  if [ -z "${token}" ] && [ -n "${HLCTRL_REGISTRY_TOKEN_OP:-}" ]; then
    token=$(op read "${HLCTRL_REGISTRY_TOKEN_OP}")
  fi
  for ((page = 1; page <= 20; page++)); do
    # The header goes in on stdin (`-K -`) so the token never appears in argv.
    body=$({ [ -z "${token}" ] || printf 'header = "Authorization: token %s"\n' "${token}"; } | curl -fsS -K - \
      "${registry%/}/api/v1/packages/${owner}?type=generic&q=hlctrl-priv&limit=50&page=${page}")
    [ "$(jq length <<<"${body}")" -gt 0 ] || break
    versions+=$(jq -r '.[] | select(.name == "hlctrl-priv") | .version' <<<"${body}")$'\n'
  done
  # grep exits 1 when nothing matches; the caller reports an empty result.
  { grep -E '^[0-9]+\.[0-9]+\.[0-9]+$' <<<"${versions}" || true; } | sort -V | tail -n 1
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
  inventory="$(hlctrl config path)/ansible/inventory"
fi
[ -d "${inventory}" ] || {
  echo "ansible inventory not found: ${inventory} (set HLCTRL_ANSIBLE_INVENTORY or run hlctrl config sync)" >&2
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
