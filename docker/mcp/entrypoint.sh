#!/bin/sh
# Entrypoint of the hlctrl-mcp image (docker/mcp/Dockerfile): drops root and execs
# hlctrl-mcp with the container's arguments.
#
# Started as a non-root user (`user:` in compose, `--user`): execs the server unchanged.
#
# Started as root (the image's default; it has no USER):
#   - PUID / PGID (optional) name the uid and gid the server runs as; unset, the ids the
#     image's hlctrl-mcp user was built with (HLCTRL_UID / HLCTRL_GID, default 10001). Each
#     must be decimal, without a leading zero, 1..2147483647; 0 (root) and anything else
#     invalid stop the container.
#   - the hlctrl-mcp user is moved to PUID (usermod) when it differs; a PUID another user
#     of the image already holds stops the container. For PGID, the hlctrl-mcp group is
#     moved to it (groupmod), unless another group of the image already holds it (e.g. 100,
#     users): then the user's primary group becomes that group and no gid is duplicated.
#   - the image-owned directories are handed to them, recursively, when their top directory
#     is owned by anyone else: HOME (with .ssh), HOME/.local/share/hlctrl (the default
#     config and state clones) and the state directory (HOMELAB_MCP_STATE_DIR, default
#     /var/lib/hlctrl-mcp). Nothing else is chowned: not /run/secrets, not other mounts.
#   - HOME is set to the user's home, and su-exec replaces this shell with hlctrl-mcp as
#     PUID:PGID (no supplementary groups), so the server is PID 1 and receives signals.
set -eu

# shellcheck source=docker/mcp/entrypoint-lib.sh
. /usr/local/lib/hlctrl-mcp/entrypoint-lib.sh

if [ "$(id -u)" != 0 ]; then
  exec hlctrl-mcp "$@"
fi

user=hlctrl-mcp
uid=$(id -u "$user")
gid=$(id -g "$user")
if [ -n "${PUID+set}" ]; then
  hlctrl_check_id PUID "$PUID" || exit 1
  uid=$PUID
fi
if [ -n "${PGID+set}" ]; then
  hlctrl_check_id PGID "$PGID" || exit 1
  gid=$PGID
fi

hlctrl_check_puid_free /etc/passwd "$uid" "$user" || exit 1

# A PGID another group of the image already holds (e.g. 100, users) is joined: the user's
# primary group becomes that group, and the hlctrl-mcp group keeps its own gid. Otherwise
# the hlctrl-mcp group is moved to PGID.
group=$(hlctrl_pgid_group /etc/group "$gid" "$user")
if [ "$group" = "$user" ] &&
  [ "$(awk -F: -v g="$user" '$1 == g { print $3 }' /etc/group)" != "$gid" ]; then
  groupmod -g "$gid" "$user"
fi
if [ "$(id -u "$user")" != "$uid" ] || [ "$(id -g "$user")" != "$gid" ]; then
  usermod -u "$uid" -g "$gid" "$user"
fi

home=$(awk -F: -v u="$user" '$1 == u { print $6 }' /etc/passwd)
state_dir=${HOMELAB_MCP_STATE_DIR:-/var/lib/hlctrl-mcp}
case $state_dir in
  /) hlctrl_refuse "HOMELAB_MCP_STATE_DIR must not be /"; exit 1 ;;
  /run/secrets | /run/secrets/*) hlctrl_refuse "HOMELAB_MCP_STATE_DIR must not be under /run/secrets"; exit 1 ;;
  *//* | */. | */./* | */.. | */../*) hlctrl_refuse "HOMELAB_MCP_STATE_DIR must be a normalised path (no '//', '.' or '..' component), got '${state_dir}'"; exit 1 ;;
  /*) ;;
  *) hlctrl_refuse "HOMELAB_MCP_STATE_DIR must be an absolute path, got '${state_dir}'"; exit 1 ;;
esac
for dir in "$home" "$home/.ssh" "$home/.local/share/hlctrl" "$state_dir"; do
  hlctrl_own "$dir" "$uid" "$gid" || exit 1
done

export HOME="$home"
exec su-exec "${uid}:${gid}" hlctrl-mcp "$@"
