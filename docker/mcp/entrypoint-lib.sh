# shellcheck shell=sh
# Functions for docker/mcp/entrypoint.sh, kept apart so
# .gitea/scripts/tests/mcp-entrypoint-test.sh can test them without a container. POSIX sh;
# sourced, never run.

# Prints a refusal on stderr.
hlctrl_refuse() {
  printf 'hlctrl-mcp-entrypoint: refusing to start: %s\n' "$*" >&2
}

# hlctrl_check_id NAME VALUE: succeeds when VALUE is a uid/gid the server may run as: decimal
# digits only, no leading zero, 1..2147483647. 0 (root) is refused: the image never runs the
# server as root. Prints the refusal and fails otherwise.
hlctrl_check_id() {
  case $2 in
    '' | *[!0-9]*)
      hlctrl_refuse "$1 must be a decimal number, got '$2'"
      return 1
      ;;
    0)
      hlctrl_refuse "$1=0 would run the server as root, which this image never does"
      return 1
      ;;
    0*)
      hlctrl_refuse "$1 must not have a leading zero, got '$2'"
      return 1
      ;;
  esac
  if [ "${#2}" -gt 10 ] || [ "$2" -gt 2147483647 ]; then
    hlctrl_refuse "$1 must be at most 2147483647, got '$2'"
    return 1
  fi
}

# hlctrl_id_taken FILE ID NAME: succeeds, printing their names, when an entry of the
# passwd- or group-format FILE other than NAME has the numeric id ID.
hlctrl_id_taken() {
  awk -F: -v id="$2" -v name="$3" '
    $3 == id && $1 != name { print $1; found = 1 }
    END { exit !found }' "$1"
}

# hlctrl_own PATH UID GID: hands the directory PATH and everything beneath it to UID:GID,
# unless PATH is already owned by them (only the top directory is checked, so a start that
# changes nothing walks no tree). A missing PATH is skipped; a symlink is refused rather
# than followed. Symlinks beneath PATH are re-owned themselves, never their targets.
hlctrl_own() {
  if [ -L "$1" ]; then
    hlctrl_refuse "$1 is a symlink; it must be a directory"
    return 1
  fi
  [ -d "$1" ] || return 0
  [ "$(stat -c %u:%g "$1")" = "$2:$3" ] && return 0
  echo "hlctrl-mcp-entrypoint: chown -R $2:$3 $1" >&2
  chown -R -h "$2:$3" "$1"
}
