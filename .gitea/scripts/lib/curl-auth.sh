# shellcheck shell=bash
# curl with an Authorization header that never appears in argv. Source it.

# curl_auth <authorization value> <curl args...>
#   Runs curl with the header `Authorization: <authorization value>` (e.g. "token abc",
#   "Bearer abc"), read from a curl config on stdin (`-K -`), so the credential is not
#   on any command line `ps` can read. The caller's stdin is therefore not available to
#   curl: upload a file with --upload-file <path>, never `-`.
curl_auth() {
  local auth=$1
  shift
  # curl config syntax: a double-quoted value, with \ and " escaped.
  auth=${auth//\\/\\\\}
  auth=${auth//\"/\\\"}
  printf 'header = "Authorization: %s"\n' "$auth" | curl -K - "$@"
}
