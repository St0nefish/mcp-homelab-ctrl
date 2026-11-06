#!/usr/bin/env bash
# Publishes the workspace crates to the Gitea cargo registry, in dependency order, and
# waits for each to appear in the registry's sparse index before the next is published.
#
# Why the wait: `cargo publish -p <next>` resolves its workspace dependencies (the crate
# just published) against the sparse index. Gitea's index can lag the upload, so without
# the wait the next publish fails with a dependency-resolution error (issue #235).
#
# Per crate:
#   - a version already in the registry (package API 200) is skipped (re-run safe);
#   - `cargo publish` is retried, with backoff, ONLY when its output is a dependency
#     resolution / index fetch error; any other failure fails at once;
#   - after a publish, the index entry is polled until it lists ${VERSION}.
# Cargo's captured output is printed on every path, so a failure is never a bare exit code.
#
# Env: CRATES (space-separated, dependency order), VERSION, REGISTRY, OWNER, TOKEN
#      (owner-scoped; package API and index), CARGO_REGISTRIES_GITEA_TOKEN (cargo's own
#      auth, "Bearer <token>"). Optional: PUBLISH_ATTEMPTS (5), PUBLISH_BACKOFF (10, seconds,
#      multiplied by the attempt number), INDEX_WAIT (120, seconds), INDEX_INTERVAL (4).
set -euo pipefail

# shellcheck source=.gitea/scripts/lib/curl-auth.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/curl-auth.sh"

: "${CRATES:?}" "${VERSION:?}" "${REGISTRY:?}" "${OWNER:?}" "${TOKEN:?}"
attempts=${PUBLISH_ATTEMPTS:-5}
backoff=${PUBLISH_BACKOFF:-10}
index_wait=${INDEX_WAIT:-120}
index_interval=${INDEX_INTERVAL:-4}

# The registry's sparse index base URL, from .cargo/config.toml (single source of truth).
index_base=$(sed -n '/^\[registries\.gitea\]/,/^\[/{s/^index *= *"sparse+\(.*\)"/\1/p}' .cargo/config.toml)
if [[ -z "${index_base}" ]]; then
  echo "::error::no sparse index for registry gitea in .cargo/config.toml"
  exit 1
fi
index_base=${index_base%/}

# Index file path for a crate name: 1/<n>, 2/<n>, 3/<first char>/<n>, else <ab>/<cd>/<n>.
index_path() {
  local n=${1,,}
  case ${#n} in
    1) echo "1/${n}" ;;
    2) echo "2/${n}" ;;
    3) echo "3/${n:0:1}/${n}" ;;
    *) echo "${n:0:2}/${n:2:2}/${n}" ;;
  esac
}

# Errors worth retrying: the dependency is not (yet) visible in the index.
retryable() {
  grep -qiE 'no matching package|failed to select a version|failed to (load|update|fetch).*(index|registry)|unable to update registry|failed to query replaced source' <<<"$1"
}

publish() {
  local crate=$1 n out rc=0
  for ((n = 1; n <= attempts; n++)); do
    set +e
    out=$(cargo publish -p "${crate}" --registry gitea --locked --no-verify 2>&1)
    rc=$?
    set -e
    printf '%s\n' "${out}"
    if [[ ${rc} -eq 0 ]] || grep -qiE 'already (uploaded|exists)' <<<"${out}"; then
      return 0
    fi
    if ! retryable "${out}"; then
      echo "::error::cargo publish -p ${crate} failed (exit ${rc}); output above"
      return "${rc}"
    fi
    if ((n < attempts)); then
      echo "cargo publish -p ${crate}: dependency not resolvable yet (attempt ${n}/${attempts}); retrying in $((backoff * n))s"
      sleep $((backoff * n))
    fi
  done
  echo "::error::cargo publish -p ${crate} still failing to resolve dependencies after ${attempts} attempts (exit ${rc}); output above"
  return "${rc}"
}

# Polls the index entry for ${crate} until a line lists "vers":"${VERSION}".
wait_for_index() {
  local crate=$1 url waited=0 body=""
  url="${index_base}/$(index_path "${crate}")"
  while :; do
    body=$(curl_auth "Bearer ${TOKEN}" -s "${url}" || true)
    if grep -qE "\"vers\" *: *\"${VERSION//./\\.}\"" <<<"${body}"; then
      echo "${crate} ${VERSION} is in the index"
      return 0
    fi
    if ((waited >= index_wait)); then
      echo "::error::${crate} ${VERSION} did not appear in the index at ${url} within ${index_wait}s"
      printf 'last index response:\n%s\n' "${body:0:2000}"
      return 1
    fi
    sleep "${index_interval}"
    waited=$((waited + index_interval))
  done
}

for crate in ${CRATES}; do
  code=$(curl_auth "token ${TOKEN}" -s -o /dev/null -w '%{http_code}' \
    "https://${REGISTRY}/api/v1/packages/${OWNER}/cargo/${crate}/${VERSION}" || true)
  if [[ "${code}" = "200" ]]; then
    echo "${crate} ${VERSION} already published, skipping"
    continue
  fi
  publish "${crate}"
  wait_for_index "${crate}"
done
