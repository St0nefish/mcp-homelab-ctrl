# shellcheck shell=bash
# Registry helpers shared by the image scripts. Source it; needs docker (buildx) and jq.

# registry_digest <image ref>
#   Prints the manifest digest the ref names, prints nothing when the tag does not exist,
#   and returns 1 on any other error (unreachable registry, auth, a malformed answer), so a
#   caller under `set -e` fails closed rather than reading an error as "no image".
registry_digest() {
  local ref=$1 out digest
  if out=$(docker buildx imagetools inspect "$ref" --format '{{json .Manifest}}' 2>&1); then
    digest=$(jq -r '.digest // empty' <<<"$out" 2>/dev/null || true)
    if [[ ! "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]; then
      echo "::error::${ref} resolved to no usable digest: ${out}" >&2
      return 1
    fi
    printf '%s\n' "$digest"
    return 0
  fi
  if grep -qiE 'not found|manifest unknown' <<<"$out"; then
    return 0
  fi
  echo "::error::Cannot inspect ${ref}: ${out}" >&2
  return 1
}
