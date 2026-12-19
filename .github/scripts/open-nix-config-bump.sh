#!/usr/bin/env bash
# release.yml `nixbump`: opens the PR on the GitHub flake repo NIX_CONFIG_REPO that moves
# its `homelab-ctrl` flake input to the release just published, so the nodes pick the
# new hlctrl-priv up through that repo's normal flow.
#
# The PR changes exactly two things on branch release/homelab-ctrl-v<VERSION>:
#   - flake.nix: the line
#       homelab-ctrl.url = "git+<FLAKE_SOURCE_URL>?ref=refs/tags/vX.Y.Z";
#     now names v<VERSION>;
#   - flake.lock: `nix flake update homelab-ctrl` only, run in the pinned nixos/nix image
#     (it touches no other input and needs no nix-secrets access). The run is refused if
#     the lock's root inputs or its nix-secrets node moved.
#
# Idempotent: an open PR from the branch is reused; master already naming the tag, or a
# newer one, is a no-op; an existing branch is built on (and rebuilt if it lacks the
# bump) rather than failing.
#
# Not a release deliverable: release.yml's `roll` does not wait for this job, and an
# empty NIX_CONFIG_REPO or NIX_CONFIG_TOKEN only warns and exits 0.
#
# Before the bump is safe to merge, the flake repo's modules/hlctrl-priv.nix must set a
# `.yaml` policy path (the helper requires .yaml/.yml); the PR body says so.
#
# Inputs (env):
#   VERSION          X.Y.Z released (no leading v)
#   NIX_CONFIG_TOKEN   GitHub App installation token (contents + pull-requests write on NIX_CONFIG_REPO) that can push branches and open PRs on the repo (never
#                    put in argv: git gets it through GIT_CONFIG_*, curl through a 0600
#                    header file)
#   NIX_CONFIG_REPO  owner/name of the flake repo on GitHub (no default)
#   FLAKE_SOURCE_URL this repo's URL as the flake input names it after `git+`
#                    (default ${GITHUB_SERVER_URL}/${GITHUB_REPOSITORY})
#   NIX_BASE_BRANCH  default master
#   NIX_IMAGE        default nixos/nix:2.34.7
#   BUMP_AUTHOR_NAME / BUMP_AUTHOR_EMAIL  commit identity
set -euo pipefail
shopt -s inherit_errexit

: "${VERSION:?VERSION is required}"
if ! [[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "::error::VERSION '${VERSION}' is not x.y.z"
  exit 1
fi
if [[ -z "${NIX_CONFIG_REPO:-}" ]]; then
  echo "::warning::NIX_CONFIG_REPO is not set; not opening a flake bump PR for v${VERSION}."
  exit 0
fi
if [[ -z "${NIX_CONFIG_TOKEN:-}" ]]; then
  echo "::warning::NIX_CONFIG_TOKEN is not set; not opening the ${NIX_CONFIG_REPO} bump PR for v${VERSION}."
  exit 0
fi

repo="$NIX_CONFIG_REPO"
base="${NIX_BASE_BRANCH:-master}"
image="${NIX_IMAGE:-nixos/nix:2.34.7}"
tag="v${VERSION}"
branch="release/homelab-ctrl-${tag}"
title="chore(deps): bump homelab-ctrl to ${tag}"
api="https://api.github.com/repos/${repo}"
source_url="${FLAKE_SOURCE_URL:-${GITHUB_SERVER_URL:?}/${GITHUB_REPOSITORY:?}}"
# The URL as an ERE literal (it is spliced into the grep and sed patterns below).
source_re=$(printf '%s' "$source_url" | sed -E 's/[][\.|(){}?+*^$\\]/\\&/g')
url_re="homelab-ctrl\\.url = \"git\\+${source_re}\\?ref=refs/tags/(v[0-9]+\\.[0-9]+\\.[0-9]+)\";"

tmp=$(mktemp -d)
container="nixbump-${GITHUB_RUN_ID:-$$}-$$"
cleanup() {
  docker rm -f "$container" >/dev/null 2>&1 || true
  rm -rf "$tmp"
}
trap cleanup EXIT
umask 077

# curl reads the token from a header file, never from argv.
printf 'Authorization: Bearer %s\n' "$NIX_CONFIG_TOKEN" >"${tmp}/auth"
gh_api() { # gh_api <method> <path> [json body]; prints the body, fails on non-2xx
  local method=$1 path=$2 body=${3:-} code
  local -a args=(-sS -o "${tmp}/resp" -w '%{http_code}' --max-time 60 -X "$method"
    -H "@${tmp}/auth" -H 'Accept: application/vnd.github+json'
    -H 'X-GitHub-Api-Version: 2022-11-28')
  [[ -n "$body" ]] && args+=(-H 'Content-Type: application/json' --data "$body")
  code=$(curl "${args[@]}" "${api}${path}") || {
    echo "::error::${method} ${path}: transport error" >&2
    return 1
  }
  if [[ "$code" != 2* ]]; then
    echo "::error::${method} ${path}: HTTP ${code}: $(head -c 500 "${tmp}/resp")" >&2
    return 1
  fi
  cat "${tmp}/resp"
}

# git reaches GitHub with the token as an Authorization header from the environment.
auth_b64=$(printf 'x-access-token:%s' "$NIX_CONFIG_TOKEN" | base64 -w0)
export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=http.extraheader
export GIT_CONFIG_VALUE_0="Authorization: Basic ${auth_b64}"

owner=${repo%%/*}
existing=$(gh_api GET "/pulls?state=open&base=${base}&head=${owner}:${branch}")
pr=$(jq -r '.[0].number // empty' <<<"$existing")
if [[ -n "$pr" ]]; then
  echo "#${pr} already bumps homelab-ctrl to ${tag}; reusing it."
  exit 0
fi

work="${tmp}/work"
git clone --quiet --depth 1 --branch "$base" "https://github.com/${repo}.git" "$work"
current=$(grep -oE "$url_re" "${work}/flake.nix" | sed -E 's/.*refs\/tags\/(v[0-9.]+)".*/\1/' || true)
if [[ -z "$current" ]] || [[ "$(wc -l <<<"$current")" -ne 1 ]]; then
  echo "::error::flake.nix on ${base} does not have exactly one homelab-ctrl.url tag line"
  exit 1
fi
if [[ "$current" == "$tag" ]] || [[ "$(printf '%s\n%s\n' "$current" "$tag" | sort -V | tail -n 1)" == "$current" ]]; then
  echo "${base} already names homelab-ctrl ${current} (>= ${tag}); nothing to bump."
  exit 0
fi

if git -C "$work" ls-remote --exit-code --heads origin "$branch" >/dev/null 2>&1; then
  echo "${branch} exists without a PR (an earlier run died before opening it); rebuilding it from ${base}."
fi
git -C "$work" checkout --quiet -B "$branch"

sed -E -i "s|(homelab-ctrl\\.url = \"git\\+${source_re}\\?ref=refs/tags/)v[0-9]+\\.[0-9]+\\.[0-9]+(\";)|\\1${tag}\\2|" "${work}/flake.nix"
if [[ "$(grep -cF "?ref=refs/tags/${tag}\";" "${work}/flake.nix")" -ne 1 ]]; then
  echo "::error::flake.nix edit did not produce exactly one ${tag} homelab-ctrl.url line"
  exit 1
fi
cp "${work}/flake.lock" "${tmp}/flake.lock.before"

# Lock only homelab-ctrl: nixos/nix with the checkout copied in (no bind mount, so this
# also works when the runner's docker daemon is not on this filesystem).
docker create --name "$container" -e NIX_CONFIG="experimental-features = nix-command flakes" \
  "$image" sh -euc 'printf "[safe]\n\tdirectory = *\n" > /root/.gitconfig
                    cd /repo
                    nix flake update homelab-ctrl' >/dev/null
docker cp "${work}/." "${container}:/repo"
docker start -a "$container"
docker cp "${container}:/repo/flake.lock" "${work}/flake.lock"

if git -C "$work" diff --quiet -- flake.lock; then
  echo "::error::nix flake update homelab-ctrl left flake.lock unchanged for ${tag}; the tag may not be fetchable yet."
  exit 1
fi
if [[ "$(jq -S '.nodes.root.inputs' "${tmp}/flake.lock.before")" != "$(jq -S '.nodes.root.inputs' "${work}/flake.lock")" ]] ||
  [[ "$(jq -S '.nodes["nix-secrets"]' "${tmp}/flake.lock.before")" != "$(jq -S '.nodes["nix-secrets"]' "${work}/flake.lock")" ]]; then
  echo "::error::the lock update changed the root inputs or nix-secrets; refusing to push it."
  exit 1
fi
locked=$(jq -r '.nodes["homelab-ctrl"].original.ref // empty' "${work}/flake.lock")
if [[ "$locked" != *"${tag}" ]]; then
  echo "::error::flake.lock locks homelab-ctrl at ref '${locked}', expected it to end in ${tag}."
  exit 1
fi

git -C "$work" add flake.nix flake.lock
git -C "$work" -c user.name="${BUMP_AUTHOR_NAME:-homelab-ctrl release}" \
  -c user.email="${BUMP_AUTHOR_EMAIL:-ci@noreply.invalid}" \
  -c commit.gpgsign=false commit --quiet -m "$title"
git -C "$work" push --quiet --force origin "HEAD:refs/heads/${branch}"

body="Bumps the \`homelab-ctrl\` flake input to ${tag} (\`flake.nix\` tag and \`flake.lock\`, via \`nix flake update homelab-ctrl\` only). Opened by homelab-ctrl's release.yml after publishing ${tag}.

**Before merging:** \`modules/hlctrl-priv.nix\` must set a \`.yaml\` policy path. The helper requires \`.yaml\`/\`.yml\`, so this bump is not safe to deploy until that is in place."
created=$(gh_api POST /pulls "$(jq -nc --arg h "$branch" --arg b "$base" --arg t "$title" --arg d "$body" \
  '{head: $h, base: $b, title: $t, body: $d}')")
echo "opened #$(jq -r .number <<<"$created"): $(jq -r .html_url <<<"$created")"
