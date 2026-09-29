#!/usr/bin/env bash
# Publishes the release v<x.y.z> for a master commit that changed the root Cargo.toml's
# [workspace.package] version. Run by dev.yaml after that commit's images are built and
# tagged; the published release is what triggers release.yaml.
#
# A release is created only when all of these hold, otherwise the script says why and
# exits 0:
#   - the [workspace.package] version at COMMIT is <major>.<minor>.<patch> (anything else
#     fails: a malformed version on master is an error, not "no release");
#   - it differs from the version at COMMIT's first parent (a parent without
#     [workspace.package] counts as different; the remaining rules then decide);
#   - no tag v<version> exists on origin;
#   - v<version> would be the highest stable v* tag, so a re-run of an older bump commit
#     after a newer release never creates a release below it.
# The tag name is derived from the manifest, so it cannot disagree with it.
#
# The release is created through the Gitea API (POST /repos/{owner}/{repo}/releases)
# with tag v<version> at COMMIT, not a draft, not a prerelease, empty body. It must be
# created with a user's token: Gitea starts no workflow for an event whose doer is the
# Actions user, so a release made with the job's own token would never run release.yaml.
#
# Inputs (env):
#   COMMIT              full sha of the commit to release; must be checked out with its
#                       first parent available (fetch-depth: 2)
#   RELEASE_TOKEN       API token of the releasing account; unset -> warn and skip (exit 0)
#   GITHUB_SERVER_URL   e.g. https://git.example.org
#   GITHUB_REPOSITORY   owner/repo
#   RELEASE_API_DRY_RUN 1 -> print the request instead of sending it
set -euo pipefail
shopt -s inherit_errexit

: "${COMMIT:?COMMIT is required}"
RELEASE_TOKEN="${RELEASE_TOKEN:-}"
RELEASE_API_DRY_RUN="${RELEASE_API_DRY_RUN:-}"
here=$(dirname "$0")

# Prints the [workspace.package] version from a Cargo.toml on stdin; nothing if absent.
workspace_version() {
  awk '
    /^\[/ { in_table = ($0 == "[workspace.package]") }
    in_table && /^version *=/ { sub(/^version *= *"/, ""); sub(/".*$/, ""); print; exit }
  '
}

if [[ ! "${COMMIT}" =~ ^[0-9a-f]{40}$ ]]; then
  echo "::error::COMMIT '${COMMIT}' is not a full commit sha."
  exit 1
fi

version=$(git show "${COMMIT}:Cargo.toml" | workspace_version)
if [[ ! "${version}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "::error::The [workspace.package] version '${version}' at ${COMMIT} is not <major>.<minor>.<patch>."
  exit 1
fi
tag="v${version}"

parent_version=""
if parent=$(git rev-parse --verify --quiet "${COMMIT}^1"); then
  parent_version=$(git show "${parent}:Cargo.toml" 2>/dev/null | workspace_version || true)
fi
if [ -n "${parent_version}" ] && [ "${parent_version}" = "${version}" ]; then
  echo "Workspace version ${version} is unchanged from the parent commit; no release."
  exit 0
fi
echo "Workspace version at ${COMMIT}: ${version} (parent: ${parent_version:-unknown})."

# Every tag, unpaginated; a failed listing fails the job rather than guessing.
refs=$(git ls-remote --tags --refs origin 'refs/tags/v*')
if grep -qE "[[:space:]]refs/tags/${tag//./\\.}\$" <<<"${refs}"; then
  echo "${tag} already exists; no release."
  exit 0
fi
highest=$({
  printf '%s\n' "${refs}"
  printf '%s\n' "${tag}"
} | "${here}/highest-release-tag.sh")
if [ "${highest}" != "${tag}" ]; then
  echo "::notice::${tag} is below the highest stable release ${highest}; no release."
  exit 0
fi

if [ -z "${RELEASE_TOKEN}" ]; then
  echo "::warning::${COMMIT} bumps the version to ${version}, but no release token is set (dev.yaml passes secrets.GIT_PUSH_TOKEN); ${tag} was not released. Set it, then re-run this job or run: tea releases create --tag ${tag} --target ${COMMIT} --title ${tag}"
  exit 0
fi

: "${GITHUB_SERVER_URL:?GITHUB_SERVER_URL is required}"
: "${GITHUB_REPOSITORY:?GITHUB_REPOSITORY is required}"
url="${GITHUB_SERVER_URL%/}/api/v1/repos/${GITHUB_REPOSITORY}/releases"
body=$(jq -n --arg tag "${tag}" --arg commit "${COMMIT}" '{
  tag_name: $tag, target_commitish: $commit, name: $tag, body: "",
  draft: false, prerelease: false
}')

if [ "${RELEASE_API_DRY_RUN}" = "1" ]; then
  echo "Dry run: would POST ${url}"
  printf '%s\n' "${body}"
  exit 0
fi

response=$(mktemp)
trap 'rm -f "${response}"' EXIT
code=$(curl -sS -o "${response}" -w '%{http_code}' -X POST \
  -H "Authorization: token ${RELEASE_TOKEN}" \
  -H "Content-Type: application/json" \
  --data "${body}" "${url}")
if [ "${code}" != "201" ]; then
  echo "::error::Creating release ${tag} at ${COMMIT} failed: HTTP ${code}: $(head -c 500 "${response}")"
  echo "::error::A protected-tag rejection means the token's account is not in the v* tag protection whitelist."
  exit 1
fi
echo "Published release ${tag} at ${COMMIT} ($(jq -r '.html_url // empty' "${response}")); release.yaml runs from here."
