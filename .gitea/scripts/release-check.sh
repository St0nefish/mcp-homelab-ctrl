#!/usr/bin/env bash
# release.yml `check`: fails closed unless the published release may ship. In order:
#
#   1. the sender (github.event.sender.login) is in RELEASE_SENDERS — any writer can
#      publish a release on an EXISTING tag (tag protection only guards creating one);
#   2. not a draft, not a prerelease (Gitea sends both as the STRING "false");
#   3. the tag is v<major>.<minor>.<patch>;
#   4. the tag's commit (resolved from git) is the checked-out HEAD and the event's sha;
#   5. the tag equals v + the manifest version at that commit (manifest-version.sh), and
#      the workspace rules hold there: every member inherits that version and every
#      internal pin in [workspace.dependencies] equals it (check-workspace-version.sh);
#   6. the commit is on master (a mistake catcher: the workflow file itself comes from the
#      tagged commit, so this is not a security boundary);
#   7. the tag is the highest stable v* tag on origin (unpaginated ls-remote; an empty or
#      failed listing fails);
#   8. RELEASE_NOTES_FROM=changelog only: CHANGELOG.md's [Unreleased] section at the commit
#      is non-empty;
#   9. the commit carries a `VERIFIED_CONTEXT` success status — master.yml posts it once
#      the commit has a tested artifact. Waits up to VERIFIED_TIMEOUT seconds while it is
#      absent or pending (a release created right after a merge); failure fails at once.
#
# Inputs (env): SENDER, TAG, DRAFT, PRERELEASE, EVENT_SHA, RELEASE_SENDERS,
#   RELEASE_NOTES_FROM, VERIFIED_CONTEXT, VERIFIED_TIMEOUT (default 900), and the
#   lib/gitea.sh inputs. Run from the tag's checkout with full history and tags.
# Outputs (stdout, and $GITHUB_OUTPUT when set): tag, commit, tree, version, prev_tag,
#   prev_commit, publishable (the workspace crates to publish, space-separated).
set -euo pipefail
shopt -s inherit_errexit

here=$(dirname "${BASH_SOURCE[0]}")
# shellcheck source=.gitea/scripts/lib/gitea.sh
source "${here}/lib/gitea.sh"

: "${TAG:?}" "${EVENT_SHA:?}" "${VERIFIED_CONTEXT:?}"
: "${RELEASE_SENDERS:?set the RELEASE_SENDERS repository variable (space-separated logins allowed to publish a release)}"
SENDER=${SENDER:-} DRAFT=${DRAFT:-} PRERELEASE=${PRERELEASE:-}
fail() {
  echo "::error::release check: $*"
  exit 1
}

# 1. sender
allowed=false
for s in ${RELEASE_SENDERS}; do
  if [[ -n "$SENDER" && "$SENDER" == "$s" ]]; then allowed=true; fi
done
[[ "$allowed" == true ]] || fail "${TAG} was published by '${SENDER}', not one of: ${RELEASE_SENDERS}."
echo "ok: sender ${SENDER}"

# 2. draft / prerelease; missing fields fail too
if [[ "$PRERELEASE" != "false" || "$DRAFT" != "false" ]]; then
  fail "${TAG} is a draft or prerelease (draft='${DRAFT}', prerelease='${PRERELEASE}'); not shipped."
fi

# 3. tag format
[[ "$TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "tag '${TAG}' is not v<major>.<minor>.<patch>."

# 4. the commit, from git rather than trusted from the event
commit=$(git rev-parse --verify "refs/tags/${TAG}^{commit}")
[[ "$(git rev-parse --verify HEAD)" == "$commit" ]] || fail "checked out $(git rev-parse HEAD), but ${TAG} names ${commit}."
[[ "$EVENT_SHA" == "$commit" ]] || fail "the event's sha '${EVENT_SHA}' differs from ${TAG}'s commit ${commit}."
echo "ok: ${TAG} -> ${commit}"

# 5. tag == manifest version
version=$("${here}/manifest-version.sh" "$commit")
[[ "$TAG" == "v${version}" ]] ||
  fail "tag ${TAG} does not match the manifest version '${version}' at ${commit}. Release the version the manifest names (master holds the next release), or merge a version bump first."
echo "ok: manifest version ${version}"

# 5b. workspace: every member inherits that version and every internal pin equals it
ws=$(GITHUB_OUTPUT=/dev/null "${here}/check-workspace-version.sh" "$commit" 2>&1) ||
  fail "${ws}"
printf '%s\n' "$ws"
publishable=$(sed -n 's/^publishable=//p' <<<"$ws")

# 6. on master
git fetch --quiet --no-tags origin +refs/heads/master:refs/remotes/origin/master
status=0
git merge-base --is-ancestor "$commit" origin/master || status=$?
case "$status" in
  0) echo "ok: ${commit} is on master" ;;
  1) fail "${commit} (${TAG}) is not on master." ;;
  *) fail "git merge-base failed (exit ${status})." ;;
esac

# 7. highest stable tag
refs=$(git ls-remote --tags --refs origin 'refs/tags/v*')
highest=$("${here}/highest-release-tag.sh" <<<"$refs" || true)
if [[ -z "$highest" || "$TAG" != "$highest" ]]; then
  fail "${TAG} is not the highest stable release tag (${highest:-none found}); an older release must not move :latest."
fi
echo "ok: ${TAG} is the highest stable release tag"
prev_tag=$("${here}/highest-release-tag.sh" --below "$TAG" <<<"$refs" || true)
prev_commit=""
if [[ -n "$prev_tag" ]]; then
  git fetch --quiet --no-tags origin "+refs/tags/${prev_tag}:refs/tags/${prev_tag}"
  prev_commit=$(git rev-parse --verify "refs/tags/${prev_tag}^{commit}")
fi

# 8. CHANGELOG notes, when opted in
if [[ "${RELEASE_NOTES_FROM:-generated}" == changelog ]]; then
  "${here}/changelog-section.sh" Unreleased CHANGELOG.md >/dev/null ||
    fail "RELEASE_NOTES_FROM=changelog, but CHANGELOG.md's [Unreleased] section at ${commit} is empty."
fi

# 9. a tested artifact for this exact commit
deadline=$((SECONDS + ${VERIFIED_TIMEOUT:-900}))
while :; do
  state=$(commit_status "$commit" "$VERIFIED_CONTEXT")
  case "$state" in
    success) break ;;
    failure | error | warning) fail "${commit} has ${VERIFIED_CONTEXT}=${state}: master.yml found no tested artifact for it (see its run)." ;;
  esac
  if ((SECONDS >= deadline)); then
    fail "${commit} has no ${VERIFIED_CONTEXT} success after ${VERIFIED_TIMEOUT:-900}s ('${state:-absent}'). master.yml posts it once the commit has a tested artifact; a version-only commit (a roll PR, a hand bump) never gets one — release a commit with a build."
  fi
  echo "waiting for ${VERIFIED_CONTEXT} on ${commit} (now '${state:-absent}')"
  sleep 15
done
echo "ok: ${commit} is ${VERIFIED_CONTEXT}"

{
  echo "tag=${TAG}"
  echo "commit=${commit}"
  echo "tree=$(git rev-parse "${commit}^{tree}")"
  echo "version=${version}"
  echo "prev_tag=${prev_tag}"
  echo "prev_commit=${prev_commit}"
  echo "publishable=${publishable}"
} | tee -a "${GITHUB_OUTPUT:-/dev/null}"
