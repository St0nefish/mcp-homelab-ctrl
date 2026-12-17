#!/usr/bin/env bash
# release.yml `roll`: opens the PR that moves master's manifest one patch past the release
# just shipped, so master always names the NEXT release. Opened as ci-bot (the
# checkout's push credential and GITEA_TOKEN are its token) and arms the forge's native
# auto-merge on it, so the roll PR runs ci-fast -> ci-slow (no code path: no build), gets
# the `merge-gate` status (ci-bot is the automation class: CI green is enough) and merges
# with nobody touching it. Gitea starts no workflow for an event whose doer is the Actions
# user, so this must be a user's token.
#
#   - master's manifest already past RELEASED (a hand minor/major bump landed first):
#     no roll, exit 0.
#   - an open PR from release/roll-v<next> exists: reused (idempotent re-run).
#   - the branch exists without a PR (a run that died in between): the PR is opened on it.
#   - RELEASE_NOTES_FROM=changelog: CHANGELOG.md's [Unreleased] becomes
#     `## [<released>] - <date>` under a fresh `## [Unreleased]` — only when master's
#     [Unreleased] still reads exactly as at the released commit; otherwise CHANGELOG.md
#     is left alone and the PR body says so (it still lands: the version is what matters).
#
# A roll PR that later conflicts with a hand bump on master stays open and red (ci-slow's
# prepare says so); the next release's run closes it (superseded, below).
#
# Inputs (env): RELEASED (x.y.z), COMMIT (the released commit), RELEASE_NOTES_FROM,
#   optional ROLL_AUTHOR_NAME/ROLL_AUTHOR_EMAIL, and the lib/gitea.sh inputs (ci-bot:
#   write:repository is enough). Run from a checkout of master (fetch-depth: 0) with a toolchain
#   that roll-version.sh needs.
set -euo pipefail
shopt -s inherit_errexit

here=$(dirname "${BASH_SOURCE[0]}")
# shellcheck source=.gitea/scripts/lib/gitea.sh
source "${here}/lib/gitea.sh"

: "${RELEASED:?}" "${COMMIT:?}"
[[ "$RELEASED" =~ ^([0-9]+)\.([0-9]+)\.([0-9]+)$ ]] || {
  echo "::error::RELEASED '${RELEASED}' is not x.y.z"
  exit 1
}
next="${BASH_REMATCH[1]}.${BASH_REMATCH[2]}.$((BASH_REMATCH[3] + 1))"
branch="release/roll-v${next}"
title="release: roll version to ${next}"

git fetch --quiet --no-tags origin +refs/heads/master:refs/remotes/origin/master
current=$("${here}/manifest-version.sh" origin/master)
if [[ "$current" != "$RELEASED" ]]; then
  if [[ "$(printf '%s\n' "$current" "$RELEASED" | sort -V | tail -n 1)" == "$current" ]]; then
    echo "master's manifest is at ${current}, already past the released ${RELEASED} (a bump landed first): no roll."
    exit 0
  fi
  echo "::error::master's manifest is at ${current}, BEHIND the released ${RELEASED}."
  exit 1
fi

pulls=$(gitea_paged "pulls?state=open")

# Open roll PRs for any other version (a hand bump on master made them conflict) are
# superseded by this release's roll: close them. Best effort, never gates the roll. Only
# branches of this repository count.
while read -r old ref; do
  [[ -n "$old" ]] || continue
  gitea_api POST "issues/${old}/comments" "$(jq -nc --arg b "Closing: superseded by the roll to ${next} (after releasing v${RELEASED}); master's version was changed by hand." '{body: $b}')" >/dev/null ||
    echo "::warning::could not comment on #${old}"
  if gitea_api PATCH "pulls/${old}" '{"state":"closed"}' >/dev/null; then
    gitea_api DELETE "branches/${ref}" >/dev/null || true
    echo "closed superseded roll PR #${old} (${ref})"
  else
    echo "::warning::could not close superseded roll PR #${old} (${ref})"
  fi
done < <(jq -r --arg b "$branch" --arg repo "$GITHUB_REPOSITORY" '.[]
  | select(.base.ref == "master" and (.head.ref | startswith("release/roll-v")) and .head.ref != $b and .head.repo.full_name == $repo)
  | "\(.number) \(.head.ref)"' <<<"$pulls")

pr=$(jq -r --arg b "$branch" '[.[] | select(.head.ref == $b and .base.ref == "master")][0].number // empty' <<<"$pulls")
if [[ -n "$pr" ]]; then
  echo "#${pr} already rolls to ${next}; reusing it (arming auto-merge again if it is not)."
  gitea_arm_merge "$pr" || echo "::warning::could not arm auto-merge on #${pr} (already armed?)"
  exit 0
fi

note=""
if git ls-remote --exit-code --heads origin "$branch" >/dev/null; then
  echo "${branch} exists without a PR (an earlier run died before opening it); opening it."
else
  git checkout --quiet -B "$branch" origin/master
  got=$("${here}/roll-version.sh")
  [[ "$got" == "$next" ]] || {
    echo "::error::the roll produced ${got}, expected ${next}."
    exit 1
  }
  if [[ "${RELEASE_NOTES_FROM:-generated}" == changelog ]]; then
    released_section=$(git show "${COMMIT}:CHANGELOG.md" | "${here}/changelog-section.sh" Unreleased /dev/stdin)
    master_section=$("${here}/changelog-section.sh" Unreleased CHANGELOG.md || true)
    if [[ "$released_section" == "$master_section" ]]; then
      dated=$(awk -v rel="$RELEASED" -v date="$(date -u +%F)" '
        $0 == "## [Unreleased]" && !done { print; print ""; print "## [" rel "] - " date; done = 1; next }
        { print }' CHANGELOG.md)
      printf '%s\n' "$dated" >CHANGELOG.md
    else
      note=$'\n\n'"CHANGELOG.md was not dated: master's \`[Unreleased]\` section changed after the released commit. Move the entries that shipped in v${RELEASED} under a \`## [${RELEASED}]\` heading by hand."
      echo "::warning::CHANGELOG.md left alone: master's [Unreleased] differs from the released one."
    fi
  fi
  # Configured identity (the bot account's email, vars.CI_COMMIT_EMAIL): its token has no
  # user scope to look itself up.
  git -c user.name="${ROLL_AUTHOR_NAME:-ci-bot}" \
    -c user.email="${ROLL_AUTHOR_EMAIL:-ci-bot@noreply.invalid}" \
    -c commit.gpgsign=false commit --quiet -am "$title"
  git push --quiet origin "HEAD:refs/heads/${branch}"
fi

body="Rolls master's manifest from ${RELEASED} to ${next} after releasing v${RELEASED} (${COMMIT}). Opened by release.yml with auto-merge armed: it merges once ci-fast, ci-slow and merge-gate pass. Close it if a hand minor/major bump supersedes it.${note}"
created=$(gitea_api POST pulls "$(jq -nc --arg h "$branch" --arg t "$title" --arg b "$body" \
  '{head: $h, base: "master", title: $t, body: $b}')")
opened=$(jq -r .number <<<"$created")
echo "opened #${opened}: $(jq -r .html_url <<<"$created")"
# Native auto-merge, armed by the author: the roll PR is automation, so green CI is enough.
# A refusal leaves the PR open for the owner to merge (the release itself is already out).
gitea_arm_merge "$opened" || echo "::warning::could not arm auto-merge on #${opened}; merge it by hand."
