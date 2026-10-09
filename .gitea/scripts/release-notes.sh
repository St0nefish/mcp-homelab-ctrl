#!/usr/bin/env bash
# release.yml `notes`: fills an EMPTY release body; a body the owner wrote is kept.
#
#   RELEASE_NOTES_FROM=generated (default)  Gitea 1.26 generates no notes (no API for it),
#     so they are generated here: one line per merged PR, the first-parent subjects
#     (`<PR title> (#N)`, from the merge job's MergeTitleField) since the previous stable
#     release.
#   RELEASE_NOTES_FROM=changelog (opt-in)  CHANGELOG.md's `## [Unreleased]` section at the
#     tagged commit; the roll PR then dates that section (open-roll-pr.sh).
#
# Inputs (env): TAG, COMMIT, PREV_TAG, PREV_COMMIT (both empty for a first release),
#   RELEASE_NOTES_FROM, and the lib/gitea.sh inputs (ci-bot's token). Run from a
#   checkout of COMMIT with full history.
set -euo pipefail
shopt -s inherit_errexit

here=$(dirname "${BASH_SOURCE[0]}")
# shellcheck source=.gitea/scripts/lib/gitea.sh
source "${here}/lib/gitea.sh"

: "${TAG:?}" "${COMMIT:?}"
current=$(gitea_api GET "releases/tags/${TAG}")
if jq -e '(.body // "") | test("\\S")' <<<"$current" >/dev/null; then
  echo "${TAG} already has a body; leaving it alone."
  exit 0
fi

case "${RELEASE_NOTES_FROM:-generated}" in
  generated)
    if [[ -n "${PREV_COMMIT:-}" ]]; then
      range="${PREV_COMMIT}..${COMMIT}" header="Changes since ${PREV_TAG}:"
    else
      range="${COMMIT}" header="Changes:"
    fi
    notes=$(git log --first-parent --format='- %s' "$range")
    body=$(printf '%s\n\n%s\n' "$header" "${notes:-"- (no commits)"}")
    ;;
  changelog)
    body=$(git show "${COMMIT}:CHANGELOG.md" | "${here}/changelog-section.sh" Unreleased /dev/stdin)
    ;;
  *)
    echo "::error::RELEASE_NOTES_FROM is '${RELEASE_NOTES_FROM}', not generated or changelog."
    exit 1
    ;;
esac

printf '%s\n' "$body"
id=$(jq -er .id <<<"$current")
gitea_api PATCH "releases/${id}" "$(jq -nc --arg b "$body" '{body: $b}')" >/dev/null
echo "Release body written."
