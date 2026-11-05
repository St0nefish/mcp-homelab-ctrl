#!/usr/bin/env bash
# Decides whether a PR is armed for auto-merge — Gitea has no auto-merge event, so
# "armed" is defined here, and ci.yml `ci-slow` fails (never skips) when it is not:
#
#   - the PR's author is in ARM_AUTHORS (the owner, and the CI bot for the roll PR):
#     opening the PR is the intent to merge; or
#   - the PR currently carries the label ARM_LABEL, and the most recent time that label
#     was added (issue timeline: type "label", body "1") it was added by an account in
#     LABEL_ARMERS. That is the owner approving someone else's PR, diff (including any
#     workflow edit) and all. A label added by anyone else does not arm.
#
# Applying the label fires `pull_request` `labeled`, which re-runs ci.yml (verified on
# Gitea 1.26.2), so ci-slow and merge then proceed in that run.
#
# Inputs (env): PR_NUMBER, PR_AUTHOR, ARM_AUTHORS, ARM_LABEL, LABEL_ARMERS, and the
#   lib/gitea.sh inputs (GITEA_TOKEN, GITHUB_SERVER_URL, GITHUB_REPOSITORY).
# Exit 0: armed (reason on stdout). Exit 1: not armed or the API failed (::error::).
set -euo pipefail
shopt -s inherit_errexit

# shellcheck source=.gitea/scripts/lib/gitea.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/gitea.sh"

: "${PR_NUMBER:?}" "${PR_AUTHOR:?}" "${ARM_LABEL:?}"
: "${ARM_AUTHORS:?set the ARM_AUTHORS repository variable (space-separated logins whose PRs are armed when opened)}"
: "${LABEL_ARMERS:?set the LABEL_ARMERS repository variable (space-separated logins whose label arms a PR)}"

in_list() {
  local who=$1 s
  for s in $2; do [[ "$who" == "$s" ]] && return 0; done
  return 1
}

if in_list "$PR_AUTHOR" "$ARM_AUTHORS"; then
  echo "armed: authored by ${PR_AUTHOR} (ARM_AUTHORS: ${ARM_AUTHORS})"
  exit 0
fi

labels=$(gitea_api GET "issues/${PR_NUMBER}/labels")
if ! jq -e --arg l "$ARM_LABEL" 'any(.[]; .name == $l)' <<<"$labels" >/dev/null; then
  echo "::error::not armed: #${PR_NUMBER} is by ${PR_AUTHOR}, not one of ${ARM_AUTHORS}, and has no '${ARM_LABEL}' label. To approve it, an account in LABEL_ARMERS (${LABEL_ARMERS}) applies '${ARM_LABEL}'."
  exit 1
fi

timeline=$(gitea_paged "issues/${PR_NUMBER}/timeline")
added_by=$(jq -r --arg l "$ARM_LABEL" \
  '[.[] | select(.type == "label" and .label.name == $l and .body == "1")] | sort_by(.id) | last | .user.login // empty' \
  <<<"$timeline")
if [[ -z "$added_by" ]]; then
  echo "::error::not armed: '${ARM_LABEL}' is on #${PR_NUMBER} but the timeline shows nobody adding it."
  exit 1
fi
if ! in_list "$added_by" "$LABEL_ARMERS"; then
  echo "::error::not armed: '${ARM_LABEL}' on #${PR_NUMBER} was last added by ${added_by}, not one of ${LABEL_ARMERS}."
  exit 1
fi
echo "armed: '${ARM_LABEL}' added by ${added_by}"
