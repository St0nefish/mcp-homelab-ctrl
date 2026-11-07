#!/usr/bin/env bash
# Decides whether a PR's current head is armed for auto-merge — Gitea has no auto-merge
# event, so "armed" is defined here, and ci.yml `ci-slow` fails (never skips) when it is
# not. The rule is lib/arming.sh `arm_decide`:
#
#   - the PR's author is in ARM_AUTHORS (the owner, and the CI bot for the roll PR) and
#     every push to the PR (issue timeline: type "pull_push", whose user is the pusher)
#     and every reopen (type "reopen") was made by a login in ARM_AUTHORS: opening the PR
#     is the intent to merge it; or
#   - the PR carries the label ARM_LABEL, its most recent add (type "label", body "1") was
#     made by a login in LABEL_ARMERS, and no push to the PR and no reopen of it came
#     after that add (timeline event order; the head commit's own, author-set date is also
#     checked but guarantees nothing against a deliberate push). That is the owner approving
#     someone else's PR at the head it had when the label was added, diff (including any
#     workflow edit) and all. A push or reopen after the label disarms the PR until the label
#     is removed and added again; a label added by anyone else does not arm.
#
# The timeline records pushes made while the PR is open. The commits a PR is opened with
# are the opener's: on the author path, the author vouches for them by opening it. A push
# made while the PR is closed is not recorded (per Gitea's source), and whether reopening
# records the head it reopens at is unverified, so a reopen counts as a push: it disarms an
# earlier label, and on the author path a reopen by anyone outside ARM_AUTHORS sends the PR
# to the label path.
#
# Applying the label fires `pull_request` `labeled`, which re-runs ci.yml (verified on
# Gitea 1.26.2), so ci-slow and merge then proceed in that run.
#
# Inputs (env): PR_NUMBER, PR_AUTHOR, HEAD_SHA (present in the checkout), ARM_AUTHORS,
#   ARM_LABEL, LABEL_ARMERS, and the lib/gitea.sh inputs (GITEA_TOKEN, GITHUB_SERVER_URL,
#   GITHUB_REPOSITORY).
# Exit 0: armed (reason on stdout). Exit 1: not armed or the API failed (::error::).
set -euo pipefail
shopt -s inherit_errexit

here=$(dirname "${BASH_SOURCE[0]}")
# shellcheck source=.gitea/scripts/lib/gitea.sh
source "${here}/lib/gitea.sh"
# shellcheck source=.gitea/scripts/lib/arming.sh
source "${here}/lib/arming.sh"

: "${PR_NUMBER:?}" "${PR_AUTHOR:?}" "${HEAD_SHA:?}" "${ARM_LABEL:?}"
: "${ARM_AUTHORS:?set the ARM_AUTHORS repository variable (space-separated logins whose PRs are armed when opened)}"
: "${LABEL_ARMERS:?set the LABEL_ARMERS repository variable (space-separated logins whose label arms a PR)}"

head_epoch=$(git show -s --format=%ct "${HEAD_SHA}")
labels=$(gitea_api GET "issues/${PR_NUMBER}/labels")
timeline=$(gitea_paged "issues/${PR_NUMBER}/timeline")
arm_decide "$PR_AUTHOR" "$labels" "$timeline" "$head_epoch"
