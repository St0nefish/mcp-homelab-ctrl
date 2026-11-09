# shellcheck shell=bash
# The arming decision of pr-armed.sh, kept free of API calls so a test can feed it
# canned answers (.gitea/scripts/tests/pr-armed-test.sh). Source it; needs jq and GNU date.

# in_list <login> <space-separated logins>
in_list() {
  local who=$1 s
  for s in $2; do [[ "$who" == "$s" ]] && return 0; done
  return 1
}

# arm_decide <author> <labels json> <timeline json> <head committer epoch>
#   Env: ARM_AUTHORS, ARM_LABEL, LABEL_ARMERS.
#   <labels json>    GET issues/<n>/labels
#   <timeline json>  every element of GET issues/<n>/timeline
#   <head committer epoch>  the PR head commit's committer date, seconds since the epoch
#   Exit 0 armed (reason on stdout); exit 1 not armed (::error:: on stdout).
#
# A push to the PR's branch while the PR is open is a timeline event of type "pull_push"
# whose user is the pusher. Timeline events are numbered in the order Gitea wrote them
# (`id`). That order is the guarantee: the label approves the head only when no push event
# is newer than the label add. Gitea's source writes the event only for an open PR's
# head-branch push (read from the source, not tested against the deployed version), so a
# push made while the PR is closed leaves no event. Whether reopening records the head it
# reopens at is unverified, so a reopen (timeline type "reopen") is treated as a push: the
# head may have changed unseen while the PR was closed.
#
#   - Author path: the author is in ARM_AUTHORS and every push event on the PR was made by
#     a login in ARM_AUTHORS, and so was every reopen event: a collaborator who closes the
#     PR, pushes while it is closed and reopens it is a login outside ARM_AUTHORS. A reopen
#     by ARM_AUTHORS vouches for the head the way opening the PR does. Anything else needs
#     the label path.
#   - Label path: ARM_LABEL is on the PR; its most recent add (type "label", body "1") was
#     made by a login in LABEL_ARMERS; and that add is newer than every push event and every
#     reopen event. The label approves the head as it was when it was added: a push or a
#     reopen after it (by anyone) disarms the PR until the label is removed and added
#     again. The head commit's committer date must also not be later than the add; the
#     pusher writes that date, so it adds nothing against a deliberate push and only
#     catches a head committed after the label whose push event a timeline read raced.
arm_decide() {
  local author=$1 labels=$2 timeline=$3 head_epoch=$4
  local pushes reopens foreign reopened_by label_add added_by added_id added_at added_epoch last_push_id last_pusher last_reopen_id

  pushes=$(jq -c '[.[] | select(.type == "pull_push")] | sort_by(.id)' <<<"$timeline")
  reopens=$(jq -c '[.[] | select(.type == "reopen")] | sort_by(.id)' <<<"$timeline")

  if in_list "$author" "$ARM_AUTHORS"; then
    foreign=$(jq -r --arg a "$ARM_AUTHORS" \
      '($a | split(" ") | map(select(. != ""))) as $ok
       | [.[] | (.user.login // "" | if . == "" then "(unknown pusher)" else . end)
                | select(. as $u | $ok | index($u) | not)] | unique | join(" ")' \
      <<<"$(jq -c --argjson r "$reopens" '. + $r' <<<"$pushes")")
    if [[ -z "$foreign" ]]; then
      echo "armed: authored by ${author}, and every push to it and every reopen of it was by ARM_AUTHORS (${ARM_AUTHORS})"
      return 0
    fi
    echo "authored by ${author}, but pushed to or reopened by ${foreign} (not in ARM_AUTHORS): the '${ARM_LABEL}' label must approve the head"
  fi

  if ! jq -e --arg l "$ARM_LABEL" 'any(.[]; .name == $l)' <<<"$labels" >/dev/null; then
    echo "::error::not armed: #${PR_NUMBER:-?} is not authored, pushed to and reopened only by ${ARM_AUTHORS}, and has no '${ARM_LABEL}' label. To approve its head, an account in LABEL_ARMERS (${LABEL_ARMERS}) applies '${ARM_LABEL}'."
    return 1
  fi

  label_add=$(jq -c --arg l "$ARM_LABEL" \
    '[.[] | select(.type == "label" and .label.name == $l and .body == "1")] | sort_by(.id) | last // empty' \
    <<<"$timeline")
  added_by=$(jq -r '.user.login // empty' <<<"${label_add:-null}")
  if [[ -z "$added_by" ]]; then
    echo "::error::not armed: '${ARM_LABEL}' is on #${PR_NUMBER:-?} but the timeline shows nobody adding it."
    return 1
  fi
  if ! in_list "$added_by" "$LABEL_ARMERS"; then
    echo "::error::not armed: '${ARM_LABEL}' on #${PR_NUMBER:-?} was last added by ${added_by}, not one of ${LABEL_ARMERS}."
    return 1
  fi

  added_id=$(jq -r '.id' <<<"$label_add")
  added_at=$(jq -r '.created_at // empty' <<<"$label_add")
  last_push_id=$(jq -r 'last | .id // empty' <<<"$pushes")
  last_pusher=$(jq -r 'last | .user.login // "?"' <<<"$pushes")
  last_reopen_id=$(jq -r 'last | .id // empty' <<<"$reopens")
  reopened_by=$(jq -r 'last | .user.login // "?"' <<<"$reopens")
  if [[ -n "$last_push_id" ]] && ((last_push_id > added_id)); then
    echo "::error::not armed: ${last_pusher} pushed to #${PR_NUMBER:-?} after ${added_by} added '${ARM_LABEL}', so the label does not cover the current head. To approve it, remove '${ARM_LABEL}' and add it again."
    return 1
  fi
  if [[ -n "$last_reopen_id" ]] && ((last_reopen_id > added_id)); then
    echo "::error::not armed: #${PR_NUMBER:-?} was reopened by ${reopened_by} after ${added_by} added '${ARM_LABEL}', and a push made while it was closed leaves no event, so the label does not cover the current head. To approve it, remove '${ARM_LABEL}' and add it again."
    return 1
  fi
  if [[ -z "$added_at" ]] || ! added_epoch=$(date -d "$added_at" +%s 2>/dev/null); then
    echo "::error::not armed: the '${ARM_LABEL}' add event has no readable time ('${added_at}')."
    return 1
  fi
  if ! [[ "$head_epoch" =~ ^[0-9]+$ ]]; then
    echo "::error::not armed: the head commit's committer date '${head_epoch}' is not a time."
    return 1
  fi
  # Not a defence against a deliberate push: the committer date is author-controlled. It
  # refuses a head committed after the label was added whose push event a timeline read
  # missed (the read racing the push); the guarantee is the event order above.
  if ((head_epoch > added_epoch)); then
    echo "::error::not armed: the head commit is dated after ${added_by} added '${ARM_LABEL}' (${added_at}), so the label does not cover it. To approve it, remove '${ARM_LABEL}' and add it again."
    return 1
  fi
  echo "armed: '${ARM_LABEL}' added by ${added_by} at ${added_at}, after the last push to the PR"
}
