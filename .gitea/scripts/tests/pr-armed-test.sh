#!/usr/bin/env bash
# Tests lib/arming.sh `arm_decide` (the rule pr-armed.sh applies) on canned label lists
# and timelines. Run from anywhere; exits 1 if any case fails. ci.yml `lint` runs it.
set -euo pipefail
shopt -s inherit_errexit

# shellcheck source=.gitea/scripts/lib/arming.sh
source "$(dirname "${BASH_SOURCE[0]}")/../lib/arming.sh"

export ARM_AUTHORS="owner ci-bot" LABEL_ARMERS="owner" ARM_LABEL="automerge" PR_NUMBER=7

T0=1767225600 # 2026-01-01T00:00:00Z
at() { date -u -d "@$((T0 + $1))" +%Y-%m-%dT%H:%M:%SZ; }

# Timeline events: push <id> <login> <t>; reopen <id> <login> <t>; label <id> <login> <t> [add|remove]; comment <id>.
push() {
  jq -nc --argjson id "$1" --arg u "$2" --arg t "$(at "$3")" \
    '{id: $id, type: "pull_push", user: {login: $u}, created_at: $t, body: "{\"is_force_push\":false,\"commit_ids\":[\"abc\"]}"}'
}
reopen() {
  jq -nc --argjson id "$1" --arg u "$2" --arg t "$(at "$3")" \
    '{id: $id, type: "reopen", user: {login: $u}, created_at: $t, body: ""}'
}
label() {
  local body=1
  [[ "${4:-add}" == add ]] || body=""
  jq -nc --argjson id "$1" --arg u "$2" --arg t "$(at "$3")" --arg b "$body" \
    '{id: $id, type: "label", user: {login: $u}, created_at: $t, body: $b, label: {name: "automerge"}}'
}
comment() { jq -nc --argjson id "$1" '{id: $id, type: "comment", user: {login: "someone"}, body: "hi"}'; }
timeline() {
  if (($#)); then printf '%s\n' "$@" | jq -sc .; else echo '[]'; fi
}

WITH_LABEL='[{"name":"automerge"}]'
NO_LABEL='[]'

failed=0
check() {
  local want=$1 name=$2 out rc=0
  shift 2
  out=$(arm_decide "$@") || rc=$?
  if [[ "$want" == armed && $rc -ne 0 ]] || [[ "$want" == refused && $rc -eq 0 ]]; then
    echo "FAIL: ${name}: expected ${want}, got exit ${rc}: ${out}"
    failed=1
  else
    echo "ok: ${name}"
  fi
}

check armed "owner's PR, no pushes" \
  owner "$NO_LABEL" "$(timeline "$(comment 1)")" "$T0"
check armed "owner's PR, pushes by the owner and the CI bot" \
  owner "$NO_LABEL" "$(timeline "$(push 1 owner 10)" "$(push 2 ci-bot 20)")" "$((T0 + 20))"
check refused "owner's PR, a collaborator pushed, no label" \
  owner "$NO_LABEL" "$(timeline "$(push 1 owner 10)" "$(push 2 collab 20)")" "$((T0 + 20))"
check refused "owner's PR, a push with no recorded pusher, no label" \
  owner "$NO_LABEL" "$(timeline "$(push 1 owner 10)" '{"id":2,"type":"pull_push","user":null}')" "$((T0 + 20))"
check armed "owner's PR, a collaborator pushed, then the owner labelled" \
  owner "$WITH_LABEL" "$(timeline "$(push 1 collab 10)" "$(label 2 owner 20)")" "$((T0 + 5))"
check refused "owner's PR, labelled, then a collaborator pushed" \
  owner "$WITH_LABEL" "$(timeline "$(label 1 owner 10)" "$(push 2 collab 20)")" "$((T0 + 15))"
check refused "contributor's PR, no label" \
  collab "$NO_LABEL" "$(timeline)" "$T0"
check armed "contributor's PR labelled by the owner, no push since" \
  collab "$WITH_LABEL" "$(timeline "$(push 1 collab 10)" "$(label 2 owner 20)")" "$((T0 + 5))"
check refused "contributor's PR labelled by the owner, then pushed to" \
  collab "$WITH_LABEL" "$(timeline "$(label 1 owner 10)" "$(push 2 collab 20)")" "$((T0 + 15))"
check refused "contributor's PR labelled by the owner, then pushed to by the owner" \
  collab "$WITH_LABEL" "$(timeline "$(label 1 owner 10)" "$(push 2 owner 20)")" "$((T0 + 15))"
check armed "pushed after a label, label removed and added again" \
  collab "$WITH_LABEL" "$(timeline "$(label 1 owner 10)" "$(push 2 collab 20)" "$(label 3 owner 30 remove)" "$(label 4 owner 40)")" "$((T0 + 15))"
check refused "label added by someone not in LABEL_ARMERS" \
  collab "$WITH_LABEL" "$(timeline "$(label 1 collab 10)")" "$T0"
check refused "label last re-added by someone not in LABEL_ARMERS" \
  collab "$WITH_LABEL" "$(timeline "$(label 1 owner 10)" "$(label 2 collab 20 remove)" "$(label 3 collab 30)")" "$T0"
check refused "label on the PR but no add event" \
  collab "$WITH_LABEL" "$(timeline "$(comment 1)")" "$T0"
check refused "head commit dated after the label, no push event recorded" \
  collab "$WITH_LABEL" "$(timeline "$(label 1 owner 10)")" "$((T0 + 60))"
check refused "unreadable head date" \
  collab "$WITH_LABEL" "$(timeline "$(label 1 owner 10)")" "not-a-date"
check refused "contributor's PR labelled by the owner, then reopened (a push while closed leaves no event)" \
  collab "$WITH_LABEL" "$(timeline "$(label 1 owner 10)" "$(reopen 2 collab 20)")" "$((T0 + 5))"
check refused "contributor's PR labelled by the owner, then reopened by the owner" \
  collab "$WITH_LABEL" "$(timeline "$(label 1 owner 10)" "$(reopen 2 owner 20)")" "$((T0 + 5))"
check armed "contributor's PR reopened, then labelled by the owner" \
  collab "$WITH_LABEL" "$(timeline "$(reopen 1 collab 10)" "$(label 2 owner 20)")" "$((T0 + 5))"
check armed "reopened after a label, label removed and added again" \
  collab "$WITH_LABEL" "$(timeline "$(label 1 owner 10)" "$(reopen 2 collab 20)" "$(label 3 owner 30 remove)" "$(label 4 owner 40)")" "$((T0 + 5))"
check refused "owner's PR reopened by a collaborator, no label" \
  owner "$NO_LABEL" "$(timeline "$(reopen 1 collab 10)")" "$T0"
check armed "owner's PR reopened by the owner" \
  owner "$NO_LABEL" "$(timeline "$(reopen 1 owner 10)")" "$T0"
check armed "owner's PR reopened by a collaborator, then the owner labelled" \
  owner "$WITH_LABEL" "$(timeline "$(reopen 1 collab 10)" "$(label 2 owner 20)")" "$((T0 + 5))"
check refused "owner's PR labelled, then reopened by a collaborator" \
  owner "$WITH_LABEL" "$(timeline "$(label 1 owner 10)" "$(reopen 2 collab 20)")" "$((T0 + 5))"

exit "$failed"
