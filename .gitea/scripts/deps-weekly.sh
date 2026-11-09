#!/usr/bin/env bash
# deps-weekly.yml: the RustSec advisory check and the outdated-dependency check, run on the
# default branch. Fails (exit 1) when either finds anything. With GITEA_TOKEN set it also
# keeps ONE open issue titled "deps: outdated or advised dependencies" in step with the
# result: opened (or its body replaced) with the findings, closed once everything is clean.
# Without the token, or if the issue API refuses it (the token needs the write:issue scope),
# the run still fails on a finding and only warns about the issue.
#
# Inputs (env): GITEA_TOKEN (optional; ci-bot), and from Gitea Actions GITHUB_SERVER_URL,
# GITHUB_REPOSITORY, GITHUB_RUN_ID. Run from the repository root, with a Rust toolchain.
set -euo pipefail
shopt -s inherit_errexit

here=$(dirname "${BASH_SOURCE[0]}")
title="deps: outdated or advised dependencies"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
report="${work}/report.md"
: >"$report"
status=0

echo "::group::RustSec advisories"
if "${here}/check-advisories.sh" >"${work}/advisories.txt" 2>&1; then
  cat "${work}/advisories.txt"
else
  status=1
  cat "${work}/advisories.txt"
  {
    printf '### RustSec advisories (cargo deny check advisories)\n\n```\n'
    tail -c 30000 "${work}/advisories.txt"
    printf '```\n\n'
  } >>"$report"
fi
echo "::endgroup::"

echo "::group::Outdated dependencies"
rc=0
"${here}/check-outdated.sh" >"${work}/outdated.txt" 2>"${work}/outdated.err" || rc=$?
cat "${work}/outdated.txt" "${work}/outdated.err"
if ((rc == 1)); then
  status=1
  {
    printf '### Outdated dependencies\n\n'
    cat "${work}/outdated.txt"
    printf '\n'
  } >>"$report"
elif ((rc != 0)); then
  # The check itself broke (index unreachable, cargo failed): fail, but say nothing about
  # dependencies, and leave the open issue as it is.
  echo "::error::check-outdated.sh failed (exit ${rc})"
  exit "$rc"
fi
echo "::endgroup::"

if [[ -z "${GITEA_TOKEN:-}" ]]; then
  echo "::warning::GITEA_TOKEN is not set: no issue is filed."
  exit "$status"
fi

# shellcheck source=.gitea/scripts/lib/gitea.sh
source "${here}/lib/gitea.sh"

file_issue() {
  local issues number body run_url
  issues=$(gitea_paged "issues?state=open&type=issues") || return 1
  number=$(jq -r --arg t "$title" '[.[] | select(.title == $t)][0].number // empty' <<<"$issues")
  if ((status == 0)); then
    if [[ -n "$number" ]]; then
      gitea_api PATCH "issues/${number}" '{"state":"closed"}' >/dev/null || return 1
      echo "Closed #${number}: nothing is outdated or advised against."
    fi
    return 0
  fi
  run_url="${GITHUB_SERVER_URL%/}/${GITHUB_REPOSITORY}/actions/runs/${GITHUB_RUN_ID:-0}"
  body=$(printf 'Found by the weekly dependency check (%s).\n\nThe workspace tracks the latest release of every dependency (CLAUDE.md, "Dependencies stay current"). Update what is listed, or record an exception with its reason and an issue.\n\n%s' "$run_url" "$(cat "$report")")
  if [[ -n "$number" ]]; then
    gitea_api PATCH "issues/${number}" "$(jq -nc --arg b "$body" '{body: $b}')" >/dev/null || return 1
    echo "Updated #${number}."
  else
    gitea_api POST issues "$(jq -nc --arg t "$title" --arg b "$body" '{title: $t, body: $b}')" >/dev/null || return 1
    echo "Opened an issue: ${title}."
  fi
}

file_issue || echo "::warning::could not update the tracking issue (does GIT_PUSH_TOKEN carry write:issue?)."
exit "$status"
