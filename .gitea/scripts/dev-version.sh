#!/usr/bin/env bash
# Computes the dev-image version and tags for a commit on master.
#
#   version  <x.y.z>-dev.<n>: x.y.z is the manifest version at the commit — on master
#            always the NEXT release, since the release workflow's roll PR moves it past
#            every release — and n is the number of first-parent commits (one per merged
#            PR) since the latest stable release tag reachable from the commit (every
#            first-parent commit before the first release). Semver-valid, and it sorts
#            after the release it follows.
#   sha_tag  sha-<full commit sha>: what release.yml promotes.
#
# A commit whose manifest still names an already-released version (merged after a release
# but before its roll PR) would get <released>-dev.<n>, which sorts BEFORE that release; it
# is labelled <released patch + 1>-dev.<n> instead, with a warning.
#
# Needs full history and tags (actions/checkout with fetch-depth: 0). Read-only.
# Inputs (env): COMMIT (default HEAD).
# Outputs (stdout, and $GITHUB_OUTPUT when set): commit, version, sha_tag.
set -euo pipefail
shopt -s inherit_errexit

commit=$(git rev-parse --verify "${COMMIT:-HEAD}^{commit}")
semver='^([0-9]+)\.([0-9]+)\.([0-9]+)$'
base=$("$(dirname "${BASH_SOURCE[0]}")/manifest-version.sh" "$commit")

if tag=$(git describe --tags --abbrev=0 --match 'v[0-9]*' --exclude '*-*' "$commit" 2>/dev/null); then
  if [[ ! "${tag#v}" =~ $semver ]]; then
    echo "::error::release tag ${tag} is not v<major>.<minor>.<patch>"
    exit 1
  fi
  next="${BASH_REMATCH[1]}.${BASH_REMATCH[2]}.$((BASH_REMATCH[3] + 1))"
  if [[ "$base" == "${tag#v}" || "$(printf '%s\n' "$base" "${tag#v}" | sort -V | tail -n 1)" != "$base" ]]; then
    echo "::warning::the manifest at ${commit} names ${base}, not later than the latest release ${tag}; the roll PR has not landed yet, so this build is labelled ${next}." >&2
    base=$next
  fi
  count=$(git rev-list --first-parent --count "${tag}..${commit}")
else
  count=$(git rev-list --first-parent --count "$commit")
fi

{
  echo "commit=${commit}"
  echo "version=${base}-dev.${count}"
  echo "sha_tag=sha-${commit}"
} | tee -a "${GITHUB_OUTPUT:-/dev/null}"
