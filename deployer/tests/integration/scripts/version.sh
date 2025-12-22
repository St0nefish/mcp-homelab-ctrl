#!/bin/bash
# version.sh - Calculate VM image version
#
# Usage:
#   ./version.sh [--next|--latest|--next-image|--latest-image]
#
# Outputs the requested version info. Defaults to --latest.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VM_DIR="$(dirname "$SCRIPT_DIR")"

# Source config for paths
source "${VM_DIR}/vm.conf"
[[ -f "${VM_DIR}/vm.conf.local" ]] && source "${VM_DIR}/vm.conf.local"

VERSION_FILE="${VM_DIR}/VERSION"

if [[ ! -f "$VERSION_FILE" ]]; then
    echo "Error: VERSION file not found" >&2
    exit 1
fi

MAJOR_MINOR=$(cat "$VERSION_FILE" | tr -d '[:space:]')

# Find highest existing patch version for this major.minor
latest_patch=-1
shopt -s nullglob
for img in "${VM_IMAGE_DIR}/${VM_BASE_IMAGE_NAME}-${MAJOR_MINOR}."*.qcow2; do
    if [[ -f "$img" ]]; then
        patch=$(basename "$img" | sed -E "s/.*-${MAJOR_MINOR}\.([0-9]+)\.qcow2/\1/")
        if [[ "$patch" =~ ^[0-9]+$ ]] && [[ "$patch" -gt "$latest_patch" ]]; then
            latest_patch=$patch
        fi
    fi
done
shopt -u nullglob

next_patch=$((latest_patch + 1))

NEXT_VERSION="${MAJOR_MINOR}.${next_patch}"
if [[ "$latest_patch" -ge 0 ]]; then
    LATEST_VERSION="${MAJOR_MINOR}.${latest_patch}"
else
    LATEST_VERSION=""
fi

NEXT_IMAGE="${VM_IMAGE_DIR}/${VM_BASE_IMAGE_NAME}-${NEXT_VERSION}.qcow2"
if [[ -n "$LATEST_VERSION" ]]; then
    LATEST_IMAGE="${VM_IMAGE_DIR}/${VM_BASE_IMAGE_NAME}-${LATEST_VERSION}.qcow2"
else
    LATEST_IMAGE=""
fi

# Output requested value
case "${1:---latest}" in
    --next)
        echo "$NEXT_VERSION"
        ;;
    --latest)
        echo "$LATEST_VERSION"
        ;;
    --next-image)
        echo "$NEXT_IMAGE"
        ;;
    --latest-image)
        echo "$LATEST_IMAGE"
        ;;
    --all)
        echo "MAJOR_MINOR=$MAJOR_MINOR"
        echo "LATEST_VERSION=$LATEST_VERSION"
        echo "NEXT_VERSION=$NEXT_VERSION"
        echo "LATEST_IMAGE=$LATEST_IMAGE"
        echo "NEXT_IMAGE=$NEXT_IMAGE"
        ;;
    *)
        echo "Usage: $0 [--next|--latest|--next-image|--latest-image|--all]" >&2
        exit 1
        ;;
esac
