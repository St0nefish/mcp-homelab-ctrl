#!/bin/bash
# run-integration-tests.sh - Unified integration test runner
#
# Auto-detects CI vs local environment and runs the appropriate script.
#
# Usage:
#   ./run-integration-tests.sh              # Run all tests
#   ./run-integration-tests.sh zfs          # Run specific test
#   ./run-integration-tests.sh --shell      # Boot VM and get shell (local only)
#   ./run-integration-tests.sh --cleanup    # Cleanup failed runs
#
# Environment detection:
#   CI mode:    When CI=true or GITHUB_ACTIONS is set
#   Local mode: Otherwise (requires vm.conf.local)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Detect CI environment
is_ci() {
    [[ -n "${CI:-}" || -n "${GITHUB_ACTIONS:-}" || -n "${GITEA_ACTIONS:-}" ]]
}

# Parse args
ACTION=""
TEST_PATTERN=""
while [[ $# -gt 0 ]]; do
    case $1 in
        --shell)
            ACTION="shell"
            shift
            ;;
        --cleanup)
            ACTION="cleanup"
            shift
            ;;
        --no-cleanup)
            export SKIP_CLEANUP=1
            shift
            ;;
        -*)
            echo "Unknown option: $1" >&2
            exit 1
            ;;
        *)
            TEST_PATTERN="$1"
            shift
            ;;
    esac
done

if is_ci; then
    echo "==> CI environment detected"

    if [[ "${ACTION}" == "shell" ]]; then
        echo "ERROR: --shell is not supported in CI" >&2
        exit 1
    fi

    if [[ "${ACTION}" == "cleanup" ]]; then
        exec "${SCRIPT_DIR}/vm-test.sh" --stop
    fi

    # CI uses discrete steps in workflow, but support full cycle for convenience
    exec "${SCRIPT_DIR}/vm-test.sh"
else
    echo "==> Local environment detected"

    if [[ "${ACTION}" == "cleanup" ]]; then
        exec "${SCRIPT_DIR}/vm-local-teardown.sh"
    fi

    if [[ "${ACTION}" == "shell" ]]; then
        exec "${SCRIPT_DIR}/vm-local-test.sh" --shell
    fi

    if [[ -n "${TEST_PATTERN}" ]]; then
        exec "${SCRIPT_DIR}/vm-local-test.sh" "${TEST_PATTERN}"
    fi

    exec "${SCRIPT_DIR}/vm-local-test.sh"
fi
