#!/bin/bash
# wait-for-ssh.sh - Wait for SSH to become available on the VM
#
# Usage:
#   ./wait-for-ssh.sh [options]
#
# Options:
#   --host HOST      Host to connect to (default: localhost)
#   --port PORT      SSH port (default: 2222)
#   --user USER      SSH user (default: deploy)
#   --key PATH       SSH private key (required)
#   --timeout SECS   Timeout in seconds (default: 120)

set -euo pipefail

# Defaults
HOST="localhost"
PORT="2222"
USER="deploy"
SSH_KEY=""
TIMEOUT=120

# Parse arguments
while [[ $# -gt 0 ]]; do
    case $1 in
        --host)
            HOST="$2"
            shift 2
            ;;
        --port)
            PORT="$2"
            shift 2
            ;;
        --user)
            USER="$2"
            shift 2
            ;;
        --key)
            SSH_KEY="$2"
            shift 2
            ;;
        --timeout)
            TIMEOUT="$2"
            shift 2
            ;;
        *)
            echo "Unknown option: $1"
            exit 1
            ;;
    esac
done

if [[ -z "$SSH_KEY" ]]; then
    echo "Error: --key is required"
    exit 1
fi

START_TIME=$(date +%s)
DEADLINE=$((START_TIME + TIMEOUT))

echo "Waiting for SSH at ${HOST}:${PORT} (timeout: ${TIMEOUT}s)..."

while true; do
    NOW=$(date +%s)
    if [[ $NOW -ge $DEADLINE ]]; then
        echo "Timeout waiting for SSH"
        exit 1
    fi

    # Try to connect and run a simple command
    if ssh -i "$SSH_KEY" \
           -o StrictHostKeyChecking=no \
           -o UserKnownHostsFile=/dev/null \
           -o BatchMode=yes \
           -o ConnectTimeout=5 \
           -p "$PORT" \
           "${USER}@${HOST}" \
           "test -f /run/cloud-init-complete" 2>/dev/null; then
        ELAPSED=$((NOW - START_TIME))
        echo "SSH ready after ${ELAPSED}s"
        exit 0
    fi

    sleep 2
done
