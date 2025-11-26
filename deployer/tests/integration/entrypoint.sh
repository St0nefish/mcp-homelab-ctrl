#!/bin/bash
set -e

# Start Docker daemon in background
dockerd-entrypoint.sh &

# Wait for Docker daemon to be ready
echo "Waiting for Docker daemon..."
timeout 60 bash -c 'until docker info >/dev/null 2>&1; do sleep 1; done'
echo "Docker daemon ready"

# Start SSH daemon in foreground
echo "Starting SSH daemon..."
exec /usr/sbin/sshd -D -e
