#!/bin/bash
# Quick test deployment script
set -euo pipefail

echo "=== Homelab Deployment Test ==="
echo

# 1. Start test node
echo "▶ Starting test node..."
docker compose up -d
sleep 3

# 2. Wait for SSH to be ready
echo "▶ Waiting for SSH..."
for i in {1..30}; do
    if ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -p 2222 testuser@localhost -o PasswordAuthentication=no echo "SSH ready" 2>/dev/null; then
        break
    fi
    if [ $i -eq 30 ]; then
        echo "✗ SSH not ready after 30 seconds"
        exit 1
    fi
    sleep 1
done

echo "✓ Test node is ready"
echo

# 3. Instructions for manual testing
echo "Test node is running! Next steps:"
echo
echo "1. Setup SSH key (one-time):"
echo "   ssh-keygen -t rsa -f ~/.ssh/test_key -N \"\""
echo "   ssh-copy-id -o StrictHostKeyChecking=no -i ~/.ssh/test_key -p 2222 testuser@localhost"
echo
echo "2. Run deployment test:"
echo "   cd .."
echo "   make dev-shell"
echo "   # Inside container:"
echo "   export SSH_KEY=\"\$(cat ~/.ssh/test_key)\""
echo "   homelab-deploy setup-ssh test-node"
echo "   homelab-deploy deploy project test-node test-hello"
echo
echo "3. Verify:"
echo "   ssh -i ~/.ssh/test_key -p 2222 testuser@localhost docker ps"
echo "   curl http://localhost:8080"
echo
echo "4. Cleanup:"
echo "   docker compose down -v"
echo
