# DinD (Docker-in-Docker) Test Infrastructure

Local Docker-based test infrastructure for safely testing the deployment system without touching real nodes. This is for local development testing - CI uses VM-based tests in `../vm/`.

## Components

- **test-node**: Docker container that simulates a deployment target
  - Runs SSH server on port 2222
  - Has Docker + docker-compose installed
  - User: `testuser` / Password: `testpass`
  - Python 3 installed for remote utilities

## Quick Start

### 1. Start the test node

```bash
cd deployer/tests/integration/dind
docker compose up -d
```

### 2. Setup SSH keys and test connectivity

From the homelab root directory:

```bash
# Generate a test SSH key (one-time)
ssh-keygen -t rsa -f ~/.ssh/test_key -N ""

# Copy key to test node
ssh-copy-id -i ~/.ssh/test_key -p 2222 testuser@localhost

# Test connection
ssh -i ~/.ssh/test_key -p 2222 testuser@localhost "echo 'Connection successful'"
```

### 3. Run deployment test

```bash
# From homelab root, using dev container
make dev-shell

# Inside container:
export SSH_KEY="$(cat ~/.ssh/test_key)"
homelab-deploy setup-ssh test-node
homelab-deploy deploy project test-node test-hello
```

### 4. Verify deployment

```bash
# Check containers on test node
ssh -i ~/.ssh/test_key -p 2222 testuser@localhost "docker ps"

# Check deployed files
ssh -i ~/.ssh/test_key -p 2222 testuser@localhost "ls -la /tmp/homelab-test/hello"

# Check nginx
curl http://localhost:8080
```

### 5. Cleanup

```bash
# Stop and remove test node
cd deployer/tests/integration/dind
docker compose down -v

# Remove deployed files
ssh -i ~/.ssh/test_key -p 2222 testuser@localhost "rm -rf /tmp/homelab-test"
```

## What Gets Tested

- ✅ SSH connectivity with non-standard port
- ✅ Environment variable merging
- ✅ Docker compose validation
- ✅ Container deployment
- ✅ File permissions and ownership

## Limitations

- ❌ No ZFS testing (requires privileged container or real system)
- ⚠️ Docker-in-Docker (DinD) - slightly different from real deployment

## Troubleshooting

**Can't connect to test node:**
```bash
# Check if container is running
docker ps | grep test-node

# Check SSH is listening
docker exec test-node netstat -tlnp | grep 22
```

**Deployment fails:**
```bash
# Check logs
docker compose logs test-node

# SSH into test node manually
ssh -i ~/.ssh/test_key -p 2222 testuser@localhost
```

**Docker not working in test node:**
```bash
# Check Docker daemon
docker exec test-node docker ps

# Restart test node
docker compose restart test-node
```
