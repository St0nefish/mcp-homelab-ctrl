#!/bin/bash
# Integration tests for homelab-deployer
# Runs the actual deployer Docker image against a DinD test node

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/../../.." && pwd)"
FIXTURES_DIR="$SCRIPT_DIR/../fixtures"

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

log_info() { echo -e "${GREEN}[INFO]${NC} $1"; }
log_warn() { echo -e "${YELLOW}[WARN]${NC} $1"; }
log_error() { echo -e "${RED}[ERROR]${NC} $1"; }
log_step() { echo -e "\n${GREEN}==>${NC} $1"; }

# Cleanup function
cleanup() {
    log_step "Cleaning up..."
    cd "$SCRIPT_DIR"
    docker compose -f docker-compose.test.yml down -v 2>/dev/null || true
}

# Set trap for cleanup on exit
trap cleanup EXIT

# Generate SSH keys if needed
setup_ssh_keys() {
    log_step "Setting up SSH keys..."

    mkdir -p "$SCRIPT_DIR/ssh_keys"

    if [[ ! -f "$SCRIPT_DIR/ssh_keys/id_rsa" ]]; then
        ssh-keygen -t rsa -b 2048 -f "$SCRIPT_DIR/ssh_keys/id_rsa" -N "" -C "test@integration"
        log_info "Generated new SSH key pair"
    else
        log_info "Using existing SSH keys"
    fi

    # Create authorized_keys from public key
    cp "$SCRIPT_DIR/ssh_keys/id_rsa.pub" "$SCRIPT_DIR/ssh_keys/authorized_keys"
    chmod 600 "$SCRIPT_DIR/ssh_keys/authorized_keys"
}

# Start test infrastructure
start_test_node() {
    log_step "Starting test node..."

    cd "$SCRIPT_DIR"
    docker compose -f docker-compose.test.yml up -d --build

    log_info "Waiting for test node to be healthy..."

    local retries=30
    while [[ $retries -gt 0 ]]; do
        if docker compose -f docker-compose.test.yml ps --format json | grep -q '"Health":"healthy"'; then
            log_info "Test node is healthy"

            # Setup SSH keys via docker exec
            log_info "Configuring SSH keys..."
            local container_id
            container_id=$(get_test_node_container)
            local pubkey
            pubkey=$(cat "$SCRIPT_DIR/ssh_keys/id_rsa.pub")

            docker exec "$container_id" sh -c "
                mkdir -p /home/deploy/.ssh && \
                echo '$pubkey' > /home/deploy/.ssh/authorized_keys && \
                chmod 700 /home/deploy/.ssh && \
                chmod 600 /home/deploy/.ssh/authorized_keys && \
                chown -R deploy:deploy /home/deploy/.ssh
            "
            log_info "SSH keys configured"
            return 0
        fi
        sleep 2
        retries=$((retries - 1))
    done

    log_error "Test node failed to become healthy"
    docker compose -f docker-compose.test.yml logs
    return 1
}

# Get the test node container name
get_test_node_container() {
    docker compose -f "$SCRIPT_DIR/docker-compose.test.yml" ps -q test-node
}

# Get the test network name
get_test_network() {
    docker inspect "$(get_test_node_container)" --format '{{range $k, $v := .NetworkSettings.Networks}}{{$k}}{{end}}'
}

# Run deployer command
run_deployer() {
    local network="$1"
    shift

    # Mount fixtures as workspace root (mimics real project structure)
    # Fixtures contains: global.env, nodes/ (all .env files can be git-crypt encrypted)
    docker run --rm \
        --network "$network" \
        -v "$SCRIPT_DIR/ssh_keys/id_rsa:/tmp/ssh_key:ro" \
        -v "$FIXTURES_DIR:/workspace:ro" \
        --entrypoint bash \
        homelab-deployer \
        -c "mkdir -p /root/.ssh && cp /tmp/ssh_key /root/.ssh/id_rsa && chmod 600 /root/.ssh/id_rsa && echo 'StrictHostKeyChecking no' > /root/.ssh/config && homelab-deploy $*"
}

# Run command on test node
run_on_test_node() {
    docker exec "$(get_test_node_container)" "$@"
}

# Test: SSH connectivity
test_ssh_connectivity() {
    log_step "Test: SSH connectivity"

    local network
    network=$(get_test_network)

    # Need to ensure SSH key has correct permissions inside container
    # Create a temp script that fixes perms and runs SSH
    local result
    result=$(docker run --rm \
        --network "$network" \
        -v "$SCRIPT_DIR/ssh_keys/id_rsa:/tmp/id_rsa:ro" \
        homelab-deployer \
        bash -c "cp /tmp/id_rsa /root/.ssh/id_rsa && chmod 600 /root/.ssh/id_rsa && ssh -i /root/.ssh/id_rsa -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null deploy@test-node echo 'SSH connection successful'" 2>&1)

    if echo "$result" | grep -q "SSH connection successful"; then
        log_info "PASSED: SSH connectivity"
    else
        log_error "FAILED: SSH connectivity"
        log_error "$result"
        return 1
    fi
}

# Test: Setup SSH (adds host keys to known_hosts)
test_setup_ssh() {
    log_step "Test: Setup SSH command"

    local network
    network=$(get_test_network)

    # Run setup-ssh command
    run_deployer "$network" setup-ssh test-node

    log_info "PASSED: Setup SSH"
}

# Test: Deploy basic project
test_deploy_basic_project() {
    log_step "Test: Deploy basic project"

    local network
    network=$(get_test_network)

    # Run deploy command
    run_deployer "$network" deploy project test-node test-app-basic

    # Wait for container to start
    sleep 5

    # Verify container is running on test node
    run_on_test_node docker ps --format '{{.Names}}' | grep -q "test-app-basic"

    log_info "PASSED: Deploy basic project"
}

# Test: Deploy with environment variables (3-tier hierarchy)
test_deploy_with_env() {
    log_step "Test: Deploy with environment variables (3-tier hierarchy)"

    local network
    network=$(get_test_network)

    # Run deploy command
    run_deployer "$network" deploy project test-node test-app-with-env

    # Wait for container to start
    sleep 5

    # Verify container is running
    run_on_test_node docker ps --format '{{.Names}}' | grep -q "test-app-with-env"

    # Get container logs (env vars are printed by the container)
    local env_output
    env_output=$(run_on_test_node docker logs test-app-with-env 2>&1)

    echo "$env_output"

    # Verify all environment variables from different levels
    # All .env files can be git-crypt encrypted - hierarchy is:
    # 1. global.env
    # 2. nodes/{node}/node.env
    # 3. nodes/{node}/{project}/project.env
    local failed=0

    # Global env (includes secrets now)
    echo "$env_output" | grep -q "GLOBAL_VAR=from_global" || { log_error "Missing GLOBAL_VAR from global.env"; failed=1; }
    echo "$env_output" | grep -q "GLOBAL_SECRET=secret_from_global" || { log_error "Missing GLOBAL_SECRET from global.env"; failed=1; }

    # Node env (includes secrets now)
    echo "$env_output" | grep -q "NODE_VAR=from_node" || { log_error "Missing NODE_VAR from node.env"; failed=1; }
    echo "$env_output" | grep -q "NODE_SECRET=secret_from_node" || { log_error "Missing NODE_SECRET from node.env"; failed=1; }

    # Project env (includes secrets now)
    echo "$env_output" | grep -q "PROJECT_VAR=from_project" || { log_error "Missing PROJECT_VAR from project.env"; failed=1; }
    echo "$env_output" | grep -q "PROJECT_SECRET=secret_from_project" || { log_error "Missing PROJECT_SECRET from project.env"; failed=1; }

    # Override test - project env should override node which overrides global
    echo "$env_output" | grep -q "SECRET_OVERRIDE=project_secret_value" || { log_error "SECRET_OVERRIDE should be project_secret_value (project wins)"; failed=1; }

    # PROJECT_BASE_PATH should be set from deploy.json
    echo "$env_output" | grep -q "PROJECT_BASE_PATH=" || { log_error "Missing PROJECT_BASE_PATH"; failed=1; }

    if [[ $failed -eq 1 ]]; then
        log_error "FAILED: Deploy with environment variables"
        return 1
    fi

    log_info "PASSED: Deploy with environment variables"
}

# Test: Validate compose file
test_validate() {
    log_step "Test: Validate compose file"

    local network
    network=$(get_test_network)

    # Run validate command
    run_deployer "$network" validate test-node test-app-basic

    log_info "PASSED: Validate compose file"
}

# Test: Pytest integration tests
test_pytest_integration() {
    log_step "Test: Pytest integration tests"

    local network
    network=$(get_test_network)

    # Get test node port (it's mapped to 2222 on the host network, but internal is 22)
    # Inside the docker network, we access it directly on port 22

    # Run pytest inside the dev container against the test node
    # Mount both the source code and SSH keys
    docker run --rm \
        --network "$network" \
        -v "$PROJECT_ROOT:/workspace" \
        -v "$SCRIPT_DIR/ssh_keys:/tmp/ssh_keys:ro" \
        -e TEST_NODE_HOST=test-node \
        -e TEST_NODE_PORT=22 \
        -e TEST_NODE_USER=deploy \
        -e SSH_KEY_PATH=/tmp/ssh_keys/id_rsa \
        -w /workspace \
        --entrypoint bash \
        homelab-deployer \
        -c "pip install -q pytest && pytest -v -m integration deployer/tests/integration/"

    log_info "PASSED: Pytest integration tests"
}

# Test: CLI help
test_cli_help() {
    log_step "Test: CLI help"

    docker run --rm homelab-deployer homelab-deploy --help | grep -q "Homelab deployment tools"

    log_info "PASSED: CLI help"
}

# Test: CLI version
test_cli_version() {
    log_step "Test: CLI version"

    EXPECTED_VERSION=$(cat "$PROJECT_ROOT/VERSION")
    docker run --rm homelab-deployer homelab-deploy --version | grep -q "$EXPECTED_VERSION"

    log_info "PASSED: CLI version"
}

# Main test runner
main() {
    log_step "Starting integration tests"

    # Build deployer image
    log_step "Building deployer image..."
    cd "$PROJECT_ROOT"
    docker build -t homelab-deployer .

    # Setup
    setup_ssh_keys
    start_test_node

    # Run tests
    local failed=0

    test_cli_help || failed=1
    test_cli_version || failed=1
    test_ssh_connectivity || failed=1
    test_setup_ssh || failed=1
    test_validate || failed=1
    test_deploy_basic_project || failed=1
    test_deploy_with_env || failed=1

    # Run pytest integration tests
    test_pytest_integration || failed=1

    # Summary
    echo ""
    if [[ $failed -eq 0 ]]; then
        log_step "All integration tests passed!"
        exit 0
    else
        log_error "Some integration tests failed"
        exit 1
    fi
}

main "$@"
