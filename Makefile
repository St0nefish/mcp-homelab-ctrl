.PHONY: dev-build dev-shell test test-typecheck test-unit test-integration clean \
        vm-test vm-build vm-shell vm-clean

dev-build:
	docker compose -f docker-compose.dev.yml build

dev-shell:
	docker compose -f docker-compose.dev.yml run --rm deployer-dev

# Run type checking
test-typecheck:
	docker compose -f docker-compose.dev.yml run --rm deployer-dev mypy deployer/

# Run unit tests only (exclude integration tests)
test-unit: test-typecheck
	docker compose -f docker-compose.dev.yml run --rm deployer-dev pytest -v -m "not integration"

# Run integration tests (requires Docker)
# Builds deployer image, starts DinD test node, runs deployer against it
test-integration:
	./deployer/tests/integration/run-integration-tests.sh

# Run all tests (unit + integration)
test: test-unit test-integration

clean:
	docker compose -f docker-compose.dev.yml down
	cd deployer/tests/integration && docker compose -f docker-compose.test.yml down -v 2>/dev/null || true
	rm -rf deployer/tests/integration/ssh_keys
	find . -type d -name __pycache__ -exec rm -rf {} +
	find . -type f -name "*.pyc" -delete

# VM-based integration tests (for ZFS/btrfs rollback testing)
# Requires: VM_TEST_HOST, VM_TEST_USER, VM_TEST_SSH_KEY, VM_TEST_REMOTE_PATH env vars
vm-test:
	./deployer/tests/integration/vm/vm-test-remote.sh

vm-build:
	./deployer/tests/integration/vm/vm-test-remote.sh --build-only

vm-shell:
	./deployer/tests/integration/vm/vm-test-remote.sh --shell

vm-clean:
	./deployer/tests/integration/vm/vm-test-remote.sh --clean-all
