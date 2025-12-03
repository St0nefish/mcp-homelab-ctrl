.PHONY: dev-build dev-shell test test-typecheck test-unit test-integration clean \
        vm-test vm-build vm-boot vm-pytest vm-stop vm-shell vm-clean vm-local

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
# Local: Set VM_HOST=localhost in vm.conf.local (requires KVM access)
# Remote: Set VM_HOST, VM_USER, VM_SSH_KEY in vm.conf.local
vm-test:
	./deployer/tests/integration/vm/vm-test.sh

vm-build:
	./deployer/tests/integration/vm/vm-test.sh --build-only

# Separate lifecycle steps for debugging
vm-boot:
	./deployer/tests/integration/vm/vm-test.sh --boot

vm-pytest:
	./deployer/tests/integration/vm/vm-test.sh --pytest

vm-stop:
	./deployer/tests/integration/vm/vm-test.sh --stop

vm-shell:
	./deployer/tests/integration/vm/vm-test.sh --shell

vm-clean:
	./deployer/tests/integration/vm/vm-test.sh --clean-all

# Local VM testing (boots fresh VM, runs tests, cleans up)
# Requires vm.conf.local configured for your environment
vm-local:
	./deployer/tests/integration/vm/vm-local-test.sh
