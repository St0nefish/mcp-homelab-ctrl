.PHONY: dev-build dev-shell test test-typecheck test-unit test-dind test-vm clean \
        vm-build vm-boot vm-pytest vm-stop vm-shell vm-clean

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

# Run integration tests via DinD (fast, no ZFS/btrfs)
test-dind:
	./deployer/tests/integration/run-integration-tests.sh

# Run integration tests against QEMU VM (full, includes ZFS/btrfs)
# Runs as 3 discrete steps: boot -> pytest -> stop
# CI can run these as separate jobs for better status visibility
test-vm: vm-boot vm-pytest vm-stop

# Run all tests (unit + VM integration)
test: test-unit test-vm

clean:
	docker compose -f docker-compose.dev.yml down
	cd deployer/tests/integration && docker compose -f docker-compose.test.yml down -v 2>/dev/null || true
	rm -rf deployer/tests/integration/ssh_keys
	find . -type d -name __pycache__ -exec rm -rf {} +
	find . -type f -name "*.pyc" -delete

# VM lifecycle commands for debugging
vm-build:
	./deployer/tests/integration/vm/vm-test.sh --build-only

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
