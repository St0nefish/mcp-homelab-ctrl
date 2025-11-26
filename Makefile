.PHONY: dev-build dev-shell typecheck test test-unit test-integration all clean

dev-build:
	docker compose -f docker-compose.dev.yml build

dev-shell:
	docker compose -f docker-compose.dev.yml run --rm deployer-dev

typecheck:
	docker compose -f docker-compose.dev.yml run --rm deployer-dev mypy deployer/ remote/

# Run unit tests only (exclude integration tests)
test-unit: typecheck
	docker compose -f docker-compose.dev.yml run --rm deployer-dev pytest -v -m "not integration"

# Run unit tests (same as test-unit, default for CI)
test: test-unit

# Run integration tests (requires Docker)
# Builds deployer image, starts DinD test node, runs deployer against it
test-integration:
	./deployer/tests/integration/run-integration-tests.sh

# Run all tests (unit + integration)
test-all: test-unit test-integration

all: typecheck test

clean:
	docker compose -f docker-compose.dev.yml down
	cd deployer/tests/integration && docker compose -f docker-compose.test.yml down -v 2>/dev/null || true
	rm -rf deployer/tests/integration/ssh_keys
	find . -type d -name __pycache__ -exec rm -rf {} +
	find . -type f -name "*.pyc" -delete
