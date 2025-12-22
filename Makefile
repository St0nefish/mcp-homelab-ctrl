.PHONY: dev-build dev-shell test test-typecheck test-unit test-integration clean \
        test-integration-shell test-integration-cleanup

dev-build:
	docker compose -f docker-compose.dev.yml build

dev-shell:
	docker compose -f docker-compose.dev.yml run --rm deployer-dev

# =============================================================================
# Testing
# =============================================================================

test-typecheck:
	docker compose -f docker-compose.dev.yml run --rm deployer-dev mypy deployer/

test-unit: test-typecheck
	docker compose -f docker-compose.dev.yml run --rm deployer-dev pytest -v -m "not integration"

# Integration tests - auto-detects CI vs local environment
test-integration:
	./deployer/tests/integration/run-integration-tests.sh

# Run specific test: make test-integration TEST=zfs
test-integration-%:
	./deployer/tests/integration/run-integration-tests.sh $*

# Debug shell into VM (local only)
test-integration-shell:
	./deployer/tests/integration/run-integration-tests.sh --shell

# Cleanup failed integration test runs
test-integration-cleanup:
	./deployer/tests/integration/run-integration-tests.sh --cleanup

# All tests (unit only; integration requires VM infrastructure)
test: test-unit

clean:
	docker compose -f docker-compose.dev.yml down
	find . -type d -name __pycache__ -exec rm -rf {} +
	find . -type f -name "*.pyc" -delete
