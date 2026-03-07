.PHONY: build test test-unit clippy dev-build dev-shell \
        test-integration test-integration-shell test-integration-cleanup clean

# =============================================================================
# Development
# =============================================================================

build:
	cargo build --release

clippy:
	cargo clippy -- -D warnings

dev-build:
	docker compose -f docker-compose.dev.yml build

dev-shell:
	docker compose -f docker-compose.dev.yml run --rm deployer-dev

# =============================================================================
# Testing
# =============================================================================

test-unit:
	cargo test

# Integration tests - auto-detects CI vs local environment
test-integration:
	./tests/integration/run-integration-tests.sh

# Run specific test: make test-integration-TEST=zfs
test-integration-%:
	./tests/integration/run-integration-tests.sh $*

# Debug shell into VM (local only)
test-integration-shell:
	./tests/integration/run-integration-tests.sh --shell

# Cleanup failed integration test runs
test-integration-cleanup:
	./tests/integration/run-integration-tests.sh --cleanup

# All tests (unit only; integration requires VM infrastructure)
test: test-unit

clean:
	docker compose -f docker-compose.dev.yml down
	cargo clean
