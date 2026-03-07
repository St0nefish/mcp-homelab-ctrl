.PHONY: dev-build dev-shell test test-unit test-integration clean \
        test-integration-shell test-integration-cleanup \
        rust-build rust-test rust-clippy rust-dev-shell

# =============================================================================
# Rust Development (primary)
# =============================================================================

rust-build:
	cargo build --release

rust-test:
	cargo test

rust-clippy:
	cargo clippy -- -D warnings

rust-dev-shell:
	docker compose -f docker-compose.dev.yml run --rm deployer-dev

# =============================================================================
# Docker Development
# =============================================================================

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
