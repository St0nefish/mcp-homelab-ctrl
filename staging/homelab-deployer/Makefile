.PHONY: build test test-unit clippy ci-quick dev-build dev-shell \
        test-integration test-integration-shell test-integration-cleanup clean

# =============================================================================
# CI-only escape hatches: these targets invoke `cargo` directly on the host
# and are intended to be called from inside a CI runner that already provides
# a Rust toolchain (e.g. the `gate` job in .gitea/workflows/ci.yaml).
# For local development, ALWAYS use `make dev-shell` first; the `dev-*` targets
# wrap their commands in the dev container.
# (#157 R6#10)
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
	cargo test --lib

# Fast CI gate: clippy + unit tests + integration compile-check (no VM)
ci-quick:
	cargo clippy -- -D warnings
	cargo test --lib
	cargo test --test integration --no-run

# Integration tests - auto-detects CI vs local environment
test-integration:
	./tests/integration/run-integration-tests.sh

# Run specific test: make test-integration-zfs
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
