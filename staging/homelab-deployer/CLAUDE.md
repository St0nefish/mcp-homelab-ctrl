# Homelab Deployer

## Critical Development Rules

**All development runs inside Docker containers. Never install or run anything directly on the host.**

- **ALWAYS** use `make` targets (they run everything in containers)

## Quick Reference

```bash
# Development
make dev-build     # Build dev container
make dev-shell     # Interactive shell in dev container

# Testing
make clippy                # Clippy lint checks
make test                  # Unit tests (cargo test)
make test-integration      # Integration tests (auto-detects CI vs local)
make test-integration-<name>   # Run specific integration test (e.g., test-integration-zfs)
make test-integration-shell    # Boot VM and get shell for debugging
make test-integration-cleanup  # Clean up failed runs

# Cleanup
make clean             # Remove containers and caches
```

## Project Structure

- `src/` - Rust source (entry point: `main.rs`, binary: `homelab-deploy`)
- `tests/integration/` - VM-based integration tests (Rust, has its own CLAUDE.md)
- `tests/fixtures/` - Shared test fixtures (node configs, global.env)
- `tests/integration/fixtures/` - Integration test fixtures (deployment scenarios)
- `ci/` - CI pipeline directory
- `docs/` - Detailed documentation

## Code Style

- Rust 2021 edition with clippy `-D warnings`
- Dependencies: clap, serde, serde_json, reqwest, colored, thiserror, chrono, tempfile, shlex, base64

## Documentation

Detailed documentation is in the `docs/` directory:

- **Usage and getting started** - How to deploy projects
- **Configuration reference** - All deploy.json options
- **CLI reference** - Commands and flags
- **Testing guide** - Unit, integration, and VM tests
- **Architecture** - Codebase design and patterns
