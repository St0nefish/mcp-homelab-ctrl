# Homelab Deployer

## Critical Development Rules

**All development runs inside Docker containers. Never install or run anything directly on the host.**

- **NO** `pip install` on host
- **NO** `pytest`, `mypy`, or Python tools directly
- **ALWAYS** use `make` targets (they run everything in containers)
- If you see `*.egg-info` directories, delete them - they indicate accidental local installs

## Quick Reference

```bash
# Development
make dev-build     # Build dev container
make dev-shell     # Interactive shell in dev container

# Testing
make test-typecheck        # Type checking only
make test-unit             # Unit tests (includes typecheck)
make test                  # Same as test-unit
make test-integration      # Integration tests (auto-detects CI vs local)
make test-integration-<name>   # Run specific integration test (e.g., test-integration-zfs)
make test-integration-shell    # Boot VM and get shell for debugging
make test-integration-cleanup  # Clean up failed runs

# Cleanup
make clean             # Remove containers and caches
```

## Project Structure

- `deployer/` - Source package (entry point: `cli.py`, cmd: `homelab-deploy`)
- `tests/unit/` - Unit tests
- `tests/integration/` - VM-based integration tests (has its own CLAUDE.md)
- `tests/fixtures/` - Shared test fixtures
- `ci/` - CI pipeline scripts
- `docs/` - Detailed documentation

## Code Style

- Python 3.10+ with mypy strict mode
- Dependencies: click, pydantic, requests, rich

## Documentation

Detailed documentation is in the `docs/` directory:

- **Usage and getting started** - How to deploy projects
- **Configuration reference** - All deploy.json options
- **CLI reference** - Commands and flags
- **Testing guide** - Unit, integration, and VM tests
- **Architecture** - Codebase design and patterns
