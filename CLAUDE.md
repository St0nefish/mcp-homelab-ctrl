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
make test-typecheck    # Type checking only
make test-unit         # Unit tests (includes typecheck)
make test-integration  # DinD integration tests
make test              # All tests (unit + integration)

# VM Tests (real ZFS/Btrfs)
make vm-local          # Run all VM tests
make vm-local-shell    # Boot VM and get shell for debugging
make vm-local-cleanup  # Clean up failed runs

# Cleanup
make clean             # Remove containers and caches
```

## Documentation

Detailed documentation is in the `docs/` directory:
- **Usage and getting started** - How to deploy projects
- **Configuration reference** - All deploy.json options
- **CLI reference** - Commands and flags
- **Testing guide** - Unit, integration, and VM tests
- **Architecture** - Codebase design and patterns
