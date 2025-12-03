# Homelab Deployer - Roadmap

<!-- Delete completed items, don't check them off -->

## VM Integration Tests

See `deployer/tests/integration/vm/ARCHITECTURE.md` for full design.

**Completed:**
- VM infrastructure working in CI/CD
- QEMU lifecycle via `vm-test.sh` (--boot, --stop, --wait-ssh, --pytest)
- Base Ubuntu image with ZFS/btrfs/Docker
- SSH key injection via cloud-init
- Gated releases (integration tests must pass)
- Test fixtures (project-v1, project-v2, project-v2-broken)
- ZFS rollback tests (fresh, update, rollback)
- Btrfs rollback tests (fresh, update, rollback)
- Local VM testing via `vm-local-test.sh`

## Rollback Implementation
- [ ] Git-based rollback - Default strategy, checkout prior commit + redeploy

## Features
- [ ] Web dashboard - Deployment status, history, one-click rollback
