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

### Test Fixtures

See `.claude/plans/vm-test-fixtures.md` for detailed fixture design and coverage analysis.

- [ ] Create `deployer/tests/integration/vm/fixtures/project-v1/`
- [ ] Create `deployer/tests/integration/vm/fixtures/project-v2/`
- [ ] Create `deployer/tests/integration/vm/fixtures/project-v2-broken/`

### Rollback Tests
- [ ] `test_deploy_fresh_zfs` - Fresh deployment with ZFS datasets
- [ ] `test_deploy_fresh_btrfs` - Fresh deployment with btrfs
- [ ] `test_update_zfs` - Update existing deployment
- [ ] `test_update_btrfs` - Update existing deployment
- [ ] `test_rollback_zfs` - Healthcheck failure triggers ZFS rollback
- [ ] `test_rollback_btrfs` - Healthcheck failure triggers btrfs rollback

## Rollback Implementation
- [ ] Git-based rollback - Default strategy, checkout prior commit + redeploy
- [ ] Btrfs snapshot support - Alternative to ZFS for non-ZFS nodes

## Features
- [ ] Web dashboard - Deployment status, history, one-click rollback
