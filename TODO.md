# Homelab Deployer - Roadmap

<!-- Delete completed items, don't check them off -->

## VM Integration Tests

See @deployer/tests/integration/vm/ARCHITECTURE.md for full design.

### CLI Enhancement
- [ ] Add `--root` option to `deploy project` and `deploy node` commands (Deployer already supports `root_dir` param)

### Container Infrastructure
- [ ] Create `docker-compose.vm-test.yml` with shared `homelab-deployer` volume
- [ ] `ci-test` service: dev image + Docker socket + pytest
- [ ] `deployer` service: production image, mounts volume at `/deploy`

### Test Fixtures
- [ ] Create `deployer/tests/integration/vm/fixtures/project-v1/`
- [ ] Create `deployer/tests/integration/vm/fixtures/project-v2/`
- [ ] Create `deployer/tests/integration/vm/fixtures/project-v2-broken/`

### QEMU Lifecycle Scripts
- [ ] `vm-boot.sh` - SSH to VM_HOST, run QEMU, wait for SSH ready
- [ ] `vm-stop.sh` - SSH to VM_HOST, stop QEMU, cleanup disks

### Tests
- [ ] `test_deploy_fresh_zfs`
- [ ] `test_deploy_fresh_btrfs`
- [ ] `test_update_zfs`
- [ ] `test_update_btrfs`
- [ ] `test_rollback_zfs`
- [ ] `test_rollback_btrfs`

## Rollback
- [ ] Git-based rollback - Default strategy, checkout prior commit + redeploy
- [ ] Btrfs snapshot support - Alternative to ZFS for non-ZFS nodes

## Infrastructure
- [ ] Self-hosted Gitea runner on charlie for VM tests

## Features
- [ ] Web dashboard - Deployment status, history, one-click rollback
