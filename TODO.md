# Homelab Deployer - Roadmap

<!-- Delete completed items, don't check them off -->

## VM Test Infrastructure (in progress)
- [x] Packer base image (`base-ubuntu-zfs`) with ZFS, btrfs, Docker
- [x] QEMU launch scripts with cloud-init, ephemeral overlays
- [x] pytest fixtures (`vm_test_node`) and markers (@pytest.mark.zfs, @pytest.mark.btrfs, @pytest.mark.vm)
- [x] docker-compose vm-test service for running tests in container
- [x] Smoke tests verifying SSH, ZFS, btrfs, Docker availability
- [ ] Write actual ZFS/btrfs integration tests using the infrastructure

## Rollback
- [ ] Git-based rollback - Default strategy, checkout prior commit + redeploy
- [ ] Btrfs snapshot support - Alternative to ZFS for non-ZFS nodes
- [ ] ZFS/btrfs rollback integration tests

## Infrastructure
- [ ] Self-hosted Gitea runner on charlie for VM tests

## Features
- [ ] Web dashboard - Deployment status, history, one-click rollback
