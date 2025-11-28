# Homelab Deployer - Roadmap

<!-- Delete completed items, don't check them off -->

## VM Test Infrastructure (in progress)
- [ ] pytest fixtures for VM testing (`vm_test_node`)
- [ ] pytest markers (@pytest.mark.zfs, @pytest.mark.btrfs)

## Rollback
- [ ] Git-based rollback - Default strategy, checkout prior commit + redeploy
- [ ] Btrfs snapshot support - Alternative to ZFS for non-ZFS nodes
- [ ] ZFS/btrfs rollback integration tests

## Infrastructure
- [ ] Self-hosted Gitea runner on charlie for VM tests

## Features
- [ ] Web dashboard - Deployment status, history, one-click rollback
