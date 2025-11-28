# Homelab Deployer - Roadmap

<!-- Delete completed items, don't check them off -->

## Rollback (in progress)
- [ ] Git-based rollback - Default rollback strategy, checkout prior commit + redeploy (no filesystem deps)
- [ ] Btrfs snapshot support - Alternative to ZFS for non-ZFS nodes

## Infrastructure
- [ ] VM-based integration testing - Replace DinD with real VMs for ZFS/btrfs/LVM rollback testing (see `.claude/plans/integration-testing-vm.md`)

## Features
- [ ] Web dashboard - Deployment status, history, one-click rollback
