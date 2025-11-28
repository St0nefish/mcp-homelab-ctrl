# Homelab Deployer - Roadmap

<!-- Delete completed items, don't check them off -->

## Healthcheck & Rollback (in progress)
- [ ] Deployment state tracking - Gitea commit status API for per-project state propagation (see `.claude/plans/deployment-state-tracking.md`)
- [ ] Git-based rollback - Default rollback strategy, checkout prior commit + redeploy (no filesystem deps)
- [ ] Btrfs snapshot support - Alternative to ZFS for non-ZFS nodes

## Infrastructure
- [ ] VM-based integration testing - Replace DinD with real VMs for ZFS/btrfs/LVM rollback testing (see `.claude/plans/integration-testing-vm.md`)

## Features
- [ ] Web dashboard - Deployment status, history, one-click rollback
