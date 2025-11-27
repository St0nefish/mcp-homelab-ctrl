# Homelab Deployer - Roadmap

- [ ] Image version tagging - VERSION file (major.minor) + CI auto-patch from git tags + short hash
- [ ] Infrastructure project in homelab - Create shared project with `priority: 0` for external networks
- [ ] Structured logging - JSON output option for log aggregation (Loki)
- [ ] Dry-run mode - Validate deployment without executing
- [ ] Validate ZFS dataset after creation - Confirm dataset exists after create command
- [ ] SSH connection pooling - Reuse connections for multiple commands
- [ ] Rollback capability - Capture pre-deployment state, enable restoration
- [ ] Deployment locking - Prevent concurrent deployments to same node
- [ ] Deployment history - Track who/what/when/duration/status
- [ ] Prometheus metrics - Deployment duration, success rate, container churn
- [ ] Blue-green deployment - Implement the stubbed feature
- [ ] External healthcheck container - Sidecar for health validation (has curl/wget)
- [ ] Web dashboard - Deployment status, history, one-click rollback
