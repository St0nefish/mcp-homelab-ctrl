# Homelab Deployer - Roadmap

<!-- Delete completed items, don't check them off -->
- [ ] Validate ZFS dataset after creation - Confirm dataset exists after create command
- [ ] Warn on ZFS dataset config mismatch - Alert if existing dataset owner/group/properties differs from deploy.json
- [ ] SSH connection pooling - Reuse connections for multiple commands
- [ ] Rollback capability - Capture pre-deployment state, enable restoration
- [ ] Deployment locking - Prevent concurrent deployments to same node
- [ ] Deployment history - Track who/what/when/duration/status
- [ ] Prometheus metrics - Deployment duration, success rate, container churn
- [ ] Blue-green deployment - Implement the stubbed feature
- [ ] External healthcheck container - Sidecar for health validation (has curl/wget)
- [ ] Web dashboard - Deployment status, history, one-click rollback
