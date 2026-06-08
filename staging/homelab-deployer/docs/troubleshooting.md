# Troubleshooting Guide

Practical guidance for operators diagnosing failed or stuck deployments.

## Reading deploy output

`homelab-deploy` uses five log levels. Each has a distinct prefix and destination:

| Function | Prefix | Stream | Color | When used |
|----------|--------|--------|-------|-----------|
| `log_step` | `▶` | stdout | blue | Starting a major phase (syncing files, running healthcheck, …) |
| `log_info` | `ℹ` | stdout | blue | Informational progress notes |
| `log_success` | `✓` | stdout | green | Phase or overall deployment completed successfully |
| `log_warn` | `⚠` | **stderr** | yellow | Non-fatal conditions that need operator attention |
| `log_error` | `✗` | **stderr** | red/bold | Fatal error immediately before the process exits non-zero |

`log_warn` and `log_error` go to **stderr** so that tools capturing stdout for JSON or scripting are not contaminated. When piping output, use `2>&1` to see warnings alongside steps.

Verbose flags add more detail:

- `-v` — prints each remote SSH command on stderr as `[debug] remote command on user@host: ...`
- `-vv` — trace-level output (currently same as `-v` in practice)

Colour can be suppressed globally with `--no-color` or `NO_COLOR=1`.

### Deployment phases

A `deploy project` run proceeds through these steps in order (see `src/deployment.rs`):

1. **Acquire lock** — `sudo mkdir <docker_root>/.deployer/locks/<project>.lock` on the remote host (and write `meta.json` into it); fails immediately if another deploy is running. See [deploy-lock.md](deploy-lock.md) for the lock protocol.
2. **Validate** — `docker compose config` locally; aborts on compose errors.
3. **Pre-deploy healthcheck** — establishes baseline health; controls whether rollback is armed.
4. **Prepare storage** — creates ZFS datasets / Btrfs subvolumes / directories if absent.
5. **Snapshot** — creates a pre-deploy filesystem snapshot (ZFS or Btrfs only).
6. **Capture digests** — records current image digests for image-layer rollback.
7. **Prepare directory** — `mkdir -p` + `chown` for the deploy path.
8. **Merge environment** — combines `global.env`, `node.env`, and `project.env`.
9. **Sync files** — rsync project files to the target.
10. **Write .env** — writes merged environment to `{path}/.env` (mode 0600).
11. **Deploy** — `docker compose up -d` (skipped in `sync_only` mode).
12. **Post-deploy healthcheck** — verifies health; triggers rollback if it fails.
13. **Legacy health checks** — runs `ci/tests/{node}-{project}.sh` if present.
14. **Cleanup** — removes old snapshots beyond the `keep` limit.

The lock is released automatically when the process exits normally. If the process is SIGKILL'd the lock persists — see [Stranded remote deploy lock](#stranded-remote-deploy-lock).

---

## When automatic rollback fires vs not

Automatic rollback is gated on several conditions. All must be true or rollback is skipped.

### Rollback fires when

- A **healthcheck is configured** in `deploy.json` (`healthcheck` field is set).
- The **pre-deploy baseline was healthy** (`baseline_healthy == Some(true)`). This means the pre-deploy healthcheck ran and returned a passing result.
- A failure occurred after the baseline was established: either `docker compose up -d` failed (step 11) or the post-deploy healthcheck failed/errored (step 12).

When rollback fires, the deployer chooses the rollback strategy:

- **Filesystem snapshot rollback** — used when `pre_deploy_snapshots` is non-empty (ZFS or Btrfs storage was configured and the snapshot was created successfully in step 5).
- **Git-based rollback** — used when no filesystem snapshots were taken. Requires `GITEA_URL`, `GITEA_OWNER`, `GITEA_REPO`, and `GITEA_TOKEN` environment variables; if they are absent the rollback is skipped with an error.

If rollback itself fails, the combined error message includes both the original deploy failure and the rollback failure, along with the recovery command:

```text
Stack may be in an inconsistent state.
Run `homelab-deploy rollback {node} {project}` to retry the rollback,
or `homelab-deploy status {node}` to inspect current state.
Original deploy failure: ...
Rollback failure: ...
```

(Error format from `format_deploy_with_failed_rollback` in `src/deployment.rs`.)

### Rollback does NOT fire when

| Condition | Reason |
|-----------|--------|
| No `healthcheck` configured | Deployer has no signal to detect failure |
| Baseline was unhealthy | Log line: `WARN: Baseline is unhealthy — rollback disabled to avoid masking pre-existing failure: <message>`. Rollback is skipped to avoid overwriting a pre-existing broken state. |
| Pre-deploy healthcheck errored | Log line: `WARN: Pre-deploy healthcheck returned an error — rollback disabled for this deploy: <error>`. Without a reliable baseline, rollback cannot safely restore to a known-good state. |
| No storage backend configured | No filesystem snapshot is available; git-based rollback is also skipped when Gitea env vars are absent. |
| Snapshot creation failed | Snapshot list is empty; the filesystem rollback path is not taken. |
| `dry_run` mode | No state is modified, rollback is never triggered. |

---

## Manual rollback

Use the `rollback` subcommand to roll back a project to its most recent snapshot manually. This is the recovery step recommended when automatic rollback fails or was not armed.

```bash
# Roll back to the most recent snapshot
homelab-deploy rollback <node> <project>

# List available snapshots first
homelab-deploy rollback <node> <project> --list

# Roll back to a specific snapshot
homelab-deploy rollback <node> <project> --to <snapshot-id>

# Preview without making changes
homelab-deploy rollback <node> <project> --dry-run

# Skip the confirmation prompt (useful in scripts)
homelab-deploy rollback <node> <project> --yes
```

Full option reference: [`docs/cli.md#rollback`](cli.md#rollback).

If the project has no snapshot storage configured (directory-only backend), rollback will return:

```text
No snapshot storage configured for {node}/{project}
```

In that case, restore manually from backups or re-deploy a known-good commit.

---

## Stranded remote deploy lock

### What it is

The deployer acquires a lock at `<docker_root>/.deployer/locks/<project>.lock` on the remote host using `sudo mkdir` (atomic on Linux) and writes holder metadata to `<lock>/meta.json`. (`<docker_root>` is the parent of the deploy path; the lock sits beside the service dir, not inside it.) The lock is released by an RAII guard when the process exits. If the deployer is **SIGKILL'd** (e.g. OOM-kill, CI runner timeout) the guard's `Drop` implementation never runs, leaving the lock directory behind. (A watchdog auto-clears it after the TTL, default 3600s — see [deploy-lock.md](deploy-lock.md).)

All subsequent deploys for that node/project fail immediately with a message that now includes the holder, e.g.:

```text
Another deploy is in progress (lock: /opt/.deployer/locks/app.lock, held by homelab-deploy, CI run #42, 4h 12m ago).
If stale, run: homelab-deploy clear-lock <node> <project>
```

### How to clear it

`clear-lock` is **metadata-aware**: it inspects the lock's metadata and clears it only when validated as orphaned. If the lock recorded a CI run and `GITEA_*` env is configured, it asks the Gitea Actions API whether that run is still active; otherwise it falls back to the lock's TTL. So in most cases you can simply run:

```bash
homelab-deploy clear-lock <node> <project>
```

A lock judged still-live is left in place. A lock whose metadata is **missing or unreadable** is refused — re-run with `--force` after confirming nothing is deploying:

```bash
# Confirm no deployer is running for this project, then:
ssh deploy@<host> 'ps aux | grep homelab-deploy'
homelab-deploy clear-lock <node> <project> --force
```

Possible outcomes:

| Outcome | Exit code | What you see |
|---------|-----------|--------------|
| Lock cleared (orphaned or `--force`) | 0 | `✓ Deploy lock cleared: ... has been removed` |
| No lock present | 0 | `ℹ No lock present at ... — nothing to clear` |
| Lock judged active | non-zero | `Lock at ... appears active ... re-run with --force` |
| Missing/unreadable metadata (no `--force`) | non-zero | Refusal suggesting `--force` |
| Lock directory not empty (`EBUSY`) | non-zero | Warning that the original process may still be running |

**Do not `--force`-clear the lock while a live deploy holds it.** Doing so corrupts the mutual-exclusion guarantee and can cause two deployers (or homelab-ctl) to modify the same project concurrently.

---

## Common SSH/sudo errors and remedies

All SSH errors include the remote host and exit code in the message. Use `-v` to see the exact command that failed.

### `Permission denied (publickey)`

The SSH key is not authorized on the remote host.

- Confirm the public key is in `~deploy/.ssh/authorized_keys` on the target.
- Pass the correct key with `--ssh-key <path>` or ensure `SSH_AUTH_SOCK` points to a running agent that holds the key.
- Verify the key file permissions locally: `chmod 600 ~/.ssh/deploy_key`.

### `Connection timed out` / exit code 255

The deployer could not open a TCP connection to the host within 30 seconds.

- Verify the host address and port in `nodes/{node}/deploy.json`.
- Check that SSH port (default 22) is reachable: `nc -zv <host> <port>`.
- Check firewall rules on the target host and any intermediate network devices.
- If using a non-standard port, override with `--port <port>` or update `deploy.json`.

SSH exit code 255 is classified as `SshError::Connection` (see `src/ssh.rs`). All other non-zero exits are `SshError::Command`.

### `sudo: command not found`

The `sudo` binary is not installed or not in the remote user's `PATH`.

- Install sudo: `apt install sudo` / `pacman -S sudo` depending on the distribution.
- Add the `deploy` user to the `sudoers` file — see [Remote host setup](getting-started.md#remote-host-setup) for the required `/etc/sudoers.d/homelab-deploy` entries.

### `sudo: no tty present and no askpass program specified`

The sudoers entry is not configured for `NOPASSWD`. The deployer never provides a password.

- Verify the entry in `/etc/sudoers.d/homelab-deploy` includes `NOPASSWD:` for each required command.
- Use `visudo -c` to check for syntax errors after editing.

### `rsync: command not found` (on remote)

The `rsync` binary is not installed on the target host.

- Install rsync: `apt install rsync` / `pacman -S rsync`.
- Ensure the `rsync` path in the sudoers file matches the installed location (`which rsync`).

### `Remote command failed … Exit code: 1 … zfs: command not found`

The `zfs` binary is not in the `PATH` used by sudo on the target.

- Confirm ZFS is installed: `zfs version`.
- Adjust the sudoers `Cmnd_Alias` to use the absolute path returned by `which zfs` (e.g. `/usr/sbin/zfs` vs `/sbin/zfs`). See [Remote host setup](getting-started.md#remote-host-setup).

---

## Exit codes

| Code | Meaning | Source |
|------|---------|--------|
| `0` | Success | Normal return |
| `1` | Configuration or validation error | `DeployerError::Config` or `DeployerError::Validation` — bad JSON, missing config file, invalid compose syntax, bad identifier characters |
| `2` | Runtime / infrastructure error | All other `DeployerError` variants — SSH unreachable, Docker failure, ZFS/Btrfs error, IO error, deployment failure, git error |

Exit code 1 indicates a problem the operator must fix (wrong config, missing file). It is not retryable without a change to inputs.

Exit code 2 may be transient (SSH blip, Docker daemon restart) and can be retried. If it persists, inspect the `✗` error line on stderr for the specific failure.

The mapping is defined in `src/main.rs`:

```rust
DeployerError::Config(_) | DeployerError::Validation(_) => 1,
_ => 2,
```

CI pipelines can use these codes to differentiate alert vs retry paths. See also the [CLI reference exit code table](cli.md#exit-codes).

---

## Validation false-clear with unset env vars

When you run `homelab-deploy validate <node> <project>`, it runs `docker compose config` **locally** to check syntax. Any environment variables that are only defined on the remote host (e.g. secrets injected at deploy time from the node's runtime environment) are not available locally.

If Docker reports `variable is not set` for those vars, the deployer surfaces them as a clearly-labeled warning rather than silently suppressing them or treating them as errors:

```text
⚠ The following environment variables are referenced but not available locally:
  - DB_PASSWORD
  - SMTP_API_KEY
  These will be substituted on the remote host. If they are also not set there,
  the deploy will fail. Run `homelab-deploy validate --strict` to treat missing
  vars as an error.
```

Validation still exits 0 when only these warnings are present. They are not compose errors — they are normal for variables whose values live on the target node.

**How to interpret:** If you see this warning, verify that the listed variables are present in the node's runtime environment (or in `node.env` / `project.env` for non-secret values). If a listed variable is genuinely missing from the remote environment the deployment will fail when `docker compose up -d` tries to substitute it.

To suppress the warnings for local validation, create a local `.env` file with placeholder values and point Docker at it — or run `validate` from a host that has the real values set.

---

## Partial node-deploy state

When `deploy node` encounters a failure in one project, it **stops immediately** and does not attempt any remaining projects. Projects that were not reached are considered "skipped".

The deployer logs a warning naming which projects were not attempted:

```text
⚠ The following projects were not attempted due to earlier failure in {failed-project}: {skipped-list}
```

When Gitea integration is active (`--ci` mode), this also flips each skipped project's Gitea commit status from `pending` to `failure` with the description `aborted due to earlier failure in {failed-project}`. This prevents those statuses from staying indefinitely "in progress".

### How to recover

1. Fix the root cause of the failed project (check the `✗` error line on stderr for the specific failure).
2. Re-run `deploy node` — it will retry all projects, or re-deploy only the changed ones if `--ci` skip-unchanged logic is active.
3. Alternatively, deploy the failed project individually:

   ```bash
   homelab-deploy deploy project <node> <failed-project>
   ```

   Then continue with the skipped projects:

   ```bash
   homelab-deploy deploy project <node> <skipped-project-1>
   homelab-deploy deploy project <node> <skipped-project-2>
   ```

Projects that completed successfully **before** the failure are not rolled back by `deploy node` — only the individual project's own rollback logic (post-deploy healthcheck) applies.
