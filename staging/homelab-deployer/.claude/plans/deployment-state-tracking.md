# Deployment State Tracking

## Problem

After a failed deployment and rollback, how do we prevent CI/CD from repeatedly attempting to deploy the same broken code?

**Scenario:**
1. Commit A: everything working
2. Commit B: project3 breaks, rolled back
3. Commit C: unrelated change (doesn't touch project3)
4. CI runs on Commit C... what happens to project3?

Without tracking, CI would retry project3 on every commit, failing repeatedly until someone fixes it.

## Solution: Gitea Commit Status as Distributed State Machine

Use Gitea's commit status API to track per-project deployment state, propagating state forward to each new commit.

### How It Works

Each commit gets status entries for every project:

```
Commit 20: project1=✓, project2=✓, project3=✓
Commit 21: project1=✓, project2=✓, project3=✗ (failed, rolled back)
Commit 22: project1=✓, project2=✓, project3=✗ (copied forward, skipped)
Commit 23: project1=✓, project2=✓, project3=✗ (copied forward, skipped)
Commit 24: project1=✓, project2=✓, project3=✓ (files changed, retried, fixed)
```

### Decision Logic

```
For each project:
  1. Get previous commit's status for this project
  2. Check if project files changed (tree SHA comparison)

  If files UNCHANGED:
    → Copy previous status forward
    → Skip deployment (nothing to do)

  If files CHANGED:
    → Deploy regardless of previous state (someone pushed a fix, or new breakage)
    → Write new status based on result
```

### Status Context Format

```
Context: deploy/{node}/{project}
State: success | failure
Description:
  - Success: "Deployed at {timestamp}"
  - Failure: "Healthcheck failed, rolled back to {sha}. Reason: {reason}"
```

Aggregate status for quick visibility:
```
Context: deploy/{node}
State: success | failure (failure if ANY project failed)
Description: "3/3 projects healthy" or "1/3 projects failed: project3"
```

### API Usage

**Read previous statuses:**
```bash
curl -s "https://gitea.example.com/api/v1/repos/{owner}/{repo}/commits/{prev_sha}/status" \
  -H "Authorization: token ${GITEA_TOKEN}" \
  | jq '.statuses'
```

**Write status:**
```bash
curl -X POST "https://gitea.example.com/api/v1/repos/{owner}/{repo}/statuses/{sha}" \
  -H "Authorization: token ${GITEA_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "state": "failure",
    "context": "deploy/charlie/project3",
    "description": "Healthcheck failed, rolled back to abc123",
    "target_url": "https://gitea.example.com/.../actions/runs/456"
  }'
```

### Implementation

```python
def deploy_with_state_tracking(node: str, current_sha: str, previous_sha: str):
    """Deploy projects with state propagation."""

    # Get previous deployment state
    prev_statuses = gitea_get_statuses(previous_sha)
    current_statuses = {}

    for project in discover_projects(node):
        context = f"deploy/{node}/{project.name}"
        prev_status = prev_statuses.get(context, {"state": "success"})

        # Check if project files changed
        tree_changed = git_tree_changed(
            path=f"nodes/{node}/{project.name}",
            from_sha=previous_sha,
            to_sha=current_sha,
        )

        if not tree_changed:
            # Copy forward, skip deploy
            current_statuses[context] = prev_status
            if prev_status["state"] == "failure":
                log.info(f"Skipping {project.name}: previous failure, no changes")
            else:
                log.info(f"Skipping {project.name}: no changes")
            continue

        # Files changed - attempt deploy
        log.info(f"Deploying {project.name}: files changed")
        result = deploy_project(node, project)

        if result.success:
            current_statuses[context] = {
                "state": "success",
                "description": f"Deployed at {timestamp()}",
            }
        else:
            current_statuses[context] = {
                "state": "failure",
                "description": f"Failed: {result.reason}, rolled back to {result.rollback_sha}",
            }

    # Write all statuses to current commit
    for context, status in current_statuses.items():
        gitea_set_status(current_sha, context, status)

    # Write aggregate status
    failures = [c for c, s in current_statuses.items() if s["state"] == "failure"]
    gitea_set_status(current_sha, f"deploy/{node}", {
        "state": "failure" if failures else "success",
        "description": f"{len(current_statuses) - len(failures)}/{len(current_statuses)} healthy",
    })
```

### Tree Change Detection

```python
def git_tree_changed(path: str, from_sha: str, to_sha: str) -> bool:
    """Check if any files changed in path between two commits."""
    result = subprocess.run(
        ["git", "diff", "--quiet", from_sha, to_sha, "--", path],
        capture_output=True,
    )
    # Exit code 0 = no changes, 1 = changes
    return result.returncode != 0
```

### Edge Cases

**First commit / no previous status:**
- Treat as "all projects changed" → deploy everything
- Write initial state

**Project added:**
- No previous status for this context
- Deploy it, write result

**Project removed:**
- Previous status exists but project gone
- Don't copy forward (stale)

**Rollback to much older commit:**
- Tree comparison handles this correctly
- If rolling back, tree SHA changes, so we redeploy

### Benefits

1. **Complete state snapshot per commit** - Any commit shows deployment status at that point
2. **Native Gitea integration** - Shows ✓/✗ in UI next to commits
3. **No external state store** - Pure git + Gitea API
4. **Project-level tracking** - Granular, only retry what changed
5. **History preserved** - Can trace when things broke/fixed
6. **Self-healing** - Push a fix, CI automatically retries

### UI Experience

In Gitea, each commit shows:
```
abc123 - "Update nginx config"
  ✓ deploy/charlie/project1
  ✓ deploy/charlie/project2
  ✗ deploy/charlie/project3 - "Healthcheck failed, rolled back to def456"
  ✗ deploy/charlie - "2/3 healthy"
```

Developers immediately see which projects are broken and when.

### Configuration

No additional configuration needed - uses existing:
- `deploy.json` per project (for `enabled` flag)
- Gitea API token (already needed for CI)

### Relationship to Other Features

- **`enabled: false` in deploy.json** - Manual disable, different from automated failure tracking
- **Healthcheck & Rollback** - Triggers the failure state
- **Git-based rollback** - The rollback mechanism, state tracking prevents retry loops
