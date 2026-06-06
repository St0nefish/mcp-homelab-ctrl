# Deploy lock protocol

The deploy lock is a **shared mutex** that prevents concurrent `docker compose`
operations against the same service. It is shared across tools: homelab-deployer
(push/deploy) holds it during a deploy, and homelab-ctl (the MCP control plane)
acquires/respects it for its own compose ops. This document is the cross-tool
contract — the on-disk shape, the acquire/release protocol, and how a stranded
lock is resolved.

## Location

The deploy path is `<docker_root>/<service>` (`path` in the project's
`deploy.json`). The lock is a **hidden peer of the service dir at the docker
root** — *not* inside the deploy path:

```text
<docker_root>/.deployer/locks/<project>.lock/           # the lock (a directory)
<docker_root>/.deployer/locks/<project>.lock/meta.json  # holder metadata
```

`<docker_root>` is the parent of the deploy path (e.g. deploy path `/opt/alpha`
→ docker root `/opt` → lock `/opt/.deployer/locks/alpha.lock`). All of a docker
root's locks live together in one hidden `.deployer/locks/` directory, giving any
tool operating on the node a known, service-tied path to compute and respect.

**Why outside the deploy path:** for the zfs/btrfs backends the deploy path is a
managed subvolume/dataset that (a) must not pre-exist when the storage manager
creates it, and (b) is captured by pre-deploy snapshots — a rollback would
restore the snapshot and **wipe a lock placed inside the deploy path
mid-deploy**. Anchoring at the docker root (always a plain directory) avoids both
hazards. (rsync also runs without `--delete`, and never targets the docker root,
so the lock is never touched by a sync.)

## Acquire / release protocol

The lock **directory** is the mutex; `meta.json` is advisory content inside it.
The docker root is typically root-owned and `.deployer/locks` may not exist yet,
so the filesystem ops use `sudo` (the deployer already requires passwordless sudo
for its `mkdir`/`chown`/`rsync`).

1. **Acquire** — in one SSH command:
   `sudo mkdir -p <docker_root>/.deployer/locks && sudo mkdir <lock> && sudo chown <user> <lock>`.
   The `mkdir -p` ensures the `.deployer/locks` dir exists (plain dirs at the
   docker root — never the managed subvolume/dataset); the **non-`-p`** `mkdir` of
   the `<project>.lock` dir is the atomic mutex (it fails iff the dir already
   exists — a single syscall, atomic on POSIX, no `flock` needed); the `chown`
   hands the lock dir to the connecting user so the metadata write works. If the
   `mkdir` fails, the acquirer probes `sudo test -d <lock>` to tell **held** (dir
   exists) from a **real error** (lock root missing/read-only) — the latter is
   reported as a create failure, not a false "another deploy in progress".
2. **Write metadata** — immediately after acquiring, write `meta.json` into the
   directory (atomically, via `install -m 644 /dev/stdin`). Best-effort: if the
   write fails the deploy still proceeds (the directory is already a valid
   mutex), but the lock will then need `--force` to clear if it strands.
3. **Release** — `sudo rm -f meta.json`, then `sudo rmdir` the directory. `rmdir`
   only succeeds on an empty directory, so a non-empty lock (something unexpected
   wrote into it) surfaces as a warning rather than a silent force-remove. `sudo`
   keeps release working even if the acquire-time `chown` failed.
4. **Watchdog** — on acquire, a detached background process is spawned on the
   remote (`sleep <ttl>; sudo rm -f meta.json; sudo rmdir <lock>`) so the
   lock self-clears after its TTL even if the holder is SIGKILL'd before release.

A second tool acquiring the lock should fold the `mkdir`-or-abort into the same
SSH invocation as its operation (`… && mkdir <lock> && <op>`) so the SSH-first
round-trip stays single.

### Reader expectations

- Directory present, `meta.json` absent or partial → treat as **held by an
  unknown holder** (the metadata write may be mid-flight). Do not clear without
  an explicit force.
- `schema_version` higher than you understand → treat as held; do not clear.

## Metadata schema (`meta.json`)

```json
{
  "schema_version": 1,
  "holder_tool": "homelab-deploy",
  "node": "mynode",
  "project": "myproject",
  "host": "bravo",
  "pid": 12345,
  "acquired_at": "2026-06-06T18:22:00Z",
  "ttl_secs": 3600,
  "ci": {
    "run_id": 987,
    "run_number": 42,
    "owner": "stonefish",
    "repo": "homelab-deployer"
  }
}
```

| Field | Type | Meaning |
|-------|------|---------|
| `schema_version` | int | On-disk schema version (currently `1`). |
| `holder_tool` | string | `"homelab-deploy"` or `"homelab-ctl"`. |
| `node` | string | Node the deploy targets. |
| `project` | string | Project/service the deploy targets. |
| `host` | string | Hostname of the machine holding the lock (best-effort; informational). |
| `pid` | int | PID of the holder process on `host`. |
| `acquired_at` | string | RFC 3339 / ISO 8601 UTC timestamp of acquisition. |
| `ttl_secs` | int | Expected max hold time; matches the watchdog (default 3600). |
| `ci` | object \| absent | CI provenance when held by a CI deploy; omitted otherwise. |
| `ci.run_id` | int | Forge Actions run id (`GITHUB_RUN_ID`). |
| `ci.run_number` | int | Forge Actions run number (`GITHUB_RUN_NUMBER`) — the key used for liveness checks. |
| `ci.owner` / `ci.repo` | string | Repo slug, for constructing the Actions API URL. |

**Compatibility rules:**

- Readers MUST NOT reject unknown fields — the sibling tool may add fields
  (e.g. a heartbeat). Only `schema_version` guards incompatible changes.
- The GITEA token is **never** written into the lock. A liveness check supplies
  the token from the operator's environment at check time.

## Orphan resolution (`clear-lock`)

`homelab-deploy clear-lock <node> <project>` is metadata-aware. It reads
`meta.json` and clears the lock only when it is validated as orphaned:

1. **No lock directory** → nothing to do (idempotent success).
2. **CI liveness** — if the metadata carries `ci.run_number` **with its
   `ci.owner`/`ci.repo`**, and `GITEA_URL` + `GITEA_TOKEN` are set, query the
   Gitea Actions API of *that* repository (taken from the lock, not the ambient
   `GITEA_OWNER`/`GITEA_REPO`): a still-running run keeps the lock; a finished or
   absent run marks it orphaned. An API error — or missing owner/repo — falls
   through to (3).
3. **TTL staleness** — a lock older than `ttl_secs` is treated as orphaned.
4. **Missing/unreadable metadata** — refused unless `--force` is given.
5. `--force` skips all validation and removes the lock unconditionally.

This makes the orphan check authoritative (is the holding CI job actually
running?) rather than purely a time heuristic, while keeping `--force` as an
escape hatch for corrupt or pre-existing locks.

## Cross-repo

- Sibling implementation (homelab-ctl: acquire/respect the lock + read metadata
  for its compose ops): **homelab-ctl#5**.
- This repo's tracking issue: **homelab-deployer#317**.

> Migration note: earlier versions used `/tmp/homelab-deploy-{node}-{project}.lock`.
> Those `/tmp` locks are inert under the new scheme and self-clear via their
> watchdog within the TTL; the new `clear-lock` targets the colocated path only.
