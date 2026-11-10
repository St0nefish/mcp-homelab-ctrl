> Image pinning described below was removed per the owner's image policy (CLAUDE.md, Image Tags).

> **Superseded** by [`two-caller-roles-upgrade.md`](two-caller-roles-upgrade.md): 0.4.0 was never released, and the node-policy allowlists below are retired.

# Security review: upgrade steps for an existing deployment

> **Point-in-time record.** The manual steps an existing deployment needs when it
> moves to the code of the November 2026 security-review branch. Apply them from
> a session that can reach the controller host, the nodes and the forge settings;
> tick each box as it is done. The living specs (`docs/setup.md`,
> `docs/operation-safety-architecture.md`, `docs/TOOLS.md`,
> `crates/hlctrl-core/docs/service-usage.md`) describe the resulting system.

Order: forge settings and controller configuration first, then the `hlctrl-mcp`
image preparation (it must work on the old image too, since the release's
Watchtower redeploy reuses the container config), then the release, whose new
server updates the helper on every node with an `update:` policy section at
startup. Section 3's policy fields are accepted only by a 0.4.0 helper (the
older helper's policy schema rejects unknown fields, and the server syncs node
policy before it updates helpers), so commit a node's section-3 additions only
after that node's helper runs 0.4.0.

## 1. Forge and CI settings

- [ ] Set the repository variable `VM_HOST_KNOWN_HOSTS` to the VM host's
      known_hosts line(s). The VM jobs fail without it.
- [ ] CI runner isolation is tracked separately: infra issue
      `infra-tracker#284` (the runners hand the host's Docker socket to
      every job; no remedy chosen yet).
- [ ] Local VM runs need the VM host in `~/.ssh/known_hosts`, or
      `VM_HOST_KNOWN_HOSTS_FILE` in `integration/vm.conf.local`.

## 2. Controller configuration (config repo and server environment)

- [ ] Inventory: `ssh_host` and `ssh_user` are validated when the inventory loads.
      A value with a leading `-`, `://`, `@`, `/`, whitespace or a control
      character (and `:` in a user) fails the load. Move any `user@host` into
      `ssh_user`.
- [ ] Grant callers (agents, devbox grants) must pass a non-empty `reason` on
      every tool that declares one; a call without it is refused `reason_required`.
      Update the prompts and configs that use grants.
- [ ] `HOMELAB_MCP_AUDIT_MAX_ROWS` now caps rows per principal, so the total can
      grow with the number of principals. Lower it if disk matters.
- [ ] Optional: `HOMELAB_MCP_ALLOWED_HOSTS` restricts the accepted `Host` header
      when auth is configured (any `Host` is accepted when it is unset).
- [ ] Recommended: set `SSH_KNOWN_HOSTS_FILE` to a persistent file; the server
      logs a startup warning when host keys are trusted on first use without one.
- [ ] MCP request bodies over 16 MiB are answered 413.

## 3. Node policy (`nodes/<host>/policy.yaml` in the config repo)

- [ ] Named volumes that are external, hand-made or labelled with another project
      need the service's grant to list them in `compose.grants.<p/s>.volumes`.
- [ ] Networks that are external or hand-made, belong to another project, are not
      `bridge`, or carry `driver_opts` outside the short allowed list need
      `compose.grants.<p/s>.networks`, or, for a network every service on the
      node may join (the traefik proxy network, the internet-access network),
      the node-level list `compose.networks: [net-traefik, net-internet]`
      (docker names; not `host`, `none` or `default`). Like the rest of this
      section, commit it only after the node's helper runs 0.4.0.
- [ ] Off-node logging drivers (syslog, gelf, fluentd, ...), `annotations`, and a
      negative `oom_score_adj` or `oom_kill_disable` need the grant flags
      `logging`, `annotations` and `oom`.
- [ ] Image pull budget: `compose.pull_budget_secs` (default 900, maximum 7200)
      bounds all the image pulls of one compose operation. Raise it on nodes that
      pull large pinned images (PyTorch-based images, for example).
- [ ] Socket-proxy and grant-pinned images keep their tags in the policy and the
      compose files; no digest pins are needed (see section 4).

## 4. Compose projects (check before updating the helpers)

- [ ] Every project must render under the fail-closed key allowlist: a key or
      value the checks do not judge is refused `unjudged_key`. The list was built
      from the compose spec and the repository fixtures, not from the live
      projects: run each project's check (or `config`) against an updated helper
      on one node first and add any missing harmless key to `compose::keys`.
- [ ] A project delivering another project's `secrets/` file (`env_file`,
      `secrets: file:`, `configs: file:`) is refused `floor:foreign_secret`: move
      the secret into the project's own `secrets/` (`secret.copy`).
- [ ] A writable bind that contains another bind's source, or a file compose
      reads, is refused (`writable_contains_mount`, `writable_contains_compose_file`).
- [ ] `start` and `restart` now run the full check. A project that does not
      render or fails a check can no longer be started or restarted, and a
      container created from another config (the file was edited, or a pinned
      tag moved upstream) is refused `stale_container` until `up`. A compose
      upgrade that changes the config hash does the same once.
- [ ] `build.cache_from` / `cache_to` other than a registry or inline cache is
      refused.
- [ ] Socket-proxy and grant-pinned services: on every `up`, `rebuild`, `start`,
      `restart` and one-shot of those services the helper runs `docker pull` on
      the tag and runs with a per-run override pinning the digest the registry
      returned. The node needs registry access for those images; a failed pull
      refuses the run (`image_pull_failed`). A locally built image under the
      vetted name is never used.
- [ ] `docker.exec` and compose one-shots are refused when the project's
      `secrets/` holds more than 4 MiB of candidate values (too large to scrub).

## 5. Node helper (`hlctrl-priv`), every node

- [ ] Update the helper on every node (`hlctrl privileges --update --all-nodes`).
      The `docker.logs` result changed; the new controller refuses that op
      against an old helper.
- [ ] Ansible-managed nodes: the inventory needs `hlctrl_priv_public_key`, or the
      policy needs `update.public_key`; install and update now verify the release
      signature and fail closed without a key.
- [ ] After the first node is updated, verify there:
  - [ ] the networks compose creates for a project pass (`network_driver` would
        show a false refusal);
  - [ ] on a node using Docker's containerd image store, `docker pull` prints a
        `Digest:` line (otherwise pinned-service runs are refused);
  - [ ] a container's `com.docker.compose.config-hash` label matches
        `docker compose config --hash` (otherwise every start/restart is
        refused `stale_container`).

## 6. `hlctrl-mcp` image

- [ ] Back up `HOMELAB_MCP_STATE_DIR` first: the state database migrates to schema
      3, which an older image cannot read back.
- [ ] The server now runs as the non-root user `hlctrl-mcp`. Follow
      `docs/setup.md` §3.5 ("Moving an existing deployment to the non-root
      image"); in short:
  - [ ] `docker compose stop` (not `down -v`).
  - [ ] Set `PUID`/`PGID` to the host account that owns the project and its
        `secrets/` (0 is refused, and so is a PUID another image user holds; a
        shared PGID such as 100 `users` is fine). The entrypoint chowns the ssh
        volume, the state dir and the default clones itself.
  - [ ] Copy the old anonymous `/root/.ssh` volume into a named volume mounted at
        `/home/hlctrl-mcp/.ssh`.
  - [ ] Make the secret files owned by `PUID`, mode 0400 (the entrypoint never
        touches `/run/secrets`; compose ignores uid/gid/mode on `file:` secrets).
  - [ ] Chown by hand only clones or a known_hosts file mounted outside the
        image's own paths; any `HL_*_REPO` under `/root` must move.
  - [ ] Set `SSH_KNOWN_HOSTS_FILE`; remove any `user:` from the service.
  - [ ] With `*_OP_REF` startup secrets: the service-account token file is owned
        by `PUID`, mode 0400, like the other secrets. The fetched SSH key needs
        nothing (the server writes it to `HOMELAB_MCP_SECRET_DIR`, default
        `/dev/shm`, as `PUID`, 0600), and `op` runs with
        `HOME=/home/hlctrl-mcp` (set by the entrypoint), not `/root`. A key a
        previous root run left in a persistent `HOMELAB_MCP_SECRET_DIR` stops
        startup (`must be a directory of this user`): remove its
        `hlctrl-mcp-secrets` directory.
  - [ ] Pull and start, then verify: `/proc/1/status` Uid/Gid, `/healthz`, the
        logs, one node operation, an unchanged known_hosts line count, and the
        grants list.
- [ ] Changelog commits are now authored as `hlctrl-mcp` instead of `root`.
- [ ] `docker exec` into the container runs as root unless `--user` is given.

## 7. Scripts and habits

- [ ] `hlctrl` with an invalid `--include`/`--exclude` glob now fails instead of
      ignoring the pattern.
- [ ] `hlctrl compose down|rm|rmi` and `privileges --update` still run without a
      prompt; approval stays with the MCP tools' approval flag.
