# Server and controller plan for the two caller roles

> Image pinning described below was removed per the owner's image policy (AGENTS.md, Image Tags).

This is the point-in-time plan for the controller side of
[`two-caller-roles.md`](two-caller-roles.md). Callers: the **admin** (OAuth operator
sessions and the `hlctrl` CLI), the **tenant** (grant tokens, `hlg_`) and **trusted
automation** (an operator client or the static token whose approval gate is `none`, such as
agent-sandbox's `dbm`). The sections below are the plan as written; the next section lists
where the built system differs, and the code is the truth.

## As built: where the system differs from this plan

- **The `link` gate (S3, F3, F6) is not built.** The server has no approval page, no OIDC
  client and none of the `HOMELAB_MCP_APPROVAL_*` variables. `link` is a gate name the
  configuration accepts; a session on it has no usable gate and `approval.gate.unavailable`
  decides. `homelab_approve` is listed only in sessions that can use `approve_tool` (its own
  gate, or the per-call choice below).
- **Headless clients (F4).** The recommendation to map a headless Claude Code client to
  `link` does not hold: `link` is not served. Headless Claude Code cancels elicitation and
  denies the flagged `homelab_approve` call, so neither `elicitation` nor `approve_tool` can
  approve for it. A headless client that is trusted automation (dbm) is `none`
  (`approval.gate.clients.<client_id>: none`); an untrusted one is decided by `unavailable`.
- **A fourth gate, `none` (D19),** selected only by `approval.gate.clients.<client_id>` or
  `approval.gate.static_token`, never by `default`, a grant or `clientInfo.name`. It asks
  nothing; each would-be ask is audited `approved_upstream`, and its content items join the
  baseline. The grant and audit tools require an OAuth operator (`admin_caller`), so dbm needs
  a client-credentials token; `static_token: none` does not reach them. The `clients` key is
  matched against the token's `client_id` claim, else `azp` (unverified for dbm's Authelia
  token: not yet done).
- **`approval.gate.unavailable` is a map** (`dynamic: allow`, `always: refuse`; D13, D17),
  not the scalar. **Per-call choice (D20):** in an interactive session `auto` chose
  elicitation for, each ask goes to elicitation when the whole summary fits the dialog
  (`elicitation_max_lines`, default 3, 76 columns) and to `approve_tool` otherwise.
  **Mismatch retry:** a `homelab_approve` whose summary differs gets `approval_mismatch`
  carrying the stored text, for two mismatches; the third is `approval_stale`.
- **Defaults and triggers.** The trigger table also holds `secret_delete` and
  `dataset_props`, and `triggers.other` defaults to `ask`, not `never` (F11). The compiled-in
  tool modes are `approval::DEFAULT_MODES`; `homelab_dataset_create` is `dynamic`. The summary
  caps are 6144 bytes in all, 256 an item line, 2560 for the items section, and 40 lines and
  2560 bytes for a diff (`approval/summary.rs`), not 4 KiB.
- **F8 and F9 are built.** A tenant's project set may be empty (a call that concerns no
  project); `ConfigParams.report_shared` carries the `shared` fields for the report.
- **F14 is built.** `file.read` scrubs with a view that drops short low-entropy values
  (`kept_for_file_read`); a scrubbed read cannot be a write's base (`scrubbed_file`).
- **The baseline records only what the run deploys:** an admin `up` of named services
  replaces those services' entries, `start`/`restart` and a one-shot record nothing of their
  own, and `compose.baseline_add` adds what the owner approved. `compose.baseline_add` has
  no tool or CLI surface.
- **Grant validation** also refuses two allow rules that can apply to one service of one
  project and name different compose `image`s (`allowance_image_conflict`; any two container rules on one node count). A stored grant with such a pair fails closed at run time: the earlier rule holds, the later adds nothing.
- **A `homelab_file_write` summary** lists owner, group and mode changes passed with the
  write as `chown <owner>:<group>` / `chmod <mode>` lines in its detail.
- **Not built:** `hlctrl policy-migrate` (S14, item 2).

## Summary (40 lines max)

1. **Ordering.** Server commits S1–S9 and S12–S14 interleave with the helper's C1–C8. Four new commits C9–C12 cover secrets; they touch the helper and the controller, so each one builds. Order: C1, S1, C2, S2, S3, S4, S5, C3, C4, C5, C6, S6, S7, C7, S8, C8, S9, C9, C10, C11, C12, S12, S13, S14.
2. **Not releasable between C4 and S6.** From C4 the helper admits admin content, and only S6 puts it behind approval. That is acceptable because no release ships in between.
3. **S1 (principal to role).** A new module `role.rs` builds `Role` only from an `Authorized<T>` witness.
   - It resolves the tenant allowance from the rule-level `compose` fields of every rule covering the project, whatever ops the rule lists, narrowed by `services`, plus `server.yaml` `shared`.
   - `exec_privileged` is a rule-level field.
   - `Target::Project` gains an optional `root`, for a project that doesn't exist yet. R9 is checked at create, update and validate.
   - Stored grants load unchanged and keep their `spec_hash`.
4. **S2 (approval engine).**
   - `server.yaml` gains `approval` and `shared`, swapped atomically on reload. Operator sessions get `tools/list_changed` when the approval section changes.
   - A new `approval/` module holds gate selection, the elicitation gate, the `approve_tool` gate (`homelab_approve`, intercepted in `call_tool`, replaying the held call), a pending store with TTL, `always` tools, the `exec_privileged` trigger, audit rows and the per-session `requiresUserInteraction` advertising.
5. **S3 (not built).** The `link` gate: an approval page plus an OIDC client. The server is only a resource server; this stays unbuilt (see *As built*).
6. **S4.** Self-target goes behind approval for admin, with one carve-out (see the first flag).
7. **S5.** Friction removed: the S2 `require_reason` defaults, the S10 CLI confirmations, and the `hlctrl:grants` scope (S1.7).
8. **S6.** Content-decided approval for compose ops and compose-file writes, using C6 items. Tenant refusals are structured. `compose.baseline_add` runs after an approved write.
9. **S7.** `homelab_compose_baseline` and `hlctrl compose-baseline`.
10. **S8 / S9.** The controller side of C7 (admin reads past the read floor) and C8 (absolute paths, with the `write_outside_roots` trigger).
11. **Secrets.**
    - C9: the helper builds one scrub and applies it to every output; a new `secret.scrub` op covers Loki.
    - C10: `secrets_interpolation` stops being a refusal.
    - C11: private keys found by content, in the helper and the controller, which fixes the case drift.
    - C12: `secret.delete` and value-free metadata.
    - S12: `homelab_secret_check`, the `op://` dry run (controller only).
    - S13: `homelab_secret_wire` (controller only, verified by a dry run).
12. **S14.** The upgrade record `docs/decisions/two-caller-roles-upgrade.md` replaces `security-review-upgrade-steps.md`. Every commit carries its own docs.
13. **CLI.** It is always `Role::Admin` and has no approval gate: a human typed the command. It gets every new capability except `homelab_approve` and the link page, which exist only on MCP.

**Design-record problems found in the code (details in section 0):**

- Self-target `up`/`restart` cannot run through the server: the helper kills compose when the server's own connection drops.
- `homelab_snapshot_rollback` doesn't exist.
- The link gate needs an OAuth client flow that doesn't exist yet.
- Headless Claude Code declares elicitation, so under `auto` it can never approve anything.
- `homelab_approve {approval_id}` shows the human nothing they could judge.
- `TenantRole.projects` (1..=256) can't express root, node or dataset calls.
- The admin's `in_shared` status needs the shared set sent to the helper.
- Only compose files can be dry-run candidates.
- Scrubbing `file.read` breaks the CAS writes.
- The "elevated" lists in the record and the helper plan disagree.

---

## 0. Design-record items that are wrong or underspecified

Each item says what is wrong and what I recommend.

**F1. Self-target compose of the server's own container is unsafe even when approved.**

- The helper kills a child's process group when the peer goes away (`crates/hlctrl-priv/src/exec/mod.rs` `ExecError::PeerGone`).
- An approved `up`, `restart`, `stop`, `rebuild`, `down` or `kill` of the server's own service kills the server mid-call. The SSH channel then drops and the helper kills compose half-way. The container can be left removed.
- `SelfIdentity` (`main.rs`) knows only `project` and `node`, not the service.
- Recommendation:
  - Lifecycle verbs on the server's own service stay refused, with a message pointing at `hlctrl compose` from a workstation.
  - Everything else self-target goes behind approval (S6.1–S6.4): files, exec, oneshot, secrets, `pull`, and verbs on other services of the self project.
  - Add an optional `HLCTRL_MCP_SELF_SERVICE`. Without it, every lifecycle verb on the self project stays refused; `pull` is still approvable.
  - Doing better needs a helper "detached run" op, which is out of scope.

**F2. `homelab_snapshot_rollback` doesn't exist.**

- The tool is `homelab_dataset_rollback`.
- The design record's `approval.tools` also omits most of today's 15 flagged tools.
- Recommendation: compiled-in modes are
  - `always`: every tool flagged today, plus `homelab_dataset_share` (S3.8);
  - `dynamic`: `homelab_compose`, `homelab_compose_run`, `homelab_docker_exec`, `homelab_file_write`, `homelab_file_edit`, `homelab_file_attrs`, `homelab_file_rename`, `homelab_secret_generate`, `homelab_secret_copy`, `homelab_secret_delete`, `homelab_secret_wire`;
  - `never`: everything else.
- The `server.yaml` example in the record then only restates defaults.

**F3. The link gate needs an OAuth login the server doesn't have.**

- `docs/mcp-oauth-design.md` §1 says hlctrl-mcp is only a resource server and validates bearer tokens. A browser visiting the page carries no bearer token.
- Recommendation:
  - The server becomes an OIDC client for `/approve/*` only: authorization code with PKCE S256, against a newly registered confidential Authelia client.
  - Give that client `audience` = the MCP resource URL. The returned access token can then be checked by the existing `oauth-resource-server` validator, which yields `sub`.
  - New env vars, a startup refusal when only some are set, and new docs.
- Note: `mcp-oauth-design.md` §3 says claude.ai and Desktop connectors can't reach this LAN-only server. "Link for claude.ai connectors" therefore covers nobody today. The link gate's real users are headless Claude Code and other clients.

**F4. Headless Claude Code can never approve under `auto`.**

- It declares `elicitation` but cancels in about 8 ms (the measured table). With no fallthrough, `auto` picks elicitation and every approval in a headless session is refused.
- Interactive and headless sessions share the OAuth `client_id` and `clientInfo.name`, so `gate.clients` can't separate them.
- Recommendation as written: a second Authelia client id for headless use, mapped to `link`. Not workable as built, since `link` is not served; see *As built*: trusted headless automation is `none`, an untrusted headless client is decided by `unavailable`, and `approve_tool` is no use to it (the flagged call is denied headless).

**F5. A bare `homelab_approve {approval_id}` shows the human an opaque id.**

- Claude Code's permission prompt shows the tool input.
- Recommendation: `homelab_approve {approval_id, summary}`. The server refuses unless `summary` equals the stored summary byte for byte (`approval_mismatch`). Disposition Q4 had this; the design record dropped it.

**F6. "The agent retries with the `approval_id`" is unspecified for `link`.**

- Recommendation: list `homelab_approve` in `link` sessions too, unflagged. In those sessions it runs the held call only once the page has recorded an approval; before that it answers `approval_pending`. In `approve_tool` sessions it stays flagged.
- This deviates from "listed only in `approve_tool` sessions". The alternative, an `approval_id` argument on every gated tool, is worse. (Not built, with `link`: `homelab_approve` is listed only in sessions that can use `approve_tool`.)

**F7. The `always` rule contradicts the gate rules.**

- "On a client without the flag it routes every call through the session's gate" conflicts with "the self-declared name never skips a gate".
- Recommendation:
  - An `always` tool keeps the flag and gets no server gate when the session gate is `approve_tool`, or is `elicitation` with `clientInfo.name` in `honours_flag`. The trust basis is the same as `homelab_approve`'s flag, and this avoids a double prompt.
  - Otherwise the flag is stripped and the server gates the call.
  - A gate forced by `clients[client_id]` or `default` to `link` or `elicitation` always gates server-side.
  - The owner should confirm this.

**F8. `TenantRole.projects` (1..=256, "the grant's project set") is not enumerable.**

- A root rule covers future projects, and a node rule covers everything on its node.
- Dataset ops, btrfs ops and root-addressed paths outside any project have no project at all, yet R5 puts `role` on the zfs and btrfs params.
- Recommendation: `projects` is the call's authorized projects (the witness's project, and both ends for `secret.copy`). For an op with no project, allow an empty set: 0..=256 for those params, or `Option`.
- **Tell the C1 implementer now.**

**F9. Admin `in_shared` status.**

- C6's `status: … in_shared?` can't be computed by the helper for admin, because an admin role carries no allowance.
- Recommendation: C6's `ConfigParams` takes `report_shared: Option<AllowanceFields>`, used for reporting only. Otherwise the controller has to duplicate the helper's bind and rw subsumption matching.

**F10. Only compose files can be dry-run candidates.**

- `Candidate` names one of the project's compose files (`files/target.rs` `ResolvedFile::compose_file`).
- A write to a root `.env`, an `include`d file, an `env_file` or an `extends` source can't be dry-run.
- Recommendation: those writes aren't gated at write time; the next `up` dry run catches them. Document this per role. Extending `Candidate` would be a later helper change.

**F11. The triggers cover only networks, binds and the elevated set.**

- A new `host_network`, device, external volume, non-elevated cap, other project's volume or unknown key runs unasked for admin, though it joins the baseline.
- That may be intended ("ssh as root"). Add `triggers.other: never|ask` (proposed default `never`; the code's default is `ask`) so the owner can turn it off.
- Also add `triggers.root_itself: ask` for `homelab_file_attrs` on a root (H4.4, S11.28), which the record's list lacks.

**F12. The two "elevated" lists disagree.**

- The record's trigger comment lists "host pid/net … devices".
- The helper's compiled-in `baseline::item::elevated` has no host net and no devices; it adds `security_opt`, `use_api_socket`, `build.privileged`, propagation and block or overlay volumes.
- The server must use the helper's `RenderItem.elevated` and nothing else. Fix the record's comment.

**F13.** The record's "Separately, `server.yaml` gains an `operator_approval` override per tool" is superseded by `approval.tools`. Delete the sentence.

**F14. Scrubbing `file.read` and CAS writes.**

- The write path's precondition is the read content (`files/apply.rs` `Precondition::Content`, `read_fresh`).
- A scrubbed read can't be the CAS base, and an edit would write the placeholder over the secret.
- Recommendation: a read with `redactions > 0` makes the file unwritable through the file tools (`denied` rule `scrubbed_file`), and the hint points at `homelab_secret_wire`.
- False-positive risk: a short, low-entropy secret value ("postgres") would scrub every occurrence and lock compose files.
- Proposal for the owner: for `file.read` only, skip set values that are under 16 bytes and fail `files/secrets.rs` `value_looks_random`. Logs and exec keep the full set.

**F15. Loki is read by the controller, not the helper.**

- `homelab_logs` history (`hlctrl-core/src/loki.rs`) never passes through the helper's `SecretSet`.
- Recommendation: a helper filter op `secret.scrub {project?, role}`, with lines in and lines out. Values never leave the node.
- Fail closed: when the scrub op fails, Loki lines aren't returned (`scrub_unavailable`).
- The host journal (`logs.host_read`) has no project, so it is scrubbed with the node-wide set, capped at 4 MiB.

**F16. Static-token and unauthenticated operators have no `sub` and no `client_id`.**

- `gate.clients` can't apply to them, and `link` can't match a subject.
- If selection lands on `link` for them, the answer is `approval_unavailable`. Elicitation and `approve_tool` still work, bound to the session.

**F17. A dry run of `homelab_secret_set` under `always` would be gated too**, because the flag and the mode are per tool. Recommendation: a separate unflagged, ungrantable tool `homelab_secret_check {service, ref}` (S12).

**F18. Content sniffing in listings.**

- A combined PEM can hold the key after the certificates, so sniffing needs the whole file. A listing can't afford that.
- Listings don't sniff; only `file.read` (up to 1 MiB) and `secret.list`'s `kind` do.

**F19. A grant allowance on a node rule.**

- Disposition §2 names project, root and container targets.
- Recommendation: also allow `node` targets, since a node rule already covers every project there. Refuse it on path, dataset and global targets (`allowance_target_mismatch`).
- A container rule's allowance narrows to that container's compose service.

**F20. The approval summary carries compose content written by agents**: item values and paths. Escape control characters (`hlctrl_core::display_escape::escape_text`), quote every value, cap each item at 256 bytes and the whole summary at 6144 bytes (as built: items section 2560, diff 40 lines and 2560 bytes), and pass item values through the C9 scrub, which C6 items must get.

---

## 1. Shared building blocks (introduced in the commit that first needs them)

- **`hlctrl_priv::proto::role`** (C1): `Role`, `TenantRole`, `Allowance`, `AllowanceFields`.
  - hlctrl-mcp needs a JSON schema for grants. hlctrl-priv derives `JsonSchema` only under `cfg(test)`, so `grants::schema` hand-writes the allowance schema.
  - A test asserts the schema's property set equals `AllowanceFields`' serialized key set, built from a value with every field set.
- **`hlctrl-core`**:
  - C1 threads a `Role` into every helper-calling function.
  - The server adds `hlctrl-core/src/approval_gate.rs` (S6): the `ContentGate` enum used by the file pipeline.
  - The server adds `hlctrl-core/src/compose_baseline.rs` (S7).
- **`HlError`** (`hlctrl-core/src/error.rs`, S2), with new variants and codes:
  - `ApprovalRequired { approval_id, summary, url: Option<String> }` → `approval_required`;
  - `ApprovalDeclined { gate }` → `approval_declined`;
  - `ApprovalExpired` → `approval_expired`;
  - `ApprovalStale` → `approval_stale` (the held call's items changed);
  - `ApprovalPending` → `approval_pending` (link not approved yet);
  - `ApprovalMismatch` → `approval_mismatch` (summary, principal or session differs);
  - `ApprovalUnavailable { why }` → `approval_unavailable`.
  - `err_json` in `main.rs` maps each to its envelope. `approval_required` carries `data: {approval_id, summary, url?, gate}`.

---

## 2. Commit sequence

### C1 (helper plan; in progress): role on the wire, fail-safe mapping

The server needs from it: the `Role` types; every core constructor taking a role; hlctrl-mcp mapping `Principal::Operator` to `Admin` and `Principal::Grant` to a Tenant with the call's project and an empty allowance.

**Request to C1 (F8):** allow an empty project set for params that have no project.

---

### S1 `feat(mcp)!: grant compose allowances and real tenant roles`

Depends on C1. The helper still ignores the role, so nothing changes at run time yet.

**`crates/hlctrl-mcp/src/grants.rs`:**

- `AllowRule` gains two fields:
  - `compose: Option<ComposeAllowance>`, with `#[serde(default, skip_serializing_if = "Option::is_none")]`;
  - `exec_privileged: bool`, with `#[serde(default, skip_serializing_if = "std::ops::Not::not")]`.
- `RawRule` gains `compose: Option<serde_json::Value>` and `exec_privileged: bool`.
- `TryFrom<RawRule> for AllowRule` splits `services` out of the `compose` object, then deserializes the rest into `hlctrl_priv::proto::role::AllowanceFields`. Its `deny_unknown_fields` and newtype validation give `malformed` and `wildcard`. This is the same trick as `target: Value`, and it avoids `flatten` with `deny_unknown_fields`.
- New type: `pub struct ComposeAllowance { pub services: Vec<ServiceName>, pub fields: AllowanceFields }`. Its custom `Serialize` writes `services` beside the flat fields, so the written shape equals the disposition §2 YAML. `ServiceName` uses the existing name macro (`validate_name`, no wildcards).
- `Target::Project` gains `#[serde(default, skip_serializing_if = "Option::is_none")] root: Option<GrantRoot>`.
- `Target::covers` changes for `Project{node, project, root: Some(r)}`:
  - an `OpTarget::Project` or `Container` is covered when the project matches and `root == Some(r)`;
  - an `OpTarget::Path{project: None, root: Some(r), rel_in_root}` is covered when the first component of `rel_in_root` equals `project`. That covers creating the project's directory and its files before compose knows the project.
- `hlctrl-core/src/op_target.rs` `OpTarget::Path` gains `rel_in_root: Option<String>`, filled in authz's file target resolution from `ResolvedFile.path_ref.rel`.
- New `InvalidGrant` variants:
  - `AllowanceTargetMismatch { index }` (`allowance_target_mismatch`): `compose` on a path, dataset or global rule;
  - `AllowanceServicesOnContainer { index }`: `services` on a container rule, whose service is implied;
  - `ExecPrivilegedUnused { index }` (`exec_privileged_unused`): the rule lists neither `docker.exec` nor `compose.oneshot`;
  - `SecretMountsRequired { index, source }` (`secret_mounts_required`, R9), raised from `admin.rs`.
- `GrantSpec::checked`: the sync checks above.
- `GrantSpec::patched`: `add_rules` onto an existing target unions the allowance field-wise and ORs `exec_privileged`. A patch can't remove an allowance item; removing and re-adding the rule replaces it, the same contract as `approval`.
- `describe` / `describe_target`: one line per allowance, for example `+ compose: networks [traefik]; binds [/mnt/media:ro] (services web)`, plus `exec into privileged containers`.
- `diff_specs` / `SpecDiff`: a new `allowance_changes: Vec<AllowanceChange{target, before, after}>`, so `homelab_grant_update` previews show it.
- `schema`: `compose` and `exec_privileged` under each rule whose target type admits them; `root` on the project target.

**Migration from the old format:**

- Every new field is skip-serialized when empty, so a stored spec's canonical JSON and `spec_hash` are unchanged. Assert this in a test.
- Nothing in the store changes.
- `GrantStore::warn_dropped_approvals` gets a sibling, `GrantStore::warn_exec_privileged`. It logs once at startup, per active grant, the rules that list `docker.exec` or `compose.oneshot` without `exec_privileged`; that is behaviour Q7 changes. The upgrade record repeats it.

**`crates/hlctrl-mcp/src/admin.rs`:**

- `verify_grant_targets`, for `Target::Project` with `root: Some(r)`: no `project_exists`. Instead check the root as for `Target::Root` (it exists and has `projects: true`) and the project grammar.
  - If the project already exists in another root, refuse with `invalid_input`: the target names the wrong root.
  - If it exists in this root, accept.
- `verify_grant_targets`, R9: for every rule with `compose.fields.binds`, fetch the node policy once per node (the `policy()` call above) and canonicalize each `BindGrant.source` lexically with `NormPath`. When a source equals or is an ancestor of any `projects: true` root path and the allowance lacks `secret_mounts`, return `SecretMountsRequired`.
- The same check runs in `create_draft` and `update_draft`, which serve `homelab_grant_validate` and `homelab_grant_update`.

**`crates/hlctrl-mcp/src/policy.rs`:**

- `RawPolicyConfig` gains `shared: SharedSection`.
- `pub struct SharedSection { #[serde(default)] all: AllowanceFields, #[serde(default)] nodes: BTreeMap<String, AllowanceFields> }`, both levels `deny_unknown_fields`.
- At parse time, refuse in `shared`: `privileged`, `host_network`, non-empty `host_namespaces` or `security_opt`, `socket_proxy: write`, `secret_mounts`, `image`, and elevated `cap_add` names. That is a parse error, so the whole file is refused.
  - Reason: `shared` widens every tenant and silences the admin's trigger. A slip there must not hand every grant host root.
  - "More kinds left extensible" then means any other `AllowanceFields` key.
- `PolicyConfig::shared_for(node) -> AllowanceFields` returns `all ∪ nodes[node]`.
- A node name not in the inventory is warned about at load and reload; it is not an error.

**New `crates/hlctrl-mcp/src/role.rs`:**

- `pub(crate) fn role_for<T: HasOpTarget>(principal: &Principal, auth: &Authorized<T>, policy: &PolicyConfig) -> Role`:
  - an operator gets `Role::Admin`;
  - a grant gets `Role::Tenant(TenantRole{projects, allowance})`.
- `resolve_allowance(spec, node, project, project_root, container_service: Option<&str>, shared) -> Allowance`:
  - Take every rule whose target covers the project. The target types are node, root (matching the resolved root), project, and container in that project. Ops don't matter: the allowance is about project content, and Q10's concern is cross-project leakage.
  - A rule with `services` empty goes into `all`; one with `services` goes into `services[s]`. A container rule goes into `services[<its compose service>]`.
  - Add `shared_for(node)` into `all`. `exec_privileged` is the OR over covering rules that list `docker.exec` or `compose.oneshot`.
- `projects`: the witness's project or projects (F8).
- Replace C1's fail-safe mapping at each call site (main.rs handlers that build a `Role`) with `role_for`. Grep for C1's helper fn, for example `fail_safe_role`.
- `Authorized<T>` (`authz.rs`) gains `pub(crate) fn role(&self, principal, policy) -> Role`. Nothing outside role.rs and authz.rs constructs `Role::Tenant`; a test enforces this with a source grep, matching the existing `TOOL_OPS` tests' style.

**`crates/hlctrl-mcp/src/prompts.rs`:** the grant-authoring text (`GRANT_SPEC_GUIDE`, the long `r#"…"#` string) gains:

- `compose` allowances: the fields, `services`, that the allowance applies to the project's content whatever ops the rule lists, and R9;
- `exec_privileged`;
- `project{node, root, project}`;
- `shared` as server-wide;
- that `node_rule` exclusions still apply.
Step 4 of the plan text gains "add an allowance only for out-of-scope items the agent must add".

**Tests:**

- grants unit tests:
  - round-trip of a spec with `compose`;
  - wildcards and `ALL` refused in every list (via the helper newtypes);
  - an allowance on a path or dataset rule refused;
  - the `spec_hash` of a pre-change fixture spec unchanged;
  - `patched` unions allowances;
  - `describe` and `diff_specs` output;
  - `Target::covers` for `project{root}`, including the `rel_in_root` path case and a wrong root;
  - the schema covers the allowance keys.
- admin tests with the canned helper (`hlctrl_core::priv_client::testing`):
  - R9 refusal and acceptance (with `secret_mounts`, and a bind beside rather than above the root);
  - a not-yet-existing project accepted under a projects root, refused under a non-projects root, and refused when it exists in another root.
- role.rs:
  - union across rules;
  - `services` narrowing;
  - a container rule maps to its service;
  - two projects don't leak (the Q10 regression);
  - `shared` merged into `all`;
  - `exec_privileged` only from rules listing exec or oneshot.
- policy tests: `shared` parses, the refused keys fail, an unknown key fails, `shared_for`.

**Docs:**

- TOOLS.md: `homelab_grant_create` (spec shape), `homelab_grant_schema`, the new codes, Configuration › Per-operation policy (the `shared` section);
- the `prompts.rs` text;
- DESIGN.md §6.1 (the grant model);
- operation-safety §1 (tenant containment now carries allowances).

**Risks:**

- An allowance that applies whatever ops a rule lists is a judgement call; it is recorded in TOOLS.md.
- R9 uses lexical ancestry, so a symlinked root could slip past. The helper's secret scan stays the guarantee unless `secret_mounts` is set.

---

### C2 (helper): tenant confinement and role-decided privileged exec

The server needs nothing new. S1 already sends `exec_privileged` and the project set.

---

### S2 `feat(mcp): approval config, per-session gates, homelab_approve, always-tools and privileged exec`

**`crates/hlctrl-mcp/Cargo.toml`:** rmcp features gain `"elicitation"`. dev-dependencies gain rmcp `"client"` and `"transport-streamable-http-client-reqwest"`, for one end-to-end elicitation test.

**`crates/hlctrl-mcp/src/policy.rs`:** `RawPolicyConfig` gains `approval: ApprovalSection`. Defaults, exactly as in the design record:

```yaml
approval:
  gate: {default: auto, honours_flag: [claude-code], clients: {}, pending_ttl: 5m, link_ttl: 10m}
  tools:   # overrides the compiled-in table (F2), which includes these values
    homelab_dataset_destroy: always
    homelab_dataset_rollback: always   # the record's homelab_snapshot_rollback (F2)
    homelab_compose_remove: always
    homelab_compose: dynamic
    homelab_compose_run: dynamic
    homelab_docker_exec: dynamic
    homelab_file_write: dynamic
    homelab_file_edit: dynamic
  triggers: {new_network: unshared, new_bind: outside_project, elevated: ask,
             write_outside_roots: ask, exec_privileged: ask, self_target: ask,
             root_itself: ask, other: ask}   # as built; also secret_delete, dataset_props: ask
shared: {}   # the record's example nas networks are deployment config, not a default
```

- Types live in new `crates/hlctrl-mcp/src/approval/config.rs`:
  - `GateSetting {Auto, Elicitation, ApproveTool, Link}`;
  - `GateKind {Elicitation, ApproveTool, Link, None}` (`None`, D19, only for a `clients` or `static_token` value) (what is used for `clients` values; `auto` is refused there);
  - `ToolMode {Always, Dynamic, Never}`;
  - `NetworkTrigger {Unshared, Any, Never}`;
  - `BindTrigger {OutsideProject, Any, Never}`;
  - `Ask {Ask, Never}`;
  - `ApprovalTtl`: `<n>s|m|h`, 30 s..1 h;
  - `ApprovalSection`, all `deny_unknown_fields`.
- Load-time checks: an unknown tool name in `tools` (via `ops::for_tool`, honouring `TOOL_ALIASES`) and `link_ttl < pending_ttl` are parse errors.
- `PolicyConfig::tool_mode(tool) -> ToolMode` reads the file map, then `approval::DEFAULT_MODES`.
- **Reload:** the existing atomic swap (`SharedPolicy::put`). A call reads `policy.current()` once at its start. A pending approval keeps the TTL it was created with.
  - `webhook.rs` / `propagate.rs` server.yaml reload: when the `approval` section digest changes, notify every live operator session with `tools/list_changed`.
  - `sessions.rs` gains `OperatorSessions`, recorded in `HomelabServer::record_session` for `Principal::Operator` too, with the same pruning as `GrantSessions`.

**New `crates/hlctrl-mcp/src/approval/mod.rs`, the engine:**

- `pub const DEFAULT_MODES: &[(&str, ToolMode)]`: the F2 table. A test holds it to `tool_router().list_all()`; every tool must appear.
- `pub struct SessionCtx { peer: Peer<RoleServer>, session: Option<String>, gate: Result<GateKind, &'static str> }`, built in `call_tool` and set by `approval::scope(ctx, fut)`, a task-local like `principal::scope`.
- `pub enum Reason`: `AlwaysTool`, `NewItems(Vec<RenderItem>)` (S6), `ExecPrivileged{container}`, `SelfTarget{what}` (S4), `WriteOutsideRoots{path}` (S9), `RootItself{path}`.
- `pub struct ApprovalRequest { tool, op, target: Value, reasons: Vec<Reason> }`; `fn digest(&self) -> String` is the sha256 of the canonical JSON, with sorted items.
- `impl HomelabServer { pub(crate) async fn require_approval(&self, req) -> Result<(), HlError> }`:
  1. A grant principal returns `Ok`: tenants never prompt, and their refusals come from authz and the helper.
  2. `tool_mode` is `Never`: `Ok`.
  3. `Always` adds `Reason::AlwaysTool`. Under F7's skip rule (flag-honouring session) it returns `Ok`.
  4. No reasons left: `Ok`.
  5. The task-local `PreApproved{approval_id, digest}` (set by the replay) has a digest equal to `req.digest()`: `Ok`, with an audit note. A different digest: `ApprovalStale`.
  6. Run the session gate.
- `require_approval` is called by:
  - the handlers of `always` tools, at the top after the target resolves (this is where the summary gets its target);
  - `homelab_docker_exec` (`docker_exec_on`) and `homelab_compose_run` (`oneshot_target`), with `ExecPrivileged`. Privileged state:
    - exec reads `HostConfig.Privileged` from `docker.container_inspect` (`hlctrl_core::inspect`), already fetched by `docker_exec_on`;
    - oneshot until S6 uses a `compose.config` dry run with no candidate and reads `elevated` `Privileged` items for the service. Before C6 that dry run reports no items, so oneshot privileged approval really lands in S6. Say so in the S2 docs.

**`approval/gate.rs`:** `fn select(principal, peer_info, cfg) -> Result<GateKind, &'static str>`, following the record's order:

1. `clients[client_id]`;
2. `default` if not `auto`;
3. `auto`: elicitation when `peer.supported_elicitation_modes()` contains form (an empty pre-2025-11-25 `elicitation: {}` counts as form); else `approve_tool` if `peer_info.client_info.name` is in `honours_flag`; else `link`.

- `link` without the S3 configuration, or without an OAuth `sub` (F16), gives `Err("…")`, which becomes `ApprovalUnavailable`.
- It is computed per call, from `peer.peer_info()` (fixed per session) and the current policy, so no state is kept.

**`approval/elicit.rs`:**

- `peer.create_elicitation(CreateElicitationRequestParams{ message: summary, requested_schema: {type: object, properties: {approve: {type: boolean, title: "Approve this change"}}, required: [approve]} })`, wrapped in `tokio::time::timeout(pending_ttl)`.
- Only `action == Accept` with `content.approve == true` approves. Decline, cancel, missing `content`, `approve: false`, timeout and transport error all give `ApprovalDeclined{gate: elicitation}`. There is no fallthrough.
- The keep-alive (`keepalive::InFlight`) already pings during the wait.
- The prompt is behind a trait, `trait Asker { async fn ask(&self, summary: &str) -> Answer }`, with a `Peer` impl and a fake for unit tests.

**`approval/pending.rs`:**

- `PendingStore`: an in-memory `Mutex<HashMap<ApprovalId, Pending>>`, swept on access.
- `Pending { request: CallToolRequestParams, caller: CallerKey{audit_name, sub, client_id}, session: Option<String>, digest, summary, created, ttl, state: Waiting | LinkApproved{by_sub, at} }`.
- `ApprovalId`: 128-bit random hex, single use. At most 64 pending per caller; over that is `ApprovalUnavailable`.
- A restart loses pending approvals; that is documented and the call is redone.

**`approval/summary.rs`:** builds the summary under the F20 rules: tool, op, node, project and service, then one line per reason. Items are grouped by service and give kind, value, `rule` and `elevated`.

**The approve_tool gate:**

- `require_approval` stores a `Pending` and returns `ApprovalRequired{approval_id, summary, url: None}`.
- `homelab_approve {approval_id, summary}` is registered as a `#[tool]` stub, so it gets a schema and is listed. It is intercepted in `call_tool` before `router.call`:
  1. look up the pending entry;
  2. check the caller key and session are equal;
  3. check the summary is equal;
  4. for an approve_tool session, the state must be `Waiting`; for link, `LinkApproved`, else `ApprovalPending`;
  5. remove the entry;
  6. replay the stored request through `router.call(ToolCallContext::new(self, request, context))` inside `approval::pre_approved(PreApproved{..})`.
- The replay re-resolves and re-dry-runs, so the digest check closes the race up to that moment.
- `ops.rs` `TOOL_OPS`: `homelab_approve`, ops `["approval.approve"]`, `grantable: false`, target `Global`. `grants.rs` `UNGRANTABLE` gains the `approval.` category.
- `tool_visibility`: `homelab_approve` is visible only to an operator whose session gate is `ApproveTool` or `Link` (F6). The gate comes from a new `tool_visibility_in(principal, gate)`, which `tools_for` and `call_tool` pass in.

**Advertising (`main.rs`):**

- `advertise_approval(tool, principal)` becomes `advertise_approval(tool, principal, mode, gate_ctx)`:
  - **Tenant:** `default_required = (mode == Always)`, then `GrantSpec::advertises_approval(tool, default_required)` as today. The per-grant overrides still win; `approval.tools` sets the base.
  - **Operator:** the flag is on iff `mode == Always` and the F7 flag-honouring rule holds. `homelab_approve` is flagged iff the gate is `ApproveTool`.
- Remove the static `meta = requires_user_interaction()` from the `#[tool]` attributes. `DEFAULT_MODES` is the one source; `requires_user_interaction` stays as a builder.
- `admin.rs` `default_flagged_tools` (the schema's `requires_approval`) reads `tool_mode`.

**Audit (`audit.rs`):**

- There is no schema change: each approval outcome is a row through `audit::note_allowed` / `note_denied`, op `approval`, target `{approval_id, gate, tool, op, digest, reasons: [kinds], items: n}`.
- Reasons: `approved by elicitation`, `approved by homelab_approve`, `approved by link (oauth:<sub>)`, `declined`, `cancelled`, `expired`, `stale`, `mismatch`.
- A link decision made on the HTTP route (S3) goes through a new `AuditRecord::approval(principal_name, client_id, …)`, built like `AuditRecord::system`.
- Without a state directory there are only tracing logs; documented.

**Tests:**

- unit:
  - gate selection matrix: `clients` beats `default`, which beats `auto`; elicitation declared or not; name in `honours_flag` or not; no sub; link unconfigured;
  - `DEFAULT_MODES` covers every tool;
  - mode from `server.yaml` overrides the default, and an unknown tool is a parse error;
  - the elicitation `Asker` fake: accept true, accept false, decline, cancel, no content, timeout;
  - pending: TTL, single use, principal or session mismatch, summary mismatch, the per-caller cap;
  - digest stability and the stale replay;
  - advertising matrix: tenant with and without grant overrides on `always` and `never` tools; operator per gate;
  - visibility of `homelab_approve` per gate;
  - an audit row per outcome.
- integration (main.rs tests, real streamable HTTP, raw JSON-RPC like `principal_reaches_the_mcp_request_context`):
  - an `always` tool in an approve_tool session returns the flagged tool list, `homelab_approve` replays and the canned helper sees exactly one call;
  - one rmcp-client test whose client declares elicitation and answers accept and decline;
  - privileged exec asks and a non-privileged one doesn't.
- the `reload_if_changed` test: an approval change sends `list_changed` to an operator session.

**Docs:**

- TOOLS.md:
  - Conventions gets a new section, "Approval", covering gates, `approval_required`, `homelab_approve` and per-session advertising;
  - each flagged tool's paragraph;
  - Configuration › Per-operation policy (the `approval` section);
  - the error codes table.
- DESIGN.md §6.2 is rewritten as "Approval: server-decided, client- or server-asked".
- operation-safety §6 (Approval) and its Implementation status.
- file-management-design §7.
- mcp-oauth-design §1 drops "the server mints and checks no one-time codes".
- The `main.rs` `SERVER_INSTRUCTIONS` sentence "the server has no approval gate of its own" is corrected; that text is served to agents.

**Risks:**

- rmcp 1.8 elicitation behaviour against Claude Code 2.1.319: test on a devbox before merge.
- Behind a proxy, a long wait may be cut (unverified, record).
- The `call_tool` intercept duplicates the visibility and audit flow; reuse the same helpers.

---

### S3 `feat(mcp): approval link page behind an OIDC login` (NOT BUILT; kept as the design)

**New `crates/hlctrl-mcp/src/approval/link.rs`**, axum routes merged into the `unauthenticated` router in `main` (beside `health::router`), under the same `HostPolicy`:

- `GET /approve/{id}`: without a valid session cookie, redirect to the authorization endpoint (PKCE S256, `state` = HMAC(id, nonce)). With one, render the summary and approve and decline forms carrying a CSRF token.
- `GET /approve/callback`: exchange the code at the token endpoint (reqwest), validate the access token with the server's `oauth-resource-server` validator (F3), set the cookie, redirect back to the page.
- `POST /approve/{id}`: require the CSRF token, check `sub == pending.caller.sub` (otherwise 403 and an audit row), then set the state to `LinkApproved` or delete the entry (decline).
- The cookie is `__Host-hlctrl-approve`: HMAC-signed `{sub, exp}` with a per-process random key (crate `hmac`), `HttpOnly; Secure; SameSite=Strict; Path=/approve`, lifetime `link_ttl`.
- Headers: CSP `default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'`. Every summary character is HTML-escaped.
- For a link session, `require_approval` returns `ApprovalRequired{url: Some("{BASE}/approve/{id}")}`.

**Configuration (`main.rs` `main`, new `ApprovalOidc::from_env`):**

- `HOMELAB_MCP_APPROVAL_CLIENT_ID`;
- `HOMELAB_MCP_APPROVAL_CLIENT_SECRET` / `_FILE` (through `secret_from_env`);
- `HOMELAB_MCP_APPROVAL_BASE_URL`, the public https origin.
- Endpoints come from `HOMELAB_MCP_OAUTH_ISSUER` + `/.well-known/openid-configuration`, fetched lazily and retried.
- Startup refusal: some but not all of the three set. All unset means link is unavailable.
- `/healthz` `checks` gains `approval_link: configured|unconfigured`.

**Tests:**

- unit: state and CSRF tampering; a cookie for another sub gets 403; an expired pending entry; escaping.
- integration: a fake OIDC provider. The `oauth-resource-server` `testing` feature already gives a fake JWKS and token minting; add a small axum token endpoint. Cover the full flow, then `homelab_approve` in a link session.

**Docs:**

- setup.md Stage 3.2 / 3.3 (the env vars, the Authelia client example including the headless client id from F4);
- mcp-oauth-design gets a new section 7, "Approval page";
- TOOLS.md Configuration › OAuth and Health;
- DESIGN.md §6.2.

**Risks:** this is new browser-facing attack surface. Keep it minimal: no JavaScript, Strict cookies, per-id state.

---

### S4 `feat(mcp): self-target behind admin approval`

S6.1–S6.4. **`crates/hlctrl-mcp/src/authz.rs`:**

- `refuse_self_target` becomes `self_target_hit(service, matches) -> Option<SelfHit>`. Its callers are `project_target_guarded` (secrets), `oneshot_target` and `compose_target`, which become async-gated:
  - a grant is refused as today, with `HlError::SelfTarget`;
  - an operator gets `require_approval(Reason::SelfTarget{what})`.
- **F1 carve-out in `compose_target`:**
  - With `op` in `compose.{up,start,stop,restart,rebuild,kill,down,rm}`, it stays refused for everyone when the services touch `SelfIdentity.service` (new `Option<String>` from `HLCTRL_MCP_SELF_SERVICE`), or when that is unset. The message points at `hlctrl compose` and gives the PeerGone reason.
  - `compose.pull`, and verbs on other services when the service is known, go to approval.
- `refuse_self_file`: an operator's mutations go to approval.
  - The `project_unknown` and `project_claimants` cases stay refused, because self can't be ruled out and the summary couldn't say what is approved.
  - Reads inside `secrets/` stay refused under the secret floor, not self-target.
- `docker_exec_on`: an operator goes to approval. This combines with `ExecPrivileged` into one request with two reasons, so there is one prompt.
- `main.rs` `SelfIdentity::from_getter` reads the optional service var. The doc comment on the `self_identity` field is updated.

**Tests:** the existing self-target tests (`main.rs` tests that set `server.self_identity`) split per principal:

- a grant is still refused;
- an operator with an approve_tool gate gets `approval_required`, and the replay runs;
- the carve-out is refused for both;
- `pull` on self asks.

**Docs:** TOOLS.md Configuration › Self identity; operation-safety §4.5 (Self-targeting); DESIGN.md §6.5; setup.md (the new var).

**Risk:** an approved `homelab_file_write` to the server's own compose file is followed by a refused `up` (carve-out). Document that the owner redeploys by release or with the CLI.

---

### S5 `feat!: drop admin friction (require_reason defaults, CLI confirmations, grant-tool scope)`

Independent of the helper. It could go anywhere after S2.

These are the disposition S-table DELETE rows, plus S1.7:

| Row | Change |
|---|---|
| S2.1–S2.4 | `policy.rs` `BUILTIN_OPS`: every entry is false, so delete the table, `builtin_ops` and `builtin_op_keys`; `PolicyConfig::defaults` has empty `ops`. The module doc's default table becomes "every op defaults to `require_reason: false`; `server.yaml` can opt in". `defaults_match_documented_compose_table` and `file_and_secret_write_defaults` are rewritten. A grant still needs a reason (`main.rs` `grant_reason_missing`, S1.13). |
| S10.2 | `hlctrl-cli/src/node_cmds.rs`: `file-remove` and `dir-remove` drop `confirmed(yes, &path, confirm)`; `--yes` stays accepted (a no-op, help says so). |
| S10.3 | `dataset-set` and `dataset-inherit` drop the confirmation. |
| S10.6 | `docker-image-prune` drops the confirmation. |
| S10.7 | `secret-set`, `secret-generate` and `secret-copy` drop the confirmation; `--replace` still gates overwrites. |
| S10.8 | `sanoid set` and `sanoid remove` drop the confirmation; `reason: String` becomes `Option<String>`; `--expected-sha256` stays. |
| S10.9 | `docker-exec` and `compose-run` drop the confirmation; the reason (`node_cmds.rs` structs with `reason: String`) becomes optional. |
| S10.13 | `main.rs` (cli) `--no-changelog` help no longer claims a reason is enforced. `log_compose_runs` behaviour stays (no reason, no entry), stated in its help. |
| S11.18 | Done in C4 (`node_policy.rs`). Only check that the controller's revalidation no longer fails on retired sections. |
| S11.30 | `hlctrl-core/src/files/remove.rs` `refuse_validated_destination` becomes "validate the destination's content" (run `validate_local` / compose dry run on the moved content) instead of refusing. Both roles. |
| S1.7 | `ops.rs` `ToolOps.scope` is replaced by `admin: bool`. `tool_visibility` admits an admin tool for `OperatorCredential::OAuth` (any scope) and refuses static and unauthenticated (`principal::scope_refusal` text updated). `admin.rs` `admin_caller` checks the credential, not `GRANT_SCOPE`. `GRANT_SCOPE` is deleted. The mutating grant tools are `always` (F2). |

KEEP rows that stay: S10.1, S10.4 and S10.5 (destroy, rollback, snapshot-destroy confirmations) and S10.14.

**Tests:** policy defaults; CLI parse tests (`main.rs` cli tests near the `--no-changelog` cases) to check `--yes` is still accepted and the reason is optional; visibility of the admin tools for OAuth without the scope, and refused for static.

**Docs:**

- TOOLS.md Configuration › Per-operation policy (the defaults table) and each tool's *CLI* paragraph;
- mcp-oauth-design §6 is rewritten (no `hlctrl:grants`);
- setup.md (remove the scope instructions);
- DESIGN.md §6.1.

---

### C3, C4 (helper)

The server consumes C4's role-aware `hints`. Per S11.53, the `hlctrl-core/src/hints.rs` rewrite is in C4: admin never sees "node-policy grant" hints; a tenant is told the grant field.

**Check C4 for the server:** a bind or capability refusal returned to a tenant names the `AllowanceFields` key that would admit it, through `BindViolation.item` (C6). Until C6 the hint is generic.

### C5, C6 (helper)

**Amendment to request in C6 (F9):** `ConfigParams` gains `report_shared: Option<AllowanceFields>` (report only; it never admits anything), so admin items get `status: in_shared`.

---

### S6 `feat(mcp): content-decided approval for compose ops and compose-file writes`

**New `crates/hlctrl-core/src/approval_gate.rs`:**

```rust
pub enum ContentGate<'a> {
    /// CLI, and admin after approval of nothing.
    Admin,
    /// Server admin: the in-lock re-render's `status == new` items
    /// (minus `in_shared`) must be in this set, else `ApprovalStale`.
    Approved(&'a BTreeSet<ItemKey>),
    /// `report.refusals` non-empty is `BindDenied`, carrying `item` for the hint.
    Tenant,
}
```

Also `pub fn new_items(report: &ConfigReport) -> Vec<RenderItem>` (`status == New`).

**`hlctrl-core/src/files/validate.rs`:**

- `check_config_report(report, gate)`: a tenant with refusals gets `HlError::BindDenied` (the existing bind-refusal error that `hints` keys on), with the violations.
- `validate_compose`, `validate_compose_in` and `compose_candidate` take `role: &Role` (already from C1), `gate: ContentGate`, and `report_shared`.
- New `pub async fn dry_run(runner, resolved, candidate, role, shared) -> Result<Option<ConfigReport>>`: the out-of-lock render the server judges.

**`hlctrl-core/src/files/change.rs`:** `write_validated`, `edit_file` and `write_whole` take `gate: ContentGate`, passed to `validate_compose_in` under the lock. The CLI passes `ContentGate::Admin`.

**`crates/hlctrl-mcp/src/approval/triggers.rs`:** `fn evaluate(report, triggers, project_dir) -> Vec<RenderItem>`.

- Of the items with `status == New` (`in_shared` and `in_baseline` excluded):
  - a network goes to `new_network`: `Unshared` asks, `Any` also asks for shared networks, `Never` doesn't;
  - a bind with source outside the project dir (`NormPath` component prefix) goes to `new_bind`, deduplicated by source;
  - `elevated == true` goes to `elevated` and wins over the other kinds;
  - everything else goes to `other`.

**Admin flows in `main.rs`:**

- **File writes** (`write_file_kind`, the edit handler, `homelab_file_edit`):
  1. after `file_target` and authorization, and before `write_whole_of` / `edit_of`, call `files::validate::dry_run`;
  2. `evaluate`;
  3. `require_approval(Reason::NewItems)`;
  4. run the write with `ContentGate::Approved(&set)`;
  5. on success, `compose.baseline_add{project, role: admin, items: approved}` through a new `hlctrl_core::compose_baseline::add`. A failure is reported as `baseline: {error}` in the response and never fails the write.
- **`homelab_compose`** for `up`, `start`, `restart` and `rebuild`, and **`homelab_compose_run`**: a dry run with no candidate (R8, every profile), then `evaluate`, `require_approval`, and the dispatch.
  - No `baseline_add`: the helper's admin run records the baseline (R11). Say so in a comment and in TOOLS.md.
  - `homelab_compose_run`'s privileged check moves here, from the elevated `Privileged` item of the service.
  - Race: the dry run is out of lock and `compose.run` has no gate parameter. The admin run is not judged, so a change landing between approval and run could deploy unapproved items. This is an accepted residual for admin and is documented; the replay's digest check narrows it.
- **Tenant:** no engine call. The write path's in-lock check uses `ContentGate::Tenant`; compose ops get the helper's own refusals. Both reach the agent as `bind_denied` with C4's role-aware hints.

**`homelab_compose_remove`:** no content; `always` (F2).

**Tests:**

- unit, triggers: every trigger setting × item kind; dedup; `in_shared` and `in_baseline` excluded; elevated beats the other kinds.
- `ContentGate::Approved`: stale on a superset; ok on a subset.
- main.rs tests with the canned helper returning C6-shaped reports:
  - an admin write with a new unshared network asks, approved writes, and `baseline_add` is sent;
  - a shared network doesn't ask;
  - elevated asks;
  - a tenant refusal maps to `bind_denied` with the `item`;
  - an admin `up` asks and sends no `baseline_add`;
  - a `baseline_add` failure is a warning.
- VM: `crates/hlctrl-core/tests/integration/helper_baseline_ratchet.rs` (C5/C6) gets an MCP-level case in `crates/hlctrl-mcp/tests/integration`: admin `up` adds a network after approval, then a tenant `up` passes and a tenant adding another is refused.

**Docs:**

- service-usage.md: the role-split intro (below), `bind-mounts`, `capabilities`, `compose-operations`, `refusals`;
- TOOLS.md `homelab_compose`, `homelab_compose_run`, `homelab_file_write`, `homelab_file_edit`;
- operation-safety §1, §6, §8.5 and §8.6 (default-deny becomes tenant rules plus the floor);
- DESIGN.md §5.4 and §6.3;
- file-management-design §5 (Write mechanics: the gate).
- `AGENTS.md` "Each helper request carries the caller's role. This is the target design, not yet built…" becomes a statement of fact.

**Risks:**

- This is the commit that closes the C4..S6 window. Merge it promptly after C6.
- An extra helper round trip per compose-file write and per `up`: about one render.

---

### S7 `feat: compose baseline surfaces (homelab_compose_baseline, hlctrl compose-baseline)`

- New `crates/hlctrl-core/src/compose_baseline.rs`:
  - `pub async fn baseline(runner, entry, project: &ProjectName, role: &Role) -> Result<BaselineView>`, calling `compose.baseline`;
  - `pub async fn add(..)`, used by S6.
- MCP `homelab_compose_baseline {service, node?}` (op `compose.baseline`, grantable, project target, `node_rule: true`, read, mode `never`):
  - resolved through `authz::project_target`;
  - returns `BaselineView` (exists, origin, updated, project items, services, seed preview);
  - a tenant is confined by the helper too (C5).
- `ops.rs` `TOOL_OPS` entry; `policy` op key is untracked (no reason).
- CLI `hlctrl compose-baseline <SERVICE> [--node N] [-o json]` in `hlctrl-cli/src/compose_ops.rs` or `node_cmds.rs`. It renders a table per service; names go through `display_escape`.
- No `baseline_add` surface, on purpose: an admin grows the baseline by running or approving. An item meant for a tenant without deploying it belongs in a grant allowance. The PR says why the CLI and MCP both lack it.
- **Tests:** a core test against the canned helper; MCP grant visibility and scope; CLI parse and render.
- **Docs:** TOOLS.md (a new tool section with its *CLI* paragraph); service-usage `compose-operations` (for a tenant: "what the admin set up").

---

### C7 (helper), then S8 `feat(core): admin reads past the controller's read floor`

**`hlctrl-core/src/fs/guard.rs` `PathGuard`:**

- `ALWAYS_BLOCKED` splits into `ALWAYS_BLOCKED_MUTATE` (`docker/system`, `/run/secrets`) and `ALWAYS_BLOCKED_READ_TENANT` (`docker/system`).
- `PathGuard::check(op, role)`: an admin read of `docker/system` passes (S11.11); `/run/secrets` stays refused for every role (H4.7).

**`hlctrl-core/src/files/secrets.rs` `snapshot_path_denied`:** applied to mutations for everyone and to reads only for tenants (S11.26).

**`hlctrl-core/src/files/target.rs` `check_path` / `resolve_matched`:**

- They take `&Role`.
- The symlink refusal stays for both roles, because C7 does not cover link following. **Flag:** disposition H4.10 lists admin read-follow, but the helper plan omits it.

**Tests:** core unit tests per role (`files/target.rs` tests, `fs/guard.rs` tests); MCP: an operator reads `.zfs/snapshot/x/file` and a grant is refused.

**Docs:** service-usage `refusals`; operation-safety §8.2 / §8.3; file-management §2.

### C8 (helper), then S9 `feat: admin absolute paths outside the roots`

- **`hlctrl-core/src/node_policy.rs`:** `NodePolicy::path_ref` gains `abs_ref(&NormPath) -> AbsRef`, an admin-only path form mirroring C8's wire form. S11.19 and S11.22: a path under no root is admitted for an admin, as reads and as writes behind approval.
- **`hlctrl-core/src/files/target.rs`:** `FileAddress::Absolute { node }`, chosen by `main.rs` `file_address` when `path` starts with `/` and neither `service` nor `root` is given.
  - A grant principal is refused (`invalid_input`: "absolute paths are an admin form"), before any node is asked.
- **MCP:** every file tool's mutation through the absolute form calls `require_approval(Reason::WriteOutsideRoots{path})`. Floors 2–4 are refused by the helper.
- **CLI:** `--path /etc/x --node N`, with no service and no root, in `node_cmds.rs` `FileAddrArgs`. `--root` and the absolute form are mutually exclusive.
- `homelab_file_attrs` on a root itself gets `require_approval(Reason::RootItself)`; the helper's `root_itself` is now tenant-only.
- **Tests:** core `path_ref` / `abs_ref`; MCP write outside roots asks and a grant is refused; CLI parse.
- **Docs:** TOOLS.md file tools (the address forms); service-usage `editing-files`; operation-safety §8.1; filesystem-privileges §4.

---

### C9 `feat(priv)!: one exact-match scrub over every tool output` (helper + core + mcp)

**Helper:**

- `ops/secret.rs` `scan_project_secrets` becomes `secret_set_for(project, &mut Runtime) -> Arc<SecretSet>`. Its values:
  - every file under `secrets/**`;
  - the values assigned in `secrets/*.env`;
  - the values compose interpolates from `secrets/.env`, parsed with the same dotenv reader `compose/redact.rs` uses;
  - the running containers' values of env names assigned by `secrets/*.env`.
  - It keeps the 6-byte minimum and the 4 MiB cap.
  - It adds a `for_file_read` view that drops values under 16 bytes that fail the random-looking test (F14), using the logic of `files/secrets.rs` `value_looks_random`, moved to `hlctrl_priv` so both crates share it.
- Applied with `exec/scrub.rs` `Scrubber` in:
  - `ops/docker.rs` `logs` (stdout and stderr streams);
  - `container_detail` (env values, health log output, labels, mount sources);
  - `ops/compose.rs` `compose.run` and `compose.build` stdout and stderr (beside `compose/redact.rs` `stream_line`);
  - `compose.config` `error`, `host_paths[].path` and the C6 `items` values (F20);
  - `ops/file.rs` `file.read`, with the `for_file_read` view.
- Every affected result gains `redactions: u32`. All of this sits inside the PROTOCOL 5 window (R1); update the schema snapshot.
- New op `secret.scrub` (`Method::SecretScrub`, `SecretScrubParams { project: Option<ProjectName>, role }`, stream in and out). A missing project means the node-wide set, for the host journal. A tenant is confined to its projects and is refused the node-wide set.

**Core:**

- `hlctrl-core/src/loki.rs` / `logs.rs`: Loki lines for a container go through `secret.scrub` with the container's project; host journal lines go node-wide.
- A scrub failure gives the new `HlError::ScrubUnavailable` (`scrub_unavailable`); no unscrubbed Loki lines are ever returned.
- `files/read.rs`: a read with `redactions > 0` sets `ResolvedRead.scrubbed`. `files/change.rs` `read_fresh` and `prepare_edit` refuse writes to such a file with `denied` rule `scrubbed_file`, and `hints` gets an entry pointing at `homelab_secret_wire` (S13).

**MCP:** `homelab_logs`, `homelab_inspect` and `homelab_file_read` report `redactions`. `inspect.rs` `mask_env` stays as a second layer.

**Tests:**

- helper unit tests: each output path scrubbed; the 6-byte and 16-byte rules; set building from `secrets/.env` interpolation; tenant confinement of `secret.scrub`.
- core: Loki fail-closed; `scrubbed_file` refuses writes.
- VM `helper_happy.rs`: a secret value echoed by a container is scrubbed in logs.

**Docs:**

- service-usage `secrets`;
- operation-safety §7.1 / §7.3;
- file-management §3.2 and §3.5;
- TOOLS.md `homelab_logs`, `homelab_inspect`, `homelab_file_read` and the error codes;
- node-privileged-helper.md (the new op).

**Risks:**

- the cost of a per-call secret scan, which is no worse than exec today;
- false positives (F14);
- re-encoded output stays a leak: best effort, documented.

### C10 `feat(priv)!: secrets_interpolation becomes a scrub` (R3, Q11)

- **Helper:** `compose/bind.rs` stops returning `Fixed::SecretsInterpolation`. Remove `FixedBindRule::SecretsInterpolation` and its class in `compose/judge.rs` `class_of`.
- **Core:** the exhaustive `hints.rs` match loses the entry, which the build enforces.
- **Tests:** a project interpolating from `secrets/.env` renders and runs for both roles; a value in `host_paths` is scrubbed.
- **Docs:** service-usage `env-and-interpolation`; operation-safety §8.5; TOOLS.md bind rule list.

### C11 `feat!: private keys by content, not by name` (helper floor + controller)

- **Helper, `floor.rs`:**
  - `is_secret_file_name` keeps `.htpasswd` and `acme.json` (case-insensitive) and drops `*.pem`, `*.key`, `*.p12`, `*.pfx` and `id_*`.
  - New `pub fn holds_private_key(bytes: &[u8]) -> bool`: the PEM `-----BEGIN [A-Z ]*PRIVATE KEY-----` and `BEGIN OPENSSH PRIVATE KEY`; PKCS#12 by its DER magic, so `.p12` and `.pfx` stay refused by content.
  - New `FloorRule::SecretContent` (`secret_content`), whose `WriteOnly` effect is like `secret_name`'s.
  - `ops/file.rs` `file.read` sniffs the whole file (1 MiB cap) before streaming and refuses with `secret_content`.
  - New `pub fn is_secret_dir_component(path_components, project_rel) -> bool`, the helper's depth and case rule, exported for the controller.
- **Core, `files/secrets.rs` `read_denied`:**
  - Delete `SECRET_FILE_NAMES`, `SECRET_NAME_PREFIXES` and `SECRET_EXTENSIONS`.
  - Call `hlctrl_priv::floor::is_secret_file_name` and `is_secret_dir_component`. That fixes S11.24 and S11.25, the case drift, so there are no copied constants.
  - Content is the helper's to judge. `secrets/` contents stay write-only whatever they hold; the record keeps "a `secrets/`-dir exemption for `.pub`" separate, and it is not done here.
- `hints.rs` gets a `secret_content` entry.
- **Tests:**
  - `floor.rs` `secret_file_names` is rewritten: `id_rsa.pub`, `fullchain.pem` and `server.crt` are readable; a `server.crt` holding a key, a `.txt` key and a `.p12` are refused;
  - case-folding parity tests between core and helper;
  - `tests/fs_ops.rs` read cases.
- **Docs:** service-usage `secrets`; operation-safety §7.1; file-management §3.2; TOOLS.md `homelab_file_read` (rule ids).

### C12 `feat: secret delete and value-free secret metadata` (helper + core + mcp + cli)

**Helper:**

- New op `secret.delete` (`SecretDeleteParams { project, name: SecretName, key: Option<EnvKey>, expect: Expect, role }`) under the project EX lock.
  - It takes a `pre-` snapshot through the existing pre-write snapshot path.
  - Whole file: unlink with `O_NOFOLLOW`, refusing hardlinks (floor). One key: rewrite the env file without the key, using the existing env-set writer.
  - A tenant needs the project in `projects`.
- `SecretEnvKeysResult` gains a per-key `value_len`.
- The `secrets/` listing (`dir.list` entries under `secrets/`) gains `mode`, `owner`, `group` and `kind: env|file|private_key|other`, with `private_key` from `holds_private_key`. No hash; Q-open stays open and is documented as "not provided".

**Core:** `files/secrets.rs` gets `secret_delete_matched`; `list_secrets` reports the metadata.

**MCP:**

- `homelab_secret_delete {service, node?, name, key?, reason?, changelog?}`: op `secret.delete`, grantable on project and root rules, `node_rule: false` like `secret.copy`. Mode `dynamic`, so the self-target trigger applies.
- `homelab_secret_list` reports the metadata.
- `homelab_file_remove` under `secrets/` stays refused and now points at `homelab_secret_delete`.

**CLI:** `hlctrl secret-delete --name N [--key K] <SERVICE>`, with no typed confirmation: there is a snapshot, per S10.7's reasoning. `secret-list` shows the metadata.

**Tests:** helper (delete of a whole file and of one key, snapshot taken, hardlink refused, tenant scope); core and MCP against the canned helper; CLI parse.

**Docs:** TOOLS.md (the new tool and `homelab_secret_list`); file-management §4 and §5; operation-safety §7.2; filesystem-privileges (the delete op's privileges).

### S12 `feat: op:// reference check without writing` (controller only)

- `hlctrl-core/src/resolver/op_cli.rs`: `pub async fn check(&OpRef) -> Result<usize>` resolves through the existing child (cleared env, 1 MiB cap), zeroes the buffer and returns the byte length.
- MCP: `homelab_secret_check {ref}` (F17): op `secret.check`, ungrantable (it uses the server's 1Password account), mode `never`. With no backend it answers `secret_backend_unavailable`.
- CLI: `hlctrl secret-check --ref op://…`.
- **Tests:** a resolver fake with a length; an empty value refused as in `secret_set`.
- **Docs:** TOOLS.md; file-management §6.

### S13 `feat: wire a secret into a service without a value` (controller only)

- New `hlctrl-core/src/files/wire.rs`: `pub async fn secret_wire(runner, entry, resolved_compose_file, service, wiring: Wiring, role, gate) -> Result<FileChange>`.
  - `Wiring::EnvFile{name}`: add `./secrets/<name>` to `services.<svc>.env_file`.
  - `Wiring::FileVar{var, name}`: add `secrets: [<name>]` to the service plus a top-level `secrets.<name>.file: ./secrets/<name>`, and `environment.<var>_FILE: /run/secrets/<name>`.
- The edit is textual on block-style YAML. It refuses flow style, anchors and multiple documents (`invalid_input`, "edit by hand"). It is verified by:
  - parsing the result with `serde_yaml_ng` and checking that only the intended keys changed (a structural diff);
  - the S6 dry run, which must show no new items except the expected `ForeignSecret` / secret mount;
  - the normal write pipeline: lock, snapshot, CAS, and `ContentGate` per role.
- MCP: `homelab_secret_wire {service, node?, file?, wiring, reason?, changelog?}`: op `secret.wire`, grantable on project and root rules, mode `dynamic`.
- CLI: `hlctrl secret-wire <SERVICE> --env-file NAME | --file-var VAR --name NAME`.
- **Tests:** golden YAML inputs (with comments preserved); refusals for flow style and anchors; the structural-diff guard; the dry-run guard.
- **Docs:** service-usage `secrets` and `env-and-interpolation`; TOOLS.md; file-management §3.1.
- **Risk:** this is the riskiest edit engine in the plan. It can be deferred without blocking anything else.

### S14 `docs: upgrade record for the two caller roles`

Replace `docs/decisions/security-review-upgrade-steps.md` with `docs/decisions/two-caller-roles-upgrade.md`: delete the old file and fix the link in `two-caller-roles.md` "Open". It carries the still-valid 0.4.0 steps, since 0.4.0 never shipped, plus:

1. **Order.** PROTOCOL 5 means the helper and the server must match (`PrivClient` refuses digest skew). Use the existing "server updates helpers at startup" path, and remove the retired node-policy keys while the old helpers still run, as the last step before the release: the new helper refuses a policy that sets them (no compatibility window, helper plan §5), and the old helper only gets stricter without them.
2. **Per node, `policy.yaml`.** Each retired key and where its content goes: grant `compose` fields (with the mapping table from disposition §1) or `server.yaml` `shared`.
   - Optional aid: a read-only `hlctrl policy-migrate --node N` that reads the config clone's `nodes/<host>/policy.yaml` as raw YAML and prints suggested `shared` and grant allowance blocks. It replaces the removed `policy_audit`.
   - If it is adopted, it is a separate small commit after C4. It is CLI-only by nature (it reads the config clone), and the PR says so.
3. **Grants.** The list printed at startup by `warn_exec_privileged`; add `exec_privileged: true` where needed.
4. **`server.yaml`.** The `approval` and `shared` sections; `require_reason` defaults are now false, so add them back explicitly to keep them.
5. **Authelia.** No approval-page client (S3 is not built); a headless client id mapped to `none` when it is trusted automation such as dbm (`approval.gate.clients.<client_id>: none`; not `approve_tool`, not `link`); `hlctrl:grants` is no longer needed.
6. **Packaging.** The tmpfiles `baseline/` directory (helper C5); the first tenant run seeds the baseline from running containers.
7. **Behaviour notes.** The CLI confirmations removed; `secrets_interpolation` lifted; private keys by content; self-target approval and its carve-out (F1) with `HLCTRL_MCP_SELF_SERVICE`.

---

## 3. CLI parity summary

The CLI is always `Role::Admin`, and **no approval gate applies**: a human at a terminal typed the command (S10.10). Elevated content, self-target (the CLI is not the server) and writes outside roots just run, and the floor still refuses.

| Capability | MCP | CLI |
|---|---|---|
| Baseline view | `homelab_compose_baseline` | `hlctrl compose-baseline` |
| Approve a held call | `homelab_approve` (the link page is not built) | none, by nature: the CLI has no gate |
| Secret delete | `homelab_secret_delete` | `hlctrl secret-delete` |
| Secret metadata | `homelab_secret_list` | `hlctrl secret-list` |
| `op://` check | `homelab_secret_check` | `hlctrl secret-check` |
| Env wiring | `homelab_secret_wire` | `hlctrl secret-wire` |
| Absolute paths | file tools | `--path /… --node` |
| Admin reads past the floor | file tools | the same core path |

The CLI's file writes pass `ContentGate::Admin` and do not call `baseline_add`. The helper's admin `up` records the baseline (R11), so a CLI write followed by a CLI `up` grows it.

## 4. Docs list (every doc and section)

- **TOOLS.md:**
  - Conventions: a new Approval section; the error codes `approval_*`, `scrub_unavailable`, `secret_content`, `scrubbed_file`, `allowance_target_mismatch`, `secret_mounts_required`, `exec_privileged_unused`; the role statement per refusal.
  - Every flagged or dynamic tool.
  - New tools: `homelab_approve`, `homelab_compose_baseline`, `homelab_secret_delete`, `homelab_secret_check`, `homelab_secret_wire`.
  - Changed tools: `homelab_secret_list`, `homelab_logs`, `homelab_inspect`, `homelab_file_*` (address forms, redactions).
  - The grant tools (spec fields, schema).
  - Configuration: Per-operation policy (`approval`, `shared`, the defaults), Self identity, OAuth (the approval client), Health, Routes and principals (no `hlctrl:grants`).
- **setup.md:** Stage 2.1 (the tmpfiles baseline dir); Stage 3.2 / 3.3 (env vars: `HLCTRL_MCP_SELF_SERVICE`; no approval OIDC client, S3 is not built); Stage 4 (gate choice per client, the headless client id); Stage 5 (grants with allowances, `exec_privileged`); the node policy schema with retired keys; Limits and sharp edges.
- **DESIGN.md:** §5.4, §6.1 (grant model and admin tools), §6.2 (rewritten: server-decided approval), §6.3 (node-side authorization by role), §6.5 (threat model: the helper trusts the role; the link page).
- **operation-safety-architecture.md:** §1 (threat model per role), §4.5 (self-targeting), §6 (approval), §7.1–7.3 (scrub, content sniff, secret ops), §8.1–8.6 (tenant rules plus floor), §12 Implementation status.
- **crates/hlctrl-core/docs/service-usage.md:** `principles` and the intro, split by role:
  - **admin:** a refusal is the floor; anything else asks for approval.
  - **tenant:** a refusal is final; ask the owner for a grant allowance.
  - Plus `bind-mounts`, `capabilities`, `secrets`, `env-and-interpolation`, `editing-files`, `compose-operations`, `refusals`.
- **mcp-oauth-design.md:** §1 (one-time codes), §3 (the headless client), §6 (the scope removed), a new §7 (Approval page).
- **file-management-design.md:** §2, §3.1, §3.2, §3.5, §4 (secret list, delete, wire), §5 (gate in the write mechanics), §6 (`op://` check), §7 (approval, rewritten).
- **filesystem-privileges.md:** §2.3 (the baseline dir), §4 (`secret.delete`, absolute-path writes behind approval).
- **`crates/hlctrl-mcp/src/prompts.rs`:** the grant-authoring text (S1).
- **`main.rs` `SERVER_INSTRUCTIONS`:** the approval sentence.
- **`AGENTS.md`:** "Who This Tool Serves" (role on the wire is now built).
- **node-privileged-helper.md:** §2.2, §4 and §10 for the new ops (the helper commits).
- **`docs/decisions/two-caller-roles.md`:** the F2, F12 and F13 corrections, and the "Open" links.
- **New:** `docs/decisions/two-caller-roles-upgrade.md` (S14), replacing `security-review-upgrade-steps.md`.

## 5. Test strategy

- **Every MCP behaviour:** unit tests with the canned helper (`hlctrl_core::priv_client::testing`, `FakeHelper`), and HTTP-level tests in `main.rs` tests.
- **Elicitation:** one rmcp-client test plus the `Asker` fake.
- **Link:** a fake OIDC provider (S3).
- **VM** (`crates/hlctrl-mcp/tests/integration`, `hlctrl-core/tests/integration/helper_*.rs`):
  - the baseline ratchet through MCP (S6);
  - the scrub in logs (C9);
  - secret delete (C12);
  - an admin write outside roots after approval (S9).
- **Builders:** the harness gains `hlctrl-test-harness/src/helper.rs` `admin()` and `tenant(..)` (helper C1).
- **Snapshot and lint guards:** `UPDATE_PROTO_SCHEMA=1 cargo test -p hlctrl-priv proto_schema_snapshot` after C9, C11 and C12. The `DEFAULT_MODES` ⇔ registered tools test, the allowance schema ⇔ `AllowanceFields` keys test, and the "only role.rs builds `Role::Tenant`" test.
- **Per commit:** `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `.gitea/scripts/cargo-test.sh`.

### Critical Files for Implementation

- /home/user/workspace/homelab-ctrl/.claude/worktrees/two-caller-model/crates/hlctrl-mcp/src/main.rs (`call_tool`, `tools_for`, `advertise_approval`, `tool_visibility`, the compose, file and exec handlers, `SelfIdentity`, the router assembly in `main`)
- /home/user/workspace/homelab-ctrl/.claude/worktrees/two-caller-model/crates/hlctrl-mcp/src/grants.rs (`AllowRule`, `RawRule`, `Target`, `GrantSpec::checked` / `patched` / `advertises_approval`, `schema`, `describe`, `diff_specs`)
- /home/user/workspace/homelab-ctrl/.claude/worktrees/two-caller-model/crates/hlctrl-mcp/src/policy.rs (`RawPolicyConfig`, `PolicyConfig`, `BUILTIN_OPS`, `SharedPolicy::reload_if_changed`)
- /home/user/workspace/homelab-ctrl/.claude/worktrees/two-caller-model/crates/hlctrl-mcp/src/authz.rs (`refuse_self_target`, `refuse_self_file`, `docker_exec_on`, `compose_target`, `oneshot_target`, `Authorized`)
- /home/user/workspace/homelab-ctrl/.claude/worktrees/two-caller-model/crates/hlctrl-core/src/files/validate.rs and /home/user/workspace/homelab-ctrl/.claude/worktrees/two-caller-model/crates/hlctrl-core/src/files/change.rs (`compose_candidate`, `check_config_report`, `validate_compose_in`, `write_validated`), plus /home/user/workspace/homelab-ctrl/.claude/worktrees/two-caller-model/crates/hlctrl-mcp/src/admin.rs (`verify_grant_targets`, `admin_caller`)
