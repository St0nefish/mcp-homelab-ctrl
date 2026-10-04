# Operation Safety Architecture

**Status:** Design. Extends `DESIGN.md`.

Defines how `hlctrl` exposes operations to an AI agent over MCP: the layering, the
contract every operation declares, and the controls on command construction,
secrets, and irreversible actions.

---

## 1. Threat model

The actor designed against is a **capable, well-intentioned agent that can be
wrong**: it misreads an instruction and targets the wrong object, takes a
destructive action to verify a code path, or is steered by content it read.

A deliberately hostile agent is **out of scope** while the agent participates in
building and deploying this service. Controls whose only purpose is to stop a
hostile insider are deferred; controls that stop mistakes becoming permanent are
the priority.

**The runtime privilege model is an input, not a threat surface.** The design
assumes only that the identity the MCP server runs as can execute the commands in
the catalogue (§10). How that is granted — group membership, scoped sudoers, ZFS
delegation, a NixOS module — is a deployment concern that varies by node and
changes over time. No part of this design may depend on which mechanism is in use.

**Client-side approval prompts are not a boundary the server can rely on in
general.** The server cannot observe whether one occurred, and a prompt
displays the agent's arguments rather than resolved consequences.

Five tools are a deliberate exception: `homelab_compose_down`,
`homelab_secret_set`, `homelab_file_externalize_secret`,
`homelab_file_set_secret` and `homelab_dataset_destroy` declare
`requiresUserInteraction`, and for them the
client prompt is the **only** thing keeping a human in the loop (§6). That flag
is not disabled by an auto-approve mode and cannot be suppressed by an allow
rule, which is what makes it usable for this — but it binds only clients that
honour it. Every other control in this document is enforced server-side and
assumes no prompt occurred.

**Secrets logged by an application to its own stdout** will surface through the
logs tool. Out of scope; not filtered here.

---

## 2. Layering

Each layer knows only about the one below it.

| Layer | Responsibility | Key types |
|---|---|---|
| **Transport** | Run a command on a node; return stdout/stderr/exit code | `SshRunner`, `SshOutput`, `SshError` |
| **Command construction** | Build a command that cannot be injected into | `RemoteCmd`, validated newtypes |
| **Operation catalogue** | The complete declared set of operations | `Operation`, `OpClass`, `DataFlow` |
| **Policy** | Path guard, node capability, reversibility | `PathGuard`, `Backend` |
| **Approval** | Bind a human decision to a resolved plan | `Plan`, `PlanHash`, `ApprovalToken` |
| **Audit** | Durable record of what ran and why | changelog, structured logs |
| **Surface** | MCP tools and CLI commands | derived from the catalogue |

**The surface is derived from the catalogue, never written alongside it.** An
operation cannot appear as an MCP tool without having declared its class,
validators, and data-flow category. A tool that omits them is not expressible.

---

## 3. Command construction

Binding rules live in `CLAUDE.md` under *Remote Command Construction* and apply
to every remote operation in the project.

**The caller never chooses the verb.** Destructiveness is a property of the verb,
not the argument, so an operation is safe by construction and the argument only
has to be prevented from escaping its position.

```rust
RemoteCmd::new("systemctl")?
    .push_literal(frag!("status"))   // static text — a caller CANNOT supply this
    .push_literal(frag!("--"))       // ends option parsing
    .arg(unit.as_str())?             // shell-quoted, operand position only
```

`push_literal` takes a `Frag`, which wraps only a `&'static str` and is made by
`frag!`, so this is enforced at compile time; `frag!` also fails the build
when the text names `sudo` (§10). Structure goes through `push_literal`;
values go through `.arg()`. Never the reverse.

**`SshRunner::run_remote` takes a `&RemoteCmd`**, not a string, so quoting is
structural rather than conventional.

Three distinct escapes must each be closed; closing one does nothing for the
others:

1. **Shell metacharacters** (`.; rm -rf /`) — closed by quoting.
2. **Flag injection** (a value read as an option) — quoting does nothing. Closed
   by `--` before operands, and rejecting a leading `-`.
3. **The target program's argument semantics** — `systemctl status 'foo*'`
   glob-matches inside `systemctl`, after the shell is done; `zfs`, `docker` and
   `find` each have their own such behaviour. Closed only by per-operation
   knowledge, which is why operations carry their own validators rather than
   sitting behind a generic command runner.

---

## 4. The operation catalogue

Every operation declares three things. None is inferable from the others.

### 4.1 Mutation class

```rust
enum OpClass {
    ReadOnly,
    Reversible,    // a filesystem snapshot can undo it
    Irreversible,  // nothing can
}
```

### 4.2 Data-flow class

```rust
enum DataFlow {
    Read,             // content returns to the agent
    Write,            // the agent supplies the content
    WriteByReference, // the agent supplies a POINTER; the server resolves it
}
```

`WriteByReference` writes a secret without the agent holding its plaintext: the
tool takes an `op://vault/item/field` reference, the server resolves it through
its own 1Password service account (§6), and the value never enters the agent's
context.

### 4.3 Parameter contract

- **Closed value sets are Rust enums.** No value outside the set is expressible.
- **Named objects are resolved against a discovery pass** where an enumeration
  exists — datasets, pools, nodes, services, containers, snapshots. The supplied
  string is a *lookup key*; the value reaching the command is the one this
  codebase discovered. A hostile string fails to match and yields not-found.
  Wildcards (`*`, `?`, `[`) are rejected, never expanded.
- **Where no enumeration exists** (a systemd unit, an arbitrary path), §3's
  fixed-shape rules carry it, plus a character allow-list matched to the target
  program.
- **Values become validated newtypes at the handler boundary.** A raw `String`
  from a request travels no further than a few lines before it is a parsed type
  or an error.
- **Fail closed; never sanitize.** Reject a bad parameter rather than stripping
  characters and continuing.

### 4.4 Self-targeting

The MCP server must never run a compose operation against the compose project it
runs in: recreating or stopping its container kills the process carrying out the
operation, orphans the deploy lock until its TTL, and drops the changelog entry.
The refusal is structural. Identity comes from server configuration
(`HLCTRL_MCP_SELF_PROJECT` and `HLCTRL_MCP_SELF_NODE`), never from a request.
`run_compose` compares every discovered match's project and node to it before
resolving a single target, so an ambiguous result containing the server's own
project is refused rather than disambiguated into it. It covers every
`ComposeOperation` and fails with `self_target`. Redeploys go through a published
release; the `hlctrl` CLI is the break-glass path and is not guarded.

---

## 5. Reversibility

Every administered node runs ZFS or btrfs. macOS is not an administered target.
Reversibility is therefore a **static property of the verb**:

| Backend | Irreversible operations |
|---|---|
| **ZFS** | `zfs destroy` (dataset), `zfs destroy` (snapshot), `zfs rollback`, `zpool destroy` / `zpool remove` |
| **btrfs** | `btrfs subvolume delete`, snapshot delete |

Everything else is snapshot-recoverable and proceeds without per-call approval.
`zfs rollback` is irreversible because it destroys every snapshot newer than its
target — recovery is itself a gated operation.

**A dataset destroy takes no pre-operation snapshot.** A snapshot of a dataset
is destroyed with it, so it could not be a recovery path. The protections are
instead ordering and verification: the destroy re-runs the preflight (§6),
requires every blocker to be covered by a remediation the caller named,
unmounts as a step of its own, and aborts before `zfs destroy -r` if the
unmount fails, so a busy dataset costs an aborted run rather than a
half-destroyed hierarchy. The one failure that can still follow a loss is
`zfs destroy -r` itself failing after the pre-destroy checks passed; ZFS removes
snapshots and descendants before the dataset, so some may already be gone, and
the error says so and lists the completed steps. The recursive flag is `-r`
only: `-R`, which also destroys dependent clones outside the hierarchy, is never
emitted, and a clone outside the hierarchy is a blocker instead.

**Reversible requires a snapshot to exist, and a failed snapshot fails the
call.** A pre-operation snapshot is attempted before every `Reversible`
operation on a backend that has snapshot capability. There are exactly three
outcomes, handled uniformly across every operation — no proceed-with-warning,
no per-operation exception:

- Snapshot succeeded → proceed.
- Snapshot attempted and failed → the tool call fails immediately. A failed
  snapshot is not "irreversible, so ask a human" — the human is not asked; the
  call does not run.
- Backend has no snapshot capability (a non-ZFS/non-btrfs node, `zfs: false`,
  the directory backend) → skipped silently. There is nothing to snapshot, so
  this is not a failure and does not block the operation.

This is enforced by construction. A `RecoveryProof` is obtainable only from a
verified successful snapshot or from a backend that declares no snapshot
capability; the `Reversible` execution path requires one in its signature, and
a failed attempt cannot be turned into one by the caller or the operator.

**Recovery is bounded by the snapshot TTL.** `fs-dredge` reaps `pre-`-prefixed
snapshots on datasets carrying `dredge:ttl`. Beyond that window the operation is
no longer reversible. `zfs hold` pins a snapshot against expiry.

**Classify by whether an action can be undone, not by whether it deletes bytes.**
Outbound effects — pushing to a remote, rotating a credential, a propagating DNS
or certificate change, a firewall rule that removes access — are irreversible.

---

## 6. Approval

Approval today is **client-enforced**, not a server-side gate. The MCP client
keeps the operator in the loop by setting
`_meta["anthropic/requiresUserInteraction"]: true` on the tools whose effect
warrants it — currently `homelab_compose_down`, `homelab_secret_set`,
`homelab_file_externalize_secret`, `homelab_file_set_secret` and
`homelab_dataset_destroy`. In
Claude Code v2.1.199+ this prompts on every call, in every permission mode
including `bypassPermissions`, with no "don't ask again" and no allow rule that
suppresses it. A different MCP client, a direct HTTP call carrying the bearer
token, or an older Claude Code is not prompted at all and drives a flagged tool
with no gate; the server cannot detect or enforce the client's behaviour.
`require_reason` is unaffected and stays server-enforced independently of this.

**Implemented for dataset destroy: the preflight facts and the re-verification.
Not implemented: the `PlanHash` and the approval credential.** The two-step
design below is split accordingly. The read-only preflight
(`homelab_dataset_destroy_preflight`) exists and `homelab_dataset_destroy`
re-runs it at execution time, refusing unless the world still matches what the
caller named. What does not exist is the `PlanHash` that binds an approval
credential to a specific plan: approval for `homelab_dataset_destroy` is the
client-enforced flag above, and the server verifies nothing about it. The
`PlanHash`/credential part remains the design this system moves toward if
client-enforced approval stops being sufficient (see the reopen condition), not
a description of what runs today.

**Step 1 — preflight.** Read-only, ungated. Resolves the target and returns facts
the server discovered. For a dataset destroy these are, per dataset in the
hierarchy and its descendants: the datasets with `mountpoint`, `mounted`,
`sharenfs` and `origin`; every snapshot with its hold count and clones; each
user hold; the `zfs destroy -r -nv` dry run; the host's mounts of the
hierarchy; NFSv4 clients holding state on those mounts' devices (with
everything else each holds); and mount-namespace and container holders — plus
the `blockers` derived from them. Size is reported only as the dry run's
`would reclaim`. A **`PlanHash`** over the resolved plan is not computed.

**Step 2 — execute.** Requires an approval credential **and** a matching
`PlanHash` (not implemented; `homelab_dataset_destroy` instead re-verifies the
caller's named remediations against a fresh preflight, see §9.4).

Required properties:

- The operator decides from tool output, not from an agent-authored summary.
- A credential authorizes an *operation*, never a *call*. If any element of the
  resolved plan differs from the preflight, the hash mismatches and the call is
  refused.
- Single-use, short expiry. Consumption is **atomic** (compare-and-swap on the
  pending record); read-check-write carries a TOCTOU window.
- Execution re-verifies that the world still matches the plan. An approval for a
  target that has since changed is refused.
- Fail closed: unknown plan, expired credential, consumed record, and hash
  mismatch all deny, and a denial never mutates state.

**Invariant — the 1Password service-account token must be unreachable.** The
model holds exactly as long as the token hlctrl-mcp uses to resolve `op://`
references (§7, `docs/decisions/service-account-secrets-and-client-approval.md`
§2) cannot be read through any path (file reads, compose-file reads, log
tails) and **no exec-shaped tool exists**. The token is delivered as a Docker
secret, so the existing `/run/secrets/**` deny (§8) already covers it.

**Reopen condition.** The model — server-side `require_reason` plus
client-enforced approval, with no atomic single-use credential and no
plan-hash binding — holds only while no exec-shaped tool exists and the
server's only caller is an interactive Claude Code session. Introducing an
exec-shaped tool, or a caller that is not an interactive Claude Code session,
breaks this design and requires building the two-step `PlanHash` binding
above.

---

## 7. Secrets and configuration

**Secrets live in Docker secrets; `.env` is ordinary configuration.**

This is a separation of concerns, not a cryptographic boundary — a compose secret
is a host file bind-mounted to `/run/secrets/<name>`, so enforcement is a path
deny rule either way. Its value is that the rule becomes unambiguous: secrets
occupy one identifiable location, so denial needs no heuristics.

- **`.env` is readable and editable** by file tooling; service settings legitimately
  live there.
- **Secret paths are never readable**, by any tool, on any path.
- **Mixed config files can be served masked.** A node's `fs_rules.redact` entry
  serves a config file with its inline secret values replaced by `<redacted>`
  (`file-management-design.md` §3.5). This is a heuristic (key name and value
  shape), not the path-based separation above, and it never overrides it: the
  `read_denied` floor and the guard are evaluated first, so a redact rule on a
  secret path is inert.
- **Secrets are writable by reference** (§4.2), via an `op://` pointer, resolved
  by the server's own 1Password service account (§6).

**Drift risk — unmitigated.** Nothing detects a secret that lands in `.env`, so the
separation rests on operator discipline and will rot silently. A lint over `.env`
keys matching `PASSWORD|TOKEN|SECRET|KEY|_PW`, or over high-entropy values, would
close this; it is not built (§12).

---

## 8. Path guard

A pure module — no I/O, no async — evaluated before any command is built.

**Default-deny, an allow-list that inherits, a block-list that overrides it.**
Reachability is a property of configuration, not of shape. There is no depth
rule: a pool root is not special, and `<pool>/<app>` — the shape every deploy
dataset has — needs no exception.

- An **allow** entry admits the object it names *and every descendant of it, at
  any depth*. Allowing `fast/docker/data` admits
  `fast/docker/data/hl-ctrl/db/wal`.
- A **block** entry refuses the object it names and every descendant.
- **Any block covering the target denies it**, whatever allow entries also
  cover it and whatever shape either entry was written in. A block is not
  outranked by a deeper allow, and a `**` segment does not weaken it:
  `block_datasets: ["**/secrets"]` refuses `fast/apps/secrets` under
  `allow_datasets: ["fast/apps"]`, and the depth-independent idiom the
  compiled-in table uses for itself (`**/docker/system/**`) behaves the same
  way when an operator writes it. The rule states in one sentence, cannot be
  got the wrong way round, and fails safe — which is what a deny-list is for.
  The price is that an allowed exception cannot be carved *inside* a blocked
  subtree; to reach one object under a block, narrow the block.
- **Specificity settles nothing but which block is named in a denial.** Every
  allow covering a target says the same thing, so there is no allow-vs-allow
  contest to resolve. Specificity — the count of segments that pin a component
  of their own, `**` counting for none — picks the most informative of several
  covering blocks for the error message and does not enter the decision.
- Resolution is over the *set* of covering entries, never insertion order: the
  same set of entries in any order yields the same decisions.

**Reads are broad; mutations are default-deny.** The resolution above is
identical for every operation. Only the fallthrough — what happens when no
entry matches — differs:

| Operation class | Target matches no entry |
|---|---|
| `Enumerate`, `Read` | Permitted |
| `Snapshot`, `Mutate`, `Destroy` | Refused |

The asymmetry is deliberate. Enumeration surfaces (`hlctrl storage`,
`homelab_dataset_list`) exist to answer *what is out there* across the whole
fleet, including datasets nobody has written a rule about; default-deny reads
would make them report an empty fleet until every dataset had been enumerated
in configuration, and an operator would work around that by allowing
everything. A read is also recoverable in a way a `zfs destroy` is not.

**An entry is written in one of two languages, and the caller says which.**
There is no default: `*`, `**`, `?` and `[` are either syntax or data, and
nothing decides that implicitly.

| Constructor | Input is | `*` and `**` |
|---|---|---|
| `allow_literal` / `block_literal` | a **value** — a mountpoint, a dataset name, a subvolume path out of a config file | ordinary characters, matching only themselves |
| `allow_pattern` / `block_pattern` | a **component-glob expression** — an operator's `fs_rules:` entry, the compiled-in table | wildcards: one whole component, and zero or more; a block entry also globs inside a component (below) |

**Block patterns also match inside a component.** In a `block_pattern` entry
(`block_paths`, `block_datasets`) a segment other than a bare `*` that
contains `*` or `?` is an in-component glob: `*` matches any run of
characters, including none and including a leading `.`; `?` matches exactly
one character. `block_paths: ["/**/*.env"]` therefore refuses `db.env`,
`.env` and `._.env` at any depth, including a file nobody listed, and
`/**/.env.*` refuses `.env.web`. There is no escape for a literal `*` or `?`
in a block pattern. `**` is valid only as a whole segment; `**x` or `a**b` is
a parse error in every entry kind.

Allow and redact patterns do not get this. An in-component `*` in
`allow_paths`, `allow_datasets` or a `redact` path is a parse error, and `?`
there is an ordinary path character (a dataset pattern refuses it as
unmatchable). An allow that matches more widens what may be mutated — the fail-open direction — while a block that matches more only
refuses more, so the entry is refused rather than reinterpreted.

The split exists because the glob grammar has no escape for a literal `*`, so
a caller holding a value cannot say "exactly this" through it. Routed through
the pattern constructor, a `deploy.json` carrying `{"mountpoint": "/**"}`
becomes an allow entry over every path on the node — mutate and destroy
included — and the same shape appears as `/*` and `/<project>/*`. Taken
literally, that entry names the directory actually called `**` and nothing
else. Having two names, neither of them the bare `allow`, is what makes the
fail-open reading unwritable rather than merely discouraged.

The choice changes metacharacter *interpretation* and nothing else.
Subtree inheritance, case folding, allow-vs-block resolution and the
fallthrough are properties of the rule: a literal allow of `/srv/app` covers
`/srv/app/data` exactly as the pattern entry `/srv/app` does. A literal entry
is split and validated by the same `NormPath` / `DatasetName` parsers every
*target* goes through, so it inherits their rejections — `..`, control
characters, a relative path, an absolute dataset name, an out-of-charset
dataset component. A dataset value may not contain `*` at all: it is outside
the ZFS name charset, so such an entry could never match and is refused as the
dead rule it is.

**Other invariants:**

- **Component-glob patterns matched component-wise**, never string-prefix
  matching. `/tank` must not match `/tankX`. Inheritance is one implicit
  trailing `**`, which matches zero or more *whole* components, so it does not
  reintroduce prefix matching. No wildcard crosses a `/`: a pattern is split
  into segments before any is read, and a block's in-component glob is matched
  against one component, so `/srv/*.env` covers `/srv/a.env` (and its subtree)
  but never `/srv/x/a.env`.
- **Two namespaces**, `Path` and `Dataset`, evaluated independently. An entry
  written in one never matches a target in the other, because resolving a path
  to the dataset mounted there requires reading the node. Rules that must cover
  the same object in both namespaces ship in pairs.
- **Normalization rejects `..` outright** rather than resolving it: lexical
  resolution is wrong under symlinks, and correct resolution requires a remote
  `realpath`.
- **Case folding follows the safe direction.** Block entries fold ASCII case
  (matching more is safe); allow entries do not (Linux paths and ZFS names are
  case-sensitive, so folding would admit a genuinely different object).
- **A malformed entry is an error, never a dropped rule.** A dropped allow
  fails closed and is noticed the first time an operation is refused; a dropped
  block fails open and is noticed by nobody. An entry that *parses* but could
  never match counts as dropped and is refused for the same reason: a literal
  segment in a dataset pattern must be a legal dataset component, so
  `block_datasets: ["tank/data@nightly"]` is a parse error rather than a rule
  that refuses nothing. A block glob in a dataset pattern is held to the same
  character set for its non-wildcard characters and may not start with a
  literal `-`: `tank/*-old` parses, `tank/*@x` and `tank/-*` do not.
- **The root is not a rule target.** Every entry covers its whole subtree, so a
  path entry of `/` would mean every path on the node. It is refused by both
  constructors, and the refusal names *narrowing* as the remedy — it does not
  suggest `/**`, which is the same fleet-wide grant spelled differently and is
  exactly what a literal-valued caller would then write. A rule that really is
  meant to cover the whole node is a pattern entry, written by a caller that
  chose pattern semantics on purpose. Walking up a path stops before the root
  for the same reason — `NormPath::parent()` is `None` at depth 1, so a scope
  derived by taking a parent can never widen to everything.

**Compiled in, liftable by no configuration.** Consulted first, before any
configured entry is reachable. The table is deliberately tiny — keeping objects
out of reach is the allow-list's job — and an entry earns a place in it only
when a *broad* allow an operator would reasonably write, such as `fast/**`,
would otherwise sweep in something that is not theirs to manage:

- `**/docker/system/**`, both namespaces — dockerd's own datasets. Their
  numeric snapshots are live clone origins for the image layers of running
  containers; destroying one breaks the image store. The leading `**` makes it
  depth-independent, because dockerd's data root is configurable.
- `/run/secrets/**` — where a Docker secret is bind-mounted. §7: secret paths
  are never readable, by any tool. This is the one compiled-in rule that exists
  for the read side.

**Configuration source.** Entries come from a node's `fs_rules:` block in
`nodes.yaml` (`allow_datasets`, `block_datasets`, `allow_paths`,
`block_paths`, `redact`), mirrored to `NodeInfo`. Every entry is a pattern;
the two `block_*` lists additionally accept in-component globs (`*.env`), the
allow lists and `redact` paths do not. The block is optional; a node
without one gets the unconfigured guard. It carries `deny_unknown_fields`, and
it is the only struct in the inventory that does (each `redact` entry too) — a
typo inside it is a hard parse error rather than a silently dropped rule.

`redact` entries do not take part in `evaluate`: they are held beside the
compiled rules and looked up by `PathGuard::redaction_for` (first match wins,
exact-file match, ASCII case-insensitive) only after a read or mutation has
been permitted. Redaction changes what a permitted read returns, never whether
it is permitted, and the `read_denied` floor (`secrets/`, `acme.json`, `*.key`,
…) is checked first, so it still wins over any redact rule. Mutations of a
redacted file are further restricted by the file tools, not the guard.

`NodeEntry` itself stays tolerant of unknown keys, because the real
`nodes.yaml` lives in another repository and carries fields this tool has no
opinion about. The one exception is the key that opens the rules block: an
unknown node key within two edits of `fs_rules` (case and `_`/`-` folded away
first) is a parse error naming the remedy. Without it, `fs_rule:` would
deserialise as an ordinary unknown field, `fs_rules` would default to empty,
and the subtree the operator meant to hide would be enumerated normally —
`deny_unknown_fields` one level too shallow to catch it.

A `hlctrl-deploy` run does not read the inventory; its allow-list is derived
from the storage its own `deploy.json` declares — dataset names and their
mountpoints, btrfs subvolume paths, and directory paths, each as a **literal**
entry. That declaration is already the statement of what the project owns, so
there is no second place to write it and nothing for the two to drift apart on.

The rollback swap's staging paths — `<path>.old` and `<path>.new-<nonce>` —
are siblings rather than descendants of the subvolume, so no allow entry covers
them. They are not granted by widening the entry to the parent directory, which
would admit every sibling; `BtrfsManager` derives the two names from the
subvolume and proves each one's shape before use.

**The bound is the declaration, not operator policy.** This guard stops a run
escaping the storage it declared; it does not constrain what a `deploy.json`
may declare. A declared `/etc` — as a directory path or a ZFS mountpoint —
contributes its own allow entry and is permitted. Only the compiled-in blocks
refuse a declaration outright. Making the deploy path additionally consult a
node's `fs_rules:` would be a change to the security model, not a bug fix.

**Denial semantics per operation.** Each requires its own test:

| Operation | On denial |
|---|---|
| `Enumerate` | Skip silently; count hidden entries. One denied entry must not fail a listing, and naming what was hidden leaks it. |
| `Read` | Error. The caller named a specific object; silently returning nothing is a lie. |
| `Snapshot` | Error. A non-ZFS node is a *capability* question, not a guard denial — conflating them would silently leave a denied dataset un-snapshotted while the caller believes it has a rollback point. |
| `Mutate` | Error. |
| `Destroy` | Error, recorded in the preflight's blocking reasons so it is visible before approval is requested. |

---

## 9. Filesystem backends

**ZFS is the reference model; btrfs implements what it can.** btrfs serves hosts
running a kernel where ZFS DKMS is risky — desktops, not servers. The capability
asymmetry is intended: the trait follows ZFS's model, and btrfs reports what it
has and returns absent for what it does not. Neither side is bent toward a false
middle.

### 9.1 Command surface

Native tools only. `df` and `findmnt` are not used for space accounting: `df`
misreports on ZFS (available space shifts with sibling datasets, snapshot-referenced
space is invisible, "used" is post-compression) and on btrfs (blind to the
data/metadata allocation split and RAID profile overhead).

**ZFS** — `-p` throughout, for exact bytes:

```text
zpool list -Hp -o name,size,alloc,free,capacity,health,fragmentation
zfs   list -Hp -t filesystem -d N -o name,used,avail,refer,usedsnap,mountpoint,mounted
zfs   list -Hp -t snapshot -o name,used,refer,creation -s creation
zfs   get  -Hp -o property,value <props> <dataset>
zfs   holds -H <snapshot>...
```

The dataset-destroy preflight (§9.4) adds three more unprivileged reads:
`zfs list -H -o name,type,mountpoint,mounted,sharenfs,origin -t filesystem,volume -r <dataset>`,
`zfs list -H -o name,userrefs,clones -t snapshot -r <dataset>` and
`cat /proc/self/mountinfo`.

**btrfs** — `--raw`, for exact bytes:

```text
btrfs filesystem show --raw
btrfs filesystem usage --raw <mount>
btrfs subvolume list -o <mount>
btrfs subvolume show <path>
```

Path→volume resolution uses `zfs list -o name,mountpoint` (longest mountpoint
prefix, matched component-wise) and `btrfs subvolume show`.

### 9.2 Capability gaps

- **btrfs has no per-subvolume space accounting without qgroups**, normally
  disabled for their performance cost. `used`/`avail` per subvolume report as
  unavailable rather than guessed. **Qgroups are never auto-enabled** — that
  would be a mutation performed to satisfy a read, with a standing cost.
- btrfs has no user properties, no holds, and no dry-run destroy. `dredge:ttl`
  and hold-based pinning are ZFS-only.
- Snapshot identity differs structurally: ZFS `dataset@name` versus a btrfs path
  under `.snapshots/`. An opaque `SnapshotId` newtype carries the backend tag so
  nothing parses `@`, and its only constructor takes a `&PathGuard`, making guard
  evaluation unskippable. Construction evaluates `Read` — *may this be named?* —
  and `SnapshotId::token_for` is the only route to the raw string, taking the
  guard and the operation about to run, so the mutating check cannot be skipped
  at a command-building site either.
- **btrfs enumeration is half-gated**, unlike ZFS. Measured on kernel
  6.8.0-137-generic / btrfs-progs v6.6.3: `btrfs filesystem show` and `btrfs
  filesystem usage` succeed unprivileged and carry no `sudo`, like the ZFS
  equivalents; `btrfs subvolume list` and `btrfs subvolume show` go through
  ioctls that carry their own privilege check, fail unprivileged, and keep
  `sudo`. Read-only work is therefore permission-free on a ZFS node, and on a
  btrfs one only down to the subvolume boundary. The split is a per-version
  property worth re-checking per node class; see `filesystem-privileges.md`
  §1.1.
- **No filesystem-to-mountpoint mapping on btrfs.** `BtrfsExtras::filesystem_show`
  enumerates a node's btrfs filesystems by device and UUID, but nothing maps them
  to their mount paths, and every other btrfs primitive takes a mount path. So
  surfaces enumerate subvolumes only under the mount known from inventory
  (`docker_root`); a btrfs node holding data on another filesystem will not show
  those subvolumes, even though the filesystem itself appears.
- **Depth is ZFS-only.** `zfs list -d N` has no btrfs equivalent — `btrfs
  subvolume list -o` returns direct children only — so a `--depth` argument
  applies to ZFS and is ignored elsewhere.
- **Pool is a ZFS concept.** Surfaces accepting a `pool` argument reject it for a
  btrfs target rather than reinterpreting it as a mount path; accepting a
  caller-supplied path there would create an unvalidated path surface for no
  gain. btrfs targets are addressed by node.

These follow from the stated posture — **ZFS first-class, btrfs fallback** — and
are accepted boundaries, not defects to engineer away. A btrfs backend that
reported a plausible-looking number where it has none would be worse than one
that reports nothing.

### 9.3 Snapshot naming

**Two prefixes, two lifetimes, kept apart on purpose:**

| Prefix | Taken by | Lifetime |
|---|---|---|
| `deploy-`\* | `hlctrl-deploy`, before a deployment mutates a project's storage | Long-lived rollback anchor; never reaped by `fs-dredge` |
| `pre-` | Any snapshot-gated mutating operation, before it runs | Ephemeral; reaped by `fs-dredge` per `dredge:ttl` (§5) |

\* The literal prefix is per-project configurable (`deploy.json`'s
`snapshots.prefix`, default `deploy`); "`deploy-`" names the category, not a
hardcoded string.

They stay separate because they answer different questions, and unifying them
would break the consumer of whichever one moved. Having deploy adopt `pre-`
would let dredge's TTL reap deploy's rollback points. A prefix-independent
reap rule would render deploy's foreign-prefix rollback guard
(`rollback_foreign_prefix_*` in `crates/hlctrl-core/src/fs/zfs.rs`) inert,
since that guard's job is refusing to roll back to, or destroy, a snapshot
outside the project's own configured prefix. Kept apart, each prefix satisfies
exactly the contract its one consumer needs.

The `pre-` format is `pre-<slug>-<YYYYmmddTHHMMSS>` — e.g.
`pre-compose-up-20260915T131500`. The timestamp is what makes the name
collision-safe: `zfs snapshot` fails on an existing name, and two operations
carrying the same slug on the same dataset would otherwise collide. Only the
`pre-` prefix is load-bearing for dredge, which anchors its allow-list on it;
the rest of the name is ours.

**What hlctrl emits is narrower than what it accepts.** A snapshot on a managed
dataset may have been created by anything — `zfs-auto-snapshot`, an operator at
a shell, a replication tool — so the accepted set is the set the backends
themselves permit: exactly the characters a dataset component may hold
(`[A-Za-z0-9_.:-]` plus space, no leading `-`), with `.` and `..` refused as
whole names because a btrfs id renders as `<subvolume>/.snapshots/<name>` and
those two would name the wrong object. Any narrower set is not a clean
rejection at the boundary: a name hlctrl refuses but the backend produced makes
an enumeration of its owner hard-fail, and leaves a retention pass re-selecting
the same unparseable row as "oldest" on every run.

**A denial withholds the token under every operation.** `Enumerate`'s denial is
a skip rather than an error, which is right for a listing and wrong for
`SnapshotId`: there is nothing to hide the id in. Both `SnapshotId::parse` and
`SnapshotId::token_for` treat any non-permitting outcome as an error, so the
operation being evaluated cannot change whether a denial is honoured.

The `pre-` prefix is a **contract with fs-dredge**, whose allow-list is anchored:
dredge destroys nothing it does not recognise, so a snapshot named outside the
convention is never reaped and becomes permanent debris. The dataset must carry
or inherit `dredge:ttl` or dredge skips it.

**A dataset missing `dredge:ttl` is a warning, not a reason to fail the
snapshot.** Dredge skips a dataset lacking the property rather than reaping
it, so a `pre-` snapshot there accumulates as debris instead of being reaped —
recoverable, unlike a rollback point the tool refused to create in the first
place. Setting a retention policy on the operator's behalf is not this tool's
decision to make; taking the snapshot and warning about the missing property
is.

**No code path emits `zfs snapshot -r`.** Recursive snapshots near a pool root
fan out across every descendant dataset. The prohibition is enforced by the
absence of a recursive code path, not by a runtime check. (`zfs rollback -r` in
the deploy path is a different operation and is unaffected.)

### 9.4 Dataset destroy

`ZfsManager::dataset_destroy_preflight` and `ZfsManager::destroy_dataset`
(`crates/hlctrl-core/src/fs/destroy.rs`) back the `homelab_dataset_destroy_preflight`
and `homelab_dataset_destroy` MCP tools and `hlctrl dataset-destroy`. ZFS only.

**Why the ordering matters.** `zfs destroy -r` on a busy dataset does not fail
cleanly: it destroys snapshots as it works through the hierarchy and then fails
"dataset is busy" on the filesystem, leaving the dataset in place with part of
its history gone. Everything below is arranged so that nothing is irreversibly
gone before the checks that could have predicted the failure have passed.

**Preflight** (read-only; nothing is changed). It reports the dataset and every
descendant, snapshots, holds, clones, the `zfs destroy -r -nv` dry run, host
mounts, NFSv4 state, and holders, and derives `blockers`:

| Blocker | Meaning | Remediable by |
|---|---|---|
| `guard_denied` | The path guard refuses `Destroy` on a dataset in the hierarchy, or hides descendants from this caller (`dataset` absent, `count` set). The set `-r` destroys is the node's, not the guard-filtered one, so a hidden child refuses the destroy. | nothing (change `fs_rules`) |
| `pool_root` | The target is a pool's root dataset: `zfs destroy -r` would destroy everything under it and leave the root. | nothing (a pool is destroyed with `zpool destroy`) |
| `hold` | A user hold on a snapshot in the hierarchy. | `release_holds` |
| `clone` | A snapshot has a clone outside the hierarchy (`-R` is never emitted). | nothing |
| `legacy_mount` | A mounted filesystem has `mountpoint=legacy`, which `zfs unmount` refuses. | nothing (unmount it with `umount(8)` and run again) |
| `host_mount` | A ZFS mount of the hierarchy in the host namespace that unmounting the dataset would not remove: a second (bind) mount, or a snapshot mounted by hand. | nothing (unmount it with `umount(8)` and run again) |
| `container_holder` | A running container holds the dataset: an independent bind mount, or a process in it with a reference. | not remediable by the tool (stopping the container is outside the request) |
| `namespace_holder` | A process or non-container mount namespace holds the dataset. | nothing |
| `nfs_delegation_holder` | An NFSv4 client holds state on the dataset's device. | `expire_nfs_clients`; provisionally `unshare_nfs` alone |
| `mount_covered` | A filesystem NFS clients hold state on has another mount stacked over every one of its mounts, so nfsd's `unlock_filesystem` (which takes a path) would act on a different filesystem. | nothing (unmount what covers it) |
| `dry_run_failed` | `zfs destroy -r -nv` failed. | nothing |

The NFSv4 state, mount, and holder reads and their limits are in
`filesystem-privileges.md` §3. NFS and holder blockers cover only what those
reads can see: open file descriptors are not inspected, and neither is a mount
namespace with no process in it (one kept alive by an nsfs bind mount, such as
`unshare --mount=<file>` or snapd's `/run/snapd/ns/*.mnt`). A dataset mount
held only by such a namespace is the one case where the host's unmount and the
re-check pass and `zfs destroy -r` still fails busy after snapshots are gone.

**Destroy.** In order:

1. The path guard is asked for `Destroy` on the dataset before any command
   runs: a denial costs zero commands. A mutation of a dataset no `fs_rules`
   `allow_datasets` entry covers is denied (§8: mutations are default-deny),
   so a replica hierarchy such as `bulk/backup/syncoid/**` needs an explicit
   entry.
2. A fresh preflight. Every remediation the caller names must match something
   that preflight found (a hold by `snapshot` and `tag`, an NFS client by id) or
   the request is refused as stale; client ids are re-read on every run. Every
   blocker must be covered by a named remediation, or the destroy is refused
   with the unresolved blockers. NFS holders are covered provisionally by
   `unshare_nfs` alone; step 4 finds out whether that was enough.
3. Every command, and every guard evaluation, is built before the first one
   runs.
4. `zfs unshare` each NFS-shared filesystem if either NFS remediation was
   asked (`unshare_nfs` or a non-empty `expire_nfs_clients`; the `sharenfs`
   property is not changed; naming clients implies the unshare). Then, when the
   preflight found NFS state: write one uncovered mount point of each filesystem
   carrying state to `/proc/fs/nfsd/unlock_filesystem`, which releases nfsd's
   state on that filesystem only, and always re-scan nfsd. Verified on charlie
   (Ubuntu 24.04, kernel 7.0.0-34-generic, NFSv4.2 client): the write alone does
   not release a read delegation while the dataset is still exported; after
   `zfs unshare` it does. The unshare therefore always precedes the unlock. A
   node whose nfsd has no such file skips the write and records that it did. A
   named client whose id the re-scan maps to a different `clientid`, name or
   address than the call's preflight saw refuses the run as stale. If any
   client still holding state is not named in `expire_nfs_clients`, the run
   stops with `NfsStillHeld` before anything is expired or unmounted, saying
   which clients to name. Otherwise expire the named clients that still hold
   state (one whose write failed and which is gone on a re-scan counts as
   expired), re-scan again, and refuse to go on if any client still holds state
   on the dataset.
5. `zfs unmount` every mounted filesystem in the hierarchy by name, deepest
   mount point first (ties by dataset name), each as a step of its own. One an
   earlier unmount already took down is not an error, recognised only as `zfs`
   exiting 1 with exactly `cannot unmount '<name>': not currently mounted`
   (likewise `cannot unshare '<dataset>': not currently shared` for step 4); any
   other failure stops here with nothing destroyed.
6. Re-read the mount table and re-run the holder scan; anything still mounted
   (reported as `host_mount`, `container_holder` and `namespace_holder`
   entries) stops here with nothing destroyed.
7. Release the named holds, the last of the reversible steps.
8. `zfs destroy -r`.
9. Verify that the dataset no longer exists.

Expiring an NFS client drops **all** of its state on the server, not only the
part on this dataset; the preflight lists what else each client holds so the
caller decides knowing that. The unlock comes first because it is narrower: it
touches only the filesystems being destroyed, so a client it satisfies keeps
its state everywhere else. An `nfs_delegation_holder` blocker is covered by
`unshare_nfs` (the unlock may release it) or by naming the client in
`expire_nfs_clients`; only a named client is ever expired, and only if it still
holds state after the unlock.

**Operator limits.** What the destroy cannot see or does not do:

- **Busy with no visible holder.** A dataset can stay busy with no process,
  mount, hold, clone, nfsd client state or export-cache entry naming it — a
  kernel reference held by nfsd is suspected (unverified). The preflight and
  the re-check pass, and the run fails at `zfs destroy -r` after the unmount,
  with snapshots possibly already gone. Restart `nfs-server` or reboot the
  node, then run the destroy again: a retry is safe, because a fresh preflight
  proceeds from what is left.
- **Sudo grant.** The nfsd read and the holder scan run `sudo grep`, `sudo
  stat` and `sudo tee`; the node's sudo for the SSH user must grant `grep`,
  `stat` and `tee` besides `zfs`. The host mount table is read with an
  unprivileged `cat`, which needs no grant. Without the grant the preflight
  fails closed (`sudo: a password is required`) rather than reporting no
  holders.
- **NFS client mounts.** A client that mounted the share (a workstation such
  as bravo) must unmount it on the client first. A plain client mount with no
  open state leaves nothing in nfsd's client table, so the server-side scan
  cannot see it.
- **Duplicate exports.** Do not list one client in `sharenfs` by both its IP
  address and its hostname: the duplicate-export warnings this produces make
  unsharing unreliable.
- **Replicas.** Deleting a syncoid source does not prune its replica. Destroy
  the replica separately, on the node and pool that hold it, with the same
  tool; that pool's dataset needs an `fs_rules` `allow_datasets` entry.
- **systemd mount units.** After destroying a dataset that had a
  `zfs-mount-generator` mount unit, run `systemctl daemon-reload` on the node;
  the destroy does not.
- **Compose bind mounts.** A dataset reported orphaned may still be
  bind-mounted by another compose project by absolute path. The destroy does
  not read compose files; a project that is down holds no mount and is
  invisible to the holder scan. Check before destroying.

Each completed step is recorded and carried by every error after the first
mutation, so a partial run is reportable. A dataset name is a lookup key:
`resolve_pool_on_node` confirms the pool exists on the node (an explicitly
named node must be an enabled ZFS node whose own `zpool list` shows the pool,
whether or not it is that node's `docker_root` pool), and `DatasetId` releases
the raw name to a command only against a fresh guard evaluation for the
operation about to run.

---

## 10. Privilege requirements

Full record in `docs/filesystem-privileges.md`.

**Sudoers scopes which verbs are reachable; it cannot constrain their flags.** A
bare command rule permits only that exact invocation with no arguments. Adding a
wildcard to allow an operand also matches across argument boundaries, so
`zfs snapshot *@pre-*` equally permits `zfs snapshot -r`. Flag-level guarantees
live in this codebase, not in sudoers.

**Read-only enumeration requires no elevation.** `zpool list`, `zfs list`,
`zfs get`, `zfs holds`, `du`, `find` and `stat` run unprivileged. Elevation is
required only for snapshot, hold release, destroy (snapshot and dataset), unmount,
unshare, and the holder scan's root-only reads: NFSv4 client state under
`/proc/fs/nfsd/clients` (root-only; read with `sudo grep`, expired with
`sudo tee` to a client's `ctl`), the release of nfsd state on a filesystem
(`sudo tee` to `/proc/fs/nfsd/unlock_filesystem`) and `sudo stat -L` of each process's
`ns/mnt`, `cwd`, `root` and `exe` links. Each is a declared pattern; the
mountinfo reads are unprivileged (`filesystem-privileges.md` §3).

**Every elevated command is a declared pattern.** `hlctrl_core::privileges`
holds one `ElevatedPattern` per `sudo` grant (program plus fixed subcommand
words, scoped to the filesystem backend that needs it), and
`ElevatedPattern::cmd` is the only way to build a `sudo` command. Flags are
constrained in code, since sudoers cannot: a pattern declares the flag words it
admits (`FlagWords`: none without a `Flags` hole, only the listed ones for
`flags [...]`, any otherwise). `check_registered` attributes each `sudo`
invocation to the longest registered prefix it starts with, refuses a flag word
that pattern does not declare, and refuses an invocation whose arguments hold a
shell expansion it does not model (an unquoted `$`, `{`, backtick, glob
character or line continuation). `MockSshRunner` runs that check on every
command it records, so a test whose call site adds an undeclared flag fails.
`ZFS_DESTROY` (the snapshot form) is private to `fs/zfs.rs`, so no other module
can push a `-r` onto it and render `ZFS_DESTROY_RECURSIVE`'s command. Static text
is checked at compile time: every unquoted `RemoteCmd` fragment is a `Frag`
made by `frag!`, which fails the build on a `sudo` word. Runtime values are
checked at construction: `RemoteCmd::new` and `arg` return `SshError::Quote`
for a value that would run `sudo` in command position, and accept the same
name as an ordinary argument. Rust cannot see inside shell text, so a runtime
string handed to a program that executes it (an `sh -c` argument, an rsync
`--rsync-path`) is outside these checks; §3's construction rules close those
positions, and the registry's tests (undeclared `sudo` in any mock-recorded
command, a source scan) are the backstop. From the registry,
`hlctrl privileges` renders the grant (sudoers, or NixOS
`security.sudo.extraRules`), and `hlctrl privileges --check` /
`homelab_privileges` ask each node's sudo whether it is in place.

The requirements record is the durable artifact; applying the rendered grant
to a node is Ansible's or a NixOS module's job.

---

## 11. Open decisions

- **Node-global filesystem locking.** The deploy lock is per-project. Snapshot
  operations are node-global, mitigated today by per-node concurrency of 1 —
  which covers a single scheduler and does not serialize `hlctrl-mcp` against
  `hlctrl-deploy`.
- **CI gating for destructive code.** `ci-pass` compile-checks integration tests
  without executing them; the VM suite runs only when a release is published
  (`release.yaml`), and auto-merge lands the owner's PRs on green. Destructive filesystem code would reach `master` having
  never run against real ZFS.

---

## 12. Implementation status

Normative above; current state here.

| Item | Status |
|---|---|
| `RemoteCmd` builder | Done. §3's mandatory-builder signature is enforced: all three `SshRunner` methods take a `&RemoteCmd`, so a `format!`-built string does not compile, and every call site in the workspace is converted. `operand()` rejects a leading `-`. The one unquoted path is `operator_script()`, used once, for the operator-authored `healthcheck.command`. Emitting `--` before operands on the *existing* command shapes is still outstanding: it changes emitted command strings, which the byte-for-byte golden tests deliberately pin. |
| Path guard | Done. `hlctrl_core::fs::guard` implements §8 in full: default-deny for mutations, inheriting allow entries, block entries that override by specificity, the two hardcoded blocks, component-wise matching, and per-operation denial semantics. Pure — no I/O, no async. Entries come from `nodes.yaml`'s `fs_rules:` block and, for a deploy run, from the storage its `deploy.json` declares. The `homelab_file_*` tools evaluate every path through it, after resolving the path on the node so a symlink is judged by its target, and with a containment check against `docker_root` on top — the guard's own fallthrough allows unmatched *reads*, so confinement of reads cannot be left to it alone. |
| Path-guard enforcement | Done in both backends. `ZfsManager` and `BtrfsManager` evaluate every mutating path before the first command is emitted, including the config-supplied dataset name and mountpoint that reach `zfs create` and `chown`; enumeration reads go through `PathGuard::enumeration`, which hides denied entries and reports the count. |
| `SnapshotId` | Done. Opaque newtype, backend-tagged, no `Deref`/`AsRef`/`Deserialize`. `parse` is the only constructor and takes a `&PathGuard`; `token_for` is the only route to the raw string and takes the guard plus the operation about to run. |
| Pre-operation snapshots | Partial. `hlctrl-deploy`'s deployment path takes a snapshot before mutating a project's storage (`deployment.rs`, "Create filesystem snapshots" step), skips it when the backend has no snapshot capability (`supports_snapshots()` false — the directory backend, or a `zfs: false` node), and propagates a snapshot failure as a hard error via `?`, matching §5's fail-closed contract. The general case has tooling but no callers: `fs::preop` provides `PreOpSnapshotter::capture`, which takes a `pre-<slug>-<timestamp>` snapshot through the existing backend surface, distinguishes "skipped, no snapshot capability" from "attempted and failed" in its return type (`PreOpSnapshot::Skipped` vs an `Err`), and reports a missing `dredge:ttl` through `FsObserver` without failing. `hlctrl-compose` is still not wired to it. The `homelab_file_*` write tools **are**: `files::snapshot::capture_pre_write` takes the `pre-` snapshot before every file write, and it needs no `deploy.json`, because the backends resolve the owning volume from the path itself — `ZfsExtras::resolve_volume_for_path` (longest mountpoint prefix, matched component-wise) and `BtrfsExtras::subvolume_show`. Two managers are built per call: an enumeration-only one to resolve the volume, then one configured with exactly that volume, both carrying the node's own `PathGuard`. A node with no snapshot-capable backend, or a ZFS path no dataset mountpoint owns, reports `"snapshot": null` — there is genuinely nothing to snapshot. An **attempted and failed** snapshot is an error and the write does not proceed, per §5. `RecoveryProof` does not exist as a type, and `fs-dredge` itself lives in a separate repo. |
| Filesystem trait family | Done. `FsBase` / `FsSnapshots` / `ZfsExtras` / `BtrfsExtras`, object-safe, with `FsObserver` as the narration seam so library code never prints to stdout. |
| Enumeration backends | Done for both. `zfs_extras` and `btrfs_extras` implement pools, datasets, subvolumes, snapshots, properties and path→volume resolution over the native commands in §9.1. The gaps in §9.2 — btrfs qgroup accounting, btrfs mount enumeration, ZFS-only depth and pool arguments — are the stated boundaries, not missing work. |
| Privilege registry | Done. Every `sudo` command is an `ElevatedPattern` declared with `hlctrl_core::elevated!` in `hlctrl-core` and collected at link time; a `sudo` word in any static `RemoteCmd` fragment (`frag!`, a pattern's fixed words) is a compile error, `RemoteCmd::new`/`arg` return `SshError::Quote` for a runtime value that would run `sudo` in command position, `MockSshRunner` panics on an undeclared `sudo` invocation or flag word, `check_registered` attributing each invocation to the longest registered prefix and refusing a flag the pattern did not declare (`FlagWords`) or a shell expansion it cannot model, `ZFS_DESTROY` being private to `fs/zfs.rs`, and a source scan of production code (every `#[cfg(test)]` item excluded) rejects, outside `crates/hlctrl-core/src/privileges*`, a string literal that would put `sudo` into a command — in command position, in an rsync `--rsync-path`, or as a command constructor's argument. The pattern id list is pinned by a test. `hlctrl privileges` renders the grant for `debian` or `nixos` (binary paths asserted per platform, not read from a node; `*@*` for snapshot operands, `*` otherwise); `hlctrl privileges --check` and `homelab_privileges` probe each node in one remote command with `sudo -n -l` and shaped placeholders, limited to the patterns in scope for its filesystem backend. The generated table in `filesystem-privileges.md` §2.6 is checked against the registry by a test. |
| Self-target refusal | Done. `run_compose` returns `HlError::SelfTarget` (`self_target`) when any discovered match is the configured self project on the self node, after discovery and before the lock or any mutating SSH. Covers all five MCP compose verbs. Inert until `HLCTRL_MCP_SELF_PROJECT` and `HLCTRL_MCP_SELF_NODE` are set; the guard does not cover the `hlctrl` CLI. |
| Operation catalogue | Not implemented. Tools are hand-written; `homelab_compose` already resolves `service` through discovery and takes `operation` as an enum. The file tools' `owner`, `group` and `mode` become validated newtypes (`files::attrs::{Owner, Group, Mode}`) at the handler boundary — account names from `[A-Za-z0-9._-]` with no leading `-`, modes of plain octal permission bits at most `0777` — and `files::write::set_attrs` takes only those types, so no request string reaches `chown` or `chmod`. Every content write goes through `files::apply::commit`, which re-checks the target's real path, existence and content under the deploy lock and keeps its owner, group and mode unless explicitly changed. |
| `OpClass` / `DataFlow` | Not implemented. |
| Approval | Client-enforced only. `_meta["anthropic/requiresUserInteraction"]` is set on `homelab_compose_down`, `homelab_secret_set`, `homelab_file_externalize_secret`, `homelab_file_set_secret` and `homelab_dataset_destroy`. The server holds no approval credential of any kind and verifies nothing about approval; `require_reason` is implemented and server-enforced (`policy.rs`), independently of it. The `PlanHash` binding and atomic consumption in §6 are **not implemented**; the read-only preflight and the execution-time re-verification are (see the next row). |
| Dataset destroy | Done for ZFS. `homelab_dataset_destroy_preflight` (read-only) and `homelab_dataset_destroy` (`requiresUserInteraction`; policy keys `dataset.destroy` and `nfs.expire`), and `hlctrl dataset-destroy`, over `ZfsManager::{dataset_destroy_preflight, destroy_dataset}`. The preflight reports hierarchy, snapshots, holds, clones, the `zfs destroy -r -nv` dry run, host mounts, NFSv4 client state and mount-namespace/container holders, and derives eleven `blockers` kinds from them (`guard_denied`, `pool_root`, `hold`, `clone`, `legacy_mount`, `host_mount`, `container_holder`, `namespace_holder`, `nfs_delegation_holder`, `mount_covered`, `dry_run_failed`); the destroy re-runs it, requires every blocker to be covered by a named remediation (`release_holds`, `expire_nfs_clients`; `unshare_nfs`, or naming any client, unshares every NFS-shared filesystem; either NFS remediation then writes one uncovered mount point of each filesystem carrying NFS state to nfsd's `unlock_filesystem` where the node has it, always re-scans, and expires only a named client still holding state after that; `unshare_nfs` alone covers NFS holders provisionally and a client it does not clear fails the run with `NfsStillHeld` before any expiry or unmount), unmounts every mounted filesystem of the hierarchy by name (deepest mount point first) as its own step, aborts before `zfs destroy -r` if an unmount fails or anything is still mounted, releases holds last, then verifies the dataset is gone. `-R` is never emitted; no pre-operation snapshot is taken. Four new elevated patterns (`ZFS_DESTROY_RECURSIVE`, `ZFS_UNMOUNT`, `ZFS_RELEASE`, `ZFS_UNSHARE`); NFS state reuses `GREP` and `TEE`, the holder scan `STAT`. Not covered: open file descriptors and memory maps are not inspected, and a mount namespace with no process in it (kept alive by an nsfs bind mount) is not scanned, so a dataset mount it holds makes `zfs destroy -r` fail busy after snapshots are gone (§9.4). **Verified on charlie** (Ubuntu 24.04, kernel 7.0.0-34-generic, NFSv4.2 client; `filesystem-privileges.md` §5): the nfsd `states` row shapes (delegation and open rows, rows without a superblock), `/proc/fs/nfsd/clients` root-only, `unlock_filesystem` present and probed unprivileged, an unlock releasing a delegation only after `zfs unshare`, container bind-mount detection, hold release, and a non-`docker_root` pool. **Unverified against a live node** (the one list, in `filesystem-privileges.md` §5, repeated in `TOOLS.md`): `layout`/`lock` row shapes; that NFS state keeps a superblock busy for `zfs unmount`; the hex superblock versus decimal mountinfo device match (attribution worked on charlie, no side-by-side capture kept); the independent-versus-propagated mount classification via `master:` beyond the container case; `grep`'s exit-code reading of "nfsd not running" versus "no clients"; that an expiry drops all of a client's state; what `unlock_filesystem` releases on other kernels and on a dataset that is not exported; expiry timing; that a holder the scan misses makes `zfs unmount` fail; `mount_covered` false-positive/negative behaviour on a real host mount table; whether `tee` to `ctl` fails for a client whose lease has lapsed; and that OpenZFS's "not currently mounted" stderr wording is the single line the tolerance matches. No VM integration test exercises it. |
| Hold-based pinning | Partial. `zfs holds` is read back (`ZfsExtras::list_holds`, and the dataset-destroy preflight) and `zfs release` is issued by the dataset destroy for a hold the caller named. Nothing places a hold (`zfs hold` is not implemented), and there is no `dredge:ttl` reaper in this repo. The only other destroy is snapshot retention and the btrfs rollback swap. |
| Secrets separation | Done for the file surface. The guard blocks `/run/secrets/**` for every operation; `check_path` refuses every operation — read, write, or enumerate — on a service's `secrets/` directory or on well-known secret material (`acme.json`, `*.key`, `*.pem`, `id_*`, `.htpasswd`), per `files::secrets::read_denied`. The secret tools reach that area through the separate `check_path_in_secret_area` / `resolve_file_in_secret_area` entry points (`files/target.rs`), which keep the guard and containment checks but not the secret floor; `homelab_secret_list` returns names, sizes and times but never content and never a hash. `WriteByReference` (§4.2) is implemented: `homelab_secret_set` takes an `op://vault/item/field` pointer, the server resolves it itself by running the `op` CLI as a subprocess with its own 1Password service-account token, and the plaintext lives only in a `Zeroizing` buffer between the `op` child process and the node's stdin — never in a response, a log, an error, or the changelog. A drift lint (`files::secrets::lint_content`) reports `.env`/config keys whose values look like secrets, by key name only. |
