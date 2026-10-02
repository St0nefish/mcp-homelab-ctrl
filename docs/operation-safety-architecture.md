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

Four tools are a deliberate exception: `homelab_compose_down`,
`homelab_secret_set`, `homelab_file_externalize_secret` and
`homelab_file_set_secret` declare `requiresUserInteraction`, and for them the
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
`homelab_file_externalize_secret` and `homelab_file_set_secret`. In
Claude Code v2.1.199+ this prompts on every call, in every permission mode
including `bypassPermissions`, with no "don't ask again" and no allow rule that
suppresses it. A different MCP client, a direct HTTP call carrying the bearer
token, or an older Claude Code is not prompted at all and drives a flagged tool
with no gate; the server cannot detect or enforce the client's behaviour.
`require_reason` is unaffected and stays server-enforced independently of this.

**The two-step preflight / `PlanHash` design below is not implemented.** It
remains the design this system moves toward if client-enforced approval stops
being sufficient (see the reopen condition), not a description of what runs
today.

**Step 1 — preflight.** Read-only, ungated. Resolves the target and returns facts
the server discovered: size, snapshot count, holds, clones, `sharenfs`,
mountpoint, container holders, and a `zfs destroy -n` dry-run. Computes a
**`PlanHash`** over the resolved plan.

**Step 2 — execute.** Requires an approval credential **and** a matching
`PlanHash`.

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
zfs   holds -H <snapshot>
```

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
required only for snapshot/hold/release, destroy, and the mount-namespace holder
scan — which reads `/proc/<pid>/mountinfo` and `/proc/<pid>/ns/mnt` across all
processes and does not reduce to a command allow-list.

**Every elevated command is a declared pattern.** `hlctrl_core::privileges`
holds one `ElevatedPattern` per `sudo` grant (program plus fixed subcommand
words, scoped to the filesystem backend that needs it), and
`ElevatedPattern::cmd` is the only way to build a `sudo` command. Static text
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
| Privilege registry | Done. Every `sudo` command is an `ElevatedPattern` declared with `hlctrl_core::elevated!` in `hlctrl-core` and collected at link time; a `sudo` word in any static `RemoteCmd` fragment (`frag!`, a pattern's fixed words) is a compile error, `RemoteCmd::new`/`arg` return `SshError::Quote` for a runtime value that would run `sudo` in command position, `MockSshRunner` panics on an undeclared `sudo` invocation, and a source scan of production code (every `#[cfg(test)]` item excluded) rejects, outside `crates/hlctrl-core/src/privileges*`, a string literal that would put `sudo` into a command — in command position, in an rsync `--rsync-path`, or as a command constructor's argument. The pattern id list is pinned by a test. `hlctrl privileges` renders the grant for `debian` or `nixos` (binary paths asserted per platform, not read from a node; `*@*` for snapshot operands, `*` otherwise); `hlctrl privileges --check` and `homelab_privileges` probe each node in one remote command with `sudo -n -l` and shaped placeholders, limited to the patterns in scope for its filesystem backend. The generated table in `filesystem-privileges.md` §2.6 is checked against the registry by a test. |
| Self-target refusal | Done. `run_compose` returns `HlError::SelfTarget` (`self_target`) when any discovered match is the configured self project on the self node, after discovery and before the lock or any mutating SSH. Covers all five MCP compose verbs. Inert until `HLCTRL_MCP_SELF_PROJECT` and `HLCTRL_MCP_SELF_NODE` are set; the guard does not cover the `hlctrl` CLI. |
| Operation catalogue | Not implemented. Tools are hand-written; `homelab_compose` already resolves `service` through discovery and takes `operation` as an enum. The file tools' `owner`, `group` and `mode` become validated newtypes (`files::attrs::{Owner, Group, Mode}`) at the handler boundary — account names from `[A-Za-z0-9._-]` with no leading `-`, modes of plain octal permission bits at most `0777` — and `files::write::set_attrs` takes only those types, so no request string reaches `chown` or `chmod`. Every content write goes through `files::apply::commit`, which re-checks the target's real path, existence and content under the deploy lock and keeps its owner, group and mode unless explicitly changed. |
| `OpClass` / `DataFlow` | Not implemented. |
| Approval | Client-enforced only. `_meta["anthropic/requiresUserInteraction"]` is set on `homelab_compose_down`, `homelab_secret_set`, `homelab_file_externalize_secret` and `homelab_file_set_secret`. The server holds no approval credential of any kind and verifies nothing about approval; `require_reason` is implemented and server-enforced (`policy.rs`), independently of it. The two-step preflight, `PlanHash` binding, and atomic consumption in §6 are **not implemented**. |
| Hold-based pinning and generic destroy | Not implemented. `zfs holds` is read back (`ZfsExtras::list_holds`) but nothing places or releases a hold; there is no generic dataset-destroy operation and no `dredge:ttl` reaper. Destroy today is scoped to snapshot retention and the btrfs rollback swap. |
| Secrets separation | Done for the file surface. The guard blocks `/run/secrets/**` for every operation; `check_path` refuses every operation — read, write, or enumerate — on a service's `secrets/` directory or on well-known secret material (`acme.json`, `*.key`, `*.pem`, `id_*`, `.htpasswd`), per `files::secrets::read_denied`. The secret tools reach that area through the separate `check_path_in_secret_area` / `resolve_file_in_secret_area` entry points (`files/target.rs`), which keep the guard and containment checks but not the secret floor; `homelab_secret_list` returns names, sizes and times but never content and never a hash. `WriteByReference` (§4.2) is implemented: `homelab_secret_set` takes an `op://vault/item/field` pointer, the server resolves it itself by running the `op` CLI as a subprocess with its own 1Password service-account token, and the plaintext lives only in a `Zeroizing` buffer between the `op` child process and the node's stdin — never in a response, a log, an error, or the changelog. A drift lint (`files::secrets::lint_content`) reports `.env`/config keys whose values look like secrets, by key name only. |
