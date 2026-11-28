# Triage: Durable Approve-to-Execute Proposals

**Status:** Implemented. Point-in-time record, kept for the reasoning. The living
specs (`../DESIGN.md` §2.3, §5.4, §6.1, §6.2, §6.5, §9; `../TOOLS.md`
*Proposals* and *Configuration, Proposals*; `../setup.md` Stage 5.4;
`../../crates/hlctrl-core/docs/service-usage.md` *refusals*) are the contract and were
written with the code. One known gap is open (§3).

An unattended agent (a grant, so a tenant) proposes hl-ctrl calls together with
its reasoning. The owner (admin) approves or denies on a dashboard, optionally
with a reason; on approval the server runs the proposed calls as the grant, and
the outcome goes back to the agent, so after a denial it can propose something
else. The queue is generic: any producer can use it.

---

## 1. Decisions

| # | Decision | Reason |
|---|---|---|
| D1 | Proposals are a **new durable store** (rows in the state database, with their own state machine and log), not a use of `approval::PendingStore`. | `PendingStore` is memory-only, keyed to the caller that made the call (only that caller can approve it), has a short TTL and no list. A proposal must survive a restart, wait days, be listed, and be decided by someone other than the agent that made it. |
| D2 | The gate is **separate from the admin's ask** (§6.2): a grant's `approval: propose` on an op, not a reinterpretation of `required`. | A grant is never asked. Treating `required` as "propose" would turn every `always` tool on every existing grant into a proposal. "May propose" and "may execute" stay two grants of authority. `propose` is stricter than `required` where two settings meet. |
| D3 | **Capture and replay go through the server's own MCP service**, in process, as the grant, in a `ProposalMode` that only the dispatcher can set (a request extension, never read from arguments, `_meta` or headers). | The call then takes exactly the path a client's call takes: visibility, reason and changelog refusals, target resolution, authorization, audit. Nothing is re-implemented, so capture cannot judge a step more loosely than a real call. Capture stops at the first approval settle point, before anything acts on a node; replay reuses the digest-checked settle point, so a drift is `approval_stale` before the call acts. |
| D4 | **Approval is on the dashboard only.** No MCP tool approves or denies, for an operator or a grant, and there is no CLI. | An approver reachable by a tool is reachable by whatever drives the session. The decision is made in a browser session the identity provider authenticated, out of band from every MCP route. Proposals are MCP-only because the store is the server's, which `hlctrl` does not reach. |
| D5 | The dashboard is a **separate listener** with its own router, and trusts `Remote-User` only together with a **proxy secret** (`HL_PROPOSALS_PROXY_SECRET`, at least 32 bytes, no default). | The main router is for MCP clients and the webhook; mounting browser routes there would put them behind the wrong auth and a CSRF surface next to the tools. A second listener keeps each router's routes to itself. The secret is what makes a forged `Remote-User` useless to anything but the proxy; with no default there is no open mode to deploy by mistake. |
| D6 | Search is **ranked by the md-wiki, with SQLite FTS5 in the state database as the fallback**. Every change into a final state writes the FTS5 document and queues a wiki document in the same transaction; a background drain writes the queued documents to a new tool-owned area of the state repo, `proposals/<id>.md`, through the write guard (`ToolArea::Proposals`, `land_tool_commit`, `judge_diff`). A wiki hit is resolved by id against the database, never read from the document. With no wiki, or a failing one, FTS5 answers, marked `degraded`; when the wiki answers but the caller's own hits are fewer than asked for, FTS5 fills in behind them. | The owner overrode the first choice of FTS5 alone: proposals are searched by meaning, like the changelog (`homelab_changelog_search`), through the same wiki instance. The database stays authoritative, so a stale, missing or foreign document can drop or reorder a hit but never put text or a proposal the caller may not see into an answer. Queuing in the transaction of the change cannot miss a path to a final state, and writing the document outside it keeps a git outage from holding up a decision. The cost: proposal text lands in the state repo's history cleaned but not scrubbed (there is no controller-side scrubber; TOOLS.md §The proposal index). |
| D7 | The **callback URL is set in `server.yaml`** (`proposals.callbacks.<source>`, under `callback_allowlist`), never carried by a grant or a proposal. | A URL an agent can name is an SSRF primitive. The owner, who writes `server.yaml`, is the only one who can add a destination; it is checked when the policy is read and again before each send, on the policy then in force, and the client follows no redirect. |
| D8 | Only the **handler-gated tools of an allowlist** can be steps (`approval::PROPOSABLE`). | Capture works only where a tool resolves, authorizes and settles in its handler before its first node mutation, so its capture is judged on what it resolved to and never runs. A tool gated up front in `call_tool` would not run its handler, so its target would be neither resolved nor authorized. Each listed tool was checked to reach a settle point on every path before it mutates, and capture is tested against a recording helper. |
| D9 | Each tool has its **own op key** (`proposal.create`, `.list`, `.read`, `.sync`, `.resolve`, `.search`), all on the `global` target. `resolve` is not `create`. | A grant that may only report that a condition cleared should not thereby be able to propose. The reads are separate so a grant can read its history without proposing. |
| D10 | A direct call of a propose-only op is refused **`propose_only`** (tenant only), after the scope check. | A distinct code tells the agent to propose rather than to give up, and, being raised only for a target the grant's rules cover, tells it nothing about what lies outside its scope. An admin is never held to it. |
| D11 | Dedupe, the deny cool-off and the flap guard compare **the same op, ignoring each step's `reason` and `changelog`**. | An agent words its `reason` afresh on every run. Compared in full, a rewording would slip past the cool-off and make every alert flap a new proposal. The tools, digests and the other arguments, in order, still must match. |
| D12 | A decision carries the proposal's **revision**, checked in the same store operation as the state change. | A dedupe update can change the rationale and priority while the owner reads. The owner approves what the owner saw; the decision is refused otherwise. |
| D13 | Notices and callbacks are **best effort, not durable**; the dashboard and `homelab_proposal_get` are the record. | A slow or dead receiver must never delay a tool call, a decision or a run. A notice not yet sent when the server stops is lost and nothing re-sends it; the agent can read its proposals. |

---

## 2. Alternatives considered

- **Reuse `PendingStore` with a longer TTL.** Rejected (D1): still memory, still
  keyed to the asking caller, no list.
- **An `approve` MCP tool for the owner's session.** Rejected (D4): the approver
  would be reachable by whatever drives the session, and the point is a human
  out of band.
- **Dashboard routes on the main listener behind a path prefix.** Rejected
  (D5): one router would serve MCP and a browser surface with different auth and
  different CSRF needs.
- **FTS5 alone, no wiki index.** First chosen, then overridden by the owner (D6): no
  ranking by meaning, and a search unlike the changelog's. It stays as the fallback.
- **A callback URL on the grant.** Rejected (D7).
- **Make every tool proposable.** Rejected (D8).

---

## 3. Known gap

The digest of a step covers what the call resolved to and the reasons it
gathered. It does **not** cover the content of the project's compose files. A
file edited between the proposal and the approval is replayed as it is by then,
without the step going stale. The replay is the grant's own call, so the same
compose check, allowance and standards that bind any call of that grant bind it;
nothing is admitted that the grant could not do directly. What is missing is the
owner's view: the dashboard shows the steps and resolved targets, not the file.

Follow-up (not built): bring the content of the compose files a step reads into
what the digest covers, so an edit between the proposal and the approval makes
the step `stale`, and show that content on the dashboard.

---

## 4. Where it is specified

| Document | Sections |
|---|---|
| `../DESIGN.md` | §2.3 (proposals), §5.4, §6.1 (the dashboard listener, audit), §6.2 (the gate), §6.5 (threat model), §9 |
| `../TOOLS.md` | *Proposals* (the tools, deciding and running, notifying and calling back, the dashboard), *Configuration, Proposals*, the op table, *Audit log* |
| `../setup.md` | Stage 5.4 and *Limits and sharp edges* |
| `../../crates/hlctrl-core/docs/service-usage.md` | *principles* and *refusals* (the proposal codes) |
