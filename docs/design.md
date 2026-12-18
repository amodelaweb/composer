# Composer design: from personal gateway to enterprise gateway

Composer replaces a conventional MCP gateway. Agents discover typed tools, run short
programs against them in a sandbox, and get back small results. This document sets the
direction for making it safe for many users and organizations, and for connecting any
service, without giving up the single-container personal install.

## Goals

- **Any service, one contract.** MCP, OpenAPI, CLI, gRPC and saved scripts all become
  tools with a typed input, a typed (or explicitly unknown) output and a risk class.
- **One invocation path.** Direct MCP calls, sandbox code, scripts and triggers reach an
  upstream through the same gate: authorize, validate, approve, budget, call, record.
- **Tenants that cannot see each other.** Organizations, workspaces and agent identities;
  a personal install is one organization with one workspace and never shows either.
- **Execution off the model's context.** Intermediate data stays in Composer: working
  state, artifacts and script-to-script composition return references, not payloads.
- **Fail closed.** No sandbox, no run. Unknown principal, no tools. Invalid input, no call.

## Non-goals

- Agents, planners or mandatory LLM orchestration (`judge` stays an optional verb).
- Long-term or semantic memory: that belongs to the agent.
- A general automation suite. Triggers exist to wake agents, not to replace workflows.
- Kubernetes, Kafka or Redis in the default install.

## Where the code stands

Each row was checked against the source.

| Area | Today | Status |
|---|---|---|
| Sandbox | Child process under `sandbox-exec` or bubblewrap, empty environment, no network, no writes | Refuses to start without an OS sandbox (`COMPOSER_UNSAFE_NO_SANDBOX=1` for development) |
| Host calls | Script calls were synchronous, so `Promise.all` ran one call at a time | Calls return real promises, up to 16 in flight per run (`COMPOSER_RUN_PARALLEL`) |
| Upstream calls | Each upstream held its connection lock for the whole call | Lock held only to connect; calls overlap unless a different human would answer an upstream question |
| Auto-write cap | Checked before the call and recorded after it, so overlapping writes could all pass | Reserved before the call, released if the write does not happen |
| Protocols | Closed `Backend` enum (`registry/mod.rs`): MCP, OpenAPI, CLI | `Driver` and `Session` traits (`registry/driver.rs`); MCP, OpenAPI and CLI are drivers, and detection asks each in turn |
| Plugin network | Plugin processes and HTTP clients reached any host, and read the data directory | One egress proxy: per-plugin `network:` lists, learn mode records hosts and suggests the list, private addresses refused unless the server's `lan:` names them; processes jailed (gVisor, bubblewrap or Seatbelt) with the store, other homes and `/secrets` hidden |
| Sandbox filesystem | bubblewrap bound `/` read-only and Seatbelt allowed every read | The child sees only system programs and libraries, `/dev` and itself; the data directory and home are unreadable |
| Principals | Scopes `search`, `execute`, `approve`; one registry, one store | Workspaces and roles resolved per request; connections granted per workspace |
| Memory and approvals | Split by namespace, not by owner | Memory, proposals, events, scripts, triggers and run log kept per workspace |
| Cross-server data | A snippet could pass any server's results to any other server's tools | A run remembers which upstream tools it read; a write to another server needs a flow (`server[.tool] -> server[.tool]`) an admin allowed in that workspace (admin page, Flows); memory items carry their run's sources to the run that reads them, and approving a proposal checks its flows again |
| Outputs | Inputs are checked against the tool schema; outputs are not | Phase 3 |

## Architecture

```mermaid
flowchart TD
  A[Agents: MCP, REST] --> B[Identity: principal, workspace, scopes]
  B --> C[Catalog: contracts the principal may see]
  B --> D[Invocation engine]
  S[Sandbox runs, scripts, triggers] --> D
  D --> E[Policy: authorize, validate, approve, budget]
  E --> F[Driver: MCP / OpenAPI / CLI / gRPC]
  F --> G[Connection: endpoint and secret references]
  D --> H[Working state and artifacts]
  D --> I[Run log, metrics, audit]
```

One binary stays the default. Control plane (configuration, identity, contracts, policy)
and data plane (invocation, sandbox, state) are separated by Rust interfaces inside it,
not by services.

### Tenancy

| Entity | Owns |
|---|---|
| Organization | The deployment: administrators, policies, OIDC providers, connections |
| Workspace | Scripts, triggers, events, working state, approvals, run history |
| Principal | A user (OIDC subject), a token, or a trigger's service account |
| Membership | Principal or group + workspace + role |

One deployment is one organization. Serving several organizations from one deployment
waits for a customer that needs it; everything below is keyed so that adding an org level
later is a prefix, not a migration.

**Roles.** `viewer` (search), `runner` (search, execute), `approver` (runner + approve).
Org administration (the admin page) stays with the login's admin group.

**Choosing a workspace.** There is one endpoint, `/mcp`, and the caller's identity picks the
workspace: `default` for whoever holds a role there (static tokens, admins), else the home made
for them, else the first workspace they hold a role in. What they may do is resolved per
request from their identity and groups. Webhooks have no caller, so their URL is a random id for the
trigger (`/hooks/whk_<random>`, an id that names nothing, kept per trigger) and its secret authenticates it.

**Resolution at the edge.** `authenticate` turns a request into
`Principal { name, groups, workspace, scopes }`. Nothing below the edge reads a workspace
from anywhere else. Tokens the Composer issues carry the caller's groups, so a membership
change applies to the next request, not the next sign-in.

**Compatibility.** Without a `workspaces` section there is one workspace, `default`, and
today's token scopes and OIDC grants apply to it, unchanged. Data that exists today belongs
to `default` and keeps its storage keys.

```yaml
# auth.yaml
workspaces:
  default:
    members:
      - { group: infra-admin, role: approver }
  research:
    members:
      - { user: "authentik:ana", role: runner }
      - { token: ci, role: viewer }
```

**Connections are shared by grant.** A connection belongs to the organization and lists the
workspaces that may use it (`workspaces: [default, research]` in its manifest; absent means
`default` only). A workspace sees and calls only the connections granted to it. Adding a
server in the admin page always asks for both: shared or personal credentials, and the
workspaces granted it; the server's Access panel changes them later.

**A secret stays with what it was given for.** A value has a level. A server's own
(`<server>/<NAME>`, the default): only that server reads it, one per person on a personal
server. A workspace's, kept apart from every server's and person's, set by an approver of that
workspace. A global one (the plain `NAME`), set by approvers of `default` and org admins only.
A shared server reads its own first. A trusted one then reads the global value, else the
Composer's environment (deployments hand git-kept servers values there), and never a
workspace's, with which an approver could steer it. An untrusted one reads its workspace's
when it is granted that one workspace alone, and never the host's values. A server is trusted
when a full manager adds it, or trusts it deliberately on its page after seeing what it runs,
or it is kept in git. Anyone else changing its access, connection or network, or setting one
of its values, takes the trust away; a full manager's ordinary change leaves it as it was.
Replaced by someone else than a full manager, a server loses the shared values set for what
it ran before. A personal server reads that person's own value only. The process still gets
the plain variable `NAME`, and `{{NAME}}` in its files or login input reads the same value, so
two servers may read the same variable and never see each other's. Values kept under a plain
name from before are moved at start to every server that reads them (server level; a personal
server's OAuth client to its shared values), and the plain one is dropped, except names the
host itself reads (a webhook's key, a judge or login client key, `COMPOSER_*`), which stay
global too; a value that cannot move is logged and left as it was. Switching a server between
shared and personal deletes the values of the old kind rather than handing them over;
removing a server deletes its own values. The Composer's own `COMPOSER_SECRET_KEY`,
`COMPOSER_DEV_TOKEN` and `COMPOSER_APPROVER_TOKEN` never reach an upstream that names them.

**Credentials are shared or personal.** `credentials: shared` (the default) keeps one set
with the connection, used by every member's calls. `credentials: personal` gives each
person their own (GitHub, mail, anything tied to one account):

- Each person's keys and OAuth grants are stored under their name in a separate part of
  the secret store, encrypted with that key as associated data, so a value moved to another
  person does not decrypt. A personal lookup never falls back to a shared secret or the
  environment.
- A call runs on a connection made with the caller's own credentials; connections, homes
  (and the session files in them) are kept per person. A caller with no sign-in gets
  "sign in first", never someone else's connection. Triggers belong to nobody, so a
  personal server refuses them.
- An approved write runs as the person whose run proposed it, whoever approves it.
- Result shapes are not learned from personal servers: their keys can be one person's data.
- Tool definitions are the same for everyone: the first person signed in lists them.
- Members who are not approvers can sign in to the admin page, where they see only
  **My sign-ins**: the personal servers of their workspaces, with their own status, keys
  and sign-in buttons. Every shared server and secret stays approver-only.
- An approver of some workspaces (not of `default`) manages, in the admin page, the servers
  granted to those workspaces only: adds them (to those workspaces), reviews, tags, changes
  their network and access (within those workspaces) and removes them; sets those
  servers' own values; and keeps those workspaces' tags, flows and scripts.
  They also run those workspaces' pipelines, read their events, decide their task leases and
  set workspace-level values there. A server granted to any other workspace is not there
  for them. Everything global (network report, clients, global values, workspaces, people)
  stays with approvers of `default` and org admins.
- A person from the login provider who holds no role in any workspace gets one of their
  own at their first sign-in, where they approve, once: removed later, they get none again.
  It is named after them, with a suffix if the name is taken, and a name is taken while
  anything refers to it (a server granted it, its values, scripts, triggers, tags or flows) or
  it ever was a workspace. Static tokens never get one; someone an admin already added
  somewhere neither.
- **Catalog.** A full manager offers a personal server to everyone (`offered: true`; a
  shared one is refused, as it would hand out its keys). An approver of a workspace sees
  the offered servers (tools and risk classes, not its values or other workspaces) and
  enables one there, which adds that workspace to its grants, or disables it. Enabling gives
  no say over the server: its members sign in with their own keys under **My sign-ins**.

**Organization admins.** `admins:` in `auth.yaml` names who runs the organization. They
create workspaces and add, change or remove members from the admin page (a person can be
added before their first sign-in, as `<provider>:<username>`, `<provider>:<subject>` or
`<provider>:<email>` once the provider marks the email verified); those memberships
are kept in the store and apply on top of `auth.yaml`, whose own workspaces and members
change only in the file. A workspace made in the page can be deleted there; its stored
data stays. Any workspace can get a display name there; its name, which URLs, scripts,
memory, approvals and events key on, never changes. The People page lists everyone who signed in (noted at most once an hour), the
roles they hold in each workspace, and which personal servers they signed in to, with
their Gravatar from the provider's `email` claim (only its hash is kept). Being an
org admin opens the whole admin page; it grants no scopes in any workspace.

**Metrics.** Each run-log record carries its workspace and its caller's principal name
(`client`; none for a run nobody started). Members see their own runs, in the admin page
(Usage, Runs) and in `search`'s `stats(scope: "mine")`. Approvers of a workspace, and org
admins, see the whole workspace with each caller's share. An approver may share a workspace's
totals (`PUT /admin/api/metrics`, kept in the store's `_metrics`): its members then see them,
but not who ran what or others' runs. Nobody sees another workspace's metrics.

**Approvals.** Any `approver` of the workspace a write was proposed in may decide it,
including writes proposed by that workspace's triggers.

**What each workspace keeps apart.**

| Data | Keyed by |
|---|---|
| Scripts and triggers | `scripts/<workspace>/`, `triggers/<workspace>/` (top-level files belong to `default`) |
| Memory (`memory.*`) | Workspace prefix on the namespace; `default` keeps bare namespaces |
| Proposals | A `workspace` field; listing and deciding filter on it |
| Events | Event types and streams per workspace |
| Run log | `workspace` and `client` fields on every record; stats per workspace and caller |

### Connections and drivers

A **driver** speaks a protocol; a **connection** is one configured endpoint of a driver
in a workspace (URL, transport, secret references, enabled tools, pins, risk).

```rust
#[async_trait]
pub trait Driver: Send + Sync {
    fn id(&self) -> &'static str;                   // "mcp", "openapi", "cli", "grpc"
    async fn probe(&self, source: &Source) -> Option<Probe>; // detection, bounded
    async fn connect(&self, conn: &ConnectionSpec, auth: &AuthBroker) -> Result<Box<dyn Session>>;
}

#[async_trait]
pub trait Session: Send + Sync {
    async fn contracts(&self) -> Result<Vec<Contract>>;
    async fn invoke(&self, op: &OperationRef, input: Value, cx: &CallContext) -> Result<Value, CallError>;
}
```

- `Contract` holds the native schema, its JSON Schema projection, the output schema or
  `Unknown`, and a content digest. Pins move from tool hashes to contract digests.
- Drivers are compiled in. Third-party protocols arrive as MCP servers, which already are
  out-of-process plugins in any language. A separate plugin wire protocol is deferred
  until a protocol cannot reasonably be wrapped as an MCP server.
- Secrets stay in an `AuthBroker` the host owns; drivers ask it to authorize a request
  and never read the store.

### gRPC

Server reflection first, then `.proto` files and descriptor sets. Unary calls only at
first; server streaming as bounded batches later.

- Building blocks: `tonic` (transport), `prost-reflect` (dynamic messages, ProtoJSON),
  `protox` (compile `.proto` without `protoc`).
- ProtoJSON on the wire to scripts: 64-bit integers as strings, bytes as base64, enums
  by name. Projected TypeScript says so (`grossSalaryCents: string`).
- Reflection is discovery, not permission: methods are off until enabled and pinned.

### One invocation path

Every caller (direct MCP tool, sandbox call, script, trigger, approval) goes through:

1. Resolve the contract and connection visible to the context.
2. Authorize the role for the tool's risk class.
3. Validate input against the contract.
4. Decide: run, propose for approval, or deny; reserve budgets (calls, auto writes).
5. Invoke the driver with a deadline.
6. Validate output when the contract declares one; label it `unknown` otherwise.
7. Record the run, the decision and the bytes returned.

Errors carry where they happened: `{stage: "input" | "policy" | "upstream" | "output",
started: bool}`. `started` is true once the upstream may have acted, so an agent never
retries a write blindly.

### Contracts in scripts

- Saved scripts declare `params` or `input`, and `output`, as JSON Schemas; they render as
  TypeScript for callers, `lint` type-checks the code against them with `checkJs --strict`,
  and the sandbox's `scripts.<name>` wrapper validates the argument and the result on
  every call. `save_script` requires `output`.
- Saved scripts call each other with `scripts.<name>(args)` under one shared budget,
  bounded depth and the caller's rights. This already works in a basic form; the change is
  typing, budget sharing and depth limits.
- Explicit DAG definitions wait until composition shows a need that `Promise.all` over
  scripts does not cover.

### Working state and artifacts

| Scope | Lives in | Lifetime |
|---|---|---|
| Run | Sandbox memory | One run |
| Workspace state | The store (`memory.*`), keyed by workspace | Until deleted or its TTL ends |
| Artifact | Files under the data directory; S3-compatible later | TTL, owner-checked on every read |

A script can return `artifacts.put(rows, { schema, ttl })` and get an opaque reference;
the next script reads it by reference, and the agent only sees `{id, count, schema}`.

### Passthrough of upstream MCP features

To replace a gateway, Composer forwards more than tools from granted MCP connections:

- **Resources:** `resources/list` merges each connection's resources under a
  `<namespace>/` prefix; `resources/read` routes by that prefix. Sandbox code reads them
  with `resources.read(uri)`, through the same gate.
- **Prompts:** `prompts/list` and `prompts/get`, prefixed the same way.
- **Sampling:** an upstream's `sampling/createMessage` is relayed to the client of the run
  that made the call, as elicitation is today (one human, or model, per overlapping call).
  Without a client that can sample, it is declined.

### Network

A server has no direct network, only the egress proxy: a private network with NAT. The proxy
resolves each host itself, refuses any private address (loopback, LAN, link-local, CGNAT,
unique-local, IPv4-mapped; one private answer among several counts) and connects to the
address it checked, so DNS names, IP literals, redirects and rebinding all meet the same
check. Every server, trusted or not, stored or in git, reaches the private network only
through an entry of its own manifest's `lan:` list (`network:` hosts never grant it). Only a
full manager sets `lan:`; a workspace approver's change to a server's network, values,
access or replacement clears it, on connected servers at once (`egress::refresh`).

```yaml
upstream:
  network: [api.example.com]
lan: [nas.home, s3.lab:9000]
```

Compatibility shim: a manifest with no `lan:` key (stored or in git, from before the key
existed) gets the hosts of its `network:` list as `lan`, i.e. what it reached before, and the
Composer logs a warning per such server at startup. Every manifest the admin page saves
writes `lan` out, so only untouched ones depend on the shim; to retire it, give each such
server an explicit `lan:` (git manifests by editing the file).

### Storage

SQLite stays the default for metadata, state and approvals. A `Store` trait already sits
under memory; Postgres becomes a second implementation when more than one replica runs.

## Plan

Each phase ships as one or more pull requests that keep existing configs, tool names and
tokens working.

| Phase | Deliverable | Done when |
|---|---|---|
| 0 | Fail-closed sandbox, overlapping calls, reserved write caps | `Promise.all` over slow calls overlaps through the real child; no-sandbox hosts refuse to start |
| 1 | Workspaces and roles resolved at the edge; connection grants; workspace-keyed scripts, triggers, memory, approvals, events and run log | Two principals in two workspaces cannot list, read, approve or subscribe to each other's data, and a connection not granted to a workspace is invisible there |
| 1b | bubblewrap with minimal mounts | The child cannot read the data directory or `~/.config/composer` |
| 2 | `Driver`/`Session` traits; MCP, OpenAPI and CLI moved behind them; detection as driver probes | Existing plugins and pins load unchanged; no protocol `match` left in the registry |
| 3 | One invocation engine; output validation; staged error envelope | Invalid inputs never reach an upstream fixture; invalid outputs are reported with `started: true` |
| 4 | gRPC driver: reflection, unary calls, ProtoJSON, bearer and mTLS | A real gRPC fixture is called from MCP and from a script, int64 and oneof intact |
| 5 | Resources, prompts and sampling passthrough | A granted upstream's resource is readable from the client and from a script; its sampling request reaches the calling client |
| 5b | Membership and grants editable in the admin page, service accounts for triggers, per-person sign-ins, audit export | An org admin grants a group `runner` on a workspace from the admin page |
| 6 | Artifacts, typed script composition, shared budgets | A three-script pipeline passes a 10k-row artifact by reference and returns one summary |
| 7 | Postgres store, connector catalog from the MCP Registry, client setup | A second replica serves the same workspaces |

## Decisions

- Connections are shared across workspaces by explicit grant, not configured per workspace.
- Any approver of the proposing workspace may decide a write.
- Resources, prompts and sampling pass through (phase 5).
- One organization per deployment until a customer needs more.
- New protocols ship as compiled drivers or as MCP servers; no second plugin protocol yet.
