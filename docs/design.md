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
| Host calls | Script calls were synchronous, so `Promise.all` ran one call at a time | Calls return real promises, up to 8 in flight per run |
| Upstream calls | Each upstream held its connection lock for the whole call | Lock held only to connect; calls overlap unless a different human would answer an upstream question |
| Auto-write cap | Checked before the call and recorded after it, so overlapping writes could all pass | Reserved before the call, released if the write does not happen |
| Protocols | Closed `Backend` enum (`registry/mod.rs`): MCP, OpenAPI, CLI | Phase 2 |
| Sandbox filesystem | bubblewrap binds `/` read-only: the child cannot write or reach the network, but can read | Phase 1 (minimal mounts) |
| Principals | Scopes `search`, `execute`, `approve`; one registry, one store | Phase 1 |
| Memory and approvals | Split by namespace, not by owner | Phase 1 |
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
| Organization | Administrators, policies, quotas, OIDC mapping |
| Workspace | Connections, scripts, triggers, events, working state, approvals |
| Principal | A user (OIDC subject) or an agent/service account (scoped token) |
| Membership | Principal + workspace + role (`viewer`, `runner`, `approver`, `admin`) |

- Every request resolves to a `Context { org, workspace, principal, roles }` at the edge
  (`auth.rs`), and every store key, catalog lookup, approval, event stream and run-log
  record carries it. Nothing below the edge takes a bare name.
- OIDC groups map to roles per workspace. Today's three scopes become role grants, so
  existing tokens keep working inside the default workspace.
- A script runs with the caller's rights. A trigger runs as its own service account,
  whose grants are explicit and audited.
- Personal OAuth sign-ins (per principal) and workspace-managed service credentials are
  both connections; a connection records which kind it is.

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

- `lint` already type-checks scripts with `checkJs --strict`. New saved scripts declare
  `input` and `output` schemas; the host validates both at run time.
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

### Storage

SQLite stays the default for metadata, state and approvals. A `Store` trait already sits
under memory; Postgres becomes a second implementation when more than one replica runs.

## Plan

Each phase ships as one or more pull requests that keep existing configs, tool names and
tokens working.

| Phase | Deliverable | Done when |
|---|---|---|
| 0 | Fail-closed sandbox, overlapping calls, reserved write caps | `Promise.all` over slow calls overlaps through the real child; no-sandbox hosts refuse to start |
| 1 | Context at the edge; workspace-keyed memory, approvals, scripts, events, run log; bubblewrap with minimal mounts | Two principals in two workspaces cannot list, read, approve or subscribe to each other's data |
| 2 | `Driver`/`Session` traits; MCP, OpenAPI and CLI moved behind them; detection as driver probes | Existing plugins and pins load unchanged; no protocol `match` left in the registry |
| 3 | One invocation engine; output validation; staged error envelope | Invalid inputs never reach an upstream fixture; invalid outputs are reported with `started: true` |
| 4 | gRPC driver: reflection, unary calls, ProtoJSON, bearer and mTLS | A real gRPC fixture is called from MCP and from a script, int64 and oneof intact |
| 5 | Roles, OIDC group mapping, service accounts for triggers, audit export | An org admin grants a group `runner` on a workspace from the admin page |
| 6 | Artifacts, typed script composition, shared budgets | A three-script pipeline passes a 10k-row artifact by reference and returns one summary |
| 7 | Postgres store, connector catalog from the MCP Registry, client setup | A second replica serves the same workspaces |

## Open questions

- Do workspaces share connections (one GitHub connection, many workspaces), or does each
  workspace configure its own? Sharing is simpler for admins and harder to audit.
- Should approvals be approvable by any `approver` in the workspace, or only by the
  principal whose run proposed the write?
- Which upstream MCP features must pass through untouched for gateway replacement:
  resources, prompts, sampling?
