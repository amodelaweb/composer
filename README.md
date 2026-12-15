# Composer

One MCP server that sits between agents and every upstream tool. Outward it exposes
two tools, `search` and `execute`; inward it is an MCP client to existing servers.
Model-written code runs against typed namespaces in a sandbox with no network and
no secrets. Only the shaped answer reaches the model.

The host is Rust (`rmcp` for MCP, `rquickjs` for the sandbox). Agent snippets are
JavaScript function expressions, e.g. `async () => { return 1 }`.

## Run

```sh
direnv allow   # or: nix develop  (provides libiconv for linking)
cargo test
COMPOSER_DEV_TOKEN=<token> COMPOSER_APPROVER_TOKEN=<other token> cargo run   # serves http://127.0.0.1:8787/mcp
claude mcp add --transport http composer http://127.0.0.1:8787/mcp \
  --header "Authorization: Bearer <token>"
```

`COMPOSER_ADDR`, `COMPOSER_PLUGINS` (default `plugins`) and `COMPOSER_RUN_LOG`
(default `runs.jsonl`) override the bind address, plugin folder and run log path.

## Authentication

Every request needs a bearer token, and every caller gets scopes: `search` (the catalog),
`execute` (code and scripts) and `approve` (pending writes). Each tool checks the scope it
needs, and each caller's tool list shows only what it may use. Configure callers in
`plugins/auth.yaml` (or `COMPOSER_AUTH`), in your private repo:

```yaml
resource: https://composer.example.com   # public URL; default token audience is <resource>/mcp
tokens:                                   # static tokens, stored only as hashes
  - { name: claude-code, hash: "sha256:…", scopes: [search, execute] }
  - { name: me, hash: "sha256:…", scopes: [approve] }
oidc:                                     # any number of OpenID Connect providers
  - name: authentik
    issuer: https://auth.example.com/application/o/composer/
    audience: [<client id>]               # Authentik puts the client id in `aud`
    scopes_claim: groups
    grants: { composer-users: [search, execute], composer-admins: [search, execute, approve] }
  - name: keycloak
    issuer: https://sso.example.com/realms/home
    audience: [composer]                  # add an audience mapper to the client in Keycloak
    scopes_claim: scope                   # values `composer:<scope>` map without a grant entry
```

- `composer token create <name> --scopes search,execute` mints a token, prints it once,
  and prints the line to add under `tokens:`.
- OIDC tokens are verified against the issuer's discovery document and key set:
  asymmetric signatures only (RS, PS, ES, EdDSA; never HMAC or `none`), issuer, audience
  and expiry. Scopes come from `scopes_claim` through `grants`, plus `default_scopes`.
- `/.well-known/oauth-protected-resource` (RFC 9728) names the providers, and a 401
  carries a `WWW-Authenticate` challenge pointing to it, so MCP clients such as
  claude.ai can start the OAuth flow with your IdP. If the IdP does not support dynamic
  client registration (Authentik), enter the client id and secret in the client's
  advanced connector settings.
- `COMPOSER_DEV_TOKEN` and `COMPOSER_APPROVER_TOKEN` still work as the `dev`
  (search, execute) and `approver` (approve) tokens. The server refuses to start with no
  authentication configured.
- Approvals in the chat client (`COMPOSER_HOST_APPROVALS=1`) and the view's approve
  button are only offered to callers holding `approve`.
- Metrics break runs down per caller (`token:<name>` or `<provider>:<user>`).

## Adding servers from the browser

Open `/admin` on the running server. With `admin_login` in `auth.yaml` it sends you to your
identity provider first, and only people whose token carries `approve` get a session
(8 hours, an HttpOnly cookie; the API also requires the page's own `x-composer` header, so
another site cannot use the cookie):

```yaml
admin_login:
  provider: authentik            # one of the `oidc` entries
  client_id: composer
  client_secret_env: COMPOSER_ADMIN_CLIENT_SECRET
  # scopes: [openid, profile, email]
```

Register `<resource>/admin/oauth/callback` as a redirect URI on that client. Without
`admin_login`, the page asks for a bearer token with `approve`
(`composer token create admin --scopes approve`); bearer tokens work for the API either way.

From the chat, the `connect` tool does the same without leaving the conversation: ask the
agent to "add <url> to the Composer" or "reconnect Gmail" and it returns a link
(`/admin?add=…`, `/admin?signin=<server>`, `/admin?server=<server>`); with no arguments it
lists every server that needs a human. The link survives the sign-in, and keys and OAuth
happen on the page, never in the chat.

Then paste a URL or a command; the Composer works out what it is, the way an MCP client's
"add connector" does:

| You paste | It tries | Result |
|---|---|---|
| `https://…` | an MCP `initialize` POST | Streamable HTTP MCP |
| | a GET that opens an event stream with an `endpoint` event | legacy HTTP+SSE MCP |
| | the URL, then `/openapi.json`, `/swagger.json`, `/v3/api-docs`, … | an OpenAPI API |
| | a 401 naming `resource_metadata` (RFC 9728) | sign in with OAuth |
| | a 401, and authorization metadata at the server's origin | sign in with OAuth (MCP 2025-03-26 servers) |
| | any other 401 | ask for an API key |
| `npx -y @scope/server`, `uvx …`, any command | a test start without secrets | stdio MCP, with its tool count |

- **Keys** typed into the page are stored encrypted (ChaCha20-Poly1305) in the store under
  `COMPOSER_SECRET_KEY` (64 hex characters: `openssl rand -hex 32`), never in a manifest
  or the repo. A URL's key becomes `<NAME>_TOKEN`; a command's variables keep their names.
  Without `COMPOSER_SECRET_KEY`, values come only from the server's environment.
- **OAuth** sign-ins discover the authorization server, register a client dynamically
  (or use one you enter; its redirect URI is `<your origin>/admin/oauth/callback`), and use
  PKCE and the resource indicator. The refresh token lives in the secret store as
  `OAUTH_<NAME>`; a rotated one is saved on every refresh.
- **Signing in again:** access tokens are refreshed before they expire. When the provider
  refuses the refresh token (revoked, expired, or the server was reset), the server shows
  *sign-in expired* and agents get an error telling them a person must sign in again.
  *Sign in again* on the page reuses the registered client (or
  registers a new one from another origin) and reconnects without a restart.
- **Review** lists the tools with a suggested risk class from their own hints. Saving
  writes the classes into the manifest and pins the definitions; until then the tools
  stay denied, as with `composer pin`.
- The new plugin folder goes into `COMPOSER_PLUGINS`, which must be writable. Removing a
  server deletes its folder and the secrets named after it.

## Your plugins

The Composer ships no personal configuration. Your upstreams, pins, risk maps and
autonomy rules live in `plugins/`, which this repo ignores, so keep them in a
private repo of your own and clone it there:

```sh
git clone <your private plugins repo> plugins
# or install plugins one by one
composer add                    # list official plugins
composer add todoist            # official, shipped inside the binary
composer add ./my-plugin        # a local folder
composer add https://github.com/you/plugins.git#mail/fastmail   # a folder in a git repo
```

`add` never runs scripts from a plugin. It shows what the plugin will run or connect to,
its risk map, and every write it lets itself run without asking, then checks the
declared requirements (runtimes, env vars, OAuth login). It installs only after you
confirm, and pins tool definitions only after you have seen them.

Or point `COMPOSER_PLUGINS` at the directory you keep elsewhere. Credentials never live in
either repo: tokens come from env vars and OAuth refresh tokens go under
`~/.config/composer/`.

## Saved scripts

A saved script is a named snippet in your private repo, under `plugins/scripts/`
(or `COMPOSER_SCRIPTS`). The agent runs it by name instead of writing the code again,
so the code, and the retries that new code needs, cost no tokens.

```yaml
# plugins/scripts/today.yaml
name: today
description: Todoist tasks due today, overdue included.
uses:
  todoist: { version: "24.2", tools: [findTasksByDate] }
params:
  limit: { type: integer, optional: true, description: "most tasks to return (default 20)" }
code: |
  async ({ limit = 20 }) =>
    await todoist.findTasksByDate({ startDate: "today", overdueOption: "include-overdue", limit })
```

- The agent finds scripts with `search` (`{ scripts { name signature } }`) and runs one
  with `execute({ script: "today", args: { limit: 5 } })`. Arguments are checked
  against `params` before anything runs.
- Snippets and other scripts call them as `await scripts.today({ limit: 5 })`.
- `tool: true` also lists the script as its own MCP tool. Its definition then rides
  along in every request, so keep that for the few scripts used all the time.
- Files are read on every use: add or edit a script without restarting. Broken files
  are reported by `{ scriptErrors }`.
- `uses` names the upstream version the script was written against and the tools it may
  call. `24.2` accepts any `24.2.x` of what the upstream reports when it connects. A run
  fails fast if the connected version or a tool no longer matches, and a script run can
  call nothing it did not declare. Other scripts it calls go in `scripts: [name]`.
- `enabled: false` switches a script off; `composer scripts enable|disable <name>|--all`
  flips it for one or all. `composer scripts` lists them.
- Upstream calls inside a script pass the same pins, risk map and approvals as any snippet.

### Lint

`composer lint [script...]` checks each script against what is connected now:

- the file parses, params have known types and are used, and the code compiles;
- every upstream in `uses` is installed, connected, at the declared version, and has the
  listed tools;
- every call in the code is declared in `uses` (and every declared tool is called);
- calls to write tools are flagged, since runs will wait for approval;
- a TypeScript typecheck against declarations generated from the live tool schemas, the
  way Cloudflare's Code Mode gives models a typed API. It catches misspelled methods and
  argument keys, wrong types, invalid enum values and misuse of typed results, with the
  code line. Needs `npx`; `--no-typecheck` skips it.

It exits non-zero on errors, so it can run in CI for the private repo. The agent reads the
same declarations with `{ declarations(upstream: "todoist") }` in `search`.

Every upstream call, from scripts or snippets, is also checked against the tool's input
schema before it leaves: missing or unknown arguments (with a "did you mean"), wrong
primitive types and enum values fail with a precise message.

## Metrics

`composer stats [--days N]` (and `{ stats(days: 7) }` in `search`) reads the run log:

- runs, success rate and p50/p95 latency, overall, per saved script and per caller;
- the share of runs that used a saved script rather than new code;
- per upstream tool: calls, outcomes (ok, pending, denied, error), latency, result size;
- estimated tokens (bytes / 4) for code sent in and results sent back;
- `saveAsScript`: raw snippets run three or more times, ranked by tokens spent re-sending them.

The log stores sizes, hashes and timings only, never code, arguments or results.

## Capabilities: one interface, many providers

`mail`, `calendar` and `tasks` are contracts the Composer defines. A plugin provides one
for an account through a small JavaScript adapter that maps the provider's own tools onto
the contract's verbs and returns items in one shape:

```yaml
# official/todoist/manifest.yaml (excerpt)
provides:
  - capability: tasks
    account: todoist
    adapter: tasks.js
    calls: { find: [findTasks], create: [addTasks], update: [updateTasks, completeTasks, uncompleteTasks, fetchObject] }
```

```js
// official/todoist/tasks.js (excerpt): native id and fields; the capability adds the account
async find({ query, limit = 20 }, up) {
  const r = await up.findTasks(query ? { searchText: query, limit } : { limit });
  return r.tasks.map(item);   // item: { id, title, due, priority, done }
},
```

In snippets: `tasks.todoist.find({})` or `mail.work.list({})` for one account, or `mail.all.list({})` for all of them,
which returns `{ items, errors: [{ account, code, message }], partial }`: items merged
newest first, a failed account reported with a code (`auth_expired`, `rate_limited`,
`not_found`, `unavailable`) instead of failing the call. Ids are `account:nativeId`, and an
id from one account is refused by another. `mail.accounts` and `mail.caps("work")` list
what is there. A write the gate holds comes back as the pending proposal.

- Adapters run in the sandbox and call the provider through its namespace, so pins, risk,
  autonomy, approvals and metrics apply to every call they make.
- Scripts declare capability verbs: `uses: { mail: { tools: [list] } }` expands to the
  `calls` of every provider.
- `composer lint` also checks adapters: they compile, their `calls` exist, and they
  typecheck against the contract with `up` typed as the provider's real API.
- The official Todoist plugin provides `tasks` (`find`, `create`, `update`).

## Memory

`memory.get/put/delete/list/search({ ns, key, value, query })` in snippets reads and writes
the Composer's store, chosen with `COMPOSER_STORE`:

| `COMPOSER_STORE` | Backend |
|---|---|
| `sqlite:<path>` (default `sqlite:composer.db`) | SQLite with FTS5 keyword search, WAL mode |
| `files:<dir>` | one JSON file per item, to read, diff and keep in git |
| `memory` | gone on restart (tests) |

Namespaces starting with `_` belong to the Composer: pending proposals live in
`_proposals`, so they survive restarts (a write that was running when the server stopped
is marked failed, not re-run). Values are capped at 64 KB.

## Running 24/7 on Linux

- `deploy/composer.service`: a hardened systemd unit (dynamic user, read-only system,
  state in `/var/lib/composer`, secrets from `/etc/composer/env`, plugins from your private
  repo in `/var/lib/composer/plugins`, writable so the admin page can add servers).
- `Containerfile`: `podman build -t composer .` for the runtime image;
  `podman build --target test -t composer-test .` runs the whole suite on Linux. Run
  containers with `--security-opt seccomp=unconfined` (or a seccomp profile allowing user
  namespaces): bubblewrap needs them for the executor sandbox.
- Install `bubblewrap`: the executor runs under `bwrap` (read-only filesystem, no network,
  cleared environment, dies with the server), falling back to `unshare` without it.
- `/healthz` answers `ok` without auth; SIGTERM shuts down cleanly; upstreams that are down
  are retried every five minutes, so a provider outage needs no restart.

## Sandbox

Every snippet runs in its own child process (`composer sandbox`), never in the server:

- empty environment, so no tokens or credentials are in reach;
- under the OS sandbox: macOS `sandbox-exec` denies network and file writes; on Linux
  bubblewrap gives a read-only filesystem and new namespaces with no network;
- QuickJS limits inside (64 MB memory, 1 MB stack, 30 s of JavaScript time, 50 upstream
  calls, 10 questions), and the parent kills a child that computes without talking;
- results over 4 MB are cut off at the pipe; results to the model are shaped: arrays over
  50 items become `{count, items, truncated}` and anything over 256 KB is refused with
  advice to return less.

Upstream calls, questions and approvals cross back to the server, so the policy gate,
pins and metrics apply exactly as before. The hostile-snippet suite in `src/sandbox.rs`
covers escapes, runaway loops and regexes, memory, stack, output floods, call floods,
and the child's network, file and environment access.

## Upstream kinds

| Manifest `upstream:` | Kind |
|---|---|
| `command:` + `args:` | MCP over stdio |
| `url:` | MCP over Streamable HTTP |
| `url:` + `transport: sse` | MCP over the legacy HTTP+SSE transport |
| `openapi: { spec, base_url, operations }` | Any HTTP API with an OpenAPI 3 document; each operation is a tool |
| `cli: [{ name, argv, params }]` | Allowlisted command templates; no shell, arguments only fill `{param}` slots and cannot become options |

`url` and `openapi` take `token_env` or `oauth` for auth. All kinds share the same
pins, risk map, autonomy and approvals.

## Asking the human

Snippets can ask mid-run: `await ui.confirm(msg)`, `ui.choose(msg, options, { multiple })`,
`ui.ask(msg)` and `ui.form(msg, fields)`. Each resolves to `null` when the human
declines. Questions use MCP elicitation, in both forms clients speak: a server request
(protocol 2025-11-25 and earlier) or an `input_required` result that the client
answers by retrying (2026-07-28), with the run paused until then. Questions written by
the agent are labelled "The agent asks", and questions from an upstream (Gmail asks
before sensitive actions) are labelled with the plugin's name.

With `COMPOSER_HOST_APPROVALS=1`, a write that needs approval is asked about right in
the chat client instead of waiting for `composer approve`. This trusts the client to
show the question to a human, so it is off by default.

## Views

Clients that render MCP Apps (`io.modelcontextprotocol/ui`) show `execute` results in
`ui://composer/view` instead of text: arrays of objects as tables, or a view the
snippet returns with `ui.table(rows, { title })`, `ui.list(items)`,
`ui.choices(question, options)` (the click comes back as the human's next message) or
`ui.approvals()` (the pending queue with Approve and Reject buttons, when chat
approvals are on). The view inserts all data as text, never as HTML. Clients without
MCP Apps still see only `search` and `execute`.

## Catalog

`search` takes a GraphQL query over the connected upstreams, so the agent pulls
only the fields it needs instead of every tool definition. The same schema is
served at `POST /graphql` behind the same token.

```graphql
{ upstreams { name connected error toolCount } }
{ tools(match: "mail", limit: 5) { name risk signature } }
{ upstream(name: "gmailWork") { tools { name inputSchema } } }
```

## Upstreams and the policy gate

Inside `execute`, each connected upstream is a frozen namespace of async functions:
`await todoist.findTasks({ searchText: "grades" })`. Every call passes the gate:

- The tool's definition must match `plugins/<name>/pins.json`. A new or changed
  definition is denied until `composer pin <name>` records it and the diff is reviewed.
- It must have a class in the manifest's risk map (`read`, `write-soft`, `write-hard`);
  tools with no class are denied with a suggested class.
- Its mode in the manifest's `autonomy` map decides what happens. Unlisted reads run
  and unlisted writes wait for approval.
  - `auto` runs, capped at 100 calls per tool per hour (`max_per_hour`); past the
    cap it falls back to approval.
  - `approve` returns `{status: "pending", proposalId}` to the snippet.
    `{ mode: approve, auto_when: { to: [a@x.com] } }` runs without asking only when
    every value of that argument is on the allowlist.
  - `deny` never runs.
- At most 50 upstream calls per run.

### Approvals

Approvals use `COMPOSER_APPROVER_TOKEN`, which must differ from the MCP token so an
agent cannot approve its own proposals. Approving runs the stored arguments exactly
once; proposals expire after 24 hours.

```sh
composer proposals          # pending writes
composer approve <id>       # shows the exact call, asks y/N, runs it
composer reject <id>
```

The agent sees outcomes with `{ proposals { tool status result error } }`.

Stdio upstreams get only `PATH`, `HOME`, `TMPDIR` and the variables their manifest lists.

### Todoist

```sh
export TODOIST_API_KEY=<token from Todoist settings → Integrations → Developer>
```

### Gmail

Uses Google's official Gmail MCP server with the `gmail.modify` and `gmail.compose`
scopes. Organizing mail and drafts run on their own; sending waits for approval
(see `autonomy` in `official/gmail/manifest.yaml`).

1. In a Google Cloud project, enable `gmail.googleapis.com` and `gmailmcp.googleapis.com`.
2. Create an OAuth client (Web application) with **Use this client for an AI-powered
   agent** ticked and redirect URI `http://127.0.0.1:8788/callback`. Add yourself as a
   test user and the `gmail.modify` and `gmail.compose` scopes on the consent screen.
3. Download the client JSON, then:

```sh
cargo run -- login gmail ~/Downloads/client_secret_….json   # stores ~/.config/composer/gmail.json (0600)
cargo run -- pin gmail                                      # review the pins.json diff
```

A plugin is `plugins/<name>/manifest.yaml`. Set either `url` or `command`:

```yaml
name: gmail-work            # namespace: gmailWork
upstream:
  url: https://example.com/mcp
  token_env: GMAIL_WORK_TOKEN   # static bearer token, or `oauth:` (see official/gmail)
  # command: /path/to/server
  # args: [mcp]
  # env: [SOME_API_KEY]         # passed to a stdio server
risk:
  search_threads: read
  send_message: write-hard  # tools with no entry are unclassified and denied
``` The run log stores a code hash, duration, success and
result size per execute, never code, results or logs.

## Layout

```
src/
  server/        MCP front door, OAuth, the search and execute tools
  runtime/       Executor interface and the local sandbox
  registry/      upstream connections, discovery, typed namespace generation
  capabilities/  contracts (mail, calendar, tasks, judge, view) and adapters
  memory/        MemoryStore interface with sqlite, files and vector backends
  policy/        manifests, autonomy levels, approvals
  telemetry/     execution log and weekly review
official/        official plugins (Todoist, Gmail), built into the binary
plugins/         (private, ignored) one folder per upstream: manifest, pins, autonomy
rules/           (private, ignored) saved predicates, versioned
```

## Invariants

- The sandbox has no network and holds no secrets.
- Only a quarantined classifier reads raw email bodies; it returns an enum or a number.
- Free text from email never becomes an action; actions are built from validated fields.
- Every write carries an autonomy level; irreversible verbs stay at approval-required.
- Sensitive data classes (students, health, finance) never go to a hosted model.

## Build order

| Step | Build | Done when |
|------|-------|-----------|
| 0 | MCP server with `search` and `execute`, static dev token, skeleton run log | Claude Code calls `execute` on a hello-world snippet and the call is logged |
| 1 | Registry with one upstream, typed namespaces, hash pinning, minimal policy gate | A classified read tool works; unclassified or write tools are denied |
| 2 | Local Executor in a network-less sandbox process, limits, result shaping, hostile-snippet suite | Every hostile snippet fails safely and is logged |
| 3 | OAuth front door, audience-bound tokens, per-client scopes | claude.ai connects with no static token |
| 4 | Mail contract with a second provider, tasks adapter, fan-out envelope | One snippet lists unread mail across two providers and reports a failed account |
| 5 | Named snippets, `debrief.run` on a schedule, SQLite + FTS5 memory, `rules.save` | The debrief runs with no model in the loop; a saved rule runs unchanged tomorrow |
| 6 | Autonomy levels, approvals, two-phase writes, taint checks, hostile-email tests | A tainted recipient is held; a replayed approval with changed args fails |
| 7 | Weekly review, promotion with a human diff, audit sample | The report ranks repeated snippets and shows the recall audit |
