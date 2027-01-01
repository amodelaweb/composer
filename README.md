# Composer

Your agents write code against your tools instead of calling the tools one at a time.

Composer is one MCP server that sits in front of all your other ones (and of plain HTTP
APIs). Instead of handing the model every tool definition and every raw result, it gives
the model a typed API and a sandbox. The model writes a short JavaScript function, the
Composer runs it on your host, and only the answer goes back. The idea is Cloudflare's
Code Mode, run on a host you control, with your credentials, policies and approvals.

## Composer vs the regular MCP way

Task: *"Make a task for every unread mail about grades, in both my mail accounts."*

**Regular MCP.** The client loads the tool definitions of every connected server into the
context, on every turn. The model then works step by step:

1. Call `work-mail.search`; every message lands in the context.
2. Call `school-mail.messages`; the same again, in another shape.
3. Call `todo.add` for the first match; one more model turn.
4. Call `todo.add` for the second match; one more model turn.

**Composer.** The model sees a few tools (mainly `search` and `execute`), asks `search`
for the signatures it needs, and sends one `execute`:

```js
async () => {
  const inbox = await mail.all.list({ unread: true, limit: 50 });
  const hits = inbox.items.filter((m) => /grade/i.test(m.subject));
  const created = await Promise.all(
    hits.map((m) => tasks.home.create({ title: `Reply to ${m.from}: ${m.subject}`, due: "today" })),
  );
  return { checked: inbox.items.length, created: created.map((t) => t.title), failed: inbox.errors };
}
```

The answer is all the model reads:

```json
{
  "checked": 3,
  "created": ["Reply to ta@uni.edu: Lab 3 grades posted", "Reply to dean@uni.edu: Final grades due Friday"],
  "failed": []
}
```

| | Regular MCP | Composer |
|---|---|---|
| Tool definitions in context | Every tool of every server, every turn | 3 tools; signatures fetched on demand with `search` |
| Raw results | All of them, in the context | Filtered on the host; only the return value comes back |
| Multi-step work | One model turn per call | One `execute` runs the whole function |
| Repeated work | The model writes the steps again | A saved script runs by name, with no code sent |
| Credentials | In each client's MCP config | On the Composer host only; the sandbox never sees them |
| Writes | Whatever each client allows | Pinned definitions, risk classes and approval rules on every call |
| Many providers | A different API each | `mail`, `calendar` and `tasks` contracts across accounts |

## The tools

| Tool | For |
|---|---|
| `search` | Find what to call: plain words, a callable's name, or GraphQL |
| `execute` | Run a JavaScript function or a saved script (`dryRun`, `timeout`, `lease`) |
| `show` | `execute`, with the result in a view (clients that render MCP Apps) |
| `save_script` | Save a typed script so later runs send only its name |
| `save_trigger`, `remove_trigger` | Run a saved script on a schedule, a webhook or an upstream event; stop it |
| `wait_for_event` | Block until an event arrives |
| `connect` | A link for the human to add a server or sign in again |

With `COMPOSER_HOST_APPROVALS=1`, approvers also have `decide_proposal`, which the approvals view calls.

## What agents write

**Discover.** `search` takes GraphQL over what is connected. `find` ranks saved scripts,
capability verbs and upstream tools by the words of a task and returns each one's TypeScript,
so the model loads only the few interfaces it needs:

```graphql
{ find(query: "unread mail into tasks", limit: 3) { kind name typescript } }
```

```ts
/** Turn unread mail matching a pattern, from every account, into tasks due today. */
scripts.followups(args?: { pattern: string }): Promise<any>
```

Upstream tools come back as documented interfaces built from their live schemas, the same
declarations `composer lint` typechecks against:

```ts
namespace todoist {
  interface findTasksInput {
    /** @default 10 min: 1 */
    limit?: number;
    /** Words to look for */
    query: string;
  }
  interface findTasksOutput {
    tasks?: Array<{ id?: string }>;
  }
}
/** Find tasks. More text. */
todoist.findTasks(args: todoist.findTasksInput): Promise<todoist.findTasksOutput>;
```

Narrower queries exist too: `{ upstreams { name connected } }`, `{ tools(match: "pull request") { name risk } }`,
`{ declarations(upstream: "todoist") }` (a whole upstream), `{ scripts { name signature } }`.

**Call any upstream** as an async function on its namespace, e.g.
`await todoist.findTasks({ searchText: "grades" })`. Arguments are checked against the
tool's schema before anything leaves the host.

**Use one interface for many providers.** `mail.all.list(...)` fans out to every mail
account and returns `{ items, errors, partial }`; a dead account shows up in `errors`
instead of failing the call. `mail.work.list(...)` reads one account. Plugins map their
own tools onto these contracts with a small adapter.

**Files tools return land in the file store.** A tool that returns a file (a court PDF, an
attachment) does not hand the script its bytes: Composer keeps the file in the same store as
`files.*`, for the caller, and the script gets `{ id, name, mime, size, sha256, ... }`. The agent
then reads it with `files.text`, downloads it with `files.downloadUrl`, removes it with
`files.delete`, or passes the id to any parameter typed `FileHandle`. `composer add s3` adds a
private S3-compatible bucket (RustFS, MinIO, Cloudflare R2, AWS S3) whose `put` takes an id:

```js
async () => {
  const pdf = await court.download({ id: "36c1dd2e" });            // { id: "f_...", name, mime, size }
  return await s3.put({ file: pdf.id, key: `court/${pdf.name}` });
}
```

`s3.get({ key })` brings an object back into the store. A file passes from one server to
another's write only along a flow an admin allowed (`court -> s3`), unless neither server is fenced:
data moves freely between servers by default, and `fenced: true` in a manifest (or "Fence it" on its
admin page) holds a server's data behind flows, for one that reads what strangers wrote, such as mail or web pages. In a CLI plugin,
`output: file` makes a command return the file it writes to `$COMPOSER_OUT`, and a parameter
`{ type: blob }` named by `stdin:` feeds a stored file to the command:

```yaml
cli:
  - name: download
    output: file
    argv: [sh, -c, 'curl -sf "https://example.com/doc/$1" -o "$COMPOSER_OUT"; echo "{\"name\": \"$1.pdf\"}"', sh, "{id}"]
    params: { id: {} }
  - name: upload
    stdin: file
    argv: [aws, s3, cp, "-", "s3://bucket/{key}"]
    params: { file: { type: blob }, key: {} }
```

Other drivers return a file by writing it into `$COMPOSER_OUTBOX` (each plugin has its own, in
its home) and answering `{"$file": "<path>", "name": ..., "type": ...}`; Composer takes files
from that folder only. A file a tool returned counts against its owner's quota and lives for
7 days, like one from `files.put`.

**Hand untrusted text to a small model** with `judge`, so the main model reads a few verdicts
instead of every document. The script filters on the host, and a cheap or local model reads
each remaining item:

```js
async () => {
  const inbox = await mail.all.list({ unread: true });
  const out = [];
  for (const m of inbox.items) {
    const { label } = await judge.classify({ text: `${m.subject}\n${m.snippet}`, labels: ["task", "event", "ignore"] });
    if (label === "ignore") continue;
    const f = await judge.extract({ text: m.snippet, fields: { title: "string", due: { type: "date", optional: true } } });
    out.push({ id: m.id, label, title: f.title, due: f.due });
  }
  return out;
}
```

The text is quarantined: the model is told it is data, and it can only answer in the flat
shape asked for: labels from the list, capped strings, numbers, booleans and dates. The host
checks every answer before the script sees it, so text inside an email cannot turn itself
into an action. Writes built from the answers still pass the approval rules. Models live in
`models.yaml`: any OpenAI-compatible endpoint (Ollama, LM Studio, vLLM, OpenRouter, OpenAI)
or Anthropic. Each run has a call budget, and `composer stats` shows calls and tokens per
model.

```yaml
# models.yaml
default: local
max_calls_per_run: 20        # also: max_input_chars (20000), max_field_chars (300)
models:
  local: { provider: openai, url: http://localhost:11434/v1, model: "qwen3:8b" }
  haiku: { provider: anthropic, model: claude-haiku-5-5, key_env: ANTHROPIC_API_KEY }
```

**Remember between runs** with `memory`. This returns new mail once, then `[]`:

```js
async () => {
  const seen = (await memory.get({ ns: "followups", key: "seen" })) ?? [];
  const inbox = await mail.all.list({ unread: true });
  const fresh = inbox.items.filter((m) => !seen.includes(m.id));
  await memory.put({ ns: "followups", key: "seen", value: [...seen, ...fresh.map((m) => m.id)] });
  return fresh.map((m) => m.subject);
}
```

**Ask the human** mid-run with `ui.confirm`, `ui.choose`, `ui.ask` or `ui.form` (MCP
elicitation). Each returns `null` when the human declines or the client cannot ask:

```js
async () => {
  const inbox = await mail.all.list({ unread: true });
  const pick = await ui.choose("Which ones should become tasks?", inbox.items.map((m) => m.subject), { multiple: true });
  if (pick === null) return "skipped";
  return pick;
}
```

**Use the helpers.** The sandbox has no `Intl`, `fetch` or `import`; these globals cover what
snippets need: `time` (time zones), `pick` (trim results), `retry`, `paginate` and `sleep`.
`verify({ write, read })` makes a write, reads it back and returns `{ changed, ids, readBack, verified }`:
report a write as done only when `verified` is true.

```js
async () => {
  const tz = "America/Bogota";
  const today = time.zoned(undefined, tz).date;
  const rows = await paginate((cursor) => todoist.findTasks({ query: "grades", cursor }), {
    items: (p) => p.tasks,
    next: (p) => p.next,
  });
  const made = await verify({
    write: () => todoist.addTasks({ content: `Review grades ${today}` }),
    read: (w) => todoist.findTasks({ query: `Review grades ${today}` }),
    check: (r) => (r.tasks ?? []).length > 0,
  });
  return { open: pick(rows, ["id", "content"]), verified: made.verified };
}
```

Clients that render MCP Apps also get a `show` tool: it takes the same arguments as `execute`
and shows the result in a view. Text is the default; the model calls `show` only when the
human asks to see results or must pick or approve something. Views:
`ui.table(rows)`, `ui.list(items)`, `ui.choices(question, options)` and `ui.approvals()`.
Under `execute`, a table or list comes back as its data; choices and approvals point the
model to `show`.

**Save it as a script** so the next run sends no code at all. Saved scripts live in your
private repo under `plugins/scripts/`:

```yaml
name: followups
description: Turn unread mail matching a pattern, from every account, into tasks due today.
uses:
  mail: { tools: [list] }
  tasks: { tools: [create] }
params:
  pattern: { type: string, description: "regular expression matched against the subject" }
output:
  type: object
  properties:
    checked: { type: integer }
    created: { type: array, items: { type: string } }
    failed: { type: array }
  required: [checked, created]
code: |
  async ({ pattern }) => {
    const inbox = await mail.all.list({ unread: true, limit: 50 });
    const hits = inbox.items.filter((m) => new RegExp(pattern, "i").test(m.subject));
    const created = await Promise.all(
      hits.map((m) => tasks.home.create({ title: `Reply to ${m.from}: ${m.subject}`, due: "today" })),
    );
    return { checked: inbox.items.length, created: created.map((t) => t.title), failed: inbox.errors };
  }
```

The agent runs it with `execute({ script: "followups", args: { pattern: "grade" } })`;
`tool: true` would also list it as its own MCP tool. `uses` is an allowlist: a script can
call nothing it did not declare, and `version: "24.2"` on an upstream fails fast when the
connected server changes. `composer lint` checks every script against what is connected
and typechecks it with TypeScript against the live tool schemas, so a misspelled method or
a wrong argument fails before anything runs.

`execute` typechecks a snippet the same way and returns type errors without running it,
each with its fix (TypeScript annotations are stripped before the run): `Number(x)` for a number held in a string, `date.getTime()` for date
arithmetic, `?.` for a value that may be missing, and a pointer to `search` for the real
parameter and result types. The agent is never told to switch the check off: it is the
tools' contract, and the error names what to change.

Scripts are typed so they compose. `params` (or `input`, a JSON Schema for nested
arguments) says what a script takes and `output` what it returns. Callers see both as
TypeScript: `scripts.followups(args: { pattern: string }): Promise<{ checked: number; … }>`
in search and in the declarations, and `lint` checks that the code returns what `output`
says. Every call, also from another script, checks the argument and the result at run
time, so a result of the wrong shape fails where it was produced, not three scripts later.
`save_script` requires `output`; a script in git without one gets a lint warning.

A script that calls a write tool must return proof: its `output` needs `verified: boolean`, built
from `verify({ write, read })`. Lint rejects the script otherwise, and `save_script` refuses it.

**Wake an agent when something happens.** The Composer speaks [MCP Events](https://modelcontextprotocol.io/extensions/events/overview)
(`io.modelcontextprotocol/events`, protocol 2026-07-28): clients list event types with
`events/list` and receive them by `events/poll` or `events/stream`, resuming from a cursor
after a restart. Events come from triggers in `plugins/triggers/`:

```yaml
name: github-prs
description: Pull requests that need my review.
when: { webhook: { secret: HOOK_GITHUB } }   # or { every: 10m }, or { upstream: { server: x, event: y, arguments: {} } }
run: triagePr                               # a saved script; webhook and upstream runs get { event }
emits:
  pr.review:
    description: A pull request that needs my review.
    payload: { title: string, url: string }
```

The script decides what an event is worth. It can drop it. It can act through the usual
approval rules (with no human present, writes that need approval wait as proposals). Or it
can wake the agent with `events.emit({ name: "pr.review", data: { title, url }, id })`.
Payloads are checked against the declared fields like `judge` answers, so an agent gets a
small shaped event, never a raw webhook body. Webhooks arrive at `POST /hooks/whk_<random id>` (shown with the trigger) and
must carry the secret as a bearer token, a GitHub `X-Hub-Signature-256`, or a Standard
Webhooks signature. Upstream events are pulled with `events/poll` from servers that offer
them, and the cursor is saved so a restart misses nothing. `{ triggers }` in `search`
shows each trigger's runs and last error. In Claude Code, subscribe with
`CLAUDE_CODE_EXPERIMENTAL_MCP_EVENTS=1` (Code Mode off).

Agents make their own triggers too: `save_script` a poller that emits, then
`save_trigger({ name, when: { every: "5m" }, run, emits })` writes the trigger file and
starts it at once (`remove_trigger` stops it). This works for any server, with or without
MCP events. A client that cannot take pushes, such as claude.ai, calls
`wait_for_event({ name, cursor })`. The call returns as soon as an event arrives, so the
agent doesn't need a sleep loop.

**Do it later, or without asking each time.** `schedule.at` and `schedule.cron` leave a saved
script for the server to run on its own, once or on a five-field cron:

```js
async () => schedule.cron({ name: "nightly", script: "followups", args: { pattern: "grade" }, cron: "0 22 * * *", tz: "America/Bogota" })
```

The script is dry-run first, and the human approves the writes it planned (in the chat). Only
exactly those run unattended. The reply's `waitForApproval` lists the writes the human did not
approve; each still passes the usual gate when it runs, so a listed soft write may run. Each run emits a
`task.done` event (`task`, `ok`, `summary`, `pending`) that `wait_for_event` can follow.
`schedule.list()` shows them and `schedule.cancel(name)` removes one. A run that starts more
than 15 minutes late is skipped. In a trigger file, `when` also takes `{ at: "2030-06-01 22:00", tz }`
(once) and `{ cron: "0 22 * * *", tz }`.

`execute({ code, dryRun: true })` runs reads and only plans writes, returning them as `planned`.
For a long task with many writes, `await autonomy.request({ purpose, scope, minutes })` asks the human
once; pass the returned `leaseId` as `lease` to later `execute` calls and the writes it covers
run without asking. A server's `deny`, and unpinned or unclassified tools, still refuse.

**Server notes.** Two servers can offer the same tools and reach different things, such as
two RustFS keys. A note (the server's card in the admin page, or `note:` in its manifest; at
most 500 characters) says what the tools cannot, for example `note: Your bucket is caro; you
cannot create buckets`. `search` shows it above the server's TypeScript and in
`{ upstreams { name note } }`. It informs agents; the server's key still decides what works.

**Tags.** An agent narrows down step by step instead of loading every tool:
`{ tags { name count description } }`, then `{ tools(tag: "shared-expenses") { name summary } }`
or `find(query, tag:)`, then the TypeScript of the few it needs. The `search` description
lists the workspace's tags, so the first step costs no query. A tool's tags come from:

- its manifest: `tags: [finance]` for the whole server, `tool_tags: { expense_create: [money-out] }`
  for one tool (servers added in the admin page: the **Tags** button);
- Composer: its risk class (`read`, `write-soft`, `write-hard`), its capability (`mail`,
  `calendar`, `tasks`), `script` for saved scripts (which take `tags` too);
- custom tags, per workspace in the admin page's **Tags** section: a description and tool
  patterns such as `splitwise.*` or `gmail.search_*`, to gather one use case across servers.
  A custom tag's description also ranks its tools in `find`, so "split the bills" finds
  Splitwise and Tricount once they share a tag described that way.

**Add a server from chat.** `connect({ add: "https://mcp.linear.app/mcp" })` returns a link
to the admin page with the server filled in. `connect({ server: "linear" })` returns a
sign-in link once its login has expired, and `connect({})` lists every server that needs
a human. Keys and OAuth happen on the page, never in the chat.

### Files

An MCP tool call can only carry bytes as base64 in the model's own output, which is slow and
impossible for a PDF the user attached. So files travel beside the model, and the model only
handles ids:

```js
// the agent has a shell: get a one-use URL, then `curl -T report.pdf '<url>'`
const { id, url, curl } = await files.uploadUrl({ name: "report.pdf" });
// a script saves an email's attachment, or anything public
const f = await files.put({ name: "scan.pdf", base64: att.content, scope: "workspace" });
await files.fetch({ url: "https://example.com/a.pdf" });
// the agent reads it as text (PDFs are extracted), or streams it down
const { text } = await files.text({ id });
const { curl: get } = await files.downloadUrl({ id }); // curl -o scan.pdf '<url>'
// a script sends it on without the bytes entering the sandbox
await files.putTo({ id, url: presignedS3Url });
```

A file has a scope: `session` (this MCP session when the client keeps one, else its owner;
4 h, at most 24 h), `user` (its owner; 7 days, at most 30; the default) or `workspace` (every
member until its owner deletes it). `ttlMinutes` shortens or, within those limits, lengthens it.
Every read checks the caller against the file's workspace, owner and scope. A file made in a run
that had read from a server keeps those sources, so opening it later counts as reading from
them: it cannot carry data past the flows that guard writes.

Upload and download URLs are capabilities (a random token; uploads work once for 15 minutes,
downloads until they expire), so they need no bearer token. Bytes sit under `COMPOSER_FILES`
(default `files`; mount it on a volume). `COMPOSER_FILE_MAX_MB` (50) caps a file kept whole;
`COMPOSER_LARGE_FILE_MAX_MB` (5120) caps a streamed one (upload URL, `fetch`, a tool's outbox), which is
deleted `COMPOSER_LARGE_FILE_TTL_HOURS` (10) after it arrives, whatever its scope, and is never
read into memory (`putTo` streams it). `COMPOSER_FILES_QUOTA_MB` (1024) caps all of one owner's. `fetch` reaches public addresses only and
follows no redirects. `putTo` exists only when `COMPOSER_FILES_PUT_HOSTS` lists where files may
go (`*.s3.amazonaws.com,bucket.example.com`); a script cannot send a file anywhere else.

## Run it

```sh
nix develop          # or: direnv allow
cargo test
COMPOSER_DEV_TOKEN=<token> COMPOSER_APPROVER_TOKEN=<other token> cargo run   # http://127.0.0.1:8787/mcp
claude mcp add --transport http composer http://127.0.0.1:8787/mcp --header "Authorization: Bearer <token>"
```

For a server that runs all the time, use the image `ghcr.io/amodelaweb/composer` (amd64
and arm64, built from `Containerfile`, with Node and uv for `npx` and `uvx` servers; run
it with `--security-opt seccomp=unconfined` so bubblewrap can sandbox), or
`deploy/composer.service` for systemd.

| Variable | Default | |
|---|---|---|
| `COMPOSER_ADDR` | `127.0.0.1:8787` | bind address |
| `COMPOSER_IDLE_SECS` | `900` | a personal server's connection stops after this long unused (`0`: never); a manifest's `idle_secs:` sets it for one server, and shared servers stay up unless they set it |
| `COMPOSER_PLUGINS` | `plugins` | your plugins, scripts and `auth.yaml` kept in git; read-only for the Composer |
| `COMPOSER_STORE` | `sqlite:composer.db` | everything the app writes: servers added in the admin page, saved scripts and triggers, memory, approvals, secrets, events and the run log (`files:<dir>` and `memory` also work) |
| `COMPOSER_SECRET_KEY` | none | 64 hex characters (`openssl rand -hex 32`); encrypts saved keys and sign-ins (required with `login`) |
| `COMPOSER_AUTH` | `$COMPOSER_PLUGINS/auth.yaml` | callers, OIDC providers and the login |
| `COMPOSER_DEV_TOKEN`, `COMPOSER_APPROVER_TOKEN` | none | static tokens: search + execute, and approve |
| `COMPOSER_HOST_APPROVALS` | off | `1` lets approvers approve writes in the chat client |
| `COMPOSER_MODELS` | `$COMPOSER_PLUGINS/models.yaml` | models for `judge` (keys through `key_env`, also settable in the admin page) |
| `COMPOSER_RUN_MEMORY_MB`, `COMPOSER_RUN_STACK_KB` | `256`, `4096` | memory and stack of one run |
| `COMPOSER_RUN_TIMEOUT`, `COMPOSER_RUN_MAX_TIMEOUT` | `60`, `1800` | seconds of JavaScript a run gets, and the most it may ask for with `timeout` (waits on calls, sleep and the human do not count) |
| `COMPOSER_RUN_PARALLEL` | `16` | upstream calls one run keeps in flight |
| `COMPOSER_RUN_QUESTIONS` | `20` | questions one run may ask the human |
| `COMPOSER_RUN_SLEEP`, `COMPOSER_RUN_SLEEP_TOTAL` | `300`, `3600` | seconds of one `sleep`, and of all a run's waits |
| `COMPOSER_RUN_LOG_LINES`, `COMPOSER_RUN_LOG_LINE_CHARS` | `500`, `4000` | console lines kept per run, and their length |
| `COMPOSER_RUN_RESULT_MB` | `16` | largest result a run may hand back |
| `COMPOSER_UNSAFE_NO_SANDBOX` | unset | `1` runs snippets without an OS sandbox (development only) |
| `COMPOSER_TRIGGERS` | `$COMPOSER_PLUGINS/triggers` | trigger files in git (reloaded when they or their scripts change) |
| `COMPOSER_WORKSPACE` | `default` | the workspace the `lint`, `scripts` and `stats` commands act in |
| `COMPOSER_ADAPTER_<NAME>` | none | URL of a sign-in adapter, e.g. `COMPOSER_ADAPTER_RELAY=http://127.0.0.1:8791` (see [docs/adapters.md](docs/adapters.md)) |
| `COMPOSER_HOMES` | `homes` | where each plugin gets its private home (its `files:`, its caches) |
| `COMPOSER_OUTBOX` | `$TMPDIR/composer-outbox` | where extensions write files they return (a plugin writes into `.outbox` in its home) |
| `COMPOSER_IMAGES` | `images` | where the images servers run in are kept, flattened, one folder per digest |
| `COMPOSER_CRANE` | `crane` | the `crane` binary that pulls them (the container image has it) |
| `COMPOSER_PLUGIN_JAIL` | auto | jail for plugin processes: `gvisor`, `bwrap`, `seatbelt` or `off`; auto picks the strongest that works and refuses to start without one (unless `COMPOSER_UNSAFE_NO_SANDBOX=1`) |
| `COMPOSER_NETWORK_DEFAULT` | `learn` | what a plugin without a `network:` list may reach: `learn` (public hosts, recorded) or `deny` |
| `COMPOSER_JAIL_HIDE` | none | more paths plugin processes must not see, `:`-separated (the store's folder, the homes and `/secrets` are always hidden) |
| `COMPOSER_EXTENSIONS` | `$COMPOSER_PLUGINS/extensions` | extension programs to start (`<name>.yaml`) |
| `COMPOSER_SCRIPTS` | `$COMPOSER_PLUGINS/scripts` | script files in git |
| `COMPOSER_RUN_LOG` | `runs.jsonl` | an older run log, read once by `composer import` |

**Git and the store.** What you keep in git (plugin folders, scripts, triggers) is read
from disk and never written by the Composer. What the app makes goes to the store: servers
added in the admin page (manifest, files and pins together), and scripts and triggers saved by
agents. When both have the same name, git wins. To move a Composer that wrote these as files,
run `composer import --dry-run`, then `composer import`, then restart. Each imported item moves
to `<plugins>.imported/`.

## Adding servers

Open `/admin`, paste a URL or a command, and the Composer works out what it is:
Streamable HTTP MCP, legacy SSE MCP, an OpenAPI API, or a stdio command such as
`npx -y @scope/server`. It asks for an API key or runs the OAuth sign-in (discovery,
dynamic client registration, PKCE), shows the tools with a suggested risk class, and pins
them when you save. A server whose sign-in expires shows *Sign in again*. Keys are stored
encrypted in the store, never in a file.

A call to an upstream may take 60 s; for a slow one, set `timeout: 120` (seconds) under
`upstream:` in its manifest.

**Sites with no API login** (Rappi, Splitwise) sign in through an adapter: a separate
program, reached at `COMPOSER_ADAPTER_<NAME>`, that gets the session from a person signing in
to the real site and hands it back. Composer stores it encrypted, keeping only the names the
manifest's `env` lists, and reconnects. Composer never reads the adapter's settings and links
none of its code: write your own with the protocol in [docs/adapters.md](docs/adapters.md).
Two exist:

- [composer-relay](https://github.com/amodelaweb/composer-relay): you sign in in your own
  browser and its extension hands the session over. Sites with bot checks trust it.
- [composer-browser](https://github.com/amodelaweb/composer-browser): a Chromium on the server,
  which you drive from the admin page. Nothing to install in your browser.

```yaml
name: splitwise
signin:
  adapter: relay                       # COMPOSER_ADAPTER_RELAY=http://127.0.0.1:8791
  start: https://secure.splitwise.com/login
  capture:
    SPLITWISE_COOKIE: { cookies: https://secure.splitwise.com }
    SPLITWISE_CSRF_TOKEN: { meta: csrf-token }
upstream:
  env: [SPLITWISE_COOKIE, SPLITWISE_CSRF_TOKEN]
  cli: [...]
```

For a tool that reads its session from a file, `files:` under `upstream:` writes it into a
home of the upstream's own (`COMPOSER_HOMES`, default `homes/<name>`), with `{{ NAME }}`
replaced by the secret: e.g. `files: { .rappi-config.json: '{"token": "{{ RAPPI_TOKEN }}"}' }`.

**Argument contract.** Calls are checked against the tool's schema before they reach the
upstream: a `null` for a field that does not accept one is dropped (zod upstreams refuse it),
and `minimum`, `maximum`, `minLength`, `maxLength`, `minItems` and `maxItems` are enforced, so
`limit: 500` fails at once with `limit must be at most 100 (got 500)`. The TypeScript the agent
reads carries the same limits as `@maximum` tags. When an upstream is stricter than its own
schema, say so once in the manifest and the TypeScript and the checks follow:

```yaml
contract:
  find-tasks:
    required: [workspaceId]
    properties: { limit: { maximum: 100 } }
```

Composer logs what a schema leaves out when it connects (a required field it does not declare,
a page size with no maximum, tools with no output schema). A `contract` is part of the
definition a pin approves, so changing it asks for review again.

### Warm connections

A server's connection starts on its first call and stays up. A run starts the servers its code
names (`notes.add(...)`) while its sandbox starts, and a scheduled trigger starts those of its
script a minute before its time, so a pipeline does not wait for them. A new session starts the servers its person's earlier runs
used in that workspace (remembered until the Composer restarts). A personal server
(one process per person) stops after 15 minutes unused (`COMPOSER_IDLE_SECS`); a shared one
stays up, since it may hold a login or a poll, unless its manifest sets `idle_secs: <seconds>`
(`0`: never). Each stopped connection starts again on the next call, and keeps its own jail,
secrets and network list. The server's **Connection** card shows whether yours is up and starts
or stops it; a shared connection is stopped by a full manager only.

Tool inputs are checked against the tool's input schema before the call goes out (a missing
required field or a wrong type comes back naming the field), and `search` lists tools that
declare their output ahead of ones whose results are only learned.

### When a server is down

Open the server on the Servers page: its row says why in a few words (`down: cannot run cargo`)
and its **Log** card shows how each start went (the last 10) and what the process printed on
stderr (the last 200 lines, each cut at 500 characters), including the egress shim's own
messages. Adding a server that fails to start, and Detect on a command, show the same output
under the error, so a workspace approver does not need the host's logs. The lines still go to
the Composer's stderr as before.

Every value the server may read (its variables, token, and the shared, workspace and global
values it can reach) is replaced by `***` before anything is stored or returned, as is
whatever follows `Bearer ` or `token=`, `password=`, `secret=`, `api_key=`; values shorter than
6 characters are left alone. On a server with personal credentials each person sees only their
own starts and output, never another person's, managers included. The log is in memory: it is
empty after the Composer restarts, until the server starts again.

Your own plugins live in `plugins/`, which this repo ignores: keep that folder in a
private repo. `composer add [todoist | ./folder | git-url#subdir]` installs a plugin from
the command line and shows what it will run before it does.

## Auth

Every request needs a bearer token. Each caller has scopes (`search`, `execute`,
`approve`) and sees only the tools it may use.

```yaml
# auth.yaml
resource: https://composer.example.com
tokens:                                   # `composer token create <name> --scopes a,b` prints these
  - { name: claude-code, hash: "sha256:…", scopes: [search, execute] }
oidc:                                     # Authentik, Keycloak, any OpenID issuer
  - name: authentik
    issuer: https://auth.example.com/application/o/composer/
    audience: [composer]
    scopes_claim: groups
    grants: { admins: [search, execute, approve] }
login:                                    # people sign in through that provider
  provider: authentik
  client_id: composer
  client_secret_env: COMPOSER_LOGIN_CLIENT_SECRET
```

With `login`, an MCP client needs only the URL (`https://composer.example.com/mcp`). The
Composer is the authorization server it finds: it registers the client itself (only
Claude's callbacks and loopback addresses are accepted), sends you to the provider to sign
in, and issues its own tokens (one hour, refreshed for 30 days). Your scopes come from the
provider, and every refresh asks the provider again, so access removed there ends within
the hour. The same login signs you in to `/admin`. Register `<resource>/oauth/callback` and
`<resource>/admin/oauth/callback` as redirect URIs on the provider's client, and allow it
refresh tokens (`offline_access`). Without `login`, MCP clients go to the providers
directly and need a preconfigured client.

### Workspaces

Teams share one Composer without seeing each other's work. There is one endpoint, `/mcp`:
who signs in decides the workspace, not the URL. Someone with a role in `default` (static
tokens, admins) works there, where the scopes above apply; anyone else works in the workspace
they belong to (their own home, if they have several). Only a workspace's members act in it:

```yaml
# auth.yaml
workspaces:
  research:
    members:
      - { group: lab, role: runner }              # a value of the provider's scopes claim
      - { user: "authentik:ana", role: approver }
      - { token: ci, role: viewer }
```

Roles: `viewer` (search), `runner` (search, execute), `approver` (runner, plus approve).
Membership is checked on every request, so a change applies at once.

**Organization admins** (`admins:` in `auth.yaml`, by `user`, `group` or `token`) run the
whole admin page and its **Workspaces** and **People** pages: they create workspaces and add
or remove members there, on top of `auth.yaml` (whose own entries change only in the file),
and see everyone who signed in, their roles and their personal sign-ins (never the values).

```yaml
admins:
  - { group: infra-admin }
```

- **Connections** are shared by grant: `workspaces: [default, research]` in a plugin's
  `manifest.yaml` (absent means `default` only). A workspace sees and calls only the
  connections granted to it.
- **Credentials** are shared by default. `credentials: personal` in a manifest makes each
  member sign in with their own account (the admin page's **My sign-ins**); their key or
  grant is used only for their calls and never falls back to a shared one.
- **Scripts and triggers** go in `scripts/<workspace>/` and `triggers/<workspace>/`; files
  at the top belong to `default`. Webhooks have no sign-in: each trigger gets a random public address, `/hooks/whk_<24 characters>`, shown in its listing, and its secret authenticates the call.
- **Memory, proposals, events and the run log** are kept per workspace. Only the
  workspace's approvers see and decide its proposals.
- **CLI:** `COMPOSER_WORKSPACE=research composer lint` (also `scripts` and `stats`). `proposals`,
  `approve` and `reject` act in the approver token's own workspace.

## Safety

- **Sandbox.** Each snippet runs in its own child process with an empty environment,
  under `sandbox-exec` (macOS) or bubblewrap (Linux): no network, no file writes, no
  secrets, and nothing to read but system programs and libraries (not the data
  directory, not your home). Without either the Composer refuses to start (`COMPOSER_UNSAFE_NO_SANDBOX=1`
  overrides that, for development only). Memory, JavaScript time, questions, parallel calls,
  waits and result size are capped by the deployment (`COMPOSER_RUN_*`, below); a run may ask
  for a longer `timeout` up to the deployment's maximum, and a saved script may carry its own.
  A run makes as many upstream calls as it needs (writes stay under each tool's hourly cap),
  several at once, so `Promise.all` really overlaps.
  Large arrays come back as `{count, items, truncated}`.
- **Plugin network.** Plugins reach the network only through the Composer's egress
  proxy. Their processes (`npx`, `uvx`, CLI tools, stdio servers, and commands probed when
  you add one) run in a jail: gVisor in the container image, bubblewrap on Linux without
  it, Seatbelt on macOS (`COMPOSER_PLUGIN_JAIL` picks one). The jail lets them reach only
  the proxy and hides the store, the other plugins' homes and the orchestrator's secrets
  (`/secrets`); each plugin keeps a home of its own under `COMPOSER_HOMES`. Their HTTP
  clients (OpenAPI, remote MCP) use the same proxy. `network:` under `upstream:` lists
  what a plugin may reach:

  ```yaml
  upstream:
    network: [api.rappi.com, "*.pythonhosted.org", pypi.org, git.example.com:9418]
  ```

  A name without a port allows 80 and 443; `*.` covers subdomains; `none` blocks
  everything. Without a list a plugin learns: any public host goes through and is
  recorded, and the server's Review panel in the admin page shows what it reached with a
  suggested list and an *Allow only these* button. `COMPOSER_NETWORK_DEFAULT=deny`
  gives plugins without a list no network.

  **Private network.** A server has no direct network, only the egress proxy: the
  equivalent of a private network behind NAT. Private addresses (loopback, LAN, link-local,
  CGNAT, unique-local IPv6) are refused to every server, however its `network:` list is
  written and whatever a name resolves to; only a `lan:` entry, which a full manager sets
  (admin page, or the manifest of a server kept in git), allows a host. Entries are like
  `network:` ones and need no `network:` line:

  ```yaml
  upstream:
    network: [api.example.com]
  lan: [nas.home, s3.lab:9000]
  ```

  A manifest with no `lan:` key at all (stored or in git before this existed) keeps reaching
  the hosts of its `network:` list, and the Composer logs a warning per such server at
  startup (`<server> reaches private hosts through its network list; set lan: explicitly`).
  To make one explicit, add `lan:` with those hosts (or `lan: []`); the admin page writes it
  out on the first change a full manager saves. A change by a workspace approver clears `lan`.
- **Server images.** A server that needs a runtime the Composer's image does not ship
  (a newer Node, another Python, a vendor's image) names it, and runs in it:

  ```yaml
  upstream:
    image: node:24-bookworm-slim        # its runtime
    command: npx
    args: [-y, "@thebriangao/totem@2.0.0", start]
  ```

  Without `command`, the image's own entrypoint runs (`image: ghcr.io/vendor/server:1.2`).
  The Composer pulls the image with `crane` once per digest into `COMPOSER_IMAGES`, and
  gVisor runs the server on that root filesystem with the image's environment, behind the
  same egress proxy and with the same home (gVisor only: other jails refuse it). The admin
  page's *Add a server* takes the image too, and probes the command inside it.
- **Login steps.** Some servers keep their own login state and rotate it (totem's WHOOP
  token file). `login:` turns a sign-in secret into that state, inside the server's jail
  and home, and runs again only when the secret changes, so it never sets a rotated login
  back:

  ```yaml
  signin: { adapter: relay, start: https://app.whoop.com, capture: { WHOOP_COOKIES: { cookies: https://app.whoop.com } } }
  upstream:
    image: node:24-bookworm-slim
    env: [WHOOP_COOKIES]
    login:
      input: "{{WHOOP_COOKIES}}"       # fed on stdin
      command: sh
      args: [-c, 'v=$(cat); c=$(printf "%s" "$v" | tr ";" "\n" | sed -n "s/^ *whoop-auth-refresh-token=//p"); [ -n "$c" ] || c="$v"; printf "%s\n" "$c" | npx -y @thebriangao/totem@2.0.0 auth --paste']
      help: Sign in to WHOOP, or paste the whoop-auth-refresh-token cookie from app.whoop.com.
    command: npx
    args: [-y, "@thebriangao/totem@2.0.0", start]
  ```

  On the admin page the server shows *Sign in* (the adapter) and a box to paste the value
  with `help` beside it; either one reconnects the server and runs its login. A failed
  login shows the tool's own last lines.
- **Pins.** A tool runs only if its definition matches `pins.json`; a changed definition
  is denied until it is pinned again (`composer pin` or the admin page).
- **Risk and autonomy.** Every tool has a class (`read`, `write-soft`, `write-hard`).
  Every pinned, classified tool runs on its own; writes are capped at 100 an hour per
  tool and ask once they pass it; a tool's card in the admin page can set 1 to 200, or 0 for no limit.
  The Servers view has the same setting for every server at once; a tool's own limit wins. A manifest can ask instead, per tool
  (`approve`, or `auto_when` an argument is on an allowlist) or per class
  (`defaults: { write-hard: approve }`), and `deny` never runs.
- **Approvals.** A held write returns `{status: "pending", proposalId}`. Approve it with
  `composer approve <id>`, in the chat (`COMPOSER_HOST_APPROVALS=1`), or in the
  `ui.approvals()` view. Approving runs the stored arguments exactly once. In the chat and
  the view you can also *always allow* the tool, or every write-soft tool of that
  server, in this workspace from then on. The admin page's Permissions view gives the same
  grants up front, before anything is held, and removes them. `composer grants` lists those and
  `composer revoke <id>` takes one back; a manifest `deny` still wins over any of them.

## Metrics

`composer stats` (or `{ stats(days: 7) }` in `search`) shows runs, latency, calls per tool,
estimated tokens, and `saveAsScript`: snippets sent three or more times, ranked by the
tokens they cost. `typeErrors` lists what was refused before running (`execute` and `save_script`),
with who hit each one; every refusal is also a WARN line in the server's output and, for
approvers, an entry in the admin page's runs. The log keeps sizes and hashes, never code or
results; a type error keeps its message with the quoted literals cut out.

## Extensions

An extension adds a protocol without rebuilding Composer, written in any language with gRPC.
Composer starts each program listed in `extensions/<name>.yaml`:

```yaml
name: echo
command: ./composer-echo   # relative to this file, or a full path
args: []
```

The program listens on the Unix socket in `COMPOSER_PLUGIN_SOCKET` and serves
`composer.plugins.v1` (`proto/composer/plugins/v1/plugin.proto`): a handshake naming its drivers
and the `upstream:` key each serves, then `Connect`, `Invoke` and `Close`. A plugin manifest then
uses that key like a built-in one (`upstream: { echo: { greeting: hello } }`). Its tools get
pins, risk classes, argument checks, approvals and the run log like any other. Composer restarts
an extension that exits, and connections reopen on their next call.

An extension runs as Composer's user with an empty environment (PATH, HOME, TMPDIR, its
socket and `COMPOSER_OUTBOX`, where it writes files it returns). It sees only the configuration and token of the plugins that use it, never the secret
store. Install only extensions you trust. The Go module `sdk/go` holds the generated API, and
`examples/extensions/go/echo` is a complete extension.

## Layout

Protocols live outside the core. `composer-sdk` holds the ports an extension implements
(`Driver`, `Session`, `Files`, `Asker`, `Detected`). `composer-extensions` holds the built-in
drivers and depends on the SDK alone. The core in `src/` picks the driver that accepts an
`upstream:` section and wraps every call with authorization, validation, approvals and the run
log. To add a protocol, write an extension (any language), or implement
`composer_sdk::Driver` in Rust and list it in `src/registry/drivers.rs`.

```
crates/
  composer-sdk/         extension ports: drivers, sessions, files, questions, detection, OAuth discovery
  composer-extensions/  built-in drivers: MCP (stdio, Streamable HTTP, SSE), OpenAPI, CLI; detection probes
  composer-plugin-host/ starts extensions and offers their drivers over composer.plugins.v1
proto/                  the extension API
sdk/go/                 the extension API for Go
examples/extensions/    a Go extension
src/
  server/        MCP tools (search, execute, connect), the GraphQL catalog, views
  admin.rs       admin page: detect, add, review and remove servers; secrets; sign-in
  registry/      connections, the driver list, argument checks, OAuth, install, the store of added plugins
  sandbox.rs     the child process and OS sandbox
  runtime/       QuickJS bridge: namespaces, questions, limits
  capabilities/  mail, calendar and tasks contracts and the fan-out
  scripts.rs     saved scripts; lint.rs and dts.rs check and type them
  policy/        pins, risk, autonomy, approvals
  auth.rs        tokens and OIDC; secrets.rs, the encrypted secret store
  issuer.rs      the OAuth server MCP clients sign in through (registration, tokens)
  judge.rs       small models for untrusted text: providers, schemas, answer checks
  events.rs      MCP Events: event types, cursors, poll and push delivery
  triggers.rs    schedules, webhooks and upstream events that run scripts
  memory/        SQLite (FTS5), files and in-memory stores
  telemetry/     run log and stats
official/        official plugins (Todoist, Gmail, S3), built into the binary
plugins/         your private plugins, scripts and auth.yaml (ignored)
```
