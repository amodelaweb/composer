# Workspaces, sign-ins and what you can see

A Composer serves several teams and people from one address. You never pick a workspace.

## One endpoint, one workspace

There is one MCP endpoint, `/mcp`. Who signed in decides the workspace, not the URL:

- Someone with a role in `default` (a static token, an admin) works in `default`.
- Anyone else works in the workspace they belong to; their own home, if they have several.

Membership is checked on every request, so a change applies at once. If you cannot see a tool
a colleague can, you are probably in a different workspace; do not look for another URL.

## What belongs to a workspace

| Per workspace | Notes |
|---|---|
| Connections | Granted by the server's manifest (`workspaces: [default, research]`; absent means `default` only). You see and call only the connections granted to yours |
| Scripts and triggers | `save_script` and `save_trigger` write to yours. Another workspace cannot see them, and a script cannot call another workspace's |
| Memory, events, proposals, the run log | Kept apart. `memory` in one workspace is empty in another. `wait_for_event` listens in yours |
| Flows | Which servers' data may reach which (see `writes.md`) |

Names, counts and leases you do not manage are not shown.

## Roles and scopes

| Role | Scopes | Can |
|---|---|---|
| `viewer` | `search` | Search, `wait_for_event`, read the catalog |
| `runner` | `search`, `execute` | And `execute`, `save_script`, `save_trigger`, `remove_trigger` |
| `approver` | `search`, `execute`, `approve` | And approve or reject proposals |

A call outside your scopes fails with a message such as `token:dev lacks the approve scope`.
Report it; do not search for a different tool that does the same thing.

Organization admins also run the whole admin page and its Workspaces and People pages. You
cannot do any of this from the chat.

## Credentials: shared and personal

- **Shared** (the default): one key or sign-in for the server; everyone who may use the
  connection uses it.
- **Personal** (`credentials: personal` in the manifest): each member signs in with their own
  account on the admin page's **My sign-ins**. A call uses the caller's own key or grant,
  never a shared one and never someone else's. A personal server's result shapes are not
  learned across people.

What this means for you:

- If a call to a server fails with a sign-in problem, run `connect({ server: "<name>" })`. It
  returns a link: `signin=` for a personal server or an expired login, otherwise the server's
  page. Give it to the human and wait; do not ask for a key in the chat.
- `connect({})` lists every server that needs a human and why: `sign-in expired`, `needs
  <NAME>`, `down: <reason>`, or `<n> tools to review`. Start there when many tools fail.
- `connect({ add: "https://example.com/mcp" })` returns a link that opens the admin page with the
  server filled in. The human finishes the keys, the sign-in and the review of its tools.
- A trigger or a schedule runs as nobody. A personal server refuses it rather than lend
  anyone's sign-in. Do not build unattended work on a personal server; use a shared one, or
  run it yourself while the person is present.

## The admin page

`/admin` is where a human does what you cannot: add and remove servers, enter keys, run OAuth
sign-ins, review and pin tools and set their risk class, edit tags, grant servers to
workspaces, set flows, manage secrets, approve proposals and leases. You reach it only by
handing the human a link from `connect`, or through the proposal and lease flows. The same
login that signs an MCP client in signs a person in to the page.

## Seeing what is there

```graphql
{ upstreams { name connected error toolCount } }
{ tags { name count description } }
{ tools(tag: "read") { name summary risk } }
{ scripts { name signature enabled } }
{ proposals(status: "pending") { id tool reason } }
{ triggers }
{ stats(days: 7) }
```

- `connected: false` with an `error` means the server is down or needs a human: `connect`.
- A tool you expect is missing: it is not granted to your workspace, it is not pinned, or the
  server is down. `upstreams` and `connect({})` tell you which.
- `tags` narrow a big catalog step by step: `{ tags { name count description } }`, then
  `{ tools(tag: "...") { name summary } }`, then the TypeScript of the few you need.
- `stats` shows runs, latency, calls per tool, and `saveAsScript`: snippets you sent three or
  more times, ranked by the tokens they cost. Save those as scripts.
