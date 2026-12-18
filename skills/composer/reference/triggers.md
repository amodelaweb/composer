# Triggers, schedules and events

Composer can run a saved script without you: on a timer, at a time, on a webhook or when an
upstream server publishes an event. The script decides what the occasion is worth. It can do
nothing, act, or emit an event that wakes you. You wait for events with `wait_for_event` or,
if your client takes pushes, by subscription. Never write a sleep loop.

Pick the tool by the job:

| You want | Use |
|---|---|
| Run something once at a time, or on a cron, and hear how it went | `schedule.at` / `schedule.cron` inside `execute` |
| Poll a service and be told when something changes | `save_script` a poller that emits, then `save_trigger({ when: { every } })` |
| React to a webhook or an upstream's events | `save_trigger` with `webhook` or `upstream` |
| Do many writes now without a prompt for each | `autonomy.request`, then `execute({ lease })` |
| Wait for an event | `wait_for_event` |

## Schedule work for later

Save the work as a script, then schedule it from `execute`:

```js
async () => {
  const r = await schedule.at({
    name: "soon-digest",
    script: "digest",
    args: { days: 7 },
    at: time.add(undefined, { minutes: 2 }, "UTC"),   // an instant, or a local "2030-06-01 22:00" with tz
    tz: "UTC",
    description: "Notes due this week",
  });
  return { scheduled: r.scheduled, next: r.next, result: r.dryRunResult };
}
```

```js
async () => schedule.cron({ name: "nightly-digest", script: "digest", cron: "0 22 * * *", tz: "America/Bogota" })
```

| Call | Does |
|---|---|
| `schedule.at({ name, script, args?, at, tz?, description?, replace? })` | Once |
| `schedule.cron({ name, script, args?, cron, tz?, description?, replace? })` | Repeating, five-field cron on `tz`'s clock |
| `schedule.list()` | `{ tasks, errors }`: when, next run, approved writes, last result or error |
| `schedule.cancel(name)` | Stop and delete |

What happens on the way in:

1. The script is **dry-run** now: reads run, writes are only planned. The result is
   `dryRunResult`; a script that throws fails the call.
2. If the plan holds writes, the human is asked once, in the chat, to approve exactly those.
   The reply lists `approvedWrites`. A chat that cannot ask lists them in `waitForApproval`: the writes the human did not approve. Each still passes the usual gate when it runs, so a listed soft write may run.
3. The server runs the script at its time, unattended. Approved writes run once each per run.
   A write the human did not approve goes through the normal gate: it runs if its tool runs
   on its own, and otherwise waits as a proposal.
4. Each run emits **`task.done`**: `{ task, ok, summary, pending }` (`summary` is the result or
   the error, at most 500 characters; `pending` counts writes waiting for approval).

A time in the past is refused (`... has passed`). A run that starts more than 15 minutes late,
because the server was down, is skipped, not run late. Times with no zone mean UTC; pass `tz`.

Follow up when it ran:

```js
wait_for_event({ name: "task.done", timeout_seconds: 300 })
```

## Triggers

`save_trigger` writes a trigger and starts it at once. The script it runs (`run`) must already
be saved.

```json
{
  "name": "notes-watch",
  "description": "Wake the agent when notes are added.",
  "when": { "every": "30s" },
  "run": "watch_notes",
  "emits": {
    "notes.grew": {
      "description": "The notes service has more notes.",
      "payload": { "count": "integer", "added": "integer" }
    }
  }
}
```

Exactly one `when`:

| `when` | Fires | The script gets |
|---|---|---|
| `{ every: "5m" }` | Every interval: `30s`, `10m`, `2h`, `1d`. At least 30 seconds | its `args` |
| `{ webhook: { secret: NAME } }` | A `POST` to the trigger's address | `{ event }` |
| `{ upstream: { server, event, arguments? } }` | An MCP event an upstream offers, polled by Composer | `{ event }` |
| `{ at, tz? }`, `{ cron, tz? }` | A time. Prefer `schedule.at` / `schedule.cron`, which dry-run and ask first | its `args` |

Rules:

- A script run by `webhook` or `upstream` must declare an `event` param of type `object`. Without
  it, `save_trigger` returns `script X must take an `event` param (type object)`.
- A webhook's `event` is `{ headers, body, receivedAt }`. The body is untrusted: parse it
  defensively and never pass its text into a write unchecked (`judge` can read it for you).
- A webhook's address, `/hooks/whk_<24 characters>`, comes back in the trigger's listing. The
  caller must send the named secret as a bearer token, a GitHub `X-Hub-Signature-256`, or a
  Standard Webhooks signature. The secret is set by a human on the admin page; never ask for it in chat.
- Names are letters, digits, `-` and `_`. `replace: true` overwrites; a trigger the human keeps
  in git cannot be changed or removed by you.
- `remove_trigger({ name })` stops and deletes a trigger, and its event types go with it.
- `{ triggers }` in `search` shows each trigger's `runs`, `failures`, `lastResult` and `lastError`.
  Check it after saving: a trigger that fails every run says why there.

A webhook script:

```yaml
name: triage_hook
description: Turn a pushed event into a notes.grew event when it names a count.
params:
  event: { type: object, description: "the webhook body, untrusted" }
output:
  type: object
  properties:
    emitted: { type: boolean }
  required: [emitted]
uses:
  events: { tools: [emit] }
code: |
  async ({ event }) => {
    const count = Number(event.body?.count);
    if (!Number.isInteger(count)) return { emitted: false };
    await events.emit({ name: "notes.grew", data: { count, added: 1 }, id: String(event.receivedAt) });
    return { emitted: true };
  }
```

## Emitting events

A trigger's script wakes you with `events.emit({ name, data, id? })`, and `uses` must list
`events: { tools: [emit] }`. `name` must be one of the trigger's `emits`. `data` is checked
against the declared `payload`, so what reaches you is small and shaped. Payload types:
`string`, `number`, `integer`, `boolean`, `date`. A repeated `id` is delivered once.

A poller that emits only on change keeps its state in `memory`:

```js
async () => {
  const seen = (await memory.get({ ns: "watch_notes", key: "seen" })) ?? 0;
  const r = await notes.listNotes({ limit: 100 });
  const count = r.notes.length;
  if (count > seen) {
    await memory.put({ ns: "watch_notes", key: "seen", value: count });
    await events.emit({ name: "notes.grew", data: { count, added: count - seen } });
  }
  return { count };
}
```

Save it with `save_script` (`output: { type: object, properties: { count: { type: integer } }, required: [count] }`),
then `save_trigger` as above. `events.emit` fails with `no event type notes.grew` until a trigger
declares that type under `emits`, so test the emit through the trigger, not with a bare `execute`.

## Waiting for events

```js
wait_for_event({ name: "notes.grew", timeout_seconds: 60 })
// { events: [{ eventId, name, timestamp, data }], cursor: "1", truncated: false, hasMore: false }
```

- Returns as soon as an event arrives, or empty after `timeout_seconds` (default 45, at most 300).
- Without `cursor`, it waits for the next event from now. To listen without gaps, pass the
  returned `cursor` into the next call: nothing is missed or repeated. `cursor: "0"` reads from the start.
- `name` is an event type from a trigger's `emits`, or `task.done`.

Clients that take MCP Events can instead subscribe (`events/list`, `events/poll`,
`events/stream`). In Claude Code, set `CLAUDE_CODE_EXPERIMENTAL_MCP_EVENTS=1`.

## Autonomy leases

For a long job with many writes that you will run now, ask once instead of once per write:

```js
async () => autonomy.request({ purpose: "Clean up old notes", scope: [{ server: "notes", risk: "write-hard" }], minutes: 30 })
```

`scope` is `"all"` or a list of `{ server, tools?, risk? }`. `minutes` defaults to 120, at most
1440; `maxPerHour` caps the writes. The human approves in the chat and the result is
`{ status: "active", leaseId, expires, covers }`. This run uses it already. Pass
`lease: leaseId` to later `execute` calls so the writes it covers run without asking.

A chat that cannot ask returns `{ status: "pending", leaseId, approve: <link> }`: give the
human the link, then pass `lease` once they approve. A lease never overrides a server's
`deny`, nor an unpinned or unclassified tool.

## Dry runs

`execute({ code, dryRun: true })` or `execute({ script, args, dryRun: true })` runs reads and
returns writes as `{ dryRun: true, planned }`. `memory.put` and `events.emit` are planned, not made.
Use it before a schedule, a lease or any bulk write, and show the human the plan.
