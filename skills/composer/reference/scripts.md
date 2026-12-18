# Scripts

A saved script is a named, typed function. Later runs send `execute({ script, args })` and no
code, so repeat work costs a name and a few arguments. Other scripts and agents call it as
`scripts.<name>(args)` with the same types.

Two ways to make one:

- **`save_script`** (you). The Composer typechecks and lints it, then keeps it in its store.
  `replace: true` overwrites a script of the same name.
- **A file** (the human, in git): `scripts/<workspace>/<name>.yaml`, or `scripts/<name>.yaml`
  for the `default` workspace. Files are read-only to you. When a file and a saved script
  share a name, the file wins, and `save_script` refuses to touch it.

## Format

```yaml
name: soon
description: Notes due within a number of days, soonest first.
tags: [notes]
uses:
  notes: { version: "1.2", tools: [listNotes] }
params:
  days: { type: integer, description: "how many days ahead to look", optional: true }
output:
  type: array
  items:
    type: object
    properties:
      id: { type: string }
      title: { type: string }
      daysLeft: { type: integer }
    required: [id, title, daysLeft]
code: |
  async ({ days = 7 }) => {
    const r = await notes.listNotes({ limit: 100 });
    const now = Date.now();
    return r.notes
      .flatMap((n) => (n.due ? [{ id: n.id, title: n.title, daysLeft: Math.round((new Date(n.due).getTime() - now) / 86_400_000) }] : []))
      .filter((n) => n.daysLeft <= days)
      .sort((a, b) => a.daysLeft - b.daysLeft);
  }
```

| Field | Meaning |
|---|---|
| `name` | Letters, digits and `_`, starting with a letter. `search`, `execute` and `decide_proposal` are reserved |
| `description` | What it does. `find` ranks scripts by it: write it for the next agent |
| `code` | One function expression taking one object argument: `async ({ days }) => { ... }` |
| `params` | Flat arguments: name to `{ type, description?, optional?, enum? }`. Types: `string`, `integer`, `number`, `boolean`, `array`, `object` |
| `input` | A JSON Schema for the one object argument, for nested or array-of-object arguments. Give `params` or `input`, never both |
| `output` | A JSON Schema of the return value. Required by `save_script`; a file without one gets a warning |
| `uses` | Allowlist of upstreams: name to `{ version?, tools: [...] }`. A run can call nothing else |
| `scripts` | Names of other saved scripts it calls |
| `tool` | `true` also lists it as its own MCP tool. Costs its definition in every request; leave it off |
| `tags` | Lower-case words for discovery, such as `finance` |
| `timeout` | Seconds of JavaScript each run may take |
| `enabled` | `false` hides and disables it |

`save_script` takes the same fields as arguments (`params`, `input`, `output`, `uses`, `tags`,
`tool`, `timeout`, `replace`). Leave `uses` out and it is read from the calls in the code.
Pass it yourself when you want a `version`: without one, lint warns that the script "may change
under the script".

## Params and input

Flat arguments go in `params`:

```yaml
params:
  title: { type: string }
  amount: { type: string, optional: true }
  kind: { type: string, enum: [exam, grades], optional: true }
```

Nested arguments need `input`:

```yaml
input:
  type: object
  properties:
    ids: { type: array, items: { type: string } }
  required: [ids]
```

Arguments are checked on every call, also from another script: wrong type, a missing
required argument or an unknown argument fails before the code runs. Optional arguments
arrive as `undefined`; give them a default in the destructuring: `async ({ days = 7 }) => ...`.

## Output

`output` is what callers see as a TypeScript type, and what every run is checked against.
Return exactly that shape or the run fails where it was produced:

```
type error at code line 1: Type '() => Promise<{ count: number; }>' is not assignable to type '(args: {}) => Promise<{ n: number; }> | { n: number; }'.
```

- Mark fields `required` when your code always sets them; unmarked fields become optional in
  the caller's type, so `r.id` is `string | undefined`.
- `{}` allows anything, and callers get `any`. Prefer a real schema.
- A write that waits for approval returns `{ status: "pending", proposalId }`. If your script
  can pass that through, allow it in `output`. Scripts that use `verify` return
  `verified: false` instead, which is simpler.

## Scripts that write

A script that calls a write tool must return proof of the write. Its `output` needs
`verified: boolean`, built from `verify({ write, read })`:

```yaml
name: remember
description: Add a note and read it back; reports done only when the read-back finds it.
uses:
  notes: { version: "1.2", tools: [addNote, getNote] }
params:
  title: { type: string }
  amount: { type: string, optional: true }
output:
  type: object
  properties:
    id: { type: string }
    verified: { type: boolean }
  required: [verified]
code: |
  async ({ title, amount }) => {
    const done = await verify({
      write: () => notes.addNote({ title, amount: amount ?? "0" }),
      read: (w) => notes.getNote({ id: w.id }),
      check: (r, w) => r.note?.id === w.id,
      ids: (w) => [w.id],
    });
    return { id: done.ids[0], verified: done.verified };
  }
```

Lint says `warn remember: notes.addNote is write-soft: runs of this script may wait for approval`.
That is expected: writes inside scripts pass the same gate as everywhere else.

## Calling one script from another

List the callee under `scripts`, call it as `scripts.<name>`:

```yaml
name: digest
description: One line per note due this week.
scripts: [soon]
input:
  type: object
  properties:
    days: { type: integer }
  additionalProperties: false
output:
  type: object
  properties:
    lines: { type: array, items: { type: string } }
  required: [lines]
code: |
  async ({ days }) => {
    const due = await scripts.soon({ days: days ?? 7 });
    return { lines: due.map((n) => `${n.title}: ${n.daysLeft}d`) };
  }
```

`due` is typed from `soon`'s `output`; a call checks its argument and its result at run time.
A script may call only the upstream tools declared by itself and by the scripts it calls.
A missing callee, or a disabled one, is a lint error.

## `uses`

```yaml
uses:
  notes: { version: "1.2", tools: [listNotes, getNote] }
  mail: { tools: [list] }          # a capability: the verbs, not tool names
  events: { tools: [emit] }        # to wake agents from a trigger's script
  judge: { tools: [classify] }     # small-model reads of untrusted text
```

- Tool names are written as snippets call them (`listNotes`); upstream names (`list-notes`) work too.
- `version: "1.2"` matches `1.2` and `1.2.x`, not `1.20`. A connected server that no longer
  matches fails the script fast, with `needs notes 9, connected is 1.2.0`.
- Capabilities (`mail`, `calendar`, `tasks`) and `judge` and `events` need no version.

## Lint

`composer lint` (and `save_script`, before it saves) checks each script against what is
connected now: it compiles, `uses` match real tools, every call is declared, the code
typechecks against the tools' types, and the return value fits `output`.

```
composer lint              # every script in this workspace
composer lint soon digest  # only these
```

`COMPOSER_WORKSPACE=<name>` picks the workspace. Scripts the human keeps in git get the same
report. These are the messages and what to do:

| Message | Fix |
|---|---|
| `calls notes.listNotes but does not declare it in uses; the run would be denied` | Add `listNotes` to `uses.notes.tools` |
| `declares notes.listNotes in uses but never calls it` (warning) | Remove it from `uses` |
| `calls scripts.soon but does not list it in scripts` | Add `soon` to `scripts` |
| `calls events.emit but does not declare it in uses.events` | Add `events: { tools: [emit] }` |
| `writes (notes.addNote) but its output has no verified: boolean` | Use `verify`, add `verified` to `output` |
| `needs notes 9, connected is 1.2.0` | Update `version`, or re-read the tools against the new server |
| `type error at code line N: ...` | Fix the code: see `typing.md` |
| `no output type; callers get any and its result is not checked` (warning) | Add `output` |
| `param days is never used in the code` (warning) | Use it or drop it |
| `no description; the agent finds scripts by it` (warning) | Write one |
| `uses notes without a version; it may change under the script` (warning) | Add `version` |
| `script <name> exists; pass replace: true to overwrite it` | Pass `replace: true` if you mean to replace |
| `script <name> is kept in git; change it there` | Tell the human; you cannot edit it |

An error stops `save_script`: nothing is saved and an earlier version stays. Warnings are
returned in `problems` and the script is saved.

## Run, test, change

```js
execute({ script: "soon", args: { days: 30 } })
execute({ script: "remember", args: { title: "Stretch" }, dryRun: true })   // plans the write
```

Find scripts with `search({ query: "notes due soon" })` or `{ scripts { name signature } }`.
Change a saved script by calling `save_script` again with `replace: true`: a script is
re-read on every run, so no restart is needed.

## Triggers need a particular shape

A script run by a webhook or an upstream-event trigger must take an `event` param of type
`object`. See `triggers.md`.
