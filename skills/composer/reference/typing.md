# Typing

Composer typechecks every `execute` snippet, every `save_script` and every `composer lint`
run with TypeScript, in strict mode, against declarations generated from the connected
tools' live schemas. A type error comes back with `type errors, so nothing ran`: no call was
made. The reply lists each error, then a `How to fix:` section with a hint per kind of error.
Each error means the code disagrees with a tool. Change the code.

## How the checks work

- Your function is checked as JavaScript with `strict` on. `catch (e) { e.message }` is fine,
  untyped helper parameters are fine, and `[]` grows its type as you push.
- Calls, arguments, `null` and `undefined` are checked strictly.
- Argument types come from each tool's input schema. Result types come from its output
  schema. Optional fields are `T | undefined`.
- Schema limits show up as `@minimum`, `@maximum`, `@maxLength` and `@maxItems` tags on the
  field. They are enforced when the call is made, even when the type says `number`.
- A tool whose server declares no output type is `any` the first time. After it has run once,
  `search` shows the shape its results had, marked "Not declared by the server". Run it with
  `return result` to see the real shape, then search again.
- Line numbers in an error count from the first line of your code.

Read a tool's types before using it:

```js
search({ query: "notes.listNotes" })
```

```ts
notes.listNotes(args?: notes.listNotesInput): Promise<notes.listNotesOutput>;
// listNotesOutput: { next?: string; notes: Array<{ amount: string; due?: string; id: string; tags?: string[]; title: string }> }
```

`amount` is a `string`, `due` may be absent, `next` may be absent. Everything below follows
from reading that.

## Errors and fixes

### Numbers held in strings

```
type error at code line 3: No overload matches this call.
```

```js
// wrong: sums strings
r.notes.reduce((sum, n) => sum + n.amount, 0)
// right
r.notes.reduce((sum, n) => sum + Number(n.amount), 0)
```

Also `Number(x)` before `Math.round`, `toFixed`, comparisons with `<` and `>`, and before
passing a value to a tool whose argument is a `number`. Going the other way, a tool that takes
`amount: string` rejects a number:

```
type error at code line 2: Type 'number' is not assignable to type 'string'.
```

Fix: `amount: String(total)`.

### Date arithmetic

```
The left-hand side of an arithmetic operation must be of type 'any', 'number', 'bigint' or an enum type.
```

```js
// wrong
(new Date(n.due) - new Date()) / 86400000
// right
(new Date(n.due).getTime() - Date.now()) / 86_400_000
```

For anything on a particular clock (today in a zone, 9am tomorrow, a weekday) use `time`, not
`Date`: the sandbox has no `Intl`, and `Date` and `toLocaleString` ignore time zones:

```js
const tz = "America/Bogota";
const today = time.zoned(undefined, tz).date;                    // "2030-06-01"
const at9 = time.at(`${today} 09:00`, tz);                       // an ISO instant in UTC
const next = time.add(at9, { days: 1 }, tz);                     // a day stays a day across DST
time.format(undefined, tz, "%a %d %b %H:%M");                    // strftime
time.startOf(undefined, "week", tz);                             // week starts Monday
```

Pass `undefined` for "now". Instants come back as ISO strings in UTC.

### Possibly undefined

```
'n.due' is possibly 'undefined'.
'r.note' is possibly 'undefined'.
'r.next' is possibly 'undefined'.
```

```js
n.due?.slice(0, 10)                       // value or undefined
n.due ?? "none"                           // with a default
const note = r.note; if (!note) return { found: false };   // check, then use note
(n.tags ?? []).includes("home")           // arrays that may be absent
```

Check once, bind the value to a `const`, and use the `const`.

### A field that does not exist

```
Property 'owner' does not exist on type '{ amount: string; due?: string | undefined; id: string; ... }'.
```

The type lists every field the tool returns. Do not invent one. If you need data the result
lacks, it is in another tool: search for it. If the tool declares no output type, run it once
and return the whole result, then search again for the learned shape.

### A value that may be missing, passed to a tool

```
Argument of type 'string | undefined' is not assignable to parameter of type 'string'.
```

```js
for (const n of r.notes) {
  if (!n.due) continue;          // from here on, n.due is a string
  // pass n.due
}
```

Do the same with `null`. To leave an optional argument out, pass `undefined`, not `null`.

### Several shapes

A result can be one of several shapes, and `.catch((e) => ({ error: e.message }))` adds one
more. Reading a field that any shape has is allowed and gives `undefined` on the others, so
check which you got:

```js
const r = await notes.listNotes({}).catch((e) => ({ error: e.message }));
if ("error" in r) return { failed: r.error };
return r.notes.length;
```

### Cannot find name: `run`, `search`, `execute`

These are tools you call, not functions inside `code`. In code, call `<namespace>.<tool>(...)`
or `scripts.<name>(...)`.

### Cannot find name: `fetch`, `require`, `import`, `Intl`, `process`

```
Cannot find name 'fetch'.
Cannot find name 'fs'. Do you need to install type definitions for node? ...
Intl is not defined
```

The sandbox is not Node and has no network. Ignore the `npm i @types/node` hint: there is
nothing to install. `Intl` type-checks but is absent at runtime. Replace each with a helper:

| You reach for | Use |
|---|---|
| `fetch(url)` | an upstream tool on the right server; `search` for one. Ask the human to `connect` a server if none exists |
| `import` / `require` | nothing: the helpers are globals |
| `Intl.DateTimeFormat`, `toLocaleString` | `time.format(at, tz, "%a %d %b")` |
| a retry loop with `setTimeout` | `retry(fn, { tries, delayMs })` |
| a `while (cursor)` paging loop | `paginate(page, { items, next })` |
| a read-after-write check | `verify({ write, read })` |

`sleep(ms)` and `setTimeout` exist. Use them only to wait for something to happen, never to
space calls out; for waiting on events see `triggers.md`.

### Argument errors

```
Property 'title' is missing in type '{ amount: string; }' but required in type 'addNoteInput'.
Type 'number' is not assignable to type 'string'.
```

Add the required field or fix its type. Required fields have no `?` in the interface. An
argument over a documented limit fails at call time instead:

```
notes.listNotes: limit must be at most 100 (got 500)
```

Lower it, or use `paginate`.

### Results that look different at run time

A write that waits for approval returns `{ status: "pending", proposalId, reason }`, not the
tool's declared output, though the type says otherwise. Check before reading its fields. Using
`verify` handles it. See `writes.md`.

## Helpers and their types

| Helper | Signature |
|---|---|
| `time.zoned(at, tz)` | `{ iso, date, time, weekday, offset, tz, epochMs }` |
| `time.at(local, tz)` | ISO instant of a local `"2030-06-01 09:00"` or `"2030-06-01"` |
| `time.add(at, span, tz)` | ISO instant; `span` has `years`, `months`, `weeks`, `days`, `hours`, `minutes` |
| `time.startOf(at, "day" \| "week" \| "month", tz)` | ISO instant |
| `time.format(at, tz, fmt?)` | strftime string; default `"%Y-%m-%d %H:%M"` |
| `pick(value, fields)` | keeps dotted paths of an object, or of each item of an array |
| `retry(fn, { tries = 3, delayMs = 500, factor = 2 })` | result of `fn`, after retries |
| `paginate(page, { items, next, max = 1000, pages = 100 })` | all rows |
| `verify({ write, read, check?, ids? })` | `{ changed, ids, readBack, verified }` |

`at` is an ISO string with `Z` or an offset, epoch milliseconds, or a `Date`; `undefined` is now.

## When the type really is wrong

Types come from what the server declares. If a result field a tool provably returns is
missing from its type, or a field is typed required but arrives empty, say so to the human:
the fix is a `contract` entry on the server's manifest or a corrected schema upstream, not a
workaround in your code. Never hide the mismatch by removing the check.
