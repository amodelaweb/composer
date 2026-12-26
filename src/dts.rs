//! TypeScript declarations for everything a snippet can call, generated from the live tool
//! schemas. The agent can read them instead of JSON schemas, and `composer lint` typechecks
//! saved scripts against them, as Cloudflare's Code Mode does with its generated API.

use serde_json::Value;

use crate::{
    registry::{Registry, js_name},
    scripts::Script,
};

const MAX_DEPTH: usize = 6;

/// Globals every snippet has, besides the upstream namespaces and scripts.
pub const PRELUDE: &str = r#"declare const console: { log(...a: unknown[]): void; info(...a: unknown[]): void; warn(...a: unknown[]): void; error(...a: unknown[]): void };
type View = { $view: Record<string, unknown> };
type MemoryItem = { ns: string; key: string; value: any; updatedAt: number };
/** The Composer's own store. Namespaces: a-z 0-9 _ . : - ; values up to 256 KB of JSON (larger: files.put, or split across keys). */
declare const memory: {
  get(args: { ns: string; key: string }): Promise<any>;
  put(args: { ns: string; key: string; value: unknown }): Promise<{ saved: true }>;
  delete(args: { ns: string; key: string }): Promise<{ deleted: boolean }>;
  list(args: { ns: string; prefix?: string; limit?: number }): Promise<MemoryItem[]>;
  search(args: { query: string; ns?: string; limit?: number }): Promise<MemoryItem[]>;
};
type JudgeField =
  | "string" | "number" | "integer" | "boolean" | "date"
  | { type?: "string" | "number" | "integer" | "boolean" | "date"; enum?: string[]; optional?: boolean; description?: string };
/** A small model (models.yaml) reads untrusted text and answers only in the shape asked for. */
declare const judge: {
  classify<L extends string>(args: { text: string; labels: L[]; instructions?: string; model?: string }): Promise<{ label: L }>;
  extract(args: { text: string; fields: Record<string, JudgeField>; instructions?: string; model?: string }): Promise<Record<string, any>>;
};
/** Wakes agents subscribed to an event type a trigger declares under `emits`; `data` must fit its payload. */
declare const events: {
  emit(args: { name: string; data: Record<string, unknown>; id?: string }): Promise<{ emitted: boolean }>;
};
/** A file in the file store: its id (`f_...`), or what `files.*` or a tool that returned a file gave back. Its bytes never reach the script. */
type FileHandle = string | { id: string };
/** Waits `ms` milliseconds (at most 300 s at a time and 3600 s per run by default), e.g. for a message to arrive. `setTimeout` works too. */
declare function sleep(ms: number): Promise<void>;
type ScheduleArgs = { name: string; script: string; args?: Record<string, unknown>; tz?: string; description?: string; replace?: boolean };
/** Leaves a saved script for the server to run later, unattended. It is dry-run first; the human approves the writes it plans (in the chat), and only exactly those run without asking. Each run emits a `task.done` event (task, ok, summary, pending): wait_for_event({ name: "task.done" }) to follow up. `waitForApproval` lists the planned writes the human did not approve; each still passes the usual gate when it runs, so a listed soft write may run. */
declare const schedule: {
  /** Once: an instant ("2026-12-19T03:00:00Z") or a local time ("2026-12-18 22:00") in `tz`. */
  at(args: ScheduleArgs & { at: string }): Promise<{ scheduled: string; next: string; local: string; approvedWrites: unknown[]; waitForApproval: unknown[]; dryRunResult: unknown }>;
  /** Repeating: five-field cron ("0 22 * * *") on `tz`'s clock. */
  cron(args: ScheduleArgs & { cron: string }): Promise<{ scheduled: string; next: string; local: string; approvedWrites: unknown[]; waitForApproval: unknown[]; dryRunResult: unknown }>;
  cancel(name: string): Promise<{ cancelled: string }>;
  /** Scheduled tasks: when, next run, approved writes, last result or error. */
  list(): Promise<{ tasks: any[]; errors: string[] }>;
};
/** Asks the human once, in the chat, to let this task's writes run without asking (until `minutes`, default 120, max 1440, are up). `scope` is "all" or which servers, tools or risk classes. Pass the leaseId to later execute calls (`lease`); this run uses it already. A server's deny, and unpinned or unclassified tools, still refuse. */
declare const autonomy: {
  request(args: { purpose: string; scope?: "all" | { server: string; tools?: string[]; risk?: "write-soft" | "write-hard" }[]; minutes?: number; maxPerHour?: number }): Promise<{ status: "active" | "pending"; leaseId: string; expires?: number; covers?: string; approve?: string; next: string }>;
};
declare function setTimeout(fn: (...args: any[]) => void, ms?: number, ...args: any[]): number;
declare function clearTimeout(id?: number): void;
/** An instant: an ISO string with Z or an offset, epoch milliseconds, or a Date. */
type Instant = string | number | Date;
/** Time zones (the sandbox has no Intl). Instants come back as ISO strings in UTC; leave `at` undefined for now. */
declare const time: {
  /** What an instant is on a zone's clock. */
  zoned(at: Instant | undefined, tz: string): { iso: string; date: string; time: string; weekday: string; offset: string; tz: string; epochMs: number };
  /** The instant of a local date and time ("2026-12-18 09:00" or "2026-12-18") in a zone. */
  at(local: string, tz: string): string;
  /** Adds calendar time on the zone's clock: a day stays a day across a DST change. */
  add(at: Instant | undefined, span: { years?: number; months?: number; weeks?: number; days?: number; hours?: number; minutes?: number }, tz: string): string;
  /** The start of the day, week (from Monday) or month on the zone's clock. */
  startOf(at: Instant | undefined, unit: "day" | "week" | "month", tz: string): string;
  /** strftime, e.g. "%a %d %b %H:%M" (the default is "%Y-%m-%d %H:%M"). */
  format(at: Instant | undefined, tz: string, format?: string): string;
};
/** Keeps only `fields` (dotted paths like "due.date") of an object, or of each item of an array. */
/** A file the Composer keeps for you (`files.uploadUrl` to receive one from the user or the shell, `files.put`/`fetch` from a script). `scope`: "session" (this MCP session when the client keeps one, else yours alone; hours), "user" (you, days; default) or "workspace" (everyone in it, until deleted). Bytes never pass through the model: read them with `text`, stream them with `downloadUrl`, or send them on with `putTo`. */
type FileInfo = { id: string; name: string; mime: string; size: number; sha256: string; scope: "session" | "user" | "workspace"; createdAt: number; expiresAt: number | null };
type FileOpts = { scope?: "session" | "user" | "workspace"; ttlMinutes?: number; mime?: string };
declare const files: {
  /** A one-use URL (15 min) to push a file to: `curl -T path 'url'`. The file's `id` is known now and works once the upload ends. */
  uploadUrl(args: { name: string } & FileOpts): Promise<{ id: string; url: string; curl: string; note: string }>;
  /** Stores bytes you hold (max ~25 MB in a sandbox; use `fetch` or `uploadUrl` for more). */
  put(args: { name: string; base64?: string; text?: string } & FileOpts): Promise<FileInfo>;
  /** Downloads a public http(s) URL into a file (no redirects; private addresses refused). */
  fetch(args: { url: string; name?: string; headers?: Record<string, string> } & FileOpts): Promise<FileInfo>;
  list(): Promise<FileInfo[]>;
  get(args: { id: string }): Promise<FileInfo>;
  delete(args: { id: string }): Promise<{ deleted: true }>;
  /** A URL that streams the file from the Composer (default 15 min, at most 24 h): `curl -o name 'url'`. */
  downloadUrl(args: { id: string; ttlMinutes?: number }): Promise<{ url: string; curl: string; expiresInMinutes: number }>;
  /** The file as text; a PDF is extracted. `maxChars` defaults to 20000. */
  text(args: { id: string; maxChars?: number }): Promise<{ text: string; chars: number; truncated: boolean; name: string; mime: string }>;
  /** The bytes of a file up to 1 MB, base64. */
  read(args: { id: string }): Promise<{ base64: string; name: string; mime: string }>;
  /** Sends a file to an allowed host (a presigned S3 URL): only when the operator listed it in COMPOSER_FILES_PUT_HOSTS. */
  putTo(args: { id: string; url: string; method?: "PUT" | "POST"; headers?: Record<string, string> }): Promise<{ status: number; bytes: number; body: string }>;
};
declare function pick(value: unknown, fields: string[]): any;
/** Calls `fn` until it succeeds, at most `tries` (3) times, waiting `delayMs` (500) times `factor` (2) more each retry. */
declare function retry<T>(fn: (attempt: number) => Promise<T> | T, opts?: { tries?: number; delayMs?: number; factor?: number }): Promise<T>;
/** Proof of a write: makes it, reads back what changed, and says whether the read-back confirms it (by default: it found something). A write waiting for approval, or planned in a dry run, is not verified. Scripts that write return this. */
declare function verify<W, R>(step: { write: () => Promise<W>; read: (changed: W) => Promise<R> | R; check?: (readBack: R, changed: W) => boolean | Promise<boolean>; ids?: (changed: W) => unknown[] }): Promise<{ changed: W; ids: string[]; readBack?: R; verified: boolean }>;
/** Follows a paged API: `page(cursor)` fetches one page (cursor undefined first), `items` picks its rows, `next` its next cursor (none ends). At most `max` (1000) rows, `pages` (100) pages. */
declare function paginate<P, I>(page: (cursor: any) => Promise<P>, opts: { items: (page: P) => I[] | undefined; next: (page: P) => unknown; max?: number; pages?: number }): Promise<I[]>;
declare const ui: {
  ask(message: string): Promise<string | null>;
  confirm(message: string): Promise<boolean>;
  choose(message: string, options: string[], opts?: { multiple?: boolean }): Promise<any>;
  form(message: string, fields: Record<string, string | { type: string; enum?: unknown[]; optional?: boolean; [k: string]: unknown }>): Promise<Record<string, any> | null>;
  table(rows: Record<string, unknown>[], opts?: { title?: string; columns?: string[] }): View;
  list(items: unknown[], opts?: { title?: string }): View;
  choices(question: string, options: string[]): View;
  approvals(opts?: { title?: string }): View;
};
"#;

/// Declarations for the connected upstreams (or one of them) and the enabled scripts. Each
/// upstream is a type-only namespace of documented interfaces (`todoist.findTasksInput`) beside
/// the callable object of the same name.
pub fn declarations(registry: &Registry, ws: &str, scripts: &[Script], only: Option<&str>) -> String {
    let mut out = String::new();
    for e in registry.entries_in(ws) {
        if only.is_some_and(|o| o != e.name && o != e.namespace) {
            continue;
        }
        let Ok(tools) = e.snapshot() else { continue };
        let shapes = e.shapes.read().expect("shapes lock").clone();
        let (mut types, mut members) = (String::new(), String::new());
        for t in &tools {
            let (ty, member) = tool_parts(&e.namespace, t, shapes.get(t.name.as_ref()));
            types.push_str(&ty);
            members.push_str(&member);
        }
        out.push_str(&noted(
            &e.note(),
            format!(
                "declare namespace {} {{\n{types}}}\ndeclare const {}: {{\n{members}}};\n",
                e.namespace, e.namespace
            ),
        ));
    }
    if only.is_none() {
        out.push_str(&crate::capabilities::declarations(registry, ws));
        out.push_str("declare const scripts: {\n");
        for s in scripts.iter().filter(|s| s.enabled) {
            out.push_str(&doc(&s.description, "  "));
            out.push_str(&format!(
                "  {}(args?: {}): Promise<{}>;\n",
                key(&s.name),
                ts(&s.input_schema(), 1),
                s.output_type()
            ));
        }
        out.push_str("};\n");
    }
    out
}

/// `ts` under its server's note (`Entry::note`), when there is one.
pub fn noted(note: &str, ts: String) -> String {
    if note.is_empty() {
        return ts;
    }
    // One line, so no part of a note becomes code.
    format!("// Server note: {}\n{ts}", note.split_whitespace().collect::<Vec<_>>().join(" "))
}

/// One tool as a reader sees it in a search hit: its interfaces and its call. `learned` is the
/// shape its results had (`crate::shapes`), for a tool that declares none.
pub fn tool_typescript(ns: &str, t: &rmcp::model::Tool, learned: Option<&Value>) -> String {
    let (types, member) = tool_parts(ns, t, learned);
    let member = member.replacen(&format!("  {}(", key(&js_name(&t.name))), &format!("{ns}.{}(", js_name(&t.name)), 1);
    let member: String = member.lines().map(|l| l.strip_prefix("  ").unwrap_or(l)).collect::<Vec<_>>().join("\n");
    if types.is_empty() { member } else { format!("namespace {ns} {{\n{types}}}\n{member}") }
}

/// The interfaces a tool needs (inside its namespace) and its member line (inside the object).
fn tool_parts(ns: &str, t: &rmcp::model::Tool, learned: Option<&Value>) -> (String, String) {
    let name = js_name(&t.name);
    let input = Value::Object(t.input_schema.as_ref().clone());
    let mut types = String::new();
    let has_props = input.get("properties").and_then(Value::as_object).is_some_and(|p| !p.is_empty());
    let input_ty = if has_props {
        types.push_str(&format!("  interface {name}Input {}\n", interface_body(&input, "  ")));
        format!("{ns}.{name}Input")
    } else {
        "Record<string, never>".into()
    };
    let declared = t.output_schema.as_ref().map(|o| Value::Object(o.as_ref().clone()));
    if declared.is_none() && learned.is_some() {
        types.push_str("  /** Not declared by the server: the shape its results had so far. */\n");
    }
    let output_ty = match declared.or_else(|| learned.cloned()) {
        Some(o) if o.get("properties").is_some() => {
            types.push_str(&format!("  interface {name}Output {}\n", interface_body(&o, "  ")));
            format!("{ns}.{name}Output")
        }
        Some(o) => ts(&o, 1),
        None => "any".into(),
    };
    let optional =
        if input.get("required").and_then(Value::as_array).is_some_and(|r| !r.is_empty()) { "" } else { "?" };
    let member = format!(
        "{}  {}(args{optional}: {input_ty}): Promise<{output_ty}>;\n",
        doc(t.description.as_deref().unwrap_or(""), "  "),
        key(&name)
    );
    (types, member)
}

/// `{ ... }` with one documented line per top-level field; nested types stay inline.
fn interface_body(s: &Value, indent: &str) -> String {
    let required: Vec<&str> =
        s.get("required").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).collect();
    let mut out = String::from("{\n");
    for (k, v) in s.get("properties").and_then(Value::as_object).into_iter().flatten() {
        let mut notes: Vec<String> =
            v.get("description").and_then(Value::as_str).map(|d| d.to_string()).into_iter().collect();
        if let Some(d) = v.get("default") {
            notes.push(format!("@default {d}"));
        }
        for (field, label) in [
            ("format", "format:"),
            ("pattern", "pattern:"),
            ("minimum", "@minimum"),
            ("maximum", "@maximum"),
            ("minLength", "@minLength"),
            ("maxLength", "@maxLength"),
            ("minItems", "@minItems"),
            ("maxItems", "@maxItems"),
        ] {
            if let Some(x) = v.get(field) {
                notes.push(format!("{label} {}", x.as_str().map_or(x.to_string(), str::to_string)));
            }
        }
        out.push_str(&doc(&notes.join(" "), &format!("{indent}  ")));
        let opt = if required.contains(&k.as_str()) { "" } else { "?" };
        out.push_str(&format!("{indent}  {}{opt}: {};\n", key(k), ts(v, 2)));
    }
    match s.get("additionalProperties") {
        Some(Value::Object(extra)) => {
            out.push_str(&format!("{indent}  [key: string]: {};\n", ts(&Value::Object(extra.clone()), 2)))
        }
        Some(Value::Bool(true)) => out.push_str(&format!("{indent}  [key: string]: any;\n")),
        _ => {}
    }
    out.push_str(indent);
    out.push('}');
    out
}

/// A one-line JSDoc comment (first 300 characters, whitespace collapsed), or nothing.
fn doc(text: &str, indent: &str) -> String {
    let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.is_empty() {
        return String::new();
    }
    let short: String = flat.chars().take(300).collect();
    format!("{indent}/** {} */\n", short.replace("*/", "* /"))
}

/// JSON Schema -> TypeScript type, nested.
pub fn ts(s: &Value, depth: usize) -> String {
    if depth > MAX_DEPTH {
        return "any".into();
    }
    if let Some(e) = s.get("enum").and_then(Value::as_array) {
        return e.iter().map(Value::to_string).collect::<Vec<_>>().join(" | ");
    }
    if let Some(c) = s.get("const") {
        return c.to_string();
    }
    if s.get("format").and_then(Value::as_str) == Some(composer_sdk::BLOB_FORMAT) {
        return "FileHandle".into();
    }
    for k in ["anyOf", "oneOf"] {
        if let Some(variants) = s.get(k).and_then(Value::as_array) {
            return variants.iter().map(|v| ts(v, depth + 1)).collect::<Vec<_>>().join(" | ");
        }
    }
    let types: Vec<&str> = match s.get("type") {
        Some(Value::String(t)) => vec![t.as_str()],
        Some(Value::Array(ts)) => ts.iter().filter_map(Value::as_str).collect(),
        _ if s.get("properties").is_some() => vec!["object"],
        _ => vec![],
    };
    if types.is_empty() {
        return "any".into();
    }
    let one = |t: &str| -> String {
        match t {
            "string" => "string".into(),
            "number" | "integer" => "number".into(),
            "boolean" => "boolean".into(),
            "null" => "null".into(),
            "array" => {
                let item = s.get("items").map_or("any".into(), |i| ts(i, depth + 1));
                if item.contains(' ') { format!("Array<{item}>") } else { format!("{item}[]") }
            }
            "object" => object(s, depth),
            _ => "any".into(),
        }
    };
    types.into_iter().map(one).collect::<Vec<_>>().join(" | ")
}

fn object(s: &Value, depth: usize) -> String {
    let required: Vec<&str> =
        s.get("required").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).collect();
    let mut fields: Vec<String> = s
        .get("properties")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .map(|(k, v)| {
            format!("{}{}: {}", key(k), if required.contains(&k.as_str()) { "" } else { "?" }, ts(v, depth + 1))
        })
        .collect();
    match s.get("additionalProperties") {
        Some(Value::Object(extra)) => {
            fields.push(format!("[key: string]: {}", ts(&Value::Object(extra.clone()), depth + 1)))
        }
        Some(Value::Bool(true)) => fields.push("[key: string]: any".into()),
        None if fields.is_empty() => return "Record<string, any>".into(),
        _ => {}
    }
    format!("{{ {} }}", fields.join("; "))
}

fn key(k: &str) -> String {
    let ident = k.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_' || c == '$')
        && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$');
    if ident { k.to_string() } else { Value::String(k.to_string()).to_string() }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::json;

    use super::{tool_typescript, ts};

    #[test]
    fn tool_interfaces_document_each_field() {
        let mut t = rmcp::model::Tool::new(
            "find-tasks",
            "Find tasks.\nMore text.",
            Arc::new(
                json!({"type": "object", "required": ["query"], "properties": {
                    "query": {"type": "string", "description": "Words to look for"},
                    "limit": {"type": "integer", "default": 10, "minimum": 1}
                }})
                .as_object()
                .unwrap()
                .clone(),
            ),
        );
        t.output_schema = Some(Arc::new(json!({"type": "object", "properties": {"tasks": {"type": "array", "items": {"type": "object", "properties": {"id": {"type": "string"}}}}}}).as_object().unwrap().clone()));
        assert_eq!(
            tool_typescript("todoist", &t, None),
            "namespace todoist {\n  interface findTasksInput {\n    /** @default 10 @minimum 1 */\n    limit?: number;\n    /** Words to look for */\n    query: string;\n  }\n  interface findTasksOutput {\n    tasks?: Array<{ id?: string }>;\n  }\n}\n/** Find tasks. More text. */\ntodoist.findTasks(args: todoist.findTasksInput): Promise<todoist.findTasksOutput>;"
        );
    }

    #[test]
    fn a_learned_shape_types_what_a_tool_declares_nothing_about() {
        let t = rmcp::model::Tool::new("find-tasks", "Find tasks.", Arc::new(serde_json::Map::new()));
        let learned = crate::shapes::infer(&json!({"tasks": [{"id": "1"}]}));
        assert_eq!(
            tool_typescript("todoist", &t, Some(&learned)),
            "namespace todoist {\n  /** Not declared by the server: the shape its results had so far. */\n  interface findTasksOutput {\n    tasks: Array<{ id: string; [key: string]: any }>;\n    [key: string]: any;\n  }\n}\n/** Find tasks. */\ntodoist.findTasks(args?: Record<string, never>): Promise<todoist.findTasksOutput>;"
        );
        assert!(tool_typescript("todoist", &t, None).ends_with("Promise<any>;"));
    }

    #[test]
    fn schemas_become_nested_types() {
        let s = json!({
            "type": "object",
            "properties": {
                "tasks": {"type": "array", "items": {"type": "object", "properties": {"content": {"type": "string"}, "priority": {"enum": [1, 2]}}, "required": ["content"], "additionalProperties": false}},
                "due-date": {"type": ["string", "null"]},
                "meta": {"type": "object", "additionalProperties": {"type": "number"}},
                "mode": {"anyOf": [{"const": "a"}, {"type": "integer"}]}
            },
            "required": ["tasks"],
            "additionalProperties": false
        });
        assert_eq!(
            ts(&s, 1),
            // serde_json keeps object keys sorted.
            r#"{ "due-date"?: string | null; meta?: { [key: string]: number }; mode?: "a" | number; tasks: Array<{ content: string; priority?: 1 | 2 }> }"#
        );
        assert_eq!(ts(&json!({}), 1), "any");
        assert_eq!(ts(&json!({"type": "object"}), 1), "Record<string, any>");
    }
}
