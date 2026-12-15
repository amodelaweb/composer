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
/** The Composer's own store. Namespaces: a-z 0-9 _ . : - ; values up to 64 KB of JSON. */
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

/// Declarations for the connected upstreams (or one of them) and the enabled scripts.
pub fn declarations(registry: &Registry, scripts: &[Script], only: Option<&str>) -> String {
    let mut out = String::new();
    for e in registry.entries() {
        if only.is_some_and(|o| o != e.name && o != e.namespace) {
            continue;
        }
        let Ok(tools) = e.snapshot() else { continue };
        out.push_str(&format!("declare const {}: {{\n", e.namespace));
        for t in tools {
            if let Some(d) = t.description.as_deref().map(str::trim).filter(|d| !d.is_empty()) {
                out.push_str(&format!("  /** {} */\n", d.lines().next().unwrap_or("").replace("*/", "* /")));
            }
            let input = ts(&Value::Object(t.input_schema.as_ref().clone()), 1);
            let output =
                t.output_schema.as_ref().map_or("any".to_string(), |o| ts(&Value::Object(o.as_ref().clone()), 1));
            let optional = if t.input_schema.get("required").and_then(Value::as_array).is_some_and(|r| !r.is_empty()) {
                ""
            } else {
                "?"
            };
            out.push_str(&format!("  {}(args{optional}: {input}): Promise<{output}>;\n", key(&js_name(&t.name))));
        }
        out.push_str("};\n");
    }
    if only.is_none() {
        out.push_str(&crate::capabilities::declarations(registry));
        out.push_str("declare const scripts: {\n");
        for s in scripts.iter().filter(|s| s.enabled) {
            if !s.description.trim().is_empty() {
                out.push_str(&format!("  /** {} */\n", s.description.trim().replace("*/", "* /")));
            }
            out.push_str(&format!("  {}(args?: {}): Promise<any>;\n", key(&s.name), ts(&s.input_schema(), 1)));
        }
        out.push_str("};\n");
    }
    out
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
    use serde_json::json;

    use super::ts;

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
