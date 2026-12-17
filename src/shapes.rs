//! What tools that declare no output schema return, learned from their results: a JSON Schema
//! of the types seen (never the values), merged over calls, so their TypeScript says what comes
//! back instead of `any`. Objects stay open (`additionalProperties`): a field not seen yet is
//! not an error.

use serde_json::{Map, Value, json};

/// Store namespace; keys are `<server>/<tool>`.
pub const NS: &str = "_shapes";
/// More keys than this is a map keyed by data (ids, emails): one value type, not fields.
const MAX_KEYS: usize = 40;
/// Array items and map values sampled per result.
const MAX_ITEMS: usize = 20;
/// Different types one value may take before it is just `any`.
const MAX_VARIANTS: usize = 4;
const MAX_DEPTH: usize = 6;
/// A larger schema is not kept: the declarations would grow more than they help.
pub const MAX_BYTES: usize = 16 * 1024;

/// The shape of one result.
pub fn infer(v: &Value) -> Value {
    infer_at(v, 0)
}

fn infer_at(v: &Value, depth: usize) -> Value {
    if depth > MAX_DEPTH {
        return json!({});
    }
    match v {
        Value::Null => json!({"type": "null"}),
        Value::Bool(_) => json!({"type": "boolean"}),
        Value::Number(n) if n.is_i64() || n.is_u64() => json!({"type": "integer"}),
        Value::Number(_) => json!({"type": "number"}),
        Value::String(_) => json!({"type": "string"}),
        Value::Array(items) => {
            let item = items.iter().take(MAX_ITEMS).map(|i| infer_at(i, depth + 1)).reduce(|a, b| merge(&a, &b));
            match item {
                Some(i) => json!({"type": "array", "items": i}),
                None => json!({"type": "array"}),
            }
        }
        Value::Object(o) if o.len() > MAX_KEYS => map_of(o.values().take(MAX_ITEMS).map(|x| infer_at(x, depth + 1))),
        Value::Object(o) => {
            let properties: Map<String, Value> = o.iter().map(|(k, x)| (k.clone(), infer_at(x, depth + 1))).collect();
            let required: Vec<&String> = o.keys().collect();
            json!({"type": "object", "properties": properties, "required": required, "additionalProperties": true})
        }
    }
}

fn map_of(values: impl Iterator<Item = Value>) -> Value {
    let value = values.reduce(|a, b| merge(&a, &b)).unwrap_or_else(|| json!({}));
    json!({"type": "object", "additionalProperties": value})
}

/// One shape covering both: fields in both stay required, the rest become optional; types that
/// differ become a union, and too many of them `any` (`{}`).
pub fn merge(a: &Value, b: &Value) -> Value {
    if a == b {
        return a.clone();
    }
    if is_any(a) || is_any(b) {
        return json!({});
    }
    let mut out: Vec<Value> = variants(a);
    for v in variants(b) {
        match out.iter().position(|o| kind(o) == kind(&v)) {
            Some(i) => out[i] = same_kind(&out[i], &v),
            None => out.push(v),
        }
    }
    match out.len() {
        1 => out.remove(0),
        n if n > MAX_VARIANTS => json!({}),
        _ => json!({"anyOf": out}),
    }
}

fn is_any(v: &Value) -> bool {
    v.as_object().is_some_and(Map::is_empty)
}

fn variants(v: &Value) -> Vec<Value> {
    match v.get("anyOf").and_then(Value::as_array) {
        Some(list) => list.clone(),
        None => vec![v.clone()],
    }
}

/// Integers and numbers are one kind; `number` wins when they meet.
fn kind(v: &Value) -> &str {
    match v.get("type").and_then(Value::as_str) {
        Some("integer") => "number",
        Some(t) => t,
        None => "",
    }
}

fn same_kind(a: &Value, b: &Value) -> Value {
    match kind(a) {
        "number" if a != b => json!({"type": "number"}),
        "array" => match (a.get("items"), b.get("items")) {
            (Some(x), Some(y)) => json!({"type": "array", "items": merge(x, y)}),
            (Some(x), None) | (None, Some(x)) => json!({"type": "array", "items": x}),
            (None, None) => json!({"type": "array"}),
        },
        "object" => objects(a, b),
        _ => a.clone(),
    }
}

fn objects(a: &Value, b: &Value) -> Value {
    let props = |v: &Value| v.get("properties").and_then(Value::as_object).cloned();
    let (Some(pa), Some(pb)) = (props(a), props(b)) else {
        // A map on either side: one value type for everything.
        let values = [a, b].into_iter().flat_map(|v| {
            let fields = v.get("properties").and_then(Value::as_object).into_iter().flat_map(|p| p.values().cloned());
            let extra = v.get("additionalProperties").filter(|x| x.is_object()).cloned();
            fields.chain(extra).collect::<Vec<_>>()
        });
        return map_of(values);
    };
    let required = |v: &Value| -> Vec<String> {
        v.get("required")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect()
    };
    let (ra, rb) = (required(a), required(b));
    let mut properties = pa.clone();
    for (k, v) in pb {
        let merged = match properties.get(&k) {
            Some(old) => merge(old, &v),
            None => v,
        };
        properties.insert(k, merged);
    }
    if properties.len() > MAX_KEYS {
        return map_of(properties.into_values());
    }
    let both: Vec<&String> = ra.iter().filter(|k| rb.contains(k)).collect();
    json!({"type": "object", "properties": properties, "required": both, "additionalProperties": true})
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{infer, merge};

    #[test]
    fn shapes_keep_types_not_values_and_merge_over_calls() {
        let one = infer(&json!({"tasks": [{"id": "1", "due": null, "n": 2}], "next": "c1"}));
        assert_eq!(
            one,
            json!({"type": "object", "additionalProperties": true, "required": ["next", "tasks"], "properties": {
                "next": {"type": "string"},
                "tasks": {"type": "array", "items": {"type": "object", "additionalProperties": true,
                    "required": ["due", "id", "n"], "properties": {
                        "id": {"type": "string"}, "due": {"type": "null"}, "n": {"type": "integer"}}}}
            }})
        );
        let two = infer(&json!({"tasks": [{"id": "2", "due": "2026-01-01", "n": 2.5}]}));
        let both = merge(&one, &two);
        assert_eq!(both["required"], json!(["tasks"]), "next was missing once: optional");
        let item = &both["properties"]["tasks"]["items"]["properties"];
        assert_eq!(item["due"], json!({"anyOf": [{"type": "null"}, {"type": "string"}]}));
        assert_eq!(item["n"], json!({"type": "number"}));
        assert_eq!(merge(&both, &one), merge(&one, &both), "merging is stable");
    }

    #[test]
    fn maps_keyed_by_data_become_one_value_type() {
        let many: serde_json::Map<String, serde_json::Value> =
            (0..50).map(|i| (format!("user{i}@example.com"), json!({"count": i}))).collect();
        let s = infer(&serde_json::Value::Object(many));
        assert!(s.get("properties").is_none(), "{s}");
        assert_eq!(s["additionalProperties"]["properties"]["count"], json!({"type": "integer"}));
        // Too many kinds of value: any.
        let mixed = [json!(1), json!("a"), json!(true), json!([1]), json!({"a": 1})]
            .iter()
            .map(infer)
            .reduce(|a, b| merge(&a, &b))
            .unwrap();
        assert_eq!(mixed, json!({}));
    }
}
