//! Checks arguments against a tool's input schema before the call leaves the Composer, so a
//! typo fails with a precise message instead of an upstream error. Top level only: required
//! keys, unknown keys (unless the schema allows extras), primitive types and enums.

use serde_json::{Map, Value};

pub fn check(tool: &str, schema: &Map<String, Value>, args: &Value) -> Result<(), String> {
    let empty = Map::new();
    let obj = match args {
        Value::Object(o) => o,
        Value::Null => &empty,
        _ => return Err(format!("{tool}: takes one object argument")),
    };
    let props = schema.get("properties").and_then(Value::as_object).unwrap_or(&empty);
    let required = schema.get("required").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str);
    let missing: Vec<&str> = required.filter(|k| obj.get(*k).is_none_or(Value::is_null)).collect();
    if !missing.is_empty() {
        return Err(format!("{tool}: missing {}", missing.join(", ")));
    }
    // Extras are allowed only when the schema says so; MCP schemas usually forbid them.
    let open = matches!(schema.get("additionalProperties"), Some(Value::Bool(true)) | Some(Value::Object(_)));
    for (key, value) in obj {
        let Some(prop) = props.get(key) else {
            if open || props.is_empty() {
                continue;
            }
            let hint = closest(key, props.keys()).map(|k| format!(" (did you mean {k}?)")).unwrap_or_default();
            return Err(format!("{tool}: unknown argument {key}{hint}"));
        };
        if value.is_null() {
            continue;
        }
        if let Some(types) = types_of(prop)
            && !types.iter().any(|t| fits(t, value))
        {
            return Err(format!("{tool}: {key} must be {}", types.join(" or ")));
        }
        if let Some(choices) = prop.get("enum").and_then(Value::as_array)
            && !choices.contains(value)
        {
            let list: Vec<String> = choices.iter().map(Value::to_string).collect();
            return Err(format!("{tool}: {key} must be one of {}", list.join(", ")));
        }
    }
    Ok(())
}

/// Whether `v` has the shape `schema` declares, all the way down: types, required and unknown
/// keys, enums, consts, array items and `anyOf`/`oneOf`. Keywords it does not know are ignored.
/// The error names where the value went wrong, e.g. `items[2].id must be string`.
pub fn conforms(schema: &Value, v: &Value) -> Result<(), String> {
    walk(schema, v, "", 0)
}

fn walk(schema: &Value, v: &Value, at: &str, depth: usize) -> Result<(), String> {
    let here = if at.is_empty() { "the value" } else { at };
    if depth > 32 {
        return Ok(());
    }
    for k in ["anyOf", "oneOf"] {
        if let Some(variants) = schema.get(k).and_then(Value::as_array) {
            if variants.iter().any(|s| walk(s, v, at, depth + 1).is_ok()) {
                return Ok(());
            }
            let first = variants.iter().find_map(|s| walk(s, v, at, depth + 1).err()).unwrap_or_default();
            return Err(format!("{here} matches none of its {} shapes ({first})", variants.len()));
        }
    }
    if let Some(c) = schema.get("const")
        && c != v
    {
        return Err(format!("{here} must be {c}"));
    }
    if let Some(choices) = schema.get("enum").and_then(Value::as_array)
        && !choices.contains(v)
    {
        let list: Vec<String> = choices.iter().map(Value::to_string).collect();
        return Err(format!("{here} must be one of {}", list.join(", ")));
    }
    let types =
        types_of(schema).or_else(|| schema.get("properties").map(|_| vec!["object".to_string()])).unwrap_or_default();
    if !types.is_empty() && !types.iter().any(|t| fits(t, v)) {
        return Err(format!("{here} must be {}, not {}", types.join(" or "), kind(v)));
    }
    match v {
        Value::Array(items) => {
            if let Some(item) = schema.get("items") {
                for (i, x) in items.iter().enumerate() {
                    walk(item, x, &format!("{at}[{i}]"), depth + 1)?;
                }
            }
        }
        Value::Object(obj) => {
            let field = |k: &str| if at.is_empty() { k.to_string() } else { format!("{at}.{k}") };
            let empty = Map::new();
            let props = schema.get("properties").and_then(Value::as_object).unwrap_or(&empty);
            for k in schema.get("required").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str) {
                if !obj.contains_key(k) {
                    return Err(format!("missing {}", field(k)));
                }
            }
            for (k, x) in obj {
                match (props.get(k), schema.get("additionalProperties")) {
                    (Some(p), _) => walk(p, x, &field(k), depth + 1)?,
                    (None, Some(Value::Bool(false))) => {
                        let hint =
                            closest(k, props.keys()).map(|c| format!(" (did you mean {c}?)")).unwrap_or_default();
                        return Err(format!("unknown field {}{hint}", field(k)));
                    }
                    (None, Some(extra @ Value::Object(_))) => walk(extra, x, &field(k), depth + 1)?,
                    (None, _) => {}
                }
            }
        }
        _ => {}
    }
    Ok(())
}

fn kind(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn types_of(prop: &Value) -> Option<Vec<String>> {
    match prop.get("type") {
        Some(Value::String(t)) => Some(vec![t.clone()]),
        Some(Value::Array(ts)) => Some(ts.iter().filter_map(Value::as_str).map(str::to_string).collect()),
        _ => None,
    }
}

fn fits(ty: &str, v: &Value) -> bool {
    match ty {
        "string" => v.is_string(),
        "integer" => v.is_i64() || v.is_u64(),
        "number" => v.is_number(),
        "boolean" => v.is_boolean(),
        "array" => v.is_array(),
        "object" => v.is_object(),
        "null" => v.is_null(),
        _ => true,
    }
}

/// The known key nearest to `key`, if it is plausibly a typo.
fn closest<'a>(key: &str, known: impl Iterator<Item = &'a String>) -> Option<&'a String> {
    known
        .map(|k| (distance(&key.to_lowercase(), &k.to_lowercase()), k))
        .filter(|(d, k)| *d <= 2.max(k.len() / 4))
        .min_by_key(|(d, _)| *d)
        .map(|(_, k)| k)
}

fn distance(a: &str, b: &str) -> usize {
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.chars().enumerate() {
        let mut cur = vec![i + 1];
        for (j, cb) in b.iter().enumerate() {
            cur.push((prev[j] + usize::from(ca != *cb)).min(prev[j + 1] + 1).min(cur[j] + 1));
        }
        prev = cur;
    }
    prev[b.len()]
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::{check, conforms};

    #[test]
    fn values_are_checked_all_the_way_down() {
        let s = json!({
            "type": "object",
            "properties": {
                "total": {"type": "number"},
                "items": {"type": "array", "items": {
                    "type": "object",
                    "properties": {"id": {"type": "string"}, "state": {"enum": ["open", "done"]}},
                    "required": ["id"],
                    "additionalProperties": false
                }},
                "next": {"type": ["string", "null"]}
            },
            "required": ["total", "items"]
        });
        let ok = json!({"total": 2, "items": [{"id": "a"}, {"id": "b", "state": "done"}], "next": null});
        assert_eq!(conforms(&s, &ok), Ok(()));
        let bad = |v: Value| conforms(&s, &v).unwrap_err();
        assert_eq!(bad(json!({"items": []})), "missing total");
        assert_eq!(bad(json!({"total": "2", "items": []})), "total must be number, not string");
        assert_eq!(
            bad(json!({"total": 1, "items": [{"id": "a"}, {"id": 3}]})),
            "items[1].id must be string, not number"
        );
        assert_eq!(
            bad(json!({"total": 1, "items": [{"id": "a", "state": "x"}]})),
            r#"items[0].state must be one of "open", "done""#
        );
        assert_eq!(
            bad(json!({"total": 1, "items": [{"id": "a", "sate": "x"}]})),
            "unknown field items[0].sate (did you mean state?)"
        );
        assert_eq!(conforms(&json!({"type": "array"}), &json!({})).unwrap_err(), "the value must be array, not object");
        assert_eq!(conforms(&json!({}), &json!([1, "x"])), Ok(()), "an empty schema takes anything");
        let either = json!({"anyOf": [{"type": "string"}, {"type": "array", "items": {"type": "string"}}]});
        assert_eq!(conforms(&either, &json!(["a"])), Ok(()));
        assert!(conforms(&either, &json!(1)).unwrap_err().starts_with("the value matches none of its 2 shapes"));
    }

    fn schema(extra: Value) -> serde_json::Map<String, Value> {
        let mut s = json!({
            "type": "object",
            "properties": {
                "startDate": {"type": "string"},
                "limit": {"type": "integer"},
                "overdueOption": {"type": "string", "enum": ["overdue-only", "include-overdue"]},
                "labels": {"type": ["array", "null"]}
            },
            "required": ["startDate"]
        });
        if let (Some(o), Value::Object(e)) = (s.as_object_mut(), extra) {
            o.extend(e);
        }
        s.as_object().unwrap().clone()
    }

    #[test]
    fn catches_what_a_typechecker_would() {
        let s = schema(json!({}));
        assert!(check("t", &s, &json!({"startDate": "today", "limit": 5, "labels": null})).is_ok());
        assert_eq!(check("t", &s, &json!({})).unwrap_err(), "t: missing startDate");
        assert_eq!(
            check("t", &s, &json!({"startDate": "x", "limt": 5})).unwrap_err(),
            "t: unknown argument limt (did you mean limit?)"
        );
        assert_eq!(check("t", &s, &json!({"startDate": "x", "limit": "5"})).unwrap_err(), "t: limit must be integer");
        assert!(
            check("t", &s, &json!({"startDate": "x", "overdueOption": "all"})).unwrap_err().contains("must be one of")
        );
        assert!(check("t", &s, &json!({"startDate": "x", "labels": ["a"]})).is_ok());
        assert_eq!(check("t", &s, &json!([1])).unwrap_err(), "t: takes one object argument");
    }

    #[test]
    fn open_schemas_accept_extras() {
        let s = schema(json!({"additionalProperties": true}));
        assert!(check("t", &s, &json!({"startDate": "x", "anything": 1})).is_ok());
        let loose = json!({"type": "object"}).as_object().unwrap().clone();
        assert!(check("t", &loose, &json!({"anything": 1})).is_ok());
    }
}
