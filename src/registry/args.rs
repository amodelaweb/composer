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

    use super::check;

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
