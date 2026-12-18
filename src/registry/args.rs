//! Checks arguments against a tool's input schema before the call leaves the Composer, so a
//! typo fails with a precise message instead of an upstream error. Top level only: required
//! keys, unknown keys (unless the schema allows extras), primitive types and enums.

use serde_json::{Map, Value};

/// Cleans `args` for `schema` and checks them, so a wrong call fails here, with the field and the
/// limit named, and not after a round trip to the upstream. A `null` for a field that does not
/// accept `null` means "not set" and is dropped: upstreams validating with zod refuse it.
/// Whether `args` give any `format: blob` parameter (a file id) of `schema`.
pub fn has_file(schema: &Map<String, Value>, args: &Value) -> bool {
    schema.get("properties").and_then(Value::as_object).is_some_and(|props| {
        props.iter().any(|(k, p)| {
            p.get("format").and_then(Value::as_str) == Some(composer_sdk::BLOB_FORMAT)
                && args.get(k).is_some_and(|v| !v.is_null())
        })
    })
}

pub fn prepare(tool: &str, schema: &Map<String, Value>, args: &Value) -> Result<Value, String> {
    let mut args = match args {
        Value::Object(_) => args.clone(),
        Value::Null => Value::Object(Map::new()),
        _ => return Err(format!("{tool}: takes one object argument")),
    };
    strip_nulls(&Value::Object(schema.clone()), &mut args, 0);
    let Value::Object(obj) = &args else { unreachable!("an object above") };
    let empty = Map::new();
    let props = schema.get("properties").and_then(Value::as_object).unwrap_or(&empty);
    let required = schema.get("required").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str);
    let missing: Vec<&str> = required.filter(|k| !obj.contains_key(*k)).collect();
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
        // A file (its id, or an object with one) is checked when it becomes a path.
        if prop.get("format").and_then(Value::as_str) == Some(composer_sdk::BLOB_FORMAT) {
            continue;
        }
        walk(prop, value, key, 0).map_err(|e| format!("{tool}: {e}"))?;
    }
    Ok(args)
}

/// Drops the `null` fields (and, inside lists, the fields of each item) the schema does not
/// allow to be `null`.
fn strip_nulls(schema: &Value, v: &mut Value, depth: usize) {
    if depth > 32 {
        return;
    }
    match v {
        Value::Object(obj) => {
            let Some(props) = schema.get("properties").and_then(Value::as_object) else { return };
            obj.retain(|k, x| !(x.is_null() && props.get(k).is_some_and(|p| !allows_null(p))));
            for (k, x) in obj.iter_mut() {
                if let Some(p) = props.get(k) {
                    strip_nulls(p, x, depth + 1);
                }
            }
        }
        Value::Array(items) => {
            if let Some(item) = schema.get("items") {
                items.iter_mut().for_each(|x| strip_nulls(item, x, depth + 1));
            }
        }
        _ => {}
    }
}

/// Whether `null` is a value `prop` accepts. A schema that says nothing about type accepts it.
fn allows_null(prop: &Value) -> bool {
    if let Some(types) = types_of(prop) {
        return types.iter().any(|t| t == "null");
    }
    if prop.get("const").is_some_and(Value::is_null) {
        return true;
    }
    if let Some(choices) = prop.get("enum").and_then(Value::as_array) {
        return choices.iter().any(Value::is_null);
    }
    for k in ["anyOf", "oneOf"] {
        if let Some(variants) = prop.get(k).and_then(Value::as_array) {
            return variants.iter().any(allows_null);
        }
    }
    prop.get("properties").is_none()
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
    bounds(schema, v, here)?;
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

/// The numeric, length and item-count limits a schema declares, which TypeScript cannot say.
fn bounds(schema: &Value, v: &Value, here: &str) -> Result<(), String> {
    let limit = |k: &str| schema.get(k).filter(|l| l.is_number());
    let size = match v {
        Value::Number(n) => {
            let x = n.as_f64().unwrap_or_default();
            if let Some(m) = limit("minimum")
                && x < m.as_f64().unwrap_or_default()
            {
                return Err(format!("{here} must be at least {m} (got {v})"));
            }
            if let Some(m) = limit("maximum")
                && x > m.as_f64().unwrap_or_default()
            {
                return Err(format!("{here} must be at most {m} (got {v})"));
            }
            return Ok(());
        }
        Value::String(s) => (s.chars().count(), "minLength", "maxLength", "characters"),
        Value::Array(a) => (a.len(), "minItems", "maxItems", "items"),
        _ => return Ok(()),
    };
    let (n, min, max, unit) = size;
    if let Some(m) = limit(min).and_then(Value::as_u64)
        && (n as u64) < m
    {
        return Err(format!("{here} must have at least {m} {unit} (got {n})"));
    }
    if let Some(m) = limit(max).and_then(Value::as_u64)
        && (n as u64) > m
    {
        return Err(format!("{here} must have at most {m} {unit} (got {n})"));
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

    use super::{conforms, prepare};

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
        assert!(prepare("t", &s, &json!({"startDate": "today", "limit": 5, "labels": null})).is_ok());
        assert_eq!(prepare("t", &s, &json!({})).unwrap_err(), "t: missing startDate");
        assert_eq!(
            prepare("t", &s, &json!({"startDate": "x", "limt": 5})).unwrap_err(),
            "t: unknown argument limt (did you mean limit?)"
        );
        assert_eq!(
            prepare("t", &s, &json!({"startDate": "x", "limit": "5"})).unwrap_err(),
            "t: limit must be integer, not string"
        );
        assert!(
            prepare("t", &s, &json!({"startDate": "x", "overdueOption": "all"}))
                .unwrap_err()
                .contains("must be one of")
        );
        assert!(prepare("t", &s, &json!({"startDate": "x", "labels": ["a"]})).is_ok());
        assert_eq!(prepare("t", &s, &json!([1])).unwrap_err(), "t: takes one object argument");
    }

    #[test]
    fn open_schemas_accept_extras() {
        let s = schema(json!({"additionalProperties": true}));
        assert!(prepare("t", &s, &json!({"startDate": "x", "anything": 1})).is_ok());
        let loose = json!({"type": "object"}).as_object().unwrap().clone();
        assert!(prepare("t", &loose, &json!({"anything": 1})).is_ok());
    }

    #[test]
    fn nulls_are_dropped_and_limits_enforced_before_the_upstream_sees_them() {
        let s = json!({"type": "object", "required": ["workspaceId"], "properties": {
            "workspaceId": {"type": "string", "minLength": 1},
            "limit": {"type": "integer", "minimum": 1, "maximum": 100},
            "cursor": {"type": "string"},
            "parent": {"anyOf": [{"type": "string"}, {"type": "null"}]},
            "ids": {"type": "array", "maxItems": 2, "items": {"type": "string"}}
        }})
        .as_object()
        .unwrap()
        .clone();
        let ok = prepare("t", &s, &json!({"workspaceId": "w", "cursor": null, "parent": null, "limit": 100})).unwrap();
        assert_eq!(ok, json!({"workspaceId": "w", "parent": null, "limit": 100}));
        let bad = |v: Value| prepare("t", &s, &v).unwrap_err();
        assert_eq!(bad(json!({"workspaceId": "w", "limit": 500})), "t: limit must be at most 100 (got 500)");
        assert_eq!(bad(json!({"workspaceId": "w", "limit": 0})), "t: limit must be at least 1 (got 0)");
        assert_eq!(bad(json!({"workspaceId": null})), "t: missing workspaceId");
        assert_eq!(bad(json!({"workspaceId": ""})), "t: workspaceId must have at least 1 characters (got 0)");
        assert_eq!(
            bad(json!({"workspaceId": "w", "ids": ["a", "b", "c"]})),
            "t: ids must have at most 2 items (got 3)"
        );
    }
}
