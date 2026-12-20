//! What a plugin says about its tools' argument contract, and what its upstream's schemas leave
//! unsaid. An upstream that is stricter than its own schema (a required field it never
//! declares, a page size it caps) costs the agent a failed call to find out; the manifest's
//! `contract:` states it once, and everything generated from the schema (TypeScript, argument
//! checks) picks it up.

use std::{collections::BTreeMap, sync::Arc};

use rmcp::model::Tool;
use serde_json::{Map, Value};

use super::js_name;

/// Argument names that page through results, which upstreams usually cap.
const PAGE_SIZES: [&str; 5] = ["limit", "pageSize", "page_size", "perPage", "per_page"];

/// Rejects a `contract:` that is not a map of tool name to a schema patch.
pub fn check(contract: &BTreeMap<String, Value>) -> Result<(), String> {
    match contract.iter().find(|(_, p)| !p.is_object()) {
        Some((tool, _)) => Err(format!("contract for {tool} must be a map (required: [..], properties: {{..}})")),
        None => Ok(()),
    }
}

/// `tools` with each patch in `contract` (by upstream tool name) merged into that tool's input
/// schema, and the names in `contract` no tool has.
pub fn apply(tools: Vec<Tool>, contract: &BTreeMap<String, Value>) -> (Vec<Tool>, Vec<String>) {
    let unknown = contract.keys().filter(|k| !tools.iter().any(|t| t.name == **k)).cloned().collect();
    let tools = tools
        .into_iter()
        .map(|mut t| {
            if let Some(Value::Object(patch)) = contract.get(t.name.as_ref()) {
                let mut schema = t.input_schema.as_ref().clone();
                merge(&mut schema, patch);
                t.input_schema = Arc::new(schema);
            }
            t
        })
        .collect();
    (tools, unknown)
}

/// Objects merge key by key, `required` lists join, anything else is replaced.
fn merge(into: &mut Map<String, Value>, patch: &Map<String, Value>) {
    for (k, v) in patch {
        match (into.get_mut(k), v) {
            (Some(Value::Object(a)), Value::Object(b)) => merge(a, b),
            (Some(Value::Array(a)), Value::Array(b)) if k == "required" => {
                a.extend(b.iter().filter(|x| !a.contains(x)).cloned().collect::<Vec<_>>())
            }
            _ => {
                into.insert(k.clone(), v.clone());
            }
        }
    }
}

/// What the schemas of `tools` leave out that a caller needs, one line each.
pub fn audit(ns: &str, tools: &[Tool]) -> Vec<String> {
    let mut notes = Vec::new();
    for t in tools {
        let at = format!("{ns}.{}", js_name(&t.name));
        let props = t.input_schema.get("properties").and_then(Value::as_object);
        let required = t.input_schema.get("required").and_then(Value::as_array);
        for k in required.into_iter().flatten().filter_map(Value::as_str) {
            if !props.is_some_and(|p| p.contains_key(k)) {
                notes.push(format!("{at}: requires `{k}` but does not declare it"));
            }
        }
        for (k, p) in props.into_iter().flatten() {
            if PAGE_SIZES.contains(&k.as_str()) && p.get("maximum").is_none() {
                notes.push(format!("{at}: `{k}` has no maximum; if the upstream caps it, say so under `contract:`"));
            }
        }
    }
    let untyped = tools.iter().filter(|t| t.output_schema.is_none()).count();
    if untyped > 0 {
        notes.push(format!(
            "{untyped} of {} tools declare no output schema; results are typed from what they returned",
            tools.len()
        ));
    }
    notes
}

/// Checks `args` against the top level of a tool's input schema before the call goes out: a
/// missing required field or one of the wrong primitive type comes back as a typed error the
/// caller can fix, not as whatever the upstream answers. Schemas that declare no type, or a
/// union, are not second-guessed.
pub fn check_args(tool: &str, schema: &serde_json::Map<String, Value>, args: &Value) -> Result<(), String> {
    let empty = serde_json::Map::new();
    let given = args.as_object().unwrap_or(&empty);
    let props = schema.get("properties").and_then(Value::as_object).unwrap_or(&empty);
    for k in schema.get("required").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str) {
        if given.get(k).is_none_or(Value::is_null) {
            let ty = props.get(k).and_then(|p| p.get("type")).and_then(Value::as_str).unwrap_or("value");
            return Err(format!("{tool}: `{k}` is required ({ty})"));
        }
    }
    for (k, v) in given {
        let Some(prop) = props.get(k) else { continue };
        // A file parameter takes a file id or a file object the host resolves.
        if prop.get("format").is_some_and(|f| f == "blob") {
            continue;
        }
        let Some(want) = prop.get("type").and_then(Value::as_str) else { continue };
        let ok = match want {
            "string" => v.is_string(),
            "integer" => v.is_i64() || v.is_u64(),
            "number" => v.is_number(),
            "boolean" => v.is_boolean(),
            "array" => v.is_array(),
            "object" => v.is_object(),
            _ => true,
        };
        if !ok && !v.is_null() {
            return Err(format!("{tool}: `{k}` must be {want}, got {}", kind(v)));
        }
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

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use serde_json::{Value, json};

    use super::{apply, audit, check, check_args};

    fn tool(name: &str, schema: Value) -> rmcp::model::Tool {
        rmcp::model::Tool::new(name.to_string(), "d", std::sync::Arc::new(schema.as_object().unwrap().clone()))
    }

    #[test]
    fn a_patch_tightens_the_schema_and_the_audit_names_what_it_lacks() {
        let find = tool(
            "find-tasks",
            json!({"type": "object", "required": ["query"], "properties": {
            "query": {"type": "string"}, "limit": {"type": "integer"}}}),
        );
        let notes = audit("todoist", std::slice::from_ref(&find));
        assert!(notes.iter().any(|n| n.contains("`limit` has no maximum")), "{notes:?}");
        let contract = BTreeMap::from([
            (
                "find-tasks".to_string(),
                json!({"required": ["workspaceId"], "properties": {
                "workspaceId": {"type": "string"}, "limit": {"maximum": 100}}}),
            ),
            ("gone".to_string(), json!({})),
        ]);
        let (tools, unknown) = apply(vec![find], &contract);
        assert_eq!(unknown, ["gone"]);
        let s = Value::Object(tools[0].input_schema.as_ref().clone());
        assert_eq!(s["required"], json!(["query", "workspaceId"]));
        assert_eq!(s["properties"]["limit"], json!({"type": "integer", "maximum": 100}));
        assert!(!audit("todoist", &tools).iter().any(|n| n.contains("no maximum")));
        let undeclared = tool("t", json!({"type": "object", "required": ["id"], "properties": {}}));
        assert!(audit("x", &[undeclared])[0].contains("requires `id` but does not declare it"));
        assert!(check(&BTreeMap::from([("a".to_string(), json!([1]))])).is_err());
    }

    #[test]
    fn arguments_are_checked_against_the_input_schema() {
        let schema = json!({"type": "object", "properties": {"id": {"type": "string"}, "n": {"type": "integer"}}, "required": ["id"]});
        let schema = schema.as_object().unwrap();
        assert!(check_args("t", schema, &json!({"id": "a", "n": 3})).is_ok());
        assert_eq!(check_args("t", schema, &json!({})).unwrap_err(), "t: `id` is required (string)");
        assert_eq!(check_args("t", schema, &json!({"id": 1})).unwrap_err(), "t: `id` must be string, got number");
        assert!(check_args("t", schema, &json!({"id": "a", "n": 1.5})).is_err());
        assert!(check_args("t", schema, &json!({"id": "a", "extra": true})).is_ok(), "unknown fields pass");
    }
}
