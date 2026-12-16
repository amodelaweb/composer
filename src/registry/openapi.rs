//! OpenAPI 3 upstream: each operation becomes a tool. The host comes from the manifest, never
//! from the agent; arguments only fill path segments, query parameters and the JSON body.

use std::{collections::HashMap, path::Path, sync::Arc};

use anyhow::Context as _;
use reqwest::{Method, Url};
use rmcp::model::{Tool, ToolAnnotations};
use serde::Deserialize;
use serde_json::{Map, Value, json};

const MAX_RESPONSE: usize = 1024 * 1024;
const REF_DEPTH: usize = 8;

#[derive(Debug, Clone, Deserialize)]
pub struct OpenApiSpec {
    /// URL or path (relative to the plugin folder) of the OpenAPI document, JSON or YAML.
    pub spec: String,
    /// Base URL requests go to; the document's own `servers` entry is ignored.
    pub base_url: String,
    /// Only expose these operations; all of them when empty.
    #[serde(default)]
    pub operations: Vec<String>,
}

struct Op {
    method: Method,
    path: String,
    query: Vec<String>,
}

pub struct Api {
    /// `info.version` of the document.
    pub version: Option<String>,
    base: Url,
    ops: HashMap<String, Op>,
    http: reqwest::Client,
    token: Option<String>,
}

pub async fn load(spec: &OpenApiSpec, plugin_dir: &Path, token: Option<String>) -> anyhow::Result<(Api, Vec<Tool>)> {
    let base = Url::parse(&spec.base_url)?;
    let text = if spec.spec.starts_with("http://") || spec.spec.starts_with("https://") {
        let url = Url::parse(&spec.spec)?;
        let mut req = reqwest::Client::new().get(url.clone());
        // The API's own token, sent only to the API's own origin.
        if let Some(t) = token.as_ref().filter(|_| url.origin() == base.origin()) {
            req = req.bearer_auth(t);
        }
        req.send().await?.error_for_status()?.text().await?
    } else {
        std::fs::read_to_string(plugin_dir.join(&spec.spec)).with_context(|| format!("reading {}", spec.spec))?
    };
    let doc: Value = serde_norway::from_str(&text).context("parsing OpenAPI document")?;
    let (ops, tools) = operations(&doc, &spec.operations)?;
    let version = doc.pointer("/info/version").and_then(Value::as_str).map(str::to_string);
    Ok((Api { version, base, ops, http: reqwest::Client::new(), token }, tools))
}

fn operations(doc: &Value, only: &[String]) -> anyhow::Result<(HashMap<String, Op>, Vec<Tool>)> {
    let mut ops = HashMap::new();
    let mut tools = Vec::new();
    let paths = doc.get("paths").and_then(Value::as_object).context("OpenAPI document has no paths")?;
    for (path, item) in paths {
        let shared = item.get("parameters").and_then(Value::as_array).cloned().unwrap_or_default();
        for method in ["get", "post", "put", "patch", "delete"] {
            let Some(op) = item.get(method) else { continue };
            let name = op
                .get("operationId")
                .and_then(Value::as_str)
                .map(sanitize)
                .unwrap_or_else(|| sanitize(&format!("{method}_{path}")));
            if !only.is_empty() && !only.contains(&name) {
                continue;
            }
            let mut props = Map::new();
            let mut required = Vec::new();
            let mut query = Vec::new();
            let params = shared.iter().chain(op.get("parameters").and_then(Value::as_array).into_iter().flatten());
            for p in params {
                let p = resolve(doc, p, 0);
                let (Some(pname), Some(place)) =
                    (p.get("name").and_then(Value::as_str), p.get("in").and_then(Value::as_str))
                else {
                    continue;
                };
                if place != "path" && place != "query" {
                    continue;
                }
                let mut schema = p.get("schema").map(|s| resolve(doc, s, 0)).unwrap_or(json!({"type": "string"}));
                if let (Some(d), Some(obj)) = (p.get("description"), schema.as_object_mut()) {
                    obj.insert("description".into(), d.clone());
                }
                if place == "query" {
                    query.push(pname.to_string());
                }
                if place == "path" || p.get("required") == Some(&Value::Bool(true)) {
                    required.push(Value::String(pname.to_string()));
                }
                props.insert(pname.to_string(), schema);
            }
            if let Some(body) = op.get("requestBody").map(|b| resolve(doc, b, 0))
                && let Some(schema) = body.pointer("/content/application~1json/schema")
            {
                props.insert("body".into(), resolve(doc, schema, 0));
                if body.get("required") == Some(&Value::Bool(true)) {
                    required.push("body".into());
                }
            }
            let text = |k: &str| op.get(k).and_then(Value::as_str).unwrap_or("").trim().to_string();
            let description = [text("summary"), text("description")]
                .into_iter()
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join("\n");
            let input = json!({"type": "object", "properties": props, "required": required});
            let mut tool =
                Tool::new(name.clone(), description, Arc::new(input.as_object().cloned().unwrap_or_default()));
            let mut hints = ToolAnnotations::default();
            hints.read_only_hint = Some(method == "get");
            hints.destructive_hint = Some(method == "delete");
            tool.annotations = Some(hints);
            tools.push(tool);
            ops.insert(name, Op { method: method.to_uppercase().parse()?, path: path.clone(), query });
        }
    }
    Ok((ops, tools))
}

/// Inlines local `$ref`s; cycles and deep nesting collapse to `{}`.
fn resolve(doc: &Value, v: &Value, depth: usize) -> Value {
    if depth > REF_DEPTH {
        return json!({});
    }
    match v {
        Value::Object(m) => {
            if let Some(r) = m.get("$ref").and_then(Value::as_str) {
                return match r.strip_prefix('#').and_then(|p| doc.pointer(p)) {
                    Some(target) => resolve(doc, target, depth + 1),
                    None => json!({}),
                };
            }
            Value::Object(m.iter().map(|(k, v)| (k.clone(), resolve(doc, v, depth + 1))).collect())
        }
        Value::Array(a) => Value::Array(a.iter().map(|v| resolve(doc, v, depth + 1)).collect()),
        other => other.clone(),
    }
}

fn sanitize(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        let c = if c.is_ascii_alphanumeric() { c } else { '_' };
        if !(c == '_' && out.ends_with('_')) {
            out.push(c);
        }
    }
    out.trim_matches('_').to_string()
}

fn scalar(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

impl Api {
    /// The request an operation would send; separate from `call` so it can be checked without a network.
    fn request(&self, tool: &str, args: &Value) -> Result<(Method, Url, Option<Value>), String> {
        let op = self.ops.get(tool).ok_or_else(|| format!("unknown operation {tool}"))?;
        let mut url = self.base.clone();
        {
            let mut segs = url.path_segments_mut().map_err(|_| "base_url cannot carry a path".to_string())?;
            segs.pop_if_empty();
            for seg in op.path.split('/').filter(|s| !s.is_empty()) {
                let value = match seg.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
                    Some(param) => {
                        let v = args
                            .get(param)
                            .and_then(scalar)
                            .ok_or_else(|| format!("{tool}: missing path parameter {param}"))?;
                        if v.is_empty() || v == "." || v == ".." {
                            return Err(format!("{tool}: invalid value for {param}"));
                        }
                        v
                    }
                    None => seg.to_string(),
                };
                segs.push(&value); // percent-encodes `/`, `?` and `#`
            }
        }
        for q in &op.query {
            match args.get(q) {
                Some(Value::Array(items)) => {
                    for v in items.iter().filter_map(scalar) {
                        url.query_pairs_mut().append_pair(q, &v);
                    }
                }
                Some(v) => {
                    if let Some(s) = scalar(v) {
                        url.query_pairs_mut().append_pair(q, &s);
                    }
                }
                None => {}
            }
        }
        Ok((op.method.clone(), url, args.get("body").cloned()))
    }

    pub async fn call(&self, tool: &str, args: &Value) -> Result<Value, String> {
        let (method, url, body) = self.request(tool, args)?;
        let mut req = self.http.request(method, url);
        if let Some(t) = &self.token {
            req = req.bearer_auth(t);
        }
        if let Some(b) = body {
            req = req.json(&b);
        }
        let res = req.send().await.map_err(|e| format!("{tool}: {e}"))?;
        let status = res.status();
        let bytes = res.bytes().await.map_err(|e| format!("{tool}: {e}"))?;
        if bytes.len() > MAX_RESPONSE {
            return Err(format!("{tool}: response of {} bytes exceeds {MAX_RESPONSE}", bytes.len()));
        }
        let text = String::from_utf8_lossy(&bytes).into_owned();
        if !status.is_success() {
            return Err(format!(
                "{tool}: HTTP {status}: {}",
                text.lines().next().unwrap_or("").chars().take(200).collect::<String>()
            ));
        }
        Ok(serde_json::from_str(&text).unwrap_or(Value::String(text)))
    }
}

/// The OpenAPI driver: `openapi: {spec, base_url, operations}`.
pub struct OpenApi;

fn spec_of(config: &super::driver::Config) -> anyhow::Result<OpenApiSpec> {
    serde_json::from_value(config.get("openapi").cloned().unwrap_or_default()).context("reading `openapi`")
}

impl super::driver::Driver for OpenApi {
    fn accepts(&self, config: &super::driver::Config) -> bool {
        config.contains_key("openapi")
    }

    fn kind(&self, _: &super::driver::Config) -> &'static str {
        "openapi"
    }

    fn describe(&self, config: &super::driver::Config) -> String {
        spec_of(config).map_or_else(|_| "upstream: (incomplete)".into(), |s| format!("calls: {} (OpenAPI)", s.base_url))
    }

    fn connect<'a>(
        &'a self,
        config: &'a super::driver::Config,
        setup: super::driver::Setup<'a>,
    ) -> futures::future::BoxFuture<'a, anyhow::Result<super::driver::Connected>> {
        Box::pin(async move {
            let (api, tools) = load(&spec_of(config)?, setup.dir, setup.token).await?;
            let version = api.version.clone();
            Ok(super::driver::Connected { session: Box::new(api), tools, version })
        })
    }

    fn probe<'a>(&'a self, input: &'a str) -> futures::future::BoxFuture<'a, Option<super::detect::Detected>> {
        Box::pin(async move {
            if !super::detect::is_url(input) {
                return None;
            }
            super::detect::openapi_url(Url::parse(input).ok()?).await
        })
    }
}

impl super::driver::Session for Api {
    fn invoke<'a>(
        &'a self,
        tool: &'a str,
        args: Value,
    ) -> futures::future::BoxFuture<'a, Result<Value, super::driver::Failure>> {
        Box::pin(async move { self.call(tool, &args).await.map_err(super::driver::Failure::Upstream) })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::{Api, operations};

    fn doc() -> Value {
        json!({
            "openapi": "3.0.0",
            "paths": {
                "/repos/{owner}/{repo}/issues": {
                    "parameters": [{"name": "owner", "in": "path", "required": true, "schema": {"type": "string"}}],
                    "get": {
                        "operationId": "issues/list",
                        "summary": "List issues",
                        "parameters": [
                            {"$ref": "#/components/parameters/repo"},
                            {"name": "labels", "in": "query", "schema": {"type": "array", "items": {"type": "string"}}},
                            {"name": "X-Trace", "in": "header", "schema": {"type": "string"}}
                        ]
                    },
                    "post": {
                        "operationId": "issues/create",
                        "parameters": [{"$ref": "#/components/parameters/repo"}],
                        "requestBody": {"required": true, "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Issue"}}}}
                    }
                },
                "/items/{id}": {"delete": {"parameters": [{"name": "id", "in": "path", "schema": {"type": "integer"}}]}}
            },
            "components": {
                "parameters": {"repo": {"name": "repo", "in": "path", "required": true, "schema": {"type": "string"}}},
                "schemas": {"Issue": {"type": "object", "properties": {"title": {"type": "string"}, "parent": {"$ref": "#/components/schemas/Issue"}}}}
            }
        })
    }

    fn api(only: &[String]) -> (Api, Vec<rmcp::model::Tool>) {
        let (ops, tools) = operations(&doc(), only).unwrap();
        (
            Api {
                version: None,
                base: "https://api.example.com/v3/".parse().unwrap(),
                ops,
                http: reqwest::Client::new(),
                token: None,
            },
            tools,
        )
    }

    #[test]
    fn operations_become_tools_with_hints_and_resolved_schemas() {
        let (_, tools) = api(&[]);
        let names: Vec<&str> = tools.iter().map(|t| t.name.as_ref()).collect();
        assert_eq!(names.len(), 3);
        assert!(
            names.contains(&"issues_list") && names.contains(&"issues_create") && names.contains(&"delete_items_id")
        );
        let list = tools.iter().find(|t| t.name == "issues_list").unwrap();
        let props = list.input_schema["properties"].as_object().unwrap();
        assert!(props.contains_key("owner") && props.contains_key("repo") && props.contains_key("labels"));
        assert!(!props.contains_key("X-Trace"));
        assert_eq!(list.annotations.as_ref().unwrap().read_only_hint, Some(true));
        let del = tools.iter().find(|t| t.name == "delete_items_id").unwrap();
        assert_eq!(del.annotations.as_ref().unwrap().destructive_hint, Some(true));
        let create = tools.iter().find(|t| t.name == "issues_create").unwrap();
        assert_eq!(create.input_schema["properties"]["body"]["properties"]["title"], json!({"type": "string"}));
        assert_eq!(create.input_schema["required"], json!(["owner", "repo", "body"]));
    }

    #[test]
    fn allowlist_limits_operations() {
        let (_, tools) = api(&["issues_list".to_string()]);
        assert_eq!(tools.len(), 1);
    }

    #[test]
    fn requests_stay_on_the_base_host_and_encode_arguments() {
        let (api, _) = api(&[]);
        let (m, url, body) =
            api.request("issues_list", &json!({"owner": "a/b?x", "repo": "r", "labels": ["bug", "p1"]})).unwrap();
        assert_eq!(m, reqwest::Method::GET);
        assert_eq!(url.as_str(), "https://api.example.com/v3/repos/a%2Fb%3Fx/r/issues?labels=bug&labels=p1");
        assert!(body.is_none());
        let (_, url, body) =
            api.request("issues_create", &json!({"owner": "o", "repo": "r", "body": {"title": "t"}})).unwrap();
        assert_eq!(url.host_str(), Some("api.example.com"));
        assert_eq!(body, Some(json!({"title": "t"})));
        assert!(api.request("delete_items_id", &json!({"id": ".."})).unwrap_err().contains("invalid"));
        assert!(
            api.request("issues_list", &json!({"owner": "o"})).unwrap_err().contains("missing path parameter repo")
        );
    }
}
