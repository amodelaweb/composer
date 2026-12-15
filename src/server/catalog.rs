//! GraphQL catalog over the registry: the agent selects only the fields it needs.

use std::{path::PathBuf, sync::Arc};

use async_graphql::{Context, EmptyMutation, EmptySubscription, Json, Object, SimpleObject};
use rmcp::model::Tool;
use serde_json::Value;

use crate::{
    dts,
    policy::{self, Decision, Rule, approvals::Proposal},
    registry::{Entry, Registry, js_name},
    scripts, telemetry,
};

pub type CatalogSchema = async_graphql::Schema<Query, EmptyMutation, EmptySubscription>;

const DEFAULT_LIMIT: usize = 20;
const MAX_LIMIT: usize = 100;

/// The `search` tool description: compact SDL so the agent never needs introspection.
pub const SEARCH_DESCRIPTION: &str = "Query the catalog of upstream MCP servers, their tools and saved scripts with GraphQL. Check { scripts { name signature } } first: running a saved script costs less than writing new code. Select only the fields you need; for exact argument and result types ask { declarations(upstream: \"todoist\") } (TypeScript) rather than inputSchema. Example: { tools(match: \"mail\", limit: 5) { name risk signature } }. Tools with risk unclassified are denied.
type Query { capabilities: JSON!  stats(days: Int = 7): JSON!  declarations(upstream: String): String!  scripts(match: String): [Script!]!  scriptErrors: [String!]!  proposals(status: String): [Proposal!]!  proposal(id: String!): Proposal  upstreams: [Upstream!]!  upstream(name: String!): Upstream  tools(match: String, upstream: String, limit: Int = 20): [Tool!]! }
type Upstream { name: String!  namespace: String!  connected: Boolean!  error: String  toolCount: Int!  tools(match: String, limit: Int = 20): [Tool!]! }
type Script { name: String!  description: String!  signature: String!  enabled: Boolean!  tool: Boolean!  uses: JSON!  inputSchema: JSON! }
type Proposal { id: String!  tool: String!  args: JSON!  reason: String!  status: String!  result: JSON  error: String  createdAt: Int! }
type Tool { name: String!  upstream: String!  risk: String!  suggestedRisk: String!  pin: String!  mode: String!  summary: String!  description: String!  signature: String!  inputSchema: JSON!  outputSchema: JSON }";

/// Where saved scripts are read from, on every query.
pub struct ScriptsDir(pub PathBuf);

/// The run log `stats` reads.
pub struct RunLogPath(pub PathBuf);

pub fn schema(registry: Arc<Registry>, scripts: PathBuf, run_log: PathBuf) -> CatalogSchema {
    async_graphql::Schema::build(Query, EmptyMutation, EmptySubscription)
        .data(registry)
        .data(ScriptsDir(scripts))
        .data(RunLogPath(run_log))
        .finish()
}

pub struct Query;

#[Object]
impl Query {
    /// Capability accounts (`mail`, `calendar`, `tasks`) and the plugins behind them.
    async fn capabilities(&self, ctx: &Context<'_>) -> Json<Value> {
        Json(crate::capabilities::summary(registry(ctx)))
    }

    /// Usage over the last `days`: runs, script share, per-tool calls and outcomes, latency,
    /// estimated tokens, and raw snippets worth saving as scripts.
    async fn stats(&self, ctx: &Context<'_>, #[graphql(default = 7)] days: u32) -> Json<Value> {
        Json(telemetry::stats(&ctx.data_unchecked::<RunLogPath>().0, days))
    }

    /// TypeScript declarations of every callable namespace (or one upstream), from live schemas.
    async fn declarations(&self, ctx: &Context<'_>, upstream: Option<String>) -> String {
        let all = scripts::load(&ctx.data_unchecked::<ScriptsDir>().0).0;
        let body = dts::declarations(registry(ctx), &all, upstream.as_deref());
        if upstream.is_some() { body } else { format!("{}{body}", dts::PRELUDE) }
    }

    /// Saved scripts. Run one with `execute({ script: name, args })`, or call `scripts.<name>(args)` in a snippet.
    async fn scripts(&self, ctx: &Context<'_>, #[graphql(name = "match")] pattern: Option<String>) -> Vec<ScriptInfo> {
        let needle = pattern.map(|p| p.to_lowercase());
        scripts::load(&ctx.data_unchecked::<ScriptsDir>().0)
            .0
            .into_iter()
            .filter(|s| {
                needle
                    .as_ref()
                    .is_none_or(|n| s.name.to_lowercase().contains(n) || s.description.to_lowercase().contains(n))
            })
            .map(|s| {
                let schema = s.input_schema();
                let uses: serde_json::Map<String, Value> = s
                    .uses
                    .iter()
                    .map(|(k, u)| (k.clone(), serde_json::json!({"version": u.version, "tools": u.tools})))
                    .collect();
                ScriptInfo {
                    signature: format!("scripts.{}({})", s.name, ts_type(&schema)),
                    name: s.name,
                    description: s.description.trim().to_string(),
                    enabled: s.enabled,
                    tool: s.tool,
                    uses: Json(Value::Object(uses)),
                    input_schema: Json(schema),
                }
            })
            .collect()
    }

    /// Script files that failed to load, one line each.
    async fn script_errors(&self, ctx: &Context<'_>) -> Vec<String> {
        scripts::load(&ctx.data_unchecked::<ScriptsDir>().0).1
    }

    /// Writes waiting for (or decided by) a human, newest first. Status: pending, running, done, failed, rejected, expired.
    async fn proposals(&self, ctx: &Context<'_>, status: Option<String>) -> Vec<ProposalInfo> {
        registry(ctx).approvals.list(status.as_deref()).into_iter().map(ProposalInfo::from).collect()
    }

    async fn proposal(&self, ctx: &Context<'_>, id: String) -> Option<ProposalInfo> {
        registry(ctx).approvals.get(&id).map(ProposalInfo::from)
    }

    /// Every registered upstream, connected or not.
    async fn upstreams(&self, ctx: &Context<'_>) -> Vec<Upstream> {
        registry(ctx).entries.iter().enumerate().map(|(i, _)| Upstream { index: i }).collect()
    }

    /// One upstream by manifest name or namespace.
    async fn upstream(&self, ctx: &Context<'_>, name: String) -> Option<Upstream> {
        registry(ctx).entries.iter().position(|e| e.name == name || e.namespace == name).map(|index| Upstream { index })
    }

    /// Tools across all upstreams, ranked: name matches before description matches.
    async fn tools(
        &self,
        ctx: &Context<'_>,
        #[graphql(name = "match")] pattern: Option<String>,
        upstream: Option<String>,
        limit: Option<i32>,
    ) -> Vec<ToolInfo> {
        let entries = registry(ctx).entries.iter().filter(|e| match &upstream {
            Some(u) => &e.name == u || &e.namespace == u,
            None => true,
        });
        find(entries, pattern.as_deref(), limit)
    }
}

pub struct Upstream {
    index: usize,
}

#[Object]
impl Upstream {
    async fn name(&self, ctx: &Context<'_>) -> String {
        entry(ctx, self.index).name.clone()
    }
    async fn namespace(&self, ctx: &Context<'_>) -> String {
        entry(ctx, self.index).namespace.clone()
    }
    async fn connected(&self, ctx: &Context<'_>) -> bool {
        entry(ctx, self.index).snapshot().is_ok()
    }
    async fn error(&self, ctx: &Context<'_>) -> Option<String> {
        entry(ctx, self.index).snapshot().err()
    }
    async fn tool_count(&self, ctx: &Context<'_>) -> usize {
        entry(ctx, self.index).snapshot().map_or(0, |t| t.len())
    }
    async fn tools(
        &self,
        ctx: &Context<'_>,
        #[graphql(name = "match")] pattern: Option<String>,
        limit: Option<i32>,
    ) -> Vec<ToolInfo> {
        find(std::iter::once(entry(ctx, self.index)), pattern.as_deref(), limit)
    }
}

#[derive(SimpleObject)]
pub struct ToolInfo {
    /// Callable path inside execute, e.g. `gmailWork.search_threads`.
    name: String,
    upstream: String,
    /// read, write-soft, write-hard or unclassified (denied).
    risk: String,
    /// Class proposed from the upstream's hints, to copy into the risk map.
    suggested_risk: String,
    /// ok, unpinned or changed; only ok tools can be called.
    pin: String,
    /// What execute gets today: auto (runs), conditional (runs when its auto_when rule matches,
    /// else needs approval), approve (returns a pending proposal) or deny.
    mode: String,
    /// First line of the description, at most 120 chars.
    summary: String,
    description: String,
    /// Short TypeScript-style call shape.
    signature: String,
    input_schema: Json<Value>,
    output_schema: Option<Json<Value>>,
}

#[derive(SimpleObject)]
pub struct ScriptInfo {
    name: String,
    description: String,
    signature: String,
    /// Disabled scripts cannot run.
    enabled: bool,
    /// Also listed as its own MCP tool.
    tool: bool,
    /// Upstream versions and tools it depends on and may call.
    uses: Json<Value>,
    input_schema: Json<Value>,
}

#[derive(SimpleObject)]
pub struct ProposalInfo {
    id: String,
    /// Callable path, e.g. `gmail.reply`.
    tool: String,
    args: Json<Value>,
    reason: String,
    status: String,
    result: Option<Json<Value>>,
    error: Option<String>,
    /// Unix milliseconds.
    created_at: i64,
}

impl From<Proposal> for ProposalInfo {
    fn from(p: Proposal) -> Self {
        ProposalInfo {
            tool: format!("{}.{}", p.namespace, js_name(&p.tool)),
            id: p.id,
            args: Json(p.args),
            reason: p.reason,
            status: p.status.as_str().to_string(),
            result: p.result.map(Json),
            error: p.error,
            created_at: p.created_at as i64,
        }
    }
}

fn registry<'a>(ctx: &Context<'a>) -> &'a Registry {
    ctx.data_unchecked::<Arc<Registry>>()
}

fn entry<'a>(ctx: &Context<'a>, index: usize) -> &'a Entry {
    &registry(ctx).entries[index]
}

fn find<'a>(entries: impl Iterator<Item = &'a Entry>, pattern: Option<&str>, limit: Option<i32>) -> Vec<ToolInfo> {
    let limit = limit.map_or(DEFAULT_LIMIT, |l| (l.max(0) as usize).min(MAX_LIMIT));
    let needle = pattern.map(str::to_lowercase);
    let snapshots: Vec<(&Entry, Vec<Tool>)> = entries.filter_map(|e| Some((e, e.snapshot().ok()?))).collect();
    let mut hits: Vec<(u8, &Entry, &Tool)> = snapshots
        .iter()
        .flat_map(|(e, tools)| tools.iter().map(move |t| (*e, t)))
        .filter_map(|(e, t)| {
            let rank = match &needle {
                None => 0,
                // Raw upstream name or the name snippets call (`find-tasks` / `findTasks`).
                Some(n)
                    if t.name.to_lowercase().contains(n.as_str())
                        || js_name(&t.name).to_lowercase().contains(n.as_str()) =>
                {
                    0
                }
                Some(n) if t.description.as_deref().unwrap_or("").to_lowercase().contains(n.as_str()) => 1,
                Some(_) => return None,
            };
            Some((rank, e, t))
        })
        .collect();
    hits.sort_by_key(|(rank, _, _)| *rank);
    hits.into_iter().take(limit).map(|(_, e, t)| info(e, t)).collect()
}

fn info(e: &Entry, t: &Tool) -> ToolInfo {
    let name = format!("{}.{}", e.namespace, js_name(&t.name));
    let risk = e.risk_of(&t.name).to_string();
    let pin = e.pin_of(t);
    let description = t.description.as_deref().unwrap_or("").trim().to_string();
    let schema = Value::Object(t.input_schema.as_ref().clone());
    ToolInfo {
        signature: format!("{name}({})", ts_type(&schema)),
        summary: description.lines().next().unwrap_or("").chars().take(120).collect(),
        mode: match policy::decide(&e.name, t, &risk, pin, e.autonomy.get(t.name.as_ref()), &Value::Null, 0) {
            Decision::Allow => "auto",
            Decision::Approve(_) if e.autonomy.get(t.name.as_ref()).is_some_and(Rule::has_conditions) => "conditional",
            Decision::Approve(_) => "approve",
            Decision::Deny(_) => "deny",
        }
        .to_string(),
        suggested_risk: policy::suggest(t).to_string(),
        pin: pin.as_str().to_string(),
        risk,
        upstream: e.name.clone(),
        description,
        input_schema: Json(schema),
        output_schema: t.output_schema.as_ref().map(|s| Json(Value::Object(s.as_ref().clone()))),
        name,
    }
}

/// JSON Schema -> one-line TypeScript type. Nested objects collapse to `object` to stay short.
fn ts_type(s: &Value) -> String {
    if let Some(variants) = s.get("enum").and_then(Value::as_array) {
        return variants.iter().map(Value::to_string).collect::<Vec<_>>().join(" | ");
    }
    match s.get("type").and_then(Value::as_str) {
        Some("string") => "string".into(),
        Some("number" | "integer") => "number".into(),
        Some("boolean") => "boolean".into(),
        Some("null") => "null".into(),
        Some("array") => {
            let item = s.get("items").map_or("unknown".into(), |i| match i.get("type").and_then(Value::as_str) {
                Some("object") => "object".into(),
                _ => ts_type(i),
            });
            if item.contains(' ') { format!("({item})[]") } else { format!("{item}[]") }
        }
        Some("object") | None if s.get("properties").is_some() => {
            let required: Vec<&str> = s
                .get("required")
                .and_then(Value::as_array)
                .map(|r| r.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            let props = s["properties"].as_object().into_iter().flatten().map(|(k, v)| {
                let opt = if required.contains(&k.as_str()) { "" } else { "?" };
                let ty = match v.get("type").and_then(Value::as_str) {
                    Some("object") => "object".into(),
                    _ => ts_type(v),
                };
                format!("{k}{opt}: {ty}")
            });
            format!("{{ {} }}", props.collect::<Vec<_>>().join(", "))
        }
        Some("object") => "object".into(),
        _ => "unknown".into(),
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::BTreeMap, sync::Arc};

    use rmcp::model::Tool;
    use serde_json::{Value, json};

    use super::{SEARCH_DESCRIPTION, schema};
    use crate::registry::{Entry, Registry, tool_hash};

    fn tool(name: &str, description: &str, input: Value) -> Tool {
        Tool::new(name.to_string(), description.to_string(), Arc::new(input.as_object().unwrap().clone()))
    }

    fn registry() -> Arc<Registry> {
        let search = tool(
            "search_threads",
            "Search mail threads.\nLong details here.",
            json!({"type": "object", "properties": {
                "query": {"type": "string"},
                "limit": {"type": "integer"},
                "labels": {"type": "array", "items": {"type": "string"}},
                "order": {"enum": ["asc", "desc"]}
            }, "required": ["query"]}),
        );
        let pins = BTreeMap::from([("search_threads".to_string(), tool_hash(&search))]);
        let mail = Entry::fixture(
            "gmail-work",
            BTreeMap::from([("search_threads".to_string(), "read".to_string())]),
            pins,
            Ok(vec![
                search,
                tool(
                    "send_message",
                    "Send an email.",
                    json!({"type": "object", "properties": {"to": {"type": "string"}}}),
                ),
            ]),
        );
        let down = Entry::fixture("todoist", BTreeMap::new(), BTreeMap::new(), Err("timed out".into()));
        Arc::new(Registry { entries: vec![mail, down], ..Default::default() })
    }

    async fn run(query: &str) -> Value {
        let res =
            schema(registry(), std::path::PathBuf::from("/nonexistent"), std::path::PathBuf::from("/nonexistent"))
                .execute(query)
                .await;
        assert!(res.errors.is_empty(), "{:?}", res.errors);
        res.data.into_json().unwrap()
    }

    #[tokio::test]
    async fn lists_upstreams_with_status() {
        let data = run("{ upstreams { name connected error toolCount } }").await;
        assert_eq!(
            data,
            json!({"upstreams": [
                {"name": "gmail-work", "connected": true, "error": null, "toolCount": 2},
                {"name": "todoist", "connected": false, "error": "timed out", "toolCount": 0}
            ]})
        );
    }

    #[tokio::test]
    async fn returns_only_selected_fields() {
        let data = run(r#"{ tools(match: "search") { name risk signature summary } }"#).await;
        assert_eq!(
            data,
            json!({"tools": [{
                "name": "gmailWork.search_threads",
                "risk": "read",
                "signature": r#"gmailWork.search_threads({ labels?: string[], limit?: number, order?: "asc" | "desc", query: string })"#,
                "summary": "Search mail threads."
            }]})
        );
    }

    #[tokio::test]
    async fn unclassified_tools_are_marked_and_description_matches_rank_after_names() {
        let data =
            run(r#"{ upstream(name: "gmailWork") { tools(match: "mail") { name risk suggestedRisk pin mode } } }"#)
                .await;
        assert_eq!(
            data,
            json!({"upstream": {"tools": [
                {"name": "gmailWork.search_threads", "risk": "read", "suggestedRisk": "write-soft", "pin": "ok", "mode": "auto"},
                {"name": "gmailWork.send_message", "risk": "unclassified", "suggestedRisk": "write-soft", "pin": "unpinned", "mode": "deny"}
            ]}})
        );
    }

    /// Every field the SDL in the tool description promises must exist.
    #[tokio::test]
    async fn search_matches_the_callable_name_too() {
        let todo = Entry::fixture(
            "todoist",
            BTreeMap::new(),
            BTreeMap::new(),
            Ok(vec![tool("find-tasks-by-date", "Tasks by date", json!({"type": "object"}))]),
        );
        let res = schema(
            Arc::new(Registry { entries: vec![todo], ..Default::default() }),
            std::path::PathBuf::from("/nonexistent"),
            std::path::PathBuf::from("/nonexistent"),
        )
        .execute(r#"{ tools(match: "findTasksByDate") { name } }"#)
        .await;
        assert_eq!(res.data.into_json().unwrap(), json!({"tools": [{"name": "todoist.findTasksByDate"}]}));
    }

    #[tokio::test]
    async fn documented_sdl_matches_schema() {
        let sdl =
            schema(registry(), std::path::PathBuf::from("/nonexistent"), std::path::PathBuf::from("/nonexistent"))
                .sdl();
        for field in [
            "upstreams",
            "toolCount",
            "suggestedRisk",
            "mode",
            "pin",
            "proposals",
            "createdAt",
            "scriptErrors",
            "declarations",
            "capabilities",
            "enabled",
            "uses",
            "stats",
            "inputSchema",
            "outputSchema",
            "signature",
            "summary",
            "namespace",
        ] {
            assert!(SEARCH_DESCRIPTION.contains(field) && sdl.contains(field), "{field}");
        }
    }
}
