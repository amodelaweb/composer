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
pub const SEARCH_DESCRIPTION: &str = "Query the catalog of upstream MCP servers, their tools and saved scripts with GraphQL. Start with { find(query: \"what you want to do\") { kind name summary typescript } }: it ranks saved scripts, capability verbs (mail, calendar, tasks) and upstream tools by your words and returns each one's TypeScript interface, ready to call in execute. A saved script costs less than new code. Select only the fields you need; { declarations(upstream: \"todoist\") } gives a whole upstream. Tools with risk unclassified are denied.
type Query { find(query: String!, limit: Int = 5): [Hit!]!  triggers: JSON!  grants: JSON!  capabilities: JSON!  stats(days: Int = 7): JSON!  declarations(upstream: String): String!  scripts(match: String): [Script!]!  scriptErrors: [String!]!  proposals(status: String): [Proposal!]!  proposal(id: String!): Proposal  upstreams: [Upstream!]!  upstream(name: String!): Upstream  tools(match: String, upstream: String, limit: Int = 20): [Tool!]! }
type Upstream { name: String!  namespace: String!  connected: Boolean!  error: String  toolCount: Int!  tools(match: String, limit: Int = 20): [Tool!]! }
type Script { name: String!  description: String!  signature: String!  enabled: Boolean!  tool: Boolean!  uses: JSON!  inputSchema: JSON! }
type Proposal { id: String!  tool: String!  args: JSON!  reason: String!  status: String!  result: JSON  error: String  createdAt: Int! }
type Hit { kind: String!  name: String!  summary: String!  typescript: String!  risk: String  mode: String }
type Tool { typescript: String!  name: String!  upstream: String!  risk: String!  suggestedRisk: String!  pin: String!  mode: String!  summary: String!  description: String!  signature: String!  inputSchema: JSON!  outputSchema: JSON }";

/// Where saved scripts are read from, on every query.
pub struct ScriptsDir(pub PathBuf);

/// The run log `stats` reads.
pub struct RunLogPath(pub PathBuf);

/// The workspace a catalog request reads: its connections and its scripts.
pub struct Workspace(pub String);

/// `query` as `workspace` sees it: per-request data replaces the schema's defaults.
pub fn scoped(query: impl Into<String>, scripts: &std::path::Path, workspace: &str) -> async_graphql::Request {
    async_graphql::Request::new(query)
        .data(ScriptsDir(scripts::dir_for(scripts, workspace)))
        .data(Workspace(workspace.to_string()))
}

fn workspace<'a>(ctx: &'a Context<'_>) -> &'a str {
    ctx.data::<Workspace>().map_or(crate::auth::DEFAULT_WORKSPACE, |w| w.0.as_str())
}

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
    /// Everything callable, ranked by the words of `query`: saved scripts, capability verbs
    /// and upstream tools, each with the TypeScript to call it.
    async fn find(&self, ctx: &Context<'_>, query: String, #[graphql(default = 5)] limit: i32) -> Vec<Hit> {
        let words = words(&query);
        let limit = (limit.max(0) as usize).min(MAX_LIMIT);
        let mut hits: Vec<(Rank, Hit)> = Vec::new();
        for s in scripts::load(&ctx.data_unchecked::<ScriptsDir>().0).0.into_iter().filter(|s| s.enabled) {
            let params: Vec<String> = s.params.keys().cloned().collect();
            let fields = [(s.name.clone(), 3), (s.description.clone(), 1), (params.join(" "), 1)];
            if let Some(mut rank) = rank(&words, &fields) {
                rank.1 += 1; // a saved script sends no code: prefer it on a tie
                let doc = s.description.split_whitespace().collect::<Vec<_>>().join(" ");
                let typescript =
                    format!("/** {doc} */\nscripts.{}(args?: {}): Promise<any>", s.name, dts::ts(&s.input_schema(), 1));
                hits.push((
                    rank,
                    Hit {
                        kind: "script".into(),
                        name: format!("scripts.{}", s.name),
                        summary: doc,
                        typescript,
                        risk: None,
                        mode: None,
                    },
                ));
            }
        }
        let registry = registry(ctx);
        for c in crate::capabilities::CONTRACTS {
            let accounts: Vec<String> = registry
                .entries_in(workspace(ctx))
                .iter()
                .flat_map(|e| {
                    e.provides.iter().filter(|p| p.capability == c.name).map(|p| p.account.clone()).collect::<Vec<_>>()
                })
                .collect();
            if accounts.is_empty() {
                continue;
            }
            for (verb, args) in c.verbs {
                let fields = [(format!("{} {verb}", c.name), 3), (format!("{} {}", c.item, accounts.join(" ")), 1)];
                if let Some(rank) = rank(&words, &fields) {
                    let typescript = format!(
                        "// every account at once; or {}.<account>.{verb}(args) for one of: {}\n{}.all.{verb}(args?: {args}): Promise<Envelope<{item}>>\ntype {item} = {}\ntype Envelope<T> = {{ items: T[]; errors: {{ account: string; code: string; message: string }}[]; partial: boolean }}",
                        c.name,
                        accounts.join(", "),
                        c.name,
                        c.item,
                        item = format!("{}Item", capital(c.name))
                    );
                    let summary = format!("{} {verb} across accounts: {}", c.name, accounts.join(", "));
                    hits.push((
                        rank,
                        Hit {
                            kind: "capability".into(),
                            name: format!("{}.all.{verb}", c.name),
                            summary,
                            typescript,
                            risk: None,
                            mode: None,
                        },
                    ));
                }
            }
        }
        for e in registry.entries_in(workspace(ctx)) {
            let Ok(tools) = e.snapshot() else { continue };
            for t in &tools {
                if let Some(rank) = rank(&words, &tool_fields(&e, t)) {
                    let info = info(&e, t, registry.rule_for(workspace(ctx), &e, &t.name, e.risk_of(&t.name)));
                    hits.push((
                        rank,
                        Hit {
                            kind: "tool".into(),
                            name: info.name,
                            summary: info.summary,
                            typescript: info.typescript,
                            risk: Some(info.risk),
                            mode: Some(info.mode),
                        },
                    ));
                }
            }
        }
        hits.sort_by_key(|h| std::cmp::Reverse(h.0));
        hits.into_iter().take(limit).map(|(_, h)| h).collect()
    }

    /// Triggers (schedules, webhooks, upstream events) with their last runs, the event types
    /// they emit, and trigger files that failed to load.
    async fn triggers(&self, ctx: &Context<'_>) -> Json<Value> {
        Json(
            crate::triggers::active()
                .map_or_else(|| serde_json::json!({"triggers": [], "errors": []}), |t| t.summary(workspace(ctx))),
        )
    }

    /// Capability accounts (`mail`, `calendar`, `tasks`) and the plugins behind them.
    async fn capabilities(&self, ctx: &Context<'_>) -> Json<Value> {
        Json(crate::capabilities::summary(registry(ctx), workspace(ctx)))
    }

    /// Usage over the last `days`: runs, script share, per-tool calls and outcomes, latency,
    /// estimated tokens, and raw snippets worth saving as scripts.
    async fn stats(&self, ctx: &Context<'_>, #[graphql(default = 7)] days: u32) -> Json<Value> {
        Json(telemetry::stats(&ctx.data_unchecked::<RunLogPath>().0, days, Some(workspace(ctx))))
    }

    /// TypeScript declarations of every callable namespace (or one upstream), from live schemas.
    async fn declarations(&self, ctx: &Context<'_>, upstream: Option<String>) -> String {
        let all = scripts::load(&ctx.data_unchecked::<ScriptsDir>().0).0;
        let body = dts::declarations(registry(ctx), workspace(ctx), &all, upstream.as_deref());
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

    /// What runs without asking in this workspace because a human said so in an approval
    /// prompt: one tool, or every tool of a risk class on a server. Revoke with `composer revoke`.
    async fn grants(&self, ctx: &Context<'_>) -> Json<Value> {
        Json(serde_json::to_value(registry(ctx).grants.list(workspace(ctx))).unwrap_or_default())
    }

    /// Writes waiting for (or decided by) a human, newest first. Status: pending, running, done, failed, rejected, expired.
    async fn proposals(&self, ctx: &Context<'_>, status: Option<String>) -> Vec<ProposalInfo> {
        registry(ctx).approvals.list(workspace(ctx), status.as_deref()).into_iter().map(ProposalInfo::from).collect()
    }

    async fn proposal(&self, ctx: &Context<'_>, id: String) -> Option<ProposalInfo> {
        registry(ctx).approvals.get(workspace(ctx), &id).map(ProposalInfo::from)
    }

    /// Every registered upstream, connected or not.
    async fn upstreams(&self, ctx: &Context<'_>) -> Vec<Upstream> {
        registry(ctx).entries_in(workspace(ctx)).into_iter().map(|entry| Upstream { entry }).collect()
    }

    /// One upstream by manifest name or namespace.
    async fn upstream(&self, ctx: &Context<'_>, name: String) -> Option<Upstream> {
        registry(ctx)
            .entries_in(workspace(ctx))
            .into_iter()
            .find(|e| e.name == name || e.namespace == name)
            .map(|entry| Upstream { entry })
    }

    /// Tools across all upstreams, ranked: name matches before description matches.
    async fn tools(
        &self,
        ctx: &Context<'_>,
        #[graphql(name = "match")] pattern: Option<String>,
        upstream: Option<String>,
        limit: Option<i32>,
    ) -> Vec<ToolInfo> {
        let entries: Vec<Arc<Entry>> = registry(ctx)
            .entries_in(workspace(ctx))
            .into_iter()
            .filter(|e| match &upstream {
                Some(u) => &e.name == u || &e.namespace == u,
                None => true,
            })
            .collect();
        find(ctx, entries.iter().map(|e| e.as_ref()), pattern.as_deref(), limit)
    }
}

pub struct Upstream {
    entry: Arc<Entry>,
}

#[Object]
impl Upstream {
    async fn name(&self) -> String {
        self.entry.name.clone()
    }
    async fn namespace(&self) -> String {
        self.entry.namespace.clone()
    }
    async fn connected(&self) -> bool {
        self.entry.snapshot().is_ok()
    }
    async fn error(&self) -> Option<String> {
        self.entry.snapshot().err()
    }
    async fn tool_count(&self) -> usize {
        self.entry.snapshot().map_or(0, |t| t.len())
    }
    async fn tools(
        &self,
        ctx: &Context<'_>,
        #[graphql(name = "match")] pattern: Option<String>,
        limit: Option<i32>,
    ) -> Vec<ToolInfo> {
        find(ctx, std::iter::once(self.entry.as_ref()), pattern.as_deref(), limit)
    }
}

#[derive(SimpleObject)]
pub struct Hit {
    /// script, capability or tool.
    kind: String,
    /// What to call in execute, e.g. `scripts.today`, `mail.all.list`, `todoist.findTasks`.
    name: String,
    summary: String,
    /// The interface and the call, as TypeScript.
    typescript: String,
    /// For tools: read, write-soft, write-hard or unclassified (denied).
    risk: Option<String>,
    /// For tools: auto, conditional, approve or deny.
    mode: Option<String>,
}

#[derive(SimpleObject)]
pub struct ToolInfo {
    /// The tool's input (and output) interfaces and its call, as TypeScript.
    typescript: String,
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

fn find<'a>(
    ctx: &Context<'_>,
    entries: impl Iterator<Item = &'a Entry>,
    pattern: Option<&str>,
    limit: Option<i32>,
) -> Vec<ToolInfo> {
    let limit = limit.map_or(DEFAULT_LIMIT, |l| (l.max(0) as usize).min(MAX_LIMIT));
    let query = pattern.map(words).unwrap_or_default();
    let mut hits: Vec<(Rank, ToolInfo)> = Vec::new();
    for e in entries {
        let Ok(tools) = e.snapshot() else { continue };
        for t in &tools {
            let rank = if query.is_empty() { Some(Rank(1, 0)) } else { rank(&query, &tool_fields(e, t)) };
            if let Some(r) = rank {
                let rule = registry(ctx).rule_for(workspace(ctx), e, &t.name, e.risk_of(&t.name));
                hits.push((r, info(e, t, rule)));
            }
        }
    }
    // Stable: equal ranks keep upstream order.
    hits.sort_by_key(|h| std::cmp::Reverse(h.0));
    hits.into_iter().take(limit).map(|(_, t)| t).collect()
}

/// What a tool is found by: its name weighs most, then its upstream, then its description and
/// parameters.
fn tool_fields(e: &Entry, t: &Tool) -> [(String, u32); 4] {
    let params: Vec<String> = t
        .input_schema
        .get("properties")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .map(|(k, v)| format!("{k} {}", v.get("description").and_then(Value::as_str).unwrap_or("")))
        .collect();
    [
        (format!("{} {}", t.name, js_name(&t.name)), 3),
        (format!("{} {}", e.name, e.namespace), 2),
        (t.description.as_deref().unwrap_or("").to_string(), 1),
        (params.join(" "), 1),
    ]
}

/// (every word matched, score): all-word matches first, then by weight.
#[derive(PartialEq, Eq, PartialOrd, Ord, Clone, Copy)]
struct Rank(u8, u32);

/// Lowercase words, split on punctuation and camelCase, with a trailing plural `s` dropped.
fn words(text: &str) -> Vec<String> {
    let mut spaced = String::new();
    let mut prev_lower = false;
    for c in text.chars() {
        if c.is_uppercase() && prev_lower {
            spaced.push(' ');
        }
        prev_lower = c.is_lowercase() || c.is_ascii_digit();
        spaced.push(if c.is_alphanumeric() { c } else { ' ' });
    }
    spaced
        .split_whitespace()
        .map(|w| {
            let w = w.to_lowercase();
            match w.strip_suffix('s') {
                Some(stem) if w.len() > 3 && !w.ends_with("ss") => stem.to_string(),
                _ => w,
            }
        })
        .collect()
}

/// How well `fields` (text, weight) match the query words; `None` when no word matches.
/// Query words of four letters or more also match inside a longer word (`mail` in `gmail`).
fn rank(query: &[String], fields: &[(String, u32)]) -> Option<Rank> {
    let fields: Vec<(Vec<String>, u32)> = fields.iter().map(|(t, w)| (words(t), *w)).collect();
    let (mut matched, mut score) = (0, 0);
    for q in query {
        let best = fields
            .iter()
            .filter(|(ws, _)| ws.iter().any(|w| w == q || (q.len() > 3 && w.contains(q.as_str()))))
            .map(|(_, w)| *w)
            .max();
        if let Some(w) = best {
            matched += 1;
            score += w;
        }
    }
    (matched > 0).then(|| Rank(u8::from(matched == query.len()), score))
}

fn capital(s: &str) -> String {
    let mut c = s.chars();
    c.next().map_or(String::new(), |f| f.to_uppercase().collect::<String>() + c.as_str())
}

/// `rule` is the autonomy in force for the caller's workspace (`Registry::rule_for`).
fn info(e: &Entry, t: &Tool, rule: Option<Rule>) -> ToolInfo {
    let name = format!("{}.{}", e.namespace, js_name(&t.name));
    let risk = e.risk_of(&t.name).to_string();
    let pin = e.pin_of(t);
    let description = t.description.as_deref().unwrap_or("").trim().to_string();
    let schema = Value::Object(t.input_schema.as_ref().clone());
    ToolInfo {
        typescript: dts::tool_typescript(&e.namespace, t),
        signature: format!("{name}({})", ts_type(&schema)),
        summary: description.lines().next().unwrap_or("").chars().take(120).collect(),
        mode: match policy::decide(&e.name, t, &risk, pin, rule.as_ref(), &Value::Null, 0) {
            Decision::Allow => "auto",
            Decision::Approve(_) if rule.as_ref().is_some_and(Rule::has_conditions) => "conditional",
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
        Arc::new(Registry::from_entries(vec![mail, down]))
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
    async fn find_ranks_by_every_word_and_returns_typescript() {
        let data = run(r#"{ find(query: "send an email message") { kind name risk mode typescript } }"#).await;
        let first = &data["find"][0];
        assert_eq!((first["kind"].as_str(), first["name"].as_str()), (Some("tool"), Some("gmailWork.send_message")));
        assert_eq!((first["risk"].as_str(), first["mode"].as_str()), (Some("unclassified"), Some("deny")));

        let data = run(r#"{ find(query: "search threads by labels") { name typescript } }"#).await;
        assert_eq!(data["find"][0]["name"], "gmailWork.search_threads");
        let ts = data["find"][0]["typescript"].as_str().unwrap();
        assert!(ts.contains("interface search_threadsInput {"), "{ts}");
        assert!(ts.contains("  query: string;") && ts.contains("  labels?: string[];"), "{ts}");
        assert!(ts.contains("/** Search mail threads. Long details here. */\ngmailWork.search_threads(args: gmailWork.search_threadsInput): Promise<any>"), "{ts}");

        assert_eq!(run(r#"{ find(query: "calendar invite") { name } }"#).await, json!({"find": []}));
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
            Arc::new(Registry::from_entries(vec![todo])),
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
