//! GraphQL catalog over the registry: the agent selects only the fields it needs.

use std::{collections::BTreeMap, sync::Arc};

use async_graphql::{Context, EmptyMutation, EmptySubscription, Json, Object, SimpleObject};
use rmcp::model::Tool;
use serde_json::Value;

use crate::{
    dts,
    policy::{self, Decision, Rule, approvals::Proposal},
    registry::{Entry, Registry, js_name},
    scripts,
    tags::Custom,
    telemetry::RunLog,
};

pub type CatalogSchema = async_graphql::Schema<Query, EmptyMutation, EmptySubscription>;

const DEFAULT_LIMIT: usize = 20;
const MAX_LIMIT: usize = 100;

/// The `search` tool description: compact SDL so the agent never needs introspection.
pub const SEARCH_DESCRIPTION: &str = "Find what to call. Plain words (`{query: \"add a task\"}`) or a callable's name (`{query: \"todoist.addTasks\"}`) return the best matches with their TypeScript, in one call. For more, query the catalog of upstream MCP servers, their tools and saved scripts with GraphQL. Start with { find(query: \"what you want to do\") { kind name summary typescript } }: it ranks saved scripts, capability verbs (mail, calendar, tasks) and upstream tools by your words and their tags and returns each one's TypeScript interface, ready to call in execute. To narrow down step by step: { tags { name count description } }, then { tools(tag: \"…\") { name summary } } or find(query, tag), then the typescript of the few you need. A saved script costs less than new code. Select only the fields you need; { declarations(upstream: \"todoist\") } gives a whole upstream. Tools with risk unclassified are denied.
type Query { find(query: String!, tag: String, limit: Int = 5): [Hit!]!  tags: [Tag!]!  triggers: JSON!  grants: JSON!  capabilities: JSON!  stats(days: Int = 7, scope: String): JSON!  declarations(upstream: String): String!  scripts(match: String): [Script!]!  scriptErrors: [String!]!  proposals(status: String): [Proposal!]!  proposal(id: String!): Proposal  upstreams: [Upstream!]!  upstream(name: String!): Upstream  tools(match: String, upstream: String, tag: String, limit: Int = 20): [Tool!]! }
type Tag { name: String!  count: Int!  description: String!  source: String! }
type Upstream { name: String!  namespace: String!  connected: Boolean!  error: String  toolCount: Int!  tags: [String!]!  note: String!  tools(match: String, tag: String, limit: Int = 20): [Tool!]! }
type Script { name: String!  description: String!  signature: String!  enabled: Boolean!  tool: Boolean!  tags: [String!]!  uses: JSON!  inputSchema: JSON!  outputSchema: JSON }
type Proposal { id: String!  tool: String!  args: JSON!  reason: String!  status: String!  result: JSON  error: String  createdAt: Int! }
type Hit { kind: String!  name: String!  summary: String!  typescript: String!  tags: [String!]!  risk: String  mode: String }
type Tool { typescript: String!  name: String!  upstream: String!  tags: [String!]!  risk: String!  suggestedRisk: String!  pin: String!  mode: String!  summary: String!  description: String!  signature: String!  inputSchema: JSON!  outputSchema: JSON }";

/// Where saved scripts are read from, on every query.
pub struct ScriptsDir(pub scripts::Shelf);

/// The workspace a catalog request reads: its connections and its scripts.
pub struct Workspace(pub String);

/// Who asks, and whether they approve in the workspace: whose usage `stats` shows them.
pub struct Caller {
    pub name: String,
    pub approver: bool,
}

/// `query` as `workspace` sees it: per-request data replaces the schema's defaults. Plain words
/// (anything not shaped like GraphQL) run as `find`, with each hit's TypeScript.
pub fn scoped(query: impl Into<String>, scripts: &scripts::Library, workspace: &str) -> async_graphql::Request {
    let query = query.into();
    let text = query.trim();
    let graphql = text.starts_with('{')
        || ["query", "fragment"].iter().any(|k| {
            text.strip_prefix(k)
                .is_some_and(|rest| rest.starts_with(|c: char| c.is_whitespace() || c == '{' || c == '('))
        });
    let request = if graphql {
        async_graphql::Request::new(query)
    } else {
        async_graphql::Request::new("query($q: String!) { find(query: $q, limit: 8) { kind name summary typescript } }")
            .variables(async_graphql::Variables::from_json(serde_json::json!({ "q": text })))
    };
    request.data(ScriptsDir(scripts.shelf(workspace))).data(Workspace(workspace.to_string()))
}

fn workspace<'a>(ctx: &'a Context<'_>) -> &'a str {
    ctx.data::<Workspace>().map_or(crate::auth::DEFAULT_WORKSPACE, |w| w.0.as_str())
}

pub fn schema(registry: Arc<Registry>, scripts: &scripts::Library, run_log: Arc<RunLog>) -> CatalogSchema {
    async_graphql::Schema::build(Query, EmptyMutation, EmptySubscription)
        .data(registry)
        .data(ScriptsDir(scripts.shelf(crate::auth::DEFAULT_WORKSPACE)))
        .data(run_log)
        .finish()
}

pub struct Query;

#[Object]
impl Query {
    /// Everything callable, ranked by the words of `query`: saved scripts, capability verbs
    /// and upstream tools, each with the TypeScript to call it.
    async fn find(
        &self,
        ctx: &Context<'_>,
        query: String,
        tag: Option<String>,
        #[graphql(default = 5)] limit: i32,
    ) -> Vec<Hit> {
        let words = words(&query);
        let limit = (limit.max(0) as usize).min(MAX_LIMIT);
        let custom = custom(ctx);
        let wanted = |tags: &[String]| tag.as_ref().is_none_or(|t| tags.contains(t));
        let mut hits: Vec<(Rank, Hit)> = Vec::new();
        for s in ctx.data_unchecked::<ScriptsDir>().0.load().0.into_iter().filter(|s| s.enabled) {
            let tags = script_tags(&s, &custom);
            if !wanted(&tags) {
                continue;
            }
            let params: Vec<String> = s.params.keys().cloned().collect();
            let mut fields = vec![(s.name.clone(), 3), (s.description.clone(), 1), (params.join(" "), 1)];
            fields.extend(tag_fields(&tags, &custom));
            if let Some(mut rank) = rank(&words, &fields) {
                rank.1 += 1; // a saved script sends no code: prefer it on a tie
                let doc = s.description.split_whitespace().collect::<Vec<_>>().join(" ");
                let typescript = format!(
                    "/** {doc} */\nscripts.{}(args?: {}): Promise<{}>",
                    s.name,
                    dts::ts(&s.input_schema(), 1),
                    s.output_type()
                );
                hits.push((
                    rank,
                    Hit {
                        kind: "script".into(),
                        name: format!("scripts.{}", s.name),
                        summary: doc,
                        typescript,
                        tags,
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
            let tags = vec![c.name.to_string()];
            if !wanted(&tags) {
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
                            tags: tags.clone(),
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
                let tags = tool_tags(&e, t, &custom);
                if !wanted(&tags) {
                    continue;
                }
                let fields: Vec<(String, u32)> =
                    tool_fields(&e, t).into_iter().chain(tag_fields(&tags, &custom)).collect();
                if let Some(rank) = rank(&words, &fields) {
                    let info = info(&e, t, registry.rule_for(workspace(ctx), &e, &t.name, e.risk_of(&t.name)), tags);
                    hits.push((
                        rank,
                        Hit {
                            kind: "tool".into(),
                            name: info.name,
                            summary: info.summary,
                            typescript: info.typescript,
                            tags: info.tags,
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

    /// The groups of this workspace's tools and scripts, most members first. List them first,
    /// then `tools(tag:)` or `find(query, tag:)` for one group.
    async fn tags(&self, ctx: &Context<'_>) -> Vec<TagInfo> {
        tag_summary(registry(ctx), &ctx.data_unchecked::<ScriptsDir>().0.load().0, workspace(ctx))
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
    /// estimated tokens, and raw snippets worth saving as scripts. `scope`: `mine` (your runs)
    /// or `workspace` (everyone's; approvers, or members where the workspace shares its totals).
    /// By default an approver gets the workspace, anyone else their own.
    async fn stats(
        &self,
        ctx: &Context<'_>,
        #[graphql(default = 7)] days: u32,
        scope: Option<String>,
    ) -> async_graphql::Result<Json<Value>> {
        let (log, ws) = (ctx.data_unchecked::<Arc<RunLog>>(), workspace(ctx));
        let who = ctx.data::<Caller>()?;
        let user = log.view(ws, &who.name, who.approver, scope.as_deref())?;
        let mut stats = log.stats(days, Some(ws), user.as_deref());
        if user.is_none() && !who.approver {
            // Shared totals, not who ran what.
            stats.as_object_mut().map(|o| (o.remove("clients"), o.remove("typeErrors")));
        }
        Ok(Json(stats))
    }

    /// TypeScript declarations of every callable namespace (or one upstream), from live schemas.
    async fn declarations(&self, ctx: &Context<'_>, upstream: Option<String>) -> String {
        let all = ctx.data_unchecked::<ScriptsDir>().0.load().0;
        let body = dts::declarations(registry(ctx), workspace(ctx), &all, upstream.as_deref());
        if upstream.is_some() { body } else { format!("{}{body}", dts::PRELUDE) }
    }

    /// Saved scripts. Run one with `execute({ script: name, args })`, or call `scripts.<name>(args)` in a snippet.
    async fn scripts(&self, ctx: &Context<'_>, #[graphql(name = "match")] pattern: Option<String>) -> Vec<ScriptInfo> {
        let needle = pattern.map(|p| p.to_lowercase());
        ctx.data_unchecked::<ScriptsDir>()
            .0
            .load()
            .0
            .into_iter()
            .filter(|s| {
                needle
                    .as_ref()
                    .is_none_or(|n| s.name.to_lowercase().contains(n) || s.description.to_lowercase().contains(n))
            })
            .map(|s| {
                let tags = script_tags(&s, &custom(ctx));
                let schema = s.input_schema();
                let uses: serde_json::Map<String, Value> = s
                    .uses
                    .iter()
                    .map(|(k, u)| (k.clone(), serde_json::json!({"version": u.version, "tools": u.tools})))
                    .collect();
                ScriptInfo {
                    signature: format!("scripts.{}({}): Promise<{}>", s.name, ts_type(&schema), s.output_type()),
                    output_schema: s.output.clone().map(Json),
                    name: s.name,
                    description: s.description.trim().to_string(),
                    enabled: s.enabled,
                    tool: s.tool,
                    tags,
                    uses: Json(Value::Object(uses)),
                    input_schema: Json(schema),
                }
            })
            .collect()
    }

    /// Script files that failed to load, one line each.
    async fn script_errors(&self, ctx: &Context<'_>) -> Vec<String> {
        ctx.data_unchecked::<ScriptsDir>().0.load().1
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
        tag: Option<String>,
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
        find(ctx, entries.iter().map(|e| e.as_ref()), pattern.as_deref(), tag.as_deref(), limit)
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
    /// The server's own tags (the admin page's, else the manifest's).
    async fn tags(&self) -> Vec<String> {
        self.entry.server_tags()
    }
    /// What to know before calling it; its tools' TypeScript starts with it too.
    async fn note(&self) -> String {
        self.entry.note()
    }
    async fn tools(
        &self,
        ctx: &Context<'_>,
        #[graphql(name = "match")] pattern: Option<String>,
        tag: Option<String>,
        limit: Option<i32>,
    ) -> Vec<ToolInfo> {
        find(ctx, std::iter::once(self.entry.as_ref()), pattern.as_deref(), tag.as_deref(), limit)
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
    /// Groups it belongs to: see `tags`.
    tags: Vec<String>,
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
    /// Groups it belongs to: the manifest's, its risk class, its capabilities and custom ones.
    tags: Vec<String>,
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
    tags: Vec<String>,
    /// Upstream versions and tools it depends on and may call.
    uses: Json<Value>,
    input_schema: Json<Value>,
    /// What it returns; null when it declares nothing.
    output_schema: Option<Json<Value>>,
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
    tag: Option<&str>,
    limit: Option<i32>,
) -> Vec<ToolInfo> {
    let limit = limit.map_or(DEFAULT_LIMIT, |l| (l.max(0) as usize).min(MAX_LIMIT));
    let query = pattern.map(words).unwrap_or_default();
    let custom = custom(ctx);
    let mut hits: Vec<(Rank, u8, ToolInfo)> = Vec::new();
    for e in entries {
        let Ok(tools) = e.snapshot() else { continue };
        for t in &tools {
            let tags = tool_tags(e, t, &custom);
            if tag.is_some_and(|want| !tags.iter().any(|t| t == want)) {
                continue;
            }
            let fields: Vec<(String, u32)> = tool_fields(e, t).into_iter().chain(tag_fields(&tags, &custom)).collect();
            let rank = if query.is_empty() { Some(Rank(1, 0)) } else { rank(&query, &fields) };
            if let Some(r) = rank {
                let rule = registry(ctx).rule_for(workspace(ctx), e, &t.name, e.risk_of(&t.name));
                hits.push((r, typed_level(e, t), info(e, t, rule, tags)));
            }
        }
    }
    // Equal ranks: tools that declare their output first, then ones whose results were learned,
    // then upstream order (the sort is stable).
    hits.sort_by_key(|h| std::cmp::Reverse((h.0, h.1)));
    hits.into_iter().take(limit).map(|(_, _, t)| t).collect()
}

/// 2: the server declares what comes back; 1: learned from its results; 0: `any` so far.
fn typed_level(e: &Entry, t: &Tool) -> u8 {
    if t.output_schema.is_some() {
        return 2;
    }
    u8::from(e.shapes.read().expect("shapes lock").get(t.name.as_ref()).is_some())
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

/// The custom tags of the request's workspace.
fn custom(ctx: &Context<'_>) -> Vec<Custom> {
    registry(ctx).tags.list(workspace(ctx))
}

/// `own` and the custom tags that cover `name`, sorted, each once.
fn with_custom(mut own: Vec<String>, name: &str, custom: &[Custom]) -> Vec<String> {
    own.extend(custom.iter().filter(|c| c.covers(name)).map(|c| c.name.clone()));
    own.sort();
    own.dedup();
    own
}

fn tool_tags(e: &Entry, t: &Tool, custom: &[Custom]) -> Vec<String> {
    with_custom(e.tags_of(&t.name), &format!("{}.{}", e.namespace, js_name(&t.name)), custom)
}

fn script_tags(s: &scripts::Script, custom: &[Custom]) -> Vec<String> {
    let mut own = s.tags.clone();
    own.push("script".into());
    with_custom(own, &format!("scripts.{}", s.name), custom)
}

/// What tags add to a search: the tag names, and the descriptions of the custom ones, so a
/// use case described in words ranks its tools.
fn tag_fields(tags: &[String], custom: &[Custom]) -> [(String, u32); 2] {
    let described: Vec<&str> =
        custom.iter().filter(|c| tags.contains(&c.name)).map(|c| c.description.as_str()).collect();
    [(tags.join(" "), 2), (described.join(" "), 1)]
}

/// Tags Composer gives on its own, and what they mean.
const AUTO_TAGS: [(&str, &str); 7] = [
    ("read", "Reads only"),
    ("write-soft", "Changes that can be undone"),
    ("write-hard", "Deletes, payments and other changes that are hard to undo"),
    ("script", "Saved scripts: one call, no code to send"),
    ("mail", "Mail across accounts"),
    ("calendar", "Calendars across accounts"),
    ("tasks", "Tasks across accounts"),
];

#[derive(SimpleObject)]
pub struct TagInfo {
    name: String,
    /// Tools and scripts with it in this workspace.
    count: usize,
    description: String,
    /// custom (defined in the admin page), manifest, or auto (risk class, capability, script).
    source: String,
}

/// Every tag of `workspace` with how many tools and scripts carry it, most first. Custom tags
/// that cover nothing yet are listed with count 0.
pub fn tag_summary(registry: &Registry, scripts: &[scripts::Script], workspace: &str) -> Vec<TagInfo> {
    let custom = registry.tags.list(workspace);
    let mut counts: BTreeMap<String, usize> = custom.iter().map(|c| (c.name.clone(), 0)).collect();
    for e in registry.entries_in(workspace) {
        for t in e.snapshot().unwrap_or_default() {
            for tag in tool_tags(&e, &t, &custom) {
                *counts.entry(tag).or_default() += 1;
            }
        }
    }
    for s in scripts.iter().filter(|s| s.enabled) {
        for tag in script_tags(s, &custom) {
            *counts.entry(tag).or_default() += 1;
        }
    }
    let mut out: Vec<TagInfo> = counts
        .into_iter()
        .map(|(name, count)| {
            let mine = custom.iter().find(|c| c.name == name);
            let auto = AUTO_TAGS.iter().find(|(n, _)| *n == name);
            let (source, description) = match (mine, auto) {
                (Some(c), _) => ("custom", c.description.clone()),
                (None, Some((_, d))) => ("auto", d.to_string()),
                (None, None) => ("manifest", String::new()),
            };
            TagInfo { name, count, description, source: source.into() }
        })
        .collect();
    out.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.name.cmp(&b.name)));
    out
}

/// One line for the `search` description: this workspace's tags and their sizes, so an agent
/// knows the groups before its first query.
pub fn tag_line(registry: &Registry, scripts: &[scripts::Script], workspace: &str) -> Option<String> {
    let tags: Vec<String> = tag_summary(registry, scripts, workspace)
        .into_iter()
        .filter(|t| t.count > 0)
        .take(TAG_LINE_MAX)
        .map(|t| format!("{} ({})", t.name, t.count))
        .collect();
    (!tags.is_empty()).then(|| format!("\nTags here: {}.", tags.join(", ")))
}

/// At most this many tags in the `search` description; `{ tags }` lists all.
const TAG_LINE_MAX: usize = 30;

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
fn info(e: &Entry, t: &Tool, rule: Option<Rule>, tags: Vec<String>) -> ToolInfo {
    let name = format!("{}.{}", e.namespace, js_name(&t.name));
    let risk = e.risk_of(&t.name).to_string();
    let pin = e.pin_of(t);
    let description = t.description.as_deref().unwrap_or("").trim().to_string();
    let schema = Value::Object(t.input_schema.as_ref().clone());
    ToolInfo {
        typescript: dts::noted(
            &e.note(),
            dts::tool_typescript(&e.namespace, t, e.shapes.read().expect("shapes lock").get(t.name.as_ref())),
        ),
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
        tags,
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

    use super::{CatalogSchema, SEARCH_DESCRIPTION, schema};
    use crate::registry::{Entry, Registry, tool_hash};
    use crate::{scripts, telemetry::RunLog};

    fn tool(name: &str, description: &str, input: Value) -> Tool {
        Tool::new(name.to_string(), description.to_string(), Arc::new(input.as_object().unwrap().clone()))
    }

    /// A catalog with no scripts and an empty run log.
    fn bare(registry: Arc<Registry>) -> CatalogSchema {
        let store = crate::memory::open("memory").unwrap();
        schema(registry, &scripts::Library::new("/nonexistent".into(), store.clone()), Arc::new(RunLog::new(store)))
    }

    fn registry() -> Arc<Registry> {
        Arc::new(Registry::from_entries(entries()))
    }

    fn entries() -> Vec<Entry> {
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
        vec![mail, down]
    }

    async fn run(query: &str) -> Value {
        let res = bare(registry()).execute(query).await;
        assert!(res.errors.is_empty(), "{:?}", res.errors);
        res.data.into_json().unwrap()
    }

    /// gmail-work tagged `mail-ops` in its manifest, `send_message` also `outbound`, and a custom
    /// `inbox-zero` tag over its search tools described as triaging unread messages.
    fn tagged() -> Arc<Registry> {
        let mut entries = entries();
        entries[0].tags = vec!["mail-ops".into()];
        entries[0].tool_tags = BTreeMap::from([("send_message".into(), vec!["outbound".into()])]);
        let registry = Registry::from_entries(entries).with_store(crate::memory::open("memory").unwrap()).unwrap();
        let custom = crate::tags::Custom {
            name: "inbox-zero".into(),
            description: "triage unread messages".into(),
            tools: vec!["gmailWork.search_*".into()],
        };
        registry.tags.put("default", custom, "test").unwrap();
        Arc::new(registry)
    }

    async fn run_tagged(query: &str) -> Value {
        let res = bare(tagged()).execute(query).await;
        assert!(res.errors.is_empty(), "{:?}", res.errors);
        res.data.into_json().unwrap()
    }

    #[tokio::test]
    async fn tags_group_tools_from_manifests_risk_and_custom_definitions() {
        let data = run_tagged("{ tags { name count source description } }").await;
        let tag = |name: &str| data["tags"].as_array().unwrap().iter().find(|t| t["name"] == name).cloned();
        assert_eq!(
            tag("mail-ops"),
            Some(json!({"name": "mail-ops", "count": 2, "source": "manifest", "description": ""}))
        );
        assert_eq!(tag("inbox-zero").unwrap()["count"], 1);
        assert_eq!(tag("inbox-zero").unwrap()["source"], "custom");
        assert_eq!(tag("read").unwrap()["source"], "auto");
        assert_eq!(data["tags"][0]["name"], "mail-ops", "most members first");

        // One group at a time: only its tools, each with every tag it has.
        let data = run_tagged(r#"{ tools(tag: "inbox-zero") { name tags } }"#).await;
        assert_eq!(
            data["tools"],
            json!([{"name": "gmailWork.search_threads", "tags": ["inbox-zero", "mail-ops", "read"]}])
        );
        let data = run_tagged(r#"{ upstream(name: "gmail-work") { tags tools(tag: "outbound") { name } } }"#).await;
        assert_eq!(data["upstream"], json!({"tags": ["mail-ops"], "tools": [{"name": "gmailWork.send_message"}]}));

        // A custom tag's description finds its tools by words they do not contain themselves.
        let data = run_tagged(r#"{ find(query: "triage") { name tags } }"#).await;
        assert_eq!(data["find"][0]["name"], "gmailWork.search_threads");
        let data = run_tagged(r#"{ find(query: "send email", tag: "read") { name } }"#).await;
        assert_eq!(data["find"], json!([]), "a write is not in the read group");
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
    async fn plain_words_and_names_search_without_graphql() {
        let store = crate::memory::open("memory").unwrap();
        let lib = scripts::Library::new("/nonexistent".into(), store);
        let schema = bare(registry());
        let hits = |q: &str| {
            let request = super::scoped(q, &lib, "default");
            let schema = schema.clone();
            async move { schema.execute(request).await.data.into_json().unwrap()["find"].clone() }
        };
        let by_words = hits("search threads by labels").await;
        assert_eq!(by_words[0]["name"], "gmailWork.search_threads", "{by_words}");
        assert!(by_words[0]["typescript"].as_str().unwrap().contains("labels?: string[]"), "{by_words}");
        let by_name = hits("gmailWork.search_threads").await;
        assert_eq!(by_name[0]["name"], "gmailWork.search_threads", "{by_name}");
        // GraphQL still runs as GraphQL.
        let request = super::scoped("{ tags { name } }", &lib, "default");
        assert!(schema.execute(request).await.errors.is_empty());
    }

    #[tokio::test]
    async fn search_matches_the_callable_name_too() {
        let todo = Entry::fixture(
            "todoist",
            BTreeMap::new(),
            BTreeMap::new(),
            Ok(vec![tool("find-tasks-by-date", "Tasks by date", json!({"type": "object"}))]),
        );
        let res = bare(Arc::new(Registry::from_entries(vec![todo])))
            .execute(r#"{ tools(match: "findTasksByDate") { name } }"#)
            .await;
        assert_eq!(res.data.into_json().unwrap(), json!({"tools": [{"name": "todoist.findTasksByDate"}]}));
    }

    #[tokio::test]
    async fn documented_sdl_matches_schema() {
        let sdl = bare(registry()).sdl();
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
