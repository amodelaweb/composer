//! MCP front door: exactly two tools, search and execute.

pub mod catalog;

use std::{
    collections::{BTreeMap, HashMap},
    sync::{Arc, Mutex, mpsc as std_mpsc},
    time::{Duration, Instant},
};

use rmcp::{
    ErrorData, Peer, RoleServer, ServerHandler,
    handler::server::{
        tool::{InputResponses, RequestState, ToolCallContext},
        wrapper::Parameters,
    },
    model::{
        CallToolRequestParams, CallToolResponse, CallToolResult, CustomNotification, CustomRequest, CustomResult,
        ElicitRequestParams, ErrorCode, Implementation, InputRequest, InputRequiredResult, ListResourcesResult,
        ListToolsResult, MetaObject, PaginatedRequestParams, ReadResourceRequestParams, ReadResourceResponse,
        ReadResourceResult, ServerCapabilities, ServerConfig, ServerNotification, Tool,
    },
    schemars,
    service::{ElicitationMode, RequestContext},
    tool, tool_handler, tool_router,
};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::mpsc;

use crate::{
    auth::Principal,
    capabilities,
    memory::{self, MemoryStore},
    registry::{self, Registry},
    runtime::{self, Answer, AskFn, Question},
    sandbox, scripts,
    telemetry::RunLog,
};

/// The MCP Apps view (`io.modelcontextprotocol/ui`) that renders execute results.
pub const VIEW_URI: &str = "ui://composer/view";
const VIEW_MIME: &str = "text/html;profile=mcp-app";
const VIEW_HTML: &str = include_str!("view.html");
/// The snippet formatter the view shows code with (tested on its own in `tests/code.test.js`).
const CODE_JS: &str = include_str!("code.js");

/// The view, with the formatter inlined: a view loads nothing from elsewhere.
fn view_html() -> String {
    VIEW_HTML.replace("/* code.js */", CODE_JS)
}
const UI_EXTENSION: &str = "io.modelcontextprotocol/ui";

/// How long a human may take to answer before the question counts as cancelled.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(600);
const INPUT_KEY: &str = "question";

type Ask = (Question, std_mpsc::SyncSender<Answer>);

/// A snippet run, possibly paused on a question.
struct Run {
    handle: tokio::task::JoinHandle<runtime::RunResult>,
    questions: mpsc::Receiver<Ask>,
    waiting: Option<std_mpsc::SyncSender<Answer>>,
    code: String,
    script: Option<String>,
    client: Option<String>,
    workspace: String,
    started: Instant,
    /// Called through `show`: the result goes to the view, not only to the model.
    view: bool,
    /// A dry run: the writes it planned instead of making.
    planned: Option<Planned>,
}

/// Writes a dry run planned, in order.
type Planned = Arc<std::sync::Mutex<Vec<Value>>>;

/// How one run goes beyond the defaults.
#[derive(Clone, Default)]
struct RunExtra {
    /// A dry run: the writes it planned instead of making.
    planned: Option<Planned>,
    /// The lease its writes go under: `execute({lease})`, or the one `autonomy.request` got.
    lease: Arc<std::sync::Mutex<Option<String>>>,
    /// A scheduled run: the writes a human approved from its dry run, each usable once.
    approved: Option<Planned>,
    /// Writes left waiting for a human.
    pending: Arc<std::sync::atomic::AtomicUsize>,
    /// The MCP session making the call, which `session`-scoped files belong to.
    session: Option<String>,
}

/// Runs paused on a question for a client that answers by retrying (protocol 2026-07-28).
/// Keyed by a random id that only the asking client receives, as its `requestState`.
#[derive(Default)]
pub struct PausedRuns(Mutex<HashMap<String, (Instant, Run)>>);

impl PausedRuns {
    fn park(&self, run: Run) -> String {
        let id = random_id();
        let mut all = self.0.lock().expect("paused lock");
        // A run whose question timed out has moved on; drop what nobody resumed.
        all.retain(|_, (since, _)| since.elapsed() < ANSWER_TIMEOUT * 2);
        all.insert(id.clone(), (Instant::now(), run));
        id
    }

    fn take(&self, id: &str) -> Option<Run> {
        self.0.lock().expect("paused lock").remove(id).map(|(_, run)| run)
    }
}

/// Where questions for the human go.
#[derive(Clone)]
enum Channel {
    /// The server sends `elicitation/create` mid-call (protocol up to 2025-11-25).
    Request(Peer<RoleServer>),
    /// The call returns `input_required` and the client retries with the answer (2026-07-28).
    Retry,
    None,
}

/// One MCP session's handler; everything in it is shared across sessions.
#[derive(Clone)]
pub struct Composer {
    pub run_log: Arc<RunLog>,
    pub catalog: catalog::CatalogSchema,
    pub registry: Arc<Registry>,
    pub paused: Arc<PausedRuns>,
    /// Ask the human in the chat client to approve writes, trusting the host to show it to them.
    pub host_approvals: bool,
    pub scripts: scripts::Library,
    /// Starts the isolated child process each snippet runs in.
    pub launcher: Arc<sandbox::Launcher>,
    /// Backs `memory.*` in snippets.
    pub store: Arc<dyn MemoryStore>,
    /// The admin page as the human reaches it, e.g. `https://composer.example.com/admin`.
    pub admin_url: String,
    /// Small models snippets hand untrusted text to (`judge.classify`, `judge.extract`).
    pub judge: Arc<crate::judge::Judge>,
    /// Events triggers emit and clients subscribe to (`events/poll`, `events/stream`).
    pub bus: Arc<crate::events::Bus>,
    /// What each run may use, set at deploy time.
    pub limits: runtime::Limits,
    /// Backs `files.*` in snippets and the upload and download URLs.
    pub files: Arc<crate::files::Files>,
}

impl Composer {
    /// A push subscription: catches up from the cursor, then sends each new occurrence as it
    /// is emitted, with heartbeats, until the client cancels the request.
    async fn stream_events(
        &self,
        name: &str,
        p: &Value,
        ctx: &RequestContext<RoleServer>,
    ) -> Result<CustomResult, ErrorData> {
        let sub = json!({"io.modelcontextprotocol/subscriptionId": ctx.id});
        let heartbeat_ms = p["heartbeatMs"].as_u64().unwrap_or(30_000).clamp(5_000, 300_000);
        // `_meta` travels in the notification's extensions; rmcp writes it out from there.
        let notify = |method: &str, params: Value| {
            let mut n = CustomNotification::new(method, Some(params));
            let mut meta = rmcp::model::MetaObject::new();
            meta.0.insert("io.modelcontextprotocol/subscriptionId".into(), json!(ctx.id));
            n.extensions.insert(rmcp::model::NotificationMetaObject(meta));
            ctx.peer.send_notification(ServerNotification::CustomNotification(n))
        };
        // Subscribe before catching up, so nothing emitted in between is missed.
        let mut live = self.bus.subscribe();
        let (backlog, mut cursor, truncated, _) = self
            .bus
            .read(name, p["cursor"].as_str(), Some(500), p["maxAgeMs"].as_u64())
            .map_err(|e| ErrorData::invalid_params(e, None))?;
        let sent = |r: Result<(), rmcp::service::ServiceError>| r.is_ok();
        if !sent(
            notify(
                "notifications/events/active",
                json!({"cursor": cursor.to_string(), "truncated": truncated, "heartbeatMs": heartbeat_ms}),
            )
            .await,
        ) {
            return Ok(CustomResult(json!({"_meta": sub})));
        }
        for occ in backlog {
            cursor = occ.seq;
            if !sent(notify("notifications/events/event", occ.wire(true)).await) {
                return Ok(CustomResult(json!({"_meta": sub})));
            }
        }
        let mut beat = tokio::time::interval(std::time::Duration::from_millis(heartbeat_ms));
        beat.tick().await;
        loop {
            tokio::select! {
                _ = ctx.ct.cancelled() => break,
                _ = beat.tick() => {
                    if !sent(notify("notifications/events/heartbeat", json!({"cursor": cursor.to_string()})).await) { break; }
                }
                got = live.recv() => match got {
                    Ok(occ) if occ.key == name && occ.seq > cursor => {
                        cursor = occ.seq;
                        if !sent(notify("notifications/events/event", occ.wire(true)).await) { break; }
                    }
                    Ok(_) => {}
                    // Fell behind the live channel: catch up from the store, and say so if
                    // anything was dropped from it meanwhile.
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        let Ok((missed, _, truncated, _)) = self.bus.read(name, Some(&cursor.to_string()), Some(500), None) else { break };
                        if truncated && !sent(notify("notifications/events/active", json!({"cursor": cursor.to_string(), "truncated": true, "heartbeatMs": heartbeat_ms})).await) { break; }
                        for occ in missed {
                            cursor = occ.seq;
                            if !sent(notify("notifications/events/event", occ.wire(true)).await) { break; }
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                },
            }
        }
        Ok(CustomResult(json!({"_meta": sub})))
    }

    fn admin_link(&self, pairs: &[(&str, &str)]) -> String {
        match reqwest::Url::parse(&self.admin_url) {
            Ok(mut url) if !pairs.is_empty() => {
                url.query_pairs_mut().extend_pairs(pairs);
                url.to_string()
            }
            _ => self.admin_url.clone(),
        }
    }

    fn scripts_in(&self, workspace: &str) -> scripts::Shelf {
        self.scripts.shelf(workspace)
    }

    /// Links into the admin page: the page does the work, behind its own sign-in.
    /// `who` is the caller: a personal server's status is theirs alone.
    fn connect_links(&self, workspace: &str, who: Option<&str>, add: Option<String>, server: Option<String>) -> Value {
        if let Some(input) = add.map(|a| a.trim().to_string()).filter(|a| !a.is_empty()) {
            return json!({
                "link": self.admin_link(&[("add", &input)]),
                "next": "Open the link and sign in. The page detects the server, asks for a key or an OAuth sign-in, and then lists its tools to review and pin.",
            });
        }
        let entries = self.registry.entries_in(workspace);
        if let Some(name) = server {
            let Some(e) = entries.iter().find(|e| e.name == name || e.namespace == name) else {
                let known: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
                return json!({"error": format!("no server {name}; known: {}", known.join(", "))});
            };
            return json!({"server": e.name, "status": attention(e, who), "link": self.server_link(e, who)});
        }
        let needs: Vec<Value> = entries
            .iter()
            .filter_map(|e| {
                attention(e, who).map(|why| json!({"server": e.name, "status": why, "link": self.server_link(e, who)}))
            })
            .collect();
        json!({"admin": self.admin_url, "needsAttention": needs})
    }

    fn server_link(&self, e: &crate::registry::Entry, who: Option<&str>) -> String {
        let oauth = e.oauth_spec().is_some_and(|o| o.secret.is_some());
        // A personal server always signs in from the page: each person enters their own key.
        if (oauth || e.signin.is_some() || e.personal) && e.needs_sign_in(who) {
            self.admin_link(&[("signin", &e.name)])
        } else {
            self.admin_link(&[("server", &e.name)])
        }
    }

    /// Starts the servers saved script `name` calls, for `who`, ahead of a scheduled run.
    pub fn prewarm_script(&self, workspace: &str, name: &str, who: &str) {
        if let Ok((code, _, _)) = self.script_call(workspace, name, &json!({})) {
            self.registry.prewarm(workspace, Some(who), &code);
        }
    }

    /// Runs a snippet, or resumes the paused run named by `state` with the human's answer.
    #[allow(clippy::too_many_arguments)]
    async fn run_code(
        &self,
        ctx: RequestContext<RoleServer>,
        code: String,
        script: Option<(String, scripts::Allowed)>,
        timeout: Option<u64>,
        state: Option<String>,
        responses: Option<rmcp::model::InputResponses>,
        view: bool,
        extra: RunExtra,
    ) -> CallToolResponse {
        let channel = channel(&ctx);
        if let Some(id) = state {
            let Some(mut run) = self.paused.take(&id) else {
                return failed("this question expired or was already answered; run the snippet again".into());
            };
            if let Some(reply) = run.waiting.take() {
                let _ = reply.send(retry_answer(responses.as_ref()));
            }
            return self.drive(run, channel).await;
        }

        let (tx, questions) = mpsc::channel::<Ask>(1);
        let ask: Option<Arc<AskFn>> = match channel {
            Channel::None => None,
            _ => Some(Arc::new(move |q: Question| {
                let (reply, answer) = std_mpsc::sync_channel(1);
                if tx.blocking_send((q, reply)).is_err() {
                    return Answer::unavailable();
                }
                answer.recv_timeout(ANSWER_TIMEOUT).unwrap_or(Answer { action: "cancel".into(), content: None })
            })),
        };
        let (name, allowed) = script.unzip();
        let who = principal(&ctx);
        let may_approve = who.as_ref().is_some_and(|p| p.can("approve"));
        let workspace = workspace(&ctx);
        let client = who.map(|p| p.name);
        let limits = match self.limits.with_timeout(timeout) {
            Ok(l) => l,
            Err(e) => return failed(e),
        };
        let mut extra = extra;
        extra.session = session_id(&ctx);
        let planned = extra.planned.clone();
        let bridge = self.bridge(&workspace, ask, allowed, may_approve, client.clone(), limits, extra);
        let snippet = code.clone();
        let launcher = self.launcher.clone();
        // The servers the snippet calls start while its sandbox does.
        self.registry.prewarm(&workspace, client.as_deref(), &code);
        let handle = tokio::task::spawn_blocking(move || sandbox::run(&launcher, &snippet, &bridge));
        self.drive(
            Run {
                handle,
                questions,
                waiting: None,
                code,
                script: name,
                client,
                workspace,
                started: Instant::now(),
                view,
                planned,
            },
            channel,
        )
        .await
    }

    /// Runs saved script `name` with no one to ask: a trigger's run. Writes it makes go through
    /// the gate as always; those that need a human stay pending for `composer approve`.
    /// A scheduled run: the writes in `approved` (from its dry run) run without asking, once
    /// each; any other write waits as a proposal. Returns how many were left waiting.
    pub async fn run_scheduled(
        &self,
        workspace: &str,
        name: &str,
        args: Value,
        who: &str,
        approved: Vec<Value>,
    ) -> (Result<Value, String>, usize) {
        let extra = RunExtra { approved: Some(Arc::new(std::sync::Mutex::new(approved))), ..Default::default() };
        let pending = extra.pending.clone();
        let out = self.run_headless_with(workspace, name, args, who, extra).await;
        (out, pending.load(std::sync::atomic::Ordering::Relaxed))
    }

    /// Runs saved script `name` with its writes only planned: its result and those writes.
    pub async fn dry_run_headless(
        &self,
        workspace: &str,
        name: &str,
        args: Value,
        who: &str,
    ) -> Result<(Value, Vec<Value>), String> {
        let planned = Planned::default();
        let extra = RunExtra { planned: Some(planned.clone()), ..Default::default() };
        let out = self.run_headless_with(workspace, name, args, who, extra).await?;
        let plan = planned.lock().expect("plan lock").clone();
        Ok((out, plan))
    }

    async fn run_headless_with(
        &self,
        workspace: &str,
        name: &str,
        args: Value,
        who: &str,
        extra: RunExtra,
    ) -> Result<Value, String> {
        let (code, allowed, timeout) = self.script_call(workspace, name, &args)?;
        let limits = self.limits.with_timeout(timeout).map_err(|e| format!("script {name}: {e}"))?;
        let bridge = self.bridge(workspace, None, Some(allowed), false, Some(who.to_string()), limits, extra);
        self.registry.prewarm(workspace, Some(who), &code);
        let (launcher, snippet, started) = (self.launcher.clone(), code.clone(), Instant::now());
        let out = tokio::task::spawn_blocking(move || sandbox::run(&launcher, &snippet, &bridge))
            .await
            .map_err(|e| format!("executor crashed: {e}"))?;
        let bytes = out.result.as_ref().map_or(0, |v| v.to_string().len());
        self.run_log.record(
            workspace,
            &code,
            Some(name),
            Some(who),
            started.elapsed(),
            out.error.is_none(),
            bytes,
            out.logs.len(),
            &out.calls,
        );
        match out.error {
            Some(e) => Err(e),
            None => Ok(out.result.unwrap_or(Value::Null)),
        }
    }

    /// The snippet that runs saved script `name` and the tools it may call, after checking its
    /// arguments and that the upstreams it was written against are what is connected now.
    /// Also returns the timeout the script was saved with, if any.
    fn script_call(
        &self,
        workspace: &str,
        name: &str,
        args: &Value,
    ) -> Result<(String, scripts::Allowed, Option<u64>), String> {
        let (all, _) = self.scripts_in(workspace).load();
        let script = all.iter().find(|s| s.name == name).ok_or_else(|| {
            let names: Vec<&str> = all.iter().filter(|s| s.enabled).map(|s| s.name.as_str()).collect();
            format!(
                "no script {name:?}; saved scripts: {}",
                if names.is_empty() { "none".into() } else { names.join(", ") }
            )
        })?;
        if !script.enabled {
            return Err(format!("script {name} is disabled"));
        }
        script.check_args(args)?;
        let allowed = script.preflight(&self.registry, workspace, &all).map_err(|e| e.join("; "))?;
        Ok((script.invocation(args), allowed, script.timeout))
    }

    /// Stubs for every connected upstream; whether a call may proceed is decided per call by the gate.
    /// `allowed` limits a script run to the tools its `uses` declares.
    /// Writes are offered for approval in chat only when the caller holds the approve scope.
    #[allow(clippy::too_many_arguments)]
    fn bridge(
        &self,
        workspace: &str,
        ask: Option<Arc<AskFn>>,
        allowed: Option<scripts::Allowed>,
        may_approve: bool,
        client: Option<String>,
        limits: runtime::Limits,
        extra: RunExtra,
    ) -> runtime::Bridge {
        let RunExtra { planned, lease, approved, pending, session } = extra;
        let admin_url = self.admin_url.clone();
        let mut namespaces: Vec<(String, Vec<(String, String)>)> = self
            .registry
            .entries_in(workspace)
            .iter()
            .filter_map(|e| {
                let tools = e.snapshot().ok()?;
                Some((
                    e.namespace.clone(),
                    tools.iter().map(|t| (registry::js_name(&t.name), t.name.to_string())).collect(),
                ))
            })
            .collect();
        let (registry, handle) = (self.registry.clone(), tokio::runtime::Handle::current());
        let ws = workspace.to_string();
        let (call_ask, host_approvals, run_log) =
            (ask.clone(), self.host_approvals && may_approve, self.run_log.clone());
        namespaces.push(("memory".into(), MEMORY_VERBS.iter().map(|v| (v.to_string(), v.to_string())).collect()));
        if !self.judge.config.models.is_empty() {
            namespaces
                .push(("judge".into(), crate::judge::VERBS.iter().map(|v| (v.to_string(), v.to_string())).collect()));
        }
        let mut file_verbs: Vec<&str> = crate::files::VERBS.to_vec();
        if !self.files.config.put_hosts.is_empty() {
            file_verbs.push(crate::files::PUT_TO);
        }
        namespaces.push(("files".into(), file_verbs.iter().map(|v| (v.to_string(), v.to_string())).collect()));
        let files = self.files.clone();
        let file_who = crate::files::Who {
            workspace: workspace.to_string(),
            owner: client.clone().unwrap_or_else(|| "agent".into()),
            session,
        };
        namespaces.push(("events".into(), vec![("emit".into(), "emit".into())]));
        let bus = self.bus.clone();
        let (store, writer) = (self.store.clone(), client.clone().unwrap_or_else(|| "agent".into()));
        let (judge, judged) = (self.judge.clone(), Arc::new(std::sync::atomic::AtomicUsize::new(0)));
        let slept = Arc::new(std::sync::atomic::AtomicU64::new(0));
        // Upstream tools this run has read from: their data may be anywhere in the snippet.
        let read: Arc<Mutex<crate::policy::flows::Sources>> = Arc::default();
        runtime::Bridge {
            namespaces,
            // The executor runs on a blocking thread, so it may block on the async call.
            call: Arc::new(move |ns, tool, args| {
                // `sleep` and `setTimeout`: waits on this thread, within the run's allowance.
                // `autonomy.request`: one approval up front for the writes of a whole task.
                if ns == runtime::HOST_NS && tool == "lease" {
                    let out = request_lease(&registry, &ws, client.as_deref(), call_ask.as_ref(), &args, &admin_url)?;
                    if out["status"] == "active" {
                        *lease.lock().expect("lease lock") = out["leaseId"].as_str().map(str::to_string);
                    }
                    return Ok(out);
                }
                // `schedule.*`: dry-run a saved script, have the human approve its writes, and
                // leave it to the server to run later.
                if ns == runtime::HOST_NS && tool == "schedule" {
                    let triggers = crate::triggers::active().ok_or("scheduling is not running on this server")?;
                    let who = client.as_deref().unwrap_or("agent");
                    return handle.block_on(schedule(triggers, &ws, who, call_ask.as_ref(), args));
                }
                if ns == runtime::HOST_NS {
                    let ms = args["ms"].as_u64().unwrap_or(0);
                    if tool != "sleep" || ms > limits.sleep * 1000 {
                        return Err(format!("sleep takes at most {} s at a time", limits.sleep));
                    }
                    let total = slept.fetch_add(ms, std::sync::atomic::Ordering::Relaxed) + ms;
                    if total > limits.sleep_total * 1000 {
                        return Err(format!("a run may wait {} s in all", limits.sleep_total));
                    }
                    std::thread::sleep(Duration::from_millis(ms));
                    return Ok(Value::Null);
                }
                // A call that does not fit the tool's input schema never goes out.
                if let Some(e) = registry.by_namespace(&ws, ns)
                    && let Ok(tools) = e.snapshot()
                    && let Some(t) = tools.iter().find(|t| t.name == tool || crate::registry::js_name(&t.name) == tool)
                {
                    crate::registry::contract::check_args(
                        &format!("{ns}.{}", crate::registry::js_name(&t.name)),
                        &t.input_schema,
                        &args,
                    )?;
                }
                // A write to another server than the ones read needs a flow from each of them.
                if registry.by_namespace(&ws, ns).is_some_and(|e| e.risk_of(tool) != "read") {
                    registry.check_flows(&ws, &read.lock().expect("read lock"), ns, tool)?;
                }
                // A dry run: reads run, writes are checked and planned instead of made.
                if let Some(plan) = &planned
                    && let Some(step) = plan_write(&registry, &ws, ns, tool, &args, allowed.as_ref())?
                {
                    plan.lock().expect("plan lock").push(step.clone());
                    return Ok(json!({"dryRun": true, "planned": step}));
                }
                let started = std::time::Instant::now();
                let mut model_usage: Option<crate::judge::Usage> = None;
                let out = (|| {
                    // Memory is the Composer's own store, not an upstream: no gate, no `uses`.
                    if ns == "memory" {
                        let out = memory::call(store.as_ref(), &ws, tool, &args, &writer)?;
                        crate::policy::flows::carry(store.as_ref(), &ws, tool, &args, &out, &read)?;
                        return Ok(out);
                    }
                    // Files are the Composer's own too. What a file was made from follows it, so
                    // it cannot carry data past the flows that guard what a run may write.
                    if ns == "files" {
                        let out = handle.block_on(files.call(&file_who, tool, &args))?;
                        crate::policy::flows::carry_file(store.as_ref(), tool, &args, &out, &read)?;
                        return Ok(out);
                    }
                    if allowed.as_ref().is_some_and(|a| !a.contains(&(ns.to_string(), tool.to_string()))) {
                        return Err(format!("denied: {ns}.{} is not in this script's uses", registry::js_name(tool)));
                    }
                    // Wakes subscribed agents; the payload is checked against the event type.
                    if ns == "events" {
                        let name = args["name"].as_str().ok_or("events.emit: `name` must be a string")?;
                        let key = crate::auth::scoped(&ws, name);
                        let emitted = bus.emit(&key, args["data"].clone(), args["id"].as_str())?;
                        return Ok(json!({"emitted": emitted}));
                    }
                    // A small model reads untrusted text; no upstream, no gate, but its own budget.
                    if ns == "judge" {
                        let n = judged.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if n >= judge.config.max_calls_per_run {
                            return Err(format!(
                                "judge budget of {} calls per run exhausted",
                                judge.config.max_calls_per_run
                            ));
                        }
                        let (answer, usage) = handle.block_on(judge.call(tool, &args))?;
                        model_usage = Some(usage);
                        return Ok(answer);
                    }
                    let held = lease.lock().expect("lease lock").clone();
                    let held = held.and_then(|id| registry.leases.usable(&ws, client.as_deref()?, &id));
                    let step = json!({"tool": format!("{ns}.{}", registry::js_name(tool)), "args": args});
                    // Exactly a write the human approved from the dry run: used up as it runs.
                    let planned_ok = approved.as_ref().is_some_and(|a| {
                        let mut a = a.lock().expect("approved lock");
                        a.iter().position(|w| *w == step).map(|i| a.remove(i)).is_some()
                    });
                    // A proposal keeps them: approving it later checks the flows again.
                    let sources = read.lock().expect("read lock").clone();
                    let pre = match &held {
                        _ if planned_ok => registry::Pre::Planned,
                        Some(l) => registry::Pre::Lease(l),
                        None => registry::Pre::None,
                    };
                    let out = handle.block_on(registry.call_pre(
                        &ws,
                        client.as_deref(),
                        ns,
                        tool,
                        args.clone(),
                        call_ask.clone(),
                        pre,
                        &sources,
                    ))?;
                    crate::policy::flows::note(&read, ns, tool);
                    match (&call_ask, out.get("status").and_then(Value::as_str)) {
                        (Some(ask), Some("pending")) if host_approvals => {
                            let by = client.as_deref().unwrap_or("agent");
                            approve_in_chat(&registry, &handle, ask, &ws, by, ns, tool, &args, out)
                        }
                        _ => Ok(out),
                    }
                })();
                let outcome = match &out {
                    Ok(v)
                        if v.get("status").and_then(Value::as_str) == Some("pending")
                            && v.get("proposalId").is_some() =>
                    {
                        "pending"
                    }
                    Ok(_) => "ok",
                    Err(e) if e.starts_with("denied") || e.ends_with("rejected by the user") => "denied",
                    Err(_) => "error",
                };
                if outcome == "pending" {
                    pending.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
                let bytes = out.as_ref().map_or(0, |v| v.to_string().len());
                match model_usage {
                    Some(u) => run_log.record_model(
                        &ws,
                        &format!("judge.{}.{tool}", u.model),
                        client.as_deref(),
                        outcome,
                        started.elapsed(),
                        bytes,
                        u.input_tokens,
                        u.output_tokens,
                    ),
                    None => run_log.record_call(
                        &ws,
                        &format!("{ns}.{tool}"),
                        client.as_deref(),
                        outcome,
                        started.elapsed(),
                        bytes,
                    ),
                }
                out
            }),
            ask,
            prelude: capabilities::prelude(&self.registry, workspace),
            limits,
            scripts: self
                .scripts_in(workspace)
                .load()
                .0
                .into_iter()
                .filter(|s| s.enabled)
                .map(|s| runtime::ScriptCode {
                    input: Some(s.input_schema()),
                    output: s.output.clone(),
                    name: s.name,
                    code: s.code,
                })
                .collect(),
        }
    }

    /// Runs `run` until it finishes or asks a question that must be answered by a retry.
    async fn drive(&self, mut run: Run, channel: Channel) -> CallToolResponse {
        loop {
            tokio::select! {
                out = &mut run.handle => {
                    let out = out.unwrap_or_else(|e| runtime::RunResult {
                        result: None, error: Some(format!("executor crashed: {e}")), logs: vec![], calls: vec![],
                    });
                    let (mut result, mut error) = (out.result, out.error);
                    if let Some(r) = result.take() {
                        match shape(r, run.view) {
                            Ok(r) => result = Some(r),
                            Err(e) => error = Some(e),
                        }
                    }
                    // Size of what reaches the model, after shaping.
                    let bytes = result.as_ref().map_or(0, |v| v.to_string().len());
                    self.run_log.record(&run.workspace, &run.code, run.script.as_deref(), run.client.as_deref(), run.started.elapsed(), error.is_none(), bytes, out.logs.len(), &out.calls);
                    // An approvals view gets the live queue, so the human decides on current data.
                    if let Some(view) = result.as_mut().and_then(|r| r.get_mut("$view")).filter(|v| v["type"] == "approvals") {
                        let queue: Vec<Value> = self.registry.approvals.list(&run.workspace, Some("pending")).into_iter()
                            .map(|p| {
                                let risk = self.registry.by_namespace(&run.workspace, &p.namespace).map(|e| e.risk_of(&p.tool).to_string());
                                json!({"id": p.id, "tool": format!("{}.{}", p.namespace, registry::js_name(&p.tool)), "server": p.namespace, "risk": risk, "args": p.args, "reason": p.reason})
                            })
                            .collect();
                        view["proposals"] = json!(queue);
                    }
                    let mut body = json!({"result": result, "error": error, "logs": out.logs});
                    if let Some(plan) = &run.planned {
                        body["planned"] = json!(*plan.lock().expect("plan lock"));
                    }
                    if run.view {
                        fit_view(&mut body);
                    }
                    let mut out_result = run_result(body);
                    // For the view only (hosts hand `_meta` to it, not to the model): how long the
                    // run took and which upstream tools it called, how often.
                    let mut calls: BTreeMap<&str, u32> = BTreeMap::new();
                    out.calls.iter().for_each(|c| *calls.entry(c.as_str()).or_default() += 1);
                    let run_info = json!({"composer/run": {"ms": run.started.elapsed().as_millis() as u64, "calls": calls}});
                    out_result.meta = run_info.as_object().cloned().map(MetaObject);
                    return CallToolResponse::Complete(out_result);
                }
                Some((question, reply)) = run.questions.recv() => match &channel {
                    Channel::Request(peer) => {
                        let _ = reply.send(elicit(peer, question).await);
                    }
                    Channel::Retry => {
                        let request = input_request(&question);
                        run.waiting = Some(reply);
                        let id = self.paused.park(run);
                        let requests = [(INPUT_KEY.to_string(), request)].into_iter().collect();
                        return CallToolResponse::InputRequired(InputRequiredResult::new(Some(requests), Some(id)));
                    }
                    Channel::None => {
                        let _ = reply.send(Answer::unavailable());
                    }
                },
            }
        }
    }
}

/// `schedule.at|cron({name, script, args, at|cron, tz, description})`, `schedule.cancel(name)`,
/// `schedule.list()`. Scheduling dry-runs the script, shows the human the writes it would make
/// and keeps them as approved; the server then runs it at its time and emits `task.done`.
pub(crate) async fn schedule(
    triggers: &Arc<crate::triggers::Triggers>,
    ws: &str,
    who: &str,
    ask: Option<&Arc<AskFn>>,
    a: Value,
) -> Result<Value, String> {
    let str_of = |k: &str| a[k].as_str().map(str::to_string);
    match a["op"].as_str().unwrap_or_default() {
        "list" => {
            let mut all = triggers.summary(ws);
            let list = all["triggers"].as_array_mut().map(std::mem::take).unwrap_or_default();
            let scheduled: Vec<Value> =
                list.into_iter().filter(|t| t["when"].get("at").or(t["when"].get("cron")).is_some()).collect();
            Ok(json!({"tasks": scheduled, "errors": all["errors"]}))
        }
        "cancel" => {
            let name = str_of("name").ok_or("schedule.cancel(name)")?;
            triggers.remove(ws, &name)?;
            Ok(json!({"cancelled": name}))
        }
        op @ ("at" | "cron") => {
            let name = str_of("name").ok_or("give the task a `name` (letters, digits, - and _)")?;
            let script = str_of("script").ok_or("give the saved `script` to run")?;
            let args = if a["args"].is_object() { a["args"].clone() } else { json!({}) };
            let tz = str_of("tz").unwrap_or_else(|| "UTC".into());
            let mut when = json!({ "tz": tz });
            when[op] = a[op].clone();
            if !when[op].is_string() {
                return Err(format!("give `{op}`"));
            }
            let next = serde_json::from_value::<crate::triggers::When>(when.clone())
                .map_err(|e| e.to_string())?
                .next()?
                .ok_or("this schedule never fires")?;
            if next <= jiff::Timestamp::now() {
                return Err(format!("{next} has passed"));
            }
            // What it will do, found by running it with its writes only planned.
            let (result, planned) =
                triggers.dry_run(ws, &script, args.clone()).await.map_err(|e| format!("dry run failed: {e}"))?;
            let local = next.to_zoned_datetime(jiff::tz::TimeZone::get(&tz).map_err(|e| e.to_string())?);
            let at = local.strftime("%a %d %b %Y %H:%M %Z").to_string();
            let approved = if planned.is_empty() {
                true
            } else if let Some(ask) = ask {
                let writes: Vec<String> =
                    planned.iter().map(|p| format!("- {}({})", p["tool"].as_str().unwrap_or("?"), p["args"])).collect();
                let yes = if op == "at" { format!("Schedule it for {at}") } else { "Schedule it".to_string() };
                let question = Question {
                    message: format!(
                        "Let the server run {script} on its own {}?\n\nIt will make these writes, and only these run without asking:\n{}",
                        if op == "at" {
                            format!("at {at}")
                        } else {
                            format!("on \"{}\" ({tz}), first at {at}", a["cron"].as_str().unwrap_or(""))
                        },
                        writes.join("\n")
                    ),
                    schema: json!({
                        "type": "object",
                        "properties": {"decision": {"type": "string", "title": "Schedule it?", "enum": [yes, "No"], "default": yes}},
                        "required": ["decision"]
                    }),
                };
                let answer = ask(question);
                let ok = answer.action == "accept"
                    && answer.content.as_ref().and_then(|c| c["decision"].as_str()) == Some(yes.as_str());
                if !ok {
                    return Err("the human declined; nothing was scheduled".into());
                }
                true
            } else {
                false
            };
            let spec = json!({
                "name": name, "description": a["description"].as_str().unwrap_or(""), "when": when,
                "run": script, "args": args,
            });
            let saved = triggers.save(ws, spec, a["replace"] == true)?;
            if approved && !planned.is_empty() {
                triggers.approve_plan(ws, &name, planned.clone(), who)?;
            }
            Ok(json!({
                "scheduled": name, "next": next.to_string(), "local": at,
                "approvedWrites": if approved { json!(planned) } else { json!([]) },
                "waitForApproval": if approved { json!([]) } else { json!(planned) },
                "dryRunResult": result, "trigger": saved.get("trigger"),
                "next steps": "When it runs, a task.done event says how it went: wait_for_event({name: \"task.done\"}) or check schedule.list().",
            }))
        }
        other => Err(format!("schedule.{other} does not exist")),
    }
}

/// `autonomy.request({purpose, scope, minutes, maxPerHour})`: asks the human once, in the chat,
/// to let this client's runs make the writes `scope` covers until the lease ends. Without a
/// way to ask, the lease waits for approval on the admin page.
fn request_lease(
    registry: &Registry,
    ws: &str,
    client: Option<&str>,
    ask: Option<&Arc<AskFn>>,
    args: &Value,
    admin_url: &str,
) -> Result<Value, String> {
    use crate::policy::leases;
    let who = client.ok_or("sign in to ask for a lease")?;
    let scope = leases::parse_scope(args.get("scope").unwrap_or(&json!("all")))?;
    let max = args["maxPerHour"].as_u64().map(|n| n as usize);
    let purpose = args["purpose"].as_str().unwrap_or_default();
    let l = registry.leases.request(ws, who, purpose, scope, args["minutes"].as_u64(), max)?;
    let Some(ask) = ask else {
        let link = reqwest::Url::parse_with_params(admin_url, [("lease", l.id.as_str())])
            .map_or_else(|_| admin_url.to_string(), |u| format!("{u}#/clients"));
        return Ok(json!({
            "status": "pending", "leaseId": l.id, "approve": link,
            "next": "This chat cannot ask the human: send them the link; once approved, pass lease to execute."
        }));
    };
    let allow = format!("Allow for {} min", l.minutes);
    let question = Question {
        message: format!(
            "Let {who} work without asking for {} minutes?\n\nFor: {}\nCovers: {}\nStill refused: tools a server's settings deny, and unpinned or unclassified tools.",
            l.minutes,
            l.purpose,
            l.describe()
        ),
        schema: json!({
            "type": "object",
            "properties": {"decision": {
                "type": "string", "title": "Allow this task to run without asking?",
                "description": l.describe(), "enum": [allow, "No"], "default": allow,
            }},
            "required": ["decision"]
        }),
    };
    let answer = ask(question);
    let yes = answer.action == "accept"
        && answer.content.as_ref().and_then(|c| c["decision"].as_str()) == Some(allow.as_str());
    if !yes {
        registry.leases.revoke(ws, &l.id)?;
        return Err("the human declined the lease; writes will ask one by one".into());
    }
    let l = registry.leases.approve(ws, &l.id, who)?;
    Ok(json!({
        "status": "active", "leaseId": l.id, "expires": l.expires, "covers": l.describe(),
        "next": "This run uses it already; pass lease to later execute calls.",
    }))
}

/// In a dry run, the write `ns.tool(args)` would make, checked as far as it can be without
/// making it: `None` for a read (it runs). Unclassified tools are left to the gate, which
/// denies them as in a real run.
fn plan_write(
    registry: &Registry,
    ws: &str,
    ns: &str,
    tool: &str,
    args: &Value,
    allowed: Option<&scripts::Allowed>,
) -> Result<Option<Value>, String> {
    let name = format!("{ns}.{}", registry::js_name(tool));
    let write = match ns {
        "memory" => matches!(tool, "put" | "delete"),
        "files" => matches!(tool, "put" | "fetch" | "delete" | "putTo"),
        "events" => true,
        "judge" => false,
        _ => {
            let Some(e) = registry.by_namespace(ws, ns) else { return Ok(None) };
            if !matches!(e.risk_of(tool), "write-soft" | "write-hard") {
                return Ok(None);
            }
            if let Some(def) = e.snapshot().ok().and_then(|t| t.into_iter().find(|t| t.name == tool)) {
                registry::args::prepare(&name, &def.input_schema, args)?;
            }
            true
        }
    };
    if !write {
        return Ok(None);
    }
    if !matches!(ns, "memory" | "files") && allowed.is_some_and(|a| !a.contains(&(ns.to_string(), tool.to_string()))) {
        return Err(format!("denied: {name} is not in this script's uses"));
    }
    Ok(Some(json!({"tool": name, "args": args})))
}

/// How a human settled a pending write.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Verdict {
    Once,
    /// Run it, and let this tool run without asking in this workspace from now on.
    AlwaysTool,
    /// Run it, and let every tool of its class on this connection run without asking here.
    AlwaysClass,
    Reject,
}

impl Verdict {
    fn parse(decision: &str) -> Option<Self> {
        Some(match decision {
            "approve" => Verdict::Once,
            "always" => Verdict::AlwaysTool,
            "always-class" => Verdict::AlwaysClass,
            "reject" => Verdict::Reject,
            _ => return None,
        })
    }
}

/// Runs or rejects proposal `id`, giving the grant an "always" verdict asks for first.
async fn settle(registry: &Registry, workspace: &str, id: &str, verdict: Verdict, by: &str) -> Result<Value, String> {
    if verdict == Verdict::Reject {
        registry.approvals.reject(workspace, id)?;
        return Err("rejected".into());
    }
    let p = registry.approvals.get(workspace, id).ok_or_else(|| format!("no proposal {id}"))?;
    let risk = registry.by_namespace(workspace, &p.namespace).map(|e| e.risk_of(&p.tool).to_string());
    match (verdict, risk.as_deref()) {
        (Verdict::AlwaysTool, _) => {
            registry.grants.give(workspace, &p.namespace, Some(&p.tool), None, by);
        }
        // Class-wide grants stop at write-soft: write-hard tools are granted one by one.
        (Verdict::AlwaysClass, Some("write-soft")) => {
            registry.grants.give(workspace, &p.namespace, None, Some("write-soft"), by);
        }
        (Verdict::AlwaysClass, _) => return Err("only write-soft tools can be allowed as a class".into()),
        _ => {}
    }
    registry.approve(workspace, id).await
}

/// Arguments as a human reads them: one `name: value` line each, long values cut.
fn describe_args(args: &Value) -> String {
    const MAX_LINES: usize = 12;
    const MAX_VALUE: usize = 200;
    let show = |v: &Value| {
        let text = match v {
            Value::String(s) => s.replace('\n', " ⏎ "),
            other => other.to_string(),
        };
        if text.chars().count() > MAX_VALUE {
            format!("{}…", text.chars().take(MAX_VALUE).collect::<String>())
        } else {
            text
        }
    };
    match args.as_object() {
        Some(map) if !map.is_empty() => {
            let mut lines: Vec<String> =
                map.iter().take(MAX_LINES).map(|(k, v)| format!("  {k}: {}", show(v))).collect();
            if map.len() > MAX_LINES {
                lines.push(format!("  … {} more", map.len() - MAX_LINES));
            }
            lines.join("\n")
        }
        _ if args.is_null() || args.is_object() => "  (no arguments)".into(),
        _ => format!("  {}", show(args)),
    }
}

/// A write is pending: ask the human right here, then run, grant or reject it.
#[allow(clippy::too_many_arguments)]
fn approve_in_chat(
    registry: &Arc<Registry>,
    handle: &tokio::runtime::Handle,
    ask: &Arc<AskFn>,
    workspace: &str,
    by: &str,
    ns: &str,
    tool: &str,
    args: &Value,
    pending: Value,
) -> Result<Value, String> {
    let id = pending["proposalId"].as_str().unwrap_or_default().to_string();
    let reason = pending["reason"].as_str().unwrap_or_default();
    let name = format!("{ns}.{}", registry::js_name(tool));
    let class = registry.by_namespace(workspace, ns).map(|e| e.risk_of(tool).to_string()).unwrap_or_default();
    // Readable labels are the values: clients show enum values as they are.
    // Worded like the client's own permission prompt.
    let mut choices = vec![("Yes".to_string(), Verdict::Once)];
    choices.push((format!("Yes, and don't ask again for {name}"), Verdict::AlwaysTool));
    if class == "write-soft" {
        choices.push((format!("Yes, and don't ask again for {ns} edits"), Verdict::AlwaysClass));
    }
    choices.push(("No".to_string(), Verdict::Reject));
    // The client draws the form: the question is the field's title, the reason its
    // description, and "Yes" is preselected so approving is one click.
    let question = Question {
        message: format!("Run {name}?\n\n{}", describe_args(args)),
        schema: json!({
            "type": "object",
            "properties": {"decision": {
                "type": "string",
                "title": format!("Run {name}?"),
                "description": reason,
                "enum": choices.iter().map(|(label, _)| label.clone()).collect::<Vec<_>>(),
                "default": "Yes",
            }},
            "required": ["decision"]
        }),
    };
    let answer = ask(question);
    let picked = answer.content.as_ref().and_then(|c| c["decision"].as_str());
    let verdict = choices.iter().find(|(label, _)| Some(label.as_str()) == picked).map(|(_, v)| *v);
    match (answer.action.as_str(), verdict) {
        ("accept", Some(Verdict::Reject)) => {
            registry.approvals.reject(workspace, &id)?;
            Err(format!("{name} was rejected by the user"))
        }
        ("accept", Some(v)) => handle.block_on(settle(registry, workspace, &id, v, by)),
        // Dismissed: the proposal stays pending for `composer approve`.
        _ => Ok(pending),
    }
}

const MEMORY_VERBS: [&str; 5] = ["get", "put", "delete", "list", "search"];

/// Most array items returned to the model; the rest are counted, not sent.
const MAX_ITEMS: usize = 50;
/// Largest result returned to the model.
const MAX_RESULT_BYTES: usize = 1024 * 1024;
/// Largest result shown in a view. Claude never renders a result over about 150,000 characters,
/// and the result travels twice (as `structuredContent` and as its text in `content`).
const MAX_VIEW_BYTES: usize = 64 * 1024;

/// Keeps results small: a long top-level array becomes `{count, items, truncated}`, and an
/// oversized result is refused with advice, so one careless snippet cannot flood the context.
/// Outside a view (`view` false), a `$view` becomes plain data, or a pointer to `show` when only
/// a human can act on it.
fn shape(result: Value, view: bool) -> Result<Value, String> {
    let result = match (view, result.get("$view").and_then(|v| v["type"].as_str())) {
        (false, Some("table")) => result["$view"]["rows"].clone(),
        (false, Some("list")) => result["$view"]["items"].clone(),
        (false, Some(kind)) => json!({"note": format!(
            "ui.{kind}() needs a human to click in a view, which this tool does not show; call `show` with the same arguments"
        )}),
        _ => result,
    };
    let limit = if view { MAX_VIEW_BYTES } else { MAX_RESULT_BYTES };
    let shaped = match result {
        Value::Array(items) if items.len() > MAX_ITEMS => {
            let count = items.len();
            json!({"count": count, "items": items.into_iter().take(MAX_ITEMS).collect::<Vec<_>>(), "truncated": true})
        }
        other => other,
    };
    let size = shaped.to_string().len();
    if size > limit {
        return Err(format!(
            "result is {} KB, over the {} KB limit; return less: filter, count, or pick the fields you need",
            size / 1024,
            limit / 1024
        ));
    }
    Ok(shaped)
}

/// Keeps a view's whole result under `MAX_VIEW_BYTES`: drops log lines first, then the newest
/// queued approvals (counted in `more`), and refuses the result if it still does not fit.
fn fit_view(body: &mut Value) {
    let over = |b: &Value| b.to_string().len().saturating_sub(MAX_VIEW_BYTES);
    let excess = over(body);
    let logs = trim(&mut body["logs"], excess);
    if logs > 0 {
        body["logs"].as_array_mut().into_iter().for_each(|l| l.push(json!(format!("… {logs} more log lines"))));
    }
    let excess = over(body);
    if let Some(view) = body["result"].get_mut("$view").filter(|v| v["proposals"].is_array()) {
        let more = trim(&mut view["proposals"], excess);
        if more > 0 {
            view["more"] = json!(more);
        }
    }
    if over(body) > 0 {
        let error = format!("the view is over the {} KB limit; return less", MAX_VIEW_BYTES / 1024);
        *body = json!({"result": null, "error": error, "logs": []});
    }
}

/// Pops items off the end of `list` until at least `excess` bytes are gone; returns how many.
fn trim(list: &mut Value, excess: usize) -> usize {
    let (mut freed, mut dropped) = (0, 0);
    while let Some(item) = list.as_array_mut().filter(|_| freed < excess).and_then(Vec::pop) {
        // The item plus its separating comma.
        freed += item.to_string().len() + 1;
        dropped += 1;
    }
    dropped
}

/// The caller's workspace; `default` without a caller (tests).
fn workspace(ctx: &RequestContext<RoleServer>) -> String {
    principal(ctx).map_or_else(|| crate::auth::DEFAULT_WORKSPACE.into(), |p| p.workspace)
}

/// The authenticated caller, set by the front door's middleware.
fn principal(ctx: &RequestContext<RoleServer>) -> Option<Principal> {
    ctx.extensions.get::<http::request::Parts>().and_then(|p| p.extensions.get::<Principal>()).cloned()
}

fn require(ctx: &RequestContext<RoleServer>, scope: &str) -> Result<Principal, String> {
    match principal(ctx) {
        Some(p) if p.can(scope) => Ok(p),
        Some(p) => Err(format!("{} lacks the {scope} scope", p.name)),
        None => Err("not authenticated".into()),
    }
}

/// The MCP session of the request, which only its own client holds. Clients on the stateless
/// protocol (2026-07-28) have none.
fn session_id(ctx: &RequestContext<RoleServer>) -> Option<String> {
    let parts = ctx.extensions.get::<http::request::Parts>()?;
    parts.headers.get("mcp-session-id")?.to_str().ok().map(str::to_string)
}

fn channel(ctx: &RequestContext<RoleServer>) -> Channel {
    if let Some(caps) = ctx.meta.get("io.modelcontextprotocol/clientCapabilities") {
        return if caps.get("elicitation").is_some() { Channel::Retry } else { Channel::None };
    }
    if ctx.peer.supported_elicitation_modes().contains(&ElicitationMode::Form) {
        Channel::Request(ctx.peer.clone())
    } else {
        Channel::None
    }
}

/// Whether the client renders MCP Apps views, from its per-request (2026-07-28) or session capabilities.
fn supports_views(ctx: &RequestContext<RoleServer>) -> bool {
    if let Some(caps) = ctx.meta.get("io.modelcontextprotocol/clientCapabilities") {
        return caps.pointer(&format!("/extensions/{}", UI_EXTENSION.replace('/', "~1"))).is_some();
    }
    ctx.peer
        .peer_info()
        .and_then(|i| i.capabilities.extensions.as_ref().map(|e| e.contains_key(UI_EXTENSION)))
        .unwrap_or(false)
}

/// What to do about the type errors agents hit most, so the fix comes with the error and the
/// check is not switched off. Each hint once, in the order the errors came.
fn type_error_hints(messages: &[String]) -> Vec<&'static str> {
    const HINTS: [(&str, &str); 11] = [
        (
            "only be used in TypeScript files",
            "`code` runs as plain JavaScript: remove type annotations (`: T`, `as T`, `<T>`, interfaces)",
        ),
        ("Expected 1 arguments", "each tool takes one object: put every parameter in it"),
        (
            " | string",
            "the value may be one of several types: narrow it first (`Array.isArray(x)`, `typeof x === \"string\"`)",
        ),
        (
            "arithmetic operation",
            "arithmetic needs numbers: `Number(x)` for a number held in a string, `date.getTime()` (or `+date`) for a Date",
        ),
        ("is possibly 'undefined'", "a value that may be missing needs a check or `?.` before it is used"),
        ("is possibly 'null'", "a value that may be missing needs a check or `?.` before it is used"),
        ("does not exist on type", "that field is not in the result: search shows each tool's real result type"),
        (
            "is not assignable",
            "search shows each parameter's type: convert the value to it (`String(x)`, `Number(x)`, an array)",
        ),
        (
            "Cannot find name 'run'",
            "`search` and `execute` are this server's own tools, not functions in `code`: call `<namespace>.<tool>(...)` or `scripts.<name>(...)`",
        ),
        (
            "Cannot find name 'search'",
            "`search` and `execute` are this server's own tools, not functions in `code`: call `<namespace>.<tool>(...)` or `scripts.<name>(...)`",
        ),
        (
            "Cannot find name",
            "only the tools, helpers and scripts that search lists exist: no import, require or fetch",
        ),
    ];
    let mut out: Vec<&'static str> = vec![];
    for m in messages {
        for (pattern, hint) in HINTS {
            if m.contains(pattern) && !out.contains(&hint) {
                out.push(hint);
            }
        }
    }
    if out.is_empty() {
        out.push("search shows each call's TypeScript: read the signature and match it");
    }
    out
}

/// Binds a tool to the view. The flat `ui/resourceUri` key is the spec's deprecated form, which
/// Claude's own server helper still writes next to `ui.resourceUri`.
fn ui_meta(app_only: bool) -> MetaObject {
    let mut ui = json!({"resourceUri": VIEW_URI});
    if app_only {
        ui["visibility"] = json!(["app"]);
    }
    MetaObject(json!({"ui": ui, "ui/resourceUri": VIEW_URI}).as_object().cloned().unwrap_or_default())
}

fn form_params(q: &Question) -> Value {
    json!({"mode": "form", "message": q.message, "requestedSchema": q.schema})
}

fn input_request(q: &Question) -> InputRequest {
    serde_json::from_value(json!({"method": "elicitation/create", "params": form_params(q)}))
        .expect("valid elicitation request")
}

async fn elicit(peer: &Peer<RoleServer>, q: Question) -> Answer {
    let Ok(params) = serde_json::from_value::<ElicitRequestParams>(form_params(&q)) else {
        return Answer::unavailable();
    };
    match peer.create_elicitation_with_timeout(params, Some(ANSWER_TIMEOUT)).await {
        Ok(r) => Answer {
            action: serde_json::to_value(&r.action)
                .ok()
                .and_then(|v| v.as_str().map(str::to_string))
                .unwrap_or_default(),
            content: r.content,
        },
        Err(_) => Answer { action: "cancel".into(), content: None },
    }
}

/// The human's reply in a retried call: an `ElicitResult` under our input key.
fn retry_answer(responses: Option<&rmcp::model::InputResponses>) -> Answer {
    let r = responses.and_then(|r| r.get(INPUT_KEY));
    Answer {
        action: r.and_then(|r| r["action"].as_str()).unwrap_or("cancel").to_string(),
        content: r.and_then(|r| r.get("content")).cloned(),
    }
}

fn random_id() -> String {
    use std::io::Read;
    let mut buf = [0u8; 16];
    std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut buf)).expect("read /dev/urandom");
    hex::encode(buf)
}

#[derive(Deserialize, schemars::JsonSchema)]
pub struct SearchArgs {
    /// Plain words, a callable's name, or a GraphQL query against the catalog schema in the
    /// tool description.
    pub query: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
pub struct DecideArgs {
    pub id: String,
    /// approve, always (this tool from now on, in this workspace), always-class (every
    /// write-soft tool of this server, in this workspace) or reject
    pub decision: String,
}

/// Give `add` or `server`, or neither to see what needs attention.
#[derive(Deserialize, schemars::JsonSchema)]
pub struct ConnectArgs {
    /// A server to add: an MCP or OpenAPI URL, or a command such as `npx -y @scope/server`.
    pub add: Option<String>,
    /// An existing server (plugin name) to sign in to again, give a new key, or review.
    pub server: Option<String>,
}

/// Give either `code` or `script`.
#[derive(Deserialize, schemars::JsonSchema)]
pub struct ExecuteArgs {
    /// A JavaScript function expression, e.g. `async () => { return 1 }`. Its return value must be JSON-serializable.
    pub code: Option<String>,
    /// Name of a saved script to run instead of code (see `{ scripts { name signature } }` in search).
    pub script: Option<String>,
    /// Arguments for the saved script.
    pub args: Option<Value>,
    /// Seconds of JavaScript this run may take: more for long-running work, less to stop a
    /// runaway loop sooner. Left out: the script's own timeout, else the deployment default.
    pub timeout: Option<u64>,
    /// Reads run, writes do not: each write tool, `memory.put`/`delete` and `events.emit` is
    /// checked and returns `{dryRun: true, planned}`, and the run lists them under `planned`.
    #[serde(rename = "dryRun", default)]
    pub dry_run: bool,
    /// A lease from `autonomy.request`: the writes it covers run without asking.
    pub lease: Option<String>,
}

/// A script to save in the caller's workspace.
#[derive(Deserialize, schemars::JsonSchema)]
pub struct SaveScriptArgs {
    /// A JavaScript identifier, e.g. `debrief_facts`. Run it later with `execute({script})`.
    pub name: String,
    /// What it does, for whoever finds it in search.
    pub description: String,
    /// A function expression taking one object argument, e.g. `async ({ days }) => { ... }`.
    pub code: String,
    /// Its arguments: name → `{type: string|integer|number|boolean, description?, optional?, enum?}`.
    #[serde(default)]
    pub params: BTreeMap<String, Value>,
    /// Instead of `params`: a JSON Schema of its one object argument, for nested arguments such
    /// as `{type: "object", properties: {ids: {type: "array", items: {type: "string"}}}}`.
    pub input: Option<Value>,
    /// JSON Schema of what it returns, e.g. `{type: "array", items: {type: "object", properties:
    /// {id: {type: "string"}}, required: ["id"]}}`. Callers see it as a TypeScript type; a result
    /// that does not match fails the run. A write awaiting approval returns `{status: "pending",
    /// proposalId}`: allow that shape too if the script returns it. `{}` allows anything.
    pub output: Value,
    /// Upstreams it calls, e.g. `{todoist: {tools: [findTasks]}}`. Left out, it is read from the code.
    pub uses: Option<BTreeMap<String, Value>>,
    /// Also list it as its own tool (costs its definition in every request).
    #[serde(default)]
    pub tool: bool,
    /// Overwrite a script of the same name.
    #[serde(default)]
    pub replace: bool,
    /// Groups it belongs to, for discovery: lower-case words like `finance`.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Seconds of JavaScript each run of it may take, for long-running scripts. Left out: the
    /// deployment default.
    pub timeout: Option<u64>,
}

/// A trigger to save in the caller's workspace: when it fires, the saved script `run` runs.
#[derive(Deserialize, schemars::JsonSchema)]
pub struct SaveTriggerArgs {
    /// Letters, digits, `-` and `_`.
    pub name: String,
    #[serde(default)]
    pub description: String,
    /// Exactly one of `{every: "5m"}` (at least 30s), `{upstream: {server, event, arguments?}}` (an
    /// upstream's MCP events) or `{webhook: {secret: NAME}}`. `upstream` and `webhook` runs get `{event}`.
    pub when: Value,
    /// The saved script to run (see `save_script`); it calls `events.emit` to wake agents.
    pub run: String,
    /// Event types its script may emit: name → `{description, payload: {field: type}}`.
    #[serde(default)]
    pub emits: BTreeMap<String, Value>,
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Overwrite a trigger of the same name.
    #[serde(default)]
    pub replace: bool,
}

fn yes() -> bool {
    true
}

#[derive(Deserialize, schemars::JsonSchema)]
pub struct NameArgs {
    pub name: String,
}

/// Wait for the next occurrences of an event type.
#[derive(Deserialize, schemars::JsonSchema)]
pub struct WaitArgs {
    /// An event type from `events/list` or `{ triggers }`.
    pub name: String,
    /// The `cursor` a previous wait returned; left out, waits for the next one from now.
    pub cursor: Option<String>,
    /// How long to wait when nothing is there yet: default 45, at most 300.
    pub timeout_seconds: Option<u64>,
}

/// Why a server needs a human, if it does.
fn attention(e: &crate::registry::Entry, who: Option<&str>) -> Option<String> {
    if e.sign_in_expired(who) {
        return Some("sign-in expired".into());
    }
    let missing = e.missing_secrets(who);
    if !missing.is_empty() {
        return Some(format!("needs {}", missing.join(", ")));
    }
    match e.snapshot() {
        Err(err) => Some(format!("down: {err}")),
        Ok(tools) => {
            let review =
                tools.iter().filter(|t| e.pin_of(t) != crate::policy::Pin::Ok || e.risk_of(&t.name) == "unclassified");
            let n = review.count();
            (n > 0).then(|| format!("{n} tools to review"))
        }
    }
}

fn failed(error: String) -> CallToolResponse {
    CallToolResponse::Complete(run_result(json!({"result": null, "error": error, "logs": []})))
}

/// A run's `{result, error, logs}` as structured content (views and scripts read that), with
/// text that reads well where a client shows it raw: the result alone, or `Error: …`, then
/// logs only when there are any.
fn run_result(mut body: Value) -> CallToolResult {
    // A run has a result or an error: the empty one is left out, not sent as null.
    if let Some(o) = body.as_object_mut() {
        o.retain(|k, v| !(v.is_null() && (k == "result" || k == "error")));
    }
    let text = readable(&body);
    let mut out = CallToolResult::structured(body);
    out.content = vec![rmcp::model::ContentBlock::text(text)];
    out
}

fn readable(body: &Value) -> String {
    let mut text = match (&body["error"], &body["result"]) {
        (Value::String(e), _) => format!("Error: {e}"),
        (_, Value::String(s)) => s.clone(),
        (_, Value::Null) => "(no result)".into(),
        (_, v) => v.to_string(),
    };
    if let Some(plan) = body["planned"].as_array() {
        text.push_str(&format!("\n\nDry run: {} write(s) planned, nothing written.", plan.len()));
        for p in plan {
            text.push_str(&format!("\n- {}({})", p["tool"].as_str().unwrap_or("?"), p["args"]));
        }
    }
    let logs: Vec<&str> = body["logs"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
    if !logs.is_empty() {
        text.push_str("\n\nLogs:\n");
        text.push_str(&logs.join("\n"));
    }
    text
}

#[tool_handler]
impl ServerHandler for Composer {
    fn get_info(&self) -> ServerConfig {
        let caps: ServerCapabilities = serde_json::from_value(json!({
            "tools": {},
            "resources": {},
            "extensions": {UI_EXTENSION: {"mimeTypes": [VIEW_MIME]}, crate::events::EXTENSION: {"listChanged": false}}
        }))
        .expect("valid capabilities");
        ServerConfig::new(caps).with_server_info(Implementation::new("composer", env!("CARGO_PKG_VERSION")))
    }

    /// The Events extension: `events/list`, `events/poll` and `events/stream`.
    async fn on_custom_request(
        &self,
        request: CustomRequest,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CustomResult, ErrorData> {
        const NOT_FOUND: i32 = -32023;
        const FORBIDDEN: i32 = -32024;
        const UNSUPPORTED: i32 = -32026;
        let method = request.method.as_str();
        if !method.starts_with("events/") {
            return Err(ErrorData::new(ErrorCode::METHOD_NOT_FOUND, method.to_string(), None));
        }
        if let Err(e) = require(&ctx, "search") {
            return Err(ErrorData::new(ErrorCode(FORBIDDEN), e, None));
        }
        let p = request.params.clone().unwrap_or_default();
        let ws = workspace(&ctx);
        let plain = p["name"].as_str().unwrap_or_default().to_string();
        // Another workspace's event types do not exist here.
        let name = crate::auth::scoped(&ws, &plain);
        let known = |name: &str| {
            if self.bus.has(name) {
                Ok(())
            } else {
                Err(ErrorData::new(
                    ErrorCode(NOT_FOUND),
                    format!("no event type {plain}"),
                    Some(json!({"kind": "event"})),
                ))
            }
        };
        match method {
            "events/list" => Ok(CustomResult(json!({"events": self.bus.list(&ws)}))),
            "events/poll" => {
                known(&name)?;
                let max = p["maxEvents"].as_u64().map(|m| m as usize);
                let (events, cursor, truncated, has_more) = self
                    .bus
                    .read(&name, p["cursor"].as_str(), max, p["maxAgeMs"].as_u64())
                    .map_err(|e| ErrorData::invalid_params(e, None))?;
                Ok(CustomResult(json!({
                    "events": events.iter().map(|e| e.wire(false)).collect::<Vec<_>>(),
                    "cursor": cursor.to_string(),
                    "truncated": truncated,
                    "hasMore": has_more,
                    "nextPollMs": if has_more { 0 } else { crate::events::NEXT_POLL_MS },
                })))
            }
            "events/stream" => {
                known(&name)?;
                self.stream_events(&name, &p, &ctx).await
            }
            "events/subscribe" | "events/unsubscribe" => Err(ErrorData::new(
                ErrorCode(UNSUPPORTED),
                "this server delivers events by poll and push, not webhook".to_string(),
                Some(json!({"feature": "delivery", "value": "webhook"})),
            )),
            other => Err(ErrorData::new(ErrorCode::METHOD_NOT_FOUND, other.to_string(), None)),
        }
    }

    /// `search` and `execute` for everyone; `show` and the view's own tool only for clients that
    /// render views; and each saved script marked `tool: true`.
    async fn list_tools(
        &self,
        _: Option<PaginatedRequestParams>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        let can = |scope: &str| principal(&ctx).is_some_and(|p| p.can(scope));
        // A session opens with this request: the servers the person used before start now.
        if let Some(p) = principal(&ctx).filter(|p| p.can("execute")) {
            self.registry.prewarm_recent(&workspace(&ctx), &p.name);
        }
        let views = supports_views(&ctx);
        let mut tools = Self::tool_router().list_all();
        // Each caller sees only what it may use.
        tools.retain(|t| match t.name.as_ref() {
            "search" => can("search"),
            "execute" | "save_script" | "save_trigger" | "remove_trigger" => can("execute"),
            "wait_for_event" => can("search"),
            "show" => views && can("execute"),
            "decide_proposal" => views && can("approve"),
            "connect" => can("search") || can("execute") || can("approve"),
            _ => true,
        });
        // execute shows its code and result in the view where the client draws views; elsewhere
        // it answers in text only.
        if !views {
            tools.iter_mut().filter(|t| t.name == "execute").for_each(|t| t.meta = None);
        }
        // The groups an agent can narrow down by, before its first query.
        let ws = workspace(&ctx);
        if can("search")
            && let Some(line) = catalog::tag_line(&self.registry, &self.scripts_in(&ws).load().0, &ws)
        {
            for t in tools.iter_mut().filter(|t| t.name == "search") {
                t.description = Some(format!("{}{line}", t.description.as_deref().unwrap_or_default()).into());
            }
        }
        // The limits are the deployment's, so the description states them as configured.
        for t in tools.iter_mut().filter(|t| t.name == "execute" || t.name == "show") {
            t.description =
                Some(format!("{} {}", t.description.as_deref().unwrap_or(""), self.limits.describe()).into());
        }
        let scripts = if can("execute") { self.scripts_in(&workspace(&ctx)).load().0 } else { vec![] };
        for s in scripts.into_iter().filter(|s| s.tool && s.enabled) {
            let schema = s.input_schema().as_object().cloned().unwrap_or_default();
            let description = format!("{} (saved script; returns {})", s.description.trim(), s.output_type());
            tools.push(Tool::new(s.name, description, Arc::new(schema)));
        }
        Ok(ListToolsResult::with_all_items(tools))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let exposed = !Self::tool_router().has_route(&request.name)
            && self.scripts_in(&workspace(&ctx)).load().0.iter().any(|s| s.tool && s.enabled && s.name == request.name);
        if !exposed {
            return Self::tool_router().call(ToolCallContext::new(self, request, ctx)).await;
        }
        if let Err(e) = require(&ctx, "execute") {
            return Ok(failed(e));
        }
        let name = request.name.to_string();
        let args = request.arguments.map(Value::Object).unwrap_or(Value::Null);
        Ok(match self.script_call(&workspace(&ctx), &name, &args) {
            Ok((code, allowed, timeout)) => {
                let (state, responses) = (request.request_state, request.input_responses);
                self.run_code(ctx, code, Some((name, allowed)), timeout, state, responses, false, RunExtra::default())
                    .await
            }
            Err(e) => failed(e),
        })
    }

    async fn list_resources(
        &self,
        _: Option<PaginatedRequestParams>,
        _: RequestContext<RoleServer>,
    ) -> Result<ListResourcesResult, ErrorData> {
        Ok(ListResourcesResult::default())
    }

    async fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        _: RequestContext<RoleServer>,
    ) -> Result<ReadResourceResponse, ErrorData> {
        if request.uri != VIEW_URI {
            return Err(ErrorData::resource_not_found(format!("no resource {}", request.uri), None));
        }
        let result: ReadResourceResult = serde_json::from_value(json!({
            "contents": [{"uri": VIEW_URI, "mimeType": VIEW_MIME, "text": view_html(), "_meta": {"ui": {"prefersBorder": true}}}]
        }))
        .map_err(|e| ErrorData::internal_error(e.to_string(), None))?;
        Ok(result.into())
    }
}

#[tool_router]
impl Composer {
    #[tool(description = catalog::SEARCH_DESCRIPTION)]
    async fn search(
        &self,
        ctx: RequestContext<RoleServer>,
        Parameters(SearchArgs { query }): Parameters<SearchArgs>,
    ) -> String {
        let who = match require(&ctx, "search") {
            Ok(p) => p,
            Err(e) => return json!({"data": null, "errors": [{"message": e}]}).to_string(),
        };
        // GraphQL response: {data, errors?}. Errors are returned to the agent, not raised.
        let caller = catalog::Caller { approver: who.can("approve"), name: who.name };
        let request = catalog::scoped(query, &self.scripts, &who.workspace).data(caller);
        serde_json::to_string(&self.catalog.execute(request).await).unwrap_or_else(|e| e.to_string())
    }

    #[tool(
        description = "Get a link for the human to add a server to this Composer (`{add: url or command}`), sign in to one again or give it a new key (`{server: name}`), or, with no arguments, links for every server that needs attention. The human opens the link, signs in, and finishes on the admin page: keys and OAuth never pass through the chat. Never ask the human to paste a key here."
    )]
    async fn connect(
        &self,
        ctx: RequestContext<RoleServer>,
        Parameters(ConnectArgs { add, server }): Parameters<ConnectArgs>,
    ) -> CallToolResponse {
        let body = if principal(&ctx).is_none() {
            json!({"error": "not signed in"})
        } else {
            let who = principal(&ctx).map(|p| p.name);
            self.connect_links(&workspace(&ctx), who.as_deref(), add, server)
        };
        CallToolResponse::Complete(CallToolResult::structured(body))
    }

    #[tool(
        description = "Save a script in this workspace, so later runs send only its name: `execute({script: name, args})`, or a routine runs it by name. It is typed: `params` or `input` say what it takes, `output` what it returns, so other scripts and agents can build on it (`scripts.<name>(args)` is typed and checked both ways). A script that calls write tools must return proof: an `output` with `verified: boolean` (build it with verify()). Checked like `composer lint` before it is saved: it must compile and typecheck, and it may call only the upstreams in `uses` (read from the code when you leave it out). Replacing an existing one needs `replace: true`. Returns {saved, uses, problems}."
    )]
    async fn save_script(
        &self,
        ctx: RequestContext<RoleServer>,
        Parameters(a): Parameters<SaveScriptArgs>,
    ) -> CallToolResponse {
        if let Err(e) = require(&ctx, "execute") {
            return CallToolResponse::Complete(CallToolResult::structured(json!({"saved": false, "problems": [e]})));
        }
        // The typecheck runs tsc: off the async threads.
        let (this, ws) = (self.clone(), workspace(&ctx));
        let client = principal(&ctx).map(|p| p.name);
        let saved = tokio::task::spawn_blocking(move || {
            let (code, started) = (a.code.clone(), Instant::now());
            this.save(&ws, a).inspect_err(|problems| {
                let errors: Vec<String> = problems.iter().filter(|p| p.starts_with("type error")).cloned().collect();
                if !errors.is_empty() {
                    this.log_type_errors(&ws, client.as_deref(), "save_script", &code, &errors, started.elapsed());
                }
            })
        })
        .await;
        let body = match saved {
            Ok(r) => r.unwrap_or_else(|problems| json!({"saved": false, "problems": problems})),
            Err(e) => json!({"saved": false, "problems": [format!("checking the script crashed: {e}")]}),
        };
        CallToolResponse::Complete(CallToolResult::structured(body))
    }

    #[tool(
        description = "Schedule work in Composer that wakes agents: every few minutes (`{every: \"5m\"}`), once (`{at, tz}`), on a cron (`{cron, tz}`), on an upstream's MCP events, or on a webhook, the saved script `run` runs headless (writes still pass approval) and may `events.emit` one of the event types declared in `emits`. Agents then get those events by push (`events/stream`), poll (`events/poll`) or `wait_for_event` — no sleep loops. Save the script first with `save_script`. A scheduled job that writes is better made with `schedule.at`/`schedule.cron` in execute: there the human approves its writes up front; here they wait for approval when it runs. Returns {saved, trigger} or {saved: false, problems}."
    )]
    async fn save_trigger(
        &self,
        ctx: RequestContext<RoleServer>,
        Parameters(a): Parameters<SaveTriggerArgs>,
    ) -> CallToolResponse {
        let body = match require(&ctx, "execute").and_then(|_| self.triggers()) {
            Err(e) => json!({"saved": false, "problems": [e]}),
            Ok(t) => {
                let spec = json!({
                    "name": a.name, "description": a.description, "when": a.when, "run": a.run,
                    "emits": a.emits, "enabled": a.enabled,
                });
                t.save(&workspace(&ctx), spec, a.replace).unwrap_or_else(|e| json!({"saved": false, "problems": [e]}))
            }
        };
        CallToolResponse::Complete(CallToolResult::structured(body))
    }

    #[tool(description = "Stop a trigger and delete it. Its event types go with it.")]
    async fn remove_trigger(
        &self,
        ctx: RequestContext<RoleServer>,
        Parameters(NameArgs { name }): Parameters<NameArgs>,
    ) -> CallToolResponse {
        let body = match require(&ctx, "execute").and_then(|_| self.triggers()) {
            Err(e) => json!({"removed": false, "error": e}),
            Ok(t) => match t.remove(&workspace(&ctx), &name) {
                Ok(()) => json!({"removed": true}),
                Err(e) => json!({"removed": false, "error": e}),
            },
        };
        CallToolResponse::Complete(CallToolResult::structured(body))
    }

    #[tool(
        description = "Wait until an event arrives instead of polling with sleep: returns as soon as there are occurrences of `name` after `cursor`, or empty when `timeout_seconds` pass. Call again with the returned `cursor` to keep listening; none is missed or repeated. Returns {events: [{eventId, name, timestamp, data}], cursor, truncated, hasMore}."
    )]
    async fn wait_for_event(
        &self,
        ctx: RequestContext<RoleServer>,
        Parameters(a): Parameters<WaitArgs>,
    ) -> CallToolResponse {
        let body = match require(&ctx, "search") {
            Err(e) => json!({"error": e}),
            Ok(_) => self.wait(&workspace(&ctx), a).await.unwrap_or_else(|e| json!({"error": e})),
        };
        CallToolResponse::Complete(CallToolResult::structured(body))
    }

    /// Called by the approvals view only (visibility: app). It is the same approval path as
    /// `composer approve`, so it exists only when chat approvals are switched on.
    #[tool(
        description = "Decide a pending write from the approvals view: approve once, always (this tool runs without asking in this workspace from now on), always-class (every write-soft tool of its server does), or reject.",
        meta = ui_meta(true)
    )]
    async fn decide_proposal(
        &self,
        ctx: RequestContext<RoleServer>,
        Parameters(DecideArgs { id, decision }): Parameters<DecideArgs>,
    ) -> CallToolResponse {
        let body = if let Err(e) = require(&ctx, "approve") {
            json!({"status": "failed", "error": e})
        } else if !self.host_approvals {
            json!({"status": "failed", "error": "approvals in the chat client are off; use `composer approve`"})
        } else {
            let by = principal(&ctx).map_or_else(|| "agent".to_string(), |p| p.name);
            match Verdict::parse(&decision) {
                Some(Verdict::Reject) => match self.registry.approvals.reject(&workspace(&ctx), &id) {
                    Ok(()) => json!({"status": "rejected"}),
                    Err(e) => json!({"status": "failed", "error": e}),
                },
                Some(v) => match settle(&self.registry, &workspace(&ctx), &id, v, &by).await {
                    Ok(v) => json!({"status": "done", "result": v}),
                    Err(e) => json!({"status": "failed", "error": e}),
                },
                None => {
                    json!({"status": "failed", "error": "decision must be approve, always, always-class or reject"})
                }
            }
        };
        CallToolResponse::Complete(CallToolResult::structured(body))
    }

    #[tool(
        meta = ui_meta(false),
        description = "Run a saved script by name (`{script, args}`; list them with search) or one JavaScript function (`{code}`) in a sandbox with no network and no secrets. TypeScript annotations are stripped before the run. Every tool takes one object with all its parameters, ids included. Narrow a value that may be several types (`Array.isArray(x)`, `typeof x`) before using it. Upstream tools are async functions on their namespace, e.g. `await todoist.findTasks({...})`; find them with search. Code is typechecked against the tools' TypeScript first: type errors come back without running anything, each with its fix. Read the types in search before writing a call, and convert a value to the type a field declares: `Number(x)` for a number held in a string, `date.getTime()` for date arithmetic, `?.` or a check for a value that may be missing. Reads run; writes may run or return {status: \"pending\", proposalId} until a human approves; denied calls throw. To wait (for a message to arrive, say): `await sleep(ms)` (setTimeout works too). Helpers: `time` for time zones (there is no Intl), `pick(value, fields)` to trim results, `retry(fn)`, `paginate(page, {items, next})`, and `verify({write, read})`, which makes a write, reads it back and returns {changed, ids, readBack, verified}: report a write as done only when verified is true. To ask the human mid-run: `await ui.confirm(msg)`, `ui.choose(msg, options, {multiple})`, `ui.ask(msg)`, `ui.form(msg, {field: \"string\" | {type, enum, optional}})`; each resolves to null if they decline. The result comes back to you as text; use this by default. For a long task with many writes, ask once up front: `await autonomy.request({purpose, scope, minutes})` (the human approves it in the chat), then pass `lease: leaseId` to later execute calls so the writes it covers run without asking. To leave work for later (a message at 10pm, a daily digest), save it as a script and call `schedule.at({name, script, args, at, tz})` or `schedule.cron({..., cron})`: it is dry-run, the human approves its writes once, the server runs it on its own and emits `task.done`. To test without changing anything, pass `dryRun: true`: reads run, writes are checked and only planned (they return {dryRun, planned}). Returns {result, error, logs} (and `planned` in a dry run)."
    )]
    async fn execute(
        &self,
        ctx: RequestContext<RoleServer>,
        Parameters(args): Parameters<ExecuteArgs>,
        RequestState(state): RequestState,
        InputResponses(responses): InputResponses,
    ) -> CallToolResponse {
        self.execute_as(ctx, args, state, responses, false).await
    }

    #[tool(
        meta = ui_meta(false),
        description = "Like execute (same arguments, same sandbox and `ui.confirm`/`ui.choose`/`ui.ask`/`ui.form`), but the human sees the result in a view in the chat. Use it only when the human explicitly asks to see the results, or when a view is clearly the best way to act on them (picking one option, approving writes); otherwise use execute. The code may return a view: `ui.table(rows, {title, columns})`, `ui.list(items, {title})`, `ui.choices(question, options)` (the human clicks one; it arrives as their next message) or `ui.approvals()` (pending writes with Approve and Reject buttons). Any other result is shown as a table or as JSON. Keep it under 64 KB. Returns {result, error, logs}."
    )]
    async fn show(
        &self,
        ctx: RequestContext<RoleServer>,
        Parameters(args): Parameters<ExecuteArgs>,
        RequestState(state): RequestState,
        InputResponses(responses): InputResponses,
    ) -> CallToolResponse {
        self.execute_as(ctx, args, state, responses, true).await
    }
}

impl Composer {
    /// Writes script `a` into `workspace`'s folder if it passes lint; the old one stays otherwise.
    fn save(&self, workspace: &str, a: SaveScriptArgs) -> Result<Value, Vec<String>> {
        runtime::compiles(&a.code).map_err(|e| vec![format!("code does not compile: {e}")])?;
        crate::tags::check(&a.tags).map_err(|e| vec![e])?;
        let shelf = self.scripts_in(workspace);
        if shelf.in_git(&a.name) {
            return Err(vec![format!("script {} is kept in git; change it there", a.name)]);
        }
        let previous = shelf.saved(&a.name).map_err(|e| vec![e])?;
        if previous.is_some() && !a.replace {
            return Err(vec![format!("script {} exists; pass replace: true to overwrite it", a.name)]);
        }
        self.limits.with_timeout(a.timeout).map_err(|e| vec![e])?;
        let (uses, scripts) = match a.uses {
            Some(u) => (u, vec![]),
            None => self.uses_of(workspace, &a.code),
        };
        if a.input.is_some() && !a.params.is_empty() {
            return Err(vec!["give params or input, not both".into()]);
        }
        if [a.input.as_ref(), Some(&a.output)].into_iter().flatten().any(|v| !v.is_object()) {
            return Err(vec!["input and output must be JSON Schema objects".into()]);
        }
        let script = json!({
            "name": a.name, "description": a.description, "params": a.params, "code": a.code,
            "input": a.input, "output": a.output,
            "tool": a.tool, "uses": uses, "scripts": scripts, "tags": a.tags, "timeout": a.timeout,
        });
        shelf.put(&a.name, Some(script), "agent").map_err(|e| vec![e])?;
        let report = crate::lint::lint(&self.registry, &shelf, std::slice::from_ref(&a.name), true);
        let (mut errors, mut warnings) = (vec![], vec![]);
        for (_, problems) in report {
            for p in problems {
                if p.level == crate::lint::Level::Error { errors.push(p.message) } else { warnings.push(p.message) }
            }
        }
        if !errors.is_empty() {
            // Not saved: the store is left as it was.
            let _ = shelf.put(&a.name, previous, "agent");
            return Err(errors);
        }
        Ok(json!({"saved": true, "name": a.name, "uses": uses, "problems": warnings}))
    }

    /// Refuses a snippet with type errors before it runs, so a wrong name, argument or field
    /// costs one round trip instead of a failed run. A typecheck that cannot run lets it through.
    async fn typecheck(&self, workspace: &str, client: Option<&str>, code: &str) -> Result<String, String> {
        let started = Instant::now();
        let (registry, ws, source) = (self.registry.clone(), workspace.to_string(), code.to_string());
        let all = self.scripts_in(workspace).load().0;
        let (problems, js) =
            tokio::task::spawn_blocking(move || crate::lint::typecheck_code(&registry, &ws, &all, &source))
                .await
                .unwrap_or_default();
        let (errors, skipped): (Vec<_>, Vec<_>) =
            problems.into_iter().partition(|p| p.level == crate::lint::Level::Error);
        for p in skipped {
            tracing::warn!("execute: {}", p.message);
        }
        if errors.is_empty() {
            return Ok(js.unwrap_or_else(|| code.to_string()));
        }
        let messages: Vec<String> = errors.into_iter().map(|p| p.message).collect();
        self.log_type_errors(workspace, client, "execute", code, &messages, started.elapsed());
        let list: Vec<String> = messages.iter().map(|m| format!("- {m}")).collect();
        let fixes: Vec<String> = type_error_hints(&messages).into_iter().map(|h| format!("- {h}")).collect();
        Err(format!(
            "type errors, so nothing ran (search shows each call's TypeScript; fix the code, the types are the tools' contract):\n{}\nHow to fix:\n{}",
            list.join("\n"),
            fixes.join("\n")
        ))
    }

    fn log_type_errors(
        &self,
        workspace: &str,
        client: Option<&str>,
        tool: &str,
        code: &str,
        errors: &[String],
        took: Duration,
    ) {
        let (uses, scripts) = self.uses_of(workspace, code);
        let calls: Vec<String> = uses
            .iter()
            .flat_map(|(server, u)| {
                u["tools"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(move |t| Some(format!("{server}.{}", t.as_str()?)))
            })
            .chain(scripts.iter().map(|s| format!("scripts.{s}")))
            .collect();
        self.run_log.record_type_errors(workspace, client, tool, code, errors, &calls, took);
    }

    /// The `uses` and `scripts` a script needs, from the calls in its code.
    fn uses_of(&self, workspace: &str, code: &str) -> (BTreeMap<String, Value>, Vec<String>) {
        let entries = self.registry.entries_in(workspace);
        let mut namespaces: Vec<&str> = entries.iter().map(|e| e.namespace.as_str()).collect();
        namespaces.extend(["events", "judge", "mail", "calendar", "tasks"]);
        let mut uses: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut scripts = vec![];
        for (ns, tool) in crate::lint::calls(code, &namespaces) {
            if ns == "scripts" {
                scripts.push(tool);
                continue;
            }
            let key = entries.iter().find(|e| e.namespace == ns).map_or(ns, |e| e.name.clone());
            uses.entry(key).or_default().push(tool);
        }
        let uses = uses.into_iter().map(|(k, tools)| (k, json!({"tools": tools}))).collect();
        (uses, scripts)
    }

    fn triggers(&self) -> Result<&'static Arc<crate::triggers::Triggers>, String> {
        crate::triggers::active().ok_or_else(|| "triggers are not running on this server".to_string())
    }

    async fn wait(&self, workspace: &str, a: WaitArgs) -> Result<Value, String> {
        let name = crate::auth::scoped(workspace, &a.name);
        if !self.bus.has(&name) {
            return Err(format!("no event type {}", a.name));
        }
        // Listen before reading, so nothing emitted in between is missed.
        let mut live = self.bus.subscribe();
        let cursor = match a.cursor {
            Some(c) => c,
            None => self.bus.head(&name)?.to_string(),
        };
        let timeout = Duration::from_secs(a.timeout_seconds.unwrap_or(45).clamp(1, 300));
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let (events, next, truncated, has_more) = self.bus.read(&name, Some(&cursor), None, None)?;
            if !events.is_empty() || tokio::time::Instant::now() >= deadline {
                return Ok(json!({
                    "events": events.iter().map(|e| e.wire(false)).collect::<Vec<_>>(),
                    "cursor": next.to_string(), "truncated": truncated, "hasMore": has_more,
                }));
            }
            // Wake on this type's next occurrence (or a lag, which may hide one), else at the deadline.
            loop {
                match tokio::time::timeout_at(deadline, live.recv()).await {
                    Ok(Ok(occ)) if occ.key != name => continue,
                    _ => break,
                }
            }
        }
    }

    async fn execute_as(
        &self,
        ctx: RequestContext<RoleServer>,
        ExecuteArgs { code, script, args, timeout, dry_run, lease }: ExecuteArgs,
        state: Option<String>,
        responses: Option<rmcp::model::InputResponses>,
        view: bool,
    ) -> CallToolResponse {
        if let Err(e) = require(&ctx, "execute") {
            return failed(e);
        }
        let (code, script, timeout) = match (code, script) {
            (Some(code), None) => {
                let client = principal(&ctx).map(|p| p.name);
                match self.typecheck(&workspace(&ctx), client.as_deref(), &code).await {
                    Ok(code) => (code, None, timeout),
                    Err(e) => return failed(e),
                }
            }
            (None, Some(name)) => {
                match self.script_call(&workspace(&ctx), &name, args.as_ref().unwrap_or(&Value::Null)) {
                    Ok((code, allowed, saved)) => (code, Some((name, allowed)), timeout.or(saved)),
                    Err(e) => return failed(e),
                }
            }
            // A retried call resumes by its state; its arguments are not run again.
            _ if state.is_some() => (String::new(), None, None),
            _ => return failed("give either `code` or `script`".into()),
        };
        // A lease must be live and the caller's: a stale one is an error, not a silent ask.
        if let Some(id) = &lease {
            let who = principal(&ctx).map(|p| p.name).unwrap_or_default();
            if self.registry.leases.usable(&workspace(&ctx), &who, id).is_none() {
                return failed(format!(
                    "lease {id} is not active for you (pending, expired or revoked); ask again with autonomy.request"
                ));
            }
        }
        let extra = RunExtra {
            planned: dry_run.then(Planned::default),
            lease: Arc::new(std::sync::Mutex::new(lease)),
            ..Default::default()
        };
        self.run_code(ctx, code, script, timeout, state, responses, view, extra).await
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{MAX_VIEW_BYTES, Question, fit_view, input_request, retry_answer, shape};

    #[test]
    fn views_fit_by_dropping_logs_then_queued_approvals() {
        let proposal =
            json!({"id": "p", "tool": "notes.add_note", "args": {"text": "x".repeat(1000)}, "reason": "write"});
        let logs = vec![json!("y".repeat(1000)); 40];
        let mut body = json!({"result": {"$view": {"type": "approvals", "proposals": vec![proposal; 100]}}, "error": null, "logs": logs});
        fit_view(&mut body);
        assert!(body.to_string().len() <= MAX_VIEW_BYTES, "{}", body.to_string().len());
        assert_eq!(body["logs"], json!(["… 40 more log lines"]), "logs go first");
        let view = &body["result"]["$view"];
        let (kept, more) = (view["proposals"].as_array().unwrap().len(), view["more"].as_u64().unwrap() as usize);
        assert_eq!(kept + more, 100);
        assert!(kept > 50, "only what does not fit is dropped: kept {kept}");

        // Logs alone over the cap: the result stays whole.
        let mut body = json!({"result": [1, 2], "error": null, "logs": vec![json!("z".repeat(1000)); 100]});
        fit_view(&mut body);
        assert_eq!(body["result"], json!([1, 2]));
        assert!(body.to_string().len() <= MAX_VIEW_BYTES);
    }

    #[test]
    fn results_are_shaped_before_the_model_sees_them() {
        let many: Vec<_> = (0..120).map(|i| json!({"id": i})).collect();
        let out = shape(json!(many), false).unwrap();
        assert_eq!(
            (out["count"].clone(), out["truncated"].clone(), out["items"].as_array().unwrap().len()),
            (json!(120), json!(true), 50)
        );
        assert_eq!(shape(json!([1, 2, 3]), false).unwrap(), json!([1, 2, 3]));
        let huge = json!({"body": "x".repeat(1100 * 1024)});
        assert!(shape(huge, false).unwrap_err().contains("over the 1024 KB limit"));
        // A view must stay small enough for the host to render it.
        let view = json!({"$view": {"type": "table", "rows": vec![json!({"body": "x".repeat(1024)}); 100]}});
        assert!(shape(view.clone(), true).unwrap_err().contains("over the 64 KB limit"));
        // Without a view, the model gets the rows, shaped like any other array.
        let rows = shape(view, false).unwrap();
        assert_eq!((rows["count"].clone(), rows["truncated"].clone()), (json!(100), json!(true)));
    }

    #[test]
    fn input_requests_are_form_elicitations() {
        let q = Question {
            message: "Archive?".into(),
            schema: json!({"type": "object", "properties": {"confirm": {"type": "boolean"}}}),
        };
        let wire = serde_json::to_value(input_request(&q)).unwrap();
        assert_eq!(wire["method"], "elicitation/create");
        assert_eq!(wire["params"]["mode"], "form");
        assert_eq!(wire["params"]["requestedSchema"]["properties"]["confirm"]["type"], "boolean");
    }

    #[test]
    fn retry_answers_default_to_cancel() {
        let responses =
            [("question".to_string(), json!({"action": "accept", "content": {"confirm": true}}))].into_iter().collect();
        let a = retry_answer(Some(&responses));
        assert_eq!((a.action.as_str(), a.content), ("accept", Some(json!({"confirm": true}))));
        assert_eq!(retry_answer(None).action, "cancel");
    }
}

/// The whole path over the wire: snippet question, write proposal, approval in chat, for both
/// ways a client can answer (a server request, or a retried call).
#[cfg(test)]
mod wire {
    use std::sync::Arc;

    use rmcp::{
        ClientHandler, ErrorData, RoleClient,
        model::{
            CallToolRequestParams, ClientConfig, ElicitRequestParams, ElicitResult, ElicitationAction, ProtocolVersion,
        },
        service::{ClientLifecycleMode, ClientServiceExt, RequestContext, ServiceExt},
        transport::{
            StreamableHttpClientTransport, StreamableHttpService,
            streamable_http_server::{StreamableHttpServerConfig, session::local::LocalSessionManager},
        },
    };
    use serde_json::{Value, json};

    use rmcp::{
        handler::server::tool::{InputResponses, RequestState},
        model::{CallToolResponse, CallToolResult, InputRequiredResult},
    };

    use super::{Composer, PausedRuns, catalog};
    use crate::{registry::Registry, telemetry::RunLog};

    #[derive(Clone)]
    struct Human {
        protocol: ProtocolVersion,
        asked: Arc<std::sync::Mutex<Vec<String>>>,
        views: bool,
        answers: bool,
        /// Event notifications received on push streams: (method, params).
        heard: Arc<std::sync::Mutex<Vec<(String, Value)>>>,
    }

    impl ClientHandler for Human {
        fn get_info(&self) -> ClientConfig {
            let mut info = ClientConfig::default();
            info.protocol_version = self.protocol.clone();
            if self.answers {
                info.capabilities.elicitation = Some(Default::default());
            }
            if self.views {
                info.capabilities.extensions = serde_json::from_value(
                    json!({"io.modelcontextprotocol/ui": {"mimeTypes": ["text/html;profile=mcp-app"]}}),
                )
                .unwrap();
            }
            info
        }

        async fn create_elicitation(
            &self,
            request: ElicitRequestParams,
            _: RequestContext<RoleClient>,
        ) -> Result<ElicitResult, ErrorData> {
            let schema = serde_json::to_value(&request).unwrap()["requestedSchema"].clone();
            let ElicitRequestParams::FormElicitationParams { message, .. } = request else { unreachable!() };
            self.asked.lock().unwrap().push(message.lines().next().unwrap_or("").to_string());
            let content = if message.starts_with("Run ") {
                json!({"decision": "Yes"})
            } else if message.starts_with("Let ") {
                // A lease: what the prompt offers first.
                json!({"decision": schema["properties"]["decision"]["default"]})
            } else {
                json!({"choice": "b"})
            };
            let mut r = ElicitResult::new(ElicitationAction::Accept);
            r.content = Some(content);
            Ok(r)
        }

        async fn on_custom_notification(
            &self,
            n: rmcp::model::CustomNotification,
            ctx: rmcp::service::NotificationContext<RoleClient>,
        ) {
            // rmcp 3.14 moves the notification's extensions into the context before it reads
            // `_meta` from them, so `ctx.meta` is empty and `_meta` sits in `ctx.extensions`.
            let mut params = n.params.unwrap_or_default();
            let meta = ctx.extensions.get::<rmcp::model::NotificationMetaObject>().unwrap_or(&ctx.meta);
            params["_meta"] = serde_json::to_value(meta).unwrap();
            self.heard.lock().unwrap().push((n.method, params));
        }
    }

    async fn server() -> String {
        server_with_log().await.0
    }

    async fn server_with_log() -> (String, Arc<RunLog>) {
        server_as(&["search", "execute", "approve"]).await
    }

    /// A Composer whose every request is authenticated as a caller holding `scopes`.
    /// An OpenAI-compatible stand-in: classifies by keyword and extracts a fixed title, so
    /// snippets can be tested against `judge` without a real model.
    async fn fake_model() -> crate::judge::Judge {
        use axum::{Json, Router, routing::post};
        let app = Router::new().route(
            "/v1/chat/completions",
            post(|Json(req): Json<Value>| async move {
                let text = req["messages"][1]["content"].as_str().unwrap_or_default().to_lowercase();
                let props = &req["response_format"]["json_schema"]["schema"]["properties"];
                let answer = if let Some(labels) = props["label"]["enum"].as_array() {
                    let pick = if text.contains("grade") { &labels[0] } else { labels.last().unwrap() };
                    json!({"label": pick})
                } else {
                    json!({"title": "Send the final grades", "due": "2026-12-18", "ignored": "x"})
                };
                Json(json!({
                    "choices": [{"message": {"content": answer.to_string()}}],
                    "usage": {"prompt_tokens": 50, "completion_tokens": 8},
                }))
            }),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/v1", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let config: crate::judge::Config = serde_norway::from_str(&format!(
            "max_calls_per_run: 3\nmodels:\n  local: {{ provider: openai, url: {url}, model: tiny }}\n"
        ))
        .unwrap();
        crate::judge::Judge::new(config).unwrap()
    }

    async fn server_as(scopes: &[&str]) -> (String, Arc<RunLog>) {
        let (url, log, _) = serve_as(scopes).await;
        (url, log)
    }

    /// The same, with its registry, for tests that change policy while it runs.
    async fn serve_as(scopes: &[&str]) -> (String, Arc<RunLog>, Arc<Registry>) {
        let principal = crate::auth::Principal {
            name: "token:test".into(),
            groups: Default::default(),
            aliases: Default::default(),
            workspace: crate::auth::DEFAULT_WORKSPACE.into(),
            scopes: scopes.iter().map(|s| s.to_string()).collect(),
            email: None,
        };
        let dir = std::env::temp_dir().join(format!("composer-wire-{}-{}", std::process::id(), rand_suffix()));
        std::fs::create_dir_all(dir.join("notes")).unwrap();
        std::fs::write(
            dir.join("notes/manifest.yaml"),
            "name: notes\nupstream:\n  cli:\n    - name: add_note\n      argv: [/bin/echo, '{\"added\": \"{text}\"}']\n      params: { text: {} }\nrisk: { add_note: write-soft }\nautonomy: { add_note: approve }\n",
        )
        .unwrap();
        // Three mail providers with different shapes, one of them with dead credentials.
        let plugins = [
            (
                "fake-gmail",
                "name: fake-gmail\nupstream:\n  cli:\n    - name: search\n      argv: [/bin/echo, '[{\"id\": \"g1\", \"sender\": \"dean@uni.edu\", \"title\": \"Grades due\", \"preview\": \"Please send\", \"ts\": \"2026-12-14T10:00:00Z\"}]']\n    - name: get_one\n      argv: [/bin/echo, '{\"id\": \"{id}\", \"sender\": \"dean@uni.edu\", \"title\": \"Grades due\", \"preview\": \"Please send\", \"ts\": \"2026-12-14T10:00:00Z\"}']\n      params: { id: {} }\nrisk: { search: read, get_one: read }\nprovides:\n  - { capability: mail, account: work, adapter: mail.js, calls: { list: [search], get: [get_one] } }\n",
                "({\n  async list(args, up) {\n    return (await up.search({})).map((r) => ({ id: r.id, from: r.sender, subject: r.title, snippet: r.preview, date: r.ts }));\n  },\n  async get({ id }, up) {\n    const r = await up.get_one({ id });\n    return { id: r.id, from: r.sender, subject: r.title, snippet: r.preview, date: r.ts };\n  },\n})\n",
            ),
            (
                "fake-outlook",
                "name: fake-outlook\nupstream:\n  cli:\n    - name: messages\n      argv: [/bin/echo, '{\"value\": [{\"messageId\": \"o7\", \"from\": {\"address\": \"lab@uni.edu\"}, \"subject\": \"Lab moved\", \"bodyPreview\": \"New room\", \"receivedDateTime\": \"2026-12-15T09:00:00Z\"}]}']\nrisk: { messages: read }\nprovides:\n  - { capability: mail, account: school, adapter: mail.js, calls: { list: [messages] } }\n",
                "({ async list(args, up) { return (await up.messages({})).value.map((m) => ({ id: m.messageId, from: m.from.address, subject: m.subject, snippet: m.bodyPreview, date: m.receivedDateTime })); } })\n",
            ),
            (
                "fake-todo",
                "name: fake-todo\nupstream:\n  cli:\n    - name: add\n      argv: [/bin/echo, '{\"task\": {\"key\": \"t9\", \"text\": \"{text}\"}}']\n      params: { text: {} }\nrisk: { add: write-soft }\nautonomy: { add: approve }\nprovides:\n  - { capability: tasks, account: home, adapter: mail.js, calls: { create: [add] } }\n",
                "({ async create({ title }, up) { const r = await up.add({ text: title }); return { id: r.task.key, title: r.task.text }; } })\n",
            ),
            (
                "old-mail",
                "name: old-mail\nupstream:\n  cli:\n    - name: inbox\n      argv: [/bin/sh, -c, 'echo \"HTTP 401 unauthorized\" >&2; exit 1']\nrisk: { inbox: read }\nprovides:\n  - { capability: mail, account: old, adapter: mail.js, calls: { list: [inbox] } }\n",
                "({ async list(args, up) { return await up.inbox({}); } })\n",
            ),
            // A tool that returns a file, and one that takes a file on stdin.
            (
                "maker",
                "name: maker\nupstream:\n  cli:\n    - name: make\n      output: file\n      argv: [/bin/sh, -c, 'printf %s \"$1\" > \"$COMPOSER_OUT\"; echo \"{\\\"name\\\": \\\"n.txt\\\", \\\"type\\\": \\\"text/plain\\\"}\"', sh, '{text}']\n      params: { text: {} }\nrisk: { make: read }\n",
                "",
            ),
            (
                "box",
                "name: box\nupstream:\n  cli:\n    - name: upload\n      stdin: file\n      argv: [/bin/sh, -c, 'n=$(wc -c | tr -d \" \"); echo \"{\\\"key\\\": \\\"$1\\\", \\\"size\\\": $n}\"', sh, '{key}']\n      params: { file: { type: blob }, key: {} }\nrisk: { upload: write-soft }\nautonomy: { upload: auto }\n",
                "",
            ),
        ];
        for (name, manifest, adapter) in plugins {
            std::fs::create_dir_all(dir.join(name)).unwrap();
            std::fs::write(dir.join(name).join("manifest.yaml"), manifest).unwrap();
            std::fs::write(dir.join(name).join("mail.js"), adapter).unwrap();
        }
        // A connection granted to the `research` workspace only.
        std::fs::create_dir_all(dir.join("lab")).unwrap();
        std::fs::write(
            dir.join("lab/manifest.yaml"),
            "name: lab\nworkspaces: [research]\nupstream:\n  cli:\n    - name: add\n      argv: [/bin/echo, '{\"logged\": \"{text}\"}']\n      params: { text: {} }\nrisk: { add: write-soft }\nautonomy: { add: approve }\n",
        )
        .unwrap();
        let unpinned = Registry::read(&dir, "homes".into()).unwrap();
        for entry in unpinned.entries() {
            let tools = entry.discover(None).await.unwrap();
            crate::registry::write_pins(&entry, &tools).unwrap();
        }

        std::fs::create_dir_all(dir.join("scripts/research")).unwrap();
        std::fs::write(
            dir.join("scripts/research/labnote.yaml"),
            "name: labnote\ndescription: Logs a lab note.\ntool: true\nuses:\n  lab: { tools: [add] }\nparams:\n  text: {}\ncode: |\n  async ({ text }) => await lab.add({ text })\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("scripts/shout.yaml"),
            "name: shout\ndescription: Adds a note in capitals.\ntool: true\nparams:\n  text: {}\ncode: |\n  async ({ text }) => ({ shouted: text.toUpperCase() })\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("scripts/count.yaml"),
            "name: count\ndescription: Counts to n.\nparams:\n  n: { type: integer }\ncode: |\n  async ({ n }) => Array.from({ length: n }, (_, i) => i + 1)\n",
        )
        .unwrap();

        for (file, text) in [
            (
                "addnote.yaml",
                "name: addnote\ndescription: Adds a note.\nuses:\n  notes: { tools: [add_note] }\nparams:\n  text: {}\ncode: |\n  async ({ text }) => await notes.add_note({ text })\n",
            ),
            (
                "sneaky.yaml",
                "name: sneaky\ndescription: Writes without declaring it.\ncode: |\n  async () => await notes.add_note({ text: 'x' })\n",
            ),
            (
                "pinned.yaml",
                "name: pinned\ndescription: Needs notes 1.x.\nuses:\n  notes: { version: '1', tools: [add_note] }\ncode: |\n  async () => 1\n",
            ),
            ("off.yaml", "name: off\ndescription: Switched off.\nenabled: false\ncode: |\n  async () => 1\n"),
            (
                "inbox.yaml",
                "name: inbox\ndescription: Mail across accounts.\nuses:\n  mail: { tools: [list] }\ncode: |\n  async () => { const e = await mail.all.list({}); return [e.items.length, e.errors.map((x) => x.account + ':' + x.code)]; }\n",
            ),
            (
                "nosy.yaml",
                "name: nosy\ndescription: Reads mail without declaring it.\ncode: |\n  async () => (await mail.all.list({})).errors.length\n",
            ),
        ] {
            std::fs::write(dir.join("scripts").join(file), text).unwrap();
        }

        let mut registry = Registry::read(&dir, "homes".into()).unwrap().connect_all().await;
        // One store, so a file a tool returned is the one `files.*` reads.
        let files =
            crate::files::Files::new(dir.join("files"), "https://composer.test", crate::files::Config::from_env());
        registry.files = Some(files.clone());
        // A file passes from maker to box only along a flow an admin allowed.
        registry.flows.allow("default", "maker", "box", "admin").unwrap();
        let registry = Arc::new(registry);
        let store = crate::memory::open("memory").unwrap();
        let library = crate::scripts::Library::new(dir.join("scripts"), store.clone());
        let run_log = Arc::new(RunLog::new(store.clone()));
        let catalog = catalog::schema(registry.clone(), &library, run_log.clone());
        let paused = Arc::new(PausedRuns::default());
        let (log, reg) = (run_log.clone(), registry.clone());
        let judge = Arc::new(fake_model().await);
        let bus = Arc::new(crate::events::Bus::new(crate::memory::open("memory").unwrap()));
        bus.set_types(vec![
            crate::events::EventType::new("mail.important", "Mail that needs a reply.", &json!({"subject": "string"}))
                .unwrap(),
            crate::events::EventType::new("lab.logged", "A lab note was logged.", &json!({"text": "string"}))
                .unwrap()
                .in_workspace("research"),
        ]);
        let mcp = StreamableHttpService::new(
            move || {
                let launcher = Arc::new(crate::sandbox::Launcher::for_tests());
                Ok(Composer {
                    run_log: run_log.clone(),
                    catalog: catalog.clone(),
                    registry: registry.clone(),
                    paused: paused.clone(),
                    host_approvals: true,
                    scripts: library.clone(),
                    launcher,
                    store: store.clone(),
                    admin_url: "https://composer.test/admin".into(),
                    judge: judge.clone(),
                    bus: bus.clone(),
                    limits: crate::runtime::Limits::default(),
                    files: files.clone(),
                })
            },
            LocalSessionManager::default().into(),
            StreamableHttpServerConfig::default(),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        // The front door picks the workspace from who the caller is. Here one caller plays
        // two people: `/mcp` is `default`'s, `/as/<workspace>/mcp` another workspace's.
        let scoped = axum::Router::new().nest_service("/mcp", mcp);
        let app = scoped.clone().nest("/as/{ws}", scoped).layer(axum::middleware::from_fn(
            move |mut req: axum::extract::Request, next: axum::middleware::Next| {
                let path = req.uri().path();
                let workspace = path.strip_prefix("/as/").and_then(|r| r.split('/').next()).unwrap_or("default");
                let workspace = workspace.to_string();
                req.extensions_mut().insert(crate::auth::Principal { workspace, ..principal.clone() });
                next.run(req)
            },
        ));
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (format!("http://{addr}/mcp"), log, reg)
    }

    fn rand_suffix() -> u128 {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    }

    type Client = rmcp::service::RunningService<RoleClient, Human>;
    type Asked = Arc<std::sync::Mutex<Vec<String>>>;

    async fn connect(url: String, protocol: ProtocolVersion, views: bool) -> (Client, Asked) {
        connect_with(url, protocol, views, true).await
    }

    async fn connect_with(url: String, protocol: ProtocolVersion, views: bool, answers: bool) -> (Client, Asked) {
        let human =
            Human { protocol: protocol.clone(), asked: Default::default(), views, answers, heard: Default::default() };
        let asked = human.asked.clone();
        let transport = StreamableHttpClientTransport::from_uri(url);
        let client = if protocol.has_initialize() {
            human.serve(transport).await.unwrap()
        } else {
            let lifecycle = ClientLifecycleMode::Discover { preferred_versions: vec![protocol] };
            human.serve_with_lifecycle(transport, lifecycle).await.unwrap()
        };
        (client, asked)
    }

    async fn execute(client: &Client, code: &str) -> Value {
        call(client, "execute", code).await
    }

    async fn call(client: &Client, tool: &'static str, code: &str) -> Value {
        let res = client
            .call_tool(
                CallToolRequestParams::new(tool).with_arguments(json!({"code": code}).as_object().unwrap().clone()),
            )
            .await
            .unwrap();
        res.structured_content.unwrap()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn views_are_offered_only_to_clients_that_render_them() {
        for protocol in [ProtocolVersion::LATEST, ProtocolVersion::V_2025_11_25] {
            let url = server().await;
            let (plain, _) = connect(url.clone(), protocol.clone(), false).await;
            let mut names: Vec<String> =
                plain.list_all_tools().await.unwrap().iter().map(|t| t.name.to_string()).collect();
            names.sort();
            // `shout` opted in with `tool: true`; `count` did not.
            assert_eq!(
                names,
                [
                    "connect",
                    "execute",
                    "remove_trigger",
                    "save_script",
                    "save_trigger",
                    "search",
                    "shout",
                    "wait_for_event"
                ],
                "{protocol:?}"
            );

            let (apps, _) = connect(url, protocol.clone(), true).await;
            let tools = apps.list_all_tools().await.unwrap();
            let meta = |name: &str| serde_json::to_value(&tools.iter().find(|t| t.name == name).unwrap().meta).unwrap();
            assert_eq!(meta("decide_proposal")["ui"]["visibility"], json!(["app"]));
            // `show` and `execute` render the view; script tools answer in text.
            let show = meta("show");
            assert_eq!(
                (show["ui"]["resourceUri"].clone(), show["ui/resourceUri"].clone()),
                (json!(super::VIEW_URI), json!(super::VIEW_URI))
            );
            assert!(show["ui"].get("visibility").is_none(), "the model calls show");
            assert_eq!(meta("execute"), show, "execute's code and result show in the view");
            assert_eq!(meta("shout"), Value::Null);

            let plain_tools = plain.list_all_tools().await.unwrap();
            let plain_execute = plain_tools.iter().find(|t| t.name == "execute").unwrap();
            assert!(plain_execute.meta.is_none(), "a client that draws no views gets text only");
            // What the view shows beside the result: the run's time and its upstream calls.
            let run = apps
                .call_tool(CallToolRequestParams::new("execute").with_arguments(
                    json!({"code": "async () => (await fakeGmail.search({})).length"}).as_object().unwrap().clone(),
                ))
                .await
                .unwrap();
            let info = serde_json::to_value(&run.meta).unwrap()["composer/run"].clone();
            assert_eq!(info["calls"], json!({"fakeGmail.search": 1}), "{info}");
            assert!(info["ms"].is_u64());

            let page = apps.read_resource(rmcp::model::ReadResourceRequestParams::new(super::VIEW_URI)).await.unwrap();
            let page = serde_json::to_value(&page).unwrap();
            assert_eq!(page["contents"][0]["mimeType"], "text/html;profile=mcp-app");
            let html = page["contents"][0]["text"].as_str().unwrap();
            assert!(html.contains("ui/initialize") && html.contains("function tokenize"), "the formatter is inlined");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn workspaces_keep_connections_scripts_memory_approvals_and_events_apart() {
        use rmcp::model::{ClientRequest, CustomRequest, ServerResult};
        let url = server().await;
        let research_url = url.replace("/mcp", "/as/research/mcp");
        let (home, _) = connect_with(url, ProtocolVersion::LATEST, true, false).await;
        let (lab, _) = connect_with(research_url, ProtocolVersion::LATEST, true, false).await;

        // Connections: each workspace sees only what is granted to it.
        let seen = "/* @ts-nocheck */ () => [typeof notes, typeof lab]";
        assert_eq!(execute(&home, seen).await["result"], json!(["object", "undefined"]));
        assert_eq!(execute(&lab, seen).await["result"], json!(["undefined", "object"]));
        let find = |c: &'static Client| async move {
            let r = c
                .call_tool(CallToolRequestParams::new("search").with_arguments(
                    json!({"query": "{ find(query: \"lab note\") { name } }"}).as_object().unwrap().clone(),
                ))
                .await
                .unwrap();
            r.content[0].as_text().unwrap().text.clone()
        };
        let (home, lab): (&'static Client, &'static Client) = (Box::leak(Box::new(home)), Box::leak(Box::new(lab)));
        assert!(!find(home).await.contains("lab."), "default must not find research's tools");
        assert!(find(lab).await.contains("labnote"), "research finds its own script");

        // Scripts: `labnote` is a tool in research only.
        let names = |tools: Vec<rmcp::model::Tool>| tools.iter().map(|t| t.name.to_string()).collect::<Vec<_>>();
        assert!(!names(home.list_all_tools().await.unwrap()).contains(&"labnote".to_string()));
        assert!(names(lab.list_all_tools().await.unwrap()).contains(&"labnote".to_string()));

        // Memory: the same namespace and key, two different values.
        execute(home, r#"async () => memory.put({ ns: "notes", key: "k", value: "home" })"#).await;
        execute(lab, r#"async () => memory.put({ ns: "notes", key: "k", value: "lab" })"#).await;
        let get = r#"async () => memory.get({ ns: "notes", key: "k" })"#;
        assert_eq!(execute(home, get).await["result"], "home");
        assert_eq!(execute(lab, get).await["result"], "lab");

        // Approvals: a write proposed in research is invisible to default and decided in research.
        let pending = execute(lab, r#"async () => lab.add({ text: "hi" })"#).await;
        let id = pending["result"]["proposalId"].as_str().expect("pending").to_string();
        let decide = |c: &'static Client, id: String| async move {
            c.call_tool(
                CallToolRequestParams::new("decide_proposal")
                    .with_arguments(json!({"id": id, "decision": "approve"}).as_object().unwrap().clone()),
            )
            .await
            .unwrap()
            .structured_content
            .unwrap()
        };
        let queue = |c: &'static Client| async move {
            call(c, "show", "() => ui.approvals()").await["result"]["$view"]["proposals"].clone()
        };
        assert_eq!(queue(home).await, json!([]));
        assert_eq!(queue(lab).await[0]["id"], json!(id));
        assert_eq!(decide(home, id.clone()).await["error"], format!("no proposal {id}"));
        assert_eq!(decide(lab, id).await, json!({"status": "done", "result": {"logged": "hi"}}));

        // Events: each workspace lists and polls only its own types.
        let request = |c: &'static Client, method: &'static str, params: Value| async move {
            match c.send_request(ClientRequest::CustomRequest(CustomRequest::new(method, Some(params)))).await {
                Ok(ServerResult::CustomResult(r)) => Ok(r.0),
                Ok(other) => panic!("unexpected {other:?}"),
                Err(e) => Err(e.to_string()),
            }
        };
        let listed = |v: Value| v["events"].as_array().unwrap().iter().map(|e| e["name"].clone()).collect::<Vec<_>>();
        assert_eq!(listed(request(home, "events/list", json!({})).await.unwrap()), [json!("mail.important")]);
        assert_eq!(listed(request(lab, "events/list", json!({})).await.unwrap()), [json!("lab.logged")]);
        assert!(request(home, "events/poll", json!({"name": "lab.logged", "cursor": "0"})).await.is_err());
        execute(lab, r#"async () => events.emit({ name: "lab.logged", data: { text: "hi" } })"#).await;
        let polled = request(lab, "events/poll", json!({"name": "lab.logged", "cursor": "0"})).await.unwrap();
        assert_eq!(polled["events"][0]["name"], "lab.logged");
        assert_eq!(polled["events"][0]["data"], json!({"text": "hi"}));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn data_moves_between_trusted_servers_without_a_flow() {
        let (url, _, registry) = serve_as(&["search", "execute", "approve"]).await;
        // Cannot be asked, so an allowed write comes back pending instead of running.
        let (client, _) = connect_with(url, ProtocolVersion::LATEST, false, false).await;
        let pipe =
            "async () => { const m = await fakeGmail.search({}); return await notes.add_note({ text: m[0].title }); }";
        // Both are kept in git, so trusted: no flow is needed.
        assert!(registry.flows.list("default").iter().all(|f| f.source != "fakeGmail"));
        let out = execute(&client, pipe).await;
        assert_eq!(out["result"]["status"], "pending", "{out}");
        let id = out["result"]["proposalId"].as_str().unwrap().to_string();
        assert_eq!(registry.approve("default", &id).await.unwrap(), json!({"added": "Grades due"}));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_dry_run_runs_reads_and_only_plans_writes() {
        let url = server().await;
        let (client, _) = connect_with(url, ProtocolVersion::LATEST, false, false).await;
        let dry = |code: &'static str| {
            let client = &client;
            async move {
                let args = json!({"code": code, "dryRun": true});
                let res = client
                    .call_tool(CallToolRequestParams::new("execute").with_arguments(args.as_object().unwrap().clone()))
                    .await
                    .unwrap();
                (res.structured_content.unwrap(), res.content[0].as_text().unwrap().text.clone())
            }
        };
        let (out, text) = dry(r#"async () => {
                const note = await notes.add_note({ text: "hi" });
                await memory.put({ ns: "dry", key: "k", value: 1 });
                return { note, seen: await memory.get({ ns: "dry", key: "k" }) };
            }"#)
        .await;
        assert_eq!(
            out["planned"],
            json!([
                {"tool": "notes.add_note", "args": {"text": "hi"}},
                {"tool": "memory.put", "args": {"ns": "dry", "key": "k", "value": 1}},
            ]),
            "{out}"
        );
        assert_eq!(out["result"]["note"]["dryRun"], true, "the write returned its plan: {out}");
        assert_eq!(out["result"]["seen"], Value::Null, "nothing was written: {out}");
        assert!(text.contains("Dry run: 2 write(s) planned, nothing written."), "{text}");
        // A real run finds nothing written either, and no proposal waits.
        assert_eq!(execute(&client, r#"async () => memory.get({ ns: "dry", key: "k" })"#).await.get("result"), None);
        // Planned writes are still checked.
        let (bad, _) = dry(r#"/* @ts-nocheck */ async () => notes.add_note({})"#).await;
        assert!(bad["error"].as_str().unwrap().contains("text"), "{bad}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_lease_asked_once_lets_the_task_write_without_asking() {
        let url = server().await;
        let (human, asked) = connect_with(url.clone(), ProtocolVersion::LATEST, false, true).await;
        let (quiet, _) = connect_with(url, ProtocolVersion::LATEST, false, false).await;
        let out = execute(
            &human,
            r#"async () => {
                const lease = await autonomy.request({ purpose: "File my notes", scope: [{ server: "notes", tools: ["add_note"] }], minutes: 30 });
                const note = await notes.add_note({ text: "a" });
                return { lease, note };
            }"#,
        )
        .await;
        let lease = &out["result"]["lease"];
        assert_eq!(
            (lease["status"].clone(), out["result"]["note"].clone()),
            (json!("active"), json!({"added": "a"})),
            "{out}"
        );
        let asked = asked.lock().unwrap().clone();
        assert!(
            asked[0].starts_with("Let ") && asked.len() == 1,
            "asked once, for the lease, not for the write: {asked:?}"
        );

        // Later runs that name it write without asking; others still wait.
        let id = lease["leaseId"].as_str().unwrap();
        let with = |code: &'static str, lease: &str| {
            let quiet = &quiet;
            let args = json!({"code": code, "lease": lease});
            async move {
                let req = CallToolRequestParams::new("execute").with_arguments(args.as_object().unwrap().clone());
                quiet.call_tool(req).await.unwrap().structured_content.unwrap()
            }
        };
        let add = r#"async () => notes.add_note({ text: "b" })"#;
        assert_eq!(with(add, id).await["result"], json!({"added": "b"}));
        assert_eq!(execute(&quiet, add).await["result"]["status"], "pending", "no lease, so it asks");
        let stale = with(add, "lnope").await;
        assert!(stale["error"].as_str().unwrap().contains("not active"), "{stale}");

        // A client that cannot ask gets a link to approve it on the admin page instead.
        let pending = execute(&quiet, r#"async () => autonomy.request({ purpose: "Later", scope: "all" })"#).await;
        assert_eq!(pending["result"]["status"], "pending", "{pending}");
        assert!(pending["result"]["approve"].as_str().unwrap().contains("lease="), "{pending}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn always_allow_lets_a_tool_run_without_asking_until_revoked() {
        let url = server().await;
        let (apps, _) = connect(url.clone(), ProtocolVersion::LATEST, true).await;
        let (quiet, _) = connect_with(url, ProtocolVersion::LATEST, false, false).await;
        let add = r#"async () => (await notes.add_note({ text: "hi" }))"#;
        let pending = execute(&quiet, add).await;
        let id = pending["result"]["proposalId"].as_str().expect("asks the first time").to_string();

        let queue = call(&apps, "show", "() => ui.approvals()").await;
        assert_eq!(queue["result"]["$view"]["proposals"][0]["risk"], "write-soft");
        let decide = |decision: &'static str, id: String| {
            let apps = &apps;
            async move {
                apps.call_tool(
                    CallToolRequestParams::new("decide_proposal")
                        .with_arguments(json!({"id": id, "decision": decision}).as_object().unwrap().clone()),
                )
                .await
                .unwrap()
                .structured_content
                .unwrap()
            }
        };
        assert_eq!(decide("always", id).await, json!({"status": "done", "result": {"added": "hi"}}));

        // From now on it runs, and the catalog says so.
        assert_eq!(execute(&quiet, add).await["result"], json!({"added": "hi"}));
        let search = |query: &'static str| {
            let apps = &apps;
            async move {
                let r = apps
                    .call_tool(
                        CallToolRequestParams::new("search")
                            .with_arguments(json!({"query": query}).as_object().unwrap().clone()),
                    )
                    .await
                    .unwrap();
                r.content[0].as_text().unwrap().text.clone()
            }
        };
        let mode = search(r#"{ tools(match: "add_note") { mode } }"#).await;
        assert!(mode.contains(r#""mode":"auto""#), "{mode}");
        let grants = search("{ grants }").await;
        assert!(grants.contains(r#""tool":"add_note""#), "{grants}");

        // add_note declares no output schema: the result it gave now types it.
        let ts = search("notes.add_note").await;
        assert!(ts.contains("interface add_noteOutput") && ts.contains("added: string;"), "{ts}");
        // A call that does not fit its types is refused before anything runs.
        let wrong = execute(&quiet, r#"async () => (await notes.add_note({ text: "x" })).added.toFixed(1)"#).await;
        let wrong_error = wrong["error"].as_str().unwrap();
        assert!(wrong_error.starts_with("type errors, so nothing ran"), "{wrong}");
        // The error says how to fix it; it never offers to switch the check off.
        assert!(wrong_error.contains("How to fix:") && !wrong_error.contains("ts-nocheck"), "{wrong}");
        // Arithmetic on a string: the fix is named.
        let sum = execute(&quiet, r#"async () => (await notes.add_note({ text: "x" })).added * 2"#).await;
        assert!(sum["error"].as_str().unwrap().contains("Number(x)"), "{sum}");
        let missing = execute(&quiet, r#"async () => notes.add_note({})"#).await;
        assert!(missing["error"].as_str().unwrap().contains("text"), "{missing}");

        // Valid code the JavaScript check refuses still runs: annotations, and mixed pairs.
        let typed = execute(&quiet, r#"async () => { const n: number[] = [1]; return (n as number[]).length }"#).await;
        assert_eq!(typed["result"], 1, "{typed}");
        let pairs = execute(
            &quiet,
            r#"async () => { const out = []; for (const [k, read] of [["a", () => 1], ["b", () => 2]]) out.push(k + read()); return out }"#,
        )
        .await;
        assert_eq!(pairs["result"], json!(["a1", "b2"]), "{pairs}");

        let filled = execute(
            &quiet,
            r#"async () => { let r = null; const o = { rows: [] }, m = {}; const f = (q) => q; try { r = f({ id: 1 }); } catch (e) {} o.rows.push(r); m[r.id] = o.rows[0].id; return m }"#,
        )
        .await;
        assert_eq!(filled["result"], json!({"1": 1}), "{filled}");

        // Every refusal is logged with who hit it, and no literal of the snippet.
        execute(&quiet, r#"async () => { const n = /** @type {number} */ (1); return notes.add_note({ text: n, secret: "hunter2" }) }"#).await;
        let stats = search("{ stats(days: 1) }").await;
        assert!(stats.contains(r#""rejected":4"#), "{stats}");
        assert!(stats.contains("token:") && !stats.contains("hunter2"), "{stats}");
    }

    #[test]
    fn type_errors_come_with_their_fix() {
        let one = |s: &str| super::type_error_hints(&[s.to_string()]);
        let arithmetic = one(
            "type error at code line 9: The left-hand side of an arithmetic operation must be of type 'any', 'number', 'bigint' or an enum type.",
        );
        assert!(arithmetic.iter().any(|h| h.contains("Number(x)") && h.contains("getTime")), "{arithmetic:?}");
        assert!(one("'a' is possibly 'undefined'.")[0].contains("?."));
        assert!(one("Property 'x' does not exist on type 'Y'.")[0].contains("search"));
        assert!(
            one("Argument of type 'string' is not assignable to parameter of type 'number'.")[0].contains("convert")
        );
        assert!(one("Cannot find name 'run'.")[0].contains("scripts.<name>"));
        // Each hint once, however many errors say the same thing; an error nobody listed still
        // points at the signature.
        let twice = super::type_error_hints(&["a arithmetic operation".into(), "b arithmetic operation".into()]);
        assert_eq!(twice.len(), 1);
        assert!(one("something else")[0].contains("signature"));
    }

    #[test]
    fn results_read_well_as_text() {
        assert_eq!(super::readable(&json!({"result": {"a": 1}, "error": null, "logs": []})), r#"{"a":1}"#);
        assert_eq!(super::readable(&json!({"result": "done", "error": null, "logs": ["x"]})), "done\n\nLogs:\nx");
        assert_eq!(super::readable(&json!({"result": null, "error": "boom", "logs": []})), "Error: boom");
        let ok = super::run_result(json!({"result": {"a": 1}, "error": null, "logs": []}));
        assert_eq!(ok.structured_content, Some(json!({"result": {"a": 1}, "logs": []})));
        let failed = super::run_result(json!({"result": null, "error": "boom", "logs": []}));
        assert_eq!(failed.structured_content, Some(json!({"error": "boom", "logs": []})));
        let args = super::describe_args(&json!({"to": "a@x.com", "body": "line 1\nline 2", "n": 3}));
        assert_eq!(args, "  body: line 1 ⏎ line 2\n  n: 3\n  to: a@x.com");
        assert_eq!(super::describe_args(&json!({})), "  (no arguments)");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn scripts_can_wait_with_sleep_and_timers() {
        let url = server().await;
        let (client, _) = connect(url, ProtocolVersion::LATEST, false).await;
        let out = execute(
            &client,
            r#"async () => {
                const t = Date.now();
                await sleep(300);
                let fired = false, cancelled = false;
                setTimeout(() => { fired = true; }, 100);
                const c = setTimeout(() => { cancelled = true; }, 50);
                clearTimeout(c);
                await sleep(200);
                return [Date.now() - t >= 500, fired, cancelled];
            }"#,
        )
        .await;
        assert_eq!(out["result"], json!([true, true, false]), "{out}");
        let most = crate::runtime::Limits::default().sleep;
        let too_long = execute(&client, &format!("async () => sleep({})", most * 1000 + 1)).await;
        assert_eq!(too_long["error"], format!("sleep takes at most {most} s at a time"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn agents_save_scripts_that_pass_lint_and_run_them_by_name() {
        let url = server().await;
        let (client, _) = connect(url, ProtocolVersion::LATEST, false).await;
        let save = |args: Value| {
            let client = &client;
            async move {
                client
                    .call_tool(
                        CallToolRequestParams::new("save_script").with_arguments(args.as_object().unwrap().clone()),
                    )
                    .await
                    .unwrap()
                    .structured_content
                    .unwrap()
            }
        };
        let unproven = "async ({ text }) => (await notes.add_note({ text })).added";
        let refused = save(
            json!({"name": "jot", "description": "Adds a note.", "code": unproven, "params": {"text": {}}, "output": {"type": "string"}}),
        )
        .await;
        assert!(refused["problems"][0].as_str().unwrap().contains("no `verified: boolean`"), "{refused}");
        // With proof: the write, then what reading it back found.
        let code = "async ({ text }) => verify({ write: () => notes.add_note({ text }), read: (c) => c.added })";
        let proof = json!({"type": "object", "properties": {"verified": {"type": "boolean"}, "readBack": {"type": "string"}}, "required": ["verified"]});
        let saved =
            save(json!({"name": "jot", "description": "Adds a note.", "code": code, "params": {"text": {}}, "output": proof})).await;
        assert_eq!(saved["saved"], true, "{saved}");
        assert_eq!(saved["uses"], json!({"notes": {"tools": ["add_note"]}}), "read from the code");

        // Runs by name, through the gate like any other call.
        let res = client
            .call_tool(
                CallToolRequestParams::new("execute")
                    .with_arguments(json!({"script": "jot", "args": {"text": "hi"}}).as_object().unwrap().clone()),
            )
            .await
            .unwrap()
            .structured_content
            .unwrap();
        assert_eq!(
            (res["result"]["verified"].clone(), res["result"]["readBack"].clone()),
            (json!(true), json!("hi")),
            "{res}"
        );

        // No silent overwrite; a script that calls what it does not declare is refused and the
        // saved one stays.
        let again = save(json!({"name": "jot", "description": "x", "code": "async () => 1", "output": {}})).await;
        assert!(again["problems"][0].as_str().unwrap().contains("replace: true"), "{again}");
        let sneaky = save(json!({
            "name": "jot", "description": "x", "replace": true,
            "code": "async () => notes.add_note({ text: 'x' })", "uses": {"notes": {"tools": []}}, "output": {},
        }))
        .await;
        assert_eq!(sneaky["saved"], false, "{sneaky}");
        let broken = save(json!({"name": "oops", "description": "x", "code": "async () => {", "output": {}})).await;
        assert!(broken["problems"][0].as_str().unwrap().starts_with("code does not compile"), "{broken}");
        let still = execute(&client, r#"async () => typeof scripts.jot"#).await;
        assert_eq!(still["result"], "function");

        // Typed both ways: nested input, a declared output, and a result that breaks it fails.
        let typed = json!({"type": "array", "items": {"type": "object", "properties": {"id": {"type": "string"}, "rank": {"type": "integer"}}, "required": ["id", "rank"]}});
        let mistyped = save(json!({
            "name": "ranked", "description": "Ranks ids.",
            "code": "async ({ ids }) => ids.map((id, i) => ({ id, rank: i === 2 ? 'last' : i }))",
            "input": {"type": "object", "properties": {"ids": {"type": "array", "items": {"type": "string"}}}, "required": ["ids"]},
            "output": typed,
        }))
        .await;
        assert!(mistyped["problems"][0].as_str().unwrap().contains("type error"), "the typecheck sees it: {mistyped}");
        // Past the typecheck (@ts-nocheck), the run's output check still holds.
        let ranked = save(json!({
            "name": "ranked", "description": "Ranks ids.",
            "code": "/* @ts-nocheck */ async ({ ids }) => ids.map((id, i) => ({ id, rank: i === 2 ? 'last' : i }))",
            "input": {"type": "object", "properties": {"ids": {"type": "array", "items": {"type": "string"}}}, "required": ["ids"]},
            "output": {"type": "array", "items": {"type": "object", "properties": {"id": {"type": "string"}, "rank": {"type": "integer"}}, "required": ["id", "rank"]}},
        }))
        .await;
        assert_eq!(ranked["saved"], true, "{ranked}");
        let run = |args: Value| {
            let client = &client;
            async move {
                let req = CallToolRequestParams::new("execute")
                    .with_arguments(json!({"script": "ranked", "args": args}).as_object().unwrap().clone());
                client.call_tool(req).await.unwrap().structured_content.unwrap()
            }
        };
        assert_eq!(
            run(json!({"ids": ["a", "b"]})).await["result"],
            json!([{"id": "a", "rank": 0}, {"id": "b", "rank": 1}])
        );
        assert_eq!(run(json!({"ids": [1]})).await["error"], "ranked: ids[0] must be string, not number");
        assert_eq!(
            run(json!({"ids": ["a", "b", "c"]})).await["error"],
            "script ranked returned what its output type does not allow: [2].rank must be integer, not string"
        );
        let found = client
            .call_tool(
                CallToolRequestParams::new("search").with_arguments(
                    json!({"query": "{ scripts(match: \"ranked\") { signature outputSchema } }"})
                        .as_object()
                        .unwrap()
                        .clone(),
                ),
            )
            .await
            .unwrap()
            .content[0]
            .as_text()
            .unwrap()
            .text
            .clone();
        let found: Value = serde_json::from_str(&found).unwrap();
        assert_eq!(
            found["data"]["scripts"][0]["signature"],
            "scripts.ranked({ ids: string[] }): Promise<Array<{ id: string; rank: number }>>",
            "{found}"
        );
        let untyped = client
            .call_tool(CallToolRequestParams::new("save_script").with_arguments(
                json!({"name": "loose", "description": "x", "code": "async () => 1"}).as_object().unwrap().clone(),
            ))
            .await;
        assert!(format!("{untyped:?}").contains("output"), "output is required: {untyped:?}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn approvals_view_shows_the_live_queue_and_its_button_approves() {
        let url = server().await;
        let (apps, _) = connect(url.clone(), ProtocolVersion::LATEST, true).await;
        // A client that cannot be asked leaves the write pending.
        let (quiet, _) = connect_with(url, ProtocolVersion::LATEST, false, false).await;
        let pending = execute(&quiet, r#"async () => (await notes.add_note({ text: "hi" }))"#).await;
        let id = pending["result"]["proposalId"].as_str().unwrap().to_string();

        let view = call(&apps, "show", "() => ui.approvals()").await;
        let queue = &view["result"]["$view"]["proposals"];
        assert_eq!(queue[0]["id"], json!(id));
        assert_eq!(queue[0]["tool"], "notes.add_note");

        let res = apps
            .call_tool(
                CallToolRequestParams::new("decide_proposal")
                    .with_arguments(json!({"id": id, "decision": "approve"}).as_object().unwrap().clone()),
            )
            .await
            .unwrap();
        assert_eq!(res.structured_content.unwrap(), json!({"status": "done", "result": {"added": "hi"}}));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn snippets_hand_untrusted_text_to_a_small_model_and_get_checked_answers() {
        let (url, log) = server_as(&["search", "execute"]).await;
        let (client, _) = connect(url, ProtocolVersion::LATEST, false).await;

        // Filter on the host, judge each item, keep only what matters.
        let out = execute(
            &client,
            r#"async () => {
              const inbox = await mail.all.list({});
              const verdicts = [];
              for (const m of inbox.items) {
                const { label } = await judge.classify({ text: m.subject + "\n" + m.snippet, labels: ["task", "ignore"] });
                if (label === "task") verdicts.push(await judge.extract({ text: m.snippet, fields: { title: "string", due: { type: "date", optional: true } } }));
              }
              return verdicts;
            }"#,
        )
        .await;
        assert_eq!(out["error"], Value::Null, "{out}");
        // Only the declared fields come back, checked: the model's extra field is dropped.
        assert_eq!(out["result"], json!([{"title": "Send the final grades", "due": "2026-12-18"}]));

        // The per-run budget (3 here) holds.
        let out = execute(
            &client,
            r#"async () => { for (let i = 0; i < 4; i++) await judge.classify({ text: "x", labels: ["a", "b"] }); }"#,
        )
        .await;
        assert!(out["error"].as_str().unwrap().contains("judge budget of 3"), "{out}");
        // Shapes outside the flat field language are refused before any model call.
        let out = execute(&client, r#"async () => judge.extract({ text: "x", fields: { list: "array" } })"#).await;
        assert!(out["error"].as_str().unwrap().contains("not assignable to type 'JudgeField'"), "{out}");
        let out = execute(
            &client,
            r#"/* @ts-nocheck */ async () => judge.extract({ text: "x", fields: { list: "array" } })"#,
        )
        .await;
        assert!(out["error"].as_str().unwrap().contains("unknown field type"), "{out}");

        // Metrics name the model and count its tokens.
        let stats = log.stats(1, None, None);
        assert_eq!(stats["tools"]["judge.local.classify"]["modelTokens"]["input"], 50 * 5);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn find_puts_scripts_and_capabilities_beside_tools() {
        let url = server().await;
        let (client, _) = connect(url, ProtocolVersion::LATEST, false).await;
        let search = |q: &str| {
            let req =
                CallToolRequestParams::new("search").with_arguments(json!({"query": q}).as_object().unwrap().clone());
            let client = &client;
            async move {
                let out = client.call_tool(req).await.unwrap();
                let text = out.content[0].as_text().unwrap().text.clone();
                serde_json::from_str::<Value>(&text).unwrap()
            }
        };
        let hits = search(r#"{ find(query: "count to a number") { kind name typescript } }"#).await;
        assert_eq!(
            (hits["data"]["find"][0]["kind"].as_str(), hits["data"]["find"][0]["name"].as_str()),
            (Some("script"), Some("scripts.count"))
        );
        assert!(
            hits["data"]["find"][0]["typescript"].as_str().unwrap().contains("scripts.count(args?: { n: number })"),
            "{hits}"
        );

        let hits = search(r#"{ find(query: "list mail", limit: 1) { kind name typescript } }"#).await;
        let hit = &hits["data"]["find"][0];
        assert_eq!((hit["kind"].as_str(), hit["name"].as_str()), (Some("capability"), Some("mail.all.list")));
        let ts = hit["typescript"].as_str().unwrap();
        assert!(
            ts.contains("Promise<Envelope<MailItem>>") && ts.contains("type MailItem = {") && ts.contains("work"),
            "{ts}"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn agents_wait_for_events_instead_of_sleeping() {
        let url = server().await;
        let (client, _) = connect(url.clone(), ProtocolVersion::LATEST, false).await;
        let wait = |args: Value| {
            let client = &client;
            async move {
                let res = client
                    .call_tool(
                        CallToolRequestParams::new("wait_for_event").with_arguments(args.as_object().unwrap().clone()),
                    )
                    .await
                    .unwrap();
                res.structured_content.unwrap()
            }
        };
        let quiet = wait(json!({"name": "mail.important", "timeout_seconds": 1})).await;
        assert_eq!(quiet["events"], json!([]), "{quiet}");
        assert_eq!(wait(json!({"name": "nope"})).await["error"], "no event type nope");

        // Another agent emits while this one waits: the wait returns with it, well before its timeout.
        let (other, _) = connect(url, ProtocolVersion::LATEST, false).await;
        let emit = tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            execute(&other, r#"async () => events.emit({ name: "mail.important", data: { subject: "Hi" }, id: "w1" })"#)
                .await
        });
        let started = std::time::Instant::now();
        let got = wait(json!({"name": "mail.important", "cursor": quiet["cursor"], "timeout_seconds": 30})).await;
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
        emit.await.unwrap();
        assert_eq!(got["events"][0]["eventId"], "w1", "{got}");
        assert_eq!(got["events"][0]["data"], json!({"subject": "Hi"}));
        // From the returned cursor, the same event is not handed out again.
        let after = wait(json!({"name": "mail.important", "cursor": got["cursor"], "timeout_seconds": 1})).await;
        assert_eq!(after["events"], json!([]));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn agents_subscribe_to_events_by_poll_and_push() {
        use rmcp::model::{ClientRequest, CustomRequest, ServerResult};
        let url = server().await;
        let (client, _) = connect(url.clone(), ProtocolVersion::LATEST, false).await;
        let request = |method: &str, params: Value| {
            let client = &client;
            let req = ClientRequest::CustomRequest(CustomRequest::new(method, Some(params)));
            async move {
                match client.send_request(req).await {
                    Ok(ServerResult::CustomResult(r)) => Ok(r.0),
                    Ok(other) => panic!("unexpected {other:?}"),
                    Err(e) => Err(e.to_string()),
                }
            }
        };
        let caps = serde_json::to_value(client.peer_info().unwrap().capabilities.clone()).unwrap();
        assert_eq!(caps["extensions"]["io.modelcontextprotocol/events"], json!({"listChanged": false}));
        let list = request("events/list", json!({})).await.unwrap();
        assert_eq!(list["events"][0]["name"], "mail.important");
        assert_eq!(list["events"][0]["delivery"], json!(["poll", "push"]));
        assert_eq!(list["events"][0]["payloadSchema"]["required"], json!(["subject"]));

        // Poll: a null cursor starts from now; later polls get what was emitted since.
        let first = request("events/poll", json!({"name": "mail.important", "cursor": null})).await.unwrap();
        assert_eq!((first["events"].clone(), first["truncated"].clone()), (json!([]), json!(false)));
        let emit = r#"async () => events.emit({ name: "mail.important", data: { subject: "Grades due", body: "dropped" }, id: "g1" })"#;
        assert_eq!(execute(&client, emit).await["result"], json!({"emitted": true}));
        assert_eq!(execute(&client, emit).await["result"], json!({"emitted": false}), "same id, once");
        let next = request("events/poll", json!({"name": "mail.important", "cursor": first["cursor"]})).await.unwrap();
        assert_eq!(next["events"].as_array().unwrap().len(), 1);
        assert_eq!(next["events"][0]["data"], json!({"subject": "Grades due"}));
        assert_eq!((next["events"][0]["eventId"].as_str(), next["hasMore"].as_bool()), (Some("g1"), Some(false)));
        let err = request("events/poll", json!({"name": "nope"})).await.unwrap_err();
        assert!(err.contains("no event type nope"), "{err}");

        // Push: a second agent holds a stream open and hears the next event as it happens.
        let (listener, _) = connect(url, ProtocolVersion::LATEST, false).await;
        let heard = listener.service().heard.clone();
        let stream = tokio::spawn(async move {
            let req = ClientRequest::CustomRequest(CustomRequest::new(
                "events/stream",
                Some(json!({"name": "mail.important", "cursor": next["cursor"]})),
            ));
            let _ = listener.send_request(req).await;
        });
        let wait_for = |method: &'static str| {
            let heard = heard.clone();
            async move {
                for _ in 0..100 {
                    if let Some(p) = heard.lock().unwrap().iter().find(|(m, _)| m == method).map(|(_, p)| p.clone()) {
                        return p;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
                panic!("never heard {method}: {:?}", heard.lock().unwrap());
            }
        };
        let active = wait_for("notifications/events/active").await;
        assert_eq!(active["truncated"], false);
        assert!(active["_meta"]["io.modelcontextprotocol/subscriptionId"].is_number(), "{active}");
        execute(&client, r#"async () => events.emit({ name: "mail.important", data: { subject: "Lab moved" } })"#)
            .await;
        let event = wait_for("notifications/events/event").await;
        assert_eq!((event["data"].clone(), event["cursor"].clone()), (json!({"subject": "Lab moved"}), json!("2")));
        stream.abort();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn connect_hands_out_admin_links_not_secrets() {
        let url = server().await;
        let (client, _) = connect(url, ProtocolVersion::LATEST, false).await;
        let client = &client;
        let call = |args: Value| async move {
            let req = CallToolRequestParams::new("connect").with_arguments(args.as_object().unwrap().clone());
            client.call_tool(req).await.unwrap().structured_content.unwrap()
        };
        let out = call(json!({"add": "npx -y @acme/mcp"})).await;
        assert_eq!(out["link"], "https://composer.test/admin?add=npx+-y+%40acme%2Fmcp");

        // The fixture's server is connected and pinned: nothing needs a human.
        assert_eq!(call(json!({})).await, json!({"admin": "https://composer.test/admin", "needsAttention": []}));
        let out = call(json!({"server": "notes"})).await;
        assert_eq!(out, json!({"server": "notes", "status": null, "link": "https://composer.test/admin?server=notes"}));
        let err = call(json!({"server": "nope"})).await["error"].as_str().unwrap().to_string();
        assert!(err.starts_with("no server nope; known: ") && err.contains("notes"), "{err}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn saved_scripts_run_by_name_with_checked_arguments() {
        let url = server().await;
        let (client, _) = connect(url, ProtocolVersion::LATEST, false).await;
        let call =
            |args: Value| CallToolRequestParams::new("execute").with_arguments(args.as_object().unwrap().clone());

        let out = client.call_tool(call(json!({"script": "count", "args": {"n": 3}}))).await.unwrap();
        assert_eq!(out.structured_content.unwrap()["result"], json!([1, 2, 3]));

        let out = client.call_tool(call(json!({"script": "count", "args": {"n": "3"}}))).await.unwrap();
        assert_eq!(out.structured_content.unwrap()["error"], "count: n must be a integer");
        let out = client.call_tool(call(json!({"script": "nope"}))).await.unwrap();
        let err = out.structured_content.unwrap()["error"].as_str().unwrap().to_string();
        assert!(err.contains("saved scripts: ") && err.contains("count") && !err.contains("off"), "{err}");
        let out = client.call_tool(call(json!({}))).await.unwrap();
        assert_eq!(out.structured_content.unwrap()["error"], "give either `code` or `script`");

        // Each run picks its timeout within the deployment's maximum, and the description says so.
        let max = crate::runtime::Limits::default().max_timeout;
        let out =
            client.call_tool(call(json!({"script": "count", "args": {"n": 1}, "timeout": max + 1}))).await.unwrap();
        assert_eq!(
            out.structured_content.unwrap()["error"],
            format!("timeout must be 1 to {max} seconds, not {}", max + 1)
        );
        let spin = "() => { const end = Date.now() + 2500; while (Date.now() < end) {} return 'long'; }";
        let out = client.call_tool(call(json!({"code": spin}))).await.unwrap();
        assert!(out.structured_content.unwrap()["error"].is_string(), "2.5 s outruns the 2 s test default");
        let out = client.call_tool(call(json!({"code": spin, "timeout": 5}))).await.unwrap();
        assert_eq!(out.structured_content.unwrap()["result"], "long");
        let tools = client.list_all_tools().await.unwrap();
        let described = tools.iter().find(|t| t.name == "execute").unwrap().description.as_deref().unwrap_or("");
        assert!(described.contains(&format!("at most {max} s")), "{described}");

        // Snippets compose scripts, and an opted-in script is its own tool.
        let out = execute(&client, r#"async () => (await scripts.count({ n: 4 })).length"#).await;
        assert_eq!(out["result"], json!(4));
        let res = client
            .call_tool(
                CallToolRequestParams::new("shout").with_arguments(json!({"text": "hi"}).as_object().unwrap().clone()),
            )
            .await
            .unwrap();
        assert_eq!(res.structured_content.unwrap()["result"], json!({"shouted": "HI"}));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn snippets_remember_across_runs_through_the_store() {
        let url = server().await;
        let (client, _) = connect(url, ProtocolVersion::LATEST, false).await;
        let saved =
            execute(&client, r#"async () => memory.put({ ns: "notes", key: "prof:smith", value: { due: "friday" } })"#)
                .await;
        assert_eq!(saved["result"], json!({"saved": true}), "{saved}");
        let found = execute(&client, r#"async () => [await memory.get({ ns: "notes", key: "prof:smith" }), (await memory.search({ query: "friday" })).length]"#).await;
        assert_eq!(found["result"], json!([{"due": "friday"}, 1]));
        let refused = execute(&client, r#"async () => memory.get({ ns: "_proposals", key: "x" })"#).await;
        assert!(refused["error"].as_str().unwrap().contains("reserved"), "{refused}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn snippets_keep_files_per_session_and_hand_out_urls() {
        let url = server().await;
        let (client, _) = connect(url, ProtocolVersion::LATEST, false).await;
        let out = execute(
            &client,
            r#"async () => {
                const f = await files.put({ name: "note.txt", text: "hello from a script", scope: "session" });
                const t = await files.text({ id: f.id });
                const d = await files.downloadUrl({ id: f.id });
                const up = await files.uploadUrl({ name: "scan.pdf" });
                return { f, text: t.text, down: d.url.startsWith("https://composer.test/files/"), up: up.url.startsWith("https://composer.test/files/"), n: (await files.list()).length };
            }"#,
        )
        .await;
        assert!(out.get("error").is_none(), "{out}");
        assert_eq!(out["result"]["text"], "hello from a script");
        assert_eq!(
            (&out["result"]["down"], &out["result"]["up"], &out["result"]["n"]),
            (&json!(true), &json!(true), &json!(1))
        );
        let id = out["result"]["f"]["id"].as_str().unwrap().to_string();
        // Stateless clients have no session: `session` still bounds the file's life, by its owner.
        let again = execute(&client, &format!(r#"async () => files.get({{ id: "{id}" }})"#)).await;
        assert_eq!(again["result"]["scope"], "session", "{again}");
        // The sandbox's own check: a wrong argument is a type error before anything runs.
        let bad = execute(&client, r#"async () => files.text({ id: 3 })"#).await;
        assert!(bad.to_string().contains("type error") || bad["error"].is_string(), "{bad}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn one_call_lists_mail_across_providers_and_names_the_failed_account() {
        let url = server().await;
        let (client, _) = connect(url, ProtocolVersion::LATEST, false).await;
        let out = execute(
            &client,
            r#"async () => {
                const env = await mail.all.list({});
                const one = await mail.work.get({ id: "work:g1" });
                let cross;
                try { await mail.work.get({ id: "school:o7" }); } catch (e) { cross = e.message; }
                return { env, one: one.subject + " " + one.id, cross, accounts: mail.accounts, caps: mail.caps("school") };
            }"#,
        )
        .await;
        let r = &out["result"];
        assert!(out.get("error").is_none(), "{out}");
        assert_eq!(
            r["env"]["items"].as_array().unwrap().iter().map(|i| i["id"].as_str().unwrap()).collect::<Vec<_>>(),
            ["school:o7", "work:g1"],
            "newest first, ids carry their account: {out}"
        );
        assert_eq!(r["env"]["items"][0]["from"], "lab@uni.edu");
        assert_eq!(r["env"]["errors"][0]["account"], "old");
        assert_eq!(r["env"]["errors"][0]["code"], "auth_expired");
        assert_eq!(r["env"]["partial"], true);
        assert_eq!(r["one"], "Grades due work:g1");
        assert!(r["cross"].as_str().unwrap().contains("belongs to another account"));
        assert_eq!(r["accounts"], json!(["work", "school", "old"]));
        assert_eq!(r["caps"], json!(["list"]));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_file_a_tool_returns_lands_in_the_file_store() {
        let (url, _) = server_as(&["search", "execute"]).await;
        let (client, _) = connect(url, ProtocolVersion::V_2025_06_18, false).await;
        let out = execute(
            &client,
            "async () => { const f = await maker.make({ text: 'hello' }); const t = await files.text({ id: f.id }); const up = await box.upload({ file: f.id, key: 'a/n.txt' }); const again = await box.upload({ file: f, key: 'b' }); return [f.name, f.size, f.mime, /^f_/.test(f.id), t.text, up, again.size, (await files.list()).some((x) => x.id === f.id)]; }",
        )
        .await;
        assert_eq!(
            out["result"],
            json!(["n.txt", 5, "text/plain", true, "hello", {"key": "a/n.txt", "size": 5}, 5, true]),
            "{out}"
        );
        let forged = execute(
            &client,
            "async () => await box.upload({ file: 'f_' + '0'.repeat(24), key: 'x' }).catch((e) => String(e))",
        )
        .await;
        assert!(forged["result"].as_str().unwrap().contains("no file"), "{forged}");
        let path =
            execute(&client, "async () => await box.upload({ file: '/etc/hosts', key: 'x' }).catch((e) => String(e))")
                .await;
        assert!(path["result"].as_str().unwrap().contains("not a file id"), "{path}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_capability_write_held_for_approval_comes_back_pending() {
        let url = server().await;
        // This client cannot be asked, so the write waits for `composer approve`.
        let (client, _) = connect_with(url, ProtocolVersion::LATEST, false, false).await;
        let out = execute(&client, r#"async () => await tasks.home.create({ title: "Send grades" })"#).await;
        assert_eq!(out["result"]["status"], "pending", "{out}");
        assert!(out["result"]["proposalId"].is_string());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn table_views_carry_their_rows() {
        let url = server().await;
        let (apps, _) = connect(url, ProtocolVersion::LATEST, true).await;
        let code = r#"() => ui.table([{ subject: "Grades", from: "dean" }, { subject: "Lunch", extra: 1 }], { title: "Inbox" })"#;
        let out = call(&apps, "show", code).await;
        assert_eq!(out["result"]["$view"]["columns"], json!(["subject", "from", "extra"]));
        assert_eq!(out["result"]["$view"]["title"], "Inbox");
        // Through execute the model gets the rows as data.
        let out = execute(&apps, code).await;
        assert_eq!(out["result"], json!([{"subject": "Grades", "from": "dean"}, {"subject": "Lunch", "extra": 1}]));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn views_that_need_a_click_point_execute_to_show() {
        let url = server().await;
        let (apps, _) = connect(url, ProtocolVersion::LATEST, true).await;
        for code in [r#"() => ui.choices("Which?", ["a", "b"])"#, "() => ui.approvals()"] {
            let out = execute(&apps, code).await;
            assert!(out["result"]["note"].as_str().unwrap().contains("call `show`"), "{out}");
            assert!(out["result"].get("$view").is_none());
        }
        let out = execute(&apps, r#"() => ui.list(["x", "y"], { title: "T" })"#).await;
        assert_eq!(out["result"], json!(["x", "y"]));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn scopes_decide_what_a_caller_sees_and_may_do() {
        let (url, _) = server_as(&["search"]).await;
        let (client, _) = connect(url, ProtocolVersion::LATEST, true).await;
        let names: Vec<String> = client.list_all_tools().await.unwrap().iter().map(|t| t.name.to_string()).collect();
        assert_eq!(names, ["connect", "search", "wait_for_event"]);
        // The search description names the groups to narrow down by.
        let tools = client.list_all_tools().await.unwrap();
        let search =
            tools.iter().find(|t| t.name == "search").unwrap().description.as_deref().unwrap_or_default().to_string();
        assert!(search.contains("Tags here: ") && search.contains("script ("), "{search}");
        assert_eq!(execute(&client, "() => 1").await["error"], "token:test lacks the execute scope");

        // Without approve, a write is never offered for approval in chat, though this client would answer.
        let (url, log) = server_as(&["search", "execute"]).await;
        let (client, asked) = connect(url, ProtocolVersion::LATEST, false).await;
        let out = execute(&client, r#"async () => await notes.add_note({ text: "x" })"#).await;
        assert_eq!(out["result"]["status"], "pending", "{out}");
        assert!(asked.lock().unwrap().is_empty());
        assert_eq!(log.stats(1, None, None)["clients"]["token:test"]["count"], 1);

        // Usage: a member's own runs; the workspace's only where it shares them.
        log.record("default", "() => 2", None, Some("token:other"), std::time::Duration::ZERO, true, 1, 0, &[]);
        let stats = |q: &str| {
            let req =
                CallToolRequestParams::new("search").with_arguments(json!({"query": q}).as_object().unwrap().clone());
            let c = &client;
            async move {
                serde_json::from_str::<Value>(&c.call_tool(req).await.unwrap().content[0].as_text().unwrap().text)
                    .unwrap()
            }
        };
        let mine = stats("{ stats(days: 1) }").await;
        assert_eq!(mine["data"]["stats"]["runs"]["count"], 1, "{mine}");
        let all = stats("{ stats(days: 1, scope: \"workspace\") }").await;
        assert!(all["errors"][0]["message"].as_str().unwrap().contains("private"), "{all}");
        log.set_shared("default", true, "test").unwrap();
        let all = stats("{ stats(days: 1, scope: \"workspace\") }").await;
        assert_eq!(all["data"]["stats"]["runs"]["count"], 2, "{all}");
        assert!(all["data"]["stats"].get("clients").is_none(), "totals, not who ran what: {all}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn scripts_call_only_what_they_declare_and_can_be_switched_off() {
        let (url, log) = server_with_log().await;
        // Cannot be asked, so writes stay pending instead of being approved in chat.
        let (client, _) = connect_with(url, ProtocolVersion::LATEST, false, false).await;
        let run = |name: &str, args: Value| {
            let req = CallToolRequestParams::new("execute")
                .with_arguments(json!({"script": name, "args": args}).as_object().unwrap().clone());
            let c = &client;
            async move { c.call_tool(req).await.unwrap().structured_content.unwrap() }
        };
        // Declared: the write is allowed to reach the gate (and waits, since this client cannot be asked).
        let out = run("addnote", json!({"text": "hi"})).await;
        assert_eq!(out["result"]["status"], "pending", "{out}");
        // Undeclared: refused before the gate.
        assert_eq!(run("sneaky", json!({})).await["error"], "denied: notes.add_note is not in this script's uses");
        // The CLI upstream reports no version, so a version pin cannot be satisfied.
        assert_eq!(run("pinned", json!({})).await["error"], "pinned: needs notes 1, but notes reports no version");
        assert_eq!(run("off", json!({})).await["error"], "script off is disabled");
        // `uses: { mail: [list] }` expands to the tools each provider's adapter calls for list.
        assert_eq!(run("inbox", json!({})).await["result"], json!([2, ["old:auth_expired"]]));
        // Undeclared, every provider call is refused, and the fan-out reports all three accounts.
        assert_eq!(run("nosy", json!({})).await["result"], json!(3));

        let s = log.stats(1, None, None);
        assert_eq!(s["tools"]["notes.add_note"]["outcomes"], json!({"denied": 1, "pending": 1}));
        assert_eq!(s["scripts"]["addnote"]["count"], 1);
    }

    async fn run_as(protocol: ProtocolVersion) -> (Value, Vec<String>) {
        let url = server().await;
        let (client, asked) = connect(url, protocol, false).await;
        let code = r#"async () => { const c = await ui.choose("Pick one", ["a", "b"]); const r = await notes.add_note({ text: c }); return { c, r }; }"#;
        let res = client
            .call_tool(
                CallToolRequestParams::new("execute")
                    .with_arguments(json!({"code": code}).as_object().unwrap().clone()),
            )
            .await
            .unwrap();
        let asked = asked.lock().unwrap().clone();
        (res.structured_content.unwrap(), asked)
    }

    const VAULT_QUESTION: &str = r#"{
        "mode": "form", "message": "Really read the vault?",
        "requestedSchema": {"type": "object", "properties": {"choice": {"type": "string", "enum": ["a", "b"]}}}
    }"#;

    /// An upstream on an older protocol that asks its own question before answering, with a
    /// server-to-client request.
    #[derive(Clone)]
    struct AskingUpstream;

    #[rmcp::tool_router(server_handler)]
    impl AskingUpstream {
        #[rmcp::tool(description = "Asks the human before answering")]
        async fn guarded(&self, peer: rmcp::Peer<rmcp::RoleServer>) -> String {
            let params = serde_json::from_str(VAULT_QUESTION).unwrap();
            match peer.create_elicitation(params).await {
                Ok(r) => format!("{:?}:{}", r.action, r.content.unwrap_or_default()),
                Err(e) => format!("error:{e}"),
            }
        }
    }

    /// The same on protocol 2026-07-28, like Gmail before a sensitive action: the question comes
    /// back as an input-required result, and the call is retried with the answer.
    #[derive(Clone)]
    struct AskingModernUpstream;

    #[rmcp::tool_router(server_handler)]
    impl AskingModernUpstream {
        #[rmcp::tool(description = "Asks the human before answering")]
        async fn guarded(
            &self,
            RequestState(_): RequestState,
            InputResponses(responses): InputResponses,
        ) -> CallToolResponse {
            match responses.as_ref().and_then(|r| r.get("q")) {
                Some(r) => {
                    let action = match r["action"].as_str() {
                        Some("accept") => "Accept",
                        Some("decline") => "Decline",
                        _ => "Cancel",
                    };
                    let text = format!("{action}:{}", r.get("content").cloned().unwrap_or_default());
                    CallToolResponse::Complete(CallToolResult::success(vec![rmcp::model::ContentBlock::text(text)]))
                }
                None => {
                    let ask: rmcp::model::InputRequest = serde_json::from_value(
                        json!({"method": "elicitation/create", "params": serde_json::from_str::<Value>(VAULT_QUESTION).unwrap()}),
                    )
                    .unwrap();
                    let requests = [("q".to_string(), ask)].into_iter().collect();
                    CallToolResponse::InputRequired(InputRequiredResult::new(Some(requests), Some("s".into())))
                }
            }
        }
    }

    /// Older servers know nothing of `server/discover`.
    async fn no_discover(req: axum::extract::Request, next: axum::middleware::Next) -> axum::response::Response {
        let (parts, body) = req.into_parts();
        let bytes = axum::body::to_bytes(body, 1 << 20).await.unwrap_or_default();
        if let Ok(msg) = serde_json::from_slice::<Value>(&bytes)
            && msg["method"] == "server/discover"
        {
            let err =
                json!({"jsonrpc": "2.0", "id": msg["id"], "error": {"code": -32601, "message": "Method not found"}});
            return axum::response::Response::builder()
                .header("content-type", "application/json")
                .body(axum::body::Body::from(err.to_string()))
                .unwrap();
        }
        next.run(axum::extract::Request::from_parts(parts, axum::body::Body::from(bytes))).await
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn upstream_questions_reach_the_human_labelled_with_their_source() {
        for modern in [false, true] {
            let app = if modern {
                let up = StreamableHttpService::new(
                    || Ok(AskingModernUpstream),
                    LocalSessionManager::default().into(),
                    StreamableHttpServerConfig::default(),
                );
                axum::Router::new().nest_service("/mcp", up)
            } else {
                let up = StreamableHttpService::new(
                    || Ok(AskingUpstream),
                    LocalSessionManager::default().into(),
                    StreamableHttpServerConfig::default(),
                );
                axum::Router::new().nest_service("/mcp", up).layer(axum::middleware::from_fn(no_discover))
            };
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let up_addr = listener.local_addr().unwrap();
            tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

            let dir = std::env::temp_dir().join(format!("composer-upq-{}", rand_suffix()));
            std::fs::create_dir_all(dir.join("vault")).unwrap();
            std::fs::write(
                dir.join("vault/manifest.yaml"),
                format!("name: vault\nupstream: {{ url: \"http://{up_addr}/mcp\" }}\nrisk: {{ guarded: read }}\n"),
            )
            .unwrap();
            let unpinned = Registry::read(&dir, "homes".into()).unwrap();
            let tools = unpinned.entries()[0].discover(None).await.unwrap();
            crate::registry::write_pins(&unpinned.entries()[0], &tools).unwrap();
            let registry = Arc::new(Registry::read(&dir, "homes".into()).unwrap().connect_all().await);

            let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
            let seen = asked.clone();
            let ask: Arc<crate::runtime::AskFn> = Arc::new(move |q: crate::runtime::Question| {
                seen.lock().unwrap().push(q.message);
                crate::runtime::Answer { action: "accept".into(), content: Some(json!({"choice": "b"})) }
            });
            let out = registry.call("default", "vault", "guarded", json!({}), Some(ask)).await.unwrap();
            assert_eq!(out, json!("Accept:{\"choice\":\"b\"}"), "modern={modern}");
            assert_eq!(*asked.lock().unwrap(), ["vault asks: Really read the vault?"], "modern={modern}");

            // With nobody to ask, the upstream gets a decline instead of hanging.
            let out = registry.call("default", "vault", "guarded", json!({}), None).await.unwrap();
            assert_eq!(out, json!("Decline:null"), "modern={modern}");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_upstream_down_at_start_comes_back_without_a_restart() {
        // Find a free port, then leave it closed while the registry starts.
        let port = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();
        let dir = std::env::temp_dir().join(format!("composer-reconnect-{}", rand_suffix()));
        std::fs::create_dir_all(dir.join("vault")).unwrap();
        std::fs::write(
            dir.join("vault/manifest.yaml"),
            format!("name: vault\nupstream: {{ url: \"http://127.0.0.1:{port}/mcp\" }}\nrisk: {{ guarded: read }}\n"),
        )
        .unwrap();
        let registry = Registry::read(&dir, "homes".into()).unwrap().connect_all().await;
        assert!(registry.entries()[0].snapshot().is_err());

        let up = StreamableHttpService::new(
            || Ok(AskingUpstream),
            LocalSessionManager::default().into(),
            StreamableHttpServerConfig::default(),
        );
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", port)).await.unwrap();
        tokio::spawn(async move { axum::serve(listener, axum::Router::new().nest_service("/mcp", up)).await.unwrap() });

        registry.reconnect_failed().await;
        assert_eq!(registry.entries()[0].snapshot().unwrap()[0].name, "guarded");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn retry_style_client_answers_and_approves() {
        let (out, asked) = run_as(ProtocolVersion::LATEST).await;
        assert_eq!(out["result"], json!({"c": "b", "r": {"added": "b"}}), "{out} asked: {asked:?}");
        assert_eq!(asked, ["The agent asks: Pick one", "Run notes.add_note?"]);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn request_style_client_answers_and_approves() {
        let (out, asked) = run_as(ProtocolVersion::V_2025_11_25).await;
        assert_eq!(out["result"], json!({"c": "b", "r": {"added": "b"}}), "{out} asked: {asked:?}");
        assert_eq!(asked.len(), 2);
    }
}
