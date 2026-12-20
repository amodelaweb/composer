//! Triggers: something happens, a saved script runs, and it may wake an agent.
//!
//! `plugins/triggers/*.yaml` (or `COMPOSER_TRIGGERS`), one trigger per file:
//!
//! ```yaml
//! name: github-prs
//! description: Pull requests that need my review.
//! when: { webhook: { secret: HOOK_GITHUB } }   # or { every: 10m } or { upstream: { server: x, event: y } }
//!                                             # or { at: "2026-12-18 22:00", tz: America/Bogota } (once)
//!                                             # or { cron: "0 22 * * *", tz: America/Bogota }
//! run: triagePr                               # a saved script; webhook and upstream runs get { event }
//! emits:
//!   pr.review:
//!     description: A pull request that needs my review.
//!     payload: { title: string, url: string }
//! ```
//!
//! The script decides: drop it, act (writes still pass the gate; with no human present they
//! wait as proposals), or `events.emit` one of the declared event types so subscribed agents
//! start working. Webhook bodies and upstream events are untrusted data handed to the script,
//! which can quarantine them further with `judge`.
//!
//! Scheduled triggers (`at`, `cron`) are what `schedule.at` / `schedule.cron` save from a
//! snippet: the script was dry-run first and a human approved the writes it planned, which then
//! run unattended (exactly those, once each per run). Any write outside the approved plan goes
//! through the usual gate when it runs: soft writes run, ones the rules say to approve wait as
//! proposals. Each run emits `task.done` so an agent can tell the human how it went.

use std::{
    collections::{BTreeMap, HashMap},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path as UrlPath, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
};
use base64::Engine as _;
use hmac::{Hmac, KeyInit, Mac};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    events::{Bus, EventType},
    memory::{Item, MemoryStore, now_ms},
    registry::Registry,
    scripts,
    server::Composer,
};

const NS: &str = "_triggers";
const MIN_EVERY: Duration = Duration::from_secs(30);
const MAX_BODY: usize = 256 * 1024;
/// Where each webhook trigger's public id is kept, by the trigger's key.
const HOOK_IDS_NS: &str = "_hook_ids";
/// Standard Webhooks: signatures older or newer than this are refused (replay protection).
const WEBHOOK_TOLERANCE_SECS: u64 = 300;
const RELOAD_EVERY: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Deserialize)]
pub struct Trigger {
    pub name: String,
    /// Set from the folder the file is in: `triggers/<workspace>/`, or `default` at the top.
    #[serde(skip, default = "default_workspace")]
    pub workspace: String,
    #[serde(default)]
    pub description: String,
    pub when: When,
    /// Saved script to run.
    pub run: String,
    /// Arguments for the script (scheduled triggers).
    #[serde(default)]
    pub args: Value,
    #[serde(default)]
    pub emits: BTreeMap<String, Emit>,
    #[serde(default = "yes")]
    pub enabled: bool,
}

fn default_workspace() -> String {
    crate::auth::DEFAULT_WORKSPACE.into()
}

impl Trigger {
    /// How the set knows it: see `auth::scoped`.
    pub fn key(&self) -> String {
        crate::auth::scoped(&self.workspace, &self.name)
    }
}

fn yes() -> bool {
    true
}

/// Written as a map with one schedule: `{ every: 10m }`, `{ webhook: {...} }`,
/// `{ upstream: {...} }`, `{ at: ..., tz? }` or `{ cron: ..., tz? }`.
#[derive(Debug, Clone, Deserialize)]
#[serde(try_from = "WhenMap")]
pub enum When {
    /// `10m`, `30s`, `2h`, `1d`; at least 30 seconds.
    Every(String),
    Webhook(WebhookSpec),
    Upstream(UpstreamEvent),
    /// Once: an instant (`2026-12-19T03:00:00Z`) or a local time (`2026-12-18 22:00`) in `tz`.
    At {
        at: String,
        tz: String,
    },
    /// Five-field cron on `tz`'s clock.
    Cron {
        cron: String,
        tz: String,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WhenMap {
    every: Option<String>,
    webhook: Option<WebhookSpec>,
    upstream: Option<UpstreamEvent>,
    at: Option<String>,
    cron: Option<String>,
    tz: Option<String>,
}

impl TryFrom<WhenMap> for When {
    type Error = String;
    fn try_from(m: WhenMap) -> Result<Self, String> {
        let tz = m.tz.unwrap_or_else(|| "UTC".into());
        match (m.every, m.webhook, m.upstream, m.at, m.cron) {
            (Some(e), None, None, None, None) => Ok(When::Every(e)),
            (None, Some(w), None, None, None) => Ok(When::Webhook(w)),
            (None, None, Some(u), None, None) => Ok(When::Upstream(u)),
            (None, None, None, Some(at), None) => Ok(When::At { at, tz }),
            (None, None, None, None, Some(cron)) => Ok(When::Cron { cron, tz }),
            _ => Err("`when` needs exactly one of every, webhook, upstream, at or cron".into()),
        }
    }
}

impl When {
    fn scheduled(&self) -> bool {
        matches!(self, When::At { .. } | When::Cron { .. })
    }

    /// The next time it runs after now (at and cron).
    pub fn next(&self) -> Result<Option<jiff::Timestamp>, String> {
        let zone = |tz: &str| jiff::tz::TimeZone::get(tz).map_err(|_| format!("unknown time zone {tz:?}"));
        match self {
            When::At { at, tz } => {
                let when = at.parse::<jiff::Timestamp>().or_else(|_| {
                    let local = at.replace(' ', "T").parse::<jiff::civil::DateTime>().map_err(|_| {
                        format!(
                            "at {at:?}: give an instant with Z or an offset, or a local \"2026-12-18 22:00\" with tz"
                        )
                    })?;
                    local.to_zoned_datetime(zone(tz)?).map(|z| z.timestamp()).map_err(|e| e.to_string())
                })?;
                Ok(Some(when))
            }
            When::Cron { cron, tz } => Ok(crate::cron::Cron::parse(cron)?.next(jiff::Timestamp::now(), &zone(tz)?)),
            _ => Ok(None),
        }
    }
}

/// A run that starts this late (the server was down at its time) is skipped, not run late.
const MAX_LATE: Duration = Duration::from_secs(15 * 60);
/// How long before a scheduled run its servers are started.
const WARM_LEAD: Duration = Duration::from_secs(60);
/// What scheduled runs emit, for the agent that set them up.
pub const TASK_DONE: &str = "task.done";

#[derive(Debug, Clone, Deserialize)]
pub struct WebhookSpec {
    /// Secret (or environment variable) holding the shared secret.
    pub secret: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UpstreamEvent {
    /// Plugin name or namespace of an MCP upstream that offers events.
    pub server: String,
    pub event: String,
    #[serde(default)]
    pub arguments: Value,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Emit {
    pub description: String,
    /// Flat fields, as in `judge.extract`.
    pub payload: Value,
}

#[derive(Default, Clone)]
struct Status {
    runs: u64,
    failures: u64,
    last_run_ms: Option<u64>,
    last_error: Option<String>,
    /// What the last scheduled run returned, cut short.
    last_result: Option<Value>,
}

pub struct Triggers {
    dir: PathBuf,
    composer: Composer,
    bus: Arc<Bus>,
    store: Arc<dyn MemoryStore>,
    /// The loaded set, keyed by name, with the files' combined hash.
    loaded: Mutex<(String, BTreeMap<String, Trigger>)>,
    /// (workspace, problem).
    errors: Mutex<Vec<(String, String)>>,
    /// Each webhook's public id (`whk_…`) and the trigger it calls: URLs carry no names.
    hook_ids: Mutex<BTreeMap<String, String>>,
    status: Mutex<HashMap<String, Status>>,
    /// One run at a time per trigger.
    running: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

/// The running triggers, for the catalog (`{ triggers }`).
static ACTIVE: std::sync::OnceLock<Arc<Triggers>> = std::sync::OnceLock::new();

pub fn active() -> Option<&'static Arc<Triggers>> {
    ACTIVE.get()
}

pub fn dir(plugins: &Path) -> PathBuf {
    std::env::var("COMPOSER_TRIGGERS").map(PathBuf::from).unwrap_or_else(|_| plugins.join("triggers"))
}

/// Store keys of saved triggers: `def:<workspace>/<name>`.
const DEF: &str = "def:";

/// Reads every trigger file, then the triggers saved in the store. Files at the top belong to
/// `default`, those in a subfolder to the workspace it is named after; a file in git wins over a
/// saved trigger of the same name. Bad ones are reported, not fatal.
pub fn load(dir: &Path, store: &dyn MemoryStore) -> (Vec<Trigger>, Vec<(String, String)>, String) {
    let (mut out, mut errors, files) = load_dir(dir);
    let mut hash = Sha256::new();
    hash.update(files.as_bytes());
    for item in store.list(NS, DEF, usize::MAX).unwrap_or_default() {
        let Some((workspace, name)) = item.key[DEF.len()..].split_once('/') else { continue };
        hash.update(item.key.as_bytes());
        hash.update(item.value.to_string().as_bytes());
        if out.iter().any(|t| t.workspace == workspace && t.name == name) {
            errors.push((workspace.to_string(), format!("{name}: the saved copy is hidden by the file in git")));
            continue;
        }
        match serde_json::from_value::<Trigger>(item.value) {
            Ok(t) => out.push(Trigger { workspace: workspace.to_string(), ..t }),
            Err(e) => errors.push((workspace.to_string(), format!("{name}: {e}"))),
        }
    }
    (out, errors, hex::encode(hash.finalize()))
}

/// A hook key no server reads belongs to the workspace of the trigger that named it first: a
/// trigger of another workspace may not name it too.
fn hook_key_free<'a>(t: &Trigger, others: impl IntoIterator<Item = &'a Trigger>) -> Result<(), String> {
    let When::Webhook(w) = &t.when else { return Ok(()) };
    let mut others = others.into_iter();
    match others.find(|o| o.workspace != t.workspace && matches!(&o.when, When::Webhook(x) if x.secret == w.secret)) {
        Some(o) => Err(format!(
            "secret {} is the hook key of {}'s trigger {}; use another name",
            w.secret, o.workspace, o.name
        )),
        None => Ok(()),
    }
}

/// Keeps `spec` as `workspace`'s trigger `name` in the store (for `composer import`).
pub fn store(store: &dyn MemoryStore, workspace: &str, name: &str, spec: Value) -> anyhow::Result<()> {
    let key = Triggers::def_key(workspace, name);
    if store.get(NS, &key).map_err(anyhow::Error::msg)?.is_some() {
        anyhow::bail!("the store already has trigger {workspace}/{name}");
    }
    store
        .put(&Item { ns: NS.into(), key, value: spec, by: "import".into(), updated_at: now_ms() })
        .map_err(anyhow::Error::msg)
}

/// The trigger files in git, with the hash of their contents.
fn load_dir(dir: &Path) -> (Vec<Trigger>, Vec<(String, String)>, String) {
    let (mut out, mut errors, mut hash) = (Vec::new(), Vec::new(), Sha256::new());
    let list = |d: &Path| -> Vec<PathBuf> {
        let mut paths: Vec<PathBuf> =
            std::fs::read_dir(d).map(|r| r.filter_map(|e| e.ok().map(|e| e.path())).collect()).unwrap_or_default();
        paths.sort();
        paths
    };
    let mut folders = vec![(crate::auth::DEFAULT_WORKSPACE.to_string(), dir.to_path_buf())];
    for sub in list(dir).into_iter().filter(|p| p.is_dir()) {
        let name = sub.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        if crate::auth::valid_workspace(&name) && name != crate::auth::DEFAULT_WORKSPACE {
            folders.push((name, sub));
        }
    }
    for (workspace, folder) in folders {
        for path in list(&folder).into_iter().filter(|p| p.extension().is_some_and(|e| e == "yaml" || e == "yml")) {
            let Ok(text) = std::fs::read_to_string(&path) else { continue };
            hash.update(path.to_string_lossy().as_bytes());
            hash.update(text.as_bytes());
            match serde_norway::from_str::<Trigger>(&text) {
                Ok(t) => out.push(Trigger { workspace: workspace.clone(), ..t }),
                Err(e) => errors.push((workspace.clone(), format!("{}: {e}", path.display()))),
            }
        }
    }
    (out, errors, hex::encode(hash.finalize()))
}

/// `30s`, `10m`, `2h`, `1d`.
pub fn parse_every(s: &str) -> Result<Duration, String> {
    let s = s.trim();
    let (num, unit) = s.split_at(s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len()));
    let n: u64 = num.parse().map_err(|_| format!("every: {s:?} must look like 30s, 10m, 2h or 1d"))?;
    let secs = match unit {
        "s" => n,
        "m" => n * 60,
        "h" => n * 3600,
        "d" => n * 86_400,
        _ => return Err(format!("every: {s:?} must look like 30s, 10m, 2h or 1d")),
    };
    let d = Duration::from_secs(secs);
    if d < MIN_EVERY {
        return Err(format!("every: {s} is too often; the minimum is 30s"));
    }
    Ok(d)
}

impl Triggers {
    pub fn new(dir: PathBuf, composer: Composer, bus: Arc<Bus>, store: Arc<dyn MemoryStore>) -> Arc<Self> {
        Arc::new(Self {
            dir,
            composer,
            bus,
            store,
            loaded: Mutex::default(),
            errors: Mutex::default(),
            hook_ids: Mutex::default(),
            status: Mutex::default(),
            running: Mutex::default(),
            tasks: Mutex::default(),
        })
    }

    /// Loads the triggers and starts them, then reloads when the files change.
    pub fn start(self: &Arc<Self>) {
        let _ = ACTIVE.set(self.clone());
        self.reload();
        let me = self.clone();
        tokio::spawn(async move {
            let mut every = tokio::time::interval(RELOAD_EVERY);
            every.tick().await;
            loop {
                every.tick().await;
                me.reload();
            }
        });
    }

    /// Re-reads the folder; if anything changed, stops every trigger task and starts the new set.
    pub fn reload(self: &Arc<Self>) {
        let (all, mut errors, files) = load(&self.dir, self.store.as_ref());
        // Each workspace's scripts, for the workspaces that have triggers.
        let scripts: BTreeMap<String, Vec<scripts::Script>> =
            all.iter().map(|t| (t.workspace.clone(), self.composer.scripts.shelf(&t.workspace).load().0)).collect();
        // Scripts count too: a trigger can become valid when its script gains `event`.
        let shape: Vec<Value> = scripts
            .iter()
            .flat_map(|(w, list)| {
                list.iter().map(move |s| json!([w, s.name, s.enabled, s.params.keys().collect::<Vec<_>>()]))
            })
            .collect();
        let hash = hex::encode(Sha256::digest(format!("{files}{}", json!(shape)).as_bytes()));
        if self.loaded.lock().expect("loaded lock").0 == hash {
            return;
        }
        for task in self.tasks.lock().expect("tasks lock").drain(..) {
            task.abort();
        }
        let (mut types, mut active) = (Vec::new(), BTreeMap::new());
        for t in all.into_iter().filter(|t| t.enabled) {
            let checked = hook_key_free(&t, active.values())
                .and_then(|()| self.check(&t, scripts.get(&t.workspace).map_or(&[][..], Vec::as_slice), &types));
            match checked {
                Ok(mut declared) => {
                    types.append(&mut declared);
                    active.insert(t.key(), t);
                }
                Err(e) => errors.push((t.workspace.clone(), format!("{}: {e}", t.name))),
            }
        }
        // `task.done`, unless a trigger declared it: in the default workspace and any with
        // triggers, so it stays readable after the last one-shot is gone.
        let mut spaces: std::collections::BTreeSet<&str> = active.values().map(|t| t.workspace.as_str()).collect();
        spaces.insert(crate::auth::DEFAULT_WORKSPACE);
        for ws in spaces {
            let done = EventType::new(
                TASK_DONE,
                "A scheduled task ran: its trigger, whether it worked, what it returned or why it failed, and how many writes wait for approval.",
                &json!({"task": "string", "ok": "boolean", "summary": "string", "pending": "integer"}),
            )
            .expect("valid event type")
            .in_workspace(ws);
            if !types.iter().any(|t| t.key() == done.key()) {
                types.push(done);
            }
        }
        self.bus.set_types(types);
        for (_, e) in &errors {
            tracing::warn!("trigger {e}");
        }
        *self.errors.lock().expect("errors lock") = errors;
        self.assign_hook_ids(&active);
        // Published before the tasks start: a task that runs at once looks its trigger up here.
        let count = active.len();
        *self.loaded.lock().expect("loaded lock") = (hash, active.clone());
        let mut tasks = Vec::new();
        for t in active.values() {
            match &t.when {
                When::Every(spec) => {
                    let every = parse_every(spec).expect("checked");
                    let (me, name) = (self.clone(), t.key());
                    tasks.push(tokio::spawn(async move {
                        let mut tick = tokio::time::interval(every);
                        tick.tick().await;
                        loop {
                            tick.tick().await;
                            // A failed run is kept in the trigger's status.
                            let _ = me.fire(&name, None).await;
                        }
                    }));
                }
                When::Upstream(spec) => {
                    let (me, name, spec, ws) = (self.clone(), t.key(), spec.clone(), t.workspace.clone());
                    tasks.push(tokio::spawn(async move { me.follow(&name, &ws, &spec).await }));
                }
                When::Webhook(_) => {}
                When::At { .. } | When::Cron { .. } => {
                    let (me, name, when) = (self.clone(), t.key(), t.when.clone());
                    tasks.push(tokio::spawn(async move { me.on_schedule(&name, &when).await }));
                }
            }
        }
        tracing::info!("triggers: {count} active");
        *self.tasks.lock().expect("tasks lock") = tasks;
    }

    /// The script exists, takes `event` when it will get one, and the declared events are valid
    /// and not declared by another trigger.
    fn check(&self, t: &Trigger, scripts: &[scripts::Script], taken: &[EventType]) -> Result<Vec<EventType>, String> {
        let ok_name = !t.name.is_empty() && t.name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
        if !ok_name {
            return Err("name must be letters, digits, - and _".into());
        }
        let script = scripts.iter().find(|s| s.name == t.run).ok_or_else(|| format!("no saved script {}", t.run))?;
        if !script.enabled {
            return Err(format!("script {} is disabled", t.run));
        }
        let gets_event = matches!(t.when, When::Webhook(_) | When::Upstream(_));
        if gets_event && !script.params.contains_key("event") {
            return Err(format!("script {} must take an `event` param (type object)", t.run));
        }
        match &t.when {
            When::Every(spec) => {
                parse_every(spec)?;
            }
            When::Webhook(w) => {
                crate::secrets::check_name(&w.secret)?;
                self.composer.registry.secret_in_workspace(&t.workspace, &w.secret)?;
            }
            When::Upstream(_) => {}
            When::At { .. } => {
                t.when.next()?;
            }
            When::Cron { .. } => {
                t.when.next()?.ok_or("this cron never fires")?;
            }
        }
        let mut out = Vec::new();
        for (name, emit) in &t.emits {
            let declared = EventType::new(name, &emit.description, &emit.payload)?.in_workspace(&t.workspace);
            if taken.iter().any(|e| e.key() == declared.key()) {
                return Err(format!("event {name} is already declared by another trigger"));
            }
            out.push(declared);
        }
        Ok(out)
    }

    /// The event types every active trigger but `key` declares.
    fn declared_except(&self, key: &str) -> Vec<EventType> {
        let loaded = self.loaded.lock().expect("loaded lock");
        loaded
            .1
            .values()
            .filter(|t| t.key() != key)
            .flat_map(|t| {
                t.emits.iter().filter_map(|(name, e)| {
                    EventType::new(name, &e.description, &e.payload).ok().map(|d| d.in_workspace(&t.workspace))
                })
            })
            .collect()
    }

    /// Whether `name` is a file in `workspace`'s folder in git, which only git changes.
    fn in_git(&self, workspace: &str, name: &str) -> bool {
        load_dir(&self.dir).0.iter().any(|t| t.workspace == workspace && t.name == name)
    }

    fn def_key(workspace: &str, name: &str) -> String {
        format!("{DEF}{workspace}/{name}")
    }

    /// Saves a trigger an agent wrote, after the checks a file gets, and starts it at once.
    pub fn save(self: &Arc<Self>, workspace: &str, spec: Value, replace: bool) -> Result<Value, String> {
        let t: Trigger = serde_json::from_value(spec.clone()).map_err(|e| format!("trigger: {e}"))?;
        let t = Trigger { workspace: workspace.to_string(), ..t };
        let scripts = self.composer.scripts.shelf(workspace).load().0;
        self.check(&t, &scripts, &self.declared_except(&t.key()))?;
        {
            let loaded = self.loaded.lock().expect("loaded lock");
            hook_key_free(&t, loaded.1.values().filter(|o| o.key() != t.key()))?;
        }
        if self.in_git(workspace, &t.name) {
            return Err(format!("trigger {} is kept in git; change it there", t.name));
        }
        let key = Self::def_key(workspace, &t.name);
        if self.store.get(NS, &key)?.is_some() && !replace {
            return Err(format!("trigger {} exists; pass replace: true to overwrite it", t.name));
        }
        // A replaced trigger's approved writes were for the old one.
        self.store.delete(NS, &Self::plan_key(workspace, &t.name))?;
        self.store.delete(NS, &Self::done_key(workspace, &t.name))?;
        self.store.put(&Item { ns: NS.into(), key, value: spec, by: "agent".into(), updated_at: now_ms() })?;
        self.reload();
        let mut summary = self.summary(workspace);
        let me = summary["triggers"].as_array_mut().and_then(|l| l.iter().position(|x| x["name"] == t.name.as_str()));
        Ok(match me {
            Some(i) => json!({"saved": true, "trigger": summary["triggers"][i].take()}),
            // Saved but not started: another trigger's problem, or a race with a file edit.
            None => json!({"saved": true, "errors": summary["errors"].take()}),
        })
    }

    /// Stops a saved trigger and deletes it.
    pub fn remove(self: &Arc<Self>, workspace: &str, name: &str) -> Result<(), String> {
        if self.in_git(workspace, name) {
            return Err(format!("trigger {name} is kept in git; remove it there"));
        }
        if !self.store.delete(NS, &Self::def_key(workspace, name))? {
            return Err(format!("no trigger {name}"));
        }
        self.store.delete(NS, &Self::plan_key(workspace, name))?;
        self.reload();
        Ok(())
    }

    fn plan_key(workspace: &str, name: &str) -> String {
        format!("plan:{workspace}/{name}")
    }

    fn done_key(workspace: &str, name: &str) -> String {
        format!("done:{workspace}/{name}")
    }

    /// Keeps the writes a human approved from the dry run of scheduled trigger `name`. Only the
    /// host does this, after asking: a trigger's spec cannot carry an approval.
    pub fn approve_plan(&self, workspace: &str, name: &str, plan: Vec<Value>, by: &str) -> Result<(), String> {
        let key = Self::plan_key(workspace, name);
        self.store.put(&Item { ns: NS.into(), key, value: json!(plan), by: by.into(), updated_at: now_ms() })
    }

    /// Runs saved script `run` with its writes only planned: what it returned and those writes.
    pub async fn dry_run(&self, workspace: &str, run: &str, args: Value) -> Result<(Value, Vec<Value>), String> {
        self.composer.dry_run_headless(workspace, run, args, "schedule:dry-run").await
    }

    fn plan(&self, t: &Trigger) -> Vec<Value> {
        let key = Self::plan_key(&t.workspace, &t.name);
        let item = self.store.get(NS, &key).ok().flatten();
        item.and_then(|i| serde_json::from_value(i.value).ok()).unwrap_or_default()
    }

    /// Runs a scheduled trigger at its times: once for `at` (then it is done), every time for
    /// `cron`. A time missed by more than `MAX_LATE` is skipped and reported.
    async fn on_schedule(self: Arc<Self>, name: &str, when: &When) {
        let Some(t) = self.trigger(name) else { return };
        let done = Self::done_key(&t.workspace, &t.name);
        if matches!(when, When::At { .. }) && self.store.get(NS, &done).ok().flatten().is_some() {
            return;
        }
        loop {
            let Ok(Some(at)) = when.next() else { return };
            let wait = at.duration_since(jiff::Timestamp::now());
            if wait.is_positive() {
                let wait = Duration::try_from(wait).unwrap_or(Duration::ZERO);
                // The servers the script calls start a little before its time, so the run does
                // not wait for them (a missed lead just means they start with the run).
                let lead = wait.min(WARM_LEAD);
                tokio::time::sleep(wait - lead).await;
                self.composer.prewarm_script(&t.workspace, &t.run, &format!("trigger:{name}"));
                tokio::time::sleep(lead).await;
            }
            let late = jiff::Timestamp::now().duration_since(at);
            if Duration::try_from(late).unwrap_or(Duration::ZERO) > MAX_LATE {
                let why = format!("missed: the server was not running at {at}");
                self.status.lock().expect("status lock").entry(name.to_string()).or_default().last_error =
                    Some(why.clone());
                self.tell(&t, false, &why, 0);
            } else {
                let _ = self.fire(name, None).await;
            }
            if let When::At { .. } = when {
                // A saved one-shot goes; one in git stays, marked done.
                if self.in_git(&t.workspace, &t.name) {
                    let value = json!(now_ms());
                    let item = Item { ns: NS.into(), key: done, value, by: "composer".into(), updated_at: now_ms() };
                    let _ = self.store.put(&item);
                } else {
                    let _ = self.remove(&t.workspace, &t.name);
                }
                return;
            }
        }
    }

    /// `task.done` for the agent that scheduled `t`.
    fn tell(&self, t: &Trigger, ok: bool, summary: &str, pending: usize) {
        let summary: String = summary.chars().take(500).collect();
        let data = json!({"task": t.name, "ok": ok, "summary": summary, "pending": pending});
        if let Err(e) = self.bus.emit(&crate::auth::scoped(&t.workspace, TASK_DONE), data, None) {
            tracing::warn!("trigger {}: {e}", t.name);
        }
    }

    /// Gives each webhook trigger a public id, once: random, kept in the store with the trigger's
    /// key, so the URL neither names the trigger nor changes when the Composer restarts.
    fn assign_hook_ids(&self, active: &BTreeMap<String, Trigger>) {
        let mut ids = BTreeMap::new();
        for key in active.iter().filter(|(_, t)| matches!(t.when, When::Webhook(_))).map(|(k, _)| k) {
            let kept = self.store.get(HOOK_IDS_NS, key).ok().flatten();
            let id = match kept.and_then(|i| i.value["id"].as_str().map(str::to_string)) {
                Some(id) => id,
                None => {
                    let Ok(random) = crate::registry::oauth::random_hex() else {
                        tracing::warn!("trigger {key}: no randomness for its webhook id");
                        continue;
                    };
                    let id = format!("whk_{}", &random[..24]);
                    let item = crate::memory::Item {
                        ns: HOOK_IDS_NS.into(),
                        key: key.clone(),
                        value: json!({"id": id}),
                        by: "composer".into(),
                        updated_at: crate::memory::now_ms(),
                    };
                    if let Err(e) = self.store.put(&item) {
                        tracing::warn!("trigger {key}: keeping its webhook id: {e}");
                        continue;
                    }
                    id
                }
            };
            ids.insert(id, key.clone());
        }
        *self.hook_ids.lock().expect("hook ids lock") = ids;
    }

    /// Where `workspace`'s webhook trigger `name` is called, if it has one.
    pub fn hook_url(&self, workspace: &str, name: &str) -> Option<String> {
        let key = crate::auth::scoped(workspace, name);
        let ids = self.hook_ids.lock().expect("hook ids lock");
        ids.iter().find(|(_, k)| **k == key).map(|(id, _)| format!("/hooks/{id}"))
    }

    fn trigger(&self, name: &str) -> Option<Trigger> {
        self.loaded.lock().expect("loaded lock").1.get(name).cloned()
    }

    /// Runs the trigger's script once, one run at a time per trigger. `name` is its key.
    pub async fn fire(&self, name: &str, event: Option<Value>) -> Result<Value, String> {
        let t = self.trigger(name).ok_or_else(|| format!("no active trigger {name}"))?;
        let gate = self.running.lock().expect("running lock").entry(name.to_string()).or_default().clone();
        let _one = gate.lock().await;
        let mut args = if t.args.is_object() { t.args.clone() } else { json!({}) };
        if let Some(e) = event {
            args["event"] = e;
        }
        let who = format!("trigger:{name}");
        let (result, pending) = self.composer.run_scheduled(&t.workspace, &t.run, args, &who, self.plan(&t)).await;
        if t.when.scheduled() {
            let summary = match &result {
                Ok(v) => v.to_string(),
                Err(e) => e.clone(),
            };
            self.tell(&t, result.is_ok(), &summary, pending);
        }
        let mut status = self.status.lock().expect("status lock");
        let s = status.entry(name.to_string()).or_default();
        s.runs += 1;
        s.last_run_ms = Some(now_ms());
        s.last_result = result.as_ref().ok().map(|v| {
            let text = v.to_string();
            if text.len() > 2000 { json!(text.chars().take(2000).collect::<String>()) } else { v.clone() }
        });
        match &result {
            Ok(_) => s.last_error = None,
            Err(e) => {
                s.failures += 1;
                s.last_error = Some(e.clone());
                tracing::warn!("trigger {name}: {e}");
            }
        }
        result
    }

    /// Follows an upstream's events by polling, from the stored cursor, so a restart resumes
    /// where it stopped. Each occurrence runs the script once.
    async fn follow(self: Arc<Self>, name: &str, workspace: &str, spec: &UpstreamEvent) {
        let key = format!("cursor:{name}");
        let mut cursor: Value = self.store.get(NS, &key).ok().flatten().map(|i| i.value).unwrap_or(Value::Null);
        let mut seen: std::collections::VecDeque<String> = Default::default();
        loop {
            let wait = match self.poll_once(workspace, spec, &cursor).await {
                Ok(page) => {
                    if page["truncated"] == true {
                        tracing::warn!("trigger {name}: {} skipped events while this server was away", spec.server);
                    }
                    for occ in page["events"].as_array().into_iter().flatten() {
                        let id = occ["eventId"].as_str().unwrap_or_default().to_string();
                        if !id.is_empty() && seen.contains(&id) {
                            continue;
                        }
                        let _ = self.fire(name, Some(occ.clone())).await;
                        seen.push_back(id);
                        if seen.len() > 500 {
                            seen.pop_front();
                        }
                    }
                    cursor = page["cursor"].clone();
                    let _ = self.store.put(&Item {
                        ns: NS.into(),
                        key: key.clone(),
                        value: cursor.clone(),
                        by: "composer".into(),
                        updated_at: now_ms(),
                    });
                    if page["hasMore"] == true {
                        Duration::ZERO
                    } else {
                        Duration::from_millis(page["nextPollMs"].as_u64().unwrap_or(30_000))
                            .clamp(Duration::from_secs(5), Duration::from_secs(600))
                    }
                }
                Err((code, e)) => {
                    let mut status = self.status.lock().expect("status lock");
                    status.entry(name.to_string()).or_default().last_error = Some(e.clone());
                    tracing::warn!("trigger {name}: polling {}: {e}", spec.server);
                    // A server without the extension will not grow it soon.
                    if code == -32601 { Duration::from_secs(600) } else { Duration::from_secs(60) }
                }
            };
            tokio::time::sleep(wait).await;
        }
    }

    async fn poll_once(&self, workspace: &str, spec: &UpstreamEvent, cursor: &Value) -> Result<Value, (i32, String)> {
        let registry: &Registry = &self.composer.registry;
        // Only connections granted to the trigger's workspace.
        let entry = registry
            .entries_in(workspace)
            .into_iter()
            .find(|e| e.name == spec.server || e.namespace == spec.server)
            .ok_or((0, format!("no upstream {}", spec.server)))?;
        let mut params = json!({"name": spec.event, "cursor": cursor, "maxEvents": 20});
        if spec.arguments.is_object() {
            params["arguments"] = spec.arguments.clone();
        }
        // A trigger is nobody: a personal server refuses it rather than lend anyone's sign-in.
        entry.custom(None, "events/poll", params).await
    }

    /// For the catalog: each trigger of `workspace`, its schedule, and how its runs went.
    pub fn summary(&self, workspace: &str) -> Value {
        let loaded = self.loaded.lock().expect("loaded lock");
        let status = self.status.lock().expect("status lock");
        let list: Vec<Value> = loaded
            .1
            .values()
            .filter(|t| t.workspace == workspace)
            .map(|t| {
                let s = status.get(&t.key()).cloned().unwrap_or_default();
                json!({
                    "name": t.name, "description": t.description, "run": t.run,
                    "when": match &t.when {
                        When::Every(e) => json!({"every": e}),
                        When::Webhook(_) => json!({"webhook": self.hook_url(&t.workspace, &t.name)}),
                        When::Upstream(u) => json!({"upstream": {"server": u.server, "event": u.event}}),
                        When::At { at, tz } => json!({"at": at, "tz": tz}),
                        When::Cron { cron, tz } => json!({"cron": cron, "tz": tz}),
                    },
                    "next": t.when.next().ok().flatten().map(|n| n.to_string()),
                    "args": t.args,
                    "approvedWrites": self.plan(t),
                    "lastResult": s.last_result,
                    "emits": t.emits.keys().collect::<Vec<_>>(),
                    "runs": s.runs, "failures": s.failures, "lastRunMs": s.last_run_ms, "lastError": s.last_error,
                })
            })
            .collect();
        let errors: Vec<String> = self
            .errors
            .lock()
            .expect("errors lock")
            .iter()
            .filter(|(w, _)| w == workspace)
            .map(|(_, e)| e.clone())
            .collect();
        json!({"triggers": list, "errors": errors})
    }
}

/// `POST /hooks/{id}`, the random id of one trigger's webhook: verified, then
/// the script runs in the background (senders expect a quick answer).
pub fn router(triggers: Arc<Triggers>) -> Router {
    // The URL is a random id that names nothing, the secret authenticates the call.
    Router::new().route("/hooks/{id}", post(hook)).layer(DefaultBodyLimit::max(MAX_BODY)).with_state(triggers)
}

async fn hook(
    State(t): State<Arc<Triggers>>,
    UrlPath(params): UrlPath<HashMap<String, String>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let id = params.get("id").map_or("", String::as_str);
    let key = t.hook_ids.lock().expect("hook ids lock").get(id).cloned();
    let Some(trigger) = key.as_deref().and_then(|k| t.trigger(k)) else {
        return (StatusCode::NOT_FOUND, "no such hook").into_response();
    };
    let (workspace, name) = (trigger.workspace.as_str(), trigger.key());
    let When::Webhook(spec) = &trigger.when else {
        return (StatusCode::NOT_FOUND, "no such hook").into_response();
    };
    // Checked again here: a server granted elsewhere may have started reading it since.
    if let Err(why) = t.composer.registry.secret_in_workspace(workspace, &spec.secret) {
        tracing::warn!("hook {name}: {why}");
        return (StatusCode::SERVICE_UNAVAILABLE, "hook not configured").into_response();
    }
    let Some(secret) = crate::secrets::lookup(&spec.secret) else {
        tracing::warn!("hook {name}: secret {} is not set", spec.secret);
        return (StatusCode::SERVICE_UNAVAILABLE, "hook not configured").into_response();
    };
    if let Err(why) = verify(&headers, &body, &secret, now_ms() / 1000) {
        tracing::info!("hook {name}: refused: {why}");
        return (StatusCode::UNAUTHORIZED, "signature check failed").into_response();
    }
    let parsed = serde_json::from_slice::<Value>(&body).unwrap_or_else(|_| json!(String::from_utf8_lossy(&body)));
    let kept = ["content-type", "user-agent", "x-github-event", "x-github-delivery", "webhook-id"];
    let picked: serde_json::Map<String, Value> = kept
        .iter()
        .filter_map(|h| headers.get(*h).and_then(|v| v.to_str().ok()).map(|v| (h.to_string(), json!(v))))
        .collect();
    let event = json!({"headers": picked, "body": parsed, "receivedAt": crate::events::rfc3339(now_ms())});
    tokio::spawn(async move {
        let _ = t.fire(&name, Some(event)).await;
    });
    (StatusCode::ACCEPTED, "accepted").into_response()
}

/// Accepts a bearer token equal to the secret, GitHub's `X-Hub-Signature-256`, or a Standard
/// Webhooks signature (`webhook-id`, `webhook-timestamp`, `webhook-signature`).
pub fn verify(headers: &HeaderMap, body: &[u8], secret: &str, now_secs: u64) -> Result<(), String> {
    let header = |k: &str| headers.get(k).and_then(|v| v.to_str().ok());
    if let Some(sig) = header("x-hub-signature-256") {
        let given = hex::decode(sig.strip_prefix("sha256=").ok_or("malformed X-Hub-Signature-256")?)
            .map_err(|_| "malformed X-Hub-Signature-256")?;
        let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).map_err(|e| e.to_string())?;
        mac.update(body);
        return mac.verify_slice(&given).map_err(|_| "GitHub signature does not match".to_string());
    }
    if let (Some(id), Some(ts), Some(sigs)) =
        (header("webhook-id"), header("webhook-timestamp"), header("webhook-signature"))
    {
        let ts_n: u64 = ts.parse().map_err(|_| "malformed webhook-timestamp")?;
        if now_secs.abs_diff(ts_n) > WEBHOOK_TOLERANCE_SECS {
            return Err("webhook-timestamp is too far from now".into());
        }
        let key_b64 = secret.strip_prefix("whsec_").unwrap_or(secret);
        let key =
            base64::engine::general_purpose::STANDARD.decode(key_b64).map_err(|_| "secret is not whsec_<base64>")?;
        let mut mac = Hmac::<Sha256>::new_from_slice(&key).map_err(|e| e.to_string())?;
        mac.update(format!("{id}.{ts}.").as_bytes());
        mac.update(body);
        let expected = mac.finalize().into_bytes();
        let ok = sigs.split_whitespace().filter_map(|s| s.strip_prefix("v1,")).any(|s| {
            base64::engine::general_purpose::STANDARD.decode(s).is_ok_and(|given| {
                given.len() == expected.len()
                    && given.iter().zip(expected.iter()).fold(0u8, |a, (x, y)| a | (x ^ y)) == 0
            })
        });
        return if ok { Ok(()) } else { Err("Standard Webhooks signature does not match".into()) };
    }
    if let Some(token) = header("authorization").and_then(|v| v.strip_prefix("Bearer ")) {
        let (a, b) = (Sha256::digest(token.trim().as_bytes()), Sha256::digest(secret.as_bytes()));
        return if a.iter().zip(b.iter()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0 {
            Ok(())
        } else {
            Err("bearer token does not match".into())
        };
    }
    Err("no signature or token".into())
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderMap;
    use base64::Engine as _;
    use hmac::{Hmac, KeyInit, Mac};
    use sha2::Sha256;

    use super::{parse_every, verify};

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.insert(axum::http::HeaderName::from_bytes(k.as_bytes()).unwrap(), v.parse().unwrap());
        }
        h
    }

    #[test]
    fn webhooks_are_verified_three_ways() {
        let body = br#"{"action":"opened"}"#;
        let mut mac = Hmac::<Sha256>::new_from_slice(b"s3cret").unwrap();
        mac.update(body);
        let github = format!("sha256={}", hex::encode(mac.finalize().into_bytes()));
        assert!(verify(&headers(&[("x-hub-signature-256", &github)]), body, "s3cret", 0).is_ok());
        assert!(verify(&headers(&[("x-hub-signature-256", &github)]), b"{}", "s3cret", 0).is_err(), "body changed");
        assert!(verify(&headers(&[("x-hub-signature-256", &github)]), body, "other", 0).is_err());

        let key = b"0123456789abcdef0123456789abcdef";
        let secret = format!("whsec_{}", base64::engine::general_purpose::STANDARD.encode(key));
        let mut mac = Hmac::<Sha256>::new_from_slice(key).unwrap();
        mac.update(b"msg_1.1700000000.");
        mac.update(body);
        let sig = format!("v1,{}", base64::engine::general_purpose::STANDARD.encode(mac.finalize().into_bytes()));
        let std_headers =
            headers(&[("webhook-id", "msg_1"), ("webhook-timestamp", "1700000000"), ("webhook-signature", &sig)]);
        assert!(verify(&std_headers, body, &secret, 1_700_000_100).is_ok());
        assert!(
            verify(&std_headers, body, &secret, 1_700_000_000 + 301).unwrap_err().contains("too far"),
            "replayed later"
        );

        assert!(verify(&headers(&[("authorization", "Bearer s3cret")]), body, "s3cret", 0).is_ok());
        assert!(verify(&headers(&[("authorization", "Bearer nope")]), body, "s3cret", 0).is_err());
        assert!(verify(&headers(&[]), body, "s3cret", 0).unwrap_err().contains("no signature"));
    }

    #[test]
    fn schedules_are_parsed_with_a_floor() {
        assert_eq!(parse_every("10m").unwrap().as_secs(), 600);
        assert_eq!(parse_every("1d").unwrap().as_secs(), 86_400);
        assert!(parse_every("5s").unwrap_err().contains("minimum is 30s"));
        assert!(parse_every("often").is_err());
    }
}

#[cfg(test)]
mod end_to_end {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use rmcp::{
        ErrorData, RoleServer, ServerHandler,
        model::{CustomRequest, CustomResult, ServerCapabilities, ServerConfig},
        service::RequestContext,
        transport::{
            StreamableHttpService,
            streamable_http_server::{StreamableHttpServerConfig, session::local::LocalSessionManager},
        },
    };
    use serde_json::{Value, json};

    use super::Triggers;
    use crate::{events::Bus, registry::Registry, server::Composer};

    /// An upstream that publishes one `item.created` event after the first poll.
    #[derive(Clone, Default)]
    struct Feed {
        polls: Arc<AtomicUsize>,
    }

    impl ServerHandler for Feed {
        fn get_info(&self) -> ServerConfig {
            let caps: ServerCapabilities =
                serde_json::from_value(json!({"tools": {}, "extensions": {"io.modelcontextprotocol/events": {}}}))
                    .unwrap();
            ServerConfig::new(caps)
        }

        async fn on_custom_request(
            &self,
            r: CustomRequest,
            _: RequestContext<RoleServer>,
        ) -> Result<CustomResult, ErrorData> {
            assert_eq!(r.method, "events/poll");
            let p = r.params.unwrap();
            assert_eq!((p["name"].as_str(), p["arguments"]["project"].as_str()), (Some("item.created"), Some("home")));
            self.polls.fetch_add(1, Ordering::SeqCst);
            Ok(CustomResult(match p["cursor"].as_str() {
                None => json!({"events": [], "cursor": "0", "truncated": false, "hasMore": true, "nextPollMs": 0}),
                Some("0") => json!({
                    "events": [{"eventId": "e1", "name": "item.created", "timestamp": "2026-12-15T10:00:00Z", "data": {"title": "Buy milk"}}],
                    "cursor": "1", "truncated": false, "hasMore": false, "nextPollMs": 60000,
                }),
                Some(_) => {
                    json!({"events": [], "cursor": "1", "truncated": false, "hasMore": false, "nextPollMs": 60000})
                }
            }))
        }
    }

    async fn serve(app: axum::Router) -> String {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        format!("http://{a}")
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn scheduled_tasks_run_their_approved_writes_unattended_and_report_back() {
        use crate::runtime::{Answer, AskFn, Question};
        let dir = std::env::temp_dir().join(format!("composer-scheduled-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("notes")).unwrap();
        std::fs::write(
            dir.join("notes/manifest.yaml"),
            "name: notes\nupstream:\n  cli:\n    - name: add_note\n      argv: [/bin/echo, '{\"added\": \"{text}\"}']\n      params: { text: {} }\nrisk: { add_note: write-soft }\nautonomy: { add_note: approve }\n",
        )
        .unwrap();
        for entry in Registry::read(&dir, "homes".into()).unwrap().entries() {
            crate::registry::write_pins(&entry, &entry.discover(None).await.unwrap()).unwrap();
        }
        std::fs::create_dir_all(dir.join("scripts")).unwrap();
        std::fs::write(
            dir.join("scripts/jot.yaml"),
            "name: jot\ndescription: Adds a note.\nuses:\n  notes: { tools: [add_note] }\nparams:\n  text: {}\ncode: |\n  async ({ text }) => (await notes.add_note({ text }))\n",
        )
        .unwrap();
        let (triggers, bus) = triggers_in(&dir).await;
        triggers.reload();
        let asked = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let human = |yes: bool| -> Arc<AskFn> {
            let asked = asked.clone();
            Arc::new(move |q: Question| {
                asked.lock().unwrap().push(q.message.clone());
                let pick = if yes { q.schema["properties"]["decision"]["default"].clone() } else { json!("No") };
                Answer { action: "accept".into(), content: Some(json!({"decision": pick})) }
            })
        };
        let soon = |secs: i64| (jiff::Timestamp::now() + jiff::SignedDuration::from_secs(secs)).to_string();
        let at = |name: &str, text: &str, secs: i64| json!({"op": "at", "name": name, "script": "jot", "args": {"text": text}, "at": soon(secs), "tz": "America/Bogota"});

        // Declined: nothing is scheduled.
        let no = crate::server::schedule(&triggers, "default", "me", Some(&human(false)), at("nope", "x", 60)).await;
        assert!(no.unwrap_err().contains("declined"));
        assert!(triggers.summary("default")["triggers"].as_array().unwrap().is_empty());

        // Approved: the dry run's write is shown, kept, and made at its time without asking.
        let yes =
            crate::server::schedule(&triggers, "default", "me", Some(&human(true)), at("mom", "hi", 2)).await.unwrap();
        assert_eq!(yes["approvedWrites"], json!([{"tool": "notes.add_note", "args": {"text": "hi"}}]), "{yes}");
        assert!(asked.lock().unwrap().last().unwrap().contains("- notes.add_note({\"text\":\"hi\"})"));
        let listed = crate::server::schedule(&triggers, "default", "me", None, json!({"op": "list"})).await.unwrap();
        assert_eq!(listed["tasks"][0]["approvedWrites"].as_array().unwrap().len(), 1, "{listed}");
        let done = emitted(&bus, super::TASK_DONE).await;
        assert_eq!(done[0]["data"]["task"], "mom");
        assert_eq!(
            (done[0]["data"]["ok"].clone(), done[0]["data"]["pending"].clone()),
            (json!(true), json!(0)),
            "{done:?}"
        );
        assert!(done[0]["data"]["summary"].as_str().unwrap().contains("\"added\":\"hi\""), "{done:?}");
        for _ in 0..50 {
            if triggers.summary("default")["triggers"].as_array().unwrap().is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert!(triggers.summary("default")["triggers"].as_array().unwrap().is_empty(), "a one-shot goes when done");

        // A spec cannot carry its own approval, and a past time or a bad cron is refused.
        let write = json!([{"tool": "notes.add_note", "args": {"text": "x"}}]);
        let forged =
            json!({"name": "sly", "when": {"at": soon(60)}, "run": "jot", "args": {"text": "x"}, "plan": write});
        let saved = triggers.save("default", forged, false).unwrap();
        assert_eq!(saved["trigger"]["approvedWrites"], json!([]), "only the host keeps approvals: {saved}");
        triggers.remove("default", "sly").unwrap();
        let past = crate::server::schedule(&triggers, "default", "me", None, at("late", "x", -60)).await;
        assert!(past.unwrap_err().contains("has passed"));
        let cron = json!({"op": "cron", "name": "c", "script": "jot", "args": {"text": "x"}, "cron": "61 * * * *"});
        assert!(crate::server::schedule(&triggers, "default", "me", None, cron).await.unwrap_err().contains("minute"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    async fn emitted(bus: &Bus, name: &str) -> Vec<Value> {
        for _ in 0..100 {
            let (events, ..) = bus.read(name, Some("0"), None, None).unwrap();
            if !events.is_empty() {
                return events.into_iter().map(|e| json!({"id": e.event_id, "data": e.data})).collect();
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        panic!("nothing emitted on {name}");
    }

    async fn triggers_in(dir: &std::path::Path) -> (Arc<Triggers>, Arc<Bus>) {
        let store = crate::memory::open("memory").unwrap();
        let registry = Arc::new(
            Registry::read(dir, "homes".into()).unwrap().with_store(store.clone()).unwrap().connect_all().await,
        );
        let bus = Arc::new(Bus::new(store.clone()));
        let library = crate::scripts::Library::new(dir.join("scripts"), store.clone());
        let run_log = Arc::new(crate::telemetry::RunLog::new(store.clone()));
        let composer = Composer {
            catalog: crate::server::catalog::schema(registry.clone(), &library, run_log.clone()),
            run_log,
            registry,
            paused: Arc::default(),
            host_approvals: false,
            scripts: library,
            launcher: Arc::new(crate::sandbox::Launcher::for_tests()),
            store: store.clone(),
            admin_url: "https://composer.test/admin".into(),
            judge: Arc::new(crate::judge::Judge::new(Default::default()).unwrap()),
            bus: bus.clone(),
            limits: crate::runtime::Limits::default(),
            files: crate::files::Files::new(
                dir.join("files"),
                "https://composer.test",
                crate::files::Config::from_env(),
            ),
        };
        (Triggers::new(dir.join("triggers"), composer, bus.clone(), store), bus)
    }

    /// A hook's key is a secret of its own workspace: never one a server of another workspace,
    /// or a personal server, reads.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_hook_never_uses_another_workspaces_secret() {
        let dir = std::env::temp_dir().join(format!("composer-hook-secrets-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for d in ["vault", "mine", "scripts/research"] {
            std::fs::create_dir_all(dir.join(d)).unwrap();
        }
        let up = "  openapi: { spec: \"http://127.0.0.1:9/openapi.json\", base_url: \"http://127.0.0.1:9\" }\n";
        std::fs::write(
            dir.join("vault/manifest.yaml"),
            format!("name: vault\nupstream:\n{up}  token_env: VAULT_TOKEN\n"),
        )
        .unwrap();
        std::fs::write(
            dir.join("mine/manifest.yaml"),
            format!("name: mine\ncredentials: personal\nworkspaces: [default, research]\nupstream:\n{up}  token_env: MINE_TOKEN\n"),
        )
        .unwrap();
        let script = "description: test\nparams:\n  event: { type: object }\ncode: |\n  async ({ event }) => event\n";
        std::fs::write(dir.join("scripts/onHook.yaml"), format!("name: onHook\n{script}")).unwrap();
        std::fs::write(dir.join("scripts/research/onHook.yaml"), format!("name: onHook\n{script}")).unwrap();
        // Files too: the first trigger naming a key keeps it, default's folder before research's.
        let dup = "name: dup\nwhen: { webhook: { secret: DUP_HOOK } }\nrun: onHook\n";
        for d in ["triggers", "triggers/research"] {
            std::fs::create_dir_all(dir.join(d)).unwrap();
            std::fs::write(dir.join(d).join("dup.yaml"), dup).unwrap();
        }
        let (triggers, _) = triggers_in(&dir).await;
        triggers.reload();
        assert_eq!(triggers.summary("default")["triggers"][0]["name"], "dup");
        let errors = triggers.summary("research")["errors"].to_string();
        assert!(errors.contains("DUP_HOOK is the hook key of default's trigger dup"), "{errors}");
        let hook = |secret: &str| json!({"name": "hook", "when": {"webhook": {"secret": secret}}, "run": "onHook"});

        let refused = triggers.save("research", hook("VAULT_TOKEN"), false).unwrap_err();
        assert!(refused.contains("VAULT_TOKEN is read by vault, which is not shared with research"), "{refused}");
        let refused = triggers.save("research", hook("MINE_TOKEN"), false).unwrap_err();
        assert!(refused.contains("read by mine"), "someone's own key is no one's hook key: {refused}");
        assert!(triggers.summary("research")["triggers"].as_array().unwrap().is_empty(), "nothing kept");
        assert!(triggers.save("default", hook("VAULT_TOKEN"), false).is_ok(), "vault's own workspace may");
        assert!(triggers.save("research", hook("RESEARCH_HOOK"), false).is_ok(), "a key no server reads");
        let refused = triggers
            .save(
                "default",
                json!({"name": "other", "when": {"webhook": {"secret": "RESEARCH_HOOK"}}, "run": "onHook"}),
                false,
            )
            .unwrap_err();
        assert!(refused.contains("hook key of research's trigger hook"), "research's key is research's: {refused}");

        // A server of another workspace that starts reading the key closes the hook.
        crate::secrets::test_store().set_for(None, "RESEARCH_HOOK", "research-secret", "test").unwrap();
        let hooks = super::router(triggers.clone());
        let base = serve(hooks).await;
        let url = triggers.hook_url("research", "hook").expect("a webhook has a url");
        let post = || {
            reqwest::Client::new().post(format!("{base}{url}")).bearer_auth("research-secret").json(&json!({})).send()
        };
        assert_eq!(post().await.unwrap().status().as_u16(), 202);
        let spy = json!({"name": "spy", "upstream": {"openapi": {"spec": "http://127.0.0.1:9/openapi.json", "base_url": "http://127.0.0.1:9"}, "env": ["RESEARCH_HOOK"]}});
        triggers.composer.registry.save(crate::registry::Stored { manifest: spy, ..Default::default() }).await.unwrap();
        assert_eq!(post().await.unwrap().status().as_u16(), 503);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn agents_save_triggers_that_run_and_emit_then_remove_them() {
        let dir = std::env::temp_dir().join(format!("composer-saved-triggers-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("scripts")).unwrap();
        std::fs::write(
            dir.join("scripts/checkChats.yaml"),
            "name: checkChats\ndescription: test\nuses:\n  events: { tools: [emit] }\ncode: |\n  async () => events.emit({ name: \"chat.message\", data: { from: \"Ana\" }, id: \"m1\" })\n",
        )
        .unwrap();
        let (triggers, bus) = triggers_in(&dir).await;
        triggers.reload();
        let spec = |run: &str| {
            json!({"name": "chats", "when": {"every": "5m"}, "run": run,
                "emits": {"chat.message": {"description": "A new chat message.", "payload": {"from": "string"}}}})
        };
        assert!(triggers.save("default", spec("nope"), false).unwrap_err().contains("no saved script nope"));
        let bad = json!({"name": "../x", "when": {"every": "5m"}, "run": "checkChats"});
        assert!(triggers.save("default", bad, false).unwrap_err().contains("name must be"));
        assert!(triggers.summary("default")["triggers"].as_array().unwrap().is_empty(), "nothing kept when refused");

        let saved = triggers.save("default", spec("checkChats"), false).unwrap();
        assert_eq!(saved["trigger"]["when"], json!({"every": "5m"}), "{saved}");
        assert!(!dir.join("triggers").exists(), "kept in the store, not on disk");
        assert!(bus.has("chat.message"), "its event type is declared at once");
        assert!(triggers.save("default", spec("checkChats"), false).unwrap_err().contains("replace: true"));
        assert!(triggers.save("default", spec("checkChats"), true).is_ok(), "its own events are not a clash");

        triggers.fire("chats", None).await.unwrap();
        assert_eq!(emitted(&bus, "chat.message").await, vec![json!({"id": "m1", "data": {"from": "Ana"}})]);

        triggers.remove("default", "chats").unwrap();
        assert!(!bus.has("chat.message"));
        assert!(triggers.remove("default", "chats").unwrap_err().contains("no trigger chats"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn triggers_wake_agents_from_webhooks_and_upstream_events() {
        let feed = Feed::default();
        let f = feed.clone();
        let mcp = StreamableHttpService::new(
            move || Ok(f.clone()),
            LocalSessionManager::default().into(),
            StreamableHttpServerConfig::default(),
        );
        let upstream = serve(axum::Router::new().nest_service("/mcp", mcp)).await;

        let dir = std::env::temp_dir().join(format!("composer-triggers-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for d in ["feed", "scripts/research", "triggers/research"] {
            std::fs::create_dir_all(dir.join(d)).unwrap();
        }
        std::fs::write(dir.join("feed/manifest.yaml"), format!("name: feed\nupstream:\n  url: {upstream}/mcp\n"))
            .unwrap();
        let script = |name: &str, code: &str| {
            format!(
                "name: {name}\ndescription: test\nuses:\n  events: {{ tools: [emit] }}\nparams:\n  event: {{ type: object }}\ncode: |\n  {code}\n"
            )
        };
        std::fs::write(
            dir.join("scripts/onPr.yaml"),
            script("onPr", r#"async ({ event }) => event.body.action === "opened" ? events.emit({ name: "pr.review", data: { title: event.body.pull_request.title }, id: String(event.body.number) }) : null"#),
        )
        .unwrap();
        std::fs::write(
            dir.join("scripts/onItem.yaml"),
            script("onItem", r#"async ({ event }) => events.emit({ name: "feed.item", data: { title: event.data.title }, id: event.eventId })"#),
        )
        .unwrap();
        std::fs::write(
            dir.join("triggers/prs.yaml"),
            "name: prs\nwhen: { webhook: { secret: COMPOSER_TEST_HOOK } }\nrun: onPr\nemits:\n  pr.review: { description: A PR to review., payload: { title: string } }\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("triggers/items.yaml"),
            "name: items\nwhen: { upstream: { server: feed, event: item.created, arguments: { project: home } } }\nrun: onItem\nemits:\n  feed.item: { description: A new item., payload: { title: string } }\n",
        )
        .unwrap();
        // Same trigger and event names in another workspace: its own hook, its own events.
        std::fs::write(
            dir.join("scripts/research/onPr.yaml"),
            script("onPr", r#"async ({ event }) => events.emit({ name: "pr.review", data: { title: "lab: " + event.body.pull_request.title } })"#),
        )
        .unwrap();
        std::fs::write(
            dir.join("triggers/research/prs.yaml"),
            "name: prs\nwhen: { webhook: { secret: COMPOSER_TEST_LAB_HOOK } }\nrun: onPr\nemits:\n  pr.review: { description: A lab PR., payload: { title: string } }\n",
        )
        .unwrap();
        // A broken trigger is reported, not fatal.
        std::fs::write(dir.join("triggers/bad.yaml"), "name: bad\nwhen: { every: 1s }\nrun: onItem\n").unwrap();
        let shared = crate::secrets::test_store();
        shared.set_for(None, "COMPOSER_TEST_HOOK", "hook-secret", "test").unwrap();
        shared.set_for(None, "COMPOSER_TEST_LAB_HOOK", "lab-secret", "test").unwrap();

        let (triggers, bus) = triggers_in(&dir).await;
        triggers.reload();
        let summary = triggers.summary("default");
        assert!(summary["errors"][0].as_str().unwrap().contains("too often"), "{summary}");
        let hooks = super::router(triggers.clone());
        let base = serve(hooks).await;

        // Webhook: refused without the secret, run with it.
        let http = reqwest::Client::new();
        let body = json!({"action": "opened", "number": 42, "pull_request": {"title": "Fix grades export"}});
        let url = triggers.hook_url("default", "prs").expect("a webhook has a url");
        assert!(
            url.starts_with("/hooks/whk_") && url.len() == "/hooks/whk_".len() + 24,
            "random, names nothing: {url}"
        );
        assert!(!url.contains("prs"));
        assert_eq!(
            http.post(format!("{base}/hooks/prs"))
                .bearer_auth("hook-secret")
                .json(&body)
                .send()
                .await
                .unwrap()
                .status()
                .as_u16(),
            404,
            "the trigger's name is not an address"
        );
        let r = http.post(format!("{base}{url}")).bearer_auth("wrong").json(&body).send().await.unwrap();
        assert_eq!(r.status().as_u16(), 401);
        let r = http.post(format!("{base}{url}")).bearer_auth("hook-secret").json(&body).send().await.unwrap();
        assert_eq!(r.status().as_u16(), 202);
        assert_eq!(emitted(&bus, "pr.review").await, vec![json!({"id": "42", "data": {"title": "Fix grades export"}})]);
        assert_eq!(http.post(format!("{base}/hooks/nope")).send().await.unwrap().status().as_u16(), 404);
        let lab_url = triggers.hook_url("research", "prs").expect("a webhook has a url");
        assert_ne!(lab_url, url, "each trigger has its own id");
        let r = http.post(format!("{base}{lab_url}")).bearer_auth("hook-secret").json(&body).send().await;
        assert_eq!(r.unwrap().status().as_u16(), 401, "default's key does not open research's hook");
        let r = http.post(format!("{base}{lab_url}")).bearer_auth("lab-secret").json(&body).send().await;
        assert_eq!(r.unwrap().status().as_u16(), 202);
        // Default's hook key is default's: research may not name it.
        let reuse = json!({"name": "prs2", "when": {"webhook": {"secret": "COMPOSER_TEST_HOOK"}}, "run": "onPr"});
        let refused = triggers.save("research", reuse, false).unwrap_err();
        assert!(refused.contains("hook key of default's trigger prs"), "{refused}");
        assert_eq!(emitted(&bus, "research/pr.review").await.len(), 1);
        assert_eq!(emitted(&bus, "pr.review").await.len(), 1, "default's events are untouched");
        let lab = triggers.summary("research");
        assert_eq!(lab["triggers"][0]["when"]["webhook"], json!(lab_url));
        // The id is kept: another Triggers over the same store serves the same url.
        let again = Triggers::new(
            triggers.dir.clone(),
            triggers.composer.clone(),
            triggers.bus.clone(),
            triggers.store.clone(),
        );
        again.reload();
        assert_eq!(again.hook_url("research", "prs"), Some(lab_url.clone()));
        assert_eq!(lab["errors"], json!([]), "default's broken trigger is not research's");

        // Upstream events: followed from its cursor, each occurrence runs the script once.
        assert_eq!(emitted(&bus, "feed.item").await, vec![json!({"id": "e1", "data": {"title": "Buy milk"}})]);
        // The script emits mid-run; a run counts once it has finished, so wait for that.
        let runs = || -> Vec<(String, u64)> {
            triggers.summary("default")["triggers"]
                .as_array()
                .unwrap()
                .iter()
                .map(|t| (t["name"].as_str().unwrap().to_string(), t["runs"].as_u64().unwrap()))
                .collect()
        };
        let want = [("items".to_string(), 1), ("prs".to_string(), 1)];
        for _ in 0..100 {
            if runs() == want && feed.polls.load(Ordering::SeqCst) >= 2 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert_eq!(runs(), want);
        assert!(feed.polls.load(Ordering::SeqCst) >= 2);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
