mod admin;
mod auth;
mod capabilities;
mod cron;
mod dts;
mod egress;
mod events;
mod files;
mod images;
mod import;
mod issuer;
mod judge;
mod lint;
mod memory;
mod policy;
mod registry;
mod runtime;
mod sandbox;
mod scripts;
mod secrets;
mod server;
mod shapes;
mod signin;
mod tags;
mod telemetry;
mod triggers;

use std::{path::PathBuf, sync::Arc};

use anyhow::{Context as _, bail};
use axum::{
    extract::{Request, State},
    http::{
        StatusCode,
        header::{AUTHORIZATION, WWW_AUTHENTICATE},
    },
    middleware::{self, Next},
    response::{IntoResponse, Response},
};
use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
};

const USAGE: &str = "usage:
  composer                              serve MCP on COMPOSER_ADDR (needs COMPOSER_DEV_TOKEN, COMPOSER_APPROVER_TOKEN)
  composer proposals                    list writes waiting for approval
  composer approve <id>                 show a proposal, confirm, and run it
  composer reject <id>                  reject a proposal
  composer grants                       list what runs without asking, given from approval prompts
  composer revoke <id>                  take a grant back
  composer add [name | path | git-url[#subdir]]   install a plugin (no argument lists official ones)
  composer lint [script...] [--no-typecheck]      check saved scripts against what is connected, and typecheck them
  composer scripts [list | enable <name>|--all | disable <name>|--all]
  composer stats [--days N]                       usage of tools and scripts from the run log (default 7 days)
  composer token create <name> --scopes a,b      mint a static token (search, execute, approve) for auth.yaml
  composer pin [plugin...]              record current tool definitions in plugins/<name>/pins.json
  composer login <plugin> <client.json> run the OAuth login for a plugin and store its refresh token
  composer import [--dry-run]           move plugins, scripts, triggers and the run log written as files into the store";

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // The executor child: no logging setup, no config, just the job on stdin.
    if std::env::args().nth(1).as_deref() == Some("sandbox") {
        sandbox::child_main();
        return Ok(());
    }
    // Inside a plugin's jail: forward its proxy socket to a local port and run the plugin.
    if std::env::args().nth(1).as_deref() == Some("egress-shim") {
        egress::jail::shim_main(&std::env::args().skip(2).collect::<Vec<_>>());
    }
    tracing_subscriber::fmt().with_writer(std::io::stderr).init();
    let plugins = PathBuf::from(std::env::var("COMPOSER_PLUGINS").unwrap_or_else(|_| "plugins".into()));
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        None => serve(&plugins).await,
        Some("add") if args.len() == 1 => {
            registry::install::list_official();
            Ok(())
        }
        Some("add") if args.len() == 2 => registry::install::add(&plugins, &args[1], homes_dir()).await,
        Some("pin") => pin(&plugins, &args[1..]).await,
        Some("token") => match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
            ["token", "create", name, "--scopes", list] => {
                let scopes: Vec<String> = list.split(',').map(|s| s.trim().to_string()).collect();
                let (token, entry) = auth::new_token(name, &scopes)?;
                println!("Token (shown once; give it to the client):\n\n  {token}\n");
                println!("Add under `tokens:` in {}:\n\n{entry}", auth_path(&plugins).display());
                Ok(())
            }
            _ => bail!("{USAGE}"),
        },
        Some("lint") => lint_scripts(&plugins, &args[1..]).await,
        Some("import") => {
            let paths = import::Paths {
                plugins: plugins.clone(),
                scripts: scripts_dir(&plugins),
                triggers: triggers::dir(&plugins),
                run_log: std::env::var("COMPOSER_RUN_LOG").unwrap_or_else(|_| "runs.jsonl".into()).into(),
            };
            let dry_run = args.iter().any(|a| a == "--dry-run");
            for line in import::run(&paths, open_store()?, dry_run)? {
                println!("{line}");
            }
            if !dry_run {
                println!("restart Composer to load what was imported");
            }
            Ok(())
        }
        Some("stats") => {
            let days = match args.get(1).map(String::as_str) {
                Some("--days") => args.get(2).and_then(|d| d.parse().ok()).context("--days takes a number")?,
                None => 7,
                Some(_) => bail!("{USAGE}"),
            };
            let log = telemetry::RunLog::new(open_store()?);
            let ws = std::env::var("COMPOSER_WORKSPACE").ok();
            println!("{}", serde_json::to_string_pretty(&log.stats(days, ws.as_deref(), None))?);
            Ok(())
        }
        Some("scripts") => manage_scripts(&plugins, &args[1..]),
        Some("login") if args.len() == 3 => login(&plugins, &args[1], &args[2]).await,
        Some("proposals") if args.len() == 1 => proposals().await,
        Some("approve") if args.len() == 2 => decide_proposal(&args[1], true).await,
        Some("reject") if args.len() == 2 => decide_proposal(&args[1], false).await,
        Some("grants") if args.len() == 1 => grants().await,
        Some("revoke") if args.len() == 2 => revoke(&args[1]).await,
        _ => bail!("{USAGE}"),
    }
}

async fn serve(plugins: &std::path::Path) -> anyhow::Result<()> {
    // Static tokens and OIDC providers from auth.yaml; the two env tokens still work as the
    // `dev` (search, execute) and `approver` (approve) entries.
    let auth = Arc::new(auth::Auth::load(
        &auth_path(plugins),
        std::env::var("COMPOSER_DEV_TOKEN").ok(),
        std::env::var("COMPOSER_APPROVER_TOKEN").ok(),
    )?);
    let addr = std::env::var("COMPOSER_ADDR").unwrap_or_else(|_| "127.0.0.1:8787".into());

    let store = open_store()?;
    // Workspaces and members added in the admin page, on top of auth.yaml's.
    auth.use_store(store.clone())?;
    // Secrets before upstreams: connecting reads them.
    let secrets = Arc::new(secrets::Secrets::new(store.clone(), std::env::var("COMPOSER_SECRET_KEY").ok().as_deref())?);
    if !secrets.can_store() {
        tracing::warn!("COMPOSER_SECRET_KEY is not set: secrets come from the environment only");
    }
    secrets::install(secrets.clone());
    let store_for_issuer = store.clone();
    // Plugins reach the network only through the egress proxy, their processes from a jail.
    let jail = egress::jail::Jail::choose()?;
    egress::Egress::start(Some(store.clone()), jail.clone(), hidden_from_plugins()).await?;
    tracing::info!("plugin processes run in jail: {}", jail.name());
    // Extensions first: plugins may use their drivers.
    let extensions =
        std::env::var("COMPOSER_EXTENSIONS").map(PathBuf::from).unwrap_or_else(|_| plugins.join("extensions"));
    let (drivers, problems) = composer_plugin_host::start_all(&extensions).await;
    for p in problems {
        tracing::error!("extension {p}");
    }
    registry::drivers::add(drivers);
    let registry = registry::Registry::read(plugins, homes_dir())?.with_store(store.clone())?;
    // Small models for `judge` in snippets, from models.yaml beside the plugins.
    let models = std::env::var("COMPOSER_MODELS").map(PathBuf::from).unwrap_or_else(|_| plugins.join("models.yaml"));
    let judge = Arc::new(judge::Judge::load(&models)?);
    // Values kept under a plain name, from before each server had its own, become each reader's;
    // the names the host itself reads (webhook, judge and login keys) stay global too.
    let mut host: std::collections::BTreeSet<String> =
        judge.config.models.values().filter_map(|m| m.key_env.clone()).collect();
    host.extend(auth.login().and_then(|(l, _)| l.client_secret_env.clone()));
    host.extend(triggers::load(&triggers::dir(plugins), store.as_ref()).0.into_iter().filter_map(|t| match t.when {
        triggers::When::Webhook(w) => Some(w.secret),
        _ => None,
    }));
    let servers: Vec<secrets::Migrating> = registry
        .entries()
        .iter()
        .map(|e| secrets::Migrating {
            name: e.name.clone(),
            personal: e.personal,
            reads: e.reads(),
            oauth: e.oauth_spec().and_then(|o| o.secret.clone()),
        })
        .collect();
    // Never stops start: a value that does not move stays where it was, and says so.
    match secrets.migrate(&servers, |n| host.contains(n)) {
        Ok(0) => {}
        Ok(n) => tracing::info!("secrets: gave {n} values to the servers that read them"),
        Err(e) => tracing::error!("secrets: could not read the store to move values to their servers: {e}"),
    }
    let mut registry = registry.connect_all().await;
    // Pending proposals live in the store, so a restart does not lose them.
    registry.approvals = policy::approvals::Approvals::with_store(store.clone()).map_err(anyhow::Error::msg)?;
    // Autonomy given from approval prompts, per workspace.
    registry.grants = policy::grants::Grants::with_store(store.clone()).map_err(anyhow::Error::msg)?;
    // Cross-server flows admins allowed, per workspace.
    registry.flows = policy::flows::Flows::with_store(store.clone()).map_err(anyhow::Error::msg)?;
    // Autonomy agents asked for at the start of a task.
    registry.leases = policy::leases::Leases::with_store(store.clone()).map_err(anyhow::Error::msg)?;
    // Files callers upload, scripts keep and tools return (`files.*`): bytes on disk, URLs that stream them.
    let files = files::Files::new(
        std::env::var("COMPOSER_FILES").unwrap_or_else(|_| "files".into()),
        auth.resource().map_or_else(|| format!("http://{addr}"), str::to_string),
        files::Config::from_env(),
    );
    {
        let files = files.clone();
        tokio::spawn(async move {
            let mut every = tokio::time::interval(std::time::Duration::from_secs(600));
            loop {
                every.tick().await;
                files.sweep();
            }
        });
    }
    registry.files = Some(files.clone());
    let registry = Arc::new(registry);
    let library = scripts::Library::new(scripts_dir(plugins), store.clone());
    // A workspace name anything still refers to is never handed out as a new person's home.
    {
        let (registry, secrets, library) = (registry.clone(), secrets.clone(), library.clone());
        let (store, triggers_dir) = (store.clone(), triggers::dir(plugins));
        auth.set_in_use(Box::new(move |ws| {
            registry.entries().iter().any(|e| e.granted(ws))
                || secrets.workspace_names().is_ok_and(|v| v.iter().any(|(w, ..)| w == ws))
                || !library.shelf(ws).load().0.is_empty()
                || !registry.tags.list(ws).is_empty()
                || !registry.flows.list(ws).is_empty()
                || triggers::load(&triggers_dir, store.as_ref()).0.iter().any(|t| t.workspace == ws)
        }));
    }
    let run_log = Arc::new(telemetry::RunLog::new(store.clone()));
    let catalog = server::catalog::schema(registry.clone(), &library, run_log.clone());
    let approvals = axum::Router::new()
        .route("/approvals", axum::routing::get(list_pending))
        .route("/approvals/{id}", axum::routing::get(show_proposal))
        .route("/approvals/{id}/approve", axum::routing::post(approve))
        .route("/approvals/{id}/reject", axum::routing::post(reject))
        .route("/grants", axum::routing::get(list_grants))
        .route("/grants/{id}/revoke", axum::routing::post(revoke_grant))
        .with_state(registry.clone())
        .layer(middleware::from_fn_with_state((auth.clone(), &["approve"][..]), authenticate));
    let mcp_catalog = catalog.clone();
    let paused = Arc::new(server::PausedRuns::default());
    // Opt-in, and only for callers with the approve scope: approval prompts in the chat client
    // trust that host to show them to a human.
    let host_approvals = std::env::var("COMPOSER_HOST_APPROVALS").is_ok_and(|v| v == "1");
    let mcp_registry = registry.clone();
    let launcher = Arc::new(sandbox::Launcher::current()?);
    // Events triggers emit and agents subscribe to.
    let bus = Arc::new(events::Bus::new(store.clone()));
    let (admin_runs, admin_bus) = (run_log.clone(), bus.clone());
    // Run limits are deployment settings (`COMPOSER_RUN_*`); a bad value stops startup.
    let limits = runtime::Limits::from_env().map_err(anyhow::Error::msg)?;
    tracing::info!("{}", limits.describe());
    if !judge.config.models.is_empty() {
        tracing::info!("judge models: {}", judge.names().join(", "));
    }
    // Where `connect` links point: the public URL behind a proxy, else the bind address.
    let admin_url = format!("{}/admin", auth.resource().map_or_else(|| format!("http://{addr}"), str::to_string));
    // One Composer, shared by every MCP session and by the triggers.
    let composer = server::Composer {
        run_log,
        catalog: mcp_catalog,
        registry: mcp_registry,
        paused,
        host_approvals,
        scripts: library.clone(),
        launcher,
        store: store.clone(),
        admin_url,
        judge,
        bus: bus.clone(),
        limits,
        files: files.clone(),
    };
    // Triggers: schedules, webhooks and upstream events that run scripts and wake agents.
    let triggers = triggers::Triggers::new(triggers::dir(plugins), composer.clone(), bus, store.clone());
    triggers.start();
    let mcp = StreamableHttpService::new(
        move || Ok(composer.clone()),
        LocalSessionManager::default().into(),
        // Behind a reverse proxy, requests carry the public host named by `resource`.
        StreamableHttpServerConfig::default().with_allowed_hosts(auth.allowed_hosts()),
    );
    let mcp = axum::Router::new()
        .nest_service("/mcp", mcp)
        // Every scope may connect; each tool checks the one it needs.
        .layer(middleware::from_fn_with_state((auth.clone(), &["search", "execute", "approve"][..]), authenticate));
    let graphql = axum::Router::new()
        // Same catalog for the dashboard and humans: POST {"query": "..."}.
        .route("/graphql", axum::routing::post(graphql))
        .with_state((catalog, library.clone()))
        .layer(middleware::from_fn_with_state((auth.clone(), &["search"][..]), authenticate));
    let metadata = auth.metadata();
    let well_known = axum::Router::new()
        .route(
            "/.well-known/oauth-protected-resource",
            axum::routing::get({
                let m = metadata.clone();
                move || async move { axum::Json(m) }
            }),
        )
        // RFC 9728 path-suffixed form for the `/mcp` resource.
        .route(
            "/.well-known/oauth-protected-resource/mcp",
            axum::routing::get(move || async move { axum::Json(metadata) }),
        );
    // Liveness only: upstream detail stays behind auth (`{ upstreams }` in search).
    let health = axum::Router::new().route("/healthz", axum::routing::get(|| async { "ok" }));
    // Add, review and remove servers and their keys from a browser while the server runs.
    // Sign-in: a session from `login`, or a bearer token with `approve`.
    let admin = Arc::new(
        admin::Admin::new(registry.clone(), secrets.clone(), auth.clone())
            .with_scripts(library.clone())
            .with_adapters(signin::adapters_from_env())
            .with_activity(admin_runs, admin_bus),
    );
    let admin_api = admin::api(admin.clone());
    // With a login, MCP clients need only this URL: the Composer registers them and issues
    // their tokens after a sign-in at the provider.
    let issuer = match (auth.login(), auth.resource()) {
        (Some(_), Some(resource)) => {
            if !secrets.can_store() {
                bail!("`login` in auth.yaml needs COMPOSER_SECRET_KEY: it keeps sign-ins encrypted");
            }
            let issuer =
                Arc::new(issuer::Issuer::new(store_for_issuer.clone(), secrets.clone(), auth.clone(), resource));
            auth.set_issuer(issuer.clone());
            issuer::router(issuer)
        }
        _ => axum::Router::new(),
    };
    // One set of routes: `authenticate` picks the workspace from who the caller is.
    let app = mcp
        .merge(graphql)
        .merge(approvals)
        .merge(triggers::router(triggers))
        .merge(well_known)
        .merge(health)
        .merge(files::router(files))
        .merge(admin_api)
        .merge(admin::public(admin))
        .merge(issuer);

    // Upstreams that were down at start, or dropped since, come back without a restart.
    let watched = registry.clone();
    tokio::spawn(async move {
        let mut every = tokio::time::interval(RECONNECT_EVERY);
        every.tick().await;
        loop {
            every.tick().await;
            watched.reconnect_failed().await;
        }
    });

    // A connection nobody has used for a while stops; the next call starts it again.
    let idle = std::time::Duration::from_secs(
        std::env::var("COMPOSER_IDLE_SECS").ok().and_then(|v| v.parse().ok()).unwrap_or(15 * 60),
    );
    let sweeping = registry.clone();
    tokio::spawn(async move {
        let mut every = tokio::time::interval(std::time::Duration::from_secs(60));
        every.tick().await;
        loop {
            every.tick().await;
            sweeping.stop_idle(idle).await;
        }
    });

    let listener = tokio::net::TcpListener::bind(&addr).await?;
    tracing::info!("composer listening on http://{addr}/mcp");
    axum::serve(listener, app).with_graceful_shutdown(shutdown()).await?;
    tracing::info!("composer stopped");
    Ok(())
}

const RECONNECT_EVERY: std::time::Duration = std::time::Duration::from_secs(300);

/// Resolves on Ctrl-C or SIGTERM, so systemd and containers stop the server cleanly.
async fn shutdown() {
    let term = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term => {}
    }
    tracing::info!("shutting down");
}

/// Saved scripts live beside the plugins, in the same private repo.
fn scripts_dir(plugins: &std::path::Path) -> PathBuf {
    std::env::var("COMPOSER_SCRIPTS").map(PathBuf::from).unwrap_or_else(|_| plugins.join("scripts"))
}

/// Where servers get their homes: `COMPOSER_HOMES`, else `homes`.
fn homes_dir() -> PathBuf {
    std::env::var("COMPOSER_HOMES").map_or_else(|_| PathBuf::from("homes"), PathBuf::from)
}

/// What plugin processes must not see: the store's folder (and the plugins and homes in it),
/// the homes, the orchestrator's secrets folder and `COMPOSER_JAIL_HIDE` (paths, `:`-separated).
fn hidden_from_plugins() -> Vec<PathBuf> {
    let store = std::env::var("COMPOSER_STORE").unwrap_or_else(|_| "sqlite:composer.db".into());
    let store_dir = store.strip_prefix("sqlite:").map(|p| {
        let dir = std::path::Path::new(p).parent().filter(|d| !d.as_os_str().is_empty());
        dir.map_or_else(|| PathBuf::from("."), std::path::Path::to_path_buf)
    });
    let extra = std::env::var_os("COMPOSER_JAIL_HIDE").map(|v| std::env::split_paths(&v).collect::<Vec<_>>());
    let secrets = std::env::var("NOMAD_SECRETS_DIR").unwrap_or_else(|_| "/secrets".into());
    store_dir
        .into_iter()
        .chain([homes_dir(), PathBuf::from(secrets)])
        .chain(extra.into_iter().flatten())
        .filter_map(|p| std::path::absolute(p).ok())
        .collect()
}

/// The workspace CLI commands act in: `COMPOSER_WORKSPACE`, else `default`.
fn cli_workspace() -> String {
    std::env::var("COMPOSER_WORKSPACE").unwrap_or_else(|_| auth::DEFAULT_WORKSPACE.into())
}

/// The store named by `COMPOSER_STORE`: memory, approvals, secrets, saved scripts and the run log.
fn open_store() -> anyhow::Result<Arc<dyn memory::MemoryStore>> {
    memory::open(&std::env::var("COMPOSER_STORE").unwrap_or_else(|_| "sqlite:composer.db".into()))
}

/// The CLI workspace's scripts.
fn workspace_scripts(plugins: &std::path::Path) -> anyhow::Result<scripts::Shelf> {
    Ok(scripts::Library::new(scripts_dir(plugins), open_store()?).shelf(&cli_workspace()))
}

async fn lint_scripts(plugins: &std::path::Path, args: &[String]) -> anyhow::Result<()> {
    let typecheck = !args.iter().any(|a| a == "--no-typecheck");
    let only: Vec<String> = args.iter().filter(|a| !a.starts_with("--")).cloned().collect();
    let registry = registry::Registry::read(plugins, homes_dir())?.connect_all().await;
    let ws = cli_workspace();
    let shelf = workspace_scripts(plugins)?;
    let mut report = lint::lint(&registry, &shelf, &only, typecheck);
    if only.is_empty() {
        let all = shelf.load().0;
        report.extend(lint::lint_adapters(&registry, &ws, &all, typecheck));
    }
    if report.is_empty() {
        println!("no scripts in {} or the store", shelf.dir().display());
    }
    let mut errors = 0;
    for (name, problems) in &report {
        if problems.is_empty() {
            println!("ok    {name}");
            continue;
        }
        for p in problems {
            let tag = if p.level == lint::Level::Error { "error" } else { "warn " };
            errors += usize::from(p.level == lint::Level::Error);
            println!("{tag} {name}: {}", p.message);
        }
    }
    if errors > 0 {
        bail!("{errors} error(s)");
    }
    Ok(())
}

fn manage_scripts(plugins: &std::path::Path, args: &[String]) -> anyhow::Result<()> {
    let shelf = workspace_scripts(plugins)?;
    let (all, errors) = shelf.load();
    match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        [] | ["list"] => {
            for s in &all {
                let state = if s.enabled { "enabled " } else { "disabled" };
                let tool = if s.tool { " (also an MCP tool)" } else { "" };
                let uses: Vec<String> =
                    s.uses.iter().map(|(p, u)| format!("{p} {}", u.version.as_deref().unwrap_or("*"))).collect();
                println!(
                    "{state} {:16} {}{tool}  uses: {}",
                    s.name,
                    s.description.trim(),
                    if uses.is_empty() { "-".into() } else { uses.join(", ") }
                );
            }
            errors.iter().for_each(|e| println!("broken   {e}"));
            Ok(())
        }
        [verb @ ("enable" | "disable"), target] => {
            let on = *verb == "enable";
            let names: Vec<&str> =
                if *target == "--all" { all.iter().map(|s| s.name.as_str()).collect() } else { vec![*target] };
            for name in names {
                if shelf.in_git(name) {
                    set_enabled(&shelf.dir(), name, on)?;
                } else {
                    let mut saved =
                        shelf.saved(name).map_err(anyhow::Error::msg)?.with_context(|| format!("no script {name}"))?;
                    saved["enabled"] = on.into();
                    shelf.put(name, Some(saved), "cli").map_err(anyhow::Error::msg)?;
                }
                println!("{name}: {verb}d");
            }
            Ok(())
        }
        _ => bail!("{USAGE}"),
    }
}

/// Rewrites only the top-level `enabled:` line of the script's file, keeping the rest as written.
fn set_enabled(dir: &std::path::Path, name: &str, on: bool) -> anyhow::Result<()> {
    for item in std::fs::read_dir(dir)? {
        let path = item?.path();
        if path.extension().is_none_or(|e| e != "yaml") {
            continue;
        }
        let text = std::fs::read_to_string(&path)?;
        let Ok(script) = serde_norway::from_str::<scripts::Script>(&text) else { continue };
        if script.name != name {
            continue;
        }
        let line = format!("enabled: {on}");
        let mut found = false;
        let mut out: Vec<String> = text
            .lines()
            .map(|l| {
                if l.starts_with("enabled:") {
                    found = true;
                    line.clone()
                } else {
                    l.to_string()
                }
            })
            .collect();
        if !found {
            out.insert(1, line);
        }
        std::fs::write(&path, out.join("\n") + "\n")?;
        return Ok(());
    }
    bail!("no script {name} in {}", dir.display())
}

/// Pinning is the review step: the diff of pins.json in git is what gets approved.
async fn pin(plugins: &std::path::Path, only: &[String]) -> anyhow::Result<()> {
    let registry = registry::Registry::read(plugins, homes_dir())?.connect_all().await;
    for e in registry.entries().iter().filter(|e| only.is_empty() || only.contains(&e.name)) {
        let tools = match e.snapshot() {
            Ok(t) => t,
            Err(err) => {
                eprintln!("{}: not pinned, upstream unavailable: {err}", e.name);
                continue;
            }
        };
        println!("{}", registry::write_pins(e, &tools)?);
    }
    Ok(())
}

async fn login(plugins: &std::path::Path, name: &str, client_file: &str) -> anyhow::Result<()> {
    let manifests = registry::Registry::read(plugins, homes_dir())?;
    let entries = manifests.entries();
    let entry = entries.iter().find(|e| e.name == name).with_context(|| format!("no plugin {name}"))?;
    let spec = entry.oauth_spec().with_context(|| format!("{name} has no oauth section"))?;
    let path = registry::oauth::login(spec, client_file.as_ref()).await?;
    println!("{name}: refresh token stored at {}", path.display());
    Ok(())
}

type Reg = State<Arc<registry::Registry>>;
type Reply = (StatusCode, axum::Json<serde_json::Value>);

type Who = axum::Extension<auth::Principal>;
type Id = axum::extract::Path<std::collections::HashMap<String, String>>;

/// The `{id}` of a route.
fn id_of(axum::extract::Path(p): Id) -> String {
    p.get("id").cloned().unwrap_or_default()
}

async fn list_pending(State(r): Reg, who: Who) -> axum::Json<Vec<policy::approvals::Proposal>> {
    axum::Json(r.approvals.list(&who.workspace, Some("pending")))
}

async fn show_proposal(State(r): Reg, who: Who, id: Id) -> Reply {
    let id = id_of(id);
    match r.approvals.get(&who.workspace, &id) {
        Some(p) => (StatusCode::OK, axum::Json(serde_json::to_value(p).unwrap_or_default())),
        None => (StatusCode::NOT_FOUND, axum::Json(serde_json::json!({"error": format!("no proposal {id}")}))),
    }
}

async fn approve(State(r): Reg, who: Who, id: Id) -> Reply {
    match r.approve(&who.workspace, &id_of(id)).await {
        Ok(v) => (StatusCode::OK, axum::Json(serde_json::json!({"status": "done", "result": v}))),
        Err(e) => (StatusCode::CONFLICT, axum::Json(serde_json::json!({"status": "failed", "error": e}))),
    }
}

async fn list_grants(State(r): Reg, who: Who) -> axum::Json<Vec<policy::grants::Grant>> {
    axum::Json(r.grants.list(&who.workspace))
}

async fn revoke_grant(State(r): Reg, who: Who, id: Id) -> Reply {
    match r.grants.revoke(&who.workspace, &id_of(id)) {
        Ok(()) => (StatusCode::OK, axum::Json(serde_json::json!({"status": "revoked"}))),
        Err(e) => (StatusCode::NOT_FOUND, axum::Json(serde_json::json!({"error": e}))),
    }
}

async fn reject(State(r): Reg, who: Who, id: Id) -> Reply {
    match r.approvals.reject(&who.workspace, &id_of(id)) {
        Ok(()) => (StatusCode::OK, axum::Json(serde_json::json!({"status": "rejected"}))),
        Err(e) => (StatusCode::CONFLICT, axum::Json(serde_json::json!({"error": e}))),
    }
}

/// CLI side of the approval endpoints, talking to the running server.
fn approver_client() -> anyhow::Result<(reqwest::Client, String, String)> {
    let token = std::env::var("COMPOSER_APPROVER_TOKEN").context("set COMPOSER_APPROVER_TOKEN")?;
    let addr = std::env::var("COMPOSER_ADDR").unwrap_or_else(|_| "127.0.0.1:8787".into());
    Ok((reqwest::Client::new(), format!("http://{addr}/approvals"), format!("Bearer {token}")))
}

async fn proposals() -> anyhow::Result<()> {
    let (http, base, auth) = approver_client()?;
    let list: Vec<serde_json::Value> =
        http.get(&base).header("authorization", auth).send().await?.error_for_status()?.json().await?;
    if list.is_empty() {
        println!("no pending proposals");
    }
    for p in list {
        println!(
            "{}  {}.{}  {}\n    {}",
            p["id"].as_str().unwrap_or(""),
            p["namespace"].as_str().unwrap_or(""),
            p["tool"].as_str().unwrap_or(""),
            p["reason"].as_str().unwrap_or(""),
            p["args"]
        );
    }
    Ok(())
}

async fn grants() -> anyhow::Result<()> {
    let (http, base, auth) = approver_client()?;
    let url = base.replace("/approvals", "/grants");
    let list: Vec<serde_json::Value> =
        http.get(&url).header("authorization", auth).send().await?.error_for_status()?.json().await?;
    if list.is_empty() {
        println!("no grants: every write asks");
    }
    for g in list {
        let what = match (g["tool"].as_str(), g["risk"].as_str()) {
            (Some(tool), _) => format!("{}.{tool}", g["namespace"].as_str().unwrap_or("")),
            (None, Some(risk)) => format!("every {risk} tool of {}", g["namespace"].as_str().unwrap_or("")),
            _ => "?".into(),
        };
        println!("{}  {what}  (by {})", g["id"].as_str().unwrap_or(""), g["by"].as_str().unwrap_or(""));
    }
    Ok(())
}

async fn revoke(id: &str) -> anyhow::Result<()> {
    let (http, base, auth) = approver_client()?;
    let url = format!("{}/{id}/revoke", base.replace("/approvals", "/grants"));
    let res: serde_json::Value = http.post(url).header("authorization", auth).send().await?.json().await?;
    println!("{}", serde_json::to_string_pretty(&res)?);
    Ok(())
}

async fn decide_proposal(id: &str, run: bool) -> anyhow::Result<()> {
    let (http, base, auth) = approver_client()?;
    let p: serde_json::Value = http
        .get(format!("{base}/{id}"))
        .header("authorization", &auth)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    println!(
        "{}.{}  ({})",
        p["namespace"].as_str().unwrap_or(""),
        p["tool"].as_str().unwrap_or(""),
        p["status"].as_str().unwrap_or("")
    );
    println!("{}", serde_json::to_string_pretty(&p["args"])?);
    if p["status"] != "pending" {
        bail!("proposal {id} is {}, not pending", p["status"].as_str().unwrap_or("unknown"));
    }
    if run {
        eprint!("Run this exactly as shown? [y/N] ");
        let mut answer = String::new();
        std::io::stdin().read_line(&mut answer)?;
        if !answer.trim().eq_ignore_ascii_case("y") {
            println!("not approved");
            return Ok(());
        }
    }
    let verb = if run { "approve" } else { "reject" };
    let res: serde_json::Value =
        http.post(format!("{base}/{id}/{verb}")).header("authorization", &auth).send().await?.json().await?;
    println!("{}", serde_json::to_string_pretty(&res)?);
    Ok(())
}

async fn graphql(
    State((catalog, scripts)): State<(server::catalog::CatalogSchema, scripts::Library)>,
    who: Who,
    axum::Json(req): axum::Json<async_graphql::Request>,
) -> axum::Json<async_graphql::Response> {
    // The caller's workspace: its connections, scripts and history.
    let req = req
        .data(server::catalog::ScriptsDir(scripts.shelf(&who.workspace)))
        .data(server::catalog::Workspace(who.workspace.clone()));
    axum::Json(catalog.execute(req).await)
}

/// Authenticates the bearer token, requires one of `scopes`, and hands the principal to the
/// handler (rmcp passes request extensions through to tools).
async fn authenticate(
    State((auth, scopes)): State<(Arc<auth::Auth>, &'static [&'static str])>,
    mut req: Request,
    next: Next,
) -> Response {
    let bearer = req.headers().get(AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer "));
    // The workspace is who the caller is, not a part of the URL.
    let principal = match bearer {
        Some(b) => auth.authenticate_home(b.trim()).await,
        None => Err("missing bearer token".into()),
    };
    match principal {
        Ok(p) if scopes.iter().any(|s| p.can(s)) => {
            req.extensions_mut().insert(p);
            next.run(req).await
        }
        Ok(p) => {
            let msg = format!("{} lacks scope {}", p.name, scopes.join(" or "));
            (
                StatusCode::FORBIDDEN,
                [(WWW_AUTHENTICATE, format!(r#"Bearer error="insufficient_scope", scope="{}""#, scopes.join(" ")))],
                msg,
            )
                .into_response()
        }
        Err(e) if e.starts_with("no workspace ") => (StatusCode::NOT_FOUND, e).into_response(),
        Err(e) => {
            tracing::info!("rejected request: {e}");
            (StatusCode::UNAUTHORIZED, [(WWW_AUTHENTICATE, auth.challenge())], "unauthorized").into_response()
        }
    }
}

/// Inbound auth config, in the private repo beside the plugins.
fn auth_path(plugins: &std::path::Path) -> PathBuf {
    std::env::var("COMPOSER_AUTH").map(PathBuf::from).unwrap_or_else(|_| plugins.join("auth.yaml"))
}
