//! The admin page: paste a URL or command, let the Composer work out what it is, give it a key
//! or sign in, review its tools and pin them, all while the server runs.
//!
//! Who gets in: with `login` in auth.yaml, people sign in through the OIDC provider and
//! get a session cookie if they hold `approve`; the page itself redirects to that sign-in.
//! Bearer tokens with `approve` also work for the API (scripts, or setups without a provider).
//! The OAuth callback is public: it only completes a sign-in an approver started.

use std::{
    collections::{BTreeMap, HashMap},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use axum::{
    Extension, Json, Router,
    extract::{Path, Query, RawQuery, Request, State},
    http::{HeaderMap, StatusCode, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post, put},
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    auth::{Auth, Principal},
    policy,
    registry::{self, Entry, Registry, oauth},
    secrets::{self, Secrets},
};

const LOGIN_TTL: Duration = Duration::from_secs(600);
const SESSION_TTL: Duration = Duration::from_secs(8 * 3600);
const COOKIE: &str = "composer_admin";
const PAGE: &str = include_str!("admin.html");

pub struct Admin {
    pub registry: Arc<Registry>,
    pub secrets: Arc<Secrets>,
    auth: Arc<Auth>,
    logins: Mutex<HashMap<String, Pending>>,
    sessions: Mutex<HashMap<String, (Principal, Instant)>>,
    /// Sign-ins in progress at sign-in adapters (`signin.rs`).
    signins: crate::signin::Sessions,
    /// Whose each adapter sign-in is: a person's (personal server) or None (shared, approvers).
    signin_owners: Mutex<HashMap<String, Option<String>>>,
    /// Saved scripts, per workspace.
    scripts: Option<crate::scripts::Library>,
    /// What ran and what was emitted, for the Activity screens.
    run_log: Option<Arc<crate::telemetry::RunLog>>,
    bus: Option<Arc<crate::events::Bus>>,
    /// Held while the catalog changes a server's workspaces: two approvers enabling it at once
    /// both land.
    catalog: tokio::sync::Mutex<()>,
}

/// A sign-in between the authorize redirect and the callback.
struct Pending {
    login: oauth::Login,
    target: Target,
    started: Instant,
}

enum Target {
    /// A new server (or a new connection for one), written once the sign-in succeeds.
    Add(Box<Adding>),
    /// A server whose grant was refused: store the new one and reconnect.
    Again { name: String },
    /// A person signing in to this page; `next` is the query they came with (a link from `connect`).
    Page { next: String },
}

type Adm = State<Arc<Admin>>;
type Who = Extension<Principal>;
type Failed = (StatusCode, Json<Value>);
type Reply = Result<Json<Value>, Failed>;

fn fail(status: StatusCode, msg: impl std::fmt::Display) -> (StatusCode, Json<Value>) {
    (status, Json(json!({"error": msg.to_string()})))
}

impl Admin {
    pub fn new(registry: Arc<Registry>, secrets: Arc<Secrets>, auth: Arc<Auth>) -> Self {
        Self {
            registry,
            secrets,
            auth,
            logins: Mutex::default(),
            sessions: Mutex::default(),
            signins: Default::default(),
            signin_owners: Mutex::default(),
            scripts: None,
            run_log: None,
            bus: None,
            catalog: tokio::sync::Mutex::default(),
        }
    }

    /// The sign-in adapters' URLs, by `COMPOSER_ADAPTER_<NAME>` (`signin.rs`).
    pub fn with_adapters(mut self, adapters: BTreeMap<String, String>) -> Self {
        self.signins = crate::signin::Sessions::new(adapters);
        self
    }

    /// Lets the page show runs, metrics and events.
    pub fn with_activity(mut self, run_log: Arc<crate::telemetry::RunLog>, bus: Arc<crate::events::Bus>) -> Self {
        self.run_log = Some(run_log);
        self.bus = Some(bus);
        self
    }

    /// Lets the page list and retag saved scripts.
    pub fn with_scripts(mut self, library: crate::scripts::Library) -> Self {
        self.scripts = Some(library);
        self
    }

    /// The approver behind a session cookie, if it is still valid.
    fn session(&self, headers: &HeaderMap) -> Option<Principal> {
        let id = cookie(headers, COOKIE)?;
        let mut sessions = self.sessions.lock().expect("sessions lock");
        sessions.retain(|_, (_, at)| at.elapsed() < SESSION_TTL);
        sessions.get(id).map(|(p, _)| p.clone())
    }

    /// Holds a role in some workspace: may sign in to personal servers here.
    fn member(&self, p: &Principal) -> bool {
        !self.auth.workspaces_of(p).is_empty()
    }

    /// Runs this page: an approver of `default`, or an organization admin.
    fn manages(&self, p: &Principal) -> bool {
        p.can("approve") || self.auth.is_admin(p)
    }

    /// The workspaces whose servers `p` manages: every one for a full manager, else those
    /// they approve in.
    fn approves(&self, p: &Principal) -> Vec<String> {
        let all = self.auth.workspace_names();
        if self.manages(p) {
            return all;
        }
        all.into_iter().filter(|w| self.auth.resolve(p, w).is_some_and(|r| r.can("approve"))).collect()
    }

    /// Whether `p` manages what is granted to `workspaces` (a server, or one workspace's tags,
    /// flows and scripts): a full manager anything, an approver what only their workspaces see.
    /// Whether `p` manages server `e`: as `may_manage`, and an offered one (in other workspaces'
    /// hands too) only as a full manager.
    fn manages_server(&self, p: &Principal, e: &Entry) -> bool {
        self.manages(p) || (!e.offered && self.may_manage(p, &e.workspaces))
    }

    fn may_manage(&self, p: &Principal, workspaces: &[String]) -> bool {
        self.manages(p)
            || (!workspaces.is_empty() && {
                let mine = self.approves(p);
                workspaces.iter().all(|w| mine.contains(w))
            })
    }

    fn remember(&self, login: oauth::Login, target: Target) -> anyhow::Result<String> {
        let state = oauth::random_hex()?;
        let url = login.authorize_url(&state)?.to_string();
        let mut logins = self.logins.lock().expect("logins lock");
        logins.retain(|_, p| p.started.elapsed() < LOGIN_TTL);
        logins.insert(state, Pending { login, target, started: Instant::now() });
        Ok(url)
    }
}

fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|kv| kv.trim().strip_prefix(name)?.strip_prefix('='))
}

/// Needs `approve`: a session (with the page's own header, which other sites cannot send
/// without a CORS preflight this server never allows) or a bearer token.
async fn guard(State(a): Adm, mut req: Request, next: Next) -> Response {
    let principal = match a.session(req.headers()) {
        Some(p) if req.headers().contains_key("x-composer") => Ok(p),
        _ => match req.headers().get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) {
            Some(v) => match v.strip_prefix("Bearer ") {
                Some(t) => a.auth.authenticate(t.trim()).await,
                None => Err("not a bearer token".into()),
            },
            None => Err("sign in first".into()),
        },
    };
    match principal {
        Ok(p)
            if a.manages(&p)
                || (self_service(req.method(), req.uri().path()) && a.member(&p))
                || (workspace_managed(req.method(), req.uri().path()) && !a.approves(&p).is_empty()) =>
        {
            req.extensions_mut().insert(p);
            next.run(req).await
        }
        Ok(p) => fail(StatusCode::FORBIDDEN, format!("{} lacks scope approve", p.name)).into_response(),
        Err(e) => fail(StatusCode::UNAUTHORIZED, e).into_response(),
    }
}

/// What a member who is not an approver may do here: see and sign in to their own personal
/// servers. The handlers refuse them anything shared.
fn self_service(method: &axum::http::Method, path: &str) -> bool {
    let parts: Vec<&str> = path.trim_start_matches("/admin/api/").split('/').collect();
    matches!(
        (method.as_str(), parts.as_slice()),
        ("GET", ["me"])
            | ("POST", ["logout"])
            // Metrics: the handlers show each caller what their role in the workspace allows.
            | ("GET", ["overview" | "executions"])
            | ("PUT", ["metrics"])
            | ("GET", ["signin", _])
            | ("PUT" | "DELETE", ["secrets", _])
            | ("GET" | "PUT" | "DELETE", ["servers", _, "warm"])
            | ("POST", ["servers", _, "sign-in" | "signin-link"])
    )
}

/// What an approver of some workspaces (not of `default`) may also do here: manage the servers,
/// secrets, tags, flows and scripts of those workspaces. The handlers keep them to those.
fn workspace_managed(method: &axum::http::Method, path: &str) -> bool {
    let parts: Vec<&str> = path.trim_start_matches("/admin/api/").split('/').collect();
    matches!(
        (method.as_str(), parts.as_slice()),
        ("POST", ["detect"])
            | ("GET" | "POST", ["servers"])
            | ("GET" | "DELETE", ["servers", _])
            | ("GET", ["servers", _, "log"])
            | ("GET" | "PUT" | "DELETE", ["servers", _, "warm"])
            | ("POST", ["servers", _, "review"])
            | ("PUT" | "DELETE", ["servers", _, "tags"])
            | ("PUT", ["servers", _, "network" | "access"])
            | ("GET", ["secrets" | "tags" | "scripts"])
            | ("PUT" | "DELETE", ["tags", _])
            | ("GET" | "POST", ["flows" | "grants"])
            | ("DELETE", ["flows" | "grants", _])
            | ("PUT", ["scripts", _, "tags" | "description"])
            | ("GET", ["catalog"])
            | ("PUT", ["catalog", _])
            | ("GET", ["pipelines" | "events" | "leases"])
            | ("POST", ["pipelines", _, "run"])
            | ("POST", ["leases", _, "approve" | "revoke"])
    )
}

/// The JSON API, behind `guard`.
pub fn api(admin: Arc<Admin>) -> Router {
    Router::new()
        .route("/admin/api/detect", post(detect_kind))
        .route("/admin/api/servers", get(servers).post(add_server))
        .route("/admin/api/servers/{name}", get(server).delete(remove_server))
        .route("/admin/api/servers/{name}/log", get(server_log))
        .route("/admin/api/servers/{name}/warm", get(server_warm).put(start_warm).delete(stop_warm))
        .route("/admin/api/servers/{name}/review", post(review))
        .route("/admin/api/servers/{name}/sign-in", post(sign_in_again))
        .route("/admin/api/servers/{name}/signin-link", post(signin_link))
        .route("/admin/api/signin/{id}", get(signin_status))
        .route("/admin/api/secrets", get(list_secrets))
        .route("/admin/api/secrets/{name}", put(set_secret).delete(delete_secret))
        .route("/admin/api/tags", get(list_tags))
        .route("/admin/api/tags/{name}", put(put_tag).delete(delete_tag))
        .route("/admin/api/flows", get(list_flows).post(add_flow))
        .route("/admin/api/flows/{id}", axum::routing::delete(remove_flow))
        .route("/admin/api/grants", get(list_grants).post(add_grant))
        .route("/admin/api/grants/{id}", axum::routing::delete(remove_grant))
        .route("/admin/api/servers/{name}/tags", put(server_tags).delete(reset_server_tags))
        .route("/admin/api/servers/{name}/note", put(server_note))
        .route("/admin/api/servers/{name}/limits", put(server_limits))
        .route("/admin/api/limits", get(default_limit).put(set_default_limit))
        .route("/admin/api/scripts", get(list_scripts))
        .route("/admin/api/scripts/{name}/tags", put(script_tags))
        .route("/admin/api/scripts/{name}/description", put(script_description))
        .route("/admin/api/overview", get(overview))
        .route("/admin/api/executions", get(executions))
        .route("/admin/api/metrics", put(metrics_sharing))
        .route("/admin/api/pipelines", get(pipelines))
        .route("/admin/api/pipelines/{name}/run", post(run_pipeline))
        .route("/admin/api/events", get(events))
        .route("/admin/api/clients", get(clients))
        .route("/admin/api/clients/{id}", axum::routing::delete(revoke_client))
        .route("/admin/api/leases", get(leases))
        .route("/admin/api/leases/{id}/approve", post(approve_lease))
        .route("/admin/api/leases/{id}/revoke", post(revoke_lease))
        .route("/admin/api/servers/{name}/network", put(server_network))
        .route("/admin/api/servers/{name}/lan", put(server_lan))
        .route("/admin/api/servers/{name}/access", put(server_access))
        .route("/admin/api/servers/{name}/offered", put(server_offered))
        .route("/admin/api/servers/{name}/trust", put(server_trust))
        .route("/admin/api/servers/{name}/fence", put(server_fence))
        .route("/admin/api/catalog", get(catalog))
        .route("/admin/api/catalog/{name}", put(catalog_enable))
        .route("/admin/api/network", get(network))
        .route("/admin/api/logout", post(logout))
        .route("/admin/api/me", get(me))
        .route("/admin/api/org", get(org))
        .route("/admin/api/org/workspaces", post(create_workspace))
        .route("/admin/api/org/workspaces/{name}", put(rename_workspace).delete(delete_workspace))
        .route("/admin/api/org/workspaces/{name}/members", post(add_member).delete(remove_member))
        .layer(middleware::from_fn_with_state(admin.clone(), guard))
        // The adapter's view: what the human signs in through, behind this page's sign-in.
        .merge(
            Router::new()
                .route(
                    "/admin/signin/{id}",
                    get(|Path(id): Path<String>| async move { Redirect::to(&format!("/admin/signin/{id}/")) }),
                )
                .route("/admin/signin/{id}/", axum::routing::any(signin_view))
                .route("/admin/signin/{id}/{*rest}", axum::routing::any(signin_view))
                .layer(middleware::from_fn_with_state(admin.clone(), view_guard)),
        )
        .with_state(admin)
}

/// Needs `approve`, or membership for a sign-in of one's own. The view opens in its own tab and loads its frames as
/// images, so it cannot send the page's header: the session cookie alone is enough here
/// (SameSite=Lax keeps it off other sites' requests), or a bearer token. A browser that is not
/// signed in goes through the admin sign-in and comes back to a button that starts a new
/// sign-in for the same server.
async fn view_guard(State(a): Adm, mut req: Request, next: Next) -> Response {
    let bearer = req.headers().get(header::AUTHORIZATION).and_then(|v| v.to_str().ok());
    let principal = match (a.session(req.headers()), bearer) {
        (Some(p), _) => Ok(p),
        (None, Some(v)) => match v.strip_prefix("Bearer ") {
            Some(t) => a.auth.authenticate(t.trim()).await,
            None => Err("not a bearer token".into()),
        },
        (None, None) if req.method() == axum::http::Method::GET && a.auth.login().is_some() => {
            let id = req.uri().path().trim_start_matches("/admin/signin/").split('/').next().unwrap_or_default();
            let mut to = reqwest::Url::parse("http://composer/admin/login").expect("static URL");
            if let Some(s) = a.signins.get(id) {
                to.query_pairs_mut().append_pair("next", &format!("signin={}", s.plugin));
            }
            let to = to.query().map_or_else(|| to.path().to_string(), |q| format!("{}?{q}", to.path()));
            return Redirect::to(&to).into_response();
        }
        (None, None) => Err("sign in first".into()),
    };
    let mut res = match principal {
        // `signin_view` lets a member see only a sign-in of their own.
        Ok(p) if a.manages(&p) || a.member(&p) => {
            req.extensions_mut().insert(p);
            next.run(req).await
        }
        Ok(p) => fail(StatusCode::FORBIDDEN, format!("{} is not a member of any workspace", p.name)).into_response(),
        Err(e) => fail(StatusCode::UNAUTHORIZED, e).into_response(),
    };
    // Another site may not frame it to steer the clicks.
    let h = res.headers_mut();
    h.insert(header::X_FRAME_OPTIONS, header::HeaderValue::from_static("DENY"));
    h.insert(header::CONTENT_SECURITY_POLICY, header::HeaderValue::from_static("frame-ancestors 'none'"));
    res
}

/// The page, its sign-in, and the OAuth redirect target.
pub fn public(admin: Arc<Admin>) -> Router {
    Router::new()
        .route("/admin", get(page))
        .route("/admin/login", get(login))
        .route("/admin/oauth/callback", get(callback))
        .with_state(admin)
}

/// With a login configured, nobody sees the page before signing in.
async fn page(State(a): Adm, headers: HeaderMap, RawQuery(query): RawQuery) -> Response {
    if a.auth.login().is_some() && a.session(&headers).is_none() {
        // Keep the link's query (add=…, signin=…) through the sign-in.
        let mut to = reqwest::Url::parse("http://composer/admin/login").expect("static URL");
        if let Some(q) = query {
            to.query_pairs_mut().append_pair("next", &q);
        }
        let to = to.query().map_or_else(|| to.path().to_string(), |q| format!("{}?{q}", to.path()));
        return Redirect::to(&to).into_response();
    }
    Html(PAGE).into_response()
}

fn callback_url(origin: &str) -> String {
    format!("{}/admin/oauth/callback", origin.trim_end_matches('/'))
}

#[derive(Deserialize)]
struct LoginArgs {
    next: Option<String>,
}

async fn login(State(a): Adm, Query(q): Query<LoginArgs>) -> Response {
    // Only ever a query on /admin, so it cannot send anyone elsewhere.
    let next = q.next.filter(|n| n.len() <= 4096 && !n.contains(['#', '\r', '\n'])).unwrap_or_default();
    let start = async {
        let (l, issuer) = a.auth.login().ok_or_else(|| anyhow::anyhow!("no login in auth.yaml"))?;
        let meta = oauth::discover(issuer).await?;
        let client_secret = match &l.client_secret_env {
            Some(var) => secrets::lookup(var).ok_or_else(|| anyhow::anyhow!("{var} is not set"))?,
            None => String::new(),
        };
        let login = oauth::Login {
            spec: oauth::OAuthSpec {
                credentials: None,
                secret: None,
                auth_url: meta.authorization_endpoint,
                token_url: meta.token_endpoint,
                scopes: l.scopes.clone(),
                resource: None,
                issuer: Some(issuer.to_string()),
            },
            client_id: l.client_id.clone(),
            client_secret,
            redirect: callback_url(a.auth.resource().expect("checked at load")),
            verifier: oauth::random_hex()? + &oauth::random_hex()?,
            owner: None,
            server: String::new(),
        };
        a.remember(login, Target::Page { next })
    };
    match start.await {
        Ok(url) => Redirect::to(&url).into_response(),
        Err(e) => message("Sign-in unavailable", &format!("{e:#}")).into_response(),
    }
}

async fn logout(State(a): Adm, headers: HeaderMap) -> Response {
    if let Some(id) = cookie(&headers, COOKIE) {
        a.sessions.lock().expect("sessions lock").remove(id);
    }
    ([(header::SET_COOKIE, format!("{COOKIE}=; Path=/admin; Max-Age=0; HttpOnly; SameSite=Lax"))], Json(json!({})))
        .into_response()
}

fn message(title: &str, body: &str) -> Html<String> {
    Html(format!(
        "<!doctype html><meta charset=utf-8><title>{t}</title><body style=\"font:16px system-ui;margin:3rem\"><h1>{t}</h1><p>{b}</p><script>window.opener&&window.opener.postMessage('composer-oauth',location.origin)</script>",
        t = escape(title),
        b = escape(body)
    ))
}

#[derive(Deserialize)]
struct DetectArgs {
    #[serde(default)]
    input: String,
    /// A container image the server runs in.
    image: Option<String>,
}

async fn detect_kind(Json(a): Json<DetectArgs>) -> Json<composer_sdk::Detected> {
    Json(registry::drivers::detect(&a.input, a.image.as_deref()).await)
}

/// `who` is the caller: a personal server's sign-in status is theirs.
fn summary(e: &Entry, who: &str) -> Value {
    let tools = e.snapshot();
    let list = tools.as_deref().unwrap_or_default();
    // Each pin check hashes the tool's schema: once per tool.
    let pins: Vec<policy::Pin> = list.iter().map(|t| e.pin_of(t)).collect();
    let count = |pin: policy::Pin| pins.iter().filter(|p| **p == pin).count();
    let mut risk_mix = BTreeMap::<&str, usize>::new();
    for t in list {
        *risk_mix.entry(e.risk_of(&t.name)).or_default() += 1;
    }
    let network = match crate::egress::Policy::of(e.network()) {
        crate::egress::Policy::Learn => "learn",
        crate::egress::Policy::Allow(l) if l.is_empty() => "none",
        crate::egress::Policy::Allow(_) => "list",
    };
    json!({
        // Tools per risk class, and how far its network is confined.
        "riskMix": risk_mix,
        "networkMode": network,
        "name": e.name,
        "namespace": e.namespace,
        "kind": e.kind(),
        "version": *e.version.read().expect("version lock"),
        "connected": tools.is_ok(),
        "error": tools.as_ref().err(),
        // The last thing it printed when `who` started it, if it is down.
        "lastOutput": tools.is_err().then(|| e.output_of(who).tail(1)).filter(|t| !t.is_empty()),
        "tools": list.len(),
        "unpinned": count(policy::Pin::Unpinned),
        "changed": count(policy::Pin::Changed),
        "unclassified": list.iter().filter(|t| e.risk_of(&t.name) == "unclassified").count(),
        "missing": e.missing_secrets(Some(who)),
        "signIn": e.sign_in_expired(Some(who)),
        // Each person signs in with their own credentials.
        "personal": e.personal,
        // How the page groups it: `private` (each person's own sign-in), `shared` (one set of
        // credentials, given to several workspaces), `workspace` (one set, for one workspace).
        "category": category(e),
        // In the catalog, for approvers of any workspace to enable there.
        "offered": e.offered,
        // Set up by a full manager: it may read global values and the Composer's environment.
        "trusted": e.trusted,
        // Its data may reach another server's writes only along an allowed flow.
        "fenced": e.fenced,
        "workspaces": e.workspaces,
        // A sign-in this page can redo (stored in the secret store, not a file).
        "oauth": e.oauth_spec().is_some_and(|o| o.secret.is_some()),
        // Signs in through an adapter (a browser on the server), and which one.
        "signinAdapter": e.signin.as_ref().map(|s| s.adapter.clone()),
        // How to get its sign-in secret by hand, for the paste box.
        "loginHelp": registry::Registry::login_help(e),
        "secretNames": e.secret_names().collect::<Vec<_>>(),
        // Kept in git: only git changes its manifest (tags, risk).
        "inGit": e.source.in_git(),
        "tags": e.server_tags(),
        "toolTags": e.tool_tag_map(),
        "note": e.note(),
        "limits": *e.limits.read().expect("limits lock"),
        // Tags set here, which replace the manifest's.
        "retagged": e.retag.read().expect("retag lock").is_some(),
    })
}

fn detail(e: &Entry, who: &str) -> Value {
    let mut v = summary(e, who);
    // Why it is down, with what it printed when `who` started it: no other person's.
    if let Err(reason) = e.snapshot() {
        v["error"] = json!(e.output_of(who).explain(&reason, composer_extensions::probe::TAIL));
    }
    // What it runs, for deciding whether to trust it.
    v["runs"] = e.runs();
    v["toolList"] = e
        .snapshot()
        .unwrap_or_default()
        .iter()
        .map(|t| {
            json!({
                "name": t.name,
                "description": t.description,
                "risk": e.risk_of(&t.name),
                "suggested": policy::suggest(t),
                "pin": e.pin_of(t).as_str(),
                // Every tag it is found by (its own, the server's, risk, capabilities).
                "tags": e.tags_of(&t.name),
            })
        })
        .collect();
    v
}

/// Where the Servers page files `e`: personal credentials are private whatever they are given
/// to; shared ones are `shared` when several workspaces have them, else the workspace's own.
fn category(e: &Entry) -> &'static str {
    if e.personal {
        return "private";
    }
    if e.workspaces.len() > 1 {
        return "shared";
    }
    "workspace"
}

/// What a member of the workspace may know of a server they do not manage: no error text, no
/// settings, and only the workspaces they approve in.
fn member_view(a: &Admin, p: &Principal, e: &Entry) -> Value {
    let full = summary(e, &p.name);
    let mut view = json!({"managed": false});
    for key in ["name", "kind", "personal", "category", "offered", "connected", "tools", "tags", "riskMix"] {
        view[key] = full[key].clone();
    }
    let mine = a.approves(p);
    view["workspaces"] = json!(e.workspaces.iter().filter(|w| mine.contains(w)).collect::<Vec<_>>());
    view
}

/// `e` as `p` sees it in the list for `workspace` (everything they manage when none is named),
/// or None when it is not theirs to see.
fn listing(a: &Admin, p: &Principal, e: &Entry, workspace: Option<&str>) -> Option<Value> {
    if workspace.is_some_and(|w| !e.granted(w)) {
        return None;
    }
    if a.manages_server(p, e) {
        return Some(summary(e, &p.name));
    }
    workspace.map(|_| member_view(a, p, e))
}

/// The servers of `workspace`, each with its category. One the caller does not manage but their
/// workspace has (an offered server they switched on, one an administrator gave it) is listed
/// read-only.
async fn servers(State(a): Adm, Extension(p): Who, Query(q): Query<InWorkspace>) -> Reply {
    let workspace = if q.workspace.is_some() { Some(q.managed(&a, &p)?) } else { None };
    let list: Vec<Value> =
        a.registry.entries().iter().filter_map(|e| listing(&a, &p, e, workspace.as_deref())).collect();
    Ok(Json(Value::Array(list)))
}

/// Who is signed in, and the personal servers of their workspaces with their own status.
async fn me(State(a): Adm, Extension(p): Who) -> Json<Value> {
    let workspaces = a.auth.workspaces_of(&p);
    let personal: Vec<Value> = a
        .registry
        .entries()
        .iter()
        .filter(|e| e.personal && workspaces.iter().any(|w| e.granted(w)))
        .map(|e| {
            let mut v = summary(e, &p.name);
            // Their own workspaces only: an offered server is in others' too.
            v["workspaces"] = json!(e.workspaces.iter().filter(|w| workspaces.contains(w)).collect::<Vec<_>>());
            // The values a person enters by hand: everything but an OAuth grant.
            let oauth = e.oauth_spec().and_then(|o| o.secret.clone());
            v["secrets"] = json!(e.secret_names().filter(|n| Some(*n) != oauth.as_deref()).collect::<Vec<_>>());
            v
        })
        .collect();
    // What the page's workspace selector offers: every workspace to a manager, else those they
    // hold a role in, each with the part they play there.
    let reach = if a.manages(&p) { a.auth.workspace_names() } else { workspaces.clone() };
    let choices: Vec<Value> = reach
        .iter()
        .map(|w| {
            let approver = a.manages(&p) || a.auth.resolve(&p, w).is_some_and(|r| r.can("approve"));
            json!({"name": w, "role": if approver { "approver" } else { "member" }})
        })
        .collect();
    // Approvers choose among every workspace when sharing a server; a member sees their own.
    let all = if a.manages(&p) { a.auth.workspace_names() } else { workspaces };
    Json(json!({
        "name": p.name, "avatar": p.email.as_deref().map(crate::auth::avatar),
        "approver": a.manages(&p), "admin": a.auth.is_admin(&p), "personal": personal, "workspaces": all,
        // Where they add and manage servers, tags, flows and scripts.
        "manages": a.approves(&p),
        // The selector's options, and the one to open in: their own, not the first by name.
        "choices": choices, "home": a.auth.home_of(&p),
    }))
}

/// Only an organization admin changes workspaces and members.
fn require_admin(a: &Admin, p: &Principal) -> Result<(), Failed> {
    if a.auth.is_admin(p) {
        Ok(())
    } else {
        Err(fail(StatusCode::FORBIDDEN, format!("{} is not an organization admin", p.name)))
    }
}

/// The organization: its admins, each workspace with its members and servers, and the people
/// who signed in with their roles and their own sign-ins (names only, never values).
async fn org(State(a): Adm, Extension(p): Who) -> Reply {
    require_admin(&a, &p)?;
    let entries = a.registry.entries();
    let workspaces: Vec<Value> = a
        .auth
        .workspace_names()
        .into_iter()
        .map(|w| {
            let members: Vec<Value> = a
                .auth
                .members(&w)
                .unwrap_or_default()
                .iter()
                .map(|m| {
                    let mut v = json!(m);
                    v["fromConfig"] = json!(a.auth.in_config(&w, m));
                    v
                })
                .collect();
            let servers: Vec<Value> = entries
                .iter()
                .filter(|e| e.granted(&w))
                .map(|e| json!({"name": e.name, "personal": e.personal}))
                .collect();
            json!({
                "name": w, "title": a.auth.workspace_title(&w), "fromConfig": a.auth.workspace_in_config(&w),
                "members": members, "servers": servers,
            })
        })
        .collect();
    let people: Vec<Value> = a
        .auth
        .people()
        .into_iter()
        .map(|(who, seen, avatar)| {
            let roles: Vec<Value> = a
                .auth
                .workspace_names()
                .iter()
                .filter_map(|w| a.auth.resolve(&who, w).filter(|r| !r.scopes.is_empty()))
                .map(|r| json!({"workspace": r.workspace, "scopes": r.scopes}))
                .collect();
            let own = a.secrets.personal_names(&who.name).unwrap_or_default();
            let signed_in: Vec<&str> = entries
                .iter()
                .filter(|e| {
                    e.personal && e.secret_names().any(|n| own.iter().any(|(o, _)| *o == secrets::scoped(&e.name, n)))
                })
                .map(|e| e.name.as_str())
                .collect();
            json!({
                "name": who.name, "avatar": avatar, "groups": who.groups, "lastSeen": seen,
                "admin": a.auth.is_admin(&who), "workspaces": roles, "signedIn": signed_in,
            })
        })
        .collect();
    Ok(Json(json!({"admins": a.auth.admins(), "workspaces": workspaces, "people": people})))
}

#[derive(Deserialize)]
struct NewWorkspace {
    name: String,
}

async fn create_workspace(State(a): Adm, Extension(p): Who, Json(w): Json<NewWorkspace>) -> Reply {
    require_admin(&a, &p)?;
    a.auth.create_workspace(&w.name, &p.name).map_err(|e| fail(StatusCode::BAD_REQUEST, e))?;
    Ok(Json(json!({"created": w.name})))
}

#[derive(Deserialize)]
struct Title {
    title: String,
}

/// Sets a workspace's display name; its name stays, since everything it keeps is keyed on it.
async fn rename_workspace(State(a): Adm, Extension(p): Who, Path(name): Path<String>, Json(t): Json<Title>) -> Reply {
    require_admin(&a, &p)?;
    a.auth.rename_workspace(&name, &t.title, &p.name).map_err(|e| fail(StatusCode::BAD_REQUEST, e))?;
    Ok(Json(json!({"name": name, "title": a.auth.workspace_title(&name)})))
}

async fn delete_workspace(State(a): Adm, Extension(p): Who, Path(name): Path<String>) -> Reply {
    require_admin(&a, &p)?;
    a.auth.delete_workspace(&name).map_err(|e| fail(StatusCode::BAD_REQUEST, e))?;
    Ok(Json(json!({"deleted": name})))
}

async fn add_member(
    State(a): Adm,
    Extension(p): Who,
    Path(name): Path<String>,
    Json(m): Json<crate::auth::Member>,
) -> Reply {
    require_admin(&a, &p)?;
    a.auth.add_member(&name, m, &p.name).map_err(|e| fail(StatusCode::BAD_REQUEST, e))?;
    Ok(Json(json!({"members": a.auth.members(&name)})))
}

async fn remove_member(
    State(a): Adm,
    Extension(p): Who,
    Path(name): Path<String>,
    Json(m): Json<crate::auth::Member>,
) -> Reply {
    require_admin(&a, &p)?;
    a.auth.remove_member(&name, &m, &p.name).map_err(|e| fail(StatusCode::BAD_REQUEST, e))?;
    Ok(Json(json!({"members": a.auth.members(&name)})))
}

/// `name`, if `p` may sign in to it: an approver a shared one they manage, a member a personal one granted
/// to one of their workspaces. Also whose credentials that sign-in sets.
fn sign_in_target(a: &Admin, name: &str, p: &Principal) -> Result<(Arc<Entry>, Option<String>), Failed> {
    let e = entry(a, name)?;
    if e.personal {
        let granted = a.manages(p) || a.auth.workspaces_of(p).iter().any(|w| e.granted(w));
        return if granted {
            Ok((e, Some(p.name.clone())))
        } else {
            Err(fail(StatusCode::NOT_FOUND, format!("no server {name}")))
        };
    }
    if a.manages_server(p, &e) {
        Ok((e, None))
    } else {
        Err(fail(StatusCode::FORBIDDEN, format!("{name} is shared: only an approver signs it in")))
    }
}

fn entry(a: &Admin, name: &str) -> Result<Arc<Entry>, (StatusCode, Json<Value>)> {
    a.registry
        .entries()
        .into_iter()
        .find(|e| e.name == name)
        .ok_or_else(|| fail(StatusCode::NOT_FOUND, format!("no server {name}")))
}

/// `entry`, if `p` manages it; one shared beyond their workspaces is not there for them.
fn managed(a: &Admin, name: &str, p: &Principal) -> Result<Arc<Entry>, Failed> {
    let e = entry(a, name)?;
    if a.manages_server(p, &e) { Ok(e) } else { Err(fail(StatusCode::NOT_FOUND, format!("no server {name}"))) }
}

async fn server(State(a): Adm, Extension(p): Who, Path(name): Path<String>) -> Reply {
    Ok(Json(with_network(&a, &*managed(&a, &name, &p)?, &p)))
}

/// How `name` started and what it printed, as the caller's own starts: on a personal server
/// each person reads only theirs. Redacted when stored.
async fn server_log(State(a): Adm, Extension(p): Who, Path(name): Path<String>) -> Reply {
    let output = managed(&a, &name, &p)?.output_of(&p.name);
    Ok(Json(json!({"attempts": output.attempts(), "lines": output.lines()})))
}

/// Whose connection a call by the caller uses: their own on a personal server, else the shared one.
fn warm_key(e: &Entry, p: &Principal) -> String {
    if e.personal { p.name.clone() } else { String::new() }
}

/// Whether the connection the caller's calls use is up, and for how long it has been idle.
async fn server_warm(State(a): Adm, Extension(p): Who, Path(name): Path<String>) -> Reply {
    let e = managed(&a, &name, &p)?;
    let key = warm_key(&e, &p);
    let up = e.warm_now().await.into_iter().find(|(who, _)| *who == key);
    Ok(Json(json!({"up": up.is_some(), "idleSecs": up.map(|(_, idle)| idle), "personal": e.personal})))
}

/// Starts it now, so the next run finds it up.
async fn start_warm(State(a): Adm, Extension(p): Who, Path(name): Path<String>) -> Reply {
    let e = managed(&a, &name, &p)?;
    e.warm(Some(&p.name)).await.map_err(|err| fail(StatusCode::BAD_GATEWAY, err))?;
    server_warm(State(a), Extension(p), Path(name)).await
}

/// Stops it (the next call starts it again). The shared connection of a server is every
/// member's, so only a full manager stops that; a personal one is the caller's own.
async fn stop_warm(State(a): Adm, Extension(p): Who, Path(name): Path<String>) -> Reply {
    let e = managed(&a, &name, &p)?;
    if !e.personal && !a.manages(&p) {
        return Err(fail(StatusCode::FORBIDDEN, format!("{name} is shared: only a full manager stops it")));
    }
    e.cool(Some(&p.name)).await.map_err(|err| fail(StatusCode::BAD_REQUEST, err))?;
    server_warm(State(a), Extension(p), Path(name)).await
}

/// `detail` plus where the server's processes went: its policy, the hosts seen, the list that
/// would allow them.
fn with_network(a: &Admin, e: &Entry, p: &Principal) -> Value {
    let mut v = detail(e, &p.name);
    if let Ok(store) = a.registry.store() {
        v["network"] = crate::egress::report(store.as_ref(), &e.name, e.network(), &e.lan, a.manages(p));
    }
    v
}

/// Every server's network report, for the page's Network view in one request.
async fn network(State(a): Adm, Extension(p): Who, Query(q): Query<InWorkspace>) -> Reply {
    let workspace = if q.workspace.is_some() { Some(q.managed(&a, &p)?) } else { None };
    let store = a.registry.store().map_err(|e| fail(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let reports: Vec<Value> = a
        .registry
        .entries()
        .iter()
        .filter(|e| workspace.as_deref().is_none_or(|w| e.granted(w)))
        .map(|e| json!({"name": e.name, "network": crate::egress::report(store.as_ref(), &e.name, e.network(), &e.lan, a.manages(&p))}))
        .collect();
    Ok(Json(json!(reports)))
}

#[derive(Deserialize)]
struct ServerNetwork {
    /// A list of hosts, `none` or `learn`; null for the deployment's default.
    network: Option<crate::egress::NetworkSpec>,
}

async fn server_network(
    State(a): Adm,
    Extension(p): Who,
    Path(name): Path<String>,
    Json(n): Json<ServerNetwork>,
) -> Reply {
    let e = managed(&a, &name, &p)?;
    let bad = |err: String| fail(StatusCode::BAD_REQUEST, err);
    if let Some(spec) = &n.network {
        spec.check().map_err(bad)?;
    }
    if e.source.in_git() {
        let yaml = serde_norway::to_string(&json!({"network": n.network})).unwrap_or_default();
        return Err(fail(
            StatusCode::CONFLICT,
            format!("{name} is kept in git: add under `upstream:` in its manifest:\n{yaml}"),
        ));
    }
    let io = |err: anyhow::Error| bad(format!("{err:#}"));
    let mut plugin =
        a.registry.stored(&name).map_err(io)?.ok_or_else(|| io(anyhow::anyhow!("{name} is not stored")))?;
    match &n.network {
        Some(spec) => plugin.manifest["upstream"]["network"] = json!(spec),
        None => {
            if let Some(u) = plugin.manifest["upstream"].as_object_mut() {
                u.remove("network");
            }
        }
    }
    // Egress someone else chose, on a server that holds the host's values, would carry them
    // out: after a workspace approver's change it reads its own and its workspace's only.
    if !a.manages(&p) {
        plugin.manifest["trusted"] = json!(false);
    }
    // Private hosts are for a full manager to allow: after anyone else's change there are none.
    if !a.manages(&p) {
        plugin.manifest["lan"] = json!([]);
    }
    let e = a.registry.save(plugin).await.map_err(io)?;
    Ok(Json(with_network(&a, &e, &p)))
}

#[derive(Deserialize)]
struct ServerLan {
    /// Hosts like a `network:` list's: the private ones it may reach.
    lan: Vec<String>,
}

/// Sets the private hosts a server may reach: a full manager's call, after seeing what it runs.
async fn server_lan(State(a): Adm, Extension(p): Who, Path(name): Path<String>, Json(l): Json<ServerLan>) -> Reply {
    if !a.manages(&p) {
        return Err(fail(StatusCode::FORBIDDEN, "only a full manager lets a server reach the private network"));
    }
    let e = entry(&a, &name)?;
    crate::egress::check_lan(&l.lan).map_err(|err| fail(StatusCode::BAD_REQUEST, err))?;
    if e.source.in_git() {
        let yaml = serde_norway::to_string(&json!({"lan": l.lan})).unwrap_or_default();
        return Err(fail(StatusCode::CONFLICT, format!("{name} is kept in git: add to its manifest:\n{yaml}")));
    }
    let bad = |err: anyhow::Error| fail(StatusCode::BAD_REQUEST, format!("{err:#}"));
    let _held = a.catalog.lock().await;
    let mut plugin =
        a.registry.stored(&name).map_err(bad)?.ok_or_else(|| bad(anyhow::anyhow!("{name} is not stored")))?;
    plugin.manifest["lan"] = json!(l.lan);
    let fresh = a.registry.save(plugin).await.map_err(bad)?;
    tracing::info!("{} lets {name} reach {:?}", p.name, l.lan);
    Ok(Json(with_network(&a, &fresh, &p)))
}

/// Changes who a server is for. Switching between shared and personal credentials deletes the
/// values of the old kind, so neither a shared key nor anyone's own reaches the other side.
async fn server_access(
    State(a): Adm,
    Extension(p): Who,
    Path(name): Path<String>,
    Json(mut access): Json<Access>,
) -> Reply {
    let e = managed(&a, &name, &p)?;
    access.check(&a, &p)?;
    // The catalog changes workspaces too: one change at a time.
    let _held = a.catalog.lock().await;
    if e.source.in_git() {
        return Err(fail(
            StatusCode::CONFLICT,
            format!("{name} is kept in git: set `workspaces:` and `credentials:` in its manifest"),
        ));
    }
    let bad = |err: anyhow::Error| fail(StatusCode::BAD_REQUEST, format!("{err:#}"));
    let mut plugin =
        a.registry.stored(&name).map_err(bad)?.ok_or_else(|| bad(anyhow::anyhow!("{name} is not stored")))?;
    access.apply(&mut plugin.manifest);
    let fresh = a.registry.save(plugin).await.map_err(bad)?;
    if fresh.personal != e.personal {
        forget_values(&a, &e);
    }
    Ok(Json(with_network(&a, &fresh, &p)))
}

#[derive(Deserialize)]
struct Offered {
    offered: bool,
}

/// Puts a server in the catalog, or takes it out. Only a personal one: a shared one would hand
/// its keys to every workspace that enables it.
async fn server_offered(State(a): Adm, Extension(p): Who, Path(name): Path<String>, Json(o): Json<Offered>) -> Reply {
    let e = entry(&a, &name)?;
    if !e.personal && o.offered {
        return Err(fail(
            StatusCode::BAD_REQUEST,
            format!("{name} has shared credentials: only a personal server is offered"),
        ));
    }
    if e.source.in_git() {
        return Err(fail(StatusCode::CONFLICT, format!("{name} is kept in git: set `offered:` in its manifest")));
    }
    let bad = |err: anyhow::Error| fail(StatusCode::BAD_REQUEST, format!("{err:#}"));
    let _held = a.catalog.lock().await;
    let mut plugin =
        a.registry.stored(&name).map_err(bad)?.ok_or_else(|| bad(anyhow::anyhow!("{name} is not stored")))?;
    plugin.manifest["offered"] = json!(o.offered);
    let fresh = a.registry.save(plugin).await.map_err(bad)?;
    Ok(Json(with_network(&a, &fresh, &p)))
}

#[derive(Deserialize)]
struct Trusted {
    trusted: bool,
}

/// Lets a server read global values and the Composer's environment, or stops it. A full
/// manager's deliberate call, after seeing what it runs (`detail` shows its upstream).
async fn server_trust(State(a): Adm, Extension(p): Who, Path(name): Path<String>, Json(t): Json<Trusted>) -> Reply {
    let e = entry(&a, &name)?;
    if e.source.in_git() {
        return Err(fail(StatusCode::CONFLICT, format!("{name} is kept in git: git is trusted")));
    }
    let bad = |err: anyhow::Error| fail(StatusCode::BAD_REQUEST, format!("{err:#}"));
    let _held = a.catalog.lock().await;
    let mut plugin =
        a.registry.stored(&name).map_err(bad)?.ok_or_else(|| bad(anyhow::anyhow!("{name} is not stored")))?;
    plugin.manifest["trusted"] = json!(t.trusted);
    let fresh = a.registry.save(plugin).await.map_err(bad)?;
    tracing::info!("{} {} {name}", p.name, if t.trusted { "trusted" } else { "untrusted" });
    Ok(Json(with_network(&a, &fresh, &p)))
}

#[derive(Deserialize)]
struct Fenced {
    fenced: bool,
}

/// Fences a server's data behind flows, or lets it exchange data freely again.
async fn server_fence(State(a): Adm, Extension(p): Who, Path(name): Path<String>, Json(f): Json<Fenced>) -> Reply {
    let e = entry(&a, &name)?;
    if e.source.in_git() {
        return Err(fail(StatusCode::CONFLICT, format!("{name} is kept in git: set fenced: in its manifest")));
    }
    let bad = |err: anyhow::Error| fail(StatusCode::BAD_REQUEST, format!("{err:#}"));
    let _held = a.catalog.lock().await;
    let mut plugin =
        a.registry.stored(&name).map_err(bad)?.ok_or_else(|| bad(anyhow::anyhow!("{name} is not stored")))?;
    plugin.manifest["fenced"] = json!(f.fenced);
    let fresh = a.registry.save(plugin).await.map_err(bad)?;
    tracing::info!("{} {} {name}", p.name, if f.fenced { "fenced" } else { "unfenced" });
    Ok(Json(with_network(&a, &fresh, &p)))
}

/// Stops `name` reading global values and the Composer's environment: someone else than a full
/// manager steered it. Holds the edit lock.
async fn untrust(a: &Admin, name: &str) -> Result<(), Failed> {
    let bad = |err: anyhow::Error| fail(StatusCode::BAD_REQUEST, format!("{err:#}"));
    let _held = a.catalog.lock().await;
    let mut plugin =
        a.registry.stored(name).map_err(bad)?.ok_or_else(|| bad(anyhow::anyhow!("{name} is not stored")))?;
    plugin.manifest["trusted"] = json!(false);
    plugin.manifest["lan"] = json!([]);
    a.registry.save(plugin).await.map_err(bad)?;
    Ok(())
}

/// The offered servers, for an approver of `workspace` to enable there: what each does and how
/// risky its tools are, never its values or the other workspaces that use it.
async fn catalog(State(a): Adm, Extension(p): Who, Query(q): Query<InWorkspace>) -> Reply {
    let ws = q.managed(&a, &p)?;
    let list: Vec<Value> = a
        .registry
        .entries()
        .iter()
        .filter(|e| e.offered)
        .map(|e| {
            let tools: Vec<Value> = e
                .snapshot()
                .unwrap_or_default()
                .iter()
                .map(|t| json!({"name": t.name, "description": t.description, "risk": e.risk_of(&t.name)}))
                .collect();
            json!({"name": e.name, "kind": e.kind(), "tags": e.server_tags(), "tools": tools, "enabled": e.granted(&ws)})
        })
        .collect();
    Ok(Json(json!({"workspace": ws, "servers": list})))
}

#[derive(Deserialize)]
struct Enabled {
    enabled: bool,
}

/// Enables an offered server in `workspace`, or disables it there: adds or removes that
/// workspace alone. It gives no say over the server; its members sign in with their own keys.
async fn catalog_enable(
    State(a): Adm,
    Extension(p): Who,
    Path(name): Path<String>,
    Query(q): Query<InWorkspace>,
    Json(b): Json<Enabled>,
) -> Reply {
    let ws = q.managed(&a, &p)?;
    // Checked under the lock: an admin may take it out of the catalog meanwhile.
    let _held = a.catalog.lock().await;
    let missing = || fail(StatusCode::NOT_FOUND, format!("no offered server {name}"));
    let e = entry(&a, &name).ok().filter(|e| e.offered).ok_or_else(missing)?;
    if e.source.in_git() {
        return Err(fail(StatusCode::CONFLICT, format!("{name} is kept in git: add {ws} to its `workspaces:` there")));
    }
    let bad = |err: anyhow::Error| fail(StatusCode::BAD_REQUEST, format!("{err:#}"));
    let mut plugin =
        a.registry.stored(&name).map_err(bad)?.ok_or_else(|| bad(anyhow::anyhow!("{name} is not stored")))?;
    let mut workspaces: Vec<String> = serde_json::from_value(plugin.manifest["workspaces"].clone())
        .unwrap_or_else(|_| vec![crate::auth::DEFAULT_WORKSPACE.into()]);
    workspaces.retain(|w| *w != ws);
    if b.enabled {
        workspaces.push(ws.clone());
    }
    plugin.manifest["workspaces"] = json!(workspaces);
    let fresh = a.registry.save(plugin).await.map_err(bad)?;
    Ok(Json(json!({"name": name, "workspace": ws, "enabled": fresh.granted(&ws)})))
}

/// Deletes the values `old` read as it was, shared or everyone's own: it no longer reads them so.
fn forget_values(a: &Admin, old: &Entry) {
    for name in old.reads() {
        let name = secrets::scoped(&old.name, &name);
        let gone =
            if old.personal { a.secrets.delete_personal_everywhere(&name) } else { a.secrets.delete(&name).map(drop) };
        if let Err(err) = gone {
            tracing::warn!("{}: deleting {name}: {err}", old.name);
        }
    }
}

#[derive(Deserialize)]
struct AddServer {
    name: String,
    /// The `upstream` that detection returned; only its location fields are used.
    upstream: Value,
    /// API key or bearer token, for URL kinds.
    token: Option<String>,
    /// Variables for a stdio server, stored as secrets. An empty value declares the name only:
    /// a sign-in, or the admin page's paste box, sets it later.
    #[serde(default)]
    env: BTreeMap<String, String>,
    /// How a person signs in through an adapter (`signin:` of a manifest).
    signin: Option<Value>,
    oauth: Option<OAuthStart>,
    /// Replace the connection of an existing server, keeping its risk map and other settings.
    #[serde(default)]
    replace: bool,
    /// Who it is for; no default, the adder always chooses.
    #[serde(flatten)]
    access: Access,
}

/// Who a server is for, which the admin chooses when adding it and may change later.
#[derive(Deserialize, Clone)]
struct Access {
    /// Each member signs in with their own credentials (the token, variables or sign-in given
    /// when adding are the adder's own); false: one set, shared by its workspaces.
    personal: bool,
    /// The workspaces that see and call it; no other does.
    workspaces: Vec<String>,
    /// Set up by a full manager. Never from the request: `check` notes who sets it up, and
    /// `apply` only ever lowers a server's trust with it.
    #[serde(skip)]
    trusted: bool,
}

impl Access {
    /// Every workspace named exists, there is at least one, and `p` manages them all. Notes
    /// whether `p` is a full manager: a server a workspace approver sets up runs what they
    /// chose, so it never reads the host's values.
    fn check(&mut self, a: &Admin, p: &Principal) -> Result<(), Failed> {
        self.trusted = a.manages(p);
        let known = a.auth.workspace_names();
        if self.workspaces.is_empty() {
            return Err(fail(StatusCode::BAD_REQUEST, "choose the workspaces it is shared with"));
        }
        if let Some(w) = self.workspaces.iter().find(|w| !known.contains(w)) {
            return Err(fail(StatusCode::BAD_REQUEST, format!("no workspace {w}")));
        }
        if !a.may_manage(p, &self.workspaces) {
            return Err(fail(
                StatusCode::FORBIDDEN,
                format!("{} approves in only {}", p.name, a.approves(p).join(", ")),
            ));
        }
        Ok(())
    }

    /// A change by someone else than a full manager untrusts the server; a full manager's
    /// change leaves it as it was (trust is given only by `server_trust`). A new server is
    /// trusted when a full manager adds it: they chose what it runs.
    fn apply(&self, manifest: &mut Value) {
        manifest["trusted"] = json!(manifest["trusted"].as_bool().unwrap_or(true) && self.trusted);
        // Private hosts: a full manager's change keeps them (a new server has none), anyone
        // else's clears them.
        if !self.trusted || !manifest["lan"].is_array() {
            manifest["lan"] = json!([]);
        }
        manifest["workspaces"] = json!(self.workspaces);
        manifest["credentials"] = json!(if self.personal { "personal" } else { "shared" });
    }
}

#[derive(Deserialize)]
struct OAuthStart {
    authorization_server: String,
    /// The page's origin; the callback is under it.
    origin: String,
    #[serde(default)]
    scopes: Vec<String>,
    resource: Option<String>,
    /// For servers without dynamic registration.
    client_id: Option<String>,
    client_secret: Option<String>,
}

/// `todo-work` -> `TODO_WORK`, the prefix of secrets this server owns.
fn secret_prefix(name: &str) -> String {
    name.to_ascii_uppercase().replace('-', "_")
}

fn check_plugin_name(name: &str) -> Result<(), String> {
    let ok = (1..=40).contains(&name.len())
        && name.starts_with(|c: char| c.is_ascii_lowercase())
        && name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
    if !ok {
        return Err(format!("name {name:?} must be lowercase letters, digits and dashes, starting with a letter"));
    }
    if registry::RESERVED.contains(&registry::namespace(name).as_str()) {
        return Err(format!("{name} is a built-in namespace"));
    }
    Ok(())
}

/// Keeps only the fields that say where the server is; credentials are set here, not by the page.
fn location(upstream: &Value) -> Result<serde_json::Map<String, Value>, String> {
    let mut out = serde_json::Map::new();
    for k in ["url", "transport", "command", "args", "openapi", "image", "login"] {
        if let Some(v) = upstream.get(k).filter(|v| !v.is_null()) {
            out.insert(k.into(), v.clone());
        }
    }
    if let Some(login) = out.get("login") {
        serde_json::from_value::<registry::LoginSpec>(login.clone()).map_err(|e| format!("login: {e}"))?;
    }
    // An image may bring its own entrypoint instead of a command.
    let located = ["url", "command", "openapi"].iter().filter(|k| out.contains_key(**k)).count();
    if located > 1 || (located == 0 && !out.contains_key("image")) {
        return Err("upstream needs exactly one of url, command or openapi (or an image with an entrypoint)".into());
    }
    Ok(out)
}

/// The name is free for `who`, or theirs to replace (`replace`): the server already there when
/// it is. Checked again with the edit lock held, where the server is written.
fn may_install(a: &Admin, who: &Principal, name: &str, replace: bool) -> Result<Option<Arc<Entry>>, String> {
    match a.registry.entries().into_iter().find(|e| e.name == name) {
        // Names are global: one taken beyond the caller's workspaces is only taken, never replaced,
        // and not said to exist.
        Some(e) if !replace || !a.manages_server(who, &e) => Err(format!("the name {name} is not available")),
        found => Ok(found),
    }
}

async fn add_server(State(a): Adm, Extension(p): Who, Json(mut req): Json<AddServer>) -> Reply {
    let bad = |e: String| fail(StatusCode::BAD_REQUEST, e);
    check_plugin_name(&req.name).map_err(bad)?;
    may_install(&a, &p, &req.name, req.replace).map_err(|e| fail(StatusCode::CONFLICT, e))?;
    let mut upstream = location(&req.upstream).map_err(bad)?;
    let prefix = secret_prefix(&req.name);
    let needs_store = req.token.is_some() || req.env.values().any(|v| !v.is_empty()) || req.oauth.is_some();
    if needs_store && !a.secrets.can_store() {
        return Err(bad("the server has no COMPOSER_SECRET_KEY, so it cannot keep keys; set one and restart".into()));
    }
    for k in req.env.keys() {
        secrets::check_name(k).map_err(bad)?;
    }
    req.access.check(&a, &p)?;
    let token = req.token.as_deref().map(str::trim).filter(|t| !t.is_empty());
    let token_var = format!("{prefix}_TOKEN");
    // Its own values, written with it once it may be: no other server reads them.
    let mut values: Vec<(String, String)> =
        req.env.iter().filter(|(_, v)| !v.is_empty()).map(|(k, v)| (k.clone(), v.clone())).collect();
    if let Some(token) = token {
        values.push((token_var.clone(), token.to_string()));
        upstream.insert("token_env".into(), json!(token_var));
    }
    if let Some(s) = &req.signin {
        serde_json::from_value::<crate::signin::SigninSpec>(s.clone()).map_err(|e| bad(format!("signin: {e}")))?;
    }
    if !req.env.is_empty() {
        upstream.insert("env".into(), json!(req.env.keys().collect::<Vec<_>>()));
    }
    let owner = req.access.personal.then(|| p.name.clone());
    let adding = Adding {
        name: req.name,
        upstream: Value::Object(upstream),
        signin: req.signin,
        replace: req.replace,
        access: req.access,
        owner: owner.clone(),
        values,
        who: p.clone(),
    };
    if let Some(o) = req.oauth {
        let url = start_login(&a, o, Target::Add(Box::new(adding)), owner)
            .await
            .map_err(|e| fail(StatusCode::BAD_GATEWAY, format!("{e:#}")))?;
        return Ok(Json(json!({"authorize": url})));
    }
    let _held = a.catalog.lock().await;
    let e = install(&a, adding).await.map_err(|e| bad(format!("{e:#}")))?;
    Ok(Json(detail(&e, &p.name)))
}

async fn start_login(a: &Admin, o: OAuthStart, target: Target, owner: Option<String>) -> anyhow::Result<String> {
    let Target::Add(adding) = &target else { anyhow::bail!("start_login adds a server") };
    let name = &adding.name;
    let meta = oauth::discover(&o.authorization_server).await?;
    let redirect = callback_url(&o.origin);
    let (client_id, client_secret) = match (o.client_id.filter(|c| !c.is_empty()), &meta.registration_endpoint) {
        (Some(id), _) => (id, o.client_secret.unwrap_or_default()),
        (None, Some(endpoint)) => oauth::register(endpoint, &redirect).await?,
        (None, None) => anyhow::bail!(
            "{} has no dynamic client registration; create a client with redirect URI {redirect} and enter its id",
            o.authorization_server
        ),
    };
    let login = oauth::Login {
        spec: oauth::OAuthSpec {
            credentials: None,
            secret: Some(format!("OAUTH_{}", secret_prefix(name))),
            scopes: meta.login_scopes(o.scopes),
            auth_url: meta.authorization_endpoint,
            token_url: meta.token_endpoint,
            resource: o.resource,
            issuer: Some(o.authorization_server),
        },
        client_id,
        client_secret,
        redirect,
        verifier: oauth::random_hex()? + &oauth::random_hex()?,
        owner,
        server: name.clone(),
    };
    a.remember(login, target)
}

#[derive(Deserialize)]
struct Again {
    origin: String,
}

/// A new sign-in for a server whose grant stopped working. Reuses its client when it was
/// registered for this page's callback; otherwise registers a new one.
async fn sign_in_again(State(a): Adm, Extension(p): Who, Path(name): Path<String>, Json(r): Json<Again>) -> Reply {
    let (e, owner) = sign_in_target(&a, &name, &p)?;
    let mut spec = e
        .oauth_spec()
        .filter(|o| o.secret.is_some())
        .cloned()
        .ok_or_else(|| fail(StatusCode::BAD_REQUEST, format!("{name} does not sign in from this page")))?;
    let start = async {
        let redirect = callback_url(&r.origin);
        // Signing in again keeps the server's current scopes, including the one that yields a refresh token.
        let meta = match spec.issuer.as_deref() {
            Some(issuer) => Some(oauth::discover(issuer).await?),
            None => None,
        };
        if let Some(meta) = &meta {
            spec.scopes = meta.login_scopes(std::mem::take(&mut spec.scopes));
        }
        // Someone's own client, else the one kept for everyone when the server was added.
        let stored = oauth::load(&spec, &name, owner.as_deref()).or_else(|_| oauth::load(&spec, &name, None));
        let (client_id, client_secret) = match stored.ok().filter(|s| s.redirect == redirect) {
            Some(s) => (s.client_id, s.client_secret),
            None => {
                let issuer = spec
                    .issuer
                    .as_deref()
                    .ok_or_else(|| anyhow::anyhow!("{name} has no client for {redirect}; add it again with replace"))?;
                let endpoint = meta.and_then(|m| m.registration_endpoint).ok_or_else(|| {
                    anyhow::anyhow!("{issuer} has no dynamic registration; add {name} again with your own client")
                })?;
                oauth::register(&endpoint, &redirect).await?
            }
        };
        let verifier = oauth::random_hex()? + &oauth::random_hex()?;
        let login = oauth::Login { spec, client_id, client_secret, redirect, verifier, owner, server: name.clone() };
        a.remember(login, Target::Again { name: name.clone() })
    };
    let url = start.await.map_err(|e| fail(StatusCode::BAD_GATEWAY, format!("{e:#}")))?;
    Ok(Json(json!({"authorize": url})))
}

/// Starts a sign-in at the server's adapter and returns the link the human opens. When it
/// finishes, the captured secrets are stored and the server reconnects.
async fn signin_link(State(a): Adm, Extension(p): Who, Path(name): Path<String>) -> Reply {
    let (e, owner) = sign_in_target(&a, &name, &p)?;
    let spec = e
        .signin
        .clone()
        .ok_or_else(|| fail(StatusCode::BAD_REQUEST, format!("{name} has no `signin` in its manifest")))?;
    if !a.secrets.can_store() {
        return Err(fail(StatusCode::BAD_REQUEST, "set COMPOSER_SECRET_KEY: captured sessions are stored encrypted"));
    }
    let id = a.signins.start(&name, &spec).await.map_err(|e| fail(StatusCode::BAD_GATEWAY, format!("{e:#}")))?;
    {
        let mut owners = a.signin_owners.lock().expect("signin owners lock");
        // Kept while the adapter still knows the sign-in, so its status stays readable.
        owners.retain(|id, _| a.signins.get(id).is_some());
        owners.insert(id.clone(), owner.clone());
    }
    let allowed: Vec<String> = e.secret_names().map(str::to_string).collect();
    let (admin, sid) = (a.clone(), id.clone());
    tokio::spawn(async move {
        let secrets = admin.secrets.clone();
        let store = |k: &str, v: &str| secrets.set_for(owner.as_deref(), &secrets::scoped(&e.name, k), v, "signin");
        match admin.signins.follow(&sid, &allowed, store).await {
            Ok(names) => {
                tracing::info!("sign-in for {} stored {}", e.name, names.join(", "));
                e.signed_in(owner.as_deref());
                if let Err(err) = e.discover(owner.as_deref()).await {
                    tracing::warn!("{} after sign-in: {err:#}", e.name);
                }
            }
            Err(err) => tracing::warn!("sign-in for {}: {err}", e.name),
        }
    });
    Ok(Json(json!({"id": id, "link": format!("/admin/signin/{id}/")})))
}

/// Whether `p` may see adapter sign-in `id`: their own, or a shared one of a server they manage.
fn may_see_signin(a: &Admin, id: &str, p: &Principal) -> bool {
    let owner = a.signin_owners.lock().expect("signin owners lock").get(id).cloned();
    match owner {
        Some(Some(owner)) => owner == p.name,
        Some(None) => a.signins.get(id).is_some_and(|s| managed(a, &s.plugin, p).is_ok()),
        None => false,
    }
}

async fn signin_status(State(a): Adm, Extension(p): Who, Path(id): Path<String>) -> Reply {
    let found = a.signins.get(&id).filter(|_| may_see_signin(&a, &id, &p));
    let s = found.ok_or_else(|| fail(StatusCode::NOT_FOUND, "no such sign-in"))?;
    Ok(Json(serde_json::to_value(s).unwrap_or_default()))
}

/// Relays `/admin/signin/{id}/…` to the adapter's `/view/{id}/…`. Only the method, query,
/// body and content type go through: the adapter never sees this page's cookies or tokens.
async fn signin_view(
    State(a): Adm,
    Extension(p): Who,
    Path(params): Path<HashMap<String, String>>,
    RawQuery(query): RawQuery,
    method: axum::http::Method,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let id = params.get("id").map_or("", String::as_str);
    let rest = params.get("rest").map_or("", String::as_str);
    let Some(mut url) = a.signins.view_url(id, rest).filter(|_| may_see_signin(&a, id, &p)) else {
        return message("Sign-in finished", "This sign-in is over. Close this tab and go back to the admin page.")
            .into_response();
    };
    if let Some(q) = query {
        url = format!("{url}?{q}");
    }
    let mut req = reqwest::Client::new().request(method, url).body(body);
    if let Some(ct) = headers.get(header::CONTENT_TYPE) {
        req = req.header(header::CONTENT_TYPE, ct);
    }
    match req.send().await {
        Ok(res) => {
            let status = res.status();
            let ct = res.headers().get(header::CONTENT_TYPE).cloned();
            let bytes = res.bytes().await.unwrap_or_default();
            let mut out = (status, bytes).into_response();
            if let Some(ct) = ct {
                out.headers_mut().insert(header::CONTENT_TYPE, ct);
            }
            out.headers_mut().insert(header::CACHE_CONTROL, header::HeaderValue::from_static("no-store"));
            out
        }
        Err(e) => fail(StatusCode::BAD_GATEWAY, format!("sign-in adapter: {e}")).into_response(),
    }
}

#[derive(Deserialize)]
struct Callback {
    state: Option<String>,
    code: Option<String>,
    error: Option<String>,
}

async fn callback(State(a): Adm, Query(q): Query<Callback>) -> Response {
    let pending = q.state.and_then(|s| a.logins.lock().expect("logins lock").remove(&s));
    let Some(p) = pending.filter(|p| p.started.elapsed() < LOGIN_TTL) else {
        return message("Sign-in failed", "This sign-in expired or was already used; start again.").into_response();
    };
    if let Some(err) = q.error {
        return message("Sign-in failed", &format!("Access was not granted: {err}")).into_response();
    }
    let Some(code) = q.code else {
        return message("Sign-in failed", "The callback carried no code.").into_response();
    };
    let result = match p.target {
        Target::Page { next } => return page_session(&a, p.login, &code, &next).await,
        Target::Add(mut adding) => {
            let spec = &p.login.spec;
            adding.upstream["oauth"] = json!({
                "secret": spec.secret, "auth_url": spec.auth_url, "token_url": spec.token_url,
                "scopes": spec.scopes, "resource": spec.resource, "issuer": spec.issuer,
            });
            async {
                // The name may have been taken since the sign-in started: nothing is written
                // under it, the grant included, unless it is still theirs.
                let _held = a.catalog.lock().await;
                may_install(&a, &adding.who, &adding.name, adding.replace).map_err(anyhow::Error::msg)?;
                p.login.finish(&code).await?;
                install(&a, *adding).await
            }
            .await
        }
        Target::Again { name } => {
            let owner = p.login.owner.clone();
            async {
                p.login.finish(&code).await?;
                let e = a.registry.entries().into_iter().find(|e| e.name == name);
                let e = e.ok_or_else(|| anyhow::anyhow!("{name} was removed meanwhile"))?;
                if owner.is_none() {
                    return a.registry.refresh(&e).await;
                }
                // One person's sign-in: only their connection is made again.
                e.signed_in(owner.as_deref());
                e.discover(owner.as_deref()).await?;
                Ok(e)
            }
            .await
        }
    };
    match result {
        Ok(e) => message("Connected", &format!("{} is connected. You can close this tab.", e.name)).into_response(),
        Err(e) => message("Sign-in failed", &format!("{e:#}")).into_response(),
    }
}

/// Finishes a person's sign-in to the page: an approver, or a member of some workspace.
async fn page_session(a: &Admin, login: oauth::Login, code: &str, next: &str) -> Response {
    let secure = login.redirect.starts_with("https://");
    let principal = async {
        let tokens = login.exchange(code).await?;
        a.auth.authenticate(&tokens.access_token).await.map_err(anyhow::Error::msg)
    }
    .await;
    let p = match principal {
        // Members who are not approvers come in to sign in to their personal servers.
        Ok(p) if a.manages(&p) || a.member(&p) => p,
        Ok(p) => return message("Not allowed", &format!("{} may not manage this Composer.", p.name)).into_response(),
        Err(e) => return message("Sign-in failed", &format!("{e:#}")).into_response(),
    };
    let Ok(id) = oauth::random_hex().and_then(|a| oauth::random_hex().map(|b| a + &b)) else {
        return message("Sign-in failed", "no randomness").into_response();
    };
    tracing::info!("admin sign-in: {}", p.name);
    a.sessions.lock().expect("sessions lock").insert(id.clone(), (p, Instant::now()));
    let cookie = format!(
        "{COOKIE}={id}; Path=/admin; Max-Age={}; HttpOnly; SameSite=Lax{}",
        SESSION_TTL.as_secs(),
        if secure { "; Secure" } else { "" }
    );
    let to = if next.is_empty() { "/admin".to_string() } else { format!("/admin?{next}") };
    ([(header::SET_COOKIE, cookie)], Redirect::to(&to)).into_response()
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// A server being added, kept while its sign-in runs.
struct Adding {
    name: String,
    upstream: Value,
    signin: Option<Value>,
    replace: bool,
    access: Access,
    /// The adder, on a personal server: the values given are theirs.
    owner: Option<String>,
    /// Its own values, by variable.
    values: Vec<(String, String)>,
    who: Principal,
}

/// Keeps the plugin in the store with its values and connects it, if `who` still may (the
/// caller holds the edit lock). A replaced one keeps everything but its `upstream` and who it
/// is for; one that does not load is not kept, nor are its values. Replaced by someone else
/// than a full manager, it loses the shared values a full manager may have set for what it
/// ran before. A personal one is connected with `owner`'s credentials.
async fn install(a: &Admin, add: Adding) -> anyhow::Result<Arc<Entry>> {
    let before = may_install(a, &add.who, &add.name, add.replace).map_err(anyhow::Error::msg)?;
    let owner = add.owner.as_deref();
    if let Some(old) = before.as_ref().filter(|_| !a.manages(&add.who)) {
        for var in old.reads() {
            a.secrets.delete(&secrets::scoped(&old.name, &var)).map_err(anyhow::Error::msg)?;
        }
    }
    let mut written = vec![];
    for (var, value) in &add.values {
        let key = secrets::scoped(&add.name, var);
        a.secrets.set_for(owner, &key, value, "admin").map_err(anyhow::Error::msg)?;
        written.push(key);
    }
    let existing = if before.is_some() { a.registry.stored(&add.name)? } else { None };
    let mut plugin = existing
        .unwrap_or_else(|| registry::Stored { manifest: json!({"name": add.name, "risk": {}}), ..Default::default() });
    plugin.manifest["upstream"] = add.upstream;
    if let Some(s) = add.signin {
        plugin.manifest["signin"] = s;
    }
    add.access.apply(&mut plugin.manifest);
    let e = match a.registry.save(plugin).await {
        Ok(e) => e,
        Err(err) => {
            if before.is_none() {
                for key in &written {
                    let _ = a.secrets.delete_for(owner, key);
                }
            }
            return Err(err);
        }
    };
    if let Some(old) = before.filter(|old| old.personal != e.personal) {
        forget_values(a, &old);
    }
    if e.personal
        && let Some(o) = owner
    {
        let tail = composer_extensions::probe::TAIL;
        e.discover(Some(o))
            .await
            .map_err(|err| anyhow::anyhow!(e.output(Some(o)).explain(&format!("{err:#}"), tail)))?;
    }
    Ok(e)
}

#[derive(Deserialize)]
struct Review {
    /// Tool -> read, write-soft or write-hard.
    risk: BTreeMap<String, String>,
}

/// Saves the risk classes and pins the tool definitions as they are now: the review step.
async fn review(State(a): Adm, Extension(p): Who, Path(name): Path<String>, Json(r): Json<Review>) -> Reply {
    let e = managed(&a, &name, &p)?;
    let bad = |m: String| fail(StatusCode::BAD_REQUEST, m);
    let tools = e.snapshot().map_err(|err| fail(StatusCode::CONFLICT, format!("{name} is not connected: {err}")))?;
    for (tool, class) in &r.risk {
        if !tools.iter().any(|t| t.name == *tool) {
            return Err(bad(format!("{name} has no tool {tool}")));
        }
        if !policy::RISK_CLASSES.contains(&class.as_str()) {
            return Err(bad(format!("{tool}: risk must be one of {}", policy::RISK_CLASSES.join(", "))));
        }
    }
    let io = |err: anyhow::Error| fail(StatusCode::INTERNAL_SERVER_ERROR, format!("{err:#}"));
    if e.source.in_git() {
        return Err(fail(StatusCode::CONFLICT, format!("{name} is kept in git: review it there with `composer pin`")));
    }
    let mut plugin =
        a.registry.stored(&name).map_err(io)?.ok_or_else(|| io(anyhow::anyhow!("{name} is not stored")))?;
    if !plugin.manifest["risk"].is_object() {
        plugin.manifest["risk"] = json!({});
    }
    for (tool, class) in r.risk {
        plugin.manifest["risk"][tool] = json!(class);
    }
    plugin.pins = registry::pins_of(&tools);
    let e = a.registry.save(plugin).await.map_err(io)?;
    Ok(Json(detail(&e, &p.name)))
}

/// Forgets the server, deletes its folder and its values (everyone's, on a personal one).
async fn remove_server(State(a): Adm, Extension(p): Who, Path(name): Path<String>) -> Reply {
    let e = managed(&a, &name, &p)?;
    a.registry.delete(&e.name).map_err(|err| fail(StatusCode::CONFLICT, format!("{err:#}")))?;
    // Its values were its own, shared and everyone's (a personal one keeps its sign-in client
    // shared): no other server reads them.
    for var in e.reads() {
        let key = secrets::scoped(&e.name, &var);
        let _ = a.secrets.delete(&key);
        let _ = a.secrets.delete_personal_everywhere(&key);
    }
    Ok(Json(json!({"removed": name})))
}

/// The values the caller may see, each with its level and owner: their servers' own, their
/// workspaces', the global ones (full managers only), and their own personal ones (never
/// anyone else's).
/// Whether server `name` belongs to `workspace` (always, when none is named).
fn in_workspace(a: &Admin, name: &str, workspace: Option<&str>) -> bool {
    workspace.is_none_or(|w| a.registry.entries().iter().any(|e| e.name == name && e.granted(w)))
}

/// The secrets of `workspace` (all the caller may see when none is named): its servers' own
/// values, its own workspace-level ones, the caller's personal ones for its servers, and the
/// global ones, which a full manager sees whichever workspace is open.
async fn list_secrets(State(a): Adm, Extension(p): Who, Query(q): Query<InWorkspace>) -> Reply {
    let workspace = if q.workspace.is_some() { Some(q.managed(&a, &p)?) } else { None };
    let open = workspace.as_deref();
    let io = |e: String| fail(StatusCode::INTERNAL_SERVER_ERROR, e);
    let row = |name: &str, level: &str, server: Option<&str>, workspace: Option<&str>, personal: bool, at: u64| {
        json!({
            "name": name, "level": level, "server": server, "workspace": workspace,
            "personal": personal, "updatedAt": at,
        })
    };
    let mut list = vec![];
    for (key, at) in a.secrets.names().map_err(io)? {
        // The variable follows the last `/`: a server's name in git may hold one.
        match key.rsplit_once('/') {
            Some((server, name))
                if in_workspace(&a, server, open) && (a.manages(&p) || managed(&a, server, &p).is_ok()) =>
            {
                list.push(row(name, "server", Some(server), None, false, at));
            }
            Some(_) => {}
            None if a.manages(&p) => list.push(row(&key, "global", None, None, false, at)),
            None => {}
        }
    }
    for (ws, name, at) in a.secrets.workspace_names().map_err(io)? {
        if open.is_none_or(|w| w == ws) && a.may_manage(&p, std::slice::from_ref(&ws)) {
            list.push(row(&name, "workspace", None, Some(&ws), false, at));
        }
    }
    for (key, at) in a.secrets.personal_names(&p.name).map_err(io)? {
        let (server, name) = key.rsplit_once('/').map_or((None, key.as_str()), |(s, n)| (Some(s), n));
        if server.is_none_or(|s| in_workspace(&a, s, open)) {
            list.push(row(name, "server", server, None, true, at));
        }
    }
    Ok(Json(json!({"canStore": a.secrets.can_store(), "secrets": list})))
}

#[derive(Deserialize)]
struct SecretValue {
    value: String,
}

/// Where a value lives.
enum Place {
    /// A server's own (`owner`'s, on a personal server), or a global one: stored as `key`.
    Value { owner: Option<String>, key: String },
    /// A workspace's.
    Workspace(String),
}

/// Where the value lives, and the servers that read it there.
type Slot = (Place, Vec<Arc<Entry>>);

/// A value's level: a server's own (`server`), a workspace's (`workspace`), or neither: global.
#[derive(Deserialize)]
struct Level {
    server: Option<String>,
    workspace: Option<String>,
}

/// Where `p` keeps `name` at `level`, if they may: a server's own value for a server they
/// manage (their own, on a personal server they may sign in to); a workspace's for a workspace
/// they approve in; a global one as a full manager only.
fn secret_slot(a: &Admin, p: &Principal, name: &str, level: &Level) -> Result<Slot, Failed> {
    secrets::check_name(name).map_err(|e| fail(StatusCode::BAD_REQUEST, e))?;
    let shared_readers = |of: &dyn Fn(&Entry) -> bool| -> Vec<Arc<Entry>> {
        a.registry.entries().into_iter().filter(|e| !e.personal && of(e) && e.reads().contains(name)).collect()
    };
    match (level.server.as_deref(), &level.workspace) {
        (Some(_), Some(_)) => Err(fail(StatusCode::BAD_REQUEST, "a value is a server's or a workspace's, not both")),
        (Some(server), None) => {
            let e = entry(a, server)?;
            let owner =
                if e.personal { sign_in_target(a, server, p)?.1 } else { managed(a, server, p).map(|_| None)? };
            if !e.reads().contains(name) {
                return Err(fail(StatusCode::BAD_REQUEST, format!("{server} does not read {name}")));
            }
            Ok((Place::Value { owner, key: secrets::scoped(server, name) }, vec![e]))
        }
        (None, Some(_)) => {
            let ws = InWorkspace { workspace: level.workspace.clone() }.managed(a, p)?;
            // Only the untrusted servers that workspace alone has read it (`secrets::value_for`).
            let readers = shared_readers(&|e| !e.trusted && e.workspaces == [ws.as_str()]);
            Ok((Place::Workspace(ws), readers))
        }
        (None, None) if a.manages(p) => {
            Ok((Place::Value { owner: None, key: name.to_string() }, shared_readers(&|e| e.trusted)))
        }
        (None, None) => Err(fail(
            StatusCode::FORBIDDEN,
            format!("a global {name} is for approvers of default: set it for a server or a workspace"),
        )),
    }
}

async fn set_secret(
    State(a): Adm,
    Extension(p): Who,
    Path(name): Path<String>,
    Query(level): Query<Level>,
    Json(v): Json<SecretValue>,
) -> Reply {
    let (place, readers) = secret_slot(&a, &p, &name, &level)?;
    let bad = |e: String| fail(StatusCode::BAD_REQUEST, e);
    let (owner, saved) = match &place {
        Place::Value { owner, key } => {
            // A trusted server holds the host's values: steered by someone else than a full
            // manager, it is not trusted any more.
            if owner.is_none()
                && let [e] = readers.as_slice()
                && (e.trusted || !e.lan.is_empty())
                && level.server.is_some()
                && !a.manages(&p)
            {
                if e.source.in_git() {
                    return Err(fail(
                        StatusCode::FORBIDDEN,
                        format!("{} is kept in git: only a full manager sets its values", e.name),
                    ));
                }
                untrust(&a, &e.name).await?;
            }
            a.secrets.set_for(owner.as_deref(), key, &v.value, "admin").map_err(bad)?;
            (owner.clone(), key.clone())
        }
        Place::Workspace(ws) => {
            a.secrets.set_in_workspace(ws, &name, &v.value, "admin").map_err(bad)?;
            (None, format!("{ws}/{name}"))
        }
    };
    if owner.is_some() {
        // That person's connection to the server starts over with the new value, once it has every value
        // it needs: started with one still missing, it would run without it until the next restart.
        for e in readers.into_iter().filter(|e| e.missing_secrets(owner.as_deref()).is_empty()) {
            let (who, var) = (owner.clone(), name.clone());
            tokio::spawn(async move {
                if let Err(err) = e.discover(who.as_deref()).await {
                    tracing::warn!("{} after a new {var}: {err:#}", e.name);
                }
            });
        }
        return Ok(Json(json!({"saved": saved, "personal": true})));
    }
    // The servers that read it take the new value (their login step runs again with it);
    // others that were waiting can connect now.
    let registry = a.registry.clone();
    tokio::spawn(async move {
        for e in readers {
            registry.reconnect_using(&e.name).await;
        }
        registry.reconnect_failed().await;
    });
    Ok(Json(json!({"saved": saved})))
}

#[derive(Deserialize)]
struct InWorkspace {
    workspace: Option<String>,
}

impl InWorkspace {
    /// `name`, if `p` manages that workspace.
    fn managed(&self, a: &Admin, p: &Principal) -> Result<String, Failed> {
        let ws = self.name()?;
        if a.may_manage(p, std::slice::from_ref(&ws)) {
            Ok(ws)
        } else {
            Err(fail(StatusCode::FORBIDDEN, format!("{} does not approve in {ws}", p.name)))
        }
    }

    fn name(&self) -> Result<String, (StatusCode, Json<Value>)> {
        let ws = self.workspace.clone().unwrap_or_else(|| crate::auth::DEFAULT_WORKSPACE.into());
        if crate::auth::valid_workspace(&ws) {
            Ok(ws)
        } else {
            Err(fail(StatusCode::BAD_REQUEST, format!("{ws:?} is not a workspace name")))
        }
    }
}

/// Custom tags of a workspace: a use case's tools, gathered by pattern across servers.
async fn list_tags(State(a): Adm, Extension(p): Who, Query(q): Query<InWorkspace>) -> Reply {
    let ws = q.managed(&a, &p)?;
    Ok(Json(json!({"workspace": ws, "tags": a.registry.tags.list(&ws)})))
}

#[derive(Deserialize)]
struct TagBody {
    #[serde(default)]
    description: String,
    tools: Vec<String>,
}

async fn put_tag(
    State(a): Adm,
    Extension(p): Who,
    Path(name): Path<String>,
    Query(q): Query<InWorkspace>,
    Json(b): Json<TagBody>,
) -> Reply {
    let ws = q.managed(&a, &p)?;
    let tag = crate::tags::Custom { name: name.clone(), description: b.description.trim().to_string(), tools: b.tools };
    a.registry.tags.put(&ws, tag, "admin").map_err(|e| fail(StatusCode::BAD_REQUEST, e))?;
    Ok(Json(json!({"saved": name, "workspace": ws})))
}

async fn delete_tag(State(a): Adm, Extension(p): Who, Path(name): Path<String>, Query(q): Query<InWorkspace>) -> Reply {
    let ws = q.managed(&a, &p)?;
    match a.registry.tags.delete(&ws, &name) {
        Ok(true) => Ok(Json(json!({"deleted": name}))),
        Ok(false) => Err(fail(StatusCode::NOT_FOUND, format!("no tag {name} in {ws}"))),
        Err(e) => Err(fail(StatusCode::INTERNAL_SERVER_ERROR, e)),
    }
}

/// The writes that run without asking in a workspace: given up front here or from an approval.
async fn list_grants(State(a): Adm, Extension(p): Who, Query(q): Query<InWorkspace>) -> Reply {
    let ws = q.managed(&a, &p)?;
    Ok(Json(json!({"workspace": ws, "grants": a.registry.grants.list(&ws)})))
}

#[derive(Deserialize)]
struct GrantBody {
    /// A server of the workspace, by name or namespace.
    server: String,
    /// One tool of it, or
    tool: Option<String>,
    /// every tool of this class: `write-soft` or `write-hard`.
    risk: Option<String>,
}

/// Lets a tool, or every tool of one write class, of a server run without asking in the
/// workspace, until removed. A manifest's `deny` and the hourly cap still hold.
async fn add_grant(State(a): Adm, Extension(p): Who, Query(q): Query<InWorkspace>, Json(b): Json<GrantBody>) -> Reply {
    let ws = q.managed(&a, &p)?;
    let ns = crate::registry::namespace(b.server.trim());
    let e = a
        .registry
        .by_namespace(&ws, &ns)
        .ok_or_else(|| fail(StatusCode::NOT_FOUND, format!("no server {} in {ws}", b.server.trim())))?;
    let tool = b.tool.as_deref().map(str::trim).filter(|t| !t.is_empty());
    let (tool, risk) = match (tool, b.risk.as_deref()) {
        (Some(t), None) => (Some(t), None),
        (None, Some(r @ ("write-soft" | "write-hard"))) => (None, Some(r)),
        _ => return Err(fail(StatusCode::BAD_REQUEST, "give a tool, or a risk of write-soft or write-hard")),
    };
    let grant = a.registry.grants.give(&ws, &e.namespace, tool, risk, &p.name);
    Ok(Json(json!(grant)))
}

async fn remove_grant(State(a): Adm, Extension(p): Who, Path(id): Path<String>, Query(q): Query<InWorkspace>) -> Reply {
    let ws = q.managed(&a, &p)?;
    a.registry.grants.revoke(&ws, &id).map_err(|e| fail(StatusCode::NOT_FOUND, e))?;
    Ok(Json(json!({"removed": id})))
}

/// Which servers' data may reach which other servers' writes in a workspace.
async fn list_flows(State(a): Adm, Extension(p): Who, Query(q): Query<InWorkspace>) -> Reply {
    let ws = q.managed(&a, &p)?;
    Ok(Json(json!({"workspace": ws, "flows": a.registry.flows.list(&ws)})))
}

#[derive(Deserialize)]
struct FlowBody {
    source: String,
    sink: String,
}

async fn add_flow(State(a): Adm, Extension(p): Who, Query(q): Query<InWorkspace>, Json(b): Json<FlowBody>) -> Reply {
    let ws = q.managed(&a, &p)?;
    let flow = a.registry.flows.allow(&ws, b.source.trim(), b.sink.trim(), &p.name);
    Ok(Json(json!(flow.map_err(|e| fail(StatusCode::BAD_REQUEST, e))?)))
}

async fn remove_flow(State(a): Adm, Extension(p): Who, Path(id): Path<String>, Query(q): Query<InWorkspace>) -> Reply {
    let ws = q.managed(&a, &p)?;
    a.registry.flows.remove(&ws, &id).map_err(|e| fail(StatusCode::NOT_FOUND, e))?;
    Ok(Json(json!({"removed": id})))
}

#[derive(Deserialize)]
struct ServerTags {
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    tool_tags: BTreeMap<String, Vec<String>>,
}

/// Sets the tags of a server and its tools. They replace the manifest's, for servers kept in
/// git too, until reset.
async fn server_tags(State(a): Adm, Extension(p): Who, Path(name): Path<String>, Json(t): Json<ServerTags>) -> Reply {
    managed(&a, &name, &p)?;
    let retag = registry::Retag { tags: t.tags, tool_tags: t.tool_tags };
    a.registry.retag(&name, Some(retag)).map_err(|e| fail(StatusCode::BAD_REQUEST, format!("{e:#}")))?;
    Ok(Json(with_network(&a, &*entry(&a, &name)?, &p)))
}

/// Back to the manifest's tags.
async fn reset_server_tags(State(a): Adm, Extension(p): Who, Path(name): Path<String>) -> Reply {
    managed(&a, &name, &p)?;
    a.registry.retag(&name, None).map_err(|e| fail(StatusCode::BAD_REQUEST, format!("{e:#}")))?;
    Ok(Json(with_network(&a, &*entry(&a, &name)?, &p)))
}

#[derive(Deserialize)]
struct ServerNote {
    note: String,
}

/// Sets what agents are told about a server; blank goes back to the manifest's note.
async fn server_note(State(a): Adm, Extension(p): Who, Path(name): Path<String>, Json(n): Json<ServerNote>) -> Reply {
    managed(&a, &name, &p)?;
    a.registry.renote(&name, &n.note).map_err(|e| fail(StatusCode::BAD_REQUEST, format!("{e:#}")))?;
    Ok(Json(with_network(&a, &*entry(&a, &name)?, &p)))
}

#[derive(Deserialize)]
struct ServerLimits {
    limits: BTreeMap<String, usize>,
}

/// Sets how many times an hour each listed tool runs without asking.
async fn server_limits(
    State(a): Adm,
    Extension(p): Who,
    Path(name): Path<String>,
    Json(l): Json<ServerLimits>,
) -> Reply {
    managed(&a, &name, &p)?;
    a.registry.set_limits(&name, l.limits).map_err(|e| fail(StatusCode::BAD_REQUEST, format!("{e:#}")))?;
    Ok(Json(with_network(&a, &*entry(&a, &name)?, &p)))
}

#[derive(Deserialize)]
struct DefaultLimit {
    #[serde(rename = "perHour")]
    per_hour: usize,
}

/// The write limit of every server: only a full manager's, as it reaches every workspace.
async fn default_limit(State(a): Adm, Extension(p): Who) -> Reply {
    if !a.manages(&p) {
        return Err(fail(StatusCode::FORBIDDEN, "only an admin changes the limit of every server"));
    }
    let n = a.registry.default_limit().unwrap_or(crate::policy::DEFAULT_MAX_PER_HOUR);
    Ok(Json(json!({"perHour": n})))
}

async fn set_default_limit(State(a): Adm, Extension(p): Who, Json(l): Json<DefaultLimit>) -> Reply {
    if !a.manages(&p) {
        return Err(fail(StatusCode::FORBIDDEN, "only an admin changes the limit of every server"));
    }
    a.registry.set_default_limit(l.per_hour).map_err(|e| fail(StatusCode::BAD_REQUEST, format!("{e:#}")))?;
    Ok(Json(json!({"perHour": l.per_hour})))
}

/// The workspace's saved scripts: what they take and return, their tags, where they live.
async fn list_scripts(State(a): Adm, Extension(p): Who, Query(q): Query<InWorkspace>) -> Reply {
    let ws = q.managed(&a, &p)?;
    let shelf =
        a.scripts.as_ref().ok_or_else(|| fail(StatusCode::NOT_FOUND, "this server keeps no scripts"))?.shelf(&ws);
    let (scripts, problems) = shelf.load();
    let list: Vec<Value> = scripts
        .iter()
        .map(|s| {
            json!({
                "name": s.name,
                "description": s.description.trim(),
                "signature": format!("scripts.{}({}): Promise<{}>", s.name, crate::dts::ts(&s.input_schema(), 1), s.output_type()),
                "tags": s.tags,
                "retagged": shelf.retagged(&s.name).is_some(),
                "enabled": s.enabled,
                "tool": s.tool,
                "inGit": shelf.in_git(&s.name),
                "uses": s.uses.keys().collect::<Vec<_>>(),
                "timeout": s.timeout,
                "code": s.code,
            })
        })
        .collect();
    Ok(Json(json!({"workspace": ws, "scripts": list, "problems": problems})))
}

#[derive(Deserialize)]
struct ScriptTags {
    /// The tags; null goes back to the script's own.
    tags: Option<Vec<String>>,
}

async fn script_tags(
    State(a): Adm,
    Extension(p): Who,
    Path(name): Path<String>,
    Query(q): Query<InWorkspace>,
    Json(t): Json<ScriptTags>,
) -> Reply {
    let ws = q.managed(&a, &p)?;
    let shelf =
        a.scripts.as_ref().ok_or_else(|| fail(StatusCode::NOT_FOUND, "this server keeps no scripts"))?.shelf(&ws);
    if !shelf.load().0.iter().any(|s| s.name == name) {
        return Err(fail(StatusCode::NOT_FOUND, format!("no script {name} in {ws}")));
    }
    shelf.retag(&name, t.tags).map_err(|e| fail(StatusCode::BAD_REQUEST, e))?;
    list_scripts(State(a), Extension(p), Query(q)).await
}

async fn delete_secret(
    State(a): Adm,
    Extension(p): Who,
    Path(name): Path<String>,
    Query(level): Query<Level>,
) -> Reply {
    let gone = match secret_slot(&a, &p, &name, &level)?.0 {
        Place::Value { owner, key } => a.secrets.delete_for(owner.as_deref(), &key),
        Place::Workspace(ws) => a.secrets.delete_in_workspace(&ws, &name),
    };
    match gone {
        Ok(true) => Ok(Json(json!({"deleted": name}))),
        Ok(false) => Err(fail(StatusCode::NOT_FOUND, format!("no secret {name}"))),
        Err(e) => Err(fail(StatusCode::INTERNAL_SERVER_ERROR, e)),
    }
}

#[derive(Deserialize)]
struct ScriptDescription {
    description: String,
}

/// A saved script's description, which agents search by. Scripts in git change in git.
async fn script_description(
    State(a): Adm,
    Extension(p): Who,
    Path(name): Path<String>,
    Query(q): Query<InWorkspace>,
    Json(d): Json<ScriptDescription>,
) -> Reply {
    let ws = q.managed(&a, &p)?;
    let shelf =
        a.scripts.as_ref().ok_or_else(|| fail(StatusCode::NOT_FOUND, "this server keeps no scripts"))?.shelf(&ws);
    if shelf.in_git(&name) {
        return Err(fail(StatusCode::CONFLICT, format!("{name} is kept in git: change its description there")));
    }
    let mut saved = shelf
        .saved(&name)
        .map_err(|e| fail(StatusCode::INTERNAL_SERVER_ERROR, e))?
        .ok_or_else(|| fail(StatusCode::NOT_FOUND, format!("no script {name} in {ws}")))?;
    saved["description"] = json!(d.description.trim());
    shelf.put(&name, Some(saved), "admin").map_err(|e| fail(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    list_scripts(State(a), Extension(p), Query(q)).await
}

#[derive(Deserialize)]
struct Period {
    workspace: Option<String>,
    days: Option<u32>,
    limit: Option<usize>,
    /// Whose runs: `mine` or `workspace`.
    scope: Option<String>,
}

impl Period {
    fn workspace(&self) -> Result<String, (StatusCode, Json<Value>)> {
        InWorkspace { workspace: self.workspace.clone() }.name()
    }

    /// The workspace, if `p` manages it.
    fn managed(&self, a: &Admin, p: &Principal) -> Result<String, Failed> {
        InWorkspace { workspace: self.workspace.clone() }.managed(a, p)
    }
}

fn run_log(a: &Admin) -> Result<&Arc<crate::telemetry::RunLog>, (StatusCode, Json<Value>)> {
    a.run_log.as_ref().ok_or_else(|| fail(StatusCode::NOT_FOUND, "this server keeps no run log"))
}

/// Approves in `ws`: an approver there, or an organization admin (who runs the whole page).
/// None for someone with no role there, who sees none of its metrics.
fn approves_in(a: &Admin, who: &Principal, ws: &str) -> Option<bool> {
    let there = a.auth.resolve(who, ws).filter(|p| !p.scopes.is_empty());
    let admin = a.auth.is_admin(who);
    (there.is_some() || admin).then(|| admin || there.is_some_and(|p| p.can("approve")))
}

/// The workspace, whose runs `who` reads there (None: everyone's) and whether they approve there.
fn metrics_view(a: &Admin, who: &Principal, p: &Period) -> Result<(String, Option<String>, bool), Failed> {
    let ws = p.workspace()?;
    let approver = approves_in(a, who, &ws)
        .ok_or_else(|| fail(StatusCode::FORBIDDEN, format!("{} is not a member of {ws}", who.name)))?;
    let user =
        run_log(a)?.view(&ws, &who.name, approver, p.scope.as_deref()).map_err(|e| fail(StatusCode::FORBIDDEN, e))?;
    Ok((ws, user, approver))
}

/// Totals for the period, runs per hour over the last day, and what waits on a human.
async fn overview(State(a): Adm, Extension(who): Who, Query(p): Query<Period>) -> Reply {
    let (ws, user, approver) = metrics_view(&a, &who, &p)?;
    let log = run_log(&a)?;
    let mut stats = log.stats(p.days.unwrap_or(1).clamp(1, 90), Some(&ws), user.as_deref());
    if user.is_none() && !approver {
        // Shared totals, not who ran what.
        stats.as_object_mut().map(|o| (o.remove("clients"), o.remove("typeErrors")));
    }
    let mut out = json!({
        "workspace": ws,
        "scope": if user.is_some() { "mine" } else { "workspace" },
        "shared": log.shared(&ws),
        "approver": approver,
        "stats": stats,
        "hourly": log.hourly(24, Some(&ws), user.as_deref()),
    });
    if !approver {
        // What waits in the workspace (others' pending writes among it) is for its approvers.
        return Ok(Json(out));
    }
    // Only the servers they manage: one shared beyond their workspaces is not theirs to see.
    let entries: Vec<_> = a.registry.entries_in(&ws).into_iter().filter(|e| a.manages_server(&who, e)).collect();
    let scripts = a.scripts.as_ref().map(|l| l.shelf(&ws).load().0).unwrap_or_default();
    let more = json!({
        "pending": a.registry.approvals.list(&ws, Some("pending")).iter().filter(|w| !unseen(&a, &who, &w.namespace)).count(),
        "learning": entries.iter().filter(|e| matches!(crate::egress::Policy::of(e.network()), crate::egress::Policy::Learn)).count(),
        "signIn": entries.iter().filter(|e| e.needs_sign_in(Some(&who.name))).count(),
        "untypedScripts": scripts.iter().filter(|s| s.output.is_none()).count(),
        "servers": entries.len(),
    });
    out.as_object_mut().expect("an object").extend(more.as_object().expect("an object").clone());
    Ok(Json(out))
}

/// The latest runs, newest first, with the upstream calls each made. Others' runs are for approvers.
async fn executions(State(a): Adm, Extension(who): Who, Query(p): Query<Period>) -> Reply {
    let (ws, user, approver) = metrics_view(&a, &who, &p)?;
    if user.is_none() && !approver {
        return Err(fail(StatusCode::FORBIDDEN, "others' runs are for approvers: a shared workspace shows its totals"));
    }
    let runs = run_log(&a)?.recent(p.limit.unwrap_or(100).clamp(1, 500), Some(&ws), user.as_deref());
    Ok(Json(json!({"workspace": ws, "scope": if user.is_some() { "mine" } else { "workspace" }, "runs": runs})))
}

#[derive(Deserialize)]
struct Sharing {
    shared: bool,
}

/// Whether members of the workspace see its totals or only their own; its approvers decide.
async fn metrics_sharing(
    State(a): Adm,
    Extension(who): Who,
    Query(q): Query<InWorkspace>,
    Json(b): Json<Sharing>,
) -> Reply {
    let ws = q.name()?;
    if approves_in(&a, &who, &ws) != Some(true) {
        return Err(fail(StatusCode::FORBIDDEN, format!("only approvers of {ws} change who sees its metrics")));
    }
    run_log(&a)?.set_shared(&ws, b.shared, &who.name).map_err(|e| fail(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok(Json(json!({"workspace": ws, "shared": b.shared})))
}

/// Triggers of the workspace: schedule, script, what they emit and how their runs went.
async fn pipelines(State(a): Adm, Extension(who): Who, Query(p): Query<Period>) -> Reply {
    let ws = p.managed(&a, &who)?;
    let t = crate::triggers::active()
        .ok_or_else(|| fail(StatusCode::NOT_FOUND, "pipelines are not running on this server"))?;
    let mut out = t.summary(&ws);
    hide_in_pipelines(&a, &who, &mut out);
    Ok(Json(out))
}

/// What a trigger waits on and writes, of servers `p` does not manage: neither named nor counted.
fn hide_in_pipelines(a: &Admin, p: &Principal, out: &mut Value) {
    for t in out["triggers"].as_array_mut().into_iter().flatten() {
        if let Some(server) = t["when"]["upstream"]["server"].as_str()
            && unseen(a, p, server)
        {
            t["when"]["upstream"]["server"] = json!(OTHERS);
        }
        if let Some(steps) = t["approvedWrites"].as_array_mut() {
            let ns = |s: &Value| s["tool"].as_str().and_then(|t| t.split_once('.')).map_or("", |(n, _)| n).to_string();
            let hidden = steps.iter().any(|s| unseen(a, p, &ns(s)));
            steps.retain(|s| !unseen(a, p, &ns(s)));
            if hidden {
                steps.push(json!({"tool": OTHERS}));
            }
        }
    }
}

/// Stands for servers the caller does not manage, however many.
const OTHERS: &str = "other servers";

/// Whether `name` (a server's name or namespace) is a server `p` may not see named: one they
/// do not manage. The catalog names offered ones to everyone.
fn unseen(a: &Admin, p: &Principal, name: &str) -> bool {
    !a.manages(p)
        && a.registry
            .entries()
            .iter()
            .any(|e| (e.name == name || e.namespace == name) && !e.offered && !a.manages_server(p, e))
}

/// `lease`, with the servers `p` does not manage gathered into one unnamed entry.
fn lease_view(a: &Admin, p: &Principal, lease: crate::policy::leases::Lease) -> Value {
    let mut v = json!(lease);
    if let Some(scope) = v["scope"].as_array_mut() {
        let hidden = scope.iter().any(|s| unseen(a, p, s["server"].as_str().unwrap_or_default()));
        scope.retain(|s| !unseen(a, p, s["server"].as_str().unwrap_or_default()));
        if hidden {
            scope.push(json!({"server": OTHERS, "tools": [], "risk": null}));
        }
    }
    v
}

async fn run_pipeline(State(a): Adm, Extension(who): Who, Path(name): Path<String>, Query(p): Query<Period>) -> Reply {
    let ws = p.managed(&a, &who)?;
    let t = crate::triggers::active()
        .ok_or_else(|| fail(StatusCode::NOT_FOUND, "pipelines are not running on this server"))?;
    let result = t.fire(&crate::auth::scoped(&ws, &name), None).await.map_err(|e| fail(StatusCode::BAD_REQUEST, e))?;
    Ok(Json(json!({"ran": name, "result": result})))
}

/// Event types agents can wait for, each with its latest occurrences.
async fn events(State(a): Adm, Extension(who): Who, Query(p): Query<Period>) -> Reply {
    let ws = p.managed(&a, &who)?;
    let bus = a.bus.as_ref().ok_or_else(|| fail(StatusCode::NOT_FOUND, "this server has no events"))?;
    let types: Vec<Value> = bus
        .list(&ws)
        .into_iter()
        .map(|mut t| {
            let key = crate::auth::scoped(&ws, t["name"].as_str().unwrap_or_default());
            let head = bus.head(&key).unwrap_or(0);
            let from = head.saturating_sub(5).to_string();
            let latest = bus.read(&key, Some(&from), Some(5), None).map(|r| r.0).unwrap_or_default();
            t["count"] = json!(head);
            t["latest"] = json!(latest.iter().rev().map(|o| o.wire(false)).collect::<Vec<_>>());
            t
        })
        .collect();
    Ok(Json(json!({"workspace": ws, "types": types})))
}

/// Callers active in the period (from the run log) and the apps registered to sign in.
async fn clients(State(a): Adm, Extension(who): Who, Query(p): Query<Period>) -> Reply {
    let (ws, user, _) = metrics_view(&a, &who, &p)?;
    let active = run_log(&a)?.stats(p.days.unwrap_or(7).clamp(1, 90), Some(&ws), user.as_deref())["clients"].clone();
    let store = a.registry.store().map_err(|e| fail(StatusCode::NOT_FOUND, e))?;
    let leases = a.registry.leases.list(&ws);
    Ok(Json(json!({
        "workspace": ws, "active": active, "registered": crate::issuer::registered(store.as_ref()), "leases": leases,
    })))
}

/// Approves a lease an agent asked for from a chat that could not ask the human.
async fn approve_lease(
    State(a): Adm,
    Extension(p): Extension<Principal>,
    Path(id): Path<String>,
    Query(q): Query<InWorkspace>,
) -> Reply {
    let lease =
        a.registry.leases.approve(&q.managed(&a, &p)?, &id, &p.name).map_err(|e| fail(StatusCode::CONFLICT, e))?;
    Ok(Json(lease_view(&a, &p, lease)))
}

/// Ends a lease now.
async fn revoke_lease(State(a): Adm, Extension(p): Who, Path(id): Path<String>, Query(q): Query<InWorkspace>) -> Reply {
    let lease = a.registry.leases.revoke(&q.managed(&a, &p)?, &id).map_err(|e| fail(StatusCode::NOT_FOUND, e))?;
    Ok(Json(lease_view(&a, &p, lease)))
}

/// The workspace's task leases, for its approvers (Clients, which lists them too, is global).
async fn leases(State(a): Adm, Extension(p): Who, Query(q): Query<InWorkspace>) -> Reply {
    let ws = q.managed(&a, &p)?;
    let leases: Vec<Value> = a.registry.leases.list(&ws).into_iter().map(|l| lease_view(&a, &p, l)).collect();
    Ok(Json(json!({"workspace": ws, "leases": leases})))
}

/// Forgets a registered app and ends its tokens.
async fn revoke_client(State(a): Adm, Path(id): Path<String>) -> Reply {
    let store = a.registry.store().map_err(|e| fail(StatusCode::NOT_FOUND, e))?;
    match crate::issuer::revoke(store.as_ref(), &id) {
        Ok(true) => Ok(Json(json!({"revoked": id}))),
        Ok(false) => Err(fail(StatusCode::NOT_FOUND, format!("no client {id}"))),
        Err(e) => Err(fail(StatusCode::INTERNAL_SERVER_ERROR, e)),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use axum::{
        Form, Json, Router,
        extract::{Query, State},
        http::{HeaderMap, StatusCode},
        routing::{get, post},
    };
    use base64::Engine as _;
    use serde_json::{Value, json};
    use sha2::Digest as _;

    use super::{Admin, api, public};
    use crate::{
        auth::{Auth, AuthConfig},
        registry::Registry,
        secrets::Secrets,
    };

    const APPROVER: &str = "approver-token";

    /// One secret store for the whole process: upstream connections read the installed one.
    fn shared_secrets() -> Arc<Secrets> {
        crate::secrets::test_store()
    }

    async fn serve(app: Router) -> String {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        format!("http://{a}")
    }

    /// A notes API whose document is public and whose calls need `Bearer <token>`.
    async fn notes_api(token: &'static str) -> String {
        let doc = json!({
            "openapi": "3.0.0", "info": {"title": "Notes", "version": "2.1"},
            "paths": {
                "/notes": {"get": {"operationId": "listNotes"}},
                "/notes/{id}": {"delete": {"operationId": "deleteNote", "parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "string"}}]}}
            }
        });
        serve(Router::new().route("/openapi.json", get(move || async move { Json(doc) })).route(
            "/notes",
            get(move |h: HeaderMap| async move {
                if h.get("authorization").and_then(|v| v.to_str().ok()) == Some(&format!("Bearer {token}")) {
                    Ok(Json(json!([{"id": "1", "text": "hi"}])))
                } else {
                    Err(StatusCode::UNAUTHORIZED)
                }
            }),
        ))
        .await
    }

    /// A personal server runs each call with the caller's own key: never someone else's, never
    /// the shared one, and an approved write with the key of whoever proposed it.
    #[tokio::test]
    async fn personal_credentials_never_reach_another_person() {
        let secrets = shared_secrets();
        let api = notes_api("alice-key").await;
        let registry = stored_registry();
        // A shared value that would work, its own: a personal server must never use it.
        secrets.set_for(None, "pnotes/PNOTES_TOKEN", "alice-key", "test").unwrap();
        let manifest = json!({
            "name": "pnotes", "credentials": "personal", "risk": {"listNotes": "write-hard"}, "autonomy": {"listNotes": "approve"},
            "upstream": {"openapi": {"spec": format!("{api}/openapi.json"), "base_url": api}, "token_env": "PNOTES_TOKEN"},
        });
        let e = registry.save(crate::registry::Stored { manifest, ..Default::default() }).await.unwrap();
        assert!(e.snapshot().unwrap_err().contains("connects once someone signs in"), "not with the shared key");

        secrets.set_for(Some("oidc:alice"), "pnotes/PNOTES_TOKEN", "alice-key", "test").unwrap();
        secrets.set_for(Some("oidc:bob"), "pnotes/PNOTES_TOKEN", "bob-key", "test").unwrap();
        let tools = e.discover_any().await.unwrap();
        let mut stored = registry.stored("pnotes").unwrap().unwrap();
        stored.pins = crate::registry::pins_of(&tools);
        let e = registry.save(stored).await.unwrap();

        let call = |who: Option<&'static str>| {
            let r = registry.clone();
            async move {
                r.call_pre("default", who, "pnotes", "listNotes", json!({}), None, crate::registry::Pre::None, &[])
                    .await
            }
        };
        let alice = call(Some("oidc:alice")).await.unwrap();
        let bob = call(Some("oidc:bob")).await.unwrap();
        assert_eq!((alice["status"].as_str(), bob["status"].as_str()), (Some("pending"), Some("pending")));
        let proposal = |v: &Value| v["proposalId"].as_str().unwrap().to_string();
        let ran = registry.approve("default", &proposal(&alice)).await.unwrap();
        assert!(ran.to_string().contains("hi"), "alice's write ran with her key: {ran}");
        let refused = registry.approve("default", &proposal(&bob)).await.unwrap_err();
        assert!(!refused.contains("hi"), "bob's write ran with his own key, not alice's: {refused}");

        let carol = call(Some("oidc:carol")).await.unwrap_err();
        assert!(carol.contains("needs your own PNOTES_TOKEN"), "{carol}");
        assert!(call(None).await.unwrap_err().contains("personal credentials"));
        assert_eq!(e.missing_secrets(Some("oidc:carol")), ["PNOTES_TOKEN"]);
        assert!(e.missing_secrets(Some("oidc:alice")).is_empty());
        assert!(e.needs_sign_in(None), "nobody in particular is never signed in");
    }

    /// A personal server that reads two values starts for a person only once both are saved: started
    /// with one, it would run without the other until the next restart.
    #[tokio::test]
    async fn a_personal_server_starts_once_every_value_is_saved() {
        const MEMBER: &str = "member-token";
        let secrets = shared_secrets();
        let auth =
            Arc::new(Auth::from_config(AuthConfig::default(), Some(MEMBER.into()), Some(APPROVER.into())).unwrap());
        let registry = stored_registry();
        let manifest = json!({
            "name": "pair", "credentials": "personal",
            "requires": {"env": [{"name": "PAIR_USER", "help": "u"}, {"name": "PAIR_PASS", "help": "p"}]},
            "upstream": {"env": ["PAIR_USER", "PAIR_PASS"], "cli": [{"name": "show", "argv": ["/bin/echo", "{}"]}]},
            "risk": {"show": "read"},
        });
        let e = registry.save(crate::registry::Stored { manifest, ..Default::default() }).await.unwrap();
        let base = serve(api(Arc::new(Admin::new(registry, secrets.clone(), auth)))).await;
        let put = |name: &'static str| {
            let req = reqwest::Client::new()
                .put(format!("{base}/admin/api/secrets/{name}?server=pair"))
                .bearer_auth(MEMBER)
                .json(&json!({"value": "v"}));
            async move { req.send().await.unwrap().status().as_u16() }
        };
        let me = Some("token:dev");

        assert_eq!(put("PAIR_USER").await, 200);
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(!e.connected(me).await, "started with PAIR_PASS still missing");

        assert_eq!(put("PAIR_PASS").await, 200);
        let started = async {
            while !e.connected(me).await {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        };
        tokio::time::timeout(std::time::Duration::from_secs(10), started).await.expect("never started with both");
        assert!(e.missing_secrets(me).is_empty());
    }

    /// A member who may not approve sets their own key for a personal server, and nothing else.
    #[tokio::test]
    async fn members_sign_in_to_their_own_servers_only() {
        const MEMBER: &str = "member-token";
        let secrets = shared_secrets();
        let auth =
            Arc::new(Auth::from_config(AuthConfig::default(), Some(MEMBER.into()), Some(APPROVER.into())).unwrap());
        let registry = stored_registry();
        let api_url = notes_api("m-key").await;
        let manifest = json!({
            "name": "mnotes", "credentials": "personal",
            "upstream": {"openapi": {"spec": format!("{api_url}/openapi.json"), "base_url": api_url}, "token_env": "MNOTES_TOKEN"},
        });
        registry.save(crate::registry::Stored { manifest, ..Default::default() }).await.unwrap();
        let base = serve(api(Arc::new(Admin::new(registry, secrets.clone(), auth)))).await;
        let as_ = |token: &'static str, method: reqwest::Method, path: &str, body: Option<Value>| {
            let mut req = reqwest::Client::new().request(method, format!("{base}/admin/api{path}")).bearer_auth(token);
            if let Some(b) = body {
                req = req.json(&b);
            }
            async move {
                let res = req.send().await.unwrap();
                (res.status().as_u16(), res.json::<Value>().await.unwrap_or_default())
            }
        };
        use reqwest::Method;

        let put = |path: &str| as_(MEMBER, Method::PUT, path, Some(json!({"value": "m-key"})));
        let (status, saved) = put("/secrets/MNOTES_TOKEN?server=mnotes").await;
        assert_eq!((status, saved["personal"].as_bool()), (200, Some(true)), "{saved}");
        assert_eq!(secrets.get_for(Some("token:dev"), "mnotes/MNOTES_TOKEN").unwrap().as_deref(), Some("m-key"));
        assert_eq!(secrets.get_for(None, "mnotes/MNOTES_TOKEN").unwrap(), None, "never in the shared store");
        assert_eq!(put("/secrets/MNOTES_TOKEN").await.0, 403, "a value belongs to a server");
        assert_eq!(put("/secrets/OTHER_THING?server=mnotes").await.0, 400, "only a name it reads");

        let (_, mine) = as_(MEMBER, Method::GET, "/me", None).await;
        assert_eq!(mine["personal"][0]["name"], "mnotes");
        assert_eq!(mine["personal"][0]["missing"], json!([]));
        let (_, theirs) = as_(APPROVER, Method::GET, "/me", None).await;
        assert_eq!(theirs["personal"][0]["missing"], json!(["MNOTES_TOKEN"]), "the member's key is not the approver's");

        let shared = as_(MEMBER, Method::PUT, "/secrets/SHARED_THING", Some(json!({"value": "x"}))).await;
        assert_eq!(shared.0, 403, "{}", shared.1);
        assert_eq!(as_(MEMBER, Method::GET, "/servers", None).await.0, 403);
        assert_eq!(as_(MEMBER, Method::GET, "/secrets", None).await.0, 403);
        assert_eq!(as_(MEMBER, Method::DELETE, "/servers/mnotes", None).await.0, 403);
    }

    /// Only an organization admin sees the organization and changes workspaces and members;
    /// being one also opens the rest of the page.
    #[tokio::test]
    async fn org_admins_manage_workspaces_and_members() {
        const ADMIN: &str = "org-admin-token";
        let config: AuthConfig = serde_norway::from_str("admins:\n  - { token: dev }\n").unwrap();
        let auth = Arc::new(Auth::from_config(config, Some(ADMIN.into()), Some(APPROVER.into())).unwrap());
        let registry = stored_registry();
        auth.use_store(registry.store().unwrap().clone()).unwrap();
        let base = serve(api(Arc::new(Admin::new(registry.clone(), shared_secrets(), auth.clone())))).await;
        let as_ = |token: &'static str, method: reqwest::Method, path: &str, body: Option<Value>| {
            let mut req = reqwest::Client::new().request(method, format!("{base}/admin/api{path}")).bearer_auth(token);
            if let Some(b) = body {
                req = req.json(&b);
            }
            async move {
                let res = req.send().await.unwrap();
                (res.status().as_u16(), res.json::<Value>().await.unwrap_or_default())
            }
        };
        use reqwest::Method;

        assert_eq!(as_(APPROVER, Method::GET, "/org", None).await.0, 403, "an approver is not an org admin");
        let made = as_(APPROVER, Method::POST, "/org/workspaces", Some(json!({"name": "lab"}))).await;
        assert_eq!(made.0, 403);
        assert_eq!(as_(ADMIN, Method::GET, "/servers", None).await.0, 200, "an org admin runs the page");

        let made = as_(ADMIN, Method::POST, "/org/workspaces", Some(json!({"name": "lab"}))).await;
        assert_eq!(made.0, 200, "{}", made.1);
        let ana = json!({"token": "approver", "role": "runner"});
        let added = as_(ADMIN, Method::POST, "/org/workspaces/lab/members", Some(ana.clone())).await;
        assert_eq!(added.0, 200, "{}", added.1);

        let (_, org) = as_(ADMIN, Method::GET, "/org", None).await;
        let lab = org["workspaces"].as_array().unwrap().iter().find(|w| w["name"] == "lab").unwrap().clone();
        assert_eq!(lab["members"], json!([{"token": "approver", "role": "runner", "fromConfig": false}]));
        let person = |name: &str| org["people"].as_array().unwrap().iter().find(|p| p["name"] == name).cloned();
        let approver = person("token:approver").expect("seen when it called");
        assert!(approver["workspaces"].as_array().unwrap().iter().any(|w| w["workspace"] == "lab"), "{approver}");
        assert_eq!(person("token:dev").unwrap()["admin"], true);

        // Renaming sets a display name; the name everything is keyed on stays.
        let renamed = as_(APPROVER, Method::PUT, "/org/workspaces/lab", Some(json!({"title": "Lab"}))).await;
        assert_eq!(renamed.0, 403, "only an org admin renames");
        let renamed = as_(ADMIN, Method::PUT, "/org/workspaces/lab", Some(json!({"title": " Research lab "}))).await;
        assert_eq!(renamed, (200, json!({"name": "lab", "title": "Research lab"})));
        let nowhere = as_(ADMIN, Method::PUT, "/org/workspaces/nowhere", Some(json!({"title": "X"}))).await;
        assert_eq!(nowhere.0, 400);
        let (_, org) = as_(ADMIN, Method::GET, "/org", None).await;
        let lab = org["workspaces"].as_array().unwrap().iter().find(|w| w["name"] == "lab").unwrap().clone();
        assert_eq!((lab["title"].as_str(), lab["members"].as_array().unwrap().len()), (Some("Research lab"), 1));
        let again = Auth::from_config(AuthConfig::default(), Some(ADMIN.into()), None).unwrap();
        again.use_store(registry.store().unwrap().clone()).unwrap();
        assert_eq!(again.workspace_title("lab").as_deref(), Some("Research lab"), "kept across a restart");

        let removed = as_(ADMIN, Method::DELETE, "/org/workspaces/lab/members", Some(ana)).await;
        assert_eq!(removed.1["members"], json!([]));
        assert_eq!(as_(ADMIN, Method::DELETE, "/org/workspaces/lab", None).await.0, 200);
        assert_eq!(auth.workspace_title("lab"), None, "deleting drops the display name");
        assert_eq!(as_(ADMIN, Method::DELETE, "/org/workspaces/default", None).await.0, 400, "auth.yaml's stay");
    }

    /// A server reaches only the workspaces chosen for it; a shared value never reaches a
    /// server of other workspaces, a person's own value never anyone else, and no listing or
    /// reply carries a value.
    #[tokio::test]
    async fn secrets_never_cross_workspaces_or_people() {
        const MEMBER: &str = "member-token";
        const BEA: &str = "bea-token";
        let bea_hash = hex::encode(crate::auth::hash_token(BEA));
        let config: AuthConfig = serde_norway::from_str(&format!(
            "tokens:\n  - {{ name: bea, hash: \"sha256:{bea_hash}\", scopes: [] }}\nworkspaces:\n  lab:\n    members:\n      - {{ token: bea, role: runner }}\n"
        ))
        .unwrap();
        let auth = Arc::new(Auth::from_config(config, Some(MEMBER.into()), Some(APPROVER.into())).unwrap());
        let secrets = shared_secrets();
        let registry = stored_registry();
        let base = serve(api(Arc::new(Admin::new(registry.clone(), secrets.clone(), auth)))).await;
        let as_ = |token: &'static str, method: reqwest::Method, path: &str, body: Option<Value>| {
            let mut req = reqwest::Client::new().request(method, format!("{base}/admin/api{path}")).bearer_auth(token);
            if let Some(b) = body {
                req = req.json(&b);
            }
            async move {
                let res = req.send().await.unwrap();
                (res.status().as_u16(), res.json::<Value>().await.unwrap_or_default())
            }
        };
        use reqwest::Method;
        let api_url = notes_api("lab-key").await;
        let upstream = json!({"openapi": {"spec": format!("{api_url}/openapi.json"), "base_url": api_url}});
        let add = |name: &str, personal: bool, ws: &[&str], extra: Value| {
            let mut body = json!({"name": name, "upstream": upstream, "personal": personal, "workspaces": ws});
            body.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
            body
        };

        // Who it is for is always chosen, among workspaces that exist.
        let unchosen = json!({"name": "x", "upstream": upstream, "token": "t"});
        assert_eq!(as_(APPROVER, Method::POST, "/servers", Some(unchosen)).await.0, 422);
        let nowhere = as_(APPROVER, Method::POST, "/servers", Some(add("x", false, &[], json!({})))).await;
        assert_eq!(nowhere.0, 400, "{}", nowhere.1);
        let unknown = as_(APPROVER, Method::POST, "/servers", Some(add("x", false, &["mars"], json!({})))).await;
        assert_eq!(unknown.0, 400, "{}", unknown.1);
        assert!(registry.entries().is_empty());

        // Shared with lab only: default never sees it.
        let lab = as_(
            APPROVER,
            Method::POST,
            "/servers",
            Some(add("labnotes", false, &["lab"], json!({"token": "lab-key"}))),
        )
        .await;
        assert_eq!((lab.0, &lab.1["workspaces"]), (200, &json!(["lab"])), "{}", lab.1);
        assert!(registry.by_namespace("default", "labnotes").is_none());
        assert!(registry.by_namespace("lab", "labnotes").is_some());
        let refused = registry.call("default", "labnotes", "listNotes", json!({}), None).await.unwrap_err();
        assert!(refused.contains("unknown namespace"), "{refused}");

        // A server of another workspace naming lab's variable, by variable or template, gets a
        // value of its own: never lab's, and it never overwrites lab's.
        for (thief, extra, own) in [
            ("thief-a", json!({"env": {"LABNOTES_TOKEN": ""}}), None),
            ("thief-b", json!({"env": {"LABNOTES_TOKEN": "mine-now"}}), Some("mine-now")),
            (
                "thief-c",
                json!({"upstream": {"openapi": upstream["openapi"], "login": {"command": "sh", "input": "{{LABNOTES_TOKEN}}"}}}),
                None,
            ),
        ] {
            let (status, body) =
                as_(APPROVER, Method::POST, "/servers", Some(add(thief, false, &["default"], extra))).await;
            assert_eq!(status, 200, "{body}");
            let key = crate::secrets::scoped(thief, "LABNOTES_TOKEN");
            assert_eq!(crate::secrets::lookup(&key).as_deref(), own, "{thief} reads only its own");
            assert_eq!(as_(APPROVER, Method::DELETE, &format!("/servers/{thief}"), None).await.0, 200);
        }
        assert_eq!(secrets.get("labnotes/LABNOTES_TOKEN").unwrap().as_deref(), Some("lab-key"), "never overwritten");
        assert_eq!(secrets.get("thief-b/LABNOTES_TOKEN").unwrap(), None, "a removed server's values go with it");

        // A personal server: the adder's key and a member's own are each theirs alone.
        let pn = as_(
            APPROVER,
            Method::POST,
            "/servers",
            Some(add("pn", true, &["default"], json!({"token": "approver-own"}))),
        )
        .await;
        assert_eq!(pn.0, 200, "{}", pn.1);
        let own = as_(MEMBER, Method::PUT, "/secrets/PN_TOKEN?server=pn", Some(json!({"value": "member-own"}))).await;
        assert_eq!(own.0, 200, "{}", own.1);
        assert_eq!(secrets.get_for(Some("token:dev"), "pn/PN_TOKEN").unwrap().as_deref(), Some("member-own"));
        assert_eq!(secrets.get_for(Some("token:approver"), "pn/PN_TOKEN").unwrap().as_deref(), Some("approver-own"));
        assert_eq!(secrets.get("pn/PN_TOKEN").unwrap(), None, "never shared");
        // Another server naming the same variable never reads someone's own value, even in the same workspace.
        let (status, body) = as_(
            APPROVER,
            Method::POST,
            "/servers",
            Some(add("pn-copy", true, &["default"], json!({"env": {"PN_TOKEN": ""}}))),
        )
        .await;
        assert_eq!(status, 200, "{body}");
        let copy = registry.entries().into_iter().find(|e| e.name == "pn-copy").unwrap();
        assert_eq!(copy.missing_secrets(Some("token:approver")), ["PN_TOKEN"]);
        assert_eq!(copy.missing_secrets(Some("token:dev")), ["PN_TOKEN"]);
        assert_eq!(as_(APPROVER, Method::DELETE, "/servers/pn-copy", None).await.0, 200);
        assert_eq!(secrets.get_for(Some("token:dev"), "pn/PN_TOKEN").unwrap().as_deref(), Some("member-own"));

        // No reply to the approver, nor to the member, carries a value.
        for (who, path) in [
            (APPROVER, "/secrets"),
            (APPROVER, "/servers"),
            (APPROVER, "/servers/pn"),
            (APPROVER, "/me"),
            (MEMBER, "/me"),
        ] {
            let (status, body) = as_(who, Method::GET, path, None).await;
            assert_eq!(status, 200, "{path}: {body}");
            let text = body.to_string();
            for value in ["member-own", "approver-own", "lab-key"] {
                assert!(!text.contains(value), "{path} shows {value}: {text}");
            }
        }
        let (_, listed) = as_(APPROVER, Method::GET, "/secrets", None).await;
        let names: Vec<(&str, &str, bool)> = listed["secrets"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|s| s["name"] == "PN_TOKEN")
            .map(|s| (s["name"].as_str().unwrap(), s["server"].as_str().unwrap(), s["personal"].as_bool().unwrap()))
            .collect();
        assert_eq!(names, [("PN_TOKEN", "pn", true)], "only the approver's own entry");
        // A member deletes only their own value; the approver's stays.
        assert_eq!(as_(MEMBER, Method::DELETE, "/secrets/PN_TOKEN?server=pn", None).await.0, 200);
        assert_eq!(secrets.get_for(Some("token:approver"), "pn/PN_TOKEN").unwrap().as_deref(), Some("approver-own"));
        let again = as_(MEMBER, Method::PUT, "/secrets/PN_TOKEN?server=pn", Some(json!({"value": "member-own"})));
        assert_eq!(again.await.0, 200);

        // Bea acts in lab only: the personal server of default is not hers to see or sign in to.
        let (_, bea) = as_(BEA, Method::GET, "/me", None).await;
        assert_eq!(bea["personal"], json!([]), "{bea}");
        assert_eq!(bea["workspaces"], json!(["lab"]), "the page opens in her own workspace, not default");
        assert_eq!(as_(BEA, Method::POST, "/servers/pn/signin-link", None).await.0, 404);
        assert_eq!(as_(BEA, Method::GET, "/secrets", None).await.0, 403);
        let shared =
            as_(BEA, Method::PUT, "/secrets/LABNOTES_TOKEN?server=labnotes", Some(json!({"value": "bea"}))).await;
        assert_eq!(shared.0, 404, "lab's shared server is not hers to set: {}", shared.1);
        assert_eq!(as_(BEA, Method::PUT, "/secrets/LABNOTES_TOKEN", Some(json!({"value": "bea"}))).await.0, 403);
        assert_eq!(secrets.get("labnotes/LABNOTES_TOKEN").unwrap().as_deref(), Some("lab-key"));

        // Who it is for changes later; values of the old kind are deleted, not handed over.
        let (status, body) = as_(
            APPROVER,
            Method::PUT,
            "/servers/pn/access",
            Some(json!({"personal": false, "workspaces": ["default"]})),
        )
        .await;
        assert_eq!((status, body["personal"].as_bool()), (200, Some(false)), "{body}");
        assert_eq!(secrets.get_for(Some("token:dev"), "pn/PN_TOKEN").unwrap(), None);
        assert_eq!(secrets.get_for(Some("token:approver"), "pn/PN_TOKEN").unwrap(), None);
        assert_eq!(secrets.get("pn/PN_TOKEN").unwrap(), None, "no one's own value became the shared one");
        let both = json!({"personal": false, "workspaces": ["default", "lab"]});
        let (status, body) = as_(APPROVER, Method::PUT, "/servers/labnotes/access", Some(both)).await;
        assert_eq!((status, &body["workspaces"]), (200, &json!(["default", "lab"])), "{body}");
        assert!(registry.by_namespace("default", "labnotes").is_some());
        let mine = json!({"personal": true, "workspaces": ["lab"]});
        assert_eq!(as_(APPROVER, Method::PUT, "/servers/labnotes/access", Some(mine)).await.0, 200);
        assert_eq!(
            secrets.get("labnotes/LABNOTES_TOKEN").unwrap(),
            None,
            "the shared key went with the shared credentials"
        );
        assert_eq!(
            as_(BEA, Method::PUT, "/servers/labnotes/access", Some(json!({"personal": false, "workspaces": ["lab"]})))
                .await
                .0,
            403
        );
    }

    /// A server that cannot start says why to whoever adds it, from what it printed; a value it
    /// prints of its own is never shown, and a personal server's output is its person's alone.
    #[tokio::test]
    async fn a_server_that_will_not_start_says_why() {
        const MEMBER: &str = "member-token";
        let hash = |t: &str| hex::encode(crate::auth::hash_token(t));
        let config: AuthConfig = serde_norway::from_str(&format!(
            "tokens:\n  - {{ name: caro, hash: \"sha256:{}\", scopes: [] }}\n  - {{ name: dan, hash: \"sha256:{}\", scopes: [] }}\nworkspaces:\n  lab:\n    members:\n      - {{ token: caro, role: approver }}\n      - {{ token: dan, role: approver }}\n",
            hash("caro-token"),
            hash("dan-token")
        ))
        .unwrap();
        let auth = Arc::new(Auth::from_config(config, Some(MEMBER.into()), Some(APPROVER.into())).unwrap());
        let registry = stored_registry();
        let base = serve(api(Arc::new(Admin::new(registry, shared_secrets(), auth)))).await;
        let as_ = |token: &'static str, method: reqwest::Method, path: &str, body: Option<Value>| {
            let mut req = reqwest::Client::new().request(method, format!("{base}/admin/api{path}")).bearer_auth(token);
            if let Some(b) = body {
                req = req.json(&b);
            }
            async move {
                let res = req.send().await.unwrap();
                (res.status().as_u16(), res.json::<Value>().await.unwrap_or_default())
            }
        };
        use reqwest::Method;
        let crash = |script: &str| json!({"command": "sh", "args": ["-c", script]});
        let add = |name: &str, personal: bool, ws: &[&str], script: &str, env: Value| json!({"name": name, "upstream": crash(script), "personal": personal, "workspaces": ws, "env": env});
        let text = |v: &Value| v.to_string();

        // Shared: the add answers with the reason and the process's last words; the list has
        // the reason alone; the log has both the attempt and the lines.
        let (status, added) = as_(
            "caro-token",
            Method::POST,
            "/servers",
            Some(add("lg-boom", false, &["lab"], "echo 'cannot run cargo: gone' >&2; exit 1", json!({}))),
        )
        .await;
        assert_eq!(status, 200, "{added}");
        let error = added["error"].as_str().unwrap();
        assert!(error.contains("\nIts output:\ncannot run cargo: gone"), "{error}");
        let (_, listed) = as_("caro-token", Method::GET, "/servers", None).await;
        let row = listed.as_array().unwrap().iter().find(|s| s["name"] == "lg-boom").unwrap();
        assert!(!row["error"].as_str().unwrap().contains("Its output"), "the list names the reason only: {row}");
        assert_eq!(row["lastOutput"], "cannot run cargo: gone", "{row}");
        let (status, log) = as_("caro-token", Method::GET, "/servers/lg-boom/log", None).await;
        assert_eq!(status, 200, "{log}");
        assert_eq!(log["lines"][0]["text"], "cannot run cargo: gone", "{log}");
        assert_eq!((log["attempts"][0]["ok"].as_bool(), log["attempts"].as_array().unwrap().len()), (Some(false), 1));
        assert!(log["attempts"][0]["outcome"].as_str().unwrap().len() > 3, "{log}");

        // A value the server prints is hidden in the add's answer, the detail and the log.
        let leaky = add(
            "lg-leak",
            false,
            &["lab"],
            "echo \"key=$LG_KEY\" >&2; echo \"again $LG_KEY\" >&2; exit 1",
            json!({"LG_KEY": "hunter2-hunter2"}),
        );
        let (status, added) = as_("caro-token", Method::POST, "/servers", Some(leaky)).await;
        assert_eq!(status, 200, "{added}");
        let (_, detail) = as_("caro-token", Method::GET, "/servers/lg-leak", None).await;
        let (_, log) = as_("caro-token", Method::GET, "/servers/lg-leak/log", None).await;
        for shown in [&added, &detail, &log] {
            assert!(!text(shown).contains("hunter2"), "{shown}");
        }
        assert!(text(&log).contains("again ***"), "{log}");

        // Outside her reach it is not there.
        assert_eq!(
            as_(APPROVER, Method::POST, "/servers", Some(add("lg-def", false, &["default"], "exit 1", json!({}))))
                .await
                .0,
            200
        );
        assert_eq!(as_("caro-token", Method::GET, "/servers/lg-def/log", None).await.0, 404);
        assert_eq!(as_(APPROVER, Method::GET, "/servers/lg-def/log", None).await.0, 200);
        assert_eq!(as_(MEMBER, Method::GET, "/servers/lg-boom/log", None).await.0, 403);

        // The connection a run uses: down here, refusing to start says why, and a shared one is
        // stopped by a full manager only.
        let (status, warm) = as_("caro-token", Method::GET, "/servers/lg-boom/warm", None).await;
        assert_eq!((status, warm["up"].clone(), warm["personal"].clone()), (200, json!(false), json!(false)), "{warm}");
        assert_eq!(as_("caro-token", Method::PUT, "/servers/lg-boom/warm", None).await.0, 502);
        assert_eq!(as_("caro-token", Method::DELETE, "/servers/lg-boom/warm", None).await.0, 403);
        assert_eq!(as_(APPROVER, Method::DELETE, "/servers/lg-def/warm", None).await.0, 200);

        // Personal: each person's start is theirs; the other approver's log is empty, and the
        // add of a person whose own start fails carries the output.
        let (status, mine) = as_(
            "caro-token",
            Method::POST,
            "/servers",
            Some(add(
                "lg-me",
                true,
                &["lab"],
                "echo caro-$((40+2)) >&2; exit 1",
                json!({"LG_ME_KEY": "caro-own-value"}),
            )),
        )
        .await;
        assert_eq!(status, 400, "{mine}");
        assert!(mine["error"].as_str().unwrap().contains("Its output:\ncaro-42"), "{mine}");
        let (_, caro) = as_("caro-token", Method::GET, "/servers/lg-me/log", None).await;
        assert_eq!(caro["lines"][0]["text"], "caro-42", "{caro}");
        let (status, dan) = as_("dan-token", Method::GET, "/servers/lg-me/log", None).await;
        assert_eq!((status, &dan["lines"], &dan["attempts"]), (200, &json!([]), &json!([])), "{dan}");
        let (_, dan_detail) = as_("dan-token", Method::GET, "/servers/lg-me", None).await;
        assert!(!text(&dan_detail).contains("caro-42"), "{dan_detail}");
        let (_, full) = as_(APPROVER, Method::GET, "/servers/lg-me/log", None).await;
        assert!(!text(&full).contains("caro-42"), "a full manager reads their own buffer too: {full}");
    }

    /// An approver of lab alone adds and manages lab's servers, their secrets, tags and flows,
    /// and sees nothing granted beyond lab.
    #[tokio::test]
    async fn workspace_approvers_manage_their_own_servers_only() {
        const MEMBER: &str = "member-token";
        const CARO: &str = "caro-token";
        let caro_hash = hex::encode(crate::auth::hash_token(CARO));
        let config: AuthConfig = serde_norway::from_str(&format!(
            "tokens:\n  - {{ name: caro, hash: \"sha256:{caro_hash}\", scopes: [] }}\nworkspaces:\n  lab:\n    members:\n      - {{ token: caro, role: approver }}\n"
        ))
        .unwrap();
        let auth = Arc::new(Auth::from_config(config, Some(MEMBER.into()), Some(APPROVER.into())).unwrap());
        let secrets = shared_secrets();
        let registry = stored_registry();
        let store = registry.store().unwrap().clone();
        let activity =
            (Arc::new(crate::telemetry::RunLog::new(store.clone())), Arc::new(crate::events::Bus::new(store)));
        let admin = Arc::new(Admin::new(registry.clone(), secrets.clone(), auth).with_activity(activity.0, activity.1));
        let base = serve(api(admin.clone())).await;
        let as_ = |token: &'static str, method: reqwest::Method, path: &str, body: Option<Value>| {
            let mut req = reqwest::Client::new().request(method, format!("{base}/admin/api{path}")).bearer_auth(token);
            if let Some(b) = body {
                req = req.json(&b);
            }
            async move {
                let res = req.send().await.unwrap();
                (res.status().as_u16(), res.json::<Value>().await.unwrap_or_default())
            }
        };
        use reqwest::Method;
        let api_url = notes_api("wm-key").await;
        let upstream = json!({"openapi": {"spec": format!("{api_url}/openapi.json"), "base_url": api_url}});
        let add = |name: &str, ws: &[&str]| json!({"name": name, "upstream": upstream, "personal": false, "workspaces": ws, "token": "wm-key"});
        let names = |v: &Value| {
            v.as_array().unwrap().iter().map(|s| s["name"].as_str().unwrap().to_string()).collect::<Vec<_>>()
        };

        // The page tells Caro where she manages.
        let (_, me) = as_(CARO, Method::GET, "/me", None).await;
        assert_eq!((&me["manages"], &me["approver"]), (&json!(["lab"]), &json!(false)), "{me}");

        // She adds to lab only.
        let ok = as_(CARO, Method::POST, "/servers", Some(add("carolab", &["lab"]))).await;
        assert_eq!((ok.0, &ok.1["workspaces"]), (200, &json!(["lab"])), "{}", ok.1);
        for ws in [&["default"][..], &["lab", "default"]] {
            let (status, body) = as_(CARO, Method::POST, "/servers", Some(add("caroboth", ws))).await;
            assert_eq!(status, 403, "{ws:?}: {body}");
        }
        assert!(registry.entries().iter().all(|e| e.name != "caroboth"));

        // A server granted beyond lab is not there for her, even when lab sees it too.
        let both = as_(APPROVER, Method::POST, "/servers", Some(add("deflab", &["default", "lab"]))).await;
        assert_eq!(both.0, 200, "{}", both.1);
        let (_, listed) = as_(CARO, Method::GET, "/servers", None).await;
        assert_eq!(names(&listed), ["carolab"]);

        // The list is the workspace's, grouped by who holds the credentials: lab's own, shared
        // with another workspace, or each person's. Caro sees deflab (lab has it) but only as a
        // member would: read-only, and naming only the workspaces she approves in.
        let mut personal = add("carapersonal", &["lab"]);
        personal["personal"] = json!(true);
        assert_eq!(as_(CARO, Method::POST, "/servers", Some(personal)).await.0, 200);
        let (status, lab) = as_(CARO, Method::GET, "/servers?workspace=lab", None).await;
        assert_eq!(status, 200, "{lab}");
        let category = |list: &Value, name: &str| {
            list.as_array().unwrap().iter().find(|s| s["name"] == name).map(|s| s["category"].clone())
        };
        assert_eq!(names(&lab), ["carapersonal", "carolab", "deflab"]);
        assert_eq!(category(&lab, "carolab"), Some(json!("workspace")), "{lab}");
        assert_eq!(category(&lab, "deflab"), Some(json!("shared")), "{lab}");
        assert_eq!(category(&lab, "carapersonal"), Some(json!("private")), "{lab}");
        let deflab = lab.as_array().unwrap().iter().find(|s| s["name"] == "deflab").unwrap();
        assert_eq!((&deflab["managed"], &deflab["workspaces"]), (&json!(false), &json!(["lab"])), "{deflab}");
        assert!(deflab.get("error").is_none() && deflab.get("networkMode").is_none(), "{deflab}");
        // Not a workspace she acts in.
        assert_eq!(as_(CARO, Method::GET, "/servers?workspace=default", None).await.0, 403);
        // An administrator sees each workspace's own list.
        let (_, def) = as_(APPROVER, Method::GET, "/servers?workspace=default", None).await;
        assert_eq!(names(&def), ["deflab"], "{def}");
        let (_, lab_all) = as_(APPROVER, Method::GET, "/servers?workspace=lab", None).await;
        assert_eq!(names(&lab_all), ["carapersonal", "carolab", "deflab"], "{lab_all}");
        assert!(lab_all.as_array().unwrap().iter().all(|s| s.get("managed").is_none()), "{lab_all}");

        // The same for what else the page shows: the secrets and the network of the open workspace.
        let secret_servers = |v: &Value| {
            let mut servers: Vec<String> = v["secrets"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|s| s["level"] == "server")
                .filter_map(|s| s["server"].as_str().map(str::to_string))
                .collect();
            servers.sort();
            servers.dedup();
            servers
        };
        let (_, default_secrets) = as_(APPROVER, Method::GET, "/secrets?workspace=default", None).await;
        assert_eq!(secret_servers(&default_secrets), ["deflab"], "{default_secrets}");
        let (_, lab_secrets) = as_(APPROVER, Method::GET, "/secrets?workspace=lab", None).await;
        assert_eq!(secret_servers(&lab_secrets), ["carolab", "deflab"], "{lab_secrets}");
        let (_, caro_secrets) = as_(CARO, Method::GET, "/secrets?workspace=lab", None).await;
        assert_eq!(
            secret_servers(&caro_secrets),
            ["carapersonal", "carolab"],
            "her own servers and her own personal value; deflab is not hers to manage: {caro_secrets}"
        );
        assert_eq!(as_(CARO, Method::GET, "/secrets?workspace=default", None).await.0, 403);
        let (_, default_net) = as_(APPROVER, Method::GET, "/network?workspace=default", None).await;
        assert_eq!(names(&default_net), ["deflab"], "{default_net}");
        let (_, lab_net) = as_(APPROVER, Method::GET, "/network?workspace=lab", None).await;
        assert_eq!(names(&lab_net), ["carapersonal", "carolab", "deflab"], "{lab_net}");
        for (method, path, body) in [
            (Method::GET, "/servers/deflab", None),
            (Method::DELETE, "/servers/deflab", None),
            (Method::POST, "/servers/deflab/review", Some(json!({"risk": {}}))),
            (Method::PUT, "/servers/deflab/access", Some(json!({"personal": false, "workspaces": ["lab"]}))),
            (Method::PUT, "/servers/deflab/tags", Some(json!({"tags": ["x"]}))),
            (Method::DELETE, "/servers/deflab/tags", None),
            (Method::PUT, "/servers/deflab/network", Some(json!({"network": "none"}))),
        ] {
            let (status, body) = as_(CARO, method, path, body).await;
            assert_eq!(status, 404, "{path}: {body}");
        }
        let mut replace = add("deflab", &["lab"]);
        replace["replace"] = json!(true);
        assert_eq!(as_(CARO, Method::POST, "/servers", Some(replace)).await.0, 409);
        // Taken by a server she does not see: not said to exist.
        let (status, taken) = as_(CARO, Method::POST, "/servers", Some(add("deflab", &["lab"]))).await;
        assert_eq!((status, taken["error"].as_str()), (409, Some("the name deflab is not available")), "{taken}");

        // Lab's leases, pipelines and pending writes neither name nor count deflab for her.
        use crate::policy::leases::Allow;
        let allow = |server: &str| Allow { server: server.into(), tools: vec![], risk: None };
        admin
            .registry
            .leases
            .request("lab", "token:agent", "tidy", vec![allow("deflab"), allow("carolab")], None, None)
            .unwrap();
        let scope = |v: &Value| -> Vec<String> {
            v["leases"][0]["scope"]
                .as_array()
                .unwrap()
                .iter()
                .map(|s| s["server"].as_str().unwrap().to_string())
                .collect()
        };
        assert_eq!(scope(&as_(CARO, Method::GET, "/leases?workspace=lab", None).await.1), ["carolab", "other servers"]);
        assert_eq!(scope(&as_(APPROVER, Method::GET, "/leases?workspace=lab", None).await.1), ["deflab", "carolab"]);
        for ns in ["deflab", "deflab", "carolab"] {
            admin.registry.approvals.propose("lab", None, ns, "write", json!({}), "r".into(), &[]);
        }
        assert_eq!(as_(CARO, Method::GET, "/overview?workspace=lab", None).await.1["pending"], 1);
        assert_eq!(admin.registry.approvals.list("lab", Some("pending")).len(), 3, "two are deflab's");
        let mut pipelines = json!({"triggers": [{
            "when": {"upstream": {"server": "deflab", "event": "e"}},
            "approvedWrites": [{"tool": "deflab.a"}, {"tool": "deflab.b"}, {"tool": "carolab.c"}, {"tool": "memory.put"}],
        }]});
        let caro = admin.auth.identify(CARO).await.unwrap();
        super::hide_in_pipelines(&admin, &caro, &mut pipelines);
        assert_eq!(
            pipelines["triggers"][0],
            json!({"when": {"upstream": {"server": "other servers", "event": "e"}},
                   "approvedWrites": [{"tool": "carolab.c"}, {"tool": "memory.put"}, {"tool": "other servers"}]})
        );
        let deflab = registry.entries().into_iter().find(|e| e.name == "deflab").unwrap();
        assert_eq!(deflab.workspaces, ["default", "lab"], "untouched");
        assert!(deflab.server_tags().is_empty());
        // Nor does her own server leave lab.
        let wider = json!({"personal": false, "workspaces": ["lab", "default"]});
        assert_eq!(as_(CARO, Method::PUT, "/servers/carolab/access", Some(wider)).await.0, 403);

        // Secrets: her server's, never deflab's, nor one no server reads.
        let (_, listed) = as_(CARO, Method::GET, "/secrets", None).await;
        let listed = names(&listed["secrets"]);
        assert!(listed.contains(&"CAROLAB_TOKEN".into()) && !listed.contains(&"DEFLAB_TOKEN".into()), "{listed:?}");
        for (method, path, refused) in [
            (Method::PUT, "/secrets/DEFLAB_TOKEN?server=deflab", 404),
            (Method::DELETE, "/secrets/DEFLAB_TOKEN?server=deflab", 404),
            (Method::PUT, "/secrets/DEFLAB_TOKEN", 403),
            (Method::PUT, "/secrets/WM_NOBODY_READS", 403),
        ] {
            let (status, body) = as_(CARO, method, path, Some(json!({"value": "caro"}))).await;
            assert_eq!(status, refused, "{path}: {body}");
        }
        assert_eq!(secrets.get("deflab/DEFLAB_TOKEN").unwrap().as_deref(), Some("wm-key"));
        let set =
            as_(CARO, Method::PUT, "/secrets/CAROLAB_TOKEN?server=carolab", Some(json!({"value": "wm-key"}))).await;
        assert_eq!(set.0, 200, "{}", set.1);

        // Tags and flows of lab; never default's, nor what is global.
        assert_eq!(as_(CARO, Method::GET, "/tags?workspace=lab", None).await.0, 200);
        let tag = json!({"tools": ["carolab.*"]});
        assert_eq!(as_(CARO, Method::PUT, "/tags/mine?workspace=lab", Some(tag.clone())).await.0, 200);
        for (method, path, body) in [
            (Method::GET, "/tags?workspace=default", None),
            (Method::PUT, "/tags/mine?workspace=default", Some(tag)),
            (Method::GET, "/flows?workspace=default", None),
            (Method::GET, "/scripts?workspace=default", None),
            (Method::GET, "/network", None),
            (Method::GET, "/clients?workspace=lab", None),
            (Method::GET, "/org", None),
        ] {
            let (status, body) = as_(CARO, method, path, body).await;
            assert_eq!(status, 403, "{path}: {body}");
        }
        // Lab's pipelines, events and leases are hers to run and decide; default's are not.
        for (method, path, status) in [
            (Method::GET, "/leases?workspace=lab", 200),
            (Method::POST, "/leases/nope/approve?workspace=lab", 409),
            (Method::POST, "/leases/nope/revoke?workspace=lab", 404),
            // Past the access check: this test server runs no pipelines.
            (Method::GET, "/pipelines?workspace=lab", 404),
            (Method::GET, "/events?workspace=lab", 200),
            (Method::GET, "/leases?workspace=default", 403),
            (Method::POST, "/leases/nope/approve?workspace=default", 403),
            (Method::POST, "/leases/nope/revoke?workspace=default", 403),
            (Method::GET, "/pipelines?workspace=default", 403),
            (Method::POST, "/pipelines/x/run?workspace=default", 403),
            (Method::GET, "/events?workspace=default", 403),
        ] {
            let (got, body) = as_(CARO, method, path, None).await;
            assert_eq!(got, status, "{path}: {body}");
        }
        assert_eq!(as_(CARO, Method::DELETE, "/servers/carolab", None).await.0, 200);

        // A full manager still sees and manages everything; a plain member only signs in.
        let (_, all) = as_(APPROVER, Method::GET, "/servers", None).await;
        assert_eq!(names(&all), ["carapersonal", "deflab"]);
        let (_, me) = as_(APPROVER, Method::GET, "/me", None).await;
        assert_eq!((&me["manages"], &me["approver"]), (&json!(["default", "lab"]), &json!(true)), "{me}");
        let offered: Vec<_> = me["choices"].as_array().unwrap().iter().map(|c| c["name"].clone()).collect();
        assert_eq!(offered, [json!("default"), json!("lab")], "a manager is offered every workspace: {me}");
        assert_eq!(as_(APPROVER, Method::GET, "/tags?workspace=lab", None).await.0, 200);
        let (_, me) = as_(MEMBER, Method::GET, "/me", None).await;
        assert_eq!(me["manages"], json!([]), "{me}");
        for (method, path) in
            [(Method::GET, "/servers"), (Method::GET, "/secrets"), (Method::GET, "/tags?workspace=default")]
        {
            assert_eq!(as_(MEMBER, method, path, None).await.0, 403, "{path}");
        }
        let (status, _) = as_(MEMBER, Method::POST, "/servers", Some(add("memberadd", &["default"]))).await;
        assert_eq!(status, 403);
    }

    /// Two servers read the same variable, one shared in default and one personal and offered:
    /// each keeps its own value. An approver of another workspace enables the offered one there,
    /// calls it with their own key, and gets no say over it nor sight of who else uses it.
    #[tokio::test]
    async fn offered_servers_and_values_of_their_own() {
        let token = |name: &str| {
            format!(
                "  - {{ name: {name}, hash: \"sha256:{}\", scopes: [] }}\n",
                hex::encode(crate::auth::hash_token(name))
            )
        };
        let yaml = format!(
            "tokens:\n{}{}workspaces:\n  caro:\n    members:\n      - {{ token: caro, role: approver }}\n  dan:\n    members:\n      - {{ token: dan, role: approver }}\n",
            token("caro"),
            token("dan"),
        );
        let auth =
            Arc::new(Auth::from_config(serde_norway::from_str(&yaml).unwrap(), None, Some(APPROVER.into())).unwrap());
        let secrets = shared_secrets();
        let registry = stored_registry();
        let admin = Arc::new(Admin::new(registry.clone(), secrets.clone(), auth));
        let base = serve(api(admin.clone())).await;
        let as_ = |token: &'static str, method: reqwest::Method, path: &str, body: Option<Value>| {
            let mut req = reqwest::Client::new().request(method, format!("{base}/admin/api{path}")).bearer_auth(token);
            if let Some(b) = body {
                req = req.json(&b);
            }
            async move {
                let res = req.send().await.unwrap();
                (res.status().as_u16(), res.json::<Value>().await.unwrap_or_default())
            }
        };
        use reqwest::Method;
        let (admin_api, caro_api) = (notes_api("admin-key").await, notes_api("caro-key").await);
        let manifest = |name: &str, personal: bool, ws: &[&str], api: &str| {
            json!({
                "name": name, "credentials": if personal { "personal" } else { "shared" }, "workspaces": ws,
                "upstream": {"openapi": {"spec": format!("{api}/openapi.json"), "base_url": api}, "token_env": "RUSTFS_KEY"},
            })
        };
        for m in [
            manifest("rustfs", false, &["default"], &admin_api),
            manifest("rustfs-p", true, &["default", "dan"], &caro_api),
        ] {
            registry.save(crate::registry::Stored { manifest: m, ..Default::default() }).await.unwrap();
        }
        let get = |name: &str| registry.entries().into_iter().find(|e| e.name == name).unwrap();

        // Only a personal server is offered.
        let offer = || Some(json!({"offered": true}));
        assert_eq!(as_(APPROVER, Method::PUT, "/servers/rustfs/offered", offer()).await.0, 400);
        assert_eq!(
            as_("caro", Method::PUT, "/servers/rustfs-p/offered", offer()).await.0,
            403,
            "a full manager's call"
        );
        let (status, body) = as_(APPROVER, Method::PUT, "/servers/rustfs-p/offered", offer()).await;
        assert_eq!((status, &body["offered"]), (200, &json!(true)), "{body}");
        let shared = json!({"personal": false, "workspaces": ["default"]});
        assert_eq!(as_(APPROVER, Method::PUT, "/servers/rustfs-p/access", Some(shared)).await.0, 400, "stays personal");

        // The same variable, two values: the shared server's and Caro's own.
        let set = |who: &'static str, server: &str, value: &str| {
            as_(who, Method::PUT, &format!("/secrets/RUSTFS_KEY?server={server}"), Some(json!({"value": value})))
        };
        assert_eq!(set(APPROVER, "rustfs", "admin-key").await.0, 200);
        assert_eq!(set("caro", "rustfs-p", "caro-key").await.0, 404, "not enabled in her workspace yet");

        // Caro sees the catalog of her workspace only: no shared server, no other workspaces.
        let (_, cat) = as_("caro", Method::GET, "/catalog?workspace=caro", None).await;
        let names: Vec<&str> = cat["servers"].as_array().unwrap().iter().map(|s| s["name"].as_str().unwrap()).collect();
        assert_eq!(names, ["rustfs-p"], "{cat}");
        assert_eq!(cat["servers"][0]["enabled"], false);
        assert!(!cat.to_string().contains("dan") && !cat.to_string().contains("default"), "{cat}");
        assert_eq!(as_("caro", Method::GET, "/catalog?workspace=dan", None).await.0, 403);
        let enable = |name: &str, ws: &str, on: bool| {
            as_("caro", Method::PUT, &format!("/catalog/{name}?workspace={ws}"), Some(json!({"enabled": on})))
        };
        assert_eq!(enable("rustfs", "caro", true).await.0, 404, "not offered");
        assert_eq!(enable("rustfs-p", "dan", true).await.0, 403, "not her workspace");
        assert_eq!(enable("rustfs-p", "caro", true).await.0, 200);
        assert_eq!(get("rustfs-p").workspaces, ["default", "dan", "caro"]);

        // Her own key: it connects with hers; nobody else's, and no shared value, reaches it.
        let (status, saved) = set("caro", "rustfs-p", "caro-key").await;
        assert_eq!((status, &saved["personal"]), (200, &json!(true)), "{saved}");
        assert_eq!(get("rustfs-p").discover(Some("token:caro")).await.unwrap().len(), 2);
        assert!(get("rustfs-p").discover(Some("token:dan")).await.is_err(), "dan has no key of his own");
        assert_eq!(get("rustfs-p").missing_secrets(Some("token:approver")), ["RUSTFS_KEY"]);
        assert_eq!(get("rustfs").discover(None).await.unwrap().len(), 2, "the shared one keeps its own");
        assert_eq!(secrets.get("rustfs/RUSTFS_KEY").unwrap().as_deref(), Some("admin-key"));
        assert_eq!(secrets.get_for(Some("token:caro"), "rustfs-p/RUSTFS_KEY").unwrap().as_deref(), Some("caro-key"));
        assert_eq!(secrets.get("RUSTFS_KEY").unwrap(), None, "no value under the plain name");

        // Enabling gives her no say over it, nor sight of its other workspaces.
        let (_, listed) = as_("caro", Method::GET, "/servers", None).await;
        assert!(listed.as_array().unwrap().is_empty(), "{listed}");
        for (method, path, body) in [
            (Method::GET, "/servers/rustfs-p", None),
            (Method::DELETE, "/servers/rustfs-p", None),
            (Method::POST, "/servers/rustfs-p/review", Some(json!({"risk": {}}))),
            (Method::PUT, "/servers/rustfs-p/access", Some(json!({"personal": true, "workspaces": ["caro"]}))),
            (Method::PUT, "/servers/rustfs-p/tags", Some(json!({"tags": ["x"]}))),
        ] {
            let (status, body) = as_("caro", method, path, body).await;
            assert_eq!(status, 404, "{path}: {body}");
        }
        let (_, me) = as_("caro", Method::GET, "/me", None).await;
        assert_eq!(me["personal"][0]["workspaces"], json!(["caro"]), "{me}");
        assert_eq!(
            (&me["home"], &me["choices"]),
            (&json!("caro"), &json!([{"name": "caro", "role": "approver"}])),
            "{me}"
        );
        assert!(!me.to_string().contains("dan"), "{me}");

        // Disabled, only her workspace goes.
        assert_eq!(enable("rustfs-p", "caro", false).await.0, 200);
        assert_eq!(get("rustfs-p").workspaces, ["default", "dan"]);
        assert_eq!(as_("caro", Method::GET, "/me", None).await.1["personal"], json!([]));

        // Taken out of the catalog while her enabling waited for the edit lock: refused.
        let held = admin.catalog.lock().await;
        let url = format!("{base}/admin/api/catalog/rustfs-p?workspace=caro");
        let waiting = tokio::spawn(async move {
            let res = reqwest::Client::new().put(url).bearer_auth("caro").json(&json!({"enabled": true})).send().await;
            res.unwrap().status().as_u16()
        });
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        let mut stored = registry.stored("rustfs-p").unwrap().unwrap();
        stored.manifest["offered"] = json!(false);
        registry.save(stored).await.unwrap();
        drop(held);
        assert_eq!(waiting.await.unwrap(), 404);
        assert!(!get("rustfs-p").granted("caro"));
    }

    /// A value has a level and stays there: two servers read the same variable, each its own;
    /// a workspace's value reaches only the shared servers of that workspace; a global one never
    /// a personal server; workspaces that disagree are refused, not picked from.
    #[tokio::test]
    async fn values_have_a_level_and_stay_there() {
        let token = |name: &str| {
            format!(
                "  - {{ name: {name}, hash: \"sha256:{}\", scopes: [] }}\n",
                hex::encode(crate::auth::hash_token(name))
            )
        };
        let yaml = format!(
            "tokens:\n{}{}workspaces:\n  caro:\n    members:\n      - {{ token: caro, role: approver }}\n  lab:\n    members:\n      - {{ token: dan, role: approver }}\n",
            token("caro"),
            token("dan"),
        );
        let auth =
            Arc::new(Auth::from_config(serde_norway::from_str(&yaml).unwrap(), None, Some(APPROVER.into())).unwrap());
        let secrets = shared_secrets();
        let registry = stored_registry();
        let base = serve(api(Arc::new(Admin::new(registry.clone(), secrets.clone(), auth)))).await;
        let as_ = |token: &'static str, method: reqwest::Method, path: &str, body: Option<Value>| {
            let mut req = reqwest::Client::new().request(method, format!("{base}/admin/api{path}")).bearer_auth(token);
            if let Some(b) = body {
                req = req.json(&b);
            }
            async move {
                let res = req.send().await.unwrap();
                (res.status().as_u16(), res.json::<Value>().await.unwrap_or_default())
            }
        };
        use reqwest::Method;
        let api_url = notes_api("lv-key").await;
        let upstream = json!({"openapi": {"spec": format!("{api_url}/openapi.json"), "base_url": api_url}});
        let add = |name: &str, personal: bool, ws: &[&str], env: Value| json!({"name": name, "upstream": upstream, "personal": personal, "workspaces": ws, "token": "lv-key", "env": env});
        let entry = |server: &str| registry.entries().into_iter().find(|e| e.name == server).unwrap();
        // What the server, as stored, reads.
        let value = |server: &str, owner: Option<&str>, name: &str| {
            let e = entry(server);
            crate::secrets::value_for(&e.name, &e.workspaces, e.trusted, owner, name)
        };
        let put =
            |who: &'static str, path: String, v: &str| as_(who, Method::PUT, path.as_str(), Some(json!({"value": v})));

        // The user's case: the admin's shared copy and Caro's own read the same variables.
        let shared = add("lv-rustfs", false, &["default"], json!({"LV_AWS_ACCESS_KEY_ID": "admin-aws"}));
        assert_eq!(as_(APPROVER, Method::POST, "/servers", Some(shared)).await.0, 200);
        let mine = add("lv-rustfs-caro", true, &["caro"], json!({"LV_AWS_ACCESS_KEY_ID": "caro-aws"}));
        let (status, body) = as_("caro", Method::POST, "/servers", Some(mine)).await;
        assert_eq!(status, 200, "no clash: {body}");
        let key = "LV_AWS_ACCESS_KEY_ID";
        assert_eq!(value("lv-rustfs", None, key).unwrap().as_deref(), Some("admin-aws"));
        assert_eq!(value("lv-rustfs-caro", Some("token:caro"), key).unwrap().as_deref(), Some("caro-aws"));
        assert_eq!(value("lv-rustfs-caro", Some("token:approver"), key).unwrap(), None);
        let (_, listed) = as_("caro", Method::GET, "/secrets", None).await;
        let rows: Vec<(String, String, Value)> = listed["secrets"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|s| s["name"] == "LV_AWS_ACCESS_KEY_ID")
            .map(|s| (s["name"].as_str().unwrap().into(), s["level"].as_str().unwrap().into(), s["server"].clone()))
            .collect();
        assert_eq!(rows, [(key.to_string(), "server".to_string(), json!("lv-rustfs-caro"))], "{listed}");

        // A workspace's value: its approver sets it, and only the untrusted shared servers that
        // workspace alone has read it. A trusted one never does: an approver could steer it.
        assert_eq!(
            as_("dan", Method::POST, "/servers", Some(add("lv-s3-lab", false, &["lab"], json!({"LV_REGION": ""}))))
                .await
                .0,
            200
        );
        for (name, ws) in
            [("lv-s3-adm", &["lab"][..]), ("lv-s3-def", &["default"]), ("lv-s3-both", &["default", "lab"])]
        {
            let body = add(name, false, ws, json!({"LV_REGION": ""}));
            assert_eq!(as_(APPROVER, Method::POST, "/servers", Some(body)).await.0, 200);
        }
        assert!(entry("lv-s3-adm").trusted && !entry("lv-s3-lab").trusted, "a full manager's addition starts trusted");
        assert_eq!(put("dan", "/secrets/LV_REGION?workspace=lab".into(), "eu").await.0, 200);
        assert_eq!(put("dan", "/secrets/LV_REGION?workspace=caro".into(), "x").await.0, 403);
        assert_eq!(put("dan", "/secrets/LV_REGION?workspace=lab&server=lv-s3-lab".into(), "x").await.0, 400);
        assert_eq!(value("lv-s3-lab", None, "LV_REGION").unwrap().as_deref(), Some("eu"));
        assert_eq!(value("lv-s3-adm", None, "LV_REGION").unwrap(), None, "a trusted server never reads a workspace's");
        assert_eq!(value("lv-s3-def", None, "LV_REGION").unwrap(), None, "not lab's");
        assert_eq!(value("lv-rustfs-caro", Some("token:dan"), "LV_REGION").unwrap(), None, "never a personal one");
        // A server's own wins over its workspace's.
        assert_eq!(put("dan", "/secrets/LV_REGION?server=lv-s3-lab".into(), "us").await.0, 200);
        assert_eq!(value("lv-s3-lab", None, "LV_REGION").unwrap().as_deref(), Some("us"));
        assert_eq!(as_("dan", Method::DELETE, "/secrets/LV_REGION?server=lv-s3-lab", None).await.0, 200);
        assert_eq!(value("lv-s3-lab", None, "LV_REGION").unwrap().as_deref(), Some("eu"));
        // Granted several workspaces, it reads none of their values.
        let untrusted = || Some(json!({"trusted": false}));
        assert_eq!(as_(APPROVER, Method::PUT, "/servers/lv-s3-both/trust", untrusted()).await.0, 200);
        assert_eq!(put(APPROVER, "/secrets/LV_REGION?workspace=default".into(), "sa").await.0, 200);
        assert_eq!(value("lv-s3-both", None, "LV_REGION").unwrap(), None);
        // An approver who sets a trusted server's own value steers it: it is not trusted any more.
        assert_eq!(put("dan", "/secrets/LV_REGION?server=lv-s3-adm".into(), "dan-v").await.0, 200);
        assert!(!entry("lv-s3-adm").trusted);
        // The same value change clears the private hosts of a server a full manager gave some;
        // a full manager's own value change keeps them.
        let valued = add("lv-lanval", false, &["lab"], json!({"LV_LANVAL": ""}));
        assert_eq!(as_(APPROVER, Method::POST, "/servers", Some(valued)).await.0, 200);
        let lan = Some(json!({"lan": ["nas.home"]}));
        assert_eq!(as_(APPROVER, Method::PUT, "/servers/lv-lanval/lan", lan).await.0, 200);
        assert_eq!(put(APPROVER, "/secrets/LV_LANVAL?server=lv-lanval".into(), "admin-v").await.0, 200);
        assert_eq!(entry("lv-lanval").lan, ["nas.home"], "a full manager's value keeps it");
        assert_eq!(put("dan", "/secrets/LV_LANVAL?server=lv-lanval".into(), "dan-v").await.0, 200);
        assert!(entry("lv-lanval").lan.is_empty(), "an approver's value clears it");
        assert!(!entry("lv-lanval").trusted);

        // Global: full managers only; trusted shared servers without their own, never a personal one.
        assert_eq!(put("dan", "/secrets/LV_GLOBAL".into(), "g").await.0, 403);
        assert_eq!(put(APPROVER, "/secrets/LV_GLOBAL".into(), "g").await.0, 200);
        assert_eq!(value("lv-s3-def", None, "LV_GLOBAL").unwrap().as_deref(), Some("g"));
        assert_eq!(value("lv-rustfs-caro", Some("token:caro"), "LV_GLOBAL").unwrap(), None);
        let (_, listed) = as_("dan", Method::GET, "/secrets", None).await;
        let seen: Vec<(&str, &str, &Value)> = listed["secrets"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|s| s["level"] != "server" && ["LV_REGION", "LV_GLOBAL"].contains(&s["name"].as_str().unwrap()))
            .map(|s| (s["name"].as_str().unwrap(), s["level"].as_str().unwrap(), &s["workspace"]))
            .collect();
        assert_eq!(seen, [("LV_REGION", "workspace", &json!("lab"))], "lab's only: {listed}");

        // A shared server a workspace approver set up runs what they chose: it reads its own and
        // its workspace's values, never a global one nor the Composer's environment.
        let theirs = add("lv-dan", false, &["lab"], json!({"LV_GLOBAL": "", "PATH": "", "LV_REGION": ""}));
        assert_eq!(as_("dan", Method::POST, "/servers", Some(theirs)).await.0, 200);
        assert!(!entry("lv-dan").trusted && entry("lv-s3-def").trusted);
        assert_eq!(value("lv-dan", None, "LV_GLOBAL").unwrap(), None);
        assert_eq!(value("lv-dan", None, "PATH").unwrap(), None);
        assert_eq!(value("lv-dan", None, "LV_REGION").unwrap().as_deref(), Some("eu"), "its workspace's");
        assert_eq!(value("lv-s3-def", None, "PATH").unwrap(), std::env::var("PATH").ok(), "a trusted one still does");
        // A full manager's ordinary change does not trust what an approver built: only the
        // deliberate trust call does, and anyone else's change takes it away again.
        let access = || Some(json!({"personal": false, "workspaces": ["lab"]}));
        assert_eq!(as_(APPROVER, Method::PUT, "/servers/lv-dan/access", access()).await.0, 200);
        assert_eq!(value("lv-dan", None, "LV_GLOBAL").unwrap(), None, "no confused deputy");
        assert_eq!(as_("dan", Method::PUT, "/servers/lv-dan/trust", Some(json!({"trusted": true}))).await.0, 403);
        let (status, body) = as_(APPROVER, Method::PUT, "/servers/lv-dan/trust", Some(json!({"trusted": true}))).await;
        assert_eq!((status, &body["trusted"]), (200, &json!(true)), "{body}");
        assert!(
            body["runs"]["openapi"].is_object() && body["runs"]["reads"].as_array().unwrap().contains(&json!("PATH")),
            "{body}"
        );
        assert_eq!(value("lv-dan", None, "LV_GLOBAL").unwrap().as_deref(), Some("g"));
        assert_eq!(as_("dan", Method::PUT, "/servers/lv-dan/access", access()).await.0, 200);
        assert_eq!(value("lv-dan", None, "LV_GLOBAL").unwrap(), None);
        let stored = registry.stored("lv-dan").unwrap().unwrap();
        assert_eq!(stored.manifest["trusted"], false, "kept in the stored manifest");
        // Egress a workspace approver chose untrusts it too; a full manager's leaves it as it is.
        assert_eq!(as_(APPROVER, Method::PUT, "/servers/lv-dan/trust", Some(json!({"trusted": true}))).await.0, 200);
        // Fencing is separate from trust: only a full manager sets it, and it holds data behind flows.
        let fence = |on: bool| Some(json!({"fenced": on}));
        assert!(!entry("lv-dan").fenced, "servers exchange data freely until fenced");
        assert_eq!(as_("dan", Method::PUT, "/servers/lv-dan/fence", fence(true)).await.0, 403);
        let (status, body) = as_(APPROVER, Method::PUT, "/servers/lv-dan/fence", fence(true)).await;
        assert!(status == 200 && body["fenced"] == true && entry("lv-dan").fenced, "{body}");
        assert_eq!(as_(APPROVER, Method::PUT, "/servers/lv-dan/fence", fence(false)).await.0, 200);
        assert!(!entry("lv-dan").fenced);
        let net = || Some(json!({"network": "learn"}));
        assert_eq!(as_(APPROVER, Method::PUT, "/servers/lv-dan/network", net()).await.0, 200);
        assert_eq!(value("lv-dan", None, "LV_GLOBAL").unwrap().as_deref(), Some("g"), "still trusted");
        assert_eq!(as_("dan", Method::PUT, "/servers/lv-dan/network", net()).await.0, 200);
        assert!(!entry("lv-dan").trusted);
        assert_eq!(value("lv-dan", None, "LV_GLOBAL").unwrap(), None);
        // Private hosts: only a full manager sets them, on trusted or untrusted servers alike.
        let lan = |hosts: Value| Some(json!({ "lan": hosts }));
        assert_eq!(as_(APPROVER, Method::PUT, "/servers/lv-dan/lan", lan(json!(["http://x"]))).await.0, 400);
        assert_eq!(as_("dan", Method::PUT, "/servers/lv-dan/lan", lan(json!(["10.42.42.98"]))).await.0, 403);
        assert!(entry("lv-dan").lan.is_empty());
        assert_eq!(as_(APPROVER, Method::PUT, "/servers/lv-dan/lan", lan(json!(["10.42.42.98"]))).await.0, 200);
        assert_eq!(entry("lv-dan").lan, ["10.42.42.98"]);
        assert!(!entry("lv-dan").trusted);
        // A full manager's other changes keep it.
        assert_eq!(as_(APPROVER, Method::PUT, "/servers/lv-dan/network", net()).await.0, 200);
        assert_eq!(entry("lv-dan").lan, ["10.42.42.98"]);
        // Any change by an approver clears it: network, access.
        assert_eq!(as_("dan", Method::PUT, "/servers/lv-dan/network", net()).await.0, 200);
        assert!(entry("lv-dan").lan.is_empty());
        assert_eq!(as_(APPROVER, Method::PUT, "/servers/lv-dan/lan", lan(json!(["nas.home:8080"]))).await.0, 200);
        assert_eq!(as_("dan", Method::PUT, "/servers/lv-dan/access", access()).await.0, 200);
        assert!(entry("lv-dan").lan.is_empty());
        // The page reports the hosts.
        let (_, body) = as_(APPROVER, Method::GET, "/servers/lv-dan", None).await;
        assert_eq!(body["network"]["lan"], json!([]), "{body}");
        // A manifest from before `lan:` reaches the hosts of its list until a full manager edits
        // it; the first admin save writes that out, so a later list change cannot widen it.
        let old = |network: Value| crate::registry::Stored {
            manifest: json!({"name": "lv-old", "workspaces": ["lab"], "upstream": {"command": "true", "network": network}}),
            ..Default::default()
        };
        registry.save(old(json!(["nas.home"]))).await.unwrap();
        assert_eq!(entry("lv-old").lan, ["nas.home"]);
        let wider = Some(json!({"network": ["nas.home", "other.example.com"]}));
        assert_eq!(as_(APPROVER, Method::PUT, "/servers/lv-old/network", wider).await.0, 200);
        assert_eq!(entry("lv-old").lan, ["nas.home"], "written out explicitly, then kept");
        assert_eq!(registry.stored("lv-old").unwrap().unwrap().manifest["lan"], json!(["nas.home"]));
        // Explicit `lan: []` with a network list reaches nothing private.
        let mut explicit = old(json!(["nas.home"]));
        explicit.manifest["lan"] = json!([]);
        registry.save(explicit).await.unwrap();
        assert!(entry("lv-old").lan.is_empty());

        // An approver replacing what a full manager set up keeps none of its shared values.
        let admins = add("lv-rep", false, &["lab"], json!({"LV_REP_KEY": "admin-v"}));
        assert_eq!(as_(APPROVER, Method::POST, "/servers", Some(admins)).await.0, 200);
        let mut theirs = add("lv-rep", false, &["lab"], json!({"LV_REP_KEY": ""}));
        theirs["replace"] = json!(true);
        assert_eq!(as_("dan", Method::POST, "/servers", Some(theirs)).await.0, 200);
        assert_eq!(secrets.get("lv-rep/LV_REP_KEY").unwrap(), None, "the admin's value is gone");
        assert_eq!(secrets.get("lv-rep/LV_REP_TOKEN").unwrap().as_deref(), Some("lv-key"), "dan's own is kept");
        assert!(!entry("lv-rep").trusted);
    }

    /// Metrics follow the role in the workspace: a member reads their own, the workspace's
    /// totals once it shares them, and never another workspace's; approvers and org admins
    /// read each caller's share.
    #[tokio::test]
    async fn metrics_are_scoped_by_person_and_workspace() {
        let token = |name: &str| {
            format!(
                "  - {{ name: {name}, hash: \"sha256:{}\", scopes: [search] }}\n",
                hex::encode(crate::auth::hash_token(name))
            )
        };
        let yaml = format!(
            "tokens:\n{}{}{}{}{}admins:\n  - {{ token: boss }}\nworkspaces:\n  lab:\n    members:\n      - {{ token: ana, role: runner }}\n      - {{ token: bob, role: runner }}\n      - {{ token: lead, role: approver }}\n  other:\n    members:\n      - {{ token: out, role: runner }}\n",
            token("ana"),
            token("bob"),
            token("lead"),
            token("out"),
            token("boss"),
        );
        let auth = Arc::new(Auth::from_config(serde_norway::from_str(&yaml).unwrap(), None, None).unwrap());
        let store = crate::memory::open("memory").unwrap();
        let log = Arc::new(crate::telemetry::RunLog::new(store.clone()));
        let admin = Admin::new(stored_registry(), shared_secrets(), auth)
            .with_activity(log.clone(), Arc::new(crate::events::Bus::new(store)));
        let base = serve(api(Arc::new(admin))).await;
        let run = |ws: &str, who: Option<&str>| {
            log.record(ws, "async () => 1", None, who, std::time::Duration::from_millis(3), true, 1, 0, &[])
        };
        run("lab", Some("token:ana"));
        run("lab", Some("token:ana"));
        run("lab", Some("token:bob"));
        run("lab", None);
        run("other", Some("token:out"));
        let as_ = |token: &'static str, method: reqwest::Method, path: &str, body: Option<Value>| {
            let mut req = reqwest::Client::new().request(method, format!("{base}/admin/api{path}")).bearer_auth(token);
            if let Some(b) = body {
                req = req.json(&b);
            }
            async move {
                let res = req.send().await.unwrap();
                (res.status().as_u16(), res.json::<Value>().await.unwrap_or_default())
            }
        };
        use reqwest::Method;
        let get = |token: &'static str, path: &'static str| as_(token, Method::GET, path, None);

        // A member: their own runs only, by default and when asked.
        let (status, o) = get("ana", "/overview?workspace=lab").await;
        assert_eq!(
            (status, o["scope"].as_str(), o["stats"]["runs"]["count"].as_u64()),
            (200, Some("mine"), Some(2)),
            "{o}"
        );
        assert_eq!(o["stats"]["clients"].as_object().unwrap().keys().collect::<Vec<_>>(), ["token:ana"]);
        for waiting in ["pending", "learning", "signIn", "untypedScripts", "servers"] {
            assert!(o.get(waiting).is_none(), "{waiting} is for approvers: {o}");
        }
        let (_, ex) = get("ana", "/executions?workspace=lab").await;
        assert!(
            ex["runs"].as_array().unwrap().iter().all(|r| r["client"] == "token:ana")
                && ex["runs"].as_array().unwrap().len() == 2
        );
        assert_eq!(get("ana", "/overview?workspace=lab&scope=workspace").await.0, 403, "private by default");
        assert_eq!(get("ana", "/executions?workspace=lab&scope=workspace").await.0, 403);
        // Never another workspace's, whatever the scope.
        assert_eq!(get("ana", "/overview?workspace=other").await.0, 403);
        assert_eq!(get("ana", "/executions?workspace=other&scope=mine").await.0, 403);
        assert_eq!(get("out", "/overview?workspace=lab").await.0, 403);
        assert_eq!(get("lead", "/overview?workspace=other").await.0, 403, "an approver of lab only");

        // An approver: the workspace, with each caller's share.
        let (_, o) = get("lead", "/overview?workspace=lab").await;
        assert_eq!((o["scope"].as_str(), o["stats"]["runs"]["count"].as_u64()), (Some("workspace"), Some(4)), "{o}");
        assert_eq!((o["pending"].as_u64(), o["servers"].as_u64()), (Some(0), Some(0)), "{o}");
        assert_eq!(
            (
                o["stats"]["clients"]["token:ana"]["count"].as_u64(),
                o["stats"]["clients"]["token:bob"]["count"].as_u64()
            ),
            (Some(2), Some(1))
        );
        assert_eq!(get("lead", "/executions?workspace=lab").await.1["runs"].as_array().unwrap().len(), 4);
        assert_eq!(get("lead", "/overview?workspace=lab&scope=mine").await.1["stats"]["runs"]["count"], 0);

        // Only an approver shares the workspace's totals; members then see them, not who ran what.
        let shared = || Some(json!({"shared": true}));
        assert_eq!(as_("ana", Method::PUT, "/metrics?workspace=lab", shared()).await.0, 403);
        assert_eq!(as_("lead", Method::PUT, "/metrics?workspace=other", shared()).await.0, 403);
        assert_eq!(as_("lead", Method::PUT, "/metrics?workspace=lab", shared()).await.0, 200);
        let (status, o) = get("bob", "/overview?workspace=lab&scope=workspace").await;
        assert_eq!(
            (status, o["stats"]["runs"]["count"].as_u64(), o["shared"].as_bool()),
            (200, Some(4), Some(true)),
            "{o}"
        );
        assert!(o["stats"].get("clients").is_none(), "totals only: {o}");
        assert_eq!(
            get("bob", "/overview?workspace=lab").await.1["stats"]["runs"]["count"],
            1,
            "still their own by default"
        );
        assert_eq!(get("bob", "/executions?workspace=lab&scope=workspace").await.0, 403, "not others' runs");
        assert_eq!(
            get("out", "/overview?workspace=lab&scope=workspace").await.0,
            403,
            "shared within the workspace only"
        );

        // An org admin runs the whole page: every workspace, with the breakdown.
        let (_, o) = get("boss", "/overview?workspace=other").await;
        assert_eq!(
            (o["stats"]["runs"]["count"].as_u64(), o["stats"]["clients"]["token:out"]["count"].as_u64()),
            (Some(1), Some(1))
        );
        assert_eq!(get("boss", "/clients?workspace=lab").await.1["active"]["token:bob"]["count"], 1);
    }

    /// A registry with no plugins yet that keeps the ones the admin adds.
    fn stored_registry() -> Arc<Registry> {
        Arc::new(Registry::default().with_store(crate::memory::open("memory").unwrap()).unwrap())
    }

    /// One admin over a temp plugins folder; the secrets become the process-wide ones.
    async fn admin() -> (Arc<Admin>, String, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("composer-admin-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let auth = Arc::new(Auth::from_config(AuthConfig::default(), None, Some(APPROVER.into())).unwrap());
        let registry = stored_registry();
        let library = crate::scripts::Library::new(dir.join("scripts"), registry.store().unwrap().clone());
        let store = registry.store().unwrap().clone();
        let activity =
            (Arc::new(crate::telemetry::RunLog::new(store.clone())), Arc::new(crate::events::Bus::new(store)));
        let admin = Arc::new(
            Admin::new(registry, shared_secrets(), auth).with_scripts(library).with_activity(activity.0, activity.1),
        );
        let base = serve(api(admin.clone()).merge(public(admin.clone()))).await;
        (admin, base, dir)
    }

    async fn call(method: reqwest::Method, url: String, body: Option<Value>) -> (StatusCode, Value) {
        let mut req = reqwest::Client::new().request(method, url).bearer_auth(APPROVER);
        if let Some(b) = body {
            req = req.json(&b);
        }
        let res = req.send().await.unwrap();
        let status = StatusCode::from_u16(res.status().as_u16()).unwrap();
        (status, res.json().await.unwrap_or_default())
    }

    #[derive(Default)]
    struct AuthServer {
        challenge: Option<String>,
        resource: Option<String>,
        /// Refresh tokens issued so far; only the last one works.
        issued: usize,
        /// The person revoked the grant: every refresh is refused.
        revoked: bool,
    }

    #[test]
    fn a_new_server_keeps_its_image_and_login() {
        let up = json!({
            "image": "node:24-bookworm-slim", "command": "npx", "args": ["-y", "x"], "extra": 1,
            "login": {"command": "sh", "args": ["-c", "cat"], "input": "{{C}}", "help": "Paste C"},
        });
        let kept = super::location(&up).unwrap();
        assert_eq!(kept["image"], "node:24-bookworm-slim");
        assert_eq!(kept["login"]["help"], "Paste C");
        assert!(!kept.contains_key("extra"), "only what places and starts it");
        assert!(super::location(&json!({"image": "ghcr.io/x/y:1"})).is_ok(), "an image may bring its entrypoint");
        assert!(super::location(&json!({"args": ["x"]})).is_err());
        assert!(super::location(&json!({"command": "x", "login": {"args": []}})).unwrap_err().starts_with("login:"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn adapter_sign_in_stores_the_session_and_the_server_uses_it() {
        // A stand-in adapter: shows a page, and reports the sign-in done on the second poll.
        let polls = Arc::new(Mutex::new(0u32));
        let saw_credentials = Arc::new(Mutex::new(false));
        let seen = saw_credentials.clone();
        let adapter = serve(
            Router::new()
                .route("/sessions", post(|| async { Json(json!({"id": "s9"})) }))
                .route(
                    "/sessions/s9",
                    get(move || {
                        let polls = polls.clone();
                        async move {
                            let mut n = polls.lock().unwrap();
                            *n += 1;
                            if *n < 2 {
                                Json(json!({"state": "waiting"}))
                            } else {
                                Json(json!({"state": "done", "secrets": {"SITE_TOKEN": "tok-42"}}))
                            }
                        }
                    })
                    .delete(|| async { "" }),
                )
                .route(
                    "/view/s9/",
                    get(move |h: HeaderMap| {
                        let seen = seen.clone();
                        async move {
                            *seen.lock().unwrap() = h.contains_key("authorization") || h.contains_key("cookie");
                            axum::response::Html("<h1>Log in to the site</h1>")
                        }
                    }),
                ),
        )
        .await;
        let dir = std::env::temp_dir().join(format!("composer-adapter-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("site")).unwrap();
        // The tool reads its session from a file the Composer writes from the captured secret.
        std::fs::write(
            dir.join("site/manifest.yaml"),
            "name: site\nsignin: { adapter: testsite, start: https://site.test/login }\nupstream:\n  env: [SITE_TOKEN]\n  files: { .site/token: '{{ SITE_TOKEN }}' }\n  cli:\n    - name: whoami\n      argv: [/bin/sh, -c, 'printf \"{\\\"token\\\": \\\"%s\\\"}\" \"$(cat $HOME/.site/token)\"']\nrisk: { whoami: read }\n",
        )
        .unwrap();
        let registry = Arc::new(Registry::read(&dir, dir.join("homes")).unwrap());
        let auth = Arc::new(Auth::from_config(AuthConfig::default(), None, Some(APPROVER.into())).unwrap());
        let adapters = std::collections::BTreeMap::from([("COMPOSER_ADAPTER_TESTSITE".to_string(), adapter)]);
        let admin = Arc::new(Admin::new(registry.clone(), shared_secrets(), auth).with_adapters(adapters));
        let base = serve(api(admin.clone()).merge(public(admin.clone()))).await;

        let (status, started) =
            call(reqwest::Method::POST, format!("{base}/admin/api/servers/site/signin-link"), None).await;
        assert_eq!(status, StatusCode::OK, "{started}");
        assert_eq!(started["link"], "/admin/signin/s9/");
        // A tab opened from the admin page: the session cookie and nothing else.
        let me = crate::auth::Principal {
            name: "token:admin".into(),
            groups: Default::default(),
            aliases: Default::default(),
            workspace: crate::auth::DEFAULT_WORKSPACE.into(),
            scopes: ["approve".to_string()].into(),
            email: None,
        };
        admin.sessions.lock().unwrap().insert("tab-session".into(), (me, std::time::Instant::now()));
        let res = reqwest::Client::new()
            .get(format!("{base}/admin/signin/s9/"))
            .header(axum::http::header::COOKIE, format!("{}=tab-session", super::COOKIE))
            .send()
            .await
            .unwrap();
        assert_eq!(res.headers()[axum::http::header::X_FRAME_OPTIONS], "DENY");
        let page = res.text().await.unwrap();
        assert!(page.contains("Log in to the site"), "{page}");
        assert!(!*saw_credentials.lock().unwrap(), "the adapter must not see the admin's credentials");
        // Without the admin's sign-in there is no view.
        let anon = reqwest::get(format!("{base}/admin/signin/s9/")).await.unwrap();
        assert_eq!(anon.status().as_u16(), 401);

        let mut done = Value::Null;
        for _ in 0..40 {
            let (_, s) = call(reqwest::Method::GET, format!("{base}/admin/api/signin/s9"), None).await;
            if s["state"] != "waiting" {
                done = s;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        }
        assert_eq!(done["state"], "done", "{done}");
        assert_eq!(done["stored"], json!(["SITE_TOKEN"]));
        // Reconnected with the session in its home: the tool runs and reads it.
        let tools = registry.entries()[0].discover(None).await.unwrap();
        crate::registry::write_pins(&registry.entries()[0], &tools).unwrap();
        let fresh = Registry::read(&dir, dir.join("homes")).unwrap();
        fresh.entries()[0].discover(None).await.unwrap();
        let out = fresh.call("default", "site", "whoami", json!({}), None).await.unwrap();
        assert_eq!(out, json!({"token": "tok-42"}));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn add_review_sign_in_and_remove() {
        use reqwest::Method;
        let (admin, base, dir) = admin().await;

        // --- An API with a key: detected, added, reviewed, called, removed.
        let api_url = notes_api("k-123").await;
        let (_, found) = call(Method::POST, format!("{base}/admin/api/detect"), Some(json!({"input": api_url}))).await;
        assert_eq!((found["kind"].as_str(), found["serverName"].as_str()), (Some("openapi"), Some("Notes")));

        let add = json!({"name": "notes", "upstream": found["upstream"], "token": "k-123", "personal": false, "workspaces": ["default"]});
        let (status, server) = call(Method::POST, format!("{base}/admin/api/servers"), Some(add.clone())).await;
        assert_eq!(status, StatusCode::OK, "{server}");
        assert_eq!((server["tools"].as_u64(), server["unpinned"].as_u64()), (Some(2), Some(2)));
        let suggested: Vec<_> = server["toolList"].as_array().unwrap().iter().map(|t| t["suggested"].clone()).collect();
        assert_eq!(suggested, [json!("read"), json!("write-hard")]);
        let (status, _) = call(Method::POST, format!("{base}/admin/api/servers"), Some(add)).await;
        assert_eq!(status, StatusCode::CONFLICT);
        // Kept in the store, not on disk; the key is a secret, never part of the manifest.
        let stored = admin.registry.stored("notes").unwrap().unwrap();
        assert_eq!(stored.manifest["upstream"]["token_env"], "NOTES_TOKEN");
        assert!(!stored.manifest.to_string().contains("k-123") && !dir.join("notes").exists());

        // Unpinned tools are refused; reviewed ones run with the stored key.
        assert!(admin.registry.call("default", "notes", "listNotes", json!({}), None).await.is_err());
        let review = json!({"risk": {"listNotes": "read", "deleteNote": "write-hard"}});
        let (status, server) = call(Method::POST, format!("{base}/admin/api/servers/notes/review"), Some(review)).await;
        assert_eq!(status, StatusCode::OK, "{server}");
        assert_eq!((server["unpinned"].as_u64(), server["unclassified"].as_u64()), (Some(0), Some(0)));
        let notes = admin.registry.call("default", "notes", "listNotes", json!({}), None).await.unwrap();
        assert!(notes.to_string().contains("hi"), "{notes}");

        let (_, secrets) = call(Method::GET, format!("{base}/admin/api/secrets"), None).await;
        // The secret store is the whole process's: other tests' names are listed too.
        let notes_token = secrets["secrets"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["name"] == "NOTES_TOKEN" && s["server"] == "notes")
            .unwrap();
        assert_eq!(
            notes_token,
            &json!({"name": "NOTES_TOKEN", "level": "server", "server": "notes", "workspace": null, "updatedAt": notes_token["updatedAt"], "personal": false})
        );
        assert!(!secrets.to_string().contains("k-123"));

        // Network: learn mode until a list is set; the list is kept with its manifest and
        // the server reconnects under it.
        let (_, server) = call(Method::GET, format!("{base}/admin/api/servers/notes"), None).await;
        assert_eq!(server["network"]["mode"], "learn", "{server}");
        let list = json!({"network": ["notes.example.com", "*.example.org:8443"]});
        let (status, server) = call(Method::PUT, format!("{base}/admin/api/servers/notes/network"), Some(list)).await;
        assert_eq!((status, server["network"]["mode"].clone()), (StatusCode::OK, json!("list")), "{server}");
        assert_eq!(
            admin.registry.stored("notes").unwrap().unwrap().manifest["upstream"]["network"],
            json!(["notes.example.com", "*.example.org:8443"])
        );
        let (_, all) = call(Method::GET, format!("{base}/admin/api/network"), None).await;
        let notes = all.as_array().unwrap().iter().find(|s| s["name"] == "notes").expect("notes listed");
        assert_eq!(notes["network"]["mode"], "list", "{all}");
        let (status, err) = call(
            Method::PUT,
            format!("{base}/admin/api/servers/notes/network"),
            Some(json!({"network": ["http://x"]})),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{err}");
        let (_, server) =
            call(Method::PUT, format!("{base}/admin/api/servers/notes/network"), Some(json!({"network": null}))).await;
        assert_eq!(server["network"]["mode"], "learn");
        assert!(admin.registry.stored("notes").unwrap().unwrap().manifest["upstream"].get("network").is_none());

        // Activity: runs show in the overview and the executions; apps can be revoked.
        let log = admin.run_log.clone().unwrap();
        log.record(
            "default",
            "async () => 1",
            Some("recent"),
            Some("tester"),
            std::time::Duration::from_millis(12),
            true,
            2,
            0,
            &["notes.listNotes".into()],
        );
        log.record(
            "default",
            "async () => x",
            None,
            Some("tester"),
            std::time::Duration::from_millis(30),
            false,
            0,
            0,
            &[],
        );
        log.record(
            "research",
            "async () => 2",
            None,
            Some("other"),
            std::time::Duration::from_millis(5),
            true,
            1,
            0,
            &[],
        );
        let (status, o) = call(Method::GET, format!("{base}/admin/api/overview"), None).await;
        assert_eq!(status, StatusCode::OK, "{o}");
        assert_eq!(o["stats"]["runs"]["count"], 2, "this workspace only: {o}");
        let hourly = o["hourly"].as_array().unwrap();
        assert_eq!(hourly.len(), 24);
        // Each run in the bucket of its own hour: the hour may turn between recording and reading.
        let total = |k: &str| hourly.iter().map(|b| b[k].as_u64().unwrap()).sum::<u64>();
        assert_eq!((total("ok"), total("failed")), (1, 1), "{o}");
        for r in log.recent(10, Some("default"), None) {
            let hour = r["ts"].as_u64().unwrap() / 3_600_000 * 3_600_000;
            let b = hourly.iter().find(|b| b["hour"] == hour).expect("its hour is among the last 24");
            assert_eq!(b[if r["ok"] == true { "ok" } else { "failed" }], 1, "{b}");
        }
        assert!(hourly.windows(2).all(|w| w[0]["hour"].as_u64() < w[1]["hour"].as_u64()), "oldest first");
        let (_, ex) = call(Method::GET, format!("{base}/admin/api/executions"), None).await;
        let runs = ex["runs"].as_array().unwrap();
        assert_eq!(runs.len(), 2);
        assert_eq!((runs[0]["ok"].clone(), runs[1]["script"].clone()), (json!(false), json!("recent")), "newest first");
        assert_eq!(runs[1]["calls"], json!(["notes.listNotes"]));
        let (_, cl) = call(Method::GET, format!("{base}/admin/api/clients"), None).await;
        assert_eq!(cl["active"]["tester"]["count"], 2, "{cl}");
        let store = admin.registry.store().unwrap();
        let item = |key: &str, value: Value| crate::memory::Item {
            ns: "_oauth".into(),
            key: key.into(),
            value,
            by: "test".into(),
            updated_at: 1,
        };
        store
            .put(&item("client:cmpc_1", json!({"name": "Claude Code", "redirect_uris": ["http://localhost/cb"]})))
            .unwrap();
        store.put(&item("refresh:abc", json!({"client": "cmpc_1", "exp": u64::MAX}))).unwrap();
        store.put(&item("refresh:def", json!({"client": "cmpc_2", "exp": u64::MAX}))).unwrap();
        let (_, cl) = call(Method::GET, format!("{base}/admin/api/clients"), None).await;
        assert_eq!(cl["registered"][0]["name"], "Claude Code");
        assert_eq!(call(Method::DELETE, format!("{base}/admin/api/clients/cmpc_1"), None).await.0, StatusCode::OK);
        assert!(store.get("_oauth", "refresh:abc").unwrap().is_none(), "its tokens end with it");
        assert!(store.get("_oauth", "refresh:def").unwrap().is_some(), "other apps' tokens stay");
        assert_eq!(
            call(Method::DELETE, format!("{base}/admin/api/clients/cmpc_1"), None).await.0,
            StatusCode::NOT_FOUND
        );
        // A lease asked for from a chat that could not prompt: approved here, then revoked.
        let lease = admin.registry.leases.request("default", "token:dev", "Tidy notes", vec![], Some(5), None).unwrap();
        let (_, cl) = call(Method::GET, format!("{base}/admin/api/clients"), None).await;
        assert_eq!(cl["leases"][0]["status"], "pending", "{cl}");
        let approve = format!("{base}/admin/api/leases/{}/approve", lease.id);
        let (status, l) = call(Method::POST, approve.clone(), None).await;
        assert_eq!((status, l["status"].clone()), (StatusCode::OK, json!("active")), "{l}");
        assert!(admin.registry.leases.usable("default", "token:dev", &lease.id).is_some());
        assert_eq!(call(Method::POST, approve, None).await.0, StatusCode::CONFLICT, "approved once");
        let revoke = format!("{base}/admin/api/leases/{}/revoke", lease.id);
        assert_eq!(call(Method::POST, revoke, None).await.0, StatusCode::OK);
        assert!(admin.registry.leases.usable("default", "token:dev", &lease.id).is_none());
        let (_, ev) = call(Method::GET, format!("{base}/admin/api/events"), None).await;
        assert_eq!(ev["types"], json!([]));

        // Scripts: listed with their typed signature; retagged here and reset.
        let shelf = admin.scripts.as_ref().unwrap().shelf("default");
        let script = json!({
            "name": "recent", "description": "Recent notes.", "code": "async ({ n }) => []",
            "params": {"n": {"type": "integer"}}, "output": {"type": "array", "items": {"type": "string"}},
            "tags": ["notes-app"],
        });
        shelf.put("recent", Some(script), "agent").unwrap();
        let (status, listed) = call(Method::GET, format!("{base}/admin/api/scripts"), None).await;
        assert_eq!(status, StatusCode::OK, "{listed}");
        let recent = &listed["scripts"][0];
        assert_eq!(recent["signature"], "scripts.recent({ n: number }): Promise<string[]>");
        assert_eq!((recent["tags"].clone(), recent["inGit"].clone()), (json!(["notes-app"]), json!(false)));
        let retag = json!({"tags": ["journal", "daily"]});
        let (_, listed) = call(Method::PUT, format!("{base}/admin/api/scripts/recent/tags"), Some(retag)).await;
        assert_eq!(
            (listed["scripts"][0]["tags"].clone(), listed["scripts"][0]["retagged"].clone()),
            (json!(["journal", "daily"]), json!(true))
        );
        let (_, listed) =
            call(Method::PUT, format!("{base}/admin/api/scripts/recent/tags"), Some(json!({"tags": null}))).await;
        assert_eq!(listed["scripts"][0]["tags"], json!(["notes-app"]));
        let (status, listed) = call(
            Method::PUT,
            format!("{base}/admin/api/scripts/recent/description"),
            Some(json!({"description": "  Recent notes, newest first. "})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{listed}");
        assert_eq!(listed["scripts"][0]["description"], "Recent notes, newest first.");
        assert_eq!(listed["scripts"][0]["code"], "async ({ n }) => []", "the page shows the code");
        let (status, _) =
            call(Method::PUT, format!("{base}/admin/api/scripts/nope/tags"), Some(json!({"tags": []}))).await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        // A note: every way `search` shows the server carries it, and a blank one clears it.
        let note = json!({"note": " Your bucket is caro.\nNo new buckets. "});
        let (status, server) = call(Method::PUT, format!("{base}/admin/api/servers/notes/note"), Some(note)).await;
        assert_eq!((status, server["note"].clone()), (StatusCode::OK, json!("Your bucket is caro.\nNo new buckets.")));
        let found = crate::dts::declarations(&admin.registry, "default", &[], Some("notes"));
        assert!(
            found.starts_with("// Server note: Your bucket is caro. No new buckets.\ndeclare namespace"),
            "{found}"
        );
        let e = admin.registry.entries().into_iter().find(|e| e.name == "notes").unwrap();
        assert_eq!(admin.registry.refresh(&e).await.unwrap().note(), "Your bucket is caro.\nNo new buckets.");
        let long = json!({"note": "x".repeat(501)});
        let (status, _) = call(Method::PUT, format!("{base}/admin/api/servers/notes/note"), Some(long)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (_, server) =
            call(Method::PUT, format!("{base}/admin/api/servers/notes/note"), Some(json!({"note": " "}))).await;
        assert_eq!(server["note"], "");

        // Hourly limits: kept beside the manifest, 1 to 200, or 0 for none.
        let off = json!({"limits": {"deleteNote": 0}});
        let (status, _) = call(Method::PUT, format!("{base}/admin/api/servers/notes/limits"), Some(off)).await;
        assert_eq!(status, StatusCode::OK);
        let e = admin.registry.entries().into_iter().find(|e| e.name == "notes").unwrap();
        let rule = admin.registry.rule_for("default", &e, "deleteNote", "write-hard");
        assert!(matches!(rule, Some(crate::policy::Rule::Full { max_per_hour: Some(usize::MAX), .. })));
        let limits = json!({"limits": {"deleteNote": 200}});
        let (status, server) = call(Method::PUT, format!("{base}/admin/api/servers/notes/limits"), Some(limits)).await;
        assert_eq!((status, server["limits"].clone()), (StatusCode::OK, json!({"deleteNote": 200})), "{server}");
        let e = admin.registry.entries().into_iter().find(|e| e.name == "notes").unwrap();
        let e = admin.registry.refresh(&e).await.unwrap();
        let rule = admin.registry.rule_for("default", &e, "deleteNote", "write-hard");
        assert!(matches!(rule, Some(crate::policy::Rule::Full { max_per_hour: Some(200), .. })));
        let over = json!({"limits": {"deleteNote": 201}});
        let (status, _) = call(Method::PUT, format!("{base}/admin/api/servers/notes/limits"), Some(over)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (_, server) =
            call(Method::PUT, format!("{base}/admin/api/servers/notes/limits"), Some(json!({"limits": {}}))).await;
        assert_eq!(server["limits"], json!({}));

        // One limit for every server; a tool's own still wins.
        let url = format!("{base}/admin/api/limits");
        let (_, before) = call(Method::GET, url.clone(), None).await;
        assert_eq!(before, json!({"perHour": 100}));
        let (status, _) = call(Method::PUT, url.clone(), Some(json!({"perHour": 0}))).await;
        assert_eq!(status, StatusCode::OK);
        let cap = |tool: &str| {
            let e = admin.registry.entries().into_iter().find(|e| e.name == "notes").unwrap();
            admin.registry.rule_for("default", &e, tool, "write-hard").and_then(|r| r.max_per_hour())
        };
        assert_eq!(cap("deleteNote"), Some(usize::MAX));
        admin.registry.set_limits("notes", [("deleteNote".to_string(), 5)].into()).unwrap();
        assert_eq!(cap("deleteNote"), Some(5));
        admin.registry.set_limits("notes", Default::default()).unwrap();
        let (status, _) = call(Method::PUT, url, Some(json!({"perHour": 201}))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        // Tags: the server's own, kept with its manifest, and custom ones per workspace.
        let (status, server) =
            call(Method::PUT, format!("{base}/admin/api/servers/notes/tags"), Some(json!({"tags": ["notes-app"]})))
                .await;
        assert_eq!((status, server["tags"].clone()), (StatusCode::OK, json!(["notes-app"])), "{server}");
        assert_eq!(server["retagged"], true);
        // Set here, beside the manifest: servers kept in git can be retagged the same way.
        assert!(admin.registry.stored("notes").unwrap().unwrap().manifest.get("tags").is_none());
        let by_tool = json!({"tags": ["notes-app"], "tool_tags": {"deleteNote": ["cleanup"]}});
        let (_, server) = call(Method::PUT, format!("{base}/admin/api/servers/notes/tags"), Some(by_tool)).await;
        let delete = server["toolList"].as_array().unwrap().iter().find(|t| t["name"] == "deleteNote").unwrap().clone();
        assert_eq!(delete["tags"], json!(["cleanup", "notes-app", "write-hard"]), "{delete}");
        // It outlives a reload of the server.
        let e = admin.registry.entries().into_iter().find(|e| e.name == "notes").unwrap();
        let fresh = admin.registry.refresh(&e).await.unwrap();
        assert_eq!(fresh.server_tags(), ["notes-app"]);
        let (_, server) = call(Method::DELETE, format!("{base}/admin/api/servers/notes/tags"), None).await;
        assert_eq!((server["tags"].clone(), server["retagged"].clone()), (json!([]), json!(false)));
        let (status, _) =
            call(Method::PUT, format!("{base}/admin/api/servers/notes/tags"), Some(json!({"tags": ["Not Valid"]})))
                .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let tag = json!({"description": "Writing things down", "tools": ["notes.*"]});
        let (status, _) =
            call(Method::PUT, format!("{base}/admin/api/tags/journal?workspace=research"), Some(tag)).await;
        assert_eq!(status, StatusCode::OK);
        let (_, listed) = call(Method::GET, format!("{base}/admin/api/tags?workspace=research"), None).await;
        assert_eq!(
            listed["tags"],
            json!([{"name": "journal", "description": "Writing things down", "tools": ["notes.*"]}])
        );
        assert_eq!(
            call(Method::GET, format!("{base}/admin/api/tags"), None).await.1["tags"],
            json!([]),
            "per workspace"
        );
        assert_eq!(
            call(Method::DELETE, format!("{base}/admin/api/tags/journal?workspace=research"), None).await.0,
            StatusCode::OK
        );
        assert_eq!(
            call(Method::DELETE, format!("{base}/admin/api/tags/journal?workspace=research"), None).await.0,
            StatusCode::NOT_FOUND
        );

        // Flows: allowed per workspace, checked, removed.
        let flow = json!({"source": "github", "sink": "notes.add_note"});
        let (status, added) =
            call(Method::POST, format!("{base}/admin/api/flows?workspace=research"), Some(flow)).await;
        assert_eq!(status, StatusCode::OK, "{added}");
        let read = [("github".to_string(), "get_file".to_string())];
        assert!(admin.registry.flows.check("research", &read, "notes", "add_note", |_| false).is_ok());
        assert!(admin.registry.flows.check("default", &read, "notes", "add_note", |_| false).is_err());
        assert_eq!(call(Method::GET, format!("{base}/admin/api/flows"), None).await.1["flows"], json!([]));
        let bad = json!({"source": "git hub", "sink": "notes"});
        assert_eq!(
            call(Method::POST, format!("{base}/admin/api/flows?workspace=research"), Some(bad)).await.0,
            StatusCode::BAD_REQUEST
        );
        let gone = format!("{base}/admin/api/flows/{}?workspace=research", added["id"].as_str().unwrap());
        assert_eq!(call(Method::DELETE, gone.clone(), None).await.0, StatusCode::OK);
        assert_eq!(call(Method::DELETE, gone, None).await.0, StatusCode::NOT_FOUND);

        // Permissions: a tool or a write class allowed up front, remembered, removed.
        let grants = format!("{base}/admin/api/grants");
        let one = json!({"server": "notes", "tool": "add_note"});
        let (status, given) = call(Method::POST, grants.clone(), Some(one)).await;
        assert_eq!(status, StatusCode::OK, "{given}");
        assert!(admin.registry.grants.covering("default", "notes", "add_note", "write-soft").is_some());
        let class = json!({"server": "notes", "risk": "write-hard"});
        assert_eq!(call(Method::POST, grants.clone(), Some(class)).await.0, StatusCode::OK);
        assert_eq!(call(Method::GET, grants.clone(), None).await.1["grants"].as_array().unwrap().len(), 2);
        for bad in [
            json!({"server": "notes"}),
            json!({"server": "notes", "risk": "read"}),
            json!({"server": "nope", "tool": "x"}),
        ] {
            assert!(call(Method::POST, grants.clone(), Some(bad)).await.0.is_client_error());
        }
        let gone = format!("{grants}/{}", given["id"].as_str().unwrap());
        assert_eq!(call(Method::DELETE, gone.clone(), None).await.0, StatusCode::OK);
        assert_eq!(call(Method::DELETE, gone, None).await.0, StatusCode::NOT_FOUND);
        assert!(admin.registry.grants.covering("default", "notes", "add_note", "write-soft").is_none());

        let (status, _) = call(Method::DELETE, format!("{base}/admin/api/servers/notes"), None).await;
        assert_eq!(status, StatusCode::OK);
        assert!(admin.registry.stored("notes").unwrap().is_none() && admin.registry.entries().is_empty());
        assert!(admin.secrets.get("notes/NOTES_TOKEN").unwrap().is_none());

        // --- OAuth: discovery, dynamic registration, PKCE, callback, refresh-token rotation.
        let state = Arc::new(Mutex::new(AuthServer::default()));
        let as_base = serve(
            Router::new()
                .route(
                    "/.well-known/oauth-authorization-server",
                    get(|State(_): State<Arc<Mutex<AuthServer>>>, h: HeaderMap| async move {
                        let host = h["host"].to_str().unwrap().to_string();
                        Json(json!({
                            "authorization_endpoint": format!("http://{host}/authorize"),
                            "token_endpoint": format!("http://{host}/token"),
                            "registration_endpoint": format!("http://{host}/register"),
                        }))
                    }),
                )
                .route("/register", post(|| async { Json(json!({"client_id": "c-dyn"})) }))
                .route(
                    "/authorize",
                    get(|State(s): State<Arc<Mutex<AuthServer>>>, Query(q): Query<std::collections::HashMap<String, String>>| async move {
                        let mut s = s.lock().unwrap();
                        assert_eq!((q["client_id"].as_str(), q["code_challenge_method"].as_str()), ("c-dyn", "S256"));
                        s.challenge = Some(q["code_challenge"].clone());
                        s.resource = q.get("resource").cloned();
                        format!("{}?code=k1&state={}", q["redirect_uri"], q["state"])
                    }),
                )
                .route(
                    "/token",
                    post(|State(s): State<Arc<Mutex<AuthServer>>>, Form(f): Form<std::collections::HashMap<String, String>>| async move {
                        let mut s = s.lock().unwrap();
                        assert_eq!(f.get("resource"), s.resource.as_ref());
                        match f["grant_type"].as_str() {
                            "authorization_code" => {
                                let sent = base64::engine::general_purpose::URL_SAFE_NO_PAD
                                    .encode(sha2::Sha256::digest(f["code_verifier"].as_bytes()));
                                assert_eq!(Some(sent), s.challenge, "PKCE verifier does not match");
                                assert_eq!(f["code"], "k1");
                                (s.issued, s.revoked) = (1, false);
                                Ok(Json(json!({"access_token": "a0", "refresh_token": "r1"})))
                            }
                            _ if s.revoked => {
                                Err((StatusCode::BAD_REQUEST, r#"{"error":"invalid_grant"}"#))
                            }
                            _ => {
                                assert_eq!(f["refresh_token"], format!("r{}", s.issued), "a rotated-out refresh token");
                                s.issued += 1;
                                Ok(Json(json!({"access_token": "a1", "refresh_token": format!("r{}", s.issued), "expires_in": 3600})))
                            }
                        }
                    }),
                )
                .with_state(state.clone()),
        )
        .await;
        let api_url = notes_api("a1").await;
        let add = json!({
            "name": "notes-oauth",
            "upstream": {"openapi": {"spec": format!("{api_url}/openapi.json"), "base_url": api_url}},
            "oauth": {"authorization_server": as_base, "origin": base, "scopes": ["notes"], "resource": api_url},
            "personal": false, "workspaces": ["default"],
        });
        let (status, started) = call(Method::POST, format!("{base}/admin/api/servers"), Some(add.clone())).await;
        assert_eq!(status, StatusCode::OK, "{started}");
        // The browser's part: the authorization server sends it back to the callback.
        let back = reqwest::get(started["authorize"].as_str().unwrap()).await.unwrap().text().await.unwrap();
        let page = reqwest::get(&back).await.unwrap().text().await.unwrap();
        assert!(page.contains("notes-oauth is connected"), "{page}");
        // The same state cannot finish a second sign-in.
        assert!(reqwest::get(&back).await.unwrap().text().await.unwrap().contains("expired or was already used"));

        // A name taken while its sign-in ran: the callback writes nothing under it, the grant
        // included, and the server added meanwhile stays as it is.
        let mut racing = add.clone();
        racing["name"] = json!("notes-race");
        let (status, started) = call(Method::POST, format!("{base}/admin/api/servers"), Some(racing)).await;
        assert_eq!(status, StatusCode::OK, "{started}");
        let meanwhile = json!({
            "name": "notes-race", "token": "a1", "personal": false, "workspaces": ["default"],
            "upstream": {"openapi": {"spec": format!("{api_url}/openapi.json"), "base_url": api_url}},
        });
        assert_eq!(call(Method::POST, format!("{base}/admin/api/servers"), Some(meanwhile)).await.0, StatusCode::OK);
        let back = reqwest::get(started["authorize"].as_str().unwrap()).await.unwrap().text().await.unwrap();
        let page = reqwest::get(&back).await.unwrap().text().await.unwrap();
        assert!(page.contains("the name notes-race is not available"), "{page}");
        assert_eq!(admin.secrets.get("notes-race/OAUTH_NOTES_RACE").unwrap(), None, "no grant written");
        let stored = admin.registry.stored("notes-race").unwrap().unwrap();
        assert!(stored.manifest["upstream"]["oauth"].is_null(), "the one added meanwhile stays");
        assert_eq!(call(Method::DELETE, format!("{base}/admin/api/servers/notes-race"), None).await.0, StatusCode::OK);

        let e = admin.registry.entries();
        assert_eq!((e.len(), e[0].snapshot().map(|t| t.len())), (1, Ok(2)));
        let stored: Value =
            serde_json::from_str(&admin.secrets.get("notes-oauth/OAUTH_NOTES_OAUTH").unwrap().unwrap()).unwrap();
        assert_eq!((stored["client_id"].as_str(), stored["refresh_token"].as_str()), (Some("c-dyn"), Some("r2")));
        let review = json!({"risk": {"listNotes": "read", "deleteNote": "write-hard"}});
        call(Method::POST, format!("{base}/admin/api/servers/notes-oauth/review"), Some(review)).await;
        assert!(admin.registry.call("default", "notesOauth", "listNotes", json!({}), None).await.is_ok());

        // --- The person revokes access: the server says so, and one sign-in fixes it.
        state.lock().unwrap().revoked = true;
        let old = admin.registry.entries().into_iter().find(|e| e.name == "notes-oauth").unwrap();
        let e = admin.registry.refresh(&old).await.unwrap();
        let (_, server) = call(Method::GET, format!("{base}/admin/api/servers/notes-oauth"), None).await;
        assert_eq!((server["signIn"].as_bool(), server["oauth"].as_bool()), (Some(true), Some(true)), "{server}");
        assert!(server["error"].as_str().unwrap().contains("needs a new sign-in"), "{server}");
        drop(e);
        let (status, again) =
            call(Method::POST, format!("{base}/admin/api/servers/notes-oauth/sign-in"), Some(json!({"origin": base})))
                .await;
        assert_eq!(status, StatusCode::OK, "{again}");
        // Same callback, so the registered client is reused, not registered again.
        assert!(again["authorize"].as_str().unwrap().contains("client_id=c-dyn"));
        let back = reqwest::get(again["authorize"].as_str().unwrap()).await.unwrap().text().await.unwrap();
        let page = reqwest::get(&back).await.unwrap().text().await.unwrap();
        assert!(page.contains("notes-oauth is connected"), "{page}");
        let (_, server) = call(Method::GET, format!("{base}/admin/api/servers/notes-oauth"), None).await;
        assert_eq!((server["signIn"].as_bool(), server["connected"].as_bool()), (Some(false), Some(true)), "{server}");
        assert!(admin.registry.call("default", "notesOauth", "listNotes", json!({}), None).await.is_ok());
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// A browser signing in through the IdP: only approvers get a session, and the session only
    /// works with the page's own header.
    #[tokio::test]
    async fn page_sign_in_through_the_provider() {
        use crate::auth::tests::{X, now, sign};
        let group = Arc::new(Mutex::new("infra-admin"));
        let idp_l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let idp = format!("http://{}", idp_l.local_addr().unwrap());
        let issuer = format!("{idp}/application/o/composer/");
        let (iss, g) = (issuer.clone(), group.clone());
        let base_doc = idp.clone();
        let idp_app = Router::new()
            .route(
                "/application/o/composer/.well-known/openid-configuration",
                get(move || {
                    let (i, b) = (iss.clone(), base_doc.clone());
                    async move {
                        Json(json!({"issuer": i, "jwks_uri": format!("{b}/jwks"),
                            "authorization_endpoint": format!("{b}/authorize"), "token_endpoint": format!("{b}/token")}))
                    }
                }),
            )
            .route("/jwks", get(|| async { Json(json!({"keys": [{"kty": "OKP", "crv": "Ed25519", "x": X, "kid": "k1", "alg": "EdDSA"}]})) }))
            .route(
                "/authorize",
                get(|Query(q): Query<std::collections::HashMap<String, String>>| async move {
                    assert_eq!((q["client_id"].as_str(), q["scope"].as_str()), ("composer", "openid profile email"));
                    format!("{}?code=c1&state={}", q["redirect_uri"], q["state"])
                }),
            )
            .route(
                "/token",
                post(move |Form(f): Form<std::collections::HashMap<String, String>>| {
                    let (i, g) = (issuer.clone(), *g.lock().unwrap());
                    async move {
                        assert_eq!((f["code"].as_str(), f["client_secret"].as_str()), ("c1", "idp-secret"));
                        let claims = json!({"iss": i, "aud": "composer", "exp": now() + 600, "preferred_username": "santi", "groups": [g]});
                        Json(json!({"access_token": sign(claims, "k1"), "token_type": "Bearer"}))
                    }
                }),
            );
        tokio::spawn(async move { axum::serve(idp_l, idp_app).await.unwrap() });

        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        shared_secrets().set_for(None, "COMPOSER_TEST_IDP_SECRET", "idp-secret", "test").unwrap();
        let config: AuthConfig = serde_norway::from_str(&format!(
            "resource: {base}\noidc:\n  - name: authentik\n    issuer: {idp}/application/o/composer/\n    audience: [composer]\n    scopes_claim: groups\n    grants: {{ infra-admin: [search, execute, approve], staff: [search] }}\nlogin:\n  provider: authentik\n  client_id: composer\n  client_secret_env: COMPOSER_TEST_IDP_SECRET\n"
        ))
        .unwrap();
        let auth = Arc::new(Auth::from_config(config, None, None).unwrap());
        let admin = Arc::new(Admin::new(stored_registry(), shared_secrets(), auth));
        let app = api(admin.clone()).merge(public(admin));
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });

        let browser = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).build().unwrap();
        let location = |r: &reqwest::Response| r.headers()["location"].to_str().unwrap().to_string();
        // A sign-in view opened without the admin's session goes through the sign-in first.
        let r = browser.get(format!("{base}/admin/signin/gone/")).send().await.unwrap();
        assert_eq!((r.status().as_u16(), location(&r)), (303, "/admin/login".to_string()));
        // Signs in as whoever the IdP says; returns the session cookie, if one was set.
        let sign_in = || async {
            let r = browser.get(format!("{base}/admin")).send().await.unwrap();
            assert_eq!((r.status().as_u16(), location(&r)), (303, "/admin/login".to_string()));
            let r = browser.get(format!("{base}/admin/login")).send().await.unwrap();
            let back = browser.get(location(&r)).send().await.unwrap().text().await.unwrap();
            let r = browser.get(back).send().await.unwrap();
            r.headers().get("set-cookie").map(|c| c.to_str().unwrap().split(';').next().unwrap().to_string())
        };

        let cookie = sign_in().await.expect("an approver gets a session");
        let r = browser.get(format!("{base}/admin")).header("cookie", &cookie).send().await.unwrap();
        assert!(r.status().is_success() && r.text().await.unwrap().contains("Add a server"));
        let servers = format!("{base}/admin/api/servers");
        // The cookie alone does not work: a cross-site form could send it, but not the header.
        let r = browser.get(&servers).header("cookie", &cookie).send().await.unwrap();
        assert_eq!(r.status().as_u16(), 401);
        let r = browser.get(&servers).header("cookie", &cookie).header("x-composer", "1").send().await.unwrap();
        assert_eq!(r.status().as_u16(), 200);

        // Signing out ends the session.
        let logout = format!("{base}/admin/api/logout");
        browser.post(&logout).header("cookie", &cookie).header("x-composer", "1").send().await.unwrap();
        let r = browser.get(&servers).header("cookie", &cookie).header("x-composer", "1").send().await.unwrap();
        assert_eq!(r.status().as_u16(), 401);

        // A link from `connect` survives the sign-in.
        let r = browser.get(format!("{base}/admin?add=npx%20-y%20%40acme%2Fmcp")).send().await.unwrap();
        assert_eq!(location(&r), "/admin/login?next=add%3Dnpx%2520-y%2520%2540acme%252Fmcp");
        let r = browser.get(format!("{base}{}", location(&r))).send().await.unwrap();
        let back = browser.get(location(&r)).send().await.unwrap().text().await.unwrap();
        let r = browser.get(back).send().await.unwrap();
        assert_eq!(location(&r), "/admin?add=npx%20-y%20%40acme%2Fmcp");

        // A member who may not approve gets a session for their own sign-ins, and nothing else.
        *group.lock().unwrap() = "staff";
        let cookie = sign_in().await.expect("a member gets a session");
        let r = browser.get(&servers).header("cookie", &cookie).header("x-composer", "1").send().await.unwrap();
        assert_eq!(r.status().as_u16(), 403);
        let me = browser.get(format!("{base}/admin/api/me")).header("cookie", &cookie).header("x-composer", "1");
        let me: Value = me.send().await.unwrap().json().await.unwrap();
        assert_eq!((me["name"].as_str(), me["approver"].as_bool()), (Some("authentik:santi"), Some(false)));

        // Someone the IdP knows who holds nothing in any workspace gets no session.
        *group.lock().unwrap() = "visitor";
        assert_eq!(sign_in().await, None);
    }
}
