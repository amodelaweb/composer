//! The Composer as the OAuth authorization server its MCP clients see, so a client needs only
//! this server's URL. It registers clients itself (RFC 7591), sends people to the identity
//! provider in `login` to sign in, and issues its own short-lived tokens. The provider stays
//! the authority: scopes come from the provider's token, and every refresh asks the provider
//! again, so access removed there ends within one access-token lifetime.
//!
//! Only redirect URIs on the `client_redirects` list, or on loopback, can be registered: a
//! sign-in can never be sent to a site that is not a known MCP client.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use axum::{
    Form, Json, Router,
    extract::{Query, State},
    http::StatusCode,
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
};
use base64::Engine as _;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    auth::{Auth, Principal},
    memory::{Item, MemoryStore, now_ms},
    registry::oauth,
    secrets::{self, Secrets},
};

pub const ACCESS_PREFIX: &str = "cmpa_";
const REFRESH_PREFIX: &str = "cmpr_";
const NS: &str = "_oauth";
const ACCESS_TTL: Duration = Duration::from_secs(3600);
const REFRESH_TTL: Duration = Duration::from_secs(30 * 24 * 3600);
const CODE_TTL: Duration = Duration::from_secs(120);
const LOGIN_TTL: Duration = Duration::from_secs(600);
const MAX_CLIENTS: usize = 500;

pub struct Issuer {
    store: Arc<dyn MemoryStore>,
    secrets: Arc<Secrets>,
    auth: Arc<Auth>,
    /// This server's public URL, the issuer identifier.
    base: String,
    /// Sign-ins at the provider, by the state sent to it.
    pending: Mutex<HashMap<String, Pending>>,
}

struct Pending {
    login: oauth::Login,
    client_id: String,
    redirect_uri: String,
    challenge: String,
    state: Option<String>,
    started: Instant,
}

type Iss = State<Arc<Issuer>>;

fn hash(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

fn random() -> Result<String, String> {
    Ok(oauth::random_hex().map_err(|e| e.to_string())? + &oauth::random_hex().map_err(|e| e.to_string())?)
}

/// The identity a token stands for: name, groups and default-workspace scopes. Workspace
/// roles are resolved on every request, so membership changes apply at once.
fn principal_json(p: &Principal) -> Value {
    json!({"name": p.name, "groups": p.groups, "aliases": p.aliases, "scopes": p.scopes, "email": p.email})
}

fn principal_from(v: &Value) -> Principal {
    let list = |k: &str| v[k].as_array().into_iter().flatten().filter_map(Value::as_str).map(str::to_string).collect();
    Principal {
        name: v["name"].as_str().unwrap_or_default().to_string(),
        groups: list("groups"),
        aliases: list("aliases"),
        workspace: crate::auth::DEFAULT_WORKSPACE.into(),
        scopes: list("scopes"),
        email: v["email"].as_str().map(str::to_string),
    }
}

/// RFC 6749 section 5.2 error.
fn token_error(code: &str, description: impl std::fmt::Display) -> Response {
    (StatusCode::BAD_REQUEST, Json(json!({"error": code, "error_description": description.to_string()})))
        .into_response()
}

fn page(title: &str, body: &str) -> Response {
    let esc = |s: &str| s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
    Html(format!(
        "<!doctype html><meta charset=utf-8><title>{t}</title><body style=\"font:16px system-ui;margin:3rem\"><h1>{t}</h1><p>{b}</p>",
        t = esc(title),
        b = esc(body)
    ))
    .into_response()
}

impl Issuer {
    pub fn new(store: Arc<dyn MemoryStore>, secrets: Arc<Secrets>, auth: Arc<Auth>, base: &str) -> Self {
        Self { store, secrets, auth, base: base.trim_end_matches('/').to_string(), pending: Mutex::default() }
    }

    fn get(&self, key: &str) -> Result<Option<Value>, String> {
        Ok(self.store.get(NS, key)?.map(|i| i.value))
    }

    fn put(&self, key: &str, value: Value) -> Result<(), String> {
        self.store.put(&Item { ns: NS.into(), key: key.into(), value, by: "composer".into(), updated_at: now_ms() })
    }

    /// A record that has not expired; expired ones are deleted on the way.
    fn live(&self, key: &str) -> Result<Option<Value>, String> {
        match self.get(key)? {
            Some(v) if v["exp"].as_u64().is_some_and(|e| e > now_ms()) => Ok(Some(v)),
            Some(_) => {
                self.store.delete(NS, key)?;
                Ok(None)
            }
            None => Ok(None),
        }
    }

    /// The caller behind one of our access tokens.
    pub fn verify(&self, token: &str) -> Result<Principal, String> {
        let record = self.live(&format!("access:{}", hash(token)))?.ok_or("token expired or unknown")?;
        Ok(principal_from(&record["principal"]))
    }

    fn allowed_redirect(&self, uri: &str) -> bool {
        let Ok(url) = reqwest::Url::parse(uri) else { return false };
        let loopback = url.scheme() == "http" && matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
        loopback || self.auth.login().is_some_and(|(l, _)| l.client_redirects.iter().any(|r| r == uri))
    }

    /// Our access token, and a refresh token carrying the provider's grant (sealed) when there is one.
    fn issue(&self, principal: &Principal, client_id: &str, grant: Option<&str>) -> Result<Value, String> {
        self.purge()?;
        let access = format!("{ACCESS_PREFIX}{}", random()?);
        let exp = |ttl: Duration| now_ms() + ttl.as_millis() as u64;
        self.put(
            &format!("access:{}", hash(&access)),
            json!({"principal": principal_json(principal), "client": client_id, "exp": exp(ACCESS_TTL)}),
        )?;
        let scopes: Vec<&String> = principal.scopes.iter().collect();
        let mut body = json!({
            "access_token": access, "token_type": "Bearer", "expires_in": ACCESS_TTL.as_secs(),
            "scope": scopes.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(" "),
        });
        if let Some(grant) = grant {
            let refresh = format!("{REFRESH_PREFIX}{}", random()?);
            let key = format!("refresh:{}", hash(&refresh));
            let sealed = self.secrets.seal(&key, grant)?;
            self.put(
                &key,
                json!({"principal": principal_json(principal), "client": client_id, "grant": sealed, "exp": exp(REFRESH_TTL)}),
            )?;
            body["refresh_token"] = json!(refresh);
        }
        Ok(body)
    }

    /// Drops expired codes and tokens.
    fn purge(&self) -> Result<(), String> {
        for prefix in ["access:", "refresh:", "code:"] {
            for item in self.store.list(NS, prefix, usize::MAX)? {
                if item.value["exp"].as_u64().is_none_or(|e| e <= now_ms()) {
                    self.store.delete(NS, &item.key)?;
                }
            }
        }
        Ok(())
    }
}

/// Apps registered to sign in here: `{id, name, redirectUris, registeredAt}`.
pub fn registered(store: &dyn MemoryStore) -> Vec<Value> {
    store
        .list(NS, "client:", MAX_CLIENTS)
        .unwrap_or_default()
        .into_iter()
        .map(|i| {
            json!({
                "id": i.key.trim_start_matches("client:"),
                "name": i.value["name"],
                "redirectUris": i.value["redirect_uris"],
                "registeredAt": i.updated_at,
            })
        })
        .collect()
}

/// Forgets app `id` and every token issued to it; false when there is no such app.
pub fn revoke(store: &dyn MemoryStore, id: &str) -> Result<bool, String> {
    if !store.delete(NS, &format!("client:{id}"))? {
        return Ok(false);
    }
    for prefix in ["access:", "refresh:", "code:"] {
        for item in store.list(NS, prefix, usize::MAX)? {
            if item.value["client"] == id {
                store.delete(NS, &item.key)?;
            }
        }
    }
    Ok(true)
}

/// Routes, all public: they are how a client gets a token in the first place.
pub fn router(issuer: Arc<Issuer>) -> Router {
    Router::new()
        .route("/.well-known/oauth-authorization-server", get(metadata))
        .route("/oauth/register", post(register))
        .route("/oauth/authorize", get(authorize))
        .route("/oauth/callback", get(callback))
        .route("/oauth/token", post(token))
        .with_state(issuer)
}

/// RFC 8414 metadata.
async fn metadata(State(i): Iss) -> Json<Value> {
    let b = &i.base;
    Json(json!({
        "issuer": b,
        "authorization_endpoint": format!("{b}/oauth/authorize"),
        "token_endpoint": format!("{b}/oauth/token"),
        "registration_endpoint": format!("{b}/oauth/register"),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
        "scopes_supported": crate::auth::SCOPES,
    }))
}

#[derive(Deserialize)]
struct Registration {
    #[serde(default)]
    redirect_uris: Vec<String>,
    client_name: Option<String>,
}

/// RFC 7591 registration of a public client (PKCE, no secret).
async fn register(State(i): Iss, Json(r): Json<Registration>) -> Response {
    let invalid = |m: String| {
        (StatusCode::BAD_REQUEST, Json(json!({"error": "invalid_redirect_uri", "error_description": m})))
            .into_response()
    };
    if r.redirect_uris.is_empty() {
        return invalid("redirect_uris is required".into());
    }
    if let Some(bad) = r.redirect_uris.iter().find(|u| !i.allowed_redirect(u)) {
        return invalid(format!("{bad} is not an allowed redirect URI for this server"));
    }
    let result = (|| {
        if i.store.list(NS, "client:", MAX_CLIENTS + 1)?.len() >= MAX_CLIENTS {
            return Err("too many registered clients".to_string());
        }
        let id = format!("cmpc_{}", oauth::random_hex().map_err(|e| e.to_string())?);
        let name = r.client_name.clone().unwrap_or_else(|| "MCP client".into());
        i.put(&format!("client:{id}"), json!({"redirect_uris": r.redirect_uris, "name": name}))?;
        Ok((id, name))
    })();
    match result {
        Ok((id, name)) => (
            StatusCode::CREATED,
            Json(json!({
                "client_id": id, "client_id_issued_at": now_ms() / 1000, "client_name": name,
                "redirect_uris": r.redirect_uris, "token_endpoint_auth_method": "none",
                "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"],
            })),
        )
            .into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({"error": "invalid_client_metadata", "error_description": e})))
            .into_response(),
    }
}

#[derive(Deserialize)]
struct AuthorizeArgs {
    response_type: Option<String>,
    client_id: Option<String>,
    redirect_uri: Option<String>,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
    state: Option<String>,
}

/// Checks the client's request, then sends the person to the provider to sign in.
async fn authorize(State(i): Iss, Query(q): Query<AuthorizeArgs>) -> Response {
    // Until the redirect URI is known to be the client's, errors are shown here, never sent there.
    let client_id = q.client_id.unwrap_or_default();
    let client = match i.get(&format!("client:{client_id}")) {
        Ok(Some(c)) => c,
        _ => return page("Unknown client", "This application is not registered with this server."),
    };
    let registered: Vec<&str> =
        client["redirect_uris"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
    let redirect_uri = match q.redirect_uri {
        Some(r) if registered.contains(&r.as_str()) => r,
        None if registered.len() == 1 => registered[0].to_string(),
        _ => return page("Wrong redirect", "The redirect URI is not one this application registered."),
    };
    let back = |error: &str| {
        let mut url = reqwest::Url::parse(&redirect_uri).expect("registered URIs parse");
        url.query_pairs_mut().append_pair("error", error);
        if let Some(s) = &q.state {
            url.query_pairs_mut().append_pair("state", s);
        }
        Redirect::to(url.as_str()).into_response()
    };
    if q.response_type.as_deref() != Some("code") {
        return back("unsupported_response_type");
    }
    let Some(challenge) = q.code_challenge.filter(|_| q.code_challenge_method.as_deref() == Some("S256")) else {
        return back("invalid_request");
    };
    let start = async {
        let (l, provider_issuer) = i.auth.login().ok_or_else(|| anyhow::anyhow!("no login configured"))?;
        let meta = oauth::discover(provider_issuer).await?;
        let client_secret = match &l.client_secret_env {
            Some(var) => secrets::lookup(var).ok_or_else(|| anyhow::anyhow!("{var} is not set"))?,
            None => String::new(),
        };
        let mut scopes = l.scopes.clone();
        if !scopes.iter().any(|s| s == "offline_access") {
            scopes.push("offline_access".into());
        }
        let login = oauth::Login {
            spec: oauth::OAuthSpec {
                credentials: None,
                secret: None,
                auth_url: meta.authorization_endpoint,
                token_url: meta.token_endpoint,
                scopes,
                resource: None,
                issuer: Some(provider_issuer.to_string()),
            },
            client_id: l.client_id.clone(),
            client_secret,
            redirect: format!("{}/oauth/callback", i.base),
            verifier: random().map_err(anyhow::Error::msg)?,
            owner: None,
            server: String::new(),
        };
        let state = random().map_err(anyhow::Error::msg)?;
        let url = login.authorize_url(&state)?.to_string();
        let mut pending = i.pending.lock().expect("pending lock");
        pending.retain(|_, p| p.started.elapsed() < LOGIN_TTL);
        pending.insert(
            state,
            Pending {
                login,
                client_id,
                redirect_uri: redirect_uri.clone(),
                challenge,
                state: q.state.clone(),
                started: Instant::now(),
            },
        );
        anyhow::Ok(url)
    };
    match start.await {
        Ok(url) => Redirect::to(&url).into_response(),
        Err(e) => {
            tracing::warn!("authorize: {e:#}");
            back("server_error")
        }
    }
}

#[derive(Deserialize)]
struct CallbackArgs {
    state: Option<String>,
    code: Option<String>,
    error: Option<String>,
}

/// Back from the provider: check who signed in, then hand the client a one-time code.
async fn callback(State(i): Iss, Query(q): Query<CallbackArgs>) -> Response {
    let pending = q.state.and_then(|s| i.pending.lock().expect("pending lock").remove(&s));
    let Some(p) = pending.filter(|p| p.started.elapsed() < LOGIN_TTL) else {
        return page("Sign-in failed", "This sign-in expired or was already used. Start again from your MCP client.");
    };
    let back = |params: &[(&str, &str)]| {
        let mut url = reqwest::Url::parse(&p.redirect_uri).expect("registered URIs parse");
        url.query_pairs_mut().extend_pairs(params);
        if let Some(s) = &p.state {
            url.query_pairs_mut().append_pair("state", s);
        }
        url.query_pairs_mut().append_pair("iss", &i.base);
        Redirect::to(url.as_str()).into_response()
    };
    if q.error.is_some() {
        return back(&[("error", "access_denied")]);
    }
    let Some(code) = q.code else { return back(&[("error", "access_denied")]) };
    let signed_in = async {
        let tokens = p.login.exchange(&code).await?;
        let who = i.auth.identify(&tokens.access_token).await.map_err(anyhow::Error::msg)?;
        if i.auth.workspaces_of(&who).is_empty() {
            anyhow::bail!("{} holds no Composer scope in any workspace", who.name);
        }
        anyhow::Ok((who, tokens.refresh_token))
    };
    let (who, grant) = match signed_in.await {
        Ok(r) => r,
        Err(e) => {
            // E.g. the person holds no Composer scope; the client shows the description.
            tracing::warn!("sign-in for an MCP client failed: {e:#}");
            return back(&[("error", "access_denied"), ("error_description", &format!("{e:#}"))]);
        }
    };
    let stored = async {
        let ours = random().map_err(anyhow::Error::msg)?;
        let key = format!("code:{}", hash(&ours));
        let sealed = match &grant {
            Some(g) => Some(i.secrets.seal(&key, g).map_err(anyhow::Error::msg)?),
            None => None,
        };
        i.put(
            &key,
            json!({
                "client": p.client_id, "redirect_uri": p.redirect_uri, "challenge": p.challenge,
                "principal": principal_json(&who), "grant": sealed,
                "exp": now_ms() + CODE_TTL.as_millis() as u64,
            }),
        )
        .map_err(anyhow::Error::msg)?;
        anyhow::Ok(ours)
    };
    match stored.await {
        Ok(ours) => {
            tracing::info!("MCP client sign-in: {}", who.name);
            back(&[("code", &ours)])
        }
        Err(e) => {
            tracing::warn!("storing a code failed: {e:#}");
            back(&[("error", "server_error")])
        }
    }
}

#[derive(Deserialize)]
struct TokenArgs {
    grant_type: String,
    code: Option<String>,
    redirect_uri: Option<String>,
    client_id: Option<String>,
    code_verifier: Option<String>,
    refresh_token: Option<String>,
}

async fn token(State(i): Iss, Form(t): Form<TokenArgs>) -> Response {
    let client = t.client_id.clone().unwrap_or_default();
    match t.grant_type.as_str() {
        "authorization_code" => {
            let (Some(code), Some(verifier)) = (&t.code, &t.code_verifier) else {
                return token_error("invalid_request", "code and code_verifier are required");
            };
            let key = format!("code:{}", hash(code));
            let record = match i.live(&key) {
                Ok(Some(r)) => r,
                _ => return token_error("invalid_grant", "code expired, unknown or already used"),
            };
            // One use only, whatever happens next.
            let _ = i.store.delete(NS, &key);
            let challenge =
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
            if record["client"] != client.as_str()
                || record["challenge"] != challenge.as_str()
                || t.redirect_uri.as_deref().is_some_and(|r| record["redirect_uri"] != r)
            {
                return token_error("invalid_grant", "code does not match this client, verifier or redirect URI");
            }
            let grant = match record["grant"].is_object() {
                true => match i.secrets.open(&key, &record["grant"]) {
                    Ok(g) => Some(g),
                    Err(e) => return token_error("invalid_grant", e),
                },
                false => None,
            };
            match i.issue(&principal_from(&record["principal"]), &client, grant.as_deref()) {
                Ok(body) => Json(body).into_response(),
                Err(e) => token_error("server_error", e),
            }
        }
        "refresh_token" => {
            let Some(refresh) = &t.refresh_token else {
                return token_error("invalid_request", "refresh_token is required");
            };
            let key = format!("refresh:{}", hash(refresh));
            let record = match i.live(&key) {
                Ok(Some(r)) if r["client"] == client.as_str() => r,
                _ => return token_error("invalid_grant", "refresh token expired, unknown or not this client's"),
            };
            let grant = match i.secrets.open(&key, &record["grant"]) {
                Ok(g) => g,
                Err(e) => return token_error("invalid_grant", e),
            };
            // Ask the provider again, so access removed there ends here too.
            let fresh = async {
                let (l, provider_issuer) = i.auth.login().ok_or_else(|| anyhow::anyhow!("no login configured"))?;
                let meta = oauth::discover(provider_issuer).await?;
                let secret = l.client_secret_env.as_deref().and_then(secrets::lookup).unwrap_or_default();
                let tokens = oauth::refresh(&meta.token_endpoint, &l.client_id, &secret, &grant).await?;
                let who = i.auth.identify(&tokens.access_token).await.map_err(anyhow::Error::msg)?;
                anyhow::Ok((who, tokens.refresh_token.unwrap_or(grant.clone())))
            };
            // The old refresh token stops working once the provider has answered either way; if
            // the provider is down, it stays so the client can retry.
            let result = fresh.await;
            if result.as_ref().map_or_else(|e| e.downcast_ref::<oauth::SignInRequired>().is_some(), |_| true) {
                let _ = i.store.delete(NS, &key);
            }
            match result {
                Ok((who, _)) if i.auth.workspaces_of(&who).is_empty() => {
                    token_error("invalid_grant", "no longer allowed")
                }
                Ok((who, grant)) => match i.issue(&who, &client, Some(&grant)) {
                    Ok(body) => Json(body).into_response(),
                    Err(e) => token_error("server_error", e),
                },
                Err(e) if e.downcast_ref::<oauth::SignInRequired>().is_some() => {
                    token_error("invalid_grant", "sign in again")
                }
                Err(e) => {
                    tracing::warn!("refresh at the provider failed: {e:#}");
                    token_error("temporarily_unavailable", "the identity provider did not answer")
                }
            }
        }
        other => token_error("unsupported_grant_type", other),
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::HashMap,
        sync::{Arc, Mutex},
    };

    use axum::{
        Form, Json, Router,
        extract::Query,
        http::StatusCode,
        routing::{get, post},
    };
    use base64::Engine as _;
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};

    use super::{Issuer, router};
    use crate::{
        auth::{
            Auth, AuthConfig,
            tests::{X, now, sign},
        },
        memory,
        secrets::Secrets,
    };

    #[derive(Default)]
    struct Idp {
        /// Group the next sign-in or refresh reports.
        group: &'static str,
        /// The grant was revoked: refreshes are refused.
        revoked: bool,
        /// The provider is down: refreshes fail with 503.
        down: bool,
        refreshes: usize,
    }

    /// A stand-in for Authentik: discovery, keys, authorize, and a token endpoint for both grants.
    async fn idp(state: Arc<Mutex<Idp>>) -> String {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        let issuer = format!("{base}/application/o/composer/");
        let (doc_iss, doc_base) = (issuer.clone(), base.clone());
        let jwt = move |iss: &str, group: &str| {
            sign(
                json!({"iss": iss, "aud": "composer", "exp": now() + 600, "preferred_username": "santi", "groups": [group]}),
                "k1",
            )
        };
        let app = Router::new()
            .route(
                "/application/o/composer/.well-known/openid-configuration",
                get(move || {
                    let (i, b) = (doc_iss.clone(), doc_base.clone());
                    async move {
                        Json(json!({"issuer": i, "jwks_uri": format!("{b}/jwks"),
                            "authorization_endpoint": format!("{b}/authorize"), "token_endpoint": format!("{b}/token")}))
                    }
                }),
            )
            .route("/jwks", get(|| async { Json(json!({"keys": [{"kty": "OKP", "crv": "Ed25519", "x": X, "kid": "k1", "alg": "EdDSA"}]})) }))
            .route(
                "/authorize",
                get(|Query(q): Query<HashMap<String, String>>| async move {
                    assert!(q["scope"].split(' ').any(|s| s == "offline_access"), "asks for a refresh token");
                    format!("{}?code=idp-code&state={}", q["redirect_uri"], q["state"])
                }),
            )
            .route(
                "/token",
                post(move |Form(f): Form<HashMap<String, String>>| {
                    let (s, iss) = (state.clone(), issuer.clone());
                    async move {
                        let mut s = s.lock().unwrap();
                        match f["grant_type"].as_str() {
                            "authorization_code" => Ok(Json(json!({"access_token": jwt(&iss, s.group), "refresh_token": "up-0"}))),
                            _ if s.down => Err((StatusCode::SERVICE_UNAVAILABLE, "down".to_string())),
                            _ if s.revoked => Err((StatusCode::BAD_REQUEST, r#"{"error":"invalid_grant"}"#.to_string())),
                            _ => {
                                assert_eq!(f["refresh_token"], format!("up-{}", s.refreshes), "the latest provider grant");
                                s.refreshes += 1;
                                Ok(Json(json!({"access_token": jwt(&iss, s.group), "refresh_token": format!("up-{}", s.refreshes)})))
                            }
                        }
                    }
                }),
            );
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        base
    }

    #[tokio::test]
    async fn a_client_with_only_the_url_signs_in_and_stays_in_while_allowed() {
        let state = Arc::new(Mutex::new(Idp { group: "infra-admin", ..Default::default() }));
        let idp = idp(state.clone()).await;
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        let config: AuthConfig = serde_norway::from_str(&format!(
            "resource: {base}\noidc:\n  - name: authentik\n    issuer: {idp}/application/o/composer/\n    audience: [composer]\n    scopes_claim: groups\n    grants: {{ infra-admin: [search, execute, approve] }}\nlogin:\n  provider: authentik\n  client_id: composer\n"
        ))
        .unwrap();
        let auth = Arc::new(Auth::from_config(config, None, None).unwrap());
        let secrets = Arc::new(Secrets::new(memory::open("memory").unwrap(), Some(&"cd".repeat(32))).unwrap());
        let issuer = Arc::new(Issuer::new(memory::open("memory").unwrap(), secrets, auth.clone(), &base));
        auth.set_issuer(issuer.clone());
        tokio::spawn(async move { axum::serve(l, router(issuer)).await.unwrap() });
        assert_eq!(
            auth.metadata("default")["authorization_servers"],
            json!([base]),
            "clients are sent here, not to the provider"
        );

        let http = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).build().unwrap();
        let meta: Value = http
            .get(format!("{base}/.well-known/oauth-authorization-server"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let reg = meta["registration_endpoint"].as_str().unwrap().to_string();

        // Only known MCP clients' callbacks, or loopback, can be registered.
        let r = http.post(&reg).json(&json!({"redirect_uris": ["https://evil.example/cb"]})).send().await.unwrap();
        assert_eq!(r.status().as_u16(), 400);
        let client: Value = http
            .post(&reg)
            .json(&json!({"redirect_uris": ["http://localhost:33418/callback"], "client_name": "Claude Code"}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let id = client["client_id"].as_str().unwrap().to_string();

        // The browser: authorize here, sign in at the provider, back here, back to the client.
        let verifier = "v".repeat(64);
        let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let mut authorize = reqwest::Url::parse(meta["authorization_endpoint"].as_str().unwrap()).unwrap();
        authorize.query_pairs_mut().extend_pairs([
            ("response_type", "code"),
            ("client_id", &id),
            ("redirect_uri", "http://localhost:33418/callback"),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
            ("state", "s1"),
            ("resource", &format!("{base}/mcp")),
        ]);
        let location = |r: &reqwest::Response| r.headers()["location"].to_str().unwrap().to_string();
        let sign_in = || async {
            let r = http.get(authorize.clone()).send().await.unwrap();
            let back = http.get(location(&r)).send().await.unwrap().text().await.unwrap();
            let r = http.get(back).send().await.unwrap();
            reqwest::Url::parse(&location(&r)).unwrap()
        };
        let to_client = sign_in().await;
        let q: HashMap<String, String> = to_client.query_pairs().into_owned().collect();
        assert_eq!((to_client.port(), q["state"].as_str(), q["iss"].as_str()), (Some(33418), "s1", base.as_str()));

        let token = |form: Vec<(&'static str, String)>| {
            let (http, url) = (http.clone(), meta["token_endpoint"].as_str().unwrap().to_string());
            async move {
                let r = http.post(url).form(&form).send().await.unwrap();
                (r.status().as_u16(), r.json::<Value>().await.unwrap())
            }
        };
        let exchange = || {
            vec![
                ("grant_type", "authorization_code".to_string()),
                ("code", q["code"].clone()),
                ("client_id", id.clone()),
                ("code_verifier", verifier.clone()),
                ("redirect_uri", "http://localhost:33418/callback".to_string()),
            ]
        };
        let (status, tokens) = token(exchange()).await;
        assert_eq!(status, 200, "{tokens}");
        let who = auth.authenticate(tokens["access_token"].as_str().unwrap()).await.unwrap();
        assert_eq!(who.name, "authentik:santi");
        assert!(who.can("approve") && who.can("execute"));
        // A code works once.
        assert_eq!(token(exchange()).await.1["error"], "invalid_grant");

        // Refresh rotates our token and asks the provider again.
        let refresh = |rt: &Value| {
            vec![
                ("grant_type", "refresh_token".to_string()),
                ("refresh_token", rt.as_str().unwrap().to_string()),
                ("client_id", id.clone()),
            ]
        };
        let (status, next) = token(refresh(&tokens["refresh_token"])).await;
        assert_eq!(status, 200, "{next}");
        assert_eq!(token(refresh(&tokens["refresh_token"])).await.1["error"], "invalid_grant", "rotated out");
        assert_eq!(state.lock().unwrap().refreshes, 1);

        // The provider being down keeps the session; revoking it there ends it.
        state.lock().unwrap().down = true;
        assert_eq!(token(refresh(&next["refresh_token"])).await.1["error"], "temporarily_unavailable");
        state.lock().unwrap().down = false;
        state.lock().unwrap().revoked = true;
        assert_eq!(token(refresh(&next["refresh_token"])).await.1["error"], "invalid_grant");

        // Someone the provider knows but who holds no Composer scope gets no code.
        state.lock().unwrap().group = "staff";
        let r = http.get(authorize.clone()).send().await.unwrap();
        let back = http.get(location(&r)).send().await.unwrap().text().await.unwrap();
        let r = http.get(back).send().await.unwrap();
        let q: HashMap<String, String> =
            reqwest::Url::parse(&location(&r)).unwrap().query_pairs().into_owned().collect();
        assert_eq!(q["error"], "access_denied");
        assert!(
            q["error_description"].contains("no Composer scope in any workspace") && !q.contains_key("code"),
            "{q:?}"
        );
        assert!(auth.authenticate("cmpa_forged").await.is_err());
    }
}
