//! Outbound OAuth: a login stores a refresh token; the registry trades it for access tokens.
//! Two logins: `composer login` on a loopback redirect with a client file (Google), and the admin
//! page's flow for MCP servers (metadata discovery, dynamic client registration, PKCE), which
//! keeps the credentials in the encrypted secret store.

use std::{
    io::Read,
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context as _, bail};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

/// Fixed so it can be registered as a redirect URI on a Web application client.
const REDIRECT: &str = "http://127.0.0.1:8788/callback";

/// Exactly one of `credentials` and `secret` says where the client and refresh token live.
#[derive(Debug, Clone, Deserialize)]
pub struct OAuthSpec {
    /// A file outside the repo, e.g. `~/.config/composer/gmail.json`.
    pub credentials: Option<String>,
    /// A name in the secret store.
    pub secret: Option<String>,
    pub auth_url: String,
    pub token_url: String,
    #[serde(default)]
    pub scopes: Vec<String>,
    /// RFC 8707 resource indicator, which MCP servers require on every token request.
    pub resource: Option<String>,
    /// The authorization server, kept so a new sign-in can register a client again.
    pub issuer: Option<String>,
}

/// The stored grant no longer works (revoked, expired, or never stored): only a person signing
/// in again fixes it. Retrying does not.
#[derive(Debug)]
pub struct SignInRequired(pub String);

impl std::fmt::Display for SignInRequired {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "sign-in required: {}", self.0)
    }
}

impl std::error::Error for SignInRequired {}

#[derive(Serialize, Deserialize)]
pub struct Stored {
    pub client_id: String,
    /// Empty for a public client (PKCE, no secret).
    #[serde(default)]
    pub client_secret: String,
    pub refresh_token: String,
    /// The redirect URI the client was registered with; a sign-in from another origin registers anew.
    #[serde(default)]
    pub redirect: String,
}

#[derive(Deserialize)]
pub struct TokenResponse {
    pub access_token: String,
    pub expires_in: Option<u64>,
    pub refresh_token: Option<String>,
}

/// The stored client and grant, if any.
pub fn load(spec: &OAuthSpec) -> anyhow::Result<Stored> {
    let raw = match (&spec.credentials, &spec.secret) {
        (Some(file), None) => {
            let path = expand(file);
            std::fs::read_to_string(&path)
                .with_context(|| format!("no credentials at {}; run `composer login`", path.display()))?
        }
        (None, Some(name)) => {
            crate::secrets::lookup(name).ok_or_else(|| SignInRequired(format!("no stored sign-in ({name})")))?
        }
        _ => bail!("oauth needs exactly one of credentials and secret"),
    };
    Ok(serde_json::from_str(&raw)?)
}

fn save(spec: &OAuthSpec, stored: &Stored) -> anyhow::Result<()> {
    let body = serde_json::to_string(stored)?;
    match (&spec.credentials, &spec.secret) {
        (Some(file), _) => write_private(&expand(file), body.as_bytes())?,
        (None, Some(name)) => crate::secrets::store(name, &body).map_err(anyhow::Error::msg)?,
        (None, None) => bail!("oauth needs credentials or secret"),
    }
    Ok(())
}

/// Fresh access token and its lifetime. A rotated refresh token is saved, since the old one
/// stops working.
pub async fn access_token(spec: &OAuthSpec) -> anyhow::Result<(String, Duration)> {
    let mut stored = load(spec)?;
    let mut form = vec![
        ("grant_type", "refresh_token"),
        ("refresh_token", stored.refresh_token.as_str()),
        ("client_id", stored.client_id.as_str()),
    ];
    if !stored.client_secret.is_empty() {
        form.push(("client_secret", stored.client_secret.as_str()));
    }
    if let Some(r) = &spec.resource {
        form.push(("resource", r.as_str()));
    }
    let res = match token_request(&spec.token_url, &form).await {
        Err(TokenError::Refused(why)) => return Err(SignInRequired(why).into()),
        other => other?,
    };
    if let Some(rotated) = res.refresh_token.filter(|r| *r != stored.refresh_token) {
        stored.refresh_token = rotated;
        save(spec, &stored)?;
    }
    Ok((res.access_token, Duration::from_secs(res.expires_in.unwrap_or(3600))))
}

/// A refresh-token grant against `token_url` for a client of our own. A refusal is
/// [`SignInRequired`]: the person has to sign in again.
pub async fn refresh(
    token_url: &str,
    client_id: &str,
    client_secret: &str,
    refresh_token: &str,
) -> anyhow::Result<TokenResponse> {
    let mut form = vec![("grant_type", "refresh_token"), ("refresh_token", refresh_token), ("client_id", client_id)];
    if !client_secret.is_empty() {
        form.push(("client_secret", client_secret));
    }
    match token_request(token_url, &form).await {
        Err(TokenError::Refused(why)) => Err(SignInRequired(why).into()),
        other => Ok(other?),
    }
}

/// The parts of RFC 8414 / OpenID metadata a login needs.
#[derive(Debug, Deserialize)]
pub struct ServerMeta {
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub registration_endpoint: Option<String>,
    #[serde(default)]
    pub scopes_supported: Vec<String>,
}

impl ServerMeta {
    /// `scopes` plus `offline_access` when this server lists it: a login keeps only a refresh
    /// token, and servers such as Authentik issue one only for that scope. Not added where it is
    /// unlisted, since some providers refuse scopes they don't know.
    pub fn login_scopes(&self, mut scopes: Vec<String>) -> Vec<String> {
        let offline = "offline_access";
        if self.scopes_supported.iter().any(|s| s == offline) && !scopes.iter().any(|s| s == offline) {
            scopes.push(offline.into());
        }
        scopes
    }
}

fn url_is_google(url: &str) -> bool {
    Url::parse(url).is_ok_and(|u| u.host_str() == Some("accounts.google.com"))
}

/// Authorization server metadata, tried at the locations the MCP authorization spec lists.
pub async fn discover(issuer: &str) -> anyhow::Result<ServerMeta> {
    let url = Url::parse(issuer).context("authorization server is not a URL")?;
    let path = url.path().trim_end_matches('/');
    let origin = url.origin().ascii_serialization();
    let mut tries = vec![
        format!("{origin}/.well-known/oauth-authorization-server{path}"),
        format!("{origin}/.well-known/openid-configuration{path}"),
    ];
    if !path.is_empty() {
        tries.push(format!("{origin}{path}/.well-known/openid-configuration"));
    }
    let http = reqwest::Client::builder().timeout(Duration::from_secs(10)).build()?;
    for t in &tries {
        if let Ok(res) = http.get(t).send().await
            && res.status().is_success()
            && let Ok(meta) = res.json::<ServerMeta>().await
        {
            return Ok(meta);
        }
    }
    bail!("no authorization server metadata for {issuer} (tried {})", tries.join(", "))
}

/// RFC 7591 dynamic registration of a public client. Returns client id and secret (often empty).
pub async fn register(endpoint: &str, redirect: &str) -> anyhow::Result<(String, String)> {
    let res = reqwest::Client::new()
        .post(endpoint)
        .json(&serde_json::json!({
            "client_name": "Composer",
            "redirect_uris": [redirect],
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
        }))
        .send()
        .await?;
    let status = res.status();
    if !status.is_success() {
        bail!("client registration returned {status}: {}", res.text().await.unwrap_or_default());
    }
    let body: serde_json::Value = res.json().await?;
    let id = body["client_id"].as_str().context("registration returned no client_id")?;
    Ok((id.to_string(), body["client_secret"].as_str().unwrap_or("").to_string()))
}

/// An authorization-code login in progress, between the authorize redirect and the callback.
pub struct Login {
    pub spec: OAuthSpec,
    pub client_id: String,
    pub client_secret: String,
    pub redirect: String,
    /// PKCE verifier: 64 hex characters.
    pub verifier: String,
}

impl Login {
    pub fn authorize_url(&self, state: &str) -> anyhow::Result<Url> {
        use base64::Engine as _;
        use sha2::Digest as _;
        let challenge =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(self.verifier.as_bytes()));
        let scope = self.spec.scopes.join(" ");
        let mut url = Url::parse(&self.spec.auth_url)?;
        {
            let mut q = url.query_pairs_mut();
            q.append_pair("response_type", "code")
                .append_pair("client_id", &self.client_id)
                .append_pair("redirect_uri", &self.redirect)
                .append_pair("state", state)
                .append_pair("code_challenge", &challenge)
                .append_pair("code_challenge_method", "S256");
            if !scope.is_empty() {
                q.append_pair("scope", &scope);
            }
            if let Some(r) = &self.spec.resource {
                q.append_pair("resource", r);
            }
            // Google issues a refresh token only for offline access, and again only on consent;
            // without one the sign-in lasts an hour.
            if url_is_google(&self.spec.auth_url) {
                q.append_pair("access_type", "offline").append_pair("prompt", "consent");
            }
        }
        Ok(url)
    }

    /// Trades the code for tokens.
    pub async fn exchange(&self, code: &str) -> anyhow::Result<TokenResponse> {
        let mut form = vec![
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", self.redirect.as_str()),
            ("client_id", self.client_id.as_str()),
            ("code_verifier", self.verifier.as_str()),
        ];
        if !self.client_secret.is_empty() {
            form.push(("client_secret", self.client_secret.as_str()));
        }
        if let Some(r) = &self.spec.resource {
            form.push(("resource", r.as_str()));
        }
        Ok(token_request(&self.spec.token_url, &form).await?)
    }

    /// Trades the code for tokens and saves the refresh token where `spec` says.
    pub async fn finish(self, code: &str) -> anyhow::Result<()> {
        let res = self.exchange(code).await?;
        let refresh_token = res.refresh_token.context("the server returned no refresh token")?;
        let Login { spec, client_id, client_secret, redirect, .. } = self;
        save(&spec, &Stored { client_id, client_secret, refresh_token, redirect })
    }
}

/// Authorization-code flow on a loopback redirect. `client_file` is the provider's client JSON
/// (Google: `{"web": {...}}` or `{"installed": {...}}`).
pub async fn login(spec: &OAuthSpec, client_file: &Path) -> anyhow::Result<PathBuf> {
    let credentials = spec
        .credentials
        .as_deref()
        .context("`composer login` stores to a file; this plugin has no credentials path")?;
    let raw: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(client_file)?)?;
    let client = raw.get("web").or_else(|| raw.get("installed")).unwrap_or(&raw);
    let field = |k: &str| {
        client.get(k).and_then(|v| v.as_str()).map(str::to_string).with_context(|| format!("client file lacks {k}"))
    };
    let (client_id, client_secret) = (field("client_id")?, field("client_secret")?);

    let state = random_hex()?;
    let scope = spec.scopes.join(" ");
    let url = Url::parse_with_params(
        &spec.auth_url,
        &[
            ("response_type", "code"),
            ("client_id", client_id.as_str()),
            ("redirect_uri", REDIRECT),
            ("scope", scope.as_str()),
            ("access_type", "offline"),
            ("prompt", "consent"),
            ("state", state.as_str()),
        ],
    )?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:8788").await.context("port 8788 busy")?;
    eprintln!("Open this URL to grant access:\n\n{url}\n");
    let _ = std::process::Command::new("open").arg(url.as_str()).status();

    let code = loop {
        let (mut sock, _) = listener.accept().await?;
        let mut line = String::new();
        BufReader::new(&mut sock).read_line(&mut line).await?;
        let target = line.split_whitespace().nth(1).unwrap_or("/");
        let query = Url::parse(&format!("http://127.0.0.1{target}"))?;
        let get = |k: &str| query.query_pairs().find(|(n, _)| n == k).map(|(_, v)| v.into_owned());
        if query.path() != "/callback" {
            sock.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n").await?;
            continue;
        }
        let reply = |msg: &str| {
            format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{msg}", msg.len())
        };
        if get("state").as_deref() != Some(state.as_str()) {
            sock.write_all(reply("State mismatch; login aborted.").as_bytes()).await?;
            bail!("state mismatch on OAuth callback");
        }
        if let Some(err) = get("error") {
            sock.write_all(reply("Access was not granted.").as_bytes()).await?;
            bail!("authorization failed: {err}");
        }
        sock.write_all(reply("Composer is connected. You can close this tab.").as_bytes()).await?;
        break get("code").context("callback without code")?;
    };

    let res = token_request(
        &spec.token_url,
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", REDIRECT),
            ("client_id", &client_id),
            ("client_secret", &client_secret),
        ],
    )
    .await?;
    let refresh_token = res.refresh_token.context("provider returned no refresh token")?;

    let path = expand(credentials);
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let body =
        serde_json::to_string_pretty(&Stored { client_id, client_secret, refresh_token, redirect: REDIRECT.into() })?;
    write_private(&path, body.as_bytes())?;
    Ok(path)
}

#[derive(Debug)]
enum TokenError {
    /// 400 or 401: the grant or client was refused (RFC 6749 section 5.2).
    Refused(String),
    Other(anyhow::Error),
}

impl std::fmt::Display for TokenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TokenError::Refused(m) => f.write_str(m),
            TokenError::Other(e) => write!(f, "{e:#}"),
        }
    }
}

impl std::error::Error for TokenError {}

async fn token_request(url: &str, form: &[(&str, &str)]) -> Result<TokenResponse, TokenError> {
    let other = |e: reqwest::Error| TokenError::Other(e.into());
    // GitHub answers in form encoding unless asked for JSON.
    let res = reqwest::Client::new()
        .post(url)
        .header(reqwest::header::ACCEPT, "application/json")
        .form(form)
        .send()
        .await
        .map_err(other)?;
    let status = res.status();
    if !status.is_success() {
        // Provider error bodies carry an error code, never the secret we sent.
        let msg = format!("token endpoint returned {status}: {}", res.text().await.unwrap_or_default());
        return Err(if matches!(status.as_u16(), 400 | 401) {
            TokenError::Refused(msg)
        } else {
            TokenError::Other(anyhow::anyhow!(msg))
        });
    }
    parse_tokens(&res.text().await.map_err(other)?)
}

/// A token response as JSON or, from providers that ignore `Accept`, form encoding. An `error`
/// in a 200 answer (GitHub's way of saying the code is bad) is a refusal.
fn parse_tokens(body: &str) -> Result<TokenResponse, TokenError> {
    let v: Value = serde_json::from_str(body).unwrap_or_else(|_| {
        let pairs = reqwest::Url::parse(&format!("http://x/?{}", body.trim()))
            .map(|u| u.query_pairs().map(|(k, v)| (k.into_owned(), Value::String(v.into_owned()))).collect())
            .unwrap_or_default();
        Value::Object(pairs)
    });
    if let Some(e) = v.get("error").and_then(Value::as_str) {
        let why = v.get("error_description").and_then(Value::as_str).unwrap_or("");
        return Err(TokenError::Refused(format!("token endpoint refused: {e} {why}").trim().to_string()));
    }
    let expires_in = v.get("expires_in").and_then(|e| e.as_u64().or_else(|| e.as_str()?.parse().ok()));
    Ok(TokenResponse {
        access_token: v
            .get("access_token")
            .and_then(Value::as_str)
            .ok_or_else(|| TokenError::Other(anyhow::anyhow!("token endpoint answered without an access_token")))?
            .to_string(),
        expires_in,
        refresh_token: v.get("refresh_token").and_then(Value::as_str).map(str::to_string),
    })
}

fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::{io::Write, os::unix::fs::OpenOptionsExt};
    let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(path)?;
    f.write_all(bytes)
}

pub fn random_hex() -> std::io::Result<String> {
    let mut buf = [0u8; 16];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut buf)?;
    Ok(hex::encode(buf))
}

pub fn expand(path: &str) -> PathBuf {
    match (path.strip_prefix("~/"), std::env::var_os("HOME")) {
        (Some(rest), Some(home)) => PathBuf::from(home).join(rest),
        _ => PathBuf::from(path),
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::HashMap, time::Duration};

    use axum::{Json, Router, extract::Form, routing::post};
    use serde_json::json;

    use super::{OAuthSpec, access_token};

    async fn token(
        Form(f): Form<HashMap<String, String>>,
    ) -> Result<Json<serde_json::Value>, (axum::http::StatusCode, String)> {
        let ok = f.get("grant_type").map(String::as_str) == Some("refresh_token")
            && f.get("refresh_token").map(String::as_str) == Some("r1")
            && f.get("client_secret").map(String::as_str) == Some("s1");
        if ok {
            Ok(Json(json!({"access_token": "a1", "expires_in": 120, "token_type": "Bearer"})))
        } else {
            Err((axum::http::StatusCode::BAD_REQUEST, r#"{"error":"invalid_grant"}"#.into()))
        }
    }

    #[test]
    fn token_answers_are_read_as_json_or_form_and_errors_refuse() {
        let json =
            super::parse_tokens(r#"{"access_token": "a1", "expires_in": 3600, "refresh_token": "r1"}"#).ok().unwrap();
        assert_eq!(
            (json.access_token.as_str(), json.expires_in, json.refresh_token.as_deref()),
            ("a1", Some(3600), Some("r1"))
        );
        // GitHub without Accept: application/json.
        let form = super::parse_tokens("access_token=gho_x&scope=repo&token_type=bearer").ok().unwrap();
        assert_eq!((form.access_token.as_str(), form.refresh_token), ("gho_x", None));
        // GitHub's bad code comes back as 200 with an error.
        match super::parse_tokens(
            r#"{"error": "bad_verification_code", "error_description": "The code passed is incorrect or expired."}"#,
        ) {
            Err(super::TokenError::Refused(m)) => assert!(m.contains("bad_verification_code"), "{m}"),
            _ => panic!("not refused"),
        }
    }

    #[test]
    fn google_sign_ins_ask_for_offline_access() {
        let login = |auth_url: &str| super::Login {
            spec: super::OAuthSpec {
                credentials: None,
                secret: None,
                scopes: vec!["s".into()],
                auth_url: auth_url.into(),
                token_url: "t".into(),
                resource: None,
                issuer: None,
            },
            client_id: "c".into(),
            client_secret: String::new(),
            redirect: "https://composer.test/cb".into(),
            verifier: "v".repeat(43),
        };
        let google = login("https://accounts.google.com/o/oauth2/v2/auth").authorize_url("st").unwrap();
        assert!(google.query().unwrap().contains("access_type=offline&prompt=consent"), "{google}");
        let other = login("https://idp.example.com/authorize").authorize_url("st").unwrap();
        assert!(!other.query().unwrap().contains("access_type"), "{other}");
    }

    #[test]
    fn login_scopes_add_offline_access_only_where_listed() {
        let meta = |listed: &[&str]| super::ServerMeta {
            authorization_endpoint: String::new(),
            token_endpoint: String::new(),
            registration_endpoint: None,
            scopes_supported: listed.iter().map(|s| s.to_string()).collect(),
        };
        let wanted = vec!["mail.read".to_string(), "mail.send".to_string()];
        assert_eq!(
            meta(&["mail.read", "mail.send", "offline_access"]).login_scopes(wanted.clone()),
            ["mail.read", "mail.send", "offline_access"]
        );
        // Unlisted: left out, so a provider that refuses unknown scopes still signs in.
        assert_eq!(meta(&["mail.read", "mail.send"]).login_scopes(wanted.clone()), ["mail.read", "mail.send"]);
        // Already asked for: not doubled.
        let with = vec!["offline_access".to_string()];
        assert_eq!(meta(&["offline_access"]).login_scopes(with), ["offline_access"]);
        // Metadata without scopes_supported still parses.
        let parsed: super::ServerMeta =
            serde_json::from_str(r#"{"authorization_endpoint":"a","token_endpoint":"t"}"#).unwrap();
        assert!(parsed.scopes_supported.is_empty());
    }

    #[tokio::test]
    async fn refresh_grant_returns_access_token_and_errors_surface() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, Router::new().route("/token", post(token))).await.unwrap() });

        let dir = std::env::temp_dir().join(format!("composer-oauth-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let spec = |file: &str| OAuthSpec {
            credentials: Some(dir.join(file).display().to_string()),
            secret: None,
            auth_url: String::new(),
            token_url: format!("http://{addr}/token"),
            scopes: vec![],
            resource: None,
            issuer: None,
        };
        std::fs::write(dir.join("good.json"), r#"{"client_id":"c1","client_secret":"s1","refresh_token":"r1"}"#)
            .unwrap();
        std::fs::write(dir.join("bad.json"), r#"{"client_id":"c1","client_secret":"s1","refresh_token":"revoked"}"#)
            .unwrap();

        assert_eq!(access_token(&spec("good.json")).await.unwrap(), ("a1".to_string(), Duration::from_secs(120)));
        let err = access_token(&spec("bad.json")).await.unwrap_err();
        assert!(err.downcast_ref::<super::SignInRequired>().is_some(), "a refused grant needs a person: {err}");
        let err = err.to_string();
        assert!(err.contains("400") && err.contains("invalid_grant"), "{err}");
        let err = access_token(&spec("missing.json")).await.unwrap_err().to_string();
        assert!(err.contains("composer login"), "{err}");
        std::fs::remove_dir_all(dir).unwrap();
    }
}
