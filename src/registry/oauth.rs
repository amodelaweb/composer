//! Outbound OAuth: a one-time loopback login stores a refresh token; the registry trades it for access tokens.

use std::{
    io::Read,
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context as _, bail};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

/// Fixed so it can be registered as a redirect URI on a Web application client.
const REDIRECT: &str = "http://127.0.0.1:8788/callback";

#[derive(Debug, Clone, Deserialize)]
pub struct OAuthSpec {
    /// Where the refresh token is stored, outside the repo, e.g. `~/.config/composer/gmail.json`.
    pub credentials: String,
    pub auth_url: String,
    pub token_url: String,
    pub scopes: Vec<String>,
}

#[derive(Serialize, Deserialize)]
struct Stored {
    client_id: String,
    client_secret: String,
    refresh_token: String,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    expires_in: Option<u64>,
    refresh_token: Option<String>,
}

/// Fresh access token and its lifetime.
pub async fn access_token(spec: &OAuthSpec) -> anyhow::Result<(String, Duration)> {
    let path = expand(&spec.credentials);
    let stored: Stored = serde_json::from_str(
        &std::fs::read_to_string(&path)
            .with_context(|| format!("no credentials at {}; run `composer login`", path.display()))?,
    )?;
    let res = token_request(
        &spec.token_url,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", &stored.refresh_token),
            ("client_id", &stored.client_id),
            ("client_secret", &stored.client_secret),
        ],
    )
    .await?;
    Ok((res.access_token, Duration::from_secs(res.expires_in.unwrap_or(3600))))
}

/// Authorization-code flow on a loopback redirect. `client_file` is the provider's client JSON
/// (Google: `{"web": {...}}` or `{"installed": {...}}`).
pub async fn login(spec: &OAuthSpec, client_file: &Path) -> anyhow::Result<PathBuf> {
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

    let path = expand(&spec.credentials);
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let body = serde_json::to_string_pretty(&Stored { client_id, client_secret, refresh_token })?;
    write_private(&path, body.as_bytes())?;
    Ok(path)
}

async fn token_request(url: &str, form: &[(&str, &str)]) -> anyhow::Result<TokenResponse> {
    let res = reqwest::Client::new().post(url).form(form).send().await?;
    let status = res.status();
    if !status.is_success() {
        // Provider error bodies carry an error code, never the secret we sent.
        bail!("token endpoint returned {status}: {}", res.text().await.unwrap_or_default());
    }
    Ok(res.json().await?)
}

fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::{io::Write, os::unix::fs::OpenOptionsExt};
    let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(path)?;
    f.write_all(bytes)
}

fn random_hex() -> std::io::Result<String> {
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

    #[tokio::test]
    async fn refresh_grant_returns_access_token_and_errors_surface() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, Router::new().route("/token", post(token))).await.unwrap() });

        let dir = std::env::temp_dir().join(format!("composer-oauth-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let spec = |file: &str| OAuthSpec {
            credentials: dir.join(file).display().to_string(),
            auth_url: String::new(),
            token_url: format!("http://{addr}/token"),
            scopes: vec![],
        };
        std::fs::write(dir.join("good.json"), r#"{"client_id":"c1","client_secret":"s1","refresh_token":"r1"}"#)
            .unwrap();
        std::fs::write(dir.join("bad.json"), r#"{"client_id":"c1","client_secret":"s1","refresh_token":"revoked"}"#)
            .unwrap();

        assert_eq!(access_token(&spec("good.json")).await.unwrap(), ("a1".to_string(), Duration::from_secs(120)));
        let err = access_token(&spec("bad.json")).await.unwrap_err().to_string();
        assert!(err.contains("400") && err.contains("invalid_grant"), "{err}");
        let err = access_token(&spec("missing.json")).await.unwrap_err().to_string();
        assert!(err.contains("composer login"), "{err}");
        std::fs::remove_dir_all(dir).unwrap();
    }
}
