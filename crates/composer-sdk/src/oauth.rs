//! OAuth authorization server metadata (RFC 8414, OpenID discovery), for detection and logins.

use std::time::Duration;

use anyhow::{Context as _, bail};
use reqwest::Url;
use serde::Deserialize;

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

#[cfg(test)]
mod tests {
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
}
