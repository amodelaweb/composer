//! Sign-in adapters: for services with no API login (Rappi, Splitwise), a human signs in on the
//! real site and an adapter captures the session. Composer knows no site: a manifest's
//! `signin:` names an adapter and passes it settings only the adapter reads; the adapter hands
//! back secrets, which Composer stores encrypted, keeping only the names the manifest's `env`
//! lists.
//!
//! An adapter is a separate program reachable over HTTP at `COMPOSER_ADAPTER_<NAME>` (e.g.
//! `COMPOSER_ADAPTER_RELAY=http://127.0.0.1:8791`), localhost only; see `docs/adapters.md`.
//! Its protocol:
//!
//! - `POST /sessions` `{plugin, settings}` → `{id}`: starts a sign-in.
//! - `GET /sessions/{id}` → `{state: "waiting" | "done" | "failed", secrets?, error?}`.
//! - `DELETE /sessions/{id}`: ends it.
//! - `/view/{id}/…`: what the human sees and uses (plain HTTP). Composer serves it at
//!   `/admin/signin/{id}/…`, behind the admin sign-in, so the adapter never faces the network.

use std::{
    collections::{BTreeMap, HashMap},
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, Instant},
};

use anyhow::{Context as _, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

/// How long a sign-in may wait for the human.
const SESSION_TTL: Duration = Duration::from_secs(15 * 60);
const POLL_EVERY: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Deserialize)]
pub struct SigninSpec {
    /// The adapter's name, e.g. `browser`.
    pub adapter: String,
    /// Everything else: the adapter's settings (start URL, what to capture, when it is done).
    #[serde(flatten)]
    pub settings: Map<String, Value>,
}

/// The `COMPOSER_ADAPTER_<NAME>` variables of the environment, read once at start.
pub fn adapters_from_env() -> BTreeMap<String, String> {
    std::env::vars().filter(|(k, _)| k.starts_with("COMPOSER_ADAPTER_")).collect()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum State {
    Waiting,
    Done,
    Failed,
}

#[derive(Debug, Deserialize)]
struct Status {
    state: State,
    #[serde(default)]
    secrets: BTreeMap<String, String>,
    error: Option<String>,
}

/// One sign-in in progress, as the admin page sees it.
#[derive(Debug, Clone, Serialize)]
pub struct Session {
    pub id: String,
    pub plugin: String,
    pub state: State,
    /// Secret names stored when it finished.
    pub stored: Vec<String>,
    pub error: Option<String>,
    #[serde(skip)]
    base: String,
    #[serde(skip)]
    started: Instant,
}

#[derive(Default)]
pub struct Sessions {
    /// Adapter URLs by variable, `COMPOSER_ADAPTER_<NAME>`.
    adapters: BTreeMap<String, String>,
    live: Mutex<HashMap<String, Session>>,
}

impl Sessions {
    pub fn new(adapters: BTreeMap<String, String>) -> Self {
        Self { adapters, live: Mutex::default() }
    }

    /// The adapter's base URL, from `COMPOSER_ADAPTER_<NAME>`.
    fn adapter_url(&self, name: &str) -> anyhow::Result<String> {
        let var = format!("COMPOSER_ADAPTER_{}", name.to_ascii_uppercase().replace('-', "_"));
        self.adapters
            .get(&var)
            .map(|u| u.trim_end_matches('/').to_string())
            .with_context(|| format!("sign-in adapter {name:?} is not configured: set {var} to its URL"))
    }

    /// Starts a sign-in for `plugin` at its adapter; returns the session id.
    pub async fn start(&self, plugin: &str, spec: &SigninSpec) -> anyhow::Result<String> {
        let base = self.adapter_url(&spec.adapter)?;
        let res: Value = reqwest::Client::new()
            .post(format!("{base}/sessions"))
            .json(&json!({"plugin": plugin, "settings": spec.settings}))
            .send()
            .await
            .with_context(|| format!("reaching sign-in adapter {}", spec.adapter))?
            .error_for_status()?
            .json()
            .await?;
        let id = res["id"].as_str().context("adapter returned no session id")?.to_string();
        if !valid_id(&id) {
            bail!("adapter returned an unusable session id");
        }
        let session = Session {
            id: id.clone(),
            plugin: plugin.into(),
            state: State::Waiting,
            stored: vec![],
            error: None,
            base,
            started: Instant::now(),
        };
        self.live.lock().expect("sessions lock").insert(id.clone(), session);
        Ok(id)
    }

    pub fn get(&self, id: &str) -> Option<Session> {
        self.live.lock().expect("sessions lock").get(id).cloned()
    }

    /// The adapter URL behind `/admin/signin/{id}/{rest}`, for a session still waiting.
    pub fn view_url(&self, id: &str, rest: &str) -> Option<String> {
        let all = self.live.lock().expect("sessions lock");
        let s = all.get(id).filter(|s| s.state == State::Waiting)?;
        Some(format!("{}/view/{id}/{}", s.base, rest.trim_start_matches('/')))
    }

    /// Asks the adapter until the sign-in finishes, fails or times out. On success keeps the
    /// secrets whose names `allowed` lists (encrypted, through `store`) and returns their names.
    pub async fn follow(
        &self,
        id: &str,
        allowed: &[String],
        store: impl Fn(&str, &str) -> Result<(), String>,
    ) -> Result<Vec<String>, String> {
        let base = self.get(id).ok_or("no such sign-in")?.base;
        let http = reqwest::Client::new();
        let outcome = loop {
            if self.get(id).is_some_and(|s| s.started.elapsed() > SESSION_TTL) {
                break Err("the sign-in timed out".to_string());
            }
            tokio::time::sleep(POLL_EVERY).await;
            let status = match http.get(format!("{base}/sessions/{id}")).send().await {
                Ok(r) => match r.json::<Status>().await {
                    Ok(s) => s,
                    Err(e) => break Err(format!("adapter answered oddly: {e}")),
                },
                Err(_) => continue,
            };
            match status.state {
                State::Waiting => continue,
                State::Failed => break Err(status.error.unwrap_or_else(|| "the adapter gave up".into())),
                State::Done => {
                    let mut stored = Vec::new();
                    for (name, value) in &status.secrets {
                        // Only what the manifest asked for: an adapter cannot set other secrets.
                        if allowed.contains(name) {
                            store(name, value)?;
                            stored.push(name.clone());
                        }
                    }
                    break if stored.is_empty() { Err("the adapter captured nothing".into()) } else { Ok(stored) };
                }
            }
        };
        let _ = http.delete(format!("{base}/sessions/{id}")).send().await;
        if let Some(s) = self.live.lock().expect("sessions lock").get_mut(id) {
            match &outcome {
                Ok(names) => (s.state, s.stored) = (State::Done, names.clone()),
                Err(e) => (s.state, s.error) = (State::Failed, Some(e.clone())),
            }
        }
        outcome
    }
}

fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// Writes an upstream's `files` into `home`, with `{{NAME}}` replaced by `lookup(NAME)`.
/// Paths stay inside `home`; files are readable by their owner only.
pub fn write_files(
    home: &Path,
    files: &BTreeMap<String, String>,
    lookup: impl Fn(&str) -> Option<String>,
) -> anyhow::Result<()> {
    for (rel, template) in files {
        let path = Path::new(rel);
        if path.is_absolute() || path.components().any(|c| !matches!(c, std::path::Component::Normal(_))) {
            bail!("file {rel:?} must be a plain path inside the upstream's home");
        }
        let text = render(template, &lookup).map_err(|e| anyhow::anyhow!("file {rel}: {e}"))?;
        let target: PathBuf = home.join(path);
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
        }
        write_private(&target, &text).with_context(|| format!("writing {}", target.display()))?;
    }
    Ok(())
}

/// `template` with each `{{NAME}}` replaced by `lookup(NAME)`.
pub fn render(template: &str, lookup: impl Fn(&str) -> Option<String>) -> anyhow::Result<String> {
    let mut text = template.to_string();
    while let Some(start) = text.find("{{") {
        let end = text[start..].find("}}").map(|e| start + e).context("unclosed {{ in a template")?;
        let name = text[start + 2..end].trim().to_string();
        let value = lookup(&name).with_context(|| format!("secret {name} is not set; sign in first"))?;
        text.replace_range(start..end + 2, &value);
    }
    Ok(text)
}

/// The secret names `template` reads.
pub fn template_names(template: &str) -> Vec<String> {
    let names = std::cell::RefCell::new(vec![]);
    let _ = render(template, |k| {
        names.borrow_mut().push(k.to_string());
        Some(String::new())
    });
    names.into_inner()
}

pub(crate) fn write_private(path: &Path, text: &str) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)?.write_all(text.as_bytes())
}

#[cfg(test)]
mod tests {
    use std::{
        collections::BTreeMap,
        sync::{Arc, Mutex},
    };

    use axum::{
        Json, Router,
        extract::{Path, State},
        routing::{get, post},
    };
    use serde_json::{Value, json};

    use super::{Sessions, SigninSpec, write_files};

    /// A stand-in adapter: the second status poll reports the sign-in done.
    async fn adapter() -> String {
        let polls = Arc::new(Mutex::new(0));
        let app = Router::new()
            .route(
                "/sessions",
                post(|Json(b): Json<Value>| async move {
                    assert_eq!(b["settings"]["start"], "https://site.test/login");
                    Json(json!({"id": "s1"}))
                }),
            )
            .route(
                "/sessions/{id}",
                get(|State(p): State<Arc<Mutex<u32>>>, Path(id): Path<String>| async move {
                    assert_eq!(id, "s1");
                    let mut n = p.lock().unwrap();
                    *n += 1;
                    if *n < 2 {
                        Json(json!({"state": "waiting"}))
                    } else {
                        Json(json!({"state": "done", "secrets": {"SITE_COOKIE": "c=1", "PATH": "/evil"}}))
                    }
                })
                .delete(|| async { "" }),
            )
            .with_state(polls);
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        format!("http://{a}")
    }

    #[tokio::test]
    async fn a_finished_sign_in_stores_only_the_secrets_the_manifest_names() {
        let base = adapter().await;
        let spec: SigninSpec = serde_norway::from_str(
            "adapter: fakebrowser\nstart: https://site.test/login\ncapture: { SITE_COOKIE: { cookies: x } }\n",
        )
        .unwrap();
        let sessions = Sessions::new(BTreeMap::from([("COMPOSER_ADAPTER_FAKEBROWSER".to_string(), base.clone())]));
        let id = sessions.start("site", &spec).await.unwrap();
        assert_eq!(sessions.view_url(&id, "frame.jpg").unwrap(), format!("{base}/view/s1/frame.jpg"));

        let stored = Arc::new(Mutex::new(BTreeMap::new()));
        let keep = stored.clone();
        let names = sessions
            .follow(&id, &["SITE_COOKIE".to_string()], move |k, v| {
                keep.lock().unwrap().insert(k.to_string(), v.to_string());
                Ok(())
            })
            .await
            .unwrap();
        assert_eq!(names, ["SITE_COOKIE"]);
        assert_eq!(*stored.lock().unwrap(), BTreeMap::from([("SITE_COOKIE".to_string(), "c=1".to_string())]));
        assert!(sessions.view_url(&id, "").is_none(), "a finished sign-in has no view");
    }

    #[test]
    fn files_are_filled_from_secrets_and_stay_inside_the_home() {
        let home = std::env::temp_dir().join(format!("composer-files-{}", std::process::id()));
        let files = BTreeMap::from([(".app/config.json".to_string(), r#"{"token": "{{ APP_TOKEN }}"}"#.to_string())]);
        write_files(&home, &files, |k| (k == "APP_TOKEN").then(|| "t1".to_string())).unwrap();
        assert_eq!(std::fs::read_to_string(home.join(".app/config.json")).unwrap(), r#"{"token": "t1"}"#);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(home.join(".app/config.json")).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let escape = BTreeMap::from([("../x".to_string(), "y".to_string())]);
        assert!(write_files(&home, &escape, |_| None).is_err());
        let missing = BTreeMap::from([("a".to_string(), "{{ NOPE }}".to_string())]);
        assert!(write_files(&home, &missing, |_| None).unwrap_err().to_string().contains("sign in first"));
        std::fs::remove_dir_all(home).unwrap();
    }
}
