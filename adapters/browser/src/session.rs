//! One sign-in: a browser at the site's login page, the rules that say what to capture, and
//! whether the capture is complete.

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::{Context as _, bail};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::cdp::Browser;

/// The settings a manifest's `signin:` gives this adapter.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// Where the browser opens: the site's login page.
    pub start: String,
    #[serde(default)]
    pub viewport: Option<Viewport>,
    /// Secret name → how to get its value once the human has signed in.
    pub capture: BTreeMap<String, Rule>,
    /// Signed in when this URL, fetched from the page with its cookies, answers `status`.
    /// Without it, signed in as soon as every rule has a value.
    pub done: Option<Done>,
}

#[derive(Debug, Clone, Copy, Deserialize)]
pub struct Viewport {
    pub width: u32,
    pub height: u32,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum Rule {
    /// A header the site's own requests to `host` (or a subdomain) carry, e.g. `authorization`;
    /// `strip` removes a prefix such as `Bearer `.
    Header { header: String, host: String, strip: Option<String> },
    /// Every cookie the browser would send to this URL, httpOnly ones included, as a Cookie header.
    Cookies { cookies: String },
    /// A JavaScript expression evaluated in the page, e.g. a CSRF token in a meta tag.
    Script { script: String },
}

#[derive(Debug, Clone, Deserialize)]
pub struct Done {
    pub fetch: String,
    #[serde(default = "ok_status")]
    pub status: u16,
}

fn ok_status() -> u16 {
    200
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum State {
    Waiting,
    Done,
    Failed,
}

pub struct Session {
    pub browser: Browser,
    pub settings: Settings,
    pub viewport: Viewport,
    pub started: Instant,
    /// Header values seen so far, by secret name.
    headers: Arc<Mutex<BTreeMap<String, String>>>,
    pub state: Mutex<(State, BTreeMap<String, String>, Option<String>)>,
}

impl Session {
    pub async fn open(chrome: &str, settings: Settings) -> anyhow::Result<Arc<Self>> {
        let viewport = settings.viewport.unwrap_or(Viewport { width: 1280, height: 800 });
        if settings.capture.is_empty() {
            bail!("`capture` names nothing to capture");
        }
        let browser = Browser::launch(chrome, viewport.width, viewport.height).await?;
        let headers: Arc<Mutex<BTreeMap<String, String>>> = Arc::default();
        let rules: Vec<(String, String, String, Option<String>)> = settings
            .capture
            .iter()
            .filter_map(|(name, r)| match r {
                Rule::Header { header, host, strip } => {
                    Some((name.clone(), header.to_ascii_lowercase(), host.to_ascii_lowercase(), strip.clone()))
                }
                _ => None,
            })
            .collect();
        // Header rules read the page's own requests as they leave.
        let mut events = browser.events.subscribe();
        let seen = headers.clone();
        tokio::spawn(async move {
            // Extra-info events (the headers actually sent, cookies and auth included) carry no
            // URL; the request id links them to the request that does.
            let mut hosts: std::collections::HashMap<String, String> = Default::default();
            while let Ok((method, params)) = events.recv().await {
                let id = params["requestId"].as_str().unwrap_or_default().to_string();
                let (request_host, hdrs) = match method.as_str() {
                    "Network.requestWillBeSent" => {
                        let host = host_of(params["request"]["url"].as_str().unwrap_or_default());
                        if let Some(h) = &host {
                            if hosts.len() > 2000 {
                                hosts.clear();
                            }
                            hosts.insert(id, h.clone());
                        }
                        (host, &params["request"]["headers"])
                    }
                    "Network.requestWillBeSentExtraInfo" => (hosts.get(&id).cloned(), &params["headers"]),
                    _ => continue,
                };
                let (Some(request_host), Some(hdrs)) = (request_host, hdrs.as_object()) else { continue };
                for (name, header, host, strip) in &rules {
                    if request_host != *host && !request_host.ends_with(&format!(".{host}")) {
                        continue;
                    }
                    if let Some(v) =
                        hdrs.iter().find(|(k, _)| k.to_ascii_lowercase() == *header).and_then(|(_, v)| v.as_str())
                    {
                        let v = strip.as_deref().and_then(|p| v.strip_prefix(p)).unwrap_or(v);
                        if !v.is_empty() {
                            seen.lock().expect("headers lock").insert(name.clone(), v.to_string());
                        }
                    }
                }
            }
        });
        // Ready once the login page has loaded: before that there is nothing to show.
        let mut loaded = browser.events.subscribe();
        browser.send("Page.navigate", json!({"url": settings.start})).await?;
        let _ = tokio::time::timeout(Duration::from_secs(15), async {
            while let Ok((method, _)) = loaded.recv().await {
                if method == "Page.loadEventFired" {
                    break;
                }
            }
        })
        .await;
        Ok(Arc::new(Session {
            browser,
            settings,
            viewport,
            started: Instant::now(),
            headers,
            state: Mutex::new((State::Waiting, BTreeMap::new(), None)),
        }))
    }

    /// Every captured value, if the human has signed in; None while they have not.
    pub async fn check(&self) -> anyhow::Result<Option<BTreeMap<String, String>>> {
        let mut out = BTreeMap::new();
        for (name, rule) in &self.settings.capture {
            let value = match rule {
                Rule::Header { .. } => self.headers.lock().expect("headers lock").get(name).cloned(),
                Rule::Cookies { cookies } => {
                    let r = self.browser.send("Network.getCookies", json!({"urls": [cookies]})).await?;
                    let pairs: Vec<String> = r["cookies"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .map(|c| format!("{}={}", c["name"].as_str().unwrap_or(""), c["value"].as_str().unwrap_or("")))
                        .collect();
                    (!pairs.is_empty()).then(|| pairs.join("; "))
                }
                Rule::Script { script } => match self.browser.eval(script).await {
                    Ok(Value::String(s)) if !s.is_empty() => Some(s),
                    Ok(Value::Null) | Ok(Value::String(_)) | Err(_) => None,
                    Ok(other) => Some(other.to_string()),
                },
            };
            match value {
                Some(v) => out.insert(name.clone(), v),
                None => return Ok(None),
            };
        }
        if let Some(done) = &self.settings.done {
            let expr = format!(
                "fetch({}, {{credentials: 'include', redirect: 'manual'}}).then(r => r.status).catch(() => 0)",
                serde_json::to_string(&done.fetch)?
            );
            if self.browser.eval(&expr).await?.as_u64() != Some(u64::from(done.status)) {
                return Ok(None);
            }
        }
        Ok(Some(out))
    }

    /// What the human sees: the page as a JPEG.
    pub async fn frame(&self) -> anyhow::Result<Vec<u8>> {
        let r = self.browser.send("Page.captureScreenshot", json!({"format": "jpeg", "quality": 70})).await?;
        let data = r["data"].as_str().context("no screenshot")?;
        Ok(base64::engine::general_purpose::STANDARD.decode(data)?)
    }

    /// What the human does: a click at page coordinates, text, a key, a scroll, or back.
    pub async fn input(&self, event: &Input) -> anyhow::Result<()> {
        let b = &self.browser;
        match event {
            Input::Click { x, y } => {
                for kind in ["mousePressed", "mouseReleased"] {
                    b.send(
                        "Input.dispatchMouseEvent",
                        json!({"type": kind, "x": x, "y": y, "button": "left", "clickCount": 1}),
                    )
                    .await?;
                }
            }
            Input::Text { text } => {
                b.send("Input.insertText", json!({"text": text})).await?;
            }
            Input::Key { key } => {
                let (code, vk) = match key.as_str() {
                    "Enter" => ("Enter", 13),
                    "Tab" => ("Tab", 9),
                    "Backspace" => ("Backspace", 8),
                    "Escape" => ("Escape", 27),
                    other => bail!("key {other:?} is not one of Enter, Tab, Backspace, Escape"),
                };
                let text = if key == "Enter" { "\r" } else { "" };
                b.send(
                    "Input.dispatchKeyEvent",
                    json!({"type": "keyDown", "key": key, "code": code, "windowsVirtualKeyCode": vk, "text": text}),
                )
                .await?;
                b.send(
                    "Input.dispatchKeyEvent",
                    json!({"type": "keyUp", "key": key, "code": code, "windowsVirtualKeyCode": vk}),
                )
                .await?;
            }
            Input::Scroll { dy } => {
                let (x, y) = (self.viewport.width / 2, self.viewport.height / 2);
                b.send(
                    "Input.dispatchMouseEvent",
                    json!({"type": "mouseWheel", "x": x, "y": y, "deltaX": 0, "deltaY": dy}),
                )
                .await?;
            }
            Input::Back => {
                b.eval("history.back()").await?;
            }
        }
        Ok(())
    }

    pub fn finish(&self, state: State, secrets: BTreeMap<String, String>, error: Option<String>) {
        *self.state.lock().expect("state lock") = (state, secrets, error);
    }

    pub fn expired(&self, ttl: Duration) -> bool {
        self.started.elapsed() > ttl
    }
}

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Input {
    Click { x: f64, y: f64 },
    Text { text: String },
    Key { key: String },
    Scroll { dy: f64 },
    Back,
}

fn host_of(url: &str) -> Option<String> {
    let rest = url.split_once("://")?.1;
    let host = rest.split(['/', '?', '#']).next()?;
    let host = host.rsplit_once('@').map_or(host, |(_, h)| h);
    Some(host.split(':').next()?.to_ascii_lowercase())
}
