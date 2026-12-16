//! composer-browser: a Composer sign-in adapter. Each sign-in gets a headless Chromium with an
//! empty profile at the site's login page. The human sees it through `/view/<id>/`, which the
//! Composer serves behind its admin sign-in, and logs in there. The adapter captures the session
//! by the rules in the manifest's `signin:` (a request header, cookies, or a page expression)
//! and hands it back when the session is complete.
//!
//! Listens on `COMPOSER_BROWSER_ADDR` (default 127.0.0.1:8790), localhost only; the browser is
//! `COMPOSER_CHROME` (default `chromium`). Protocol: see Composer's `src/signin.rs`.

mod cdp;
mod session;

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    Json, Router,
    extract::{Path, State},
    http::{StatusCode, header},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::{Value, json};

use session::{Input, Session, Settings, State as SessionState};

/// How long a human has to sign in.
const SESSION_TTL: Duration = Duration::from_secs(15 * 60);
/// Browsers at once: each is a few hundred MB.
const MAX_SESSIONS: usize = 3;
const CHECK_EVERY: Duration = Duration::from_secs(1);

#[derive(Clone)]
struct App {
    chrome: String,
    sessions: Arc<Mutex<HashMap<String, Arc<Session>>>>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt().with_writer(std::io::stderr).init();
    let addr = std::env::var("COMPOSER_BROWSER_ADDR").unwrap_or_else(|_| "127.0.0.1:8790".into());
    let chrome = std::env::var("COMPOSER_CHROME").unwrap_or_else(|_| "chromium".into());
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    tracing::info!("composer-browser listening on http://{addr}");
    axum::serve(listener, router(App { chrome, sessions: Arc::default() })).await?;
    Ok(())
}

fn router(app: App) -> Router {
    Router::new()
        .route("/sessions", post(start))
        .route("/sessions/{id}", get(status).delete(end))
        .route("/view/{id}/", get(view))
        .route("/view/{id}/frame.jpg", get(frame))
        .route("/view/{id}/input", post(input))
        .with_state(app)
}

fn fail(status: StatusCode, msg: impl std::fmt::Display) -> Response {
    (status, Json(json!({"error": msg.to_string()}))).into_response()
}

#[derive(Deserialize)]
struct Start {
    plugin: String,
    settings: Value,
}

async fn start(State(app): State<App>, Json(req): Json<Start>) -> Response {
    let settings: Settings = match serde_json::from_value(req.settings) {
        Ok(s) => s,
        Err(e) => return fail(StatusCode::BAD_REQUEST, format!("{}: signin settings: {e}", req.plugin)),
    };
    if app.sessions.lock().expect("sessions lock").len() >= MAX_SESSIONS {
        return fail(StatusCode::TOO_MANY_REQUESTS, "too many sign-ins at once; finish one first");
    }
    let session = match Session::open(&app.chrome, settings).await {
        Ok(s) => s,
        Err(e) => return fail(StatusCode::BAD_GATEWAY, format!("{e:#}")),
    };
    let id = cdp::random_id();
    app.sessions.lock().expect("sessions lock").insert(id.clone(), session.clone());
    tracing::info!("sign-in {id} for {} started", req.plugin);
    // Watches until the session is complete, then closes the browser.
    let (sessions, sid) = (app.sessions.clone(), id.clone());
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(CHECK_EVERY).await;
            if session.expired(SESSION_TTL) {
                session.finish(SessionState::Failed, Default::default(), Some("the sign-in timed out".into()));
                break;
            }
            if !sessions.lock().expect("sessions lock").contains_key(&sid) {
                return;
            }
            match session.check().await {
                Ok(Some(secrets)) => {
                    tracing::info!("sign-in {sid} captured {}", secrets.keys().cloned().collect::<Vec<_>>().join(", "));
                    session.finish(SessionState::Done, secrets, None);
                    break;
                }
                Ok(None) => {}
                Err(e) => {
                    session.finish(SessionState::Failed, Default::default(), Some(format!("{e:#}")));
                    break;
                }
            }
        }
        // The browser goes once its result is read (`end`) or after a grace period.
        tokio::time::sleep(Duration::from_secs(300)).await;
        sessions.lock().expect("sessions lock").remove(&sid);
    });
    Json(json!({"id": id})).into_response()
}

fn session(app: &App, id: &str) -> Option<Arc<Session>> {
    app.sessions.lock().expect("sessions lock").get(id).cloned()
}

async fn status(State(app): State<App>, Path(id): Path<String>) -> Response {
    let Some(s) = session(&app, &id) else { return fail(StatusCode::NOT_FOUND, "no such sign-in") };
    let (state, secrets, error) = s.state.lock().expect("state lock").clone();
    Json(json!({"state": state, "secrets": secrets, "error": error})).into_response()
}

async fn end(State(app): State<App>, Path(id): Path<String>) -> StatusCode {
    app.sessions.lock().expect("sessions lock").remove(&id);
    StatusCode::NO_CONTENT
}

async fn view(State(app): State<App>, Path(id): Path<String>) -> Response {
    let Some(s) = session(&app, &id) else { return fail(StatusCode::NOT_FOUND, "no such sign-in") };
    let host = s.settings.start.split('/').nth(2).unwrap_or("the site").to_string();
    Html(
        VIEW.replace("{W}", &s.viewport.width.to_string())
            .replace("{H}", &s.viewport.height.to_string())
            .replace("{HOST}", &escape(&host)),
    )
    .into_response()
}

async fn frame(State(app): State<App>, Path(id): Path<String>) -> Response {
    let Some(s) = session(&app, &id) else { return fail(StatusCode::NOT_FOUND, "no such sign-in") };
    if s.state.lock().expect("state lock").0 != SessionState::Waiting {
        return fail(StatusCode::GONE, "signed in");
    }
    match s.frame().await {
        Ok(jpeg) => ([(header::CONTENT_TYPE, "image/jpeg"), (header::CACHE_CONTROL, "no-store")], jpeg).into_response(),
        Err(e) => fail(StatusCode::BAD_GATEWAY, format!("{e:#}")),
    }
}

async fn input(State(app): State<App>, Path(id): Path<String>, Json(event): Json<Input>) -> Response {
    let Some(s) = session(&app, &id) else { return fail(StatusCode::NOT_FOUND, "no such sign-in") };
    match s.input(&event).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => fail(StatusCode::BAD_REQUEST, format!("{e:#}")),
    }
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// The page the human signs in through. Relative URLs only: it is served under the
/// Composer's `/admin/signin/<id>/`.
const VIEW: &str = r#"<!doctype html>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sign in to {HOST}</title>
<style>
  body { font: 15px system-ui, sans-serif; margin: 0; padding: 12px; background: #111; color: #eee; }
  #screen { width: 100%; max-width: {W}px; aspect-ratio: {W} / {H}; display: block; cursor: pointer; border-radius: 6px; background: #222; }
  .bar { display: flex; gap: 6px; flex-wrap: wrap; margin: 10px 0; max-width: {W}px; }
  input { flex: 1; min-width: 12rem; font: inherit; padding: 8px; border-radius: 6px; border: 1px solid #444; background: #1b1b1b; color: inherit; }
  button { font: inherit; padding: 8px 12px; border-radius: 6px; border: 1px solid #555; background: #222; color: inherit; }
  p { color: #aaa; max-width: {W}px; }
</style>
<p>Sign in to <b>{HOST}</b> below. Tap a field, type in the box under the picture, and send. This tab closes itself once you are signed in.</p>
<img id="screen" alt="The site">
<div class="bar">
  <input id="text" type="password" placeholder="Type here, then Send" autocomplete="off">
  <button id="show">Show</button><button id="send">Send</button><button data-key="Enter">Enter</button><button data-key="Tab">Tab</button>
  <button data-key="Backspace">⌫</button><button id="up">↑</button><button id="down">↓</button><button id="back">Back</button>
</div>
<script>
const W = {W}, H = {H}, img = document.getElementById("screen");
const send = (event) => fetch("input", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(event) }).then(refresh);
let stopped = false;
function refresh() {
  if (stopped) return;
  const next = new Image();
  next.onload = () => { img.src = next.src; };
  next.onerror = () => { stopped = true; document.querySelector("p").textContent = "Signed in. You can close this tab."; setTimeout(() => window.close(), 1500); };
  next.src = "frame.jpg?" + Date.now();
}
img.onclick = (e) => {
  const r = img.getBoundingClientRect();
  send({ kind: "click", x: (e.clientX - r.left) * W / r.width, y: (e.clientY - r.top) * H / r.height });
};
const text = document.getElementById("text");
// Hidden by default: passwords go through this box.
document.getElementById("show").onclick = (e) => { const hidden = text.type === "password"; text.type = hidden ? "text" : "password"; e.target.textContent = hidden ? "Hide" : "Show"; };
document.getElementById("send").onclick = () => { if (text.value) { send({ kind: "text", text: text.value }); text.value = ""; } };
text.onkeydown = (e) => { if (e.key === "Enter") { document.getElementById("send").click(); } };
document.querySelectorAll("[data-key]").forEach((b) => b.onclick = () => send({ kind: "key", key: b.dataset.key }));
document.getElementById("up").onclick = () => send({ kind: "scroll", dy: -400 });
document.getElementById("down").onclick = () => send({ kind: "scroll", dy: 400 });
document.getElementById("back").onclick = () => send({ kind: "back" });
refresh();
setInterval(refresh, 800);
</script>
"#;

#[cfg(test)]
mod tests;
