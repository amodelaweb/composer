//! Drives a real headless Chromium (`COMPOSER_CHROME`, or the usual places) against a fake site.

use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use axum::{
    Router,
    extract::State,
    http::{HeaderMap, StatusCode, header},
    response::{Html, IntoResponse},
    routing::get,
};
use serde_json::{Value, json};

use super::{App, router};

fn chrome() -> String {
    if let Ok(c) = std::env::var("COMPOSER_CHROME") {
        return c;
    }
    let home = std::env::var("HOME").unwrap_or_default();
    let candidates = [
        "/usr/bin/chromium".to_string(),
        "/usr/bin/chromium-browser".to_string(),
        "/usr/bin/google-chrome".to_string(),
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome".to_string(),
        format!(
            "{home}/Library/Caches/ms-playwright/chromium_headless_shell-1255/chrome-headless-shell-mac-arm64/chrome-headless-shell"
        ),
    ];
    candidates
        .into_iter()
        .find(|c| std::path::Path::new(c).exists())
        .expect("no Chromium found: set COMPOSER_CHROME to a Chrome or Chromium binary")
}

async fn serve(app: Router) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    format!("http://{a}")
}

/// A login page that sets an httpOnly session cookie, puts a CSRF token in a meta tag, and
/// calls its API with a bearer token. `/api/me` answers 200 only after the human pressed
/// "Log in" (it stands for typing a password).
async fn site() -> (String, Arc<AtomicBool>) {
    let signed_in = Arc::new(AtomicBool::new(false));
    let page = r#"<!doctype html><title>Site</title>
<meta name="csrf-token" content="csrf-9">
<input id="user" autofocus>
<button id="go" style="position:absolute;left:0;top:100px;width:300px;height:80px" onclick="fetch('/login', {method: 'POST'})">Log in</button>
<script>fetch('/api/me', { headers: { Authorization: 'Bearer tok-1' } });</script>"#;
    let app =
        Router::new()
            .route(
                "/login",
                get(move || async move {
                    ([(header::SET_COOKIE, "sess=abc; HttpOnly; Path=/")], Html(page)).into_response()
                })
                .post(|State(s): State<Arc<AtomicBool>>| async move {
                    s.store(true, Ordering::SeqCst);
                    StatusCode::NO_CONTENT
                }),
            )
            .route(
                "/api/me",
                get(|State(s): State<Arc<AtomicBool>>, h: HeaderMap| async move {
                    let has_cookie =
                        h.get(header::COOKIE).and_then(|v| v.to_str().ok()).is_some_and(|c| c.contains("sess=abc"));
                    if s.load(Ordering::SeqCst) && has_cookie { StatusCode::OK } else { StatusCode::UNAUTHORIZED }
                }),
            )
            .with_state(signed_in.clone());
    (serve(app).await, signed_in)
}

async fn json(method: reqwest::Method, url: String, body: Option<Value>) -> (u16, Value) {
    let mut req = reqwest::Client::new().request(method, url);
    if let Some(b) = body {
        req = req.json(&b);
    }
    let res = req.send().await.unwrap();
    let status = res.status().as_u16();
    (status, res.json().await.unwrap_or_default())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_human_signs_in_through_the_view_and_the_session_is_captured() {
    let (site, signed_in) = site().await;
    let adapter = serve(router(App { chrome: chrome(), sessions: Arc::default() })).await;
    let host = site.trim_start_matches("http://").split(':').next().unwrap().to_string();
    let settings = json!({
        "start": format!("{site}/login"),
        "viewport": {"width": 400, "height": 300},
        "capture": {
            "SITE_TOKEN": {"header": "authorization", "host": host, "strip": "Bearer "},
            "SITE_COOKIE": {"cookies": site},
            "SITE_CSRF": {"script": "document.querySelector('meta[name=csrf-token]')?.content"},
            "SITE_USER": {"script": "document.getElementById('user')?.value || null"},
        },
        "done": {"fetch": format!("{site}/api/me")},
    });
    let (status, started) = json(
        reqwest::Method::POST,
        format!("{adapter}/sessions"),
        Some(json!({"plugin": "site", "settings": settings})),
    )
    .await;
    assert_eq!(status, 200, "{started}");
    let id = started["id"].as_str().unwrap().to_string();

    // The view, and a picture of the page.
    let view = reqwest::get(format!("{adapter}/view/{id}/")).await.unwrap().text().await.unwrap();
    assert!(view.contains("Sign in to <b>127.0.0.1"), "{view}");
    let frame = reqwest::get(format!("{adapter}/view/{id}/frame.jpg")).await.unwrap().bytes().await.unwrap();
    assert_eq!(&frame[..2], &[0xFF, 0xD8], "a JPEG, not {}", String::from_utf8_lossy(&frame));

    // Not signed in yet: still waiting, whatever has been captured so far.
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    assert_eq!(json(reqwest::Method::GET, format!("{adapter}/sessions/{id}"), None).await.1["state"], "waiting");

    // The human types a name into the focused field and clicks "Log in".
    let input = |event: Value| json(reqwest::Method::POST, format!("{adapter}/view/{id}/input"), Some(event));
    assert_eq!(input(json!({"kind": "text", "text": "santi"})).await.0, 204);
    assert_eq!(input(json!({"kind": "click", "x": 50, "y": 130})).await.0, 204);

    let mut done = Value::Null;
    for _ in 0..30 {
        let (_, s) = json(reqwest::Method::GET, format!("{adapter}/sessions/{id}"), None).await;
        if s["state"] != "waiting" {
            done = s;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    assert!(signed_in.load(Ordering::SeqCst), "the click reached the page");
    assert_eq!(done["state"], "done", "{done}");
    assert_eq!(done["secrets"]["SITE_TOKEN"], "tok-1");
    assert_eq!(done["secrets"]["SITE_COOKIE"], "sess=abc");
    assert_eq!(done["secrets"]["SITE_CSRF"], "csrf-9");
    assert_eq!(done["secrets"]["SITE_USER"], "santi");

    // Ending it closes the browser; the view is gone.
    assert_eq!(reqwest::Client::new().delete(format!("{adapter}/sessions/{id}")).send().await.unwrap().status(), 204);
    assert_eq!(reqwest::get(format!("{adapter}/view/{id}/frame.jpg")).await.unwrap().status(), 404);
}

#[tokio::test]
async fn bad_settings_are_refused_before_a_browser_starts() {
    let adapter = serve(router(App { chrome: "/nonexistent".into(), sessions: Arc::default() })).await;
    let (status, body) = json(
        reqwest::Method::POST,
        format!("{adapter}/sessions"),
        Some(json!({"plugin": "x", "settings": {"start": "https://x.test", "capture": {"A": {"nope": 1}}}})),
    )
    .await;
    assert_eq!(status, 400, "{body}");
}
