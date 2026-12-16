//! Just enough of the Chrome DevTools Protocol: start a browser with a fresh profile, open one
//! page, send commands to it, and receive its events.

use std::{
    collections::HashMap,
    path::PathBuf,
    process::Stdio,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use anyhow::{Context as _, bail};
use futures::{SinkExt, StreamExt, stream::SplitSink};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    net::TcpStream,
    process::{Child, Command},
    sync::{broadcast, oneshot},
};
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, tungstenite::Message};

type Sink = SplitSink<WebSocketStream<MaybeTlsStream<TcpStream>>, Message>;
type Waiting = Arc<Mutex<HashMap<u64, oneshot::Sender<Result<Value, String>>>>>;

/// One browser process with one page, both gone when this is dropped.
pub struct Browser {
    child: Child,
    profile: PathBuf,
    sink: tokio::sync::Mutex<Sink>,
    waiting: Waiting,
    next: AtomicU64,
    /// The page's session id, for commands and events that belong to it.
    session: String,
    pub events: broadcast::Sender<(String, Value)>,
}

/// A first launch on a cold host builds Chrome's font and shader caches, which can take well over 20 s.
const START_TIMEOUT: Duration = Duration::from_secs(60);

impl Browser {
    /// Starts `chrome` headless with an empty profile and opens a page of `width` x `height`.
    pub async fn launch(chrome: &str, width: u32, height: u32) -> anyhow::Result<Self> {
        let profile = std::env::temp_dir().join(format!("composer-browser-{}", random_id()));
        let mut cmd = Command::new(chrome);
        cmd.args([
            "--headless=new",
            "--remote-debugging-port=0",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-extensions",
            "--disable-background-networking",
            &format!("--window-size={width},{height}"),
        ])
        .arg(format!("--user-data-dir={}", profile.display()));
        // Inside a container without user namespaces Chrome's own sandbox cannot start; the
        // container is the boundary then.
        if std::env::var("COMPOSER_CHROME_NO_SANDBOX").as_deref() == Ok("1") {
            cmd.arg("--no-sandbox");
        }
        cmd.arg("about:blank").stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::piped()).kill_on_drop(true);
        let mut child = cmd.spawn().with_context(|| format!("starting {chrome}"))?;

        // Chrome prints its DevTools address on stderr.
        let stderr = child.stderr.take().context("no stderr")?;
        let mut lines = BufReader::new(stderr).lines();
        let ws_url = tokio::time::timeout(START_TIMEOUT, async {
            while let Some(line) = lines.next_line().await? {
                if let Some(url) = line.strip_prefix("DevTools listening on ") {
                    return Ok(url.trim().to_string());
                }
            }
            bail!("chrome exited before it listened")
        })
        .await
        .with_context(|| format!("chrome did not start in {} s", START_TIMEOUT.as_secs()))??;
        // Keep draining stderr so Chrome never blocks on a full pipe.
        tokio::spawn(async move { while let Ok(Some(_)) = lines.next_line().await {} });

        let (ws, _) = tokio_tungstenite::connect_async(&ws_url).await.context("connecting to DevTools")?;
        let (sink, mut stream) = ws.split();
        let waiting: Waiting = Arc::default();
        let (events, _) = broadcast::channel(512);
        let (w, e) = (waiting.clone(), events.clone());
        tokio::spawn(async move {
            while let Some(Ok(Message::Text(text))) = stream.next().await {
                let Ok(msg) = serde_json::from_str::<Value>(&text) else { continue };
                if let Some(id) = msg["id"].as_u64() {
                    if let Some(tx) = w.lock().expect("waiting lock").remove(&id) {
                        let out = match msg.get("error") {
                            Some(err) => Err(err["message"].as_str().unwrap_or("cdp error").to_string()),
                            None => Ok(msg["result"].clone()),
                        };
                        let _ = tx.send(out);
                    }
                } else if let Some(method) = msg["method"].as_str() {
                    let _ = e.send((method.to_string(), msg["params"].clone()));
                }
            }
            // Browser gone: fail whoever is still waiting.
            w.lock().expect("waiting lock").clear();
        });

        let mut b = Browser {
            child,
            profile,
            sink: tokio::sync::Mutex::new(sink),
            waiting,
            next: AtomicU64::new(1),
            session: String::new(),
            events,
        };
        let target = b.send_browser("Target.createTarget", json!({"url": "about:blank"})).await?;
        let target_id = target["targetId"].as_str().context("no target id")?.to_string();
        let attached = b.send_browser("Target.attachToTarget", json!({"targetId": target_id, "flatten": true})).await?;
        b.session = attached["sessionId"].as_str().context("no session id")?.to_string();
        // Headless pages paint only in front; screenshots need it.
        b.send_browser("Target.activateTarget", json!({"targetId": target_id})).await?;
        b.send("Page.enable", json!({})).await?;
        b.send("Page.bringToFront", json!({})).await?;
        b.send("Network.enable", json!({})).await?;
        b.send("Runtime.enable", json!({})).await?;
        b.send(
            "Emulation.setDeviceMetricsOverride",
            json!({"width": width, "height": height, "deviceScaleFactor": 1, "mobile": false}),
        )
        .await?;
        Ok(b)
    }

    async fn raw(&self, method: &str, params: Value, session: Option<&str>) -> anyhow::Result<Value> {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let mut msg = json!({"id": id, "method": method, "params": params});
        if let Some(s) = session {
            msg["sessionId"] = json!(s);
        }
        let (tx, rx) = oneshot::channel();
        self.waiting.lock().expect("waiting lock").insert(id, tx);
        self.sink.lock().await.send(Message::Text(msg.to_string().into())).await.context("browser closed")?;
        match tokio::time::timeout(Duration::from_secs(30), rx).await {
            Ok(Ok(Ok(v))) => Ok(v),
            Ok(Ok(Err(e))) => bail!("{method}: {e}"),
            Ok(Err(_)) => bail!("browser closed"),
            Err(_) => bail!("{method} timed out"),
        }
    }

    async fn send_browser(&self, method: &str, params: Value) -> anyhow::Result<Value> {
        self.raw(method, params, None).await
    }

    /// A command to the page.
    pub async fn send(&self, method: &str, params: Value) -> anyhow::Result<Value> {
        self.raw(method, params, Some(&self.session)).await
    }

    /// Evaluates `expression` in the page, awaiting a promise, and returns its value.
    pub async fn eval(&self, expression: &str) -> anyhow::Result<Value> {
        let r = self
            .send("Runtime.evaluate", json!({"expression": expression, "returnByValue": true, "awaitPromise": true}))
            .await?;
        if let Some(e) = r.get("exceptionDetails") {
            bail!("script failed: {}", e["exception"]["description"].as_str().unwrap_or("error"));
        }
        Ok(r["result"]["value"].clone())
    }
}

impl Drop for Browser {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
        let _ = std::fs::remove_dir_all(&self.profile);
    }
}

/// 32 hex characters from the OS random source.
pub fn random_id() -> String {
    use std::io::Read as _;
    let mut b = [0u8; 16];
    std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut b)).expect("/dev/urandom");
    b.iter().map(|x| format!("{x:02x}")).collect()
}
