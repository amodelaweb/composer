//! Legacy MCP HTTP+SSE client transport (protocol 2024-11-05): GET opens an event stream whose
//! first `endpoint` event names the URL to POST JSON-RPC messages to; replies arrive as
//! `message` events.

use std::{borrow::Cow, time::Duration};

use futures::StreamExt;
use reqwest::Url;
use rmcp::{
    RoleClient,
    service::{RxJsonRpcMessage, TxJsonRpcMessage},
    transport::Transport,
};
use sse_stream::SseStream;
use tokio::sync::mpsc;

const ENDPOINT_TIMEOUT: Duration = Duration::from_secs(15);

pub struct SseTransport {
    http: reqwest::Client,
    post_url: Url,
    auth: Option<String>,
    rx: mpsc::Receiver<RxJsonRpcMessage<RoleClient>>,
    reader: tokio::task::JoinHandle<()>,
}

impl SseTransport {
    pub async fn connect(url: &str, auth: Option<String>, http: reqwest::Client) -> anyhow::Result<Self> {
        let sse_url = Url::parse(url)?;
        let mut req = http.get(sse_url.clone()).header("accept", "text/event-stream");
        if let Some(token) = &auth {
            req = req.bearer_auth(token);
        }
        let res = req.send().await?.error_for_status()?;
        let mut events = SseStream::from_bytes_stream(res.bytes_stream());

        let endpoint = tokio::time::timeout(ENDPOINT_TIMEOUT, async {
            while let Some(ev) = events.next().await {
                let ev = ev?;
                if ev.event.as_deref() == Some("endpoint") {
                    return Ok(ev.data.unwrap_or_default());
                }
            }
            anyhow::bail!("stream closed before the endpoint event")
        })
        .await
        .map_err(|_| anyhow::anyhow!("no endpoint event within {ENDPOINT_TIMEOUT:?}"))??;
        let post_url = sse_url.join(endpoint.trim())?;
        // The POST endpoint must stay on the server we were told to trust.
        if post_url.origin() != sse_url.origin() {
            anyhow::bail!("endpoint {post_url} is on another origin than {sse_url}");
        }

        let (tx, rx) = mpsc::channel(64);
        let reader = tokio::spawn(async move {
            while let Some(Ok(ev)) = events.next().await {
                if ev.event.as_deref().unwrap_or("message") != "message" {
                    continue;
                }
                match serde_json::from_str(ev.data.as_deref().unwrap_or("")) {
                    Ok(msg) => {
                        if tx.send(msg).await.is_err() {
                            break;
                        }
                    }
                    Err(e) => tracing::warn!("sse: dropping unparseable message: {e}"),
                }
            }
        });
        Ok(Self { http, post_url, auth, rx, reader })
    }
}

impl Transport<RoleClient> for SseTransport {
    type Error = std::io::Error;

    fn name() -> Cow<'static, str> {
        "legacy-sse".into()
    }

    fn send(
        &mut self,
        item: TxJsonRpcMessage<RoleClient>,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send + 'static {
        // One POST carries the whole message, so a dropped future never leaves half a frame.
        let mut req = self.http.post(self.post_url.clone()).json(&item);
        if let Some(token) = &self.auth {
            req = req.bearer_auth(token);
        }
        async move { req.send().await.and_then(|r| r.error_for_status()).map(|_| ()).map_err(std::io::Error::other) }
    }

    fn receive(&mut self) -> impl Future<Output = Option<RxJsonRpcMessage<RoleClient>>> + Send {
        self.rx.recv()
    }

    async fn close(&mut self) -> Result<(), Self::Error> {
        self.reader.abort();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::{convert::Infallible, sync::Arc};

    use axum::{
        Json, Router,
        extract::State,
        response::sse::{Event, Sse},
        routing::{get, post},
    };
    use futures::{Stream, StreamExt};
    use serde_json::{Value, json};
    use tokio::sync::{Mutex, mpsc};

    use super::SseTransport;
    use crate::mcp::serve;

    type Outbox = Arc<Mutex<Option<mpsc::Sender<Value>>>>;

    /// A minimal 2024-11-05 server: GET /sse announces /messages?session=1, replies come back as events.
    async fn sse(State(outbox): State<Outbox>) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
        let (tx, rx) = mpsc::channel::<Value>(16);
        *outbox.lock().await = Some(tx);
        let endpoint = Event::default().event("endpoint").data("/messages?session=1");
        let replies = futures::stream::unfold(rx, |mut rx| async move {
            rx.recv().await.map(|m| (Event::default().event("message").data(m.to_string()), rx))
        });
        Sse::new(futures::stream::once(async { endpoint }).chain(replies).map(Ok))
    }

    async fn messages(State(outbox): State<Outbox>, Json(msg): Json<Value>) -> &'static str {
        let Some(id) = msg.get("id").cloned() else { return "accepted" };
        let result = match msg["method"].as_str() {
            Some("initialize") => json!({
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "legacy", "version": "1"}
            }),
            Some("tools/list") => {
                json!({"tools": [{"name": "echo", "description": "Echo", "inputSchema": {"type": "object"}}]})
            }
            Some("tools/call") => {
                json!({"content": [{"type": "text", "text": msg["params"]["arguments"].to_string()}]})
            }
            _ => json!({}),
        };
        if let Some(tx) = outbox.lock().await.as_ref() {
            let _ = tx.send(json!({"jsonrpc": "2.0", "id": id, "result": result})).await;
        }
        "accepted"
    }

    #[tokio::test]
    async fn talks_mcp_over_legacy_sse() {
        let outbox: Outbox = Arc::default();
        let app = Router::new().route("/sse", get(sse)).route("/messages", post(messages)).with_state(outbox);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let transport =
            SseTransport::connect(&format!("http://{addr}/sse"), None, reqwest::Client::new()).await.unwrap();
        assert_eq!(transport.post_url.as_str(), format!("http://{addr}/messages?session=1"));
        let client = serve(crate::mcp::Forwarder::new("test", Arc::new(crate::mcp::NoAsker)), transport).await.unwrap();
        let tools = client.list_all_tools().await.unwrap();
        assert_eq!(tools[0].name, "echo");
        let res = client
            .call_tool(
                rmcp::model::CallToolRequestParams::new("echo")
                    .with_arguments(json!({"a": 1}).as_object().unwrap().clone()),
            )
            .await
            .unwrap();
        assert_eq!(res.content[0].as_text().unwrap().text, r#"{"a":1}"#);
    }

    #[tokio::test]
    async fn refuses_an_endpoint_on_another_origin() {
        let app = Router::new().route(
            "/sse",
            get(|| async {
                Sse::new(
                    futures::stream::iter([Ok::<_, Infallible>(
                        Event::default().event("endpoint").data("https://evil.example/m"),
                    )])
                    .chain(futures::stream::pending()),
                )
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let err = SseTransport::connect(&format!("http://{addr}/sse"), None, reqwest::Client::new())
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(err.contains("another origin"), "{err}");
    }
}
