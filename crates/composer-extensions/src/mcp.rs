//! The MCP driver: Streamable HTTP (`url`), the legacy HTTP+SSE transport (`url` with
//! `transport: sse`) and stdio servers (`command`, `args`).

use std::{process::Stdio, sync::Arc};

use anyhow::{Context as _, bail};
use futures::future::BoxFuture;
use rmcp::{
    ClientHandler, ErrorData, RoleClient,
    model::{
        CallToolRequestParams, ClientCapabilities, ClientConfig, ClientRequest, CustomRequest, ElicitRequestParams,
        ElicitResult, ElicitationAction, ElicitationCapability, ServerResult,
    },
    service::{ClientLifecycleMode, ClientServiceExt, RequestContext, RunningService, ServiceExt},
    transport::{
        IntoTransport, StreamableHttpClientTransport, TokioChildProcess,
        streamable_http_client::StreamableHttpClientTransportConfig,
    },
};
use serde::Deserialize;
use serde_json::Value;

use composer_sdk::{Answer, Asker, Config, Connected, Detected, Driver, Failure, Question, Session, Setup};

use crate::{probe as detect, sse};

const CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Upstream client handler: questions an upstream asks (elicitation, either as a request or
/// inside a multi-round-trip result) go to whoever is asking the human for the calls in flight.
#[derive(Clone)]
pub struct Forwarder {
    plugin: String,
    asker: Arc<dyn Asker>,
}

impl Forwarder {
    pub fn new(plugin: &str, asker: Arc<dyn Asker>) -> Self {
        Self { plugin: plugin.into(), asker }
    }
}

/// Nobody to ask: for probes and tests.
pub struct NoAsker;

impl Asker for NoAsker {
    fn current(&self) -> Option<Arc<composer_sdk::AskFn>> {
        None
    }
}

pub type Client = RunningService<RoleClient, Forwarder>;

#[derive(Deserialize)]
struct McpConfig {
    url: Option<String>,
    transport: Option<String>,
    command: Option<String>,
    #[serde(default)]
    args: Vec<String>,
}

fn parse(config: &Config) -> anyhow::Result<McpConfig> {
    serde_json::from_value(Value::Object(config.clone())).context("reading the MCP upstream")
}

pub struct Mcp;

impl Driver for Mcp {
    fn accepts(&self, config: &Config) -> bool {
        config.contains_key("url") || config.contains_key("command")
    }

    fn kind(&self, config: &Config) -> &'static str {
        match (config.contains_key("url"), config.get("transport").and_then(Value::as_str)) {
            (true, Some("sse")) => "mcp-sse",
            (true, _) => "mcp-http",
            _ => "stdio",
        }
    }

    fn describe(&self, config: &Config) -> String {
        match parse(config) {
            Ok(McpConfig { command: Some(cmd), args, .. }) => format!("runs: {cmd} {}", args.join(" ")),
            Ok(McpConfig { url: Some(url), .. }) => format!("connects to: {url}"),
            _ => "upstream: (incomplete)".into(),
        }
    }

    fn connect<'a>(&'a self, config: &'a Config, setup: Setup<'a>) -> BoxFuture<'a, anyhow::Result<Connected>> {
        Box::pin(async move {
            let c = parse(config)?;
            let client = match (&c.url, &c.command) {
                (Some(url), _) => match c.transport.as_deref() {
                    None | Some("streamable-http") => {
                        let transport = || {
                            let mut config = StreamableHttpClientTransportConfig::with_uri(url.as_str());
                            if let Some(t) = &setup.token {
                                config = config.auth_header(t.clone());
                            }
                            StreamableHttpClientTransport::with_client(setup.net.http.clone(), config)
                        };
                        // `server/discover` first: servers on protocol 2026-07-28 may refuse
                        // `initialize` (Google's do). Older ones answer it with an error, and
                        // the client falls back to `initialize`.
                        let lifecycle = ClientLifecycleMode::Auto {
                            preferred_versions: vec![rmcp::model::ProtocolVersion::LATEST],
                            legacy_version: None,
                        };
                        let start = Forwarder::new(setup.plugin, setup.asker.clone())
                            .serve_with_lifecycle(transport(), lifecycle);
                        match tokio::time::timeout(CONNECT_TIMEOUT, start).await.context("upstream timed out")? {
                            Ok(client) => client,
                            // Some servers answer discovery with the versions they speak, all
                            // older ones: that is an invitation to `initialize`, not a refusal.
                            Err(rmcp::service::ClientInitializeError::NoCompatibleProtocolVersion { .. }) => {
                                let start = Forwarder::new(setup.plugin, setup.asker.clone())
                                    .serve_with_lifecycle(transport(), ClientLifecycleMode::Initialize);
                                tokio::time::timeout(CONNECT_TIMEOUT, start).await.context("upstream timed out")??
                            }
                            Err(e) => return Err(e.into()),
                        }
                    }
                    Some("sse") => {
                        serve(
                            Forwarder::new(setup.plugin, setup.asker.clone()),
                            sse::SseTransport::connect(url, setup.token, setup.net.http.clone()).await?,
                        )
                        .await?
                    }
                    Some(other) => bail!("unknown transport {other:?}; use streamable-http or sse"),
                },
                (None, Some(cmd)) => {
                    let mut command = setup.net.command(cmd);
                    command.args(&c.args).envs((setup.env)());
                    let (transport, stderr) = TokioChildProcess::builder(command).stderr(Stdio::piped()).spawn()?;
                    let reader = stderr.map(|s| tokio::spawn(detect::capture(s, setup.output.clone())));
                    match serve(Forwarder::new(setup.plugin, setup.asker.clone()), transport).await {
                        Ok(client) => client,
                        Err(e) => {
                            detect::settle(reader).await;
                            return Err(e);
                        }
                    }
                }
                (None, None) => bail!("an MCP upstream needs url or command"),
            };
            let tools = tokio::time::timeout(CONNECT_TIMEOUT, client.list_all_tools())
                .await
                .context("tools/list timed out")??;
            let version = client.peer_info().and_then(|i| i.server_info.as_ref().map(|s| s.version.clone()));
            Ok(Connected { session: Box::new(McpSession(client, setup.call_timeout)), tools, version })
        })
    }

    fn probe<'a>(&'a self, input: &'a str, net: &'a composer_sdk::Net) -> BoxFuture<'a, Option<Detected>> {
        Box::pin(async move {
            if detect::is_url(input) {
                detect::mcp_url(reqwest::Url::parse(input).ok()?).await
            } else {
                Some(detect::mcp_command(input, net).await)
            }
        })
    }
}

struct McpSession(Client, std::time::Duration);

impl Session for McpSession {
    fn invoke<'a>(&'a self, tool: &'a str, args: Value) -> BoxFuture<'a, Result<Value, Failure>> {
        Box::pin(async move {
            let arguments = match args {
                Value::Object(map) => map,
                Value::Null => Default::default(),
                _ => return Err(Failure::Upstream("takes one object argument".into())),
            };
            let call = self.0.call_tool(CallToolRequestParams::new(tool.to_string()).with_arguments(arguments));
            let res = match tokio::time::timeout(self.1, call).await {
                Ok(Ok(res)) => res,
                Ok(Err(e)) => return Err(Failure::Transport(e.to_string())),
                Err(_) => return Err(Failure::Upstream(format!("timed out after {}s", self.1.as_secs()))),
            };
            let text = || {
                res.content.iter().filter_map(|c| c.as_text()).map(|t| t.text.as_str()).collect::<Vec<_>>().join("\n")
            };
            if res.is_error == Some(true) {
                return Err(Failure::Upstream(text().lines().next().unwrap_or("upstream error").to_string()));
            }
            Ok(match res.structured_content {
                Some(v) => v,
                None => {
                    let t = text();
                    serde_json::from_str(&t).unwrap_or(Value::String(t))
                }
            })
        })
    }

    fn custom<'a>(&'a self, method: &'a str, params: Value) -> BoxFuture<'a, Result<Value, Failure>> {
        Box::pin(async move {
            let mut request = CustomRequest::new(method, Some(params));
            // Declares the extensions this client speaks, per request (protocol 2026-07-28).
            let mut meta = rmcp::model::RequestMetaObject::new();
            meta.0.0.insert(
                "io.modelcontextprotocol/clientCapabilities".into(),
                serde_json::json!({"extensions": {composer_sdk::EVENTS_EXTENSION: {}}}),
            );
            request.extensions.insert(meta);
            let sent = tokio::time::timeout(self.1, self.0.send_request(ClientRequest::CustomRequest(request))).await;
            match sent {
                Err(_) => Err(Failure::Upstream(format!("{method} timed out"))),
                Ok(Ok(ServerResult::CustomResult(r))) => Ok(r.0),
                Ok(Ok(other)) => Err(Failure::Upstream(format!("unexpected answer to {method}: {other:?}"))),
                Ok(Err(rmcp::service::ServiceError::McpError(e))) => Err(Failure::Rpc(e.code.0, e.message.to_string())),
                Ok(Err(e)) => Err(Failure::Transport(e.to_string())),
            }
        })
    }

    fn close(&self) {
        self.0.cancellation_token().cancel();
    }
}

pub async fn serve<T, E, A>(handler: Forwarder, transport: T) -> anyhow::Result<Client>
where
    T: IntoTransport<RoleClient, E, A>,
    E: std::error::Error + Send + Sync + 'static,
{
    Ok(tokio::time::timeout(CONNECT_TIMEOUT, handler.serve(transport)).await.context("upstream timed out")??)
}

/// Upstream questions (elicitation) go to whoever is asking the human for the calls in flight.
impl ClientHandler for Forwarder {
    fn get_info(&self) -> ClientConfig {
        let mut caps = ClientCapabilities::default();
        caps.elicitation = Some(ElicitationCapability::default());
        let mut info = ClientConfig::default();
        info.capabilities = caps;
        info
    }

    async fn create_elicitation(
        &self,
        request: ElicitRequestParams,
        _ctx: RequestContext<RoleClient>,
    ) -> Result<ElicitResult, ErrorData> {
        let ask = self.asker.current();
        let (Some(ask), ElicitRequestParams::FormElicitationParams { message, requested_schema, .. }) = (ask, request)
        else {
            return Ok(ElicitResult::new(ElicitationAction::Decline));
        };
        let question = Question {
            // Upstream text, shown to the human with its source.
            message: format!("{} asks: {message}", self.plugin),
            schema: serde_json::to_value(&requested_schema).unwrap_or_default(),
        };
        let answer = tokio::task::spawn_blocking(move || ask(question)).await.unwrap_or_else(|_| Answer::unavailable());
        let action = match answer.action.as_str() {
            "accept" => ElicitationAction::Accept,
            "decline" => ElicitationAction::Decline,
            _ => ElicitationAction::Cancel,
        };
        let mut result = ElicitResult::new(action);
        result.content = answer.content;
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use axum::{body::Body, extract::Request, middleware::Next, response::Response};
    use rmcp::transport::{
        StreamableHttpService,
        streamable_http_server::{StreamableHttpServerConfig, session::local::LocalSessionManager},
    };
    use serde_json::{Value, json};

    use composer_sdk::{Driver, Files, Setup};

    use super::Mcp;

    struct NoFiles;

    impl Files for NoFiles {
        fn read(&self, rel: &str) -> anyhow::Result<String> {
            anyhow::bail!("no file {rel}")
        }
    }

    #[derive(Clone)]
    struct Echo;

    #[rmcp::tool_router(server_handler)]
    impl Echo {
        #[rmcp::tool(description = "Answers pong")]
        async fn ping(&self) -> String {
            "pong".into()
        }

        #[rmcp::tool(description = "Answers after two seconds")]
        async fn slow(&self) -> String {
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            "late".into()
        }
    }

    /// Like Google's MCP servers: `initialize` is "Method not supported"; only discovery works.
    async fn no_initialize(req: Request, next: Next) -> Response {
        let (parts, body) = req.into_parts();
        let bytes = axum::body::to_bytes(body, 1 << 20).await.unwrap_or_default();
        if let Ok(msg) = serde_json::from_slice::<Value>(&bytes)
            && msg["method"] == "initialize"
        {
            let err = json!({"jsonrpc": "2.0", "id": msg["id"], "error": {"code": -32601, "message": "Method not supported"}});
            return Response::builder()
                .header("content-type", "application/json")
                .body(Body::from(err.to_string()))
                .unwrap();
        }
        next.run(Request::from_parts(parts, Body::from(bytes))).await
    }

    /// Like agendaya's: discovery answers "unsupported protocol version" and lists older ones.
    async fn older_versions_only(req: Request, next: Next) -> Response {
        let (parts, body) = req.into_parts();
        let bytes = axum::body::to_bytes(body, 1 << 20).await.unwrap_or_default();
        if let Ok(msg) = serde_json::from_slice::<Value>(&bytes)
            && msg["method"] == "server/discover"
        {
            let err = json!({"jsonrpc": "2.0", "id": msg["id"], "error": {
                "code": -32022, "message": "Unsupported protocol version",
                "data": {"supported": ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"]}
            }});
            return Response::builder()
                .header("content-type", "application/json")
                .body(Body::from(err.to_string()))
                .unwrap();
        }
        next.run(Request::from_parts(parts, Body::from(bytes))).await
    }

    async fn served(layer: Option<fn(Request, Next) -> futures::future::BoxFuture<'static, Response>>) -> String {
        let svc = StreamableHttpService::new(
            || Ok(Echo),
            LocalSessionManager::default().into(),
            StreamableHttpServerConfig::default(),
        );
        let mut app = axum::Router::new().nest_service("/mcp", svc);
        if let Some(f) = layer {
            app = app.layer(axum::middleware::from_fn(f));
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        format!("http://{addr}/mcp")
    }

    #[tokio::test]
    async fn falls_back_to_initialize_when_discovery_lists_only_older_versions() {
        let url = served(Some(|req, next| Box::pin(older_versions_only(req, next)))).await;
        let config = json!({"url": url}).as_object().unwrap().clone();
        let setup = Setup {
            plugin: "test",
            files: &NoFiles,
            token: None,
            env: std::sync::Arc::new(Vec::new),
            asker: std::sync::Arc::new(super::NoAsker),
            call_timeout: std::time::Duration::from_secs(5),
            net: composer_sdk::Net::open(),
            output: Default::default(),
        };
        let c = Mcp.connect(&config, setup).await.unwrap_or_else(|e| panic!("{e:#}"));
        assert!(c.tools.iter().any(|t| t.name == "ping"));
        assert_eq!(c.session.invoke("ping", json!({})).await.ok().unwrap(), json!("pong"));
    }

    async fn upstream(modern_only: bool) -> String {
        if modern_only {
            served(Some(|req, next| Box::pin(no_initialize(req, next)))).await
        } else {
            served(None).await
        }
    }

    #[tokio::test]
    async fn connects_to_servers_that_refuse_initialize_and_to_those_that_need_it() {
        for modern_only in [true, false] {
            let url = upstream(modern_only).await;
            let config = json!({"url": url}).as_object().unwrap().clone();
            let setup = Setup {
                plugin: "test",
                files: &NoFiles,
                token: None,
                env: std::sync::Arc::new(Vec::new),
                asker: std::sync::Arc::new(super::NoAsker),
                call_timeout: std::time::Duration::from_secs(5),
                net: composer_sdk::Net::open(),
                output: Default::default(),
            };
            let c = Mcp.connect(&config, setup).await.unwrap_or_else(|e| panic!("modern_only={modern_only}: {e:#}"));
            assert_eq!(c.tools.iter().map(|t| t.name.to_string()).collect::<Vec<_>>(), ["ping", "slow"]);
            let out = c.session.invoke("ping", json!({})).await.ok().unwrap();
            assert_eq!(out, json!("pong"));
        }
    }

    #[tokio::test]
    async fn a_call_stops_at_the_upstreams_timeout() {
        let url = upstream(false).await;
        let config = json!({"url": url}).as_object().unwrap().clone();
        let setup = Setup {
            plugin: "test",
            files: &NoFiles,
            token: None,
            env: std::sync::Arc::new(Vec::new),
            asker: std::sync::Arc::new(super::NoAsker),
            call_timeout: std::time::Duration::from_secs(1),
            net: composer_sdk::Net::open(),
            output: Default::default(),
        };
        let c = Mcp.connect(&config, setup).await.unwrap();
        match c.session.invoke("slow", json!({})).await {
            Err(composer_sdk::Failure::Upstream(e)) => assert_eq!(e, "timed out after 1s"),
            Ok(v) => panic!("answered {v}"),
            Err(_) => panic!("wrong failure"),
        }
    }
}
