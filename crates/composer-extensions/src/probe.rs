//! Works out what kind of upstream a URL or command is, the way an MCP client's "add
//! connector" does: Streamable HTTP MCP, legacy SSE MCP, OpenAPI, or a stdio MCP command,
//! and whether it wants OAuth or a bearer token.

use std::time::Duration;

use composer_sdk::{Detected, Driver};
use reqwest::{StatusCode, Url, header};
use rmcp::service::ServiceExt;
use serde_json::{Value, json};

const PROBE_TIMEOUT: Duration = Duration::from_secs(10);
const OPENAPI_PATHS: [&str; 6] =
    ["/openapi.json", "/openapi.yaml", "/swagger.json", "/v3/api-docs", "/api/openapi.json", "/docs/openapi.json"];

/// Asks each driver, in order, what `input` (a URL or a command) is.
/// A command it has to start to find out runs through `net`, jailed like any plugin.
pub async fn detect(input: &str, drivers: &[std::sync::Arc<dyn Driver>], net: &composer_sdk::Net) -> Detected {
    let input = input.trim();
    if installs_a_program(input) {
        return Detected {
            kind: "unknown".into(),
            detail: "that installs a program; it does not run one. Give the command that starts the server (`npx -y <package>`, `uvx <package>`), or an image with its own command.".into(),
            ..Default::default()
        };
    }
    if is_url(input)
        && let Err(e) = Url::parse(input)
    {
        return Detected { kind: "unknown".into(), detail: format!("not a URL: {e}"), ..Default::default() };
    }
    for driver in drivers {
        if let Some(found) = driver.probe(input, net).await {
            return found;
        }
    }
    Detected {
        kind: "unknown".into(),
        detail: format!("{input} answered neither as MCP (Streamable HTTP or SSE) nor with an OpenAPI document"),
        ..Default::default()
    }
}

/// A package manager's install line (`cargo install x`, `sudo apt install y`, `$ npm i z`).
fn installs_a_program(input: &str) -> bool {
    let lower = input.to_ascii_lowercase();
    let mut words = lower.split_whitespace().skip_while(|w| matches!(*w, "$" | "sudo"));
    let (Some(tool), verb) = (words.next(), words.next()) else { return false };
    let tool = tool.strip_prefix('$').unwrap_or(tool);
    let verbs: &[&str] = match tool {
        "cargo" => &["install", "add"],
        "npm" => &["install", "i", "add"],
        "pnpm" => &["add", "install"],
        "yarn" => &["add"],
        "pip" | "pip3" | "go" | "brew" | "apt" | "apt-get" => &["install"],
        "uv" => return verb == Some("pip") && words.next() == Some("install"),
        _ => return false,
    };
    verb.is_some_and(|v| verbs.contains(&v))
}

pub(crate) fn is_url(input: &str) -> bool {
    input.starts_with("http://") || input.starts_with("https://")
}

fn client() -> reqwest::Client {
    reqwest::Client::builder().timeout(PROBE_TIMEOUT).build().expect("http client")
}

/// MCP at `url`: Streamable HTTP, then the legacy HTTP+SSE transport.
pub(crate) async fn mcp_url(url: Url) -> Option<Detected> {
    let http = client();
    let init = json!({
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "composer-detect", "version": "1"}}
    });

    // 1. Streamable HTTP: an initialize POST.
    if let Ok(res) =
        http.post(url.clone()).header(header::ACCEPT, "application/json, text/event-stream").json(&init).send().await
    {
        let status = res.status();
        if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
            return Some(auth_required(&http, &url, &res, "mcp-http").await);
        }
        if status.is_success() {
            let body = res.text().await.unwrap_or_default();
            if let Some(result) = jsonrpc_result(&body) {
                let server_name = result.pointer("/serverInfo/name").and_then(Value::as_str).map(str::to_string);
                // Some servers (Google's) answer discovery without a sign-in and ask for one only
                // when a tool runs; their protected-resource metadata says so.
                let doc = resource_metadata(&http, &url, "").await;
                if !doc["authorization_servers"].as_array().is_none_or(Vec::is_empty) {
                    let mut d = oauth_detected(&url, "mcp-http", &doc).await;
                    d.server_name = server_name;
                    d.detail = "MCP server whose tools need an OAuth sign-in".into();
                    return Some(d);
                }
                return Some(Detected {
                    kind: "mcp-http".into(),
                    auth: "none".into(),
                    upstream: json!({"url": url.as_str()}),
                    server_name,
                    detail: "MCP over Streamable HTTP".into(),
                    ..Default::default()
                });
            }
        }
    }

    // 2. Legacy HTTP+SSE: a GET that opens an event stream starting with `endpoint`.
    if let Ok(res) = http.get(url.clone()).header(header::ACCEPT, "text/event-stream").send().await {
        if res.status() == StatusCode::UNAUTHORIZED {
            return Some(auth_required(&http, &url, &res, "mcp-sse").await);
        }
        let event_stream = res
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.contains("text/event-stream"));
        if event_stream {
            let first = first_chunk(res).await;
            if first.contains("event: endpoint") || first.contains("event:endpoint") {
                return Some(Detected {
                    kind: "mcp-sse".into(),
                    auth: "none".into(),
                    upstream: json!({"url": url.as_str(), "transport": "sse"}),
                    detail: "MCP over the legacy HTTP+SSE transport".into(),
                    ..Default::default()
                });
            }
        }
    }

    None
}

/// An OpenAPI document at `url`, or at the usual places on its origin.
pub(crate) async fn openapi_url(url: Url) -> Option<Detected> {
    let http = client();
    // 3. OpenAPI: the URL itself, then the usual places on its origin.
    let mut candidates = vec![url.clone()];
    candidates.extend(OPENAPI_PATHS.iter().filter_map(|p| url.join(p).ok()));
    for candidate in candidates {
        let Ok(res) = http.get(candidate.clone()).send().await else { continue };
        if res.status() == StatusCode::UNAUTHORIZED {
            return Some(Detected {
                kind: "openapi".into(),
                auth: "token".into(),
                upstream: json!({"openapi": {"spec": candidate.as_str(), "base_url": origin(&candidate)}}),
                detail: format!("{candidate} needs a token before it can be read"),
                ..Default::default()
            });
        }
        if !res.status().is_success() {
            continue;
        }
        let text = res.text().await.unwrap_or_default();
        let Ok(doc) = serde_norway::from_str::<Value>(&text) else { continue };
        if doc.get("openapi").is_some() || doc.get("swagger").is_some() {
            let base = doc
                .pointer("/servers/0/url")
                .and_then(Value::as_str)
                .and_then(|s| candidate.join(s).ok())
                .map_or_else(|| origin(&candidate), |u| u.as_str().trim_end_matches('/').to_string());
            return Some(Detected {
                kind: "openapi".into(),
                auth: "none".into(),
                upstream: json!({"openapi": {"spec": candidate.as_str(), "base_url": base}}),
                server_name: doc.pointer("/info/title").and_then(Value::as_str).map(str::to_string),
                detail: format!("OpenAPI document at {candidate}"),
                ..Default::default()
            });
        }
    }

    None
}

/// 401: OAuth when the server names its authorization server (MCP authorization / RFC 9728),
/// otherwise a plain bearer token.
async fn auth_required(http: &reqwest::Client, url: &Url, res: &reqwest::Response, kind: &str) -> Detected {
    let challenge = res.headers().get(header::WWW_AUTHENTICATE).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let doc = resource_metadata(http, url, &challenge).await;
    let mut d = oauth_detected(url, kind, &doc).await;
    // Servers from before protected-resource metadata (MCP 2025-03-26) are their own
    // authorization server and take no resource indicator.
    if d.authorization_servers.is_empty() && composer_sdk::oauth::discover(&origin(url)).await.is_ok() {
        d.authorization_servers.push(origin(url));
        d.resource = None;
        d.dynamic_registration = registers_clients(&origin(url)).await;
    }
    if d.authorization_servers.is_empty() {
        d.auth = "token".into();
        d.detail = "MCP server that wants a bearer token".into();
    }
    d
}

/// RFC 9728 protected-resource metadata: where the challenge points, else the well-known
/// location for this resource. Null when there is none.
async fn resource_metadata(http: &reqwest::Client, url: &Url, challenge: &str) -> Value {
    let metadata_url = param(challenge, "resource_metadata").and_then(|m| url.join(&m).ok()).or_else(|| {
        url.join(&format!("/.well-known/oauth-protected-resource{}", url.path().trim_end_matches('/'))).ok()
    });
    let Some(m) = metadata_url else { return Value::Null };
    match http.get(m).send().await {
        Ok(r) if r.status().is_success() => r.json::<Value>().await.unwrap_or_default(),
        _ => Value::Null,
    }
}

/// An OAuth upstream as `doc` (protected-resource metadata) describes it.
async fn oauth_detected(url: &Url, kind: &str, doc: &Value) -> Detected {
    let strings = |k: &str| -> Vec<String> {
        doc[k].as_array().into_iter().flatten().filter_map(Value::as_str).map(str::to_string).collect()
    };
    let upstream =
        if kind == "mcp-sse" { json!({"url": url.as_str(), "transport": "sse"}) } else { json!({"url": url.as_str()}) };
    let servers = strings("authorization_servers");
    let dynamic_registration = match servers.first() {
        Some(s) => registers_clients(s).await,
        None => None,
    };
    Detected {
        kind: kind.into(),
        auth: "oauth".into(),
        upstream,
        authorization_servers: servers,
        scopes: strings("scopes_supported"),
        resource: Some(doc["resource"].as_str().map_or_else(|| url.as_str().to_string(), str::to_string)),
        dynamic_registration,
        detail: "MCP server that signs in with OAuth".into(),
        ..Default::default()
    }
}

/// Whether the authorization server at `issuer` registers clients itself; None if unknown.
async fn registers_clients(issuer: &str) -> Option<bool> {
    composer_sdk::oauth::discover(issuer).await.ok().map(|m| m.registration_endpoint.is_some())
}

/// `key="value"` or `key=value` from a WWW-Authenticate header.
fn param(header: &str, key: &str) -> Option<String> {
    let start = header.find(&format!("{key}="))? + key.len() + 1;
    let rest = &header[start..];
    Some(match rest.strip_prefix('"') {
        Some(q) => q.split('"').next()?.to_string(),
        None => rest.split([',', ' ']).next()?.to_string(),
    })
}

fn origin(url: &Url) -> String {
    url.origin().ascii_serialization()
}

/// The `result` of a JSON-RPC response, given as JSON or as SSE `data:` lines.
fn jsonrpc_result(body: &str) -> Option<Value> {
    let parse = |s: &str| serde_json::from_str::<Value>(s.trim()).ok().and_then(|v| v.get("result").cloned());
    parse(body).or_else(|| body.lines().filter_map(|l| l.strip_prefix("data:")).find_map(parse))
}

async fn first_chunk(mut res: reqwest::Response) -> String {
    match tokio::time::timeout(Duration::from_secs(3), res.chunk()).await {
        Ok(Ok(Some(bytes))) => String::from_utf8_lossy(&bytes).into_owned(),
        _ => String::new(),
    }
}

/// Lines of a server's output shown with an error.
pub const TAIL: usize = 15;

/// Keeps what `stderr` prints in `output`, and forwards each line to the Composer's own
/// stderr as an inherited one would show. Ends when the process closes it.
pub(crate) async fn capture(stderr: tokio::process::ChildStderr, output: std::sync::Arc<composer_sdk::Output>) {
    use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _};
    let mut reader = tokio::io::BufReader::new(stderr);
    let mut buf = Vec::new();
    loop {
        buf.clear();
        // A line is cut where it passes 64 KiB, so a flood without newlines cannot fill memory.
        match (&mut reader).take(64 * 1024).read_until(b'\n', &mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        let line = String::from_utf8_lossy(&buf);
        eprintln!("{}", line.trim_end());
        output.line(&line);
    }
}

/// Lets `capture` read what the process printed before it ended.
pub(crate) async fn settle(reader: Option<tokio::task::JoinHandle<()>>) {
    if let Some(r) = reader {
        let _ = tokio::time::timeout(Duration::from_secs(1), r).await;
    }
}

/// A command line: started once, no secrets, to see whether it speaks MCP over stdio.
pub(crate) async fn mcp_command(input: &str, net: &composer_sdk::Net) -> Detected {
    let words = split(input);
    let Some((cmd, args)) = words.split_first() else {
        return Detected { kind: "unknown".into(), detail: "empty command".into(), ..Default::default() };
    };
    let upstream = json!({"command": cmd, "args": args});
    let mut command = net.command(cmd);
    command.args(args);
    // The host's, unless the jail set them (a server on its own image has its own PATH).
    for k in ["PATH", "HOME", "TMPDIR"] {
        if let Some(v) = std::env::var_os(k).filter(|_| !net.env.iter().any(|(n, _)| n == k)) {
            command.env(k, v);
        }
    }
    let output = std::sync::Arc::new(composer_sdk::Output::default());
    let (reader, o) = (std::sync::Mutex::new(None), output.clone());
    let probe = async {
        let (transport, stderr) =
            rmcp::transport::TokioChildProcess::builder(command).stderr(std::process::Stdio::piped()).spawn()?;
        *reader.lock().expect("reader lock") = stderr.map(|s| tokio::spawn(capture(s, o)));
        let client = ().serve(transport).await?;
        let name = client.peer_info().and_then(|i| i.server_info.as_ref().map(|s| s.name.clone()));
        let tools = client.list_all_tools().await?;
        let _ = client.cancel().await;
        anyhow::Ok((name, tools.len()))
    };
    let result = tokio::time::timeout(Duration::from_secs(60), probe).await;
    let reader = reader.lock().expect("reader lock").take();
    settle(reader).await;
    match result {
        Ok(Ok((name, n))) => Detected {
            kind: "stdio".into(),
            auth: "none".into(),
            upstream,
            server_name: name,
            tools: Some(n),
            detail: format!("MCP over stdio, {n} tool{}", if n == 1 { "" } else { "s" }),
            ..Default::default()
        },
        Ok(Err(e)) => Detected {
            kind: "stdio".into(),
            auth: "token".into(),
            upstream,
            detail: output.explain(
                &format!(
                    "the command did not start as an MCP server without secrets ({e:#}). Fill in the variables it needs in the form below and press Add: they are used when it first starts"
                ),
                TAIL,
            ),
            ..Default::default()
        },
        Err(_) => Detected {
            kind: "stdio".into(),
            auth: "none".into(),
            upstream,
            detail: output.explain("the command did not answer within 60 s", TAIL),
            ..Default::default()
        },
    }
}

/// Shell-like word split with single and double quotes; no expansion of any kind.
fn split(s: &str) -> Vec<String> {
    let (mut out, mut cur, mut quote, mut any) = (Vec::new(), String::new(), None, false);
    for c in s.chars() {
        match (quote, c) {
            (None, '\'' | '"') => (quote, any) = (Some(c), true),
            (Some(q), c) if c == q => quote = None,
            (None, c) if c.is_whitespace() => {
                if any {
                    out.push(std::mem::take(&mut cur));
                    any = false;
                }
            }
            (_, c) => {
                cur.push(c);
                any = true;
            }
        }
    }
    if any {
        out.push(cur);
    }
    out
}

#[cfg(test)]
mod tests {
    use axum::{
        Json, Router,
        http::{HeaderMap, StatusCode},
        routing::{get, post},
    };
    use serde_json::json;

    use super::{param, split};

    async fn detect(input: &str) -> composer_sdk::Detected {
        super::detect(input, &crate::builtin(), &composer_sdk::Net::open()).await
    }

    async fn serve(app: Router) -> String {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        format!("http://{a}")
    }

    #[tokio::test]
    async fn tells_the_kinds_apart() {
        let mcp = serve(Router::new().route(
            "/mcp",
            post(|| async {
                Json(json!({"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": "2025-06-18", "capabilities": {}, "serverInfo": {"name": "notes", "version": "1"}}}))
            }),
        ))
        .await;
        let d = detect(&format!("{mcp}/mcp")).await;
        assert_eq!((d.kind.as_str(), d.auth.as_str(), d.server_name.as_deref()), ("mcp-http", "none", Some("notes")));

        let oauth_base = serve(Router::new()).await;
        let resource = format!("{oauth_base}/as");
        let protected = serve(
            Router::new()
                .route(
                    "/mcp",
                    post(|| async {
                        let mut h = HeaderMap::new();
                        h.insert(
                            "www-authenticate",
                            r#"Bearer resource_metadata="/.well-known/oauth-protected-resource/mcp""#.parse().unwrap(),
                        );
                        (StatusCode::UNAUTHORIZED, h)
                    }),
                )
                .route(
                    "/.well-known/oauth-protected-resource/mcp",
                    get(move || {
                        let r = resource.clone();
                        async move {
                            Json(json!({"resource": "x", "authorization_servers": [r], "scopes_supported": ["mcp"]}))
                        }
                    }),
                ),
        )
        .await;
        let d = detect(&format!("{protected}/mcp")).await;
        assert_eq!((d.kind.as_str(), d.auth.as_str()), ("mcp-http", "oauth"));
        assert_eq!(d.authorization_servers, [format!("{oauth_base}/as")]);
        assert_eq!((d.scopes, d.resource.as_deref()), (vec!["mcp".to_string()], Some("x")));

        let token = serve(Router::new().route("/mcp", post(|| async { StatusCode::UNAUTHORIZED }))).await;
        assert_eq!(detect(&format!("{token}/mcp")).await.auth, "token");

        // MCP 2025-03-26: no resource metadata, the server's own origin is the authorization server.
        let legacy = serve(Router::new().route("/mcp", post(|| async { StatusCode::UNAUTHORIZED })).route(
            "/.well-known/oauth-authorization-server",
            get(|| async { Json(json!({"authorization_endpoint": "x", "token_endpoint": "y"})) }),
        ))
        .await;
        let d = detect(&format!("{legacy}/mcp")).await;
        assert_eq!((d.auth.as_str(), d.authorization_servers, d.resource), ("oauth", vec![legacy.clone()], None));

        let api = serve(Router::new().route(
            "/openapi.json",
            get(|| async {
                Json(json!({"openapi": "3.0.0", "info": {"title": "Pets"}, "servers": [{"url": "/v2"}], "paths": {}}))
            }),
        ))
        .await;
        let d = detect(&format!("{api}/")).await;
        assert_eq!((d.kind.as_str(), d.server_name.as_deref()), ("openapi", Some("Pets")));
        assert_eq!(d.upstream["openapi"]["base_url"], format!("{api}/v2"));

        // Like Google's: discovery works without a sign-in, tools need one, and the
        // authorization server registers no clients.
        let idp = serve(Router::new().route(
            "/.well-known/oauth-authorization-server",
            get(|| async { Json(json!({"authorization_endpoint": "a", "token_endpoint": "t"})) }),
        ))
        .await;
        let google_like = serve(
            Router::new()
                .route(
                    "/mcp/v1",
                    post(|| async {
                        Json(json!({"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": "2025-06-18", "capabilities": {}, "serverInfo": {"name": "StatelessServer", "version": "1"}}}))
                    }),
                )
                .route(
                    "/.well-known/oauth-protected-resource/mcp/v1",
                    get(move || {
                        let idp = idp.clone();
                        async move { Json(json!({"resource": "r", "authorization_servers": [idp], "scopes_supported": ["mail"]})) }
                    }),
                ),
        )
        .await;
        let d = detect(&format!("{google_like}/mcp/v1")).await;
        assert_eq!((d.kind.as_str(), d.auth.as_str(), d.dynamic_registration), ("mcp-http", "oauth", Some(false)));
        assert_eq!((d.scopes, d.server_name.as_deref()), (vec!["mail".to_string()], Some("StatelessServer")));

        let nothing = serve(Router::new()).await;
        assert_eq!(detect(&nothing).await.kind, "unknown");
    }

    #[tokio::test]
    async fn commands_are_split_and_started() {
        let d = detect("/bin/echo not-mcp").await;
        assert_eq!(d.kind, "stdio");
        assert_eq!(d.upstream["args"], json!(["not-mcp"]));
        assert!(d.detail.contains("did not start"), "{}", d.detail);
        assert_eq!(split(r#"npx -y "@scope/pkg name" --flag='a b'"#), ["npx", "-y", "@scope/pkg name", "--flag=a b"]);
    }

    #[test]
    fn challenge_parameters_are_read() {
        assert_eq!(
            param(r#"Bearer error="x", resource_metadata="https://h/m""#, "resource_metadata").as_deref(),
            Some("https://h/m")
        );
        assert_eq!(
            param("Bearer resource_metadata=https://h/m, x=1", "resource_metadata").as_deref(),
            Some("https://h/m")
        );
    }

    #[tokio::test]
    async fn an_install_line_is_not_a_server_and_a_crash_shows_its_output() {
        let installs = [
            "cargo install foo",
            "cargo add foo",
            "npm install x",
            "npm i x",
            "NPM add x",
            "pnpm add x",
            "pnpm install x",
            "yarn add x",
            "pip install x",
            "pip3 install x",
            "uv pip install x",
            "go install x@latest",
            "brew install x",
            "apt install x",
            "apt-get install x",
            "sudo apt install x",
            "$ sudo cargo install x",
            "$ npm install x",
        ];
        for line in installs {
            let found = detect(line).await;
            assert_eq!(found.kind, "unknown", "{line}");
            assert!(
                found.detail.starts_with("that installs a program; it does not run one"),
                "{line}: {}",
                found.detail
            );
        }
        for line in ["npx -y x", "uvx x", "cargo run", "npm run x", "uv run x", "pip list", "go run x", "yarn start"] {
            assert!(!super::installs_a_program(line), "{line}");
        }
        let found = detect(r#"sh -c "echo 'boom: no such thing' >&2; exit 3""#).await;
        assert_eq!(found.kind, "stdio");
        assert!(
            found.detail.contains("Fill in the variables it needs in the form below and press Add"),
            "{}",
            found.detail
        );
        assert!(found.detail.contains("Its output:\nboom: no such thing"), "{}", found.detail);
    }
}
