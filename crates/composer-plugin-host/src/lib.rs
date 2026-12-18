//! The extension host: starts each extension listed in `extensions/*.yaml`, speaks
//! `composer.plugins.v1` to it over a Unix socket, and offers its drivers to the registry like
//! built-in ones. An extension that exits is started again; connections opened on the old
//! process report a broken transport, so the registry reconnects them on their next call.
//!
//! An extension is code the administrator installs, and it runs with this server's user. It
//! gets an empty environment besides PATH, HOME, TMPDIR and its socket, and only the token and
//! configuration of the plugins that use its drivers, never the secret store.

use std::{
    path::{Path, PathBuf},
    process::Stdio,
    sync::Arc,
    time::Duration,
};

use anyhow::{Context as _, bail};
use composer_sdk::{Config, Connected, Detected, Driver, Failure, Session, Setup};
use futures::future::BoxFuture;
use hyper_util::rt::TokioIo;
use rmcp::model::Tool;
use serde::Deserialize;
use serde_json::{Map, Value};
use tokio::{net::UnixStream, process::Child, sync::RwLock};
use tonic::transport::{Channel, Endpoint};

pub mod v1 {
    tonic::include_proto!("composer.plugins.v1");
}

use v1::{
    CloseRequest, ConnectRequest, DriverInfo, HandshakeRequest, HandshakeResponse, InvokeRequest,
    extension_client::ExtensionClient, invoke_response::Outcome,
};

/// The API versions this host speaks.
pub const PROTOCOL: &str = "v1";
const START_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_BACKOFF: Duration = Duration::from_secs(60);
const BASE_ENV: [&str; 3] = ["PATH", "HOME", "TMPDIR"];
/// Keys the built-in drivers serve; an extension may not take them.
const BUILT_IN_KEYS: [&str; 4] = ["url", "command", "openapi", "cli"];

/// `extensions/<name>.yaml`: the program to start. A relative `command` is found beside the file.
#[derive(Debug, Clone, Deserialize)]
pub struct Spec {
    pub name: String,
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
}

/// Every extension file in `dir`, with the folder relative commands start from, and one error
/// line per file that could not be read.
pub fn load(dir: &Path) -> (Vec<(Spec, PathBuf)>, Vec<String>) {
    let (mut out, mut errors) = (Vec::new(), Vec::new());
    let mut paths: Vec<PathBuf> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|e| e == "yaml" || e == "yml"))
        .collect();
    paths.sort();
    for path in paths {
        match std::fs::read_to_string(&path)
            .map_err(anyhow::Error::from)
            .and_then(|t| Ok(serde_norway::from_str::<Spec>(&t)?))
        {
            Ok(spec) => out.push((spec, dir.to_path_buf())),
            Err(e) => errors.push(format!("{}: {e:#}", path.display())),
        }
    }
    (out, errors)
}

/// Starts every extension in `dir` and returns the drivers they offer, and one error line per
/// extension that did not start or offered a driver it may not.
pub async fn start_all(dir: &Path) -> (Vec<Arc<dyn Driver>>, Vec<String>) {
    let (specs, mut errors) = load(dir);
    let mut drivers: Vec<Arc<dyn Driver>> = Vec::new();
    let mut taken: Vec<String> = Vec::new();
    for (spec, base) in specs {
        match Extension::start(spec.clone(), &base).await {
            Ok((ext, infos)) => {
                for info in infos {
                    if BUILT_IN_KEYS.contains(&info.config_key.as_str()) || taken.contains(&info.config_key) {
                        errors.push(format!(
                            "{}: driver {} wants `{}`, which is taken",
                            spec.name, info.id, info.config_key
                        ));
                        continue;
                    }
                    taken.push(info.config_key.clone());
                    tracing::info!(
                        "extension {} ({}): driver {} for `{}`",
                        spec.name,
                        ext.id,
                        info.id,
                        info.config_key
                    );
                    drivers.push(Arc::new(Proxy::new(ext.clone(), info)));
                }
            }
            Err(e) => errors.push(format!("{}: {e:#}", spec.name)),
        }
    }
    (drivers, errors)
}

#[derive(Clone)]
struct Link {
    client: ExtensionClient<Channel>,
    /// Which start of the process this is; a connection made on an older one is gone.
    generation: u64,
}

pub struct Extension {
    pub name: String,
    pub id: String,
    link: RwLock<Link>,
}

impl Extension {
    /// Starts the process, checks its handshake, and keeps it running.
    async fn start(spec: Spec, base: &Path) -> anyhow::Result<(Arc<Self>, Vec<DriverInfo>)> {
        let program = if Path::new(&spec.command).is_relative() && spec.command.contains('/') {
            base.join(&spec.command)
        } else {
            PathBuf::from(&spec.command)
        };
        let (child, client, hello, socket_dir) = spawn(&program, &spec.args).await?;
        let ext = Arc::new(Self {
            name: spec.name.clone(),
            id: hello.extension_id.clone(),
            link: RwLock::new(Link { client, generation: 0 }),
        });
        let ids: Vec<String> = hello.drivers.iter().map(|d| d.id.clone()).collect();
        tokio::spawn(supervise(ext.clone(), program, spec.args, child, socket_dir, ids));
        Ok((ext, hello.drivers))
    }
}

/// Waits for the process to end and starts it again, backing off while it keeps failing.
async fn supervise(
    ext: Arc<Extension>,
    program: PathBuf,
    args: Vec<String>,
    mut child: Child,
    mut dir: PathBuf,
    ids: Vec<String>,
) {
    loop {
        let status = child.wait().await;
        tracing::warn!("extension {} stopped ({status:?}); starting it again", ext.name);
        let _ = std::fs::remove_dir_all(&dir);
        let mut wait = Duration::from_millis(200);
        loop {
            tokio::time::sleep(wait).await;
            match spawn(&program, &args).await {
                Ok((c, client, hello, d)) => {
                    let now: Vec<String> = hello.drivers.iter().map(|d| d.id.clone()).collect();
                    if now != ids {
                        tracing::error!(
                            "extension {} came back with drivers {now:?}, not {ids:?}; restart Composer to use them",
                            ext.name
                        );
                    }
                    let mut link = ext.link.write().await;
                    *link = Link { client, generation: link.generation + 1 };
                    (child, dir) = (c, d);
                    break;
                }
                Err(e) => {
                    tracing::warn!("extension {}: {e:#}", ext.name);
                    wait = (wait * 2).min(MAX_BACKOFF);
                }
            }
        }
    }
}

/// Starts `program` with its socket and handshakes with it.
async fn spawn(
    program: &Path,
    args: &[String],
) -> anyhow::Result<(Child, ExtensionClient<Channel>, HandshakeResponse, PathBuf)> {
    let name = format!("composer-ext-{}-{}", std::process::id(), nanos());
    // Unix socket paths are capped near 104 bytes (macOS); a deep TMPDIR would not fit.
    let base = std::env::temp_dir();
    let base = if base.join(&name).join("s").as_os_str().len() > 100 { PathBuf::from("/tmp") } else { base };
    let dir = base.join(name);
    std::fs::create_dir_all(&dir)?;
    // Only this user may reach the socket.
    std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
    let socket = dir.join("s");
    let mut cmd = tokio::process::Command::new(program);
    cmd.args(args)
        .env_clear()
        .envs(BASE_ENV.iter().filter_map(|k| std::env::var_os(k).map(|v| (k.to_string(), v))))
        .env("COMPOSER_PLUGIN_SOCKET", &socket)
        // Where the extension writes files it returns (`$file`).
        .env("COMPOSER_OUTBOX", composer_sdk::outbox())
        .stdin(Stdio::null())
        .kill_on_drop(true);
    let mut child = cmd.spawn().with_context(|| format!("starting {}", program.display()))?;

    let deadline = tokio::time::Instant::now() + START_TIMEOUT;
    let channel = loop {
        if let Some(status) = child.try_wait()? {
            bail!("{} exited before it listened ({status})", program.display());
        }
        let path = socket.clone();
        let attempt = Endpoint::from_static("http://extension")
            .connect_with_connector(tower::service_fn(move |_| {
                let path = path.clone();
                async move { Ok::<_, std::io::Error>(TokioIo::new(UnixStream::connect(path).await?)) }
            }))
            .await;
        match attempt {
            Ok(c) => break c,
            Err(_) if tokio::time::Instant::now() < deadline => tokio::time::sleep(Duration::from_millis(50)).await,
            Err(e) => bail!("{} did not listen on its socket in {}s: {e}", program.display(), START_TIMEOUT.as_secs()),
        }
    };
    let mut client = ExtensionClient::new(channel);
    let hello = tokio::time::timeout(
        START_TIMEOUT,
        client.handshake(HandshakeRequest { protocol_versions: vec![PROTOCOL.into()] }),
    )
    .await
    .context("handshake timed out")?
    .map_err(|s| anyhow::anyhow!("handshake refused: {}", s.message()))?
    .into_inner();
    if hello.protocol_version != PROTOCOL {
        bail!("speaks {:?}; this Composer speaks {PROTOCOL}", hello.protocol_version);
    }
    Ok((child, client, hello, dir))
}

fn nanos() -> u128 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0)
}

/// One driver of an extension, used by the registry like a built-in one.
struct Proxy {
    ext: Arc<Extension>,
    info: DriverInfo,
    /// The driver id, kept for the life of the process (`Driver::kind` returns a static str).
    kind: &'static str,
}

impl Proxy {
    fn new(ext: Arc<Extension>, info: DriverInfo) -> Self {
        let kind = Box::leak(info.id.clone().into_boxed_str());
        Self { ext, info, kind }
    }
}

impl Driver for Proxy {
    fn accepts(&self, config: &Config) -> bool {
        config.contains_key(&self.info.config_key)
    }

    fn kind(&self, _: &Config) -> &'static str {
        self.kind
    }

    fn describe(&self, _: &Config) -> String {
        format!("{} (extension {})", self.info.description, self.ext.id)
    }

    fn connect<'a>(&'a self, config: &'a Config, setup: Setup<'a>) -> BoxFuture<'a, anyhow::Result<Connected>> {
        Box::pin(async move {
            let link = self.ext.link.read().await.clone();
            let req = ConnectRequest {
                driver_id: self.info.id.clone(),
                plugin: setup.plugin.into(),
                config_json: serde_json::to_vec(config)?,
                token: setup.token.clone(),
            };
            let res = tokio::time::timeout(CONNECT_TIMEOUT, link.client.clone().connect(req))
                .await
                .context("extension timed out")?
                .map_err(|s| anyhow::anyhow!("extension {}: {}", self.ext.name, s.message()))?
                .into_inner();
            let tools = res.tools.into_iter().map(tool).collect::<anyhow::Result<Vec<_>>>()?;
            let session = ProxySession {
                ext: self.ext.clone(),
                generation: link.generation,
                id: res.connection_id,
                timeout: setup.call_timeout,
            };
            Ok(Connected { session: Box::new(session), tools, version: res.version })
        })
    }

    fn probe<'a>(&'a self, _: &'a str, _: &'a composer_sdk::Net) -> BoxFuture<'a, Option<Detected>> {
        Box::pin(async { None })
    }
}

fn tool(t: v1::Tool) -> anyhow::Result<Tool> {
    let schema = |bytes: &[u8]| -> anyhow::Result<Arc<Map<String, Value>>> {
        Ok(Arc::new(
            serde_json::from_slice(bytes).with_context(|| format!("tool {}: schema is not a JSON object", t.name))?,
        ))
    };
    let mut out = Tool::new(t.name.clone(), t.description.clone(), schema(&t.input_schema_json)?);
    if let Some(output) = &t.output_schema_json {
        out.output_schema = Some(schema(output)?);
    }
    Ok(out)
}

struct ProxySession {
    ext: Arc<Extension>,
    generation: u64,
    id: String,
    timeout: Duration,
}

impl Session for ProxySession {
    fn invoke<'a>(&'a self, tool: &'a str, args: Value) -> BoxFuture<'a, Result<Value, Failure>> {
        Box::pin(async move {
            let link = self.ext.link.read().await.clone();
            if link.generation != self.generation {
                return Err(Failure::Transport(format!("extension {} restarted", self.ext.name)));
            }
            let args_json = serde_json::to_vec(&args).map_err(|e| Failure::Upstream(e.to_string()))?;
            let req = InvokeRequest { connection_id: self.id.clone(), tool: tool.into(), args_json };
            let res = match tokio::time::timeout(self.timeout, link.client.clone().invoke(req)).await {
                Err(_) => return Err(Failure::Upstream(format!("timed out after {}s", self.timeout.as_secs()))),
                Ok(Err(s)) if s.code() == tonic::Code::Unavailable => {
                    return Err(Failure::Transport(format!("extension {}: {}", self.ext.name, s.message())));
                }
                Ok(Err(s)) => return Err(Failure::Upstream(s.message().to_string())),
                Ok(Ok(r)) => r.into_inner(),
            };
            match res.outcome {
                Some(Outcome::ResultJson(bytes)) => {
                    serde_json::from_slice(&bytes).map_err(|e| Failure::Upstream(format!("result is not JSON: {e}")))
                }
                Some(Outcome::Error(e)) if e.kind() == v1::error::Kind::Transport => Err(Failure::Transport(e.message)),
                Some(Outcome::Error(e)) => Err(Failure::Upstream(e.message)),
                None => Err(Failure::Upstream("the extension answered nothing".into())),
            }
        })
    }

    fn close(&self) {
        let (ext, id) = (self.ext.clone(), self.id.clone());
        tokio::spawn(async move {
            let link = ext.link.read().await.clone();
            let _ = link.client.clone().close(CloseRequest { connection_id: id }).await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::start_all;

    #[tokio::test]
    async fn bad_files_and_programs_are_reported_not_fatal() {
        let dir = std::env::temp_dir().join(format!("composer-host-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("broken.yaml"), "name: [nope").unwrap();
        std::fs::write(dir.join("missing.yaml"), "name: missing\ncommand: ./not-there\n").unwrap();
        std::fs::write(dir.join("quits.yaml"), "name: quits\ncommand: /bin/sh\nargs: [-c, 'exit 4']\n").unwrap();
        let (drivers, problems) = start_all(&dir).await;
        assert!(drivers.is_empty());
        assert_eq!(problems.len(), 3, "{problems:?}");
        assert!(problems.iter().any(|p| p.starts_with("missing: starting")), "{problems:?}");
        assert!(problems.iter().any(|p| p.contains("exited before it listened")), "{problems:?}");
        std::fs::remove_dir_all(dir).unwrap();
    }
}
