//! Drivers: one per protocol. A driver reads its part of a manifest's `upstream:` section,
//! connects, and lists tools; the session it returns runs them. The registry knows no protocol:
//! it picks the one driver that accepts an upstream and talks to the session.

use std::{
    ffi::{OsStr, OsString},
    path::PathBuf,
    sync::Arc,
};

use futures::future::BoxFuture;
use rmcp::model::Tool;
use serde_json::{Map, Value};

use crate::{AskFn, Detected};

/// A manifest's `upstream:` keys other than the shared ones (`token_env`, `oauth`, `env`, `timeout`).
pub type Config = Map<String, Value>;

/// Child processes get only this: PATH, HOME, TMPDIR and the variables the manifest names.
pub type ChildEnv = Arc<dyn Fn() -> Vec<(String, OsString)> + Send + Sync>;

/// How a plugin reaches the network. Its child processes start behind `prefix`, an OS jail in
/// which the only way out is the Composer's egress proxy, named in `env`; in-process HTTP goes
/// through `http`, which uses the same proxy. The proxy lets through only the hosts the plugin
/// may reach, and records them.
#[derive(Clone, Debug)]
pub struct Net {
    pub prefix: Vec<OsString>,
    pub env: Vec<(String, OsString)>,
    pub http: reqwest::Client,
    /// Where its children start: the Composer's own folder is hidden from them.
    pub cwd: Option<PathBuf>,
}

impl Net {
    /// No jail and no proxy: for tests and for tools run by hand.
    pub fn open() -> Self {
        Self { prefix: vec![], env: vec![], http: reqwest::Client::new(), cwd: None }
    }

    /// `program` as a child of this plugin: inside the jail, with an empty environment but for
    /// the proxy settings. Add the plugin's own variables with `envs`.
    pub fn command(&self, program: impl AsRef<OsStr>) -> tokio::process::Command {
        let mut c = match self.prefix.split_first() {
            Some((jail, rest)) => {
                let mut c = tokio::process::Command::new(jail);
                c.args(rest).arg(program.as_ref());
                c
            }
            None => tokio::process::Command::new(program.as_ref()),
        };
        c.env_clear().envs(self.env.iter().map(|(k, v)| (k, v)));
        if let Some(dir) = &self.cwd {
            c.current_dir(dir);
        }
        c
    }
}

/// The files a plugin carries (adapters, OpenAPI documents), by path inside the plugin.
pub trait Files: Send + Sync {
    fn read(&self, rel: &str) -> anyhow::Result<String>;
}

/// Who answers an upstream's questions (elicitation) for the calls running now, if anyone.
pub trait Asker: Send + Sync {
    fn current(&self) -> Option<Arc<AskFn>>;
}

/// What the registry hands a driver to connect with.
pub struct Setup<'a> {
    /// The plugin's name, shown to the human beside any question its upstream asks.
    pub plugin: &'a str,
    pub files: &'a dyn Files,
    /// Bearer token from `token_env` or `oauth`, if the upstream has one.
    pub token: Option<String>,
    /// Read at each start of a child, so a changed secret applies without a reconnect.
    pub env: ChildEnv,
    /// Routes an upstream's questions to the human of the calls in flight.
    pub asker: Arc<dyn Asker>,
    /// How long one call may take.
    pub call_timeout: std::time::Duration,
    /// Its way to the network: child processes and HTTP clients.
    pub net: Net,
    /// Where a stdio child's stderr and the start's outcome are kept.
    pub output: Arc<crate::Output>,
}

pub struct Connected {
    pub session: Box<dyn Session>,
    pub tools: Vec<Tool>,
    /// The version the upstream reports, if any (scripts may pin a major version).
    pub version: Option<String>,
}

pub enum Failure {
    /// The connection is broken; reconnect before the next call.
    Transport(String),
    /// The upstream answered with an error, or did not answer in time.
    Upstream(String),
    /// A JSON-RPC error, code kept (custom requests).
    Rpc(i32, String),
}

pub trait Driver: Send + Sync {
    /// Whether this driver serves an upstream with these keys. Exactly one may.
    fn accepts(&self, config: &Config) -> bool;
    /// How the admin page names the upstream, e.g. `mcp-http`.
    fn kind(&self, config: &Config) -> &'static str;
    /// One line for a human reviewing a plugin before it is installed.
    fn describe(&self, config: &Config) -> String;
    fn connect<'a>(&'a self, config: &'a Config, setup: Setup<'a>) -> BoxFuture<'a, anyhow::Result<Connected>>;
    /// What `input` (a URL or a command) is, if this driver can tell. A command it runs to find
    /// out starts through `net`, like any plugin's.
    fn probe<'a>(&'a self, input: &'a str, net: &'a Net) -> BoxFuture<'a, Option<Detected>>;
}

pub trait Session: Send + Sync {
    fn invoke<'a>(&'a self, tool: &'a str, args: Value) -> BoxFuture<'a, Result<Value, Failure>>;
    /// A request outside the core protocol (`events/poll`).
    fn custom<'a>(&'a self, method: &'a str, _params: Value) -> BoxFuture<'a, Result<Value, Failure>> {
        Box::pin(async move { Err(Failure::Rpc(-32601, format!("{method}: not an MCP server"))) })
    }
    /// Ends the connection; calls still running on it fail.
    fn close(&self) {}
}
