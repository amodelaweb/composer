//! Drivers: one per protocol. A driver reads its part of a manifest's `upstream:` section,
//! connects, and lists tools; the session it returns runs them. The registry knows no protocol:
//! it picks the one driver that accepts an upstream and talks to the session.

use std::{ffi::OsString, path::Path, sync::Arc};

use futures::future::BoxFuture;
use rmcp::model::Tool;
use serde_json::{Map, Value};

use super::{Forwarder, detect::Detected};

/// A manifest's `upstream:` keys other than the shared ones (`token_env`, `oauth`, `env`, `timeout`).
pub type Config = Map<String, Value>;

/// Child processes get only this: PATH, HOME, TMPDIR and the variables the manifest names.
pub type ChildEnv = Arc<dyn Fn() -> Vec<(String, OsString)> + Send + Sync>;

/// What the registry hands a driver to connect with.
pub struct Setup<'a> {
    pub dir: &'a Path,
    /// Bearer token from `token_env` or `oauth`, if the upstream has one.
    pub token: Option<String>,
    /// Read at each start of a child, so a changed secret applies without a reconnect.
    pub env: ChildEnv,
    /// Routes an upstream's questions to the human of the calls in flight.
    pub forwarder: Forwarder,
    /// How long one call may take.
    pub call_timeout: std::time::Duration,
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
    /// What `input` (a URL or a command) is, if this driver can tell.
    fn probe<'a>(&'a self, input: &'a str) -> BoxFuture<'a, Option<Detected>>;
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

/// Built-in drivers, in the order detection tries them.
pub fn all() -> [&'static dyn Driver; 3] {
    [&super::mcp::Mcp, &super::openapi::OpenApi, &super::cli::Cli]
}

/// The driver for an upstream section.
pub fn for_config(config: &Config) -> anyhow::Result<&'static dyn Driver> {
    let mut accepting = all().into_iter().filter(|d| d.accepts(config));
    match (accepting.next(), accepting.next()) {
        (Some(d), None) => Ok(d),
        _ => anyhow::bail!("upstream needs exactly one of url, command, openapi or cli"),
    }
}
