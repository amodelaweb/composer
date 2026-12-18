//! The ports Composer extensions implement. A protocol driver turns a manifest's `upstream:`
//! section into a session that lists and calls tools; Composer owns everything around it:
//! authorization, validation, approvals, budgets and the audit trail. A driver never sees a
//! secret store, only what `Setup` gives it.

pub mod driver;
pub mod oauth;
pub mod output;

use serde::Serialize;
use serde_json::Value;

pub use driver::{Asker, ChildEnv, Config, Connected, Driver, Failure, Files, Net, Session, Setup};
pub use output::Output;

/// The MCP events extension (`events/poll`, `events/stream`).
pub const EVENTS_EXTENSION: &str = "io.modelcontextprotocol/events";

/// Files pass between tools by id, never as bytes in a script. A driver hands one to Composer
/// by writing it into [`outbox`] and returning `{"$file": "<path>", ...}`; Composer keeps the
/// file in its file store and gives the script `{id, name, mime, size, ...}` in its place. A
/// parameter whose schema has `"format": "blob"` takes such an id; the driver gets a local path.
pub const FILE_KEY: &str = "$file";
pub const BLOB_FORMAT: &str = "blob";

/// The folder drivers write returned files into: `COMPOSER_OUTBOX`, else `<tmp>/composer-outbox`.
/// Composer takes `$file` paths from here only, so a result cannot name any other file.
pub fn outbox() -> std::path::PathBuf {
    std::env::var_os("COMPOSER_OUTBOX")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join("composer-outbox"))
}

/// A fresh, unguessable path in [`outbox`] (created, only this user may enter it).
pub fn outbox_file() -> std::io::Result<std::path::PathBuf> {
    outbox_file_in(&outbox())
}

/// A fresh, unguessable path in `dir`, a plugin's own outbox (created, only this user may enter it).
pub fn outbox_file_in(dir: &std::path::Path) -> std::io::Result<std::path::PathBuf> {
    use std::{io::Read, os::unix::fs::PermissionsExt};
    std::fs::create_dir_all(dir)?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    let mut buf = [0u8; 16];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut buf)?;
    Ok(dir.join(buf.iter().map(|b| format!("{b:02x}")).collect::<String>()))
}

/// A question for the human, with the JSON Schema of the answer wanted.
#[derive(Debug, Clone)]
pub struct Question {
    pub message: String,
    pub schema: Value,
}

/// The human's reply: action is accept, decline or cancel; `unavailable` when no host can ask.
#[derive(Debug, Clone)]
pub struct Answer {
    pub action: String,
    pub content: Option<Value>,
}

impl Answer {
    pub fn unavailable() -> Self {
        Self { action: "unavailable".into(), content: None }
    }
}

/// Blocks until the human answers. Runs on a blocking thread.
pub type AskFn = dyn Fn(Question) -> Answer + Send + Sync;

/// What a URL or command turned out to be, for the admin page's "add a server".
#[derive(Debug, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct Detected {
    /// `mcp-http`, `mcp-sse`, `openapi`, `stdio` or `unknown`.
    pub kind: String,
    /// `none`, `oauth` (sign in through the server's authorization server) or `token`.
    pub auth: String,
    /// The `upstream:` section for the manifest.
    pub upstream: Value,
    /// Name the server reports, to suggest a plugin name.
    pub server_name: Option<String>,
    /// For `oauth`: the authorization servers the resource names (RFC 9728).
    pub authorization_servers: Vec<String>,
    /// For `oauth`: the scopes and resource identifier the server advertises.
    pub scopes: Vec<String>,
    pub resource: Option<String>,
    /// For `oauth`: whether the authorization server registers clients itself. When it does
    /// not (Google), the human creates a client and enters its id.
    pub dynamic_registration: Option<bool>,
    /// For stdio: tools listed by a test start, or why it failed.
    pub tools: Option<usize>,
    pub detail: String,
}
