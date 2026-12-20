//! Files the Composer keeps for a caller, so bytes never travel through the model: an agent
//! asks for an upload URL and pushes the file with `curl -T`; a script puts an email's attachment
//! in the store; the agent later reads its text or downloads it by a URL that streams from disk.
//!
//! Bytes live under `COMPOSER_FILES` (`<id>.bin`, metadata in `<id>.json`). A file has a scope:
//! `session` (the MCP session that made it, hours), `user` (its owner, days; the default) or
//! `workspace` (every member, until deleted). Up- and download URLs are capabilities: a random
//! token that expires, so the front door's bearer is not needed to use one.
//!
//! shortcut: metadata sidecars and an in-memory ticket table, one instance; move them to the
//! store when the Composer runs as several replicas.

use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

use axum::{
    Json,
    body::{Body, Bytes},
    extract::{DefaultBodyLimit, Path, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use base64::Engine as _;
use futures::StreamExt as _;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

pub const VERBS: [&str; 9] = ["uploadUrl", "put", "fetch", "list", "get", "delete", "downloadUrl", "text", "read"];
/// `putTo` is offered only when `COMPOSER_FILES_PUT_HOSTS` names where files may be sent.
pub const PUT_TO: &str = "putTo";

/// What `files.read` hands back inline; bigger files go by `downloadUrl`, `text` or `putTo`.
const READ_MAX: u64 = 1024 * 1024;
const TICKET_MINUTES: u64 = 15;

#[derive(Debug, Clone)]
pub struct Config {
    /// Largest file taken whole (in memory, or read as text); bigger ones may only stream.
    pub max_bytes: u64,
    /// Largest streamed file (upload URL, fetch, a tool's outbox). Past `max_bytes` it is a
    /// transfer, not storage: it is deleted `large_ttl_minutes` after it arrives.
    pub large_bytes: u64,
    pub large_ttl_minutes: u64,
    /// Per owner, over all their live files.
    pub quota_bytes: u64,
    /// Hosts `files.putTo` may send to: `bucket.s3.amazonaws.com` or `*.s3.amazonaws.com`.
    pub put_hosts: Vec<String>,
}

impl Config {
    pub fn from_env() -> Self {
        let mb = |var: &str, default: u64| {
            std::env::var(var).ok().and_then(|v| v.parse::<u64>().ok()).unwrap_or(default) * 1024 * 1024
        };
        let max_bytes = mb("COMPOSER_FILE_MAX_MB", 50);
        Self {
            max_bytes,
            large_bytes: mb("COMPOSER_LARGE_FILE_MAX_MB", 5 * 1024).max(max_bytes),
            large_ttl_minutes: std::env::var("COMPOSER_LARGE_FILE_TTL_HOURS")
                .ok()
                .and_then(|v| v.parse::<u64>().ok())
                .filter(|h| *h > 0)
                .unwrap_or(10)
                * 60,
            quota_bytes: mb("COMPOSER_FILES_QUOTA_MB", 1024),
            put_hosts: std::env::var("COMPOSER_FILES_PUT_HOSTS")
                .unwrap_or_default()
                .split(',')
                .map(|h| h.trim().to_ascii_lowercase())
                .filter(|h| !h.is_empty())
                .collect(),
        }
    }
}

/// Who is asking: files are checked against this on every read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Who {
    pub workspace: String,
    pub owner: String,
    /// The MCP session of the call; none for scheduled runs.
    pub session: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    Session,
    User,
    Workspace,
}

impl Scope {
    fn parse(v: &Value) -> Result<Self, String> {
        match v.as_str() {
            None | Some("user") => Ok(Scope::User),
            Some("session") => Ok(Scope::Session),
            Some("workspace") => Ok(Scope::Workspace),
            Some(o) => Err(format!("scope must be session, user or workspace, not {o:?}")),
        }
    }

    /// Default and longest lifetime in minutes; a workspace file lives until deleted.
    fn lifetime(self) -> (Option<u64>, Option<u64>) {
        match self {
            Scope::Session => (Some(4 * 60), Some(24 * 60)),
            Scope::User => (Some(7 * 24 * 60), Some(30 * 24 * 60)),
            Scope::Workspace => (None, None),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Meta {
    pub id: String,
    pub workspace: String,
    pub owner: String,
    pub scope: Scope,
    pub session: Option<String>,
    pub name: String,
    pub mime: String,
    pub size: u64,
    pub sha256: String,
    pub created_ms: u64,
    pub expires_ms: Option<u64>,
}

impl Meta {
    fn visible_to(&self, who: &Who) -> bool {
        if self.workspace != who.workspace || self.expires_ms.is_some_and(|e| e <= now_ms()) {
            return false;
        }
        match self.scope {
            Scope::Workspace => true,
            Scope::User => self.owner == who.owner,
            // Without an MCP session (the stateless protocol, a scheduled run) it is the owner's.
            Scope::Session => {
                self.owner == who.owner
                    && (self.session.is_none() || who.session.is_none() || self.session == who.session)
            }
        }
    }

    fn summary(&self) -> Value {
        json!({"id": self.id, "name": self.name, "mime": self.mime, "size": self.size, "sha256": self.sha256,
            "scope": self.scope, "createdAt": self.created_ms, "expiresAt": self.expires_ms})
    }
}

enum Grant {
    /// One upload into the file already named; `meta` has everything but size and hash.
    Upload(Meta),
    /// Downloads of a file, as many as the URL lives for.
    Download(String),
}

struct Ticket {
    expires_ms: u64,
    grant: Grant,
}

pub struct Files {
    dir: PathBuf,
    /// Where callers reach the Composer, e.g. `https://composer.example.com`.
    base: String,
    pub config: Config,
    tickets: Mutex<HashMap<String, Ticket>>,
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

fn random_hex(bytes: usize) -> Result<String, String> {
    use std::io::Read;
    let mut buf = vec![0u8; bytes];
    std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut buf)).map_err(|e| e.to_string())?;
    Ok(hex::encode(buf))
}

/// The file name alone: no directories, no control characters, at most 120 characters.
fn clean_name(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or("");
    let name: String = base.chars().filter(|c| !c.is_control()).take(120).collect();
    let name = name.trim().trim_start_matches('.').to_string();
    if name.is_empty() { "file".into() } else { name }
}

fn guess_mime(name: &str) -> &'static str {
    match name.rsplit('.').next().map(str::to_ascii_lowercase).as_deref() {
        Some("pdf") => "application/pdf",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("txt" | "md") => "text/plain",
        Some("csv") => "text/csv",
        Some("json") => "application/json",
        Some("html") => "text/html",
        Some("zip") => "application/zip",
        _ => "application/octet-stream",
    }
}

impl Files {
    pub fn new(dir: impl Into<PathBuf>, base: impl Into<String>, config: Config) -> Arc<Self> {
        let dir = dir.into();
        let _ = std::fs::create_dir_all(&dir);
        Arc::new(Self { dir, base: base.into().trim_end_matches('/').to_string(), config, tickets: Mutex::default() })
    }

    fn bin(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.bin"))
    }

    fn meta_path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.json"))
    }

    fn metas(&self) -> Vec<Meta> {
        let Ok(rd) = std::fs::read_dir(&self.dir) else { return vec![] };
        rd.filter_map(Result::ok)
            .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
            .filter_map(|e| serde_json::from_slice(&std::fs::read(e.path()).ok()?).ok())
            .collect()
    }

    /// The file `id` if `who` may see it.
    pub fn meta(&self, who: &Who, id: &str) -> Result<Meta, String> {
        if !id.starts_with("f_") || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return Err(format!("{id:?} is not a file id"));
        }
        let meta: Meta = std::fs::read(self.meta_path(id))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .ok_or_else(|| format!("no file {id}"))?;
        if meta.visible_to(who) { Ok(meta) } else { Err(format!("no file {id}")) }
    }

    pub fn list(&self, who: &Who) -> Vec<Meta> {
        let mut all: Vec<Meta> = self.metas().into_iter().filter(|m| m.visible_to(who)).collect();
        all.sort_by_key(|m| std::cmp::Reverse(m.created_ms));
        all
    }

    pub fn delete(&self, who: &Who, id: &str) -> Result<(), String> {
        let meta = self.meta(who, id)?;
        // A workspace file is shared to read, but only its owner removes it.
        if meta.scope == Scope::Workspace && meta.owner != who.owner {
            return Err(format!("file {id} belongs to {}", meta.owner));
        }
        self.remove(id);
        Ok(())
    }

    fn remove(&self, id: &str) {
        let _ = std::fs::remove_file(self.bin(id));
        let _ = std::fs::remove_file(self.meta_path(id));
    }

    /// Drops expired files and tickets and the leftovers of uploads that never finished.
    pub fn sweep(&self) {
        let now = now_ms();
        for m in self.metas().into_iter().filter(|m| m.expires_ms.is_some_and(|e| e <= now)) {
            self.remove(&m.id);
        }
        self.tickets.lock().expect("tickets lock").retain(|_, t| t.expires_ms > now);
        let stale = std::time::Duration::from_secs(3600);
        for e in std::fs::read_dir(&self.dir).into_iter().flatten().filter_map(Result::ok) {
            let old = e.metadata().and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok());
            if e.path().extension().is_some_and(|x| x == "part") && old.is_some_and(|a| a > stale) {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }

    /// A file to be written: its id, scope and lifetime fixed now, its size and hash on finish.
    fn plan(&self, who: &Who, name: &str, mime: Option<&str>, args: &Value) -> Result<Meta, String> {
        let scope = Scope::parse(&args["scope"])?;
        let (default, longest) = scope.lifetime();
        let minutes = match args.get("ttlMinutes").filter(|v| !v.is_null()) {
            Some(v) => Some(v.as_u64().filter(|m| *m > 0).ok_or("ttlMinutes must be a positive number")?),
            None => default,
        };
        let minutes = match (minutes, longest) {
            (Some(m), Some(max)) => Some(m.min(max)),
            (m, _) => m,
        };
        let name = clean_name(name);
        Ok(Meta {
            id: format!("f_{}", random_hex(12)?),
            workspace: who.workspace.clone(),
            owner: who.owner.clone(),
            scope,
            session: who.session.clone(),
            mime: mime.filter(|m| !m.is_empty()).unwrap_or_else(|| guess_mime(&name)).to_string(),
            name,
            size: 0,
            sha256: String::new(),
            created_ms: now_ms(),
            expires_ms: minutes.map(|m| now_ms() + m * 60_000),
        })
    }

    /// Records a finished file, unless it would put its owner over their quota.
    fn commit(&self, mut meta: Meta, size: u64, sha256: String) -> Result<Meta, String> {
        let used: u64 = self
            .metas()
            .iter()
            .filter(|m| {
                m.workspace == meta.workspace && m.owner == meta.owner && m.expires_ms.is_none_or(|e| e > now_ms())
            })
            .map(|m| m.size)
            .sum();
        if used + size > self.config.quota_bytes {
            self.remove(&meta.id);
            return Err(format!(
                "over the quota of {} MB for your files ({} MB used); delete some with files.delete",
                self.config.quota_bytes >> 20,
                used >> 20
            ));
        }
        if size > self.config.max_bytes {
            let last = meta.created_ms + self.config.large_ttl_minutes * 60_000;
            meta.expires_ms = Some(meta.expires_ms.map_or(last, |e| e.min(last)));
        }
        (meta.size, meta.sha256) = (size, sha256);
        std::fs::write(self.meta_path(&meta.id), serde_json::to_vec(&meta).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
        Ok(meta)
    }

    fn put_bytes(&self, who: &Who, name: &str, mime: Option<&str>, bytes: &[u8], args: &Value) -> Result<Meta, String> {
        if bytes.len() as u64 > self.config.max_bytes {
            return Err(format!("a file may be {} MB at most", self.config.max_bytes >> 20));
        }
        let meta = self.plan(who, name, mime, args)?;
        std::fs::write(self.bin(&meta.id), bytes).map_err(|e| e.to_string())?;
        self.commit(meta, bytes.len() as u64, hex::encode(Sha256::digest(bytes)))
    }

    /// Keeps the file a tool returned (`{"$file": path, name?, type?}`) for `who`, like
    /// `files.put`: the result then carries the file's id, name, mime, size and hash instead of
    /// the path. Only files written into one of `outboxes` are taken, so a result can never
    /// name any other file on the host.
    pub fn adopt(&self, who: &Who, result: Value, outboxes: &[PathBuf]) -> Result<Value, String> {
        let Value::Object(mut out) = result else { return Ok(result) };
        let Some(given) = out.remove(composer_sdk::FILE_KEY) else { return Ok(Value::Object(out)) };
        let file = PathBuf::from(given.as_str().ok_or("a returned file must be a path")?);
        let dirs: Vec<PathBuf> = outboxes.iter().filter_map(|d| d.canonicalize().ok()).collect();
        let file = file.canonicalize().map_err(|e| format!("returned file: {e}"))?;
        if !file.parent().is_some_and(|p| dirs.iter().any(|o| o == p)) || !file.is_file() {
            return Err("refused a returned file outside the outbox".into());
        }
        let size = std::fs::metadata(&file).map_err(|e| e.to_string())?.len();
        if size > self.config.large_bytes {
            let _ = std::fs::remove_file(&file);
            return Err(format!(
                "the returned file is over {} MB (COMPOSER_LARGE_FILE_MAX_MB)",
                self.config.large_bytes >> 20
            ));
        }
        let text = |k: &str| out.get(k).and_then(Value::as_str).map(str::to_string);
        let name =
            text("name").or_else(|| file.file_name().map(|n| n.to_string_lossy().into_owned())).unwrap_or_default();
        let meta = self.plan(who, &name, text("type").as_deref(), &json!({}))?;
        let (mut hash, mut buf) = (Sha256::new(), vec![0u8; 64 * 1024]);
        let mut reader = std::fs::File::open(&file).map_err(|e| e.to_string())?;
        loop {
            match std::io::Read::read(&mut reader, &mut buf).map_err(|e| e.to_string())? {
                0 => break,
                n => hash.update(&buf[..n]),
            }
        }
        let kept = self.bin(&meta.id);
        if std::fs::rename(&file, &kept).is_err() {
            // Another file system: copy, then drop the original.
            let copied = std::fs::copy(&file, &kept);
            let _ = std::fs::remove_file(&file);
            copied.map_err(|e| format!("keeping the returned file: {e}"))?;
        }
        let meta = self.commit(meta, size, hex::encode(hash.finalize()))?;
        out.remove("type");
        if let Value::Object(summary) = meta.summary() {
            out.extend(summary);
        }
        Ok(Value::Object(out))
    }

    /// Fills every `format: blob` argument (a file id, or an object with one) with the path of
    /// a copy of that file in `into`, the plugin's outbox, which a jailed plugin can see while
    /// the store is hidden from it. The copies are returned for the caller to remove.
    pub fn resolve(
        &self,
        who: &Who,
        schema: &serde_json::Map<String, Value>,
        args: &mut Value,
        into: &std::path::Path,
    ) -> Result<Vec<PathBuf>, String> {
        let mut copies = Vec::new();
        let Some(props) = schema.get("properties").and_then(Value::as_object) else { return Ok(copies) };
        for (key, prop) in props {
            if prop.get("format").and_then(Value::as_str) != Some(composer_sdk::BLOB_FORMAT) {
                continue;
            }
            let Some(v) = args.get_mut(key).filter(|v| !v.is_null()) else { continue };
            let id = v.get("id").unwrap_or(v).as_str().unwrap_or_default();
            let meta = self.meta(who, id).map_err(|e| format!("{key}: {e}; pass a file id from files.* or a tool"))?;
            let copy = composer_sdk::outbox_file_in(into).map_err(|e| format!("{key}: outbox: {e}"))?;
            if std::fs::hard_link(self.bin(&meta.id), &copy).is_err() {
                std::fs::copy(self.bin(&meta.id), &copy).map_err(|e| format!("{key}: copying the file: {e}"))?;
            }
            *v = json!(copy.to_string_lossy());
            copies.push(copy);
        }
        Ok(copies)
    }

    fn ticket(&self, grant: Grant, minutes: u64) -> Result<String, String> {
        let token = random_hex(24)?;
        let expires_ms = now_ms() + minutes * 60_000;
        self.tickets.lock().expect("tickets lock").insert(token.clone(), Ticket { expires_ms, grant });
        Ok(format!("{}/files/{token}", self.base))
    }

    fn put_allowed(&self, host: &str) -> bool {
        self.config.put_hosts.iter().any(|p| match p.strip_prefix("*.") {
            Some(suffix) => {
                host.len() > suffix.len() && host.ends_with(suffix) && host[..host.len() - suffix.len()].ends_with('.')
            }
            None => p == host,
        })
    }

    /// Runs one `files.<verb>` of a script.
    pub async fn call(&self, who: &Who, verb: &str, args: &Value) -> Result<Value, String> {
        let text = |k: &str| args[k].as_str().filter(|s| !s.is_empty());
        let id = || text("id").ok_or_else(|| format!("files.{verb}: `id` must be a string"));
        match verb {
            "uploadUrl" => {
                let meta = self.plan(
                    who,
                    text("name").ok_or("files.uploadUrl: `name` must be a string")?,
                    text("mime"),
                    args,
                )?;
                let (id, name) = (meta.id.clone(), meta.name.clone());
                let url = self.ticket(Grant::Upload(meta), TICKET_MINUTES)?;
                Ok(json!({"id": id, "url": url, "curl": format!("curl -fsS -T <path-to-file> '{url}'"),
                    "note": format!("PUT the bytes of {name} to the url within {TICKET_MINUTES} minutes; it works once. files.get({id:?}) then shows the file.")}))
            }
            "put" => {
                let bytes = match (text("base64"), args["text"].as_str()) {
                    (Some(b), _) => base64::engine::general_purpose::STANDARD
                        .decode(b.trim())
                        .map_err(|e| format!("files.put: `base64` is not base64 ({e})"))?,
                    (None, Some(t)) => t.as_bytes().to_vec(),
                    _ => return Err("files.put: give `base64` or `text`".into()),
                };
                let name = text("name").ok_or("files.put: `name` must be a string")?;
                Ok(self.put_bytes(who, name, text("mime"), &bytes, args)?.summary())
            }
            "fetch" => self.fetch(who, args).await,
            "list" => Ok(Value::Array(self.list(who).iter().map(Meta::summary).collect())),
            "get" => Ok(self.meta(who, id()?)?.summary()),
            "delete" => {
                self.delete(who, id()?)?;
                Ok(json!({"deleted": true}))
            }
            "downloadUrl" => {
                let meta = self.meta(who, id()?)?;
                let minutes = args["ttlMinutes"].as_u64().unwrap_or(TICKET_MINUTES).clamp(1, 24 * 60);
                let url = self.ticket(Grant::Download(meta.id.clone()), minutes)?;
                Ok(
                    json!({"url": url, "curl": format!("curl -fsS -o '{}' '{url}'", meta.name), "expiresInMinutes": minutes}),
                )
            }
            "text" => {
                let meta = self.meta(who, id()?)?;
                if meta.size > self.config.max_bytes {
                    return Err(format!("files.text: {} is too big to read as text; use downloadUrl", meta.name));
                }
                let max = args["maxChars"].as_u64().unwrap_or(20_000).clamp(1, 1_000_000) as usize;
                let path = self.bin(&meta.id);
                let bytes = tokio::fs::read(&path).await.map_err(|e| e.to_string())?;
                let pdf = bytes.starts_with(b"%PDF");
                let full = tokio::task::spawn_blocking(move || {
                    if pdf {
                        pdf_extract::extract_text_from_mem(&bytes).map_err(|e| format!("cannot read the PDF: {e}"))
                    } else {
                        Ok(String::from_utf8_lossy(&bytes).into_owned())
                    }
                })
                .await
                .map_err(|e| e.to_string())??;
                let total = full.chars().count();
                let text: String = full.chars().take(max).collect();
                Ok(
                    json!({"text": text, "chars": total, "truncated": total > max, "name": meta.name, "mime": meta.mime}),
                )
            }
            "read" => {
                let meta = self.meta(who, id()?)?;
                if meta.size > READ_MAX {
                    return Err(format!(
                        "files.read: {} is {} bytes; over {READ_MAX}. Use text, downloadUrl or putTo",
                        meta.name, meta.size
                    ));
                }
                let bytes = tokio::fs::read(self.bin(&meta.id)).await.map_err(|e| e.to_string())?;
                Ok(
                    json!({"base64": base64::engine::general_purpose::STANDARD.encode(bytes), "name": meta.name, "mime": meta.mime}),
                )
            }
            PUT_TO => self.put_to(who, args).await,
            _ => Err(format!("files has no {verb}")),
        }
    }

    /// Downloads `url` into a file. Public hosts only, no redirects (each hop is a new host).
    async fn fetch(&self, who: &Who, args: &Value) -> Result<Value, String> {
        let url = args["url"].as_str().ok_or("files.fetch: `url` must be a string")?;
        let (client, url) = pinned_client(url).await?;
        let mut req = client.get(url.clone());
        for (k, v) in args["headers"].as_object().into_iter().flatten() {
            req = req.header(k, v.as_str().unwrap_or_default());
        }
        let res = req.send().await.map_err(|e| format!("files.fetch: {e}"))?;
        if !res.status().is_success() {
            return Err(format!("files.fetch: {url} answered {}", res.status()));
        }
        let name = args["name"]
            .as_str()
            .map(str::to_string)
            .or_else(|| url.path_segments().and_then(|mut s| s.next_back()).map(str::to_string))
            .unwrap_or_default();
        let mime = res
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(|m| m.split(';').next().unwrap_or(m).trim().to_string());
        let meta = self.plan(who, &name, args["mime"].as_str().or(mime.as_deref()), args)?;
        let (size, sha) = match self.stream_to_disk(&meta.id, res.bytes_stream()).await {
            Ok(r) => r,
            Err(e) => {
                self.remove(&meta.id);
                return Err(e);
            }
        };
        Ok(self.commit(meta, size, sha)?.summary())
    }

    /// Writes a stream to `<id>.bin` through a `.part` file, refusing more than the size cap.
    async fn stream_to_disk<E: std::fmt::Display>(
        &self,
        id: &str,
        mut body: impl futures::Stream<Item = Result<Bytes, E>> + Unpin,
    ) -> Result<(u64, String), String> {
        let part = self.dir.join(format!("{id}.part"));
        let mut file = tokio::fs::File::create(&part).await.map_err(|e| e.to_string())?;
        let (mut size, mut hash) = (0u64, Sha256::new());
        let result: Result<(), String> = async {
            while let Some(chunk) = body.next().await {
                let chunk = chunk.map_err(|e| format!("the transfer broke: {e}"))?;
                size += chunk.len() as u64;
                if size > self.config.large_bytes {
                    return Err(format!("a file may be {} MB at most", self.config.large_bytes >> 20));
                }
                hash.update(&chunk);
                file.write_all(&chunk).await.map_err(|e| e.to_string())?;
            }
            file.flush().await.map_err(|e| e.to_string())
        }
        .await;
        match result {
            Ok(()) => {
                tokio::fs::rename(&part, self.bin(id)).await.map_err(|e| e.to_string())?;
                Ok((size, hex::encode(hash.finalize())))
            }
            Err(e) => {
                let _ = tokio::fs::remove_file(&part).await;
                Err(e)
            }
        }
    }

    /// Sends a stored file to a host the operator allowed (a presigned S3 URL, say). The bytes
    /// go from disk to the network and never through the sandbox or the model.
    async fn put_to(&self, who: &Who, args: &Value) -> Result<Value, String> {
        let meta = self.meta(who, args["id"].as_str().ok_or("files.putTo: `id` must be a string")?)?;
        let url = args["url"].as_str().ok_or("files.putTo: `url` must be a string")?;
        let host =
            reqwest::Url::parse(url).ok().and_then(|u| u.host_str().map(str::to_ascii_lowercase)).unwrap_or_default();
        if !self.put_allowed(&host) {
            return Err(format!(
                "files.putTo: {host:?} is not an allowed destination; the operator lists them in COMPOSER_FILES_PUT_HOSTS"
            ));
        }
        let (client, url) = pinned_client(url).await?;
        let method = match args["method"].as_str().unwrap_or("PUT").to_ascii_uppercase().as_str() {
            "PUT" => reqwest::Method::PUT,
            "POST" => reqwest::Method::POST,
            m => return Err(format!("files.putTo: method must be PUT or POST, not {m}")),
        };
        let file = tokio::fs::File::open(self.bin(&meta.id)).await.map_err(|e| e.to_string())?;
        let mut req = client
            .request(method, url)
            .header(header::CONTENT_TYPE, &meta.mime)
            .header(header::CONTENT_LENGTH, meta.size)
            .body(reqwest::Body::wrap_stream(read_stream(file)));
        for (k, v) in args["headers"].as_object().into_iter().flatten() {
            req = req.header(k, v.as_str().unwrap_or_default());
        }
        let res = req.send().await.map_err(|e| format!("files.putTo: {e}"))?;
        let status = res.status();
        let body: String = res.text().await.unwrap_or_default().chars().take(500).collect();
        if !status.is_success() {
            return Err(format!("files.putTo: the destination answered {status}: {body}"));
        }
        Ok(json!({"status": status.as_u16(), "bytes": meta.size, "body": body}))
    }
}

/// A client that connects only to the public address `url`'s host resolves to now (so a DNS
/// answer cannot change between the check and the connection), and follows no redirects.
async fn pinned_client(url: &str) -> Result<(reqwest::Client, reqwest::Url), String> {
    let url = reqwest::Url::parse(url).map_err(|e| format!("{url:?} is not a URL ({e})"))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(format!("{url}: only http and https"));
    }
    let host = url.host_str().ok_or("the URL has no host")?.to_string();
    let port = url.port_or_known_default().unwrap_or(443);
    let addrs: Vec<_> =
        tokio::net::lookup_host((host.as_str(), port)).await.map_err(|e| format!("{host}: {e}"))?.collect();
    if addrs.is_empty() || addrs.iter().any(|a| crate::egress::private(a.ip())) {
        return Err(format!("{host} is not a public address; the Composer will not reach its own network"));
    }
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .resolve_to_addrs(&host, &addrs)
        .timeout(std::time::Duration::from_secs(600))
        .build()
        .map_err(|e| e.to_string())?;
    Ok((client, url))
}

/// `PUT /files/<token>` receives an upload, `GET /files/<token>` streams a download. The token
/// is the credential, so both sit outside the bearer middleware.
pub fn router(files: Arc<Files>) -> axum::Router {
    axum::Router::new()
        .route("/files/{token}", axum::routing::put(upload).get(download))
        .layer(DefaultBodyLimit::disable())
        .with_state(files)
}

/// A file as a stream of 64 KiB chunks, so a big one never sits in memory.
fn read_stream(file: tokio::fs::File) -> impl futures::Stream<Item = Result<Bytes, std::io::Error>> {
    futures::stream::unfold(file, |mut file| async move {
        let mut buf = vec![0u8; 64 * 1024];
        match file.read(&mut buf).await {
            Ok(0) | Err(_) => None,
            Ok(n) => {
                buf.truncate(n);
                Some((Ok::<_, std::io::Error>(Bytes::from(buf)), file))
            }
        }
    })
}

fn refuse(code: StatusCode, why: &str) -> Response {
    (code, why.to_string()).into_response()
}

async fn upload(State(f): State<Arc<Files>>, Path(token): Path<String>, headers: HeaderMap, body: Body) -> Response {
    let meta = {
        let mut tickets = f.tickets.lock().expect("tickets lock");
        match tickets.remove(&token) {
            Some(Ticket { grant: Grant::Upload(m), expires_ms }) if expires_ms > now_ms() => m,
            Some(t @ Ticket { grant: Grant::Download(_), .. }) => {
                tickets.insert(token, t);
                return refuse(StatusCode::METHOD_NOT_ALLOWED, "this URL downloads; it does not take uploads");
            }
            _ => return refuse(StatusCode::NOT_FOUND, "this upload URL expired or was already used"),
        }
    };
    let mut meta = meta;
    if let Some(m) = headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()) {
        // curl -T sends none; a client that names a real type wins over the name's guess.
        let m = m.split(';').next().unwrap_or(m).trim();
        if !m.is_empty() && m != "application/x-www-form-urlencoded" {
            meta.mime = m.to_string();
        }
    }
    let stream = body.into_data_stream();
    match f.stream_to_disk(&meta.id, stream).await.and_then(|(size, sha)| f.commit(meta.clone(), size, sha)) {
        Ok(done) => Json(done.summary()).into_response(),
        Err(e) => {
            f.remove(&meta.id);
            refuse(StatusCode::PAYLOAD_TOO_LARGE, &e)
        }
    }
}

async fn download(State(f): State<Arc<Files>>, Path(token): Path<String>) -> Response {
    let id = {
        let tickets = f.tickets.lock().expect("tickets lock");
        match tickets.get(&token) {
            Some(Ticket { grant: Grant::Download(id), expires_ms }) if *expires_ms > now_ms() => id.clone(),
            _ => return refuse(StatusCode::NOT_FOUND, "this download URL expired"),
        }
    };
    let meta = match std::fs::read(f.meta_path(&id)).ok().and_then(|b| serde_json::from_slice::<Meta>(&b).ok()) {
        Some(m) if m.expires_ms.is_none_or(|e| e > now_ms()) => m,
        _ => return refuse(StatusCode::NOT_FOUND, "the file is gone"),
    };
    let Ok(file) = tokio::fs::File::open(f.bin(&id)).await else {
        return refuse(StatusCode::NOT_FOUND, "the file is gone");
    };
    let stream = read_stream(file);
    let name = meta.name.replace('"', "");
    Response::builder()
        .header(header::CONTENT_TYPE, meta.mime)
        .header(header::CONTENT_LENGTH, meta.size)
        .header(header::CONTENT_DISPOSITION, format!("attachment; filename=\"{name}\""))
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .body(Body::from_stream(stream))
        .unwrap_or_else(|_| refuse(StatusCode::INTERNAL_SERVER_ERROR, "cannot stream the file"))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::json;

    use base64::Engine as _;

    use super::{Config, Files, Who, router};

    fn who(owner: &str, session: Option<&str>) -> Who {
        Who { workspace: "default".into(), owner: owner.into(), session: session.map(str::to_string) }
    }

    fn files(dir: &std::path::Path, base: &str) -> Arc<Files> {
        let config = Config {
            max_bytes: 1024 * 1024,
            large_bytes: 2 * 1024 * 1024,
            large_ttl_minutes: 600,
            quota_bytes: 8 * 1024 * 1024,
            put_hosts: vec!["*.s3.example.com".into()],
        };
        Files::new(dir, base, config)
    }

    #[tokio::test]
    async fn scopes_decide_who_sees_a_file() {
        let dir = tempdir("scopes");
        let f = files(&dir, "http://x");
        let (ana, ana2, bo) = (who("ana", Some("s1")), who("ana", Some("s2")), who("bo", Some("s1")));
        let put = |w: &Who, scope: &str| {
            let args = json!({"name": "a.txt", "text": "hi", "scope": scope});
            let (f, w) = (f.clone(), w.clone());
            async move { f.call(&w, "put", &args).await }
        };
        let session = put(&ana, "session").await.unwrap()["id"].as_str().unwrap().to_string();
        let user = put(&ana, "user").await.unwrap()["id"].as_str().unwrap().to_string();
        let shared = put(&ana, "workspace").await.unwrap()["id"].as_str().unwrap().to_string();
        assert!(f.meta(&ana, &session).is_ok());
        assert!(f.meta(&ana2, &session).is_err(), "another session of the same person");
        assert!(f.meta(&ana2, &user).is_ok());
        assert!(f.meta(&bo, &user).is_err());
        assert!(f.meta(&bo, &shared).is_ok());
        assert!(f.delete(&bo, &shared).is_err(), "only the owner removes a shared file");
        assert_eq!(f.call(&bo, "list", &json!({})).await.unwrap().as_array().unwrap().len(), 1);
        let bare = put(&who("ana", None), "session").await.unwrap();
        assert!(f.meta(&ana, bare["id"].as_str().unwrap()).is_ok(), "no session: the owner's, for hours");
        assert!(f.meta(&bo, bare["id"].as_str().unwrap()).is_err());
    }

    #[tokio::test]
    async fn a_returned_file_is_kept_and_passes_back_by_id() {
        let dir = tempdir("adopt");
        let (f, outbox) = (files(&dir.join("store"), "http://x"), dir.join("outbox"));
        let (ana, bo) = (who("ana", None), who("bo", None));
        let returned = |text: &str| {
            let path = composer_sdk::outbox_file_in(&outbox).unwrap();
            std::fs::write(&path, text).unwrap();
            path.to_string_lossy().into_owned()
        };
        let boxes = [outbox.clone()];
        let out = f
            .adopt(
                &ana,
                json!({"$file": returned("pdf"), "name": "a.pdf", "type": "application/pdf", "new": true}),
                &boxes,
            )
            .unwrap();
        assert_eq!(
            (out["name"].as_str(), out["mime"].as_str(), out["size"].as_u64(), out["new"].as_bool()),
            (Some("a.pdf"), Some("application/pdf"), Some(3), Some(true))
        );
        assert!(out.get("$file").is_none() && out.get("type").is_none());
        let id = out["id"].as_str().unwrap();
        assert_eq!(f.call(&ana, "text", &json!({"id": id})).await.unwrap()["text"], "pdf");

        let schema = json!({"properties": {"file": {"type": "string", "format": "blob"}, "path": {"type": "string"}}});
        let schema = schema.as_object().unwrap();
        let mut args = json!({"file": out, "path": "x/a.pdf"});
        let copies = f.resolve(&ana, schema, &mut args, &outbox).unwrap();
        assert_eq!(args, json!({"file": copies[0].to_string_lossy(), "path": "x/a.pdf"}));
        assert_eq!(std::fs::read_to_string(&copies[0]).unwrap(), "pdf");
        let mut theirs = json!({"file": id});
        assert!(f.resolve(&bo, schema, &mut theirs, &outbox).unwrap_err().contains("no file"));
        let mut path = json!({"file": "/etc/hosts"});
        assert!(f.resolve(&ana, schema, &mut path, &outbox).unwrap_err().contains("not a file id"));

        // Only the outbox: a result naming any other file is refused, and it stays where it was.
        let elsewhere = dir.join("secret");
        std::fs::write(&elsewhere, "x").unwrap();
        let err = f.adopt(&ana, json!({"$file": elsewhere.to_string_lossy()}), &boxes).unwrap_err();
        assert_eq!(err, "refused a returned file outside the outbox");
        assert!(elsewhere.exists());
    }

    #[tokio::test]
    async fn text_read_limits_and_expiry() {
        let dir = tempdir("text");
        let f = files(&dir, "http://x");
        let me = who("ana", Some("s"));
        let id = f.call(&me, "put", &json!({"name": "../../n.txt", "text": "hello world"})).await.unwrap();
        assert_eq!(id["name"], "n.txt");
        let id = id["id"].as_str().unwrap();
        let t = f.call(&me, "text", &json!({"id": id, "maxChars": 5})).await.unwrap();
        assert_eq!((t["text"].as_str(), t["truncated"].as_bool()), (Some("hello"), Some(true)));
        assert_eq!(f.call(&me, "read", &json!({"id": id})).await.unwrap()["base64"], "aGVsbG8gd29ybGQ=");
        let big = "A".repeat(1024 * 1024 + 1);
        assert!(f.call(&me, "put", &json!({"name": "b", "text": big})).await.unwrap_err().contains("at most"));
        f.call(&me, "put", &json!({"name": "e", "text": "x", "ttlMinutes": 1})).await.unwrap();
        for m in f.metas().iter().filter(|m| m.name == "e") {
            let mut old = m.clone();
            old.expires_ms = Some(1);
            std::fs::write(f.meta_path(&m.id), serde_json::to_vec(&old).unwrap()).unwrap();
        }
        assert_eq!(f.list(&me).len(), 1);
        f.sweep();
        assert_eq!(f.metas().len(), 1);
        let to = f.call(&me, "putTo", &json!({"id": id, "url": "https://evil.example.org/x"})).await.unwrap_err();
        assert!(to.contains("not an allowed destination"), "{to}");
        let local = f.call(&me, "fetch", &json!({"url": "http://127.0.0.1:1/x"})).await.unwrap_err();
        assert!(local.contains("not a public address"), "{local}");
    }

    #[tokio::test]
    async fn a_file_goes_up_by_url_and_streams_back_down() {
        let dir = tempdir("wire");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let f = files(&dir, &base);
        tokio::spawn(axum::serve(listener, router(f.clone())).into_future());
        let me = who("ana", Some("s"));
        let up = f.call(&me, "uploadUrl", &json!({"name": "report.pdf"})).await.unwrap();
        let url = up["url"].as_str().unwrap();
        let body = vec![7u8; 300_000];
        let http = reqwest::Client::new();
        let done: serde_json::Value = http.put(url).body(body.clone()).send().await.unwrap().json().await.unwrap();
        assert_eq!((done["size"].as_u64(), done["mime"].as_str()), (Some(300_000), Some("application/pdf")));
        assert_eq!(http.put(url).body("again").send().await.unwrap().status(), 404, "one use");
        let id = up["id"].as_str().unwrap();
        assert_eq!(f.call(&me, "get", &json!({"id": id})).await.unwrap()["size"], 300_000);
        let down = f.call(&me, "downloadUrl", &json!({"id": id})).await.unwrap();
        let got = http.get(down["url"].as_str().unwrap()).send().await.unwrap();
        assert_eq!(got.headers()["content-disposition"], "attachment; filename=\"report.pdf\"");
        assert_eq!(got.bytes().await.unwrap().to_vec(), body);
        let put = |n: usize| {
            let (f, me, http) = (f.clone(), me.clone(), http.clone());
            async move {
                let up = f.call(&me, "uploadUrl", &json!({"name": "big", "scope": "workspace"})).await.unwrap();
                http.put(up["url"].as_str().unwrap()).body(vec![0u8; n]).send().await.unwrap()
            }
        };
        let large = put(1024 * 1024 + 1).await;
        assert_eq!(large.status(), 200, "past the usual cap a stream is still taken");
        let large: serde_json::Value = large.json().await.unwrap();
        let (made, gone) = (large["createdAt"].as_u64().unwrap(), large["expiresAt"].as_u64().unwrap());
        assert_eq!(gone - made, 600 * 60_000, "a large file always expires, even in a workspace scope");
        assert_eq!(put(2 * 1024 * 1024 + 1).await.status(), 413);
        assert_eq!(f.list(&me).len(), 2, "the refused upload left nothing");
        let err = f.call(&me, "text", &json!({"id": large["id"]})).await.unwrap_err();
        assert!(err.contains("too big"), "{err}");
    }

    #[tokio::test]
    async fn a_pdf_is_read_as_text() {
        let f = files(&tempdir("pdf"), "http://x");
        let me = who("ana", None);
        let pdf = include_bytes!("testdata/invoice.pdf");
        let up = json!({"name": "invoice.pdf", "base64": base64::engine::general_purpose::STANDARD.encode(pdf)});
        let id = f.call(&me, "put", &up).await.unwrap()["id"].clone();
        let t = f.call(&me, "text", &json!({"id": id})).await.unwrap();
        assert!(t["text"].as_str().unwrap().contains("Invoice total 4200 pesos"), "{t}");
        let broken = f.call(&me, "put", &json!({"name": "x.pdf", "text": "%PDF-1.4 not really"})).await.unwrap();
        let err = f.call(&me, "text", &json!({"id": broken["id"]})).await.unwrap_err();
        assert!(err.contains("cannot read the PDF"), "{err}");
    }

    fn tempdir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("composer-files-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }
}
