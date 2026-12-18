//! Secrets: API keys and tokens for upstreams, entered once (admin page or CLI) and stored
//! encrypted in the Composer's store. ChaCha20-Poly1305 under a 32-byte master key from
//! `COMPOSER_SECRET_KEY` (64 hex characters), with the secret's name as associated data so a
//! ciphertext cannot be moved to another name. Values are only ever read back by the host to
//! hand them to the upstream that names them; no API returns them.
//!
//! A value has a level. A server's own, `<server>/<NAME>` (`scoped`): two servers that read
//! the same variable never share it (on a personal server, one per person). A workspace's,
//! kept apart (`set_in_workspace`), for the untrusted shared servers that workspace alone has.
//! A global one, the plain `NAME`, set by a full manager, for trusted shared servers, and the
//! host's own keys (judge, login client, webhook). `value_for` says who reads what.

use std::{
    io::Read,
    sync::{Arc, OnceLock},
};

use chacha20poly1305::{
    ChaCha20Poly1305, Key, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use serde_json::json;

use crate::memory::{Item, MemoryStore, now_ms};

const NS: &str = "_secrets";
/// Personal secrets: one person's values for servers with `credentials: personal`. Kept apart
/// from shared ones, so no shared listing or lookup ever returns them.
const PERSONAL_NS: &str = "_secrets_personal";
/// Workspace values, `<workspace>/<NAME>`: kept apart, so no server or person name can reach them.
const WORKSPACE_NS: &str = "_secrets_workspace";

pub struct Secrets {
    store: Arc<dyn MemoryStore>,
    cipher: Option<ChaCha20Poly1305>,
}

/// The process-wide secrets, set once at start; upstream connections look names up here.
static GLOBAL: OnceLock<Arc<Secrets>> = OnceLock::new();

pub fn install(s: Arc<Secrets>) {
    let _ = GLOBAL.set(s);
}

/// The one in-memory store tests share, installed for the whole test process. Tests put
/// their secrets here rather than in the process environment, which threads share.
#[cfg(test)]
pub fn test_store() -> Arc<Secrets> {
    static SHARED: OnceLock<Arc<Secrets>> = OnceLock::new();
    SHARED
        .get_or_init(|| {
            let s = Arc::new(Secrets::new(crate::memory::open("memory").unwrap(), Some(&"ab".repeat(32))).unwrap());
            install(s.clone());
            s
        })
        .clone()
}

/// The Composer's own credentials in its environment. No upstream gets them by naming them:
/// the master key would decrypt every person's secrets, the tokens would act as the host.
const HOST_ONLY: [&str; 3] = ["COMPOSER_SECRET_KEY", "COMPOSER_DEV_TOKEN", "COMPOSER_APPROVER_TOKEN"];

/// `server`'s own value for variable `name`.
pub fn scoped(server: &str, name: &str) -> String {
    format!("{server}/{name}")
}

/// A global value for the host: the stored secret, else the process environment's variable.
pub fn lookup(name: &str) -> Option<String> {
    if HOST_ONLY.contains(&name) {
        return None;
    }
    GLOBAL.get().and_then(|s| s.get(name).ok().flatten()).or_else(|| std::env::var(name).ok())
}

/// The value stored at exactly `key`, `owner`'s own when there is one: no fallback (a server's
/// sign-in grant).
pub fn lookup_for(owner: Option<&str>, key: &str) -> Option<String> {
    GLOBAL.get().and_then(|s| s.get_for(owner, key).ok().flatten())
}

/// What server `server`, granted `workspaces`, reads for variable `name`. On a personal server
/// (`owner`), that person's own value only: never a shared, workspace or global one. On a shared
/// one, its own first. Then, if it is `trusted` (a full manager added it or trusted it, or it is
/// kept in git): the global one, else the process environment (deployments hand git-kept servers
/// values there), never a workspace's, which an approver could use to steer it. If it is not
/// (an approver set it up, so it runs what they chose): its workspace's when it is granted that
/// one workspace alone, never the host's values.
pub fn value_for(
    server: &str,
    workspaces: &[String],
    trusted: bool,
    owner: Option<&str>,
    name: &str,
) -> Result<Option<String>, String> {
    if HOST_ONLY.contains(&name) {
        return Ok(None);
    }
    let env = || if trusted && owner.is_none() { std::env::var(name).ok() } else { None };
    let Some(s) = GLOBAL.get() else { return Ok(env()) };
    if owner.is_some() {
        return s.get_for(owner, &scoped(server, name));
    }
    if let Some(v) = s.get(&scoped(server, name))? {
        return Ok(Some(v));
    }
    if trusted {
        return Ok(s.get(name)?.or_else(env));
    }
    match workspaces {
        [only] => s.get_in_workspace(only, name),
        _ => Ok(None),
    }
}

/// Stores through the installed secrets, as `owner`'s personal value when there is one; used
/// for values the server itself refreshes.
pub fn store_for(owner: Option<&str>, name: &str, value: &str) -> Result<(), String> {
    GLOBAL.get().ok_or("no secret store")?.set_for(owner, name, value, "composer")
}

/// The people who stored a personal value for `name`.
pub fn owners_of(name: &str) -> Vec<String> {
    GLOBAL.get().and_then(|s| s.personal_owners(name).ok()).unwrap_or_default()
}

/// Where a secret lives: its namespace and key. A personal key is `<owner>/<server>/<NAME>`.
fn slot(owner: Option<&str>, name: &str) -> (&'static str, String) {
    match owner {
        None => (NS, name.to_string()),
        Some(o) => (PERSONAL_NS, format!("{o}/{name}")),
    }
}

/// A stored name: global (`NAME`) or a server's own (`<server>/<NAME>`, whatever the server
/// is called in git: the variable is what follows the last `/`).
fn check_key(name: &str) -> Result<(), String> {
    match name.rsplit_once('/') {
        Some(("", _)) => Err(format!("{name:?} names no server")),
        Some((_, var)) => check_name(var),
        None => check_name(name),
    }
}

/// Secret names look like environment variables, since that is how upstreams receive them.
pub fn check_name(name: &str) -> Result<(), String> {
    let ok = name.len() <= 64
        && name.starts_with(|c: char| c.is_ascii_uppercase())
        && name.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_');
    if ok { Ok(()) } else { Err(format!("secret name {name:?} must look like ENV_NAME (A-Z, 0-9, _)")) }
}

/// A server as `Secrets::migrate` sees it.
pub struct Migrating {
    pub name: String,
    pub personal: bool,
    /// The names it reads.
    pub reads: std::collections::BTreeSet<String>,
    /// Its OAuth sign-in's secret name, whose client a personal server keeps shared.
    pub oauth: Option<String>,
}

impl Secrets {
    /// `key_hex` is the master key; without one, secrets cannot be stored (lookups still fall
    /// back to the environment).
    pub fn new(store: Arc<dyn MemoryStore>, key_hex: Option<&str>) -> anyhow::Result<Self> {
        let cipher = match key_hex {
            Some(h) => {
                let bytes = hex::decode(h.trim())
                    .map_err(|_| anyhow::anyhow!("COMPOSER_SECRET_KEY must be 64 hex characters"))?;
                let key: [u8; 32] = bytes
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("COMPOSER_SECRET_KEY must be 32 bytes (64 hex characters)"))?;
                Some(ChaCha20Poly1305::new(&Key::from(key)))
            }
            None => None,
        };
        Ok(Self { store, cipher })
    }

    pub fn can_store(&self) -> bool {
        self.cipher.is_some()
    }

    fn cipher(&self) -> Result<&ChaCha20Poly1305, String> {
        self.cipher.as_ref().ok_or_else(|| "no COMPOSER_SECRET_KEY set; secrets cannot be stored".to_string())
    }

    pub fn get(&self, name: &str) -> Result<Option<String>, String> {
        self.get_for(None, name)
    }

    /// `set`, as `owner`'s personal value when there is one. The key is the associated data,
    /// so a personal ciphertext moved to another owner or to a shared name does not decrypt.
    pub fn set_for(&self, owner: Option<&str>, name: &str, value: &str, by: &str) -> Result<(), String> {
        check_key(name)?;
        if owner.is_some_and(str::is_empty) {
            return Err("a personal secret needs an owner".into());
        }
        if value.is_empty() || value.len() > 16 * 1024 {
            return Err(format!("{name}: value must be 1 to 16384 bytes"));
        }
        let (ns, key) = slot(owner, name);
        let value = self.seal(&key, value)?;
        self.store.put(&Item { ns: ns.into(), key, value, by: by.into(), updated_at: now_ms() })
    }

    pub fn get_for(&self, owner: Option<&str>, name: &str) -> Result<Option<String>, String> {
        let (ns, key) = slot(owner, name);
        let Some(item) = self.store.get(ns, &key)? else { return Ok(None) };
        self.open(&key, &item.value).map(Some)
    }

    pub fn delete_for(&self, owner: Option<&str>, name: &str) -> Result<bool, String> {
        let (ns, key) = slot(owner, name);
        self.store.delete(ns, &key)
    }

    /// Workspace `workspace`'s value of `name`, sealed to it: moved elsewhere it does not open.
    pub fn set_in_workspace(&self, workspace: &str, name: &str, value: &str, by: &str) -> Result<(), String> {
        check_name(name)?;
        if !crate::auth::valid_workspace(workspace) {
            return Err(format!("{workspace:?} is not a workspace name"));
        }
        if value.is_empty() || value.len() > 16 * 1024 {
            return Err(format!("{name}: value must be 1 to 16384 bytes"));
        }
        let key = format!("{workspace}/{name}");
        let value = self.seal(&format!("ws:{key}"), value)?;
        self.store.put(&Item { ns: WORKSPACE_NS.into(), key, value, by: by.into(), updated_at: now_ms() })
    }

    pub fn get_in_workspace(&self, workspace: &str, name: &str) -> Result<Option<String>, String> {
        let key = format!("{workspace}/{name}");
        let Some(item) = self.store.get(WORKSPACE_NS, &key)? else { return Ok(None) };
        self.open(&format!("ws:{key}"), &item.value).map(Some)
    }

    pub fn delete_in_workspace(&self, workspace: &str, name: &str) -> Result<bool, String> {
        self.store.delete(WORKSPACE_NS, &format!("{workspace}/{name}"))
    }

    /// Every workspace value: its workspace, name and when it was set; never values.
    pub fn workspace_names(&self) -> Result<Vec<(String, String, u64)>, String> {
        Ok(self
            .store
            .list(WORKSPACE_NS, "", usize::MAX)?
            .into_iter()
            .filter_map(|i| {
                let (w, n) = i.key.split_once('/')?;
                Some((w.to_string(), n.to_string(), i.updated_at))
            })
            .collect())
    }

    /// `owner`'s personal secret names (`<server>/<NAME>`) and when each was set; never values.
    pub fn personal_names(&self, owner: &str) -> Result<Vec<(String, u64)>, String> {
        let prefix = format!("{owner}/");
        let items = self.store.list(PERSONAL_NS, &prefix, usize::MAX)?;
        // Owners hold no `/`: a longer owner that starts with this one is someone else.
        let own = |i: crate::memory::Item| Some((i.key.strip_prefix(&prefix)?.to_string(), i.updated_at));
        Ok(items.into_iter().filter_map(own).collect())
    }

    /// Who stored a personal value for `name`.
    pub fn personal_owners(&self, name: &str) -> Result<Vec<String>, String> {
        let items = self.store.list(PERSONAL_NS, "", usize::MAX)?;
        let suffix = format!("/{name}");
        Ok(items
            .into_iter()
            .filter_map(|i| i.key.strip_suffix(&suffix).filter(|o| !o.contains('/')).map(str::to_string))
            .collect())
    }

    /// Moves values kept under a plain variable name, from before each server had its own, to
    /// every server that reads it (`servers`), as that server's own, then drops the plain one:
    /// plain names are global now, and a name a server read was never meant for every server.
    /// A personal server's OAuth client is kept shared, for everyone's sign-in: it moves to that
    /// server's shared values. One the host itself uses (`host`: a webhook key, a judge or login
    /// client key, `COMPOSER_*`) stays global as well, and one no server reads stays as it is.
    /// A value that fails to move is logged and left where it was: start never stops on one.
    /// Running it again moves nothing.
    pub fn migrate(&self, servers: &[Migrating], host: impl Fn(&str) -> bool) -> Result<usize, String> {
        if self.cipher.is_none() {
            return Ok(0);
        }
        let shared_readers = |var: &str| -> Vec<&str> {
            let reads = |s: &&Migrating| !s.personal && s.reads.contains(var);
            let client = |s: &&Migrating| s.personal && s.oauth.as_deref() == Some(var);
            servers.iter().filter(|s| reads(s) || client(s)).map(|s| s.name.as_str()).collect()
        };
        let personal_readers = |var: &str| -> Vec<&str> {
            servers.iter().filter(|s| s.personal && s.reads.contains(var)).map(|s| s.name.as_str()).collect()
        };
        let mut moved = 0;
        // Copies `value` to each of `to` (as `owner`'s); whether all landed.
        let mut copy = |owner: Option<&str>, to: Vec<&str>, var: &str, value: &str, by: &str| -> bool {
            let mut all = true;
            for server in to {
                let key = scoped(server, var);
                let done = self
                    .get_for(owner, &key)
                    .map(|v| v.is_some())
                    .and_then(|has| if has { Ok(false) } else { self.set_for(owner, &key, value, by).map(|()| true) });
                match done {
                    Ok(true) => moved += 1,
                    Ok(false) => {}
                    Err(e) => {
                        tracing::warn!("secrets: giving {var} to {server}: {e}; it stays where it was");
                        all = false;
                    }
                }
            }
            all
        };
        for item in self.store.list(NS, "", usize::MAX)?.into_iter().filter(|i| !i.key.contains('/')) {
            let to = shared_readers(&item.key);
            if to.is_empty() {
                continue;
            }
            // One that does not decrypt (another master key) stays where it is, as it was.
            let Ok(value) = self.open(&item.key, &item.value).inspect_err(|e| tracing::warn!("secrets: {e}")) else {
                continue;
            };
            let landed = copy(None, to, &item.key, &value, &item.by);
            if landed
                && !host(&item.key)
                && !item.key.starts_with("COMPOSER_")
                && let Err(e) = self.store.delete(NS, &item.key)
            {
                tracing::warn!("secrets: dropping the plain {}: {e}", item.key);
            }
        }
        for item in self.store.list(PERSONAL_NS, "", usize::MAX)? {
            let Some((owner, var)) = item.key.split_once('/').filter(|(_, v)| !v.contains('/')) else { continue };
            let to = personal_readers(var);
            if to.is_empty() {
                continue;
            }
            let Ok(value) = self.open(&item.key, &item.value).inspect_err(|e| tracing::warn!("secrets: {e}")) else {
                continue;
            };
            // Copied to each server, the old one is read by nothing.
            if copy(Some(owner), to, var, &value, &item.by)
                && let Err(e) = self.store.delete(PERSONAL_NS, &item.key)
            {
                tracing::warn!("secrets: dropping {owner}'s plain {var}: {e}");
            }
        }
        Ok(moved)
    }

    /// Deletes everyone's personal value for `name`: the server that read it is gone.
    pub fn delete_personal_everywhere(&self, name: &str) -> Result<(), String> {
        for owner in self.personal_owners(name)? {
            self.delete_for(Some(&owner), name)?;
        }
        Ok(())
    }

    /// Encrypts `value` bound to `label`: it only decrypts under the same label.
    pub fn seal(&self, label: &str, value: &str) -> Result<serde_json::Value, String> {
        let mut nonce = [0u8; 12];
        std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut nonce)).map_err(|e| e.to_string())?;
        let ct = self
            .cipher()?
            .encrypt(&Nonce::from(nonce), Payload { msg: value.as_bytes(), aad: label.as_bytes() })
            .map_err(|_| "encryption failed".to_string())?;
        Ok(json!({"nonce": hex::encode(nonce), "ct": hex::encode(ct)}))
    }

    pub fn open(&self, label: &str, sealed: &serde_json::Value) -> Result<String, String> {
        let field =
            |k: &str| sealed[k].as_str().and_then(|h| hex::decode(h).ok()).ok_or_else(|| format!("{label}: corrupt"));
        let (nonce, ct) = (field("nonce")?, field("ct")?);
        let nonce: [u8; 12] = nonce.try_into().map_err(|_| format!("{label}: corrupt"))?;
        let plain = self
            .cipher()?
            .decrypt(&Nonce::from(nonce), Payload { msg: &ct, aad: label.as_bytes() })
            .map_err(|_| format!("{label}: cannot decrypt (wrong COMPOSER_SECRET_KEY?)"))?;
        String::from_utf8(plain).map_err(|_| format!("{label}: not UTF-8"))
    }

    pub fn delete(&self, name: &str) -> Result<bool, String> {
        self.store.delete(NS, name)
    }

    /// Names and when each was set; never values.
    pub fn names(&self) -> Result<Vec<(String, u64)>, String> {
        Ok(self.store.list(NS, "", usize::MAX)?.into_iter().map(|i| (i.key, i.updated_at)).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::Secrets;
    use crate::memory::{self, Item};

    const KEY: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

    #[test]
    fn secrets_round_trip_encrypted_and_bound_to_their_name() {
        let store = memory::open("memory").unwrap();
        let s = Secrets::new(store.clone(), Some(KEY)).unwrap();
        s.set_for(None, "TODOIST_API_KEY", "tk_live_123", "token:me").unwrap();
        assert_eq!(s.get("TODOIST_API_KEY").unwrap().as_deref(), Some("tk_live_123"));
        assert_eq!(s.names().unwrap()[0].0, "TODOIST_API_KEY");

        // At rest it is ciphertext.
        let raw = store.get("_secrets", "TODOIST_API_KEY").unwrap().unwrap();
        assert!(!raw.value.to_string().contains("tk_live_123"));

        // Moved under another name, it does not decrypt.
        store.put(&Item { key: "OTHER".into(), ..raw }).unwrap();
        assert!(s.get("OTHER").unwrap_err().contains("cannot decrypt"));

        // Another master key cannot read it.
        let other = Secrets::new(store, Some(&"ff".repeat(32))).unwrap();
        assert!(other.get("TODOIST_API_KEY").is_err());
    }

    #[test]
    fn personal_secrets_belong_to_one_owner_only() {
        let store = memory::open("memory").unwrap();
        let s = Secrets::new(store.clone(), Some(KEY)).unwrap();
        s.set_for(Some("oidc:alice"), "GITHUB_TOKEN", "ghp_alice", "admin").unwrap();
        s.set_for(None, "GITHUB_TOKEN", "ghp_shared", "admin").unwrap();

        assert_eq!(s.get_for(Some("oidc:alice"), "GITHUB_TOKEN").unwrap().as_deref(), Some("ghp_alice"));
        assert_eq!(s.get_for(Some("oidc:bob"), "GITHUB_TOKEN").unwrap(), None, "bob never sees alice's");
        assert_eq!(s.get("GITHUB_TOKEN").unwrap().as_deref(), Some("ghp_shared"), "shared stays shared");
        assert_eq!(s.names().unwrap().len(), 1, "shared listing holds no personal names");
        assert_eq!(s.personal_names("oidc:alice").unwrap()[0].0, "GITHUB_TOKEN");
        assert!(s.personal_names("oidc:bob").unwrap().is_empty());
        assert!(s.personal_names("oidc:al").unwrap().is_empty(), "an owner prefix is not an owner");

        // Moved to bob's key, alice's ciphertext does not decrypt.
        let raw = store.get("_secrets_personal", "oidc:alice/GITHUB_TOKEN").unwrap().unwrap();
        store.put(&Item { key: "oidc:bob/GITHUB_TOKEN".into(), ..raw }).unwrap();
        assert!(s.get_for(Some("oidc:bob"), "GITHUB_TOKEN").unwrap_err().contains("cannot decrypt"));

        assert_eq!(s.personal_owners("GITHUB_TOKEN").unwrap(), ["oidc:alice", "oidc:bob"]);
        s.delete_personal_everywhere("GITHUB_TOKEN").unwrap();
        assert!(s.personal_names("oidc:alice").unwrap().is_empty());
        assert!(s.set_for(Some(""), "A", "v", "x").is_err());
    }

    /// Values from before each server had its own move to every server that reads them, shared
    /// to shared and personal to personal; the host's own stay; a second run changes nothing.
    #[test]
    fn values_under_plain_names_move_to_the_servers_that_read_them() {
        let store = memory::open("memory").unwrap();
        let s = Secrets::new(store.clone(), Some(KEY)).unwrap();
        // The old layout: `_secrets/<NAME>` and `_secrets_personal/<owner>/<NAME>`.
        s.set_for(None, "RUSTFS_KEY", "shared-v", "admin").unwrap();
        s.set_for(None, "JUDGE_KEY", "host-v", "admin").unwrap();
        // Read by a server and by the host (a webhook's key), and a name of the Composer's own.
        s.set_for(None, "HOOK_GH", "hook-v", "admin").unwrap();
        s.set_for(None, "COMPOSER_OUTBOX", "/out", "admin").unwrap();
        s.set_for(Some("authentik:caro"), "GH_TOKEN", "caro-v", "admin").unwrap();
        s.set_for(Some("authentik:bob"), "GH_TOKEN", "bob-v", "admin").unwrap();
        assert!(
            store.get("_secrets", "RUSTFS_KEY").unwrap().is_some() && s.get("rustfs/RUSTFS_KEY").unwrap().is_none()
        );
        // A personal server's OAuth client, kept shared for everyone's sign-in.
        s.set_for(None, "OAUTH_GH", "client-v", "admin").unwrap();
        let reads = |n: &[&str]| n.iter().map(|n| n.to_string()).collect::<std::collections::BTreeSet<_>>();
        let server = |name: &str, personal: bool, r: &[&str], oauth: Option<&str>| super::Migrating {
            name: name.into(),
            personal,
            reads: reads(r),
            oauth: oauth.map(str::to_string),
        };
        let servers = vec![
            server("rustfs", false, &["RUSTFS_KEY"], None),
            // Git takes any name: these must not stop the others, nor start.
            server("_", false, &["RUSTFS_KEY"], None),
            server("team/x", false, &["RUSTFS_KEY"], None),
            server("gh", true, &["GH_TOKEN", "OAUTH_GH"], Some("OAUTH_GH")),
            server("gh-team", false, &["GH_TOKEN", "HOOK_GH", "COMPOSER_OUTBOX"], None),
        ];
        let host = |n: &str| n == "HOOK_GH" || n == "JUDGE_KEY";
        assert_eq!(s.migrate(&servers, host).unwrap(), 8);
        assert_eq!(s.get("gh/OAUTH_GH").unwrap().as_deref(), Some("client-v"), "the client stays with its server");
        assert_eq!(s.get("OAUTH_GH").unwrap(), None);
        assert_eq!(s.get("_/RUSTFS_KEY").unwrap().as_deref(), Some("shared-v"));
        assert_eq!(s.get("team/x/RUSTFS_KEY").unwrap().as_deref(), Some("shared-v"));
        assert_eq!(s.get("rustfs/RUSTFS_KEY").unwrap().as_deref(), Some("shared-v"));
        assert_eq!(s.get("RUSTFS_KEY").unwrap(), None, "a server's value does not become every server's");
        assert_eq!(s.get("JUDGE_KEY").unwrap().as_deref(), Some("host-v"), "no server reads it: the host's own");
        // The host's own stay global; the server gets its copy too.
        assert_eq!(s.get("HOOK_GH").unwrap().as_deref(), Some("hook-v"));
        assert_eq!(s.get("gh-team/HOOK_GH").unwrap().as_deref(), Some("hook-v"));
        assert_eq!(s.get("COMPOSER_OUTBOX").unwrap().as_deref(), Some("/out"));
        assert_eq!(s.get("gh-team/COMPOSER_OUTBOX").unwrap().as_deref(), Some("/out"));
        assert_eq!(s.get_for(Some("authentik:caro"), "gh/GH_TOKEN").unwrap().as_deref(), Some("caro-v"));
        assert_eq!(s.get_for(Some("authentik:bob"), "gh/GH_TOKEN").unwrap().as_deref(), Some("bob-v"));
        assert_eq!(s.get_for(Some("authentik:caro"), "GH_TOKEN").unwrap(), None, "copied, then dropped");
        assert_eq!(s.get("gh-team/GH_TOKEN").unwrap(), None, "a person's own never becomes a shared one");
        assert_eq!(s.personal_names("authentik:caro").unwrap()[0].0, "gh/GH_TOKEN");
        assert_eq!(s.personal_owners("gh/GH_TOKEN").unwrap(), ["authentik:bob", "authentik:caro"]);

        // Again: nothing moves, and a value set since is not overwritten by a stale plain one.
        assert_eq!(s.migrate(&servers, host).unwrap(), 0);
        s.set_for(None, "rustfs/RUSTFS_KEY", "new-v", "admin").unwrap();
        s.set_for(None, "RUSTFS_KEY", "stale-v", "admin").unwrap();
        assert_eq!(s.migrate(&servers, host).unwrap(), 0);
        assert_eq!(s.get("rustfs/RUSTFS_KEY").unwrap().as_deref(), Some("new-v"));
        // Moved, a value is sealed to its new place: put back under another server, it does not open.
        let raw = store.get("_secrets", "rustfs/RUSTFS_KEY").unwrap().unwrap();
        store.put(&Item { key: "other/RUSTFS_KEY".into(), ..raw }).unwrap();
        assert!(s.get("other/RUSTFS_KEY").unwrap_err().contains("cannot decrypt"));

        // One value that cannot move (a server with no name) is logged and left where it was.
        s.set_for(None, "LONE_KEY", "lone-v", "admin").unwrap();
        assert_eq!(s.migrate(&[server("", false, &["LONE_KEY"], None)], host).unwrap(), 0);
        assert_eq!(s.get("LONE_KEY").unwrap().as_deref(), Some("lone-v"), "kept, not lost");
    }

    /// A workspace's value is sealed to that workspace and kept apart from every server's and
    /// person's, whatever they are called.
    #[test]
    fn workspace_values_are_their_own() {
        let store = memory::open("memory").unwrap();
        let s = Secrets::new(store.clone(), Some(KEY)).unwrap();
        s.set_in_workspace("lab", "REGION", "eu", "admin").unwrap();
        // A server named like a workspace value's old key gets nothing of it.
        assert_eq!(s.get("ws:lab/REGION").unwrap(), None);
        assert_eq!(s.get_in_workspace("lab", "REGION").unwrap().as_deref(), Some("eu"));
        assert_eq!(
            s.workspace_names().unwrap(),
            [("lab".to_string(), "REGION".to_string(), s.workspace_names().unwrap()[0].2)]
        );
        let raw = store.get("_secrets_workspace", "lab/REGION").unwrap().unwrap();
        store.put(&Item { key: "lab/REGION".into(), ns: "_secrets".into(), ..raw }).unwrap();
        assert!(
            s.get("lab/REGION").unwrap_err().contains("cannot decrypt"),
            "moved to a server named lab, it does not open"
        );
        assert!(s.delete_in_workspace("lab", "REGION").unwrap());
    }

    #[test]
    fn the_master_key_never_reaches_an_upstream() {
        // Stored, so only the refusal keeps them from an upstream.
        let shared = super::test_store();
        shared.set_for(None, "COMPOSER_SECRET_KEY", KEY, "test").unwrap();
        shared.set_for(None, "COMPOSER_APPROVER_TOKEN", "approver", "test").unwrap();
        shared.set_for(None, "mk/COMPOSER_SECRET_KEY", KEY, "test").unwrap();
        shared.set_for(None, "ws:mk/COMPOSER_DEV_TOKEN", "dev", "test").unwrap();
        assert_eq!(super::lookup("COMPOSER_SECRET_KEY"), None);
        // At any level, for any server.
        let ws = ["mk".to_string()];
        for name in super::HOST_ONLY {
            assert_eq!(super::value_for("mk", &ws, true, None, name).unwrap(), None, "{name}");
            assert_eq!(super::value_for("other", &ws, true, None, name).unwrap(), None, "{name}");
        }
    }

    #[test]
    fn names_and_keys_are_checked() {
        let store = memory::open("memory").unwrap();
        assert!(Secrets::new(store.clone(), Some("abcd")).is_err());
        let none = Secrets::new(store.clone(), None).unwrap();
        assert!(none.set_for(None, "A", "b", "x").unwrap_err().contains("COMPOSER_SECRET_KEY"));
        let s = Secrets::new(store, Some(KEY)).unwrap();
        assert!(s.set_for(None, "lower", "v", "x").is_err());
        assert!(s.set_for(None, "A", "", "x").is_err());
    }
}
