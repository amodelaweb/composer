//! Secrets: API keys and tokens for upstreams, entered once (admin page or CLI) and stored
//! encrypted in the Composer's store. ChaCha20-Poly1305 under a 32-byte master key from
//! `COMPOSER_SECRET_KEY` (64 hex characters), with the secret's name as associated data so a
//! ciphertext cannot be moved to another name. Values are only ever read back by the host to
//! hand them to the upstream that names them; no API returns them.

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

/// A named value for an upstream: the stored secret, else the process environment.
pub fn lookup(name: &str) -> Option<String> {
    if HOST_ONLY.contains(&name) {
        return None;
    }
    GLOBAL.get().and_then(|s| s.get(name).ok().flatten()).or_else(|| std::env::var(name).ok())
}

/// `owner`'s personal value for `name`, or the shared one when `owner` is None. A personal
/// lookup never falls back to a shared secret or the environment: those belong to everyone.
pub fn lookup_for(owner: Option<&str>, name: &str) -> Option<String> {
    match owner {
        None => lookup(name),
        Some(o) => GLOBAL.get().and_then(|s| s.get_for(Some(o), name).ok().flatten()),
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

/// Where a secret lives: its namespace and key. A personal key is `<owner>/<NAME>`; names
/// cannot hold `/`, so owners never collide with each other's names.
fn slot(owner: Option<&str>, name: &str) -> (&'static str, String) {
    match owner {
        None => (NS, name.to_string()),
        Some(o) => (PERSONAL_NS, format!("{o}/{name}")),
    }
}

/// Secret names look like environment variables, since that is how upstreams receive them.
pub fn check_name(name: &str) -> Result<(), String> {
    let ok = name.len() <= 64
        && name.starts_with(|c: char| c.is_ascii_uppercase())
        && name.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_');
    if ok { Ok(()) } else { Err(format!("secret name {name:?} must look like ENV_NAME (A-Z, 0-9, _)")) }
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
        check_name(name)?;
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

    /// `owner`'s personal secret names and when each was set; never values.
    pub fn personal_names(&self, owner: &str) -> Result<Vec<(String, u64)>, String> {
        let prefix = format!("{owner}/");
        let items = self.store.list(PERSONAL_NS, &prefix, usize::MAX)?;
        // A name has no `/`: a longer owner that starts with this one is someone else.
        let own = |i: crate::memory::Item| {
            let name = i.key.strip_prefix(&prefix)?;
            (!name.contains('/')).then(|| (name.to_string(), i.updated_at))
        };
        Ok(items.into_iter().filter_map(own).collect())
    }

    /// Who stored a personal value for `name`.
    pub fn personal_owners(&self, name: &str) -> Result<Vec<String>, String> {
        let items = self.store.list(PERSONAL_NS, "", usize::MAX)?;
        Ok(items
            .into_iter()
            .filter_map(|i| Some(i.key.rsplit_once('/').filter(|(_, n)| *n == name)?.0.to_string()))
            .collect())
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

    #[test]
    fn the_master_key_never_reaches_an_upstream() {
        // Stored, so only the refusal keeps them from an upstream.
        let shared = super::test_store();
        shared.set_for(None, "COMPOSER_SECRET_KEY", KEY, "test").unwrap();
        shared.set_for(None, "COMPOSER_APPROVER_TOKEN", "approver", "test").unwrap();
        assert_eq!(super::lookup("COMPOSER_SECRET_KEY"), None);
        assert_eq!(super::lookup_for(None, "COMPOSER_APPROVER_TOKEN"), None);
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
