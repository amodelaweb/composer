//! Memory: a small store for rules, notes, slim data and the Composer's own state (pending
//! proposals). One interface over interchangeable backends, chosen with `COMPOSER_STORE`:
//! `sqlite:<path>` (default, with FTS5 keyword search), `files:<dir>` (plain JSON you can read
//! and diff), or `memory` (gone on restart; tests).

mod files;
mod sqlite;

use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const MAX_VALUE_BYTES: usize = 256 * 1024;
pub const MAX_LIST: usize = 100;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Item {
    pub ns: String,
    pub key: String,
    pub value: Value,
    /// Who wrote it: a caller name, or `composer` for its own state.
    pub by: String,
    /// Unix milliseconds.
    pub updated_at: u64,
}

pub trait MemoryStore: Send + Sync {
    fn put(&self, item: &Item) -> Result<(), String>;
    fn get(&self, ns: &str, key: &str) -> Result<Option<Item>, String>;
    fn delete(&self, ns: &str, key: &str) -> Result<bool, String>;
    /// Keys in `ns` starting with `prefix`, sorted by key.
    fn list(&self, ns: &str, prefix: &str, limit: usize) -> Result<Vec<Item>, String>;
    /// Every word of `query` must appear in the key or value. Best matches first.
    /// Items whose namespace `ns` accepts and whose key or value holds every word of `query`;
    /// the namespace filter applies before `limit`.
    fn search(&self, ns: &dyn Fn(&str) -> bool, query: &str, limit: usize) -> Result<Vec<Item>, String>;
}

pub fn open(spec: &str) -> anyhow::Result<Arc<dyn MemoryStore>> {
    Ok(match spec.split_once(':') {
        Some(("sqlite", path)) => Arc::new(sqlite::SqliteStore::open(path)?),
        Some(("files", dir)) => Arc::new(files::FileStore::open(dir)?),
        None if spec == "memory" => Arc::new(InMemory::default()),
        _ => anyhow::bail!("COMPOSER_STORE must be sqlite:<path>, files:<dir> or memory, not {spec:?}"),
    })
}

pub fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// Namespaces the agent may use: lowercase, digits, `_ . : -`, not starting with `_`
/// (those are the Composer's own).
pub fn check_ns(ns: &str, internal: bool) -> Result<(), String> {
    let ok_chars = ns.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "_.:-".contains(c));
    if ns.is_empty() || ns.len() > 64 || !ok_chars {
        return Err(format!("namespace {ns:?} must be 1-64 of a-z 0-9 _ . : -"));
    }
    if ns.starts_with('_') && !internal {
        return Err(format!("namespace {ns:?} is reserved"));
    }
    Ok(())
}

pub fn check_key(key: &str) -> Result<(), String> {
    if key.is_empty() || key.len() > 200 || key.contains('/') || key.chars().any(char::is_control) {
        return Err(format!("key {key:?} must be 1-200 characters, without / or control characters"));
    }
    Ok(())
}

/// `memory.*` from snippets: `get`, `put`, `delete`, `list`, `search`, all in agent namespaces
/// of `workspace`. Namespaces are stored scoped (`auth::scoped`) and shown plain.
pub fn call(store: &dyn MemoryStore, workspace: &str, verb: &str, args: &Value, by: &str) -> Result<Value, String> {
    let s = |k: &str| args.get(k).and_then(Value::as_str);
    let need = |k: &str| s(k).ok_or_else(|| format!("memory.{verb}: missing {k}"));
    // The agent's namespace `n`, checked, as stored.
    let stored = |k: &str| -> Result<String, String> {
        let n = need(k)?;
        check_ns(n, false)?;
        Ok(crate::auth::scoped(workspace, n))
    };
    let mine = |stored_ns: &str| -> Option<String> {
        let plain = if workspace == crate::auth::DEFAULT_WORKSPACE {
            Some(stored_ns).filter(|n| !n.contains('/'))
        } else {
            stored_ns.strip_prefix(workspace).and_then(|r| r.strip_prefix('/'))
        };
        plain.map(str::to_string)
    };
    let limit = args.get("limit").and_then(Value::as_u64).map_or(20, |l| (l as usize).min(MAX_LIST));
    let shown = |items: Vec<Item>| {
        json!(
            items
                .into_iter()
                .map(|i| json!({"ns": mine(&i.ns), "key": i.key, "value": i.value, "updatedAt": i.updated_at}))
                .collect::<Vec<_>>()
        )
    };
    match verb {
        "get" => {
            let (ns, key) = (stored("ns")?, need("key")?);
            Ok(store.get(&ns, key)?.map_or(Value::Null, |i| i.value))
        }
        "put" => {
            let (ns, key) = (stored("ns")?, need("key")?);
            check_key(key)?;
            let value = args.get("value").cloned().ok_or("memory.put: missing value")?;
            let size = value.to_string().len();
            if size > MAX_VALUE_BYTES {
                return Err(format!(
                    "memory.put: value is {size} bytes, over {MAX_VALUE_BYTES}. Keep ids or a summary, split it \
                     across keys, or store it with files.put({{ name, text }})"
                ));
            }
            store.put(&Item { ns, key: key.into(), value, by: by.into(), updated_at: now_ms() })?;
            Ok(json!({"saved": true}))
        }
        "delete" => {
            let (ns, key) = (stored("ns")?, need("key")?);
            Ok(json!({"deleted": store.delete(&ns, key)?}))
        }
        "list" => {
            let ns = stored("ns")?;
            Ok(shown(store.list(&ns, s("prefix").unwrap_or(""), limit)?))
        }
        "search" => {
            let query = need("query")?;
            let found = match s("ns") {
                Some(_) => {
                    let ns = stored("ns")?;
                    store.search(&|n| n == ns, query, limit)?
                }
                // This workspace's namespaces only, never the Composer's own (`_`).
                None => store.search(&|n| mine(n).is_some_and(|p| !p.starts_with('_')), query, limit)?,
            };
            Ok(shown(found))
        }
        _ => Err(format!("memory has no {verb}")),
    }
}

/// Words of a search query, lowercased.
fn words(query: &str) -> Vec<String> {
    query.split_whitespace().map(str::to_lowercase).collect()
}

#[derive(Default)]
pub struct InMemory(Mutex<std::collections::BTreeMap<(String, String), Item>>);

impl MemoryStore for InMemory {
    fn put(&self, item: &Item) -> Result<(), String> {
        self.0.lock().expect("store lock").insert((item.ns.clone(), item.key.clone()), item.clone());
        Ok(())
    }
    fn get(&self, ns: &str, key: &str) -> Result<Option<Item>, String> {
        Ok(self.0.lock().expect("store lock").get(&(ns.into(), key.into())).cloned())
    }
    fn delete(&self, ns: &str, key: &str) -> Result<bool, String> {
        Ok(self.0.lock().expect("store lock").remove(&(ns.into(), key.into())).is_some())
    }
    fn list(&self, ns: &str, prefix: &str, limit: usize) -> Result<Vec<Item>, String> {
        let all = self.0.lock().expect("store lock");
        Ok(all.values().filter(|i| i.ns == ns && i.key.starts_with(prefix)).take(limit).cloned().collect())
    }
    fn search(&self, ns: &dyn Fn(&str) -> bool, query: &str, limit: usize) -> Result<Vec<Item>, String> {
        let w = words(query);
        let all = self.0.lock().expect("store lock");
        Ok(all
            .values()
            .filter(|i| ns(&i.ns))
            .filter(|i| {
                let text = format!("{} {}", i.key, i.value).to_lowercase();
                w.iter().all(|w| text.contains(w))
            })
            .take(limit)
            .cloned()
            .collect())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use serde_json::json;

    use super::{MAX_VALUE_BYTES, MemoryStore, call, open};

    /// The same behaviour from every backend.
    pub fn contract(store: &dyn MemoryStore) {
        let put = |ns: &str, key: &str, v: serde_json::Value| {
            call(store, "default", "put", &json!({"ns": ns, "key": key, "value": v}), "token:test")
        };
        put("notes", "prof:smith", json!({"text": "Grades due Friday for the algebra course"})).unwrap();
        put("notes", "prof:jones", json!({"text": "Lab report deadline moved"})).unwrap();
        put("rules", "deadline", json!("subject contains deadline")).unwrap();
        put("notes", "prof:smith", json!({"text": "Grades due Monday for the algebra course"})).unwrap();

        assert_eq!(
            call(store, "default", "get", &json!({"ns": "notes", "key": "prof:smith"}), "x").unwrap()["text"],
            "Grades due Monday for the algebra course"
        );
        assert_eq!(call(store, "default", "get", &json!({"ns": "notes", "key": "nope"}), "x").unwrap(), json!(null));
        let listed = call(store, "default", "list", &json!({"ns": "notes", "prefix": "prof:"}), "x").unwrap();
        assert_eq!(
            listed.as_array().unwrap().iter().map(|i| i["key"].as_str().unwrap()).collect::<Vec<_>>(),
            ["prof:jones", "prof:smith"]
        );

        // Updated text is what search sees; words match in any order and case.
        let hits = call(store, "default", "search", &json!({"query": "ALGEBRA monday"}), "x").unwrap();
        assert_eq!(hits.as_array().unwrap().len(), 1);
        assert!(
            call(store, "default", "search", &json!({"query": "friday"}), "x").unwrap().as_array().unwrap().is_empty()
        );
        let scoped = call(store, "default", "search", &json!({"query": "deadline", "ns": "rules"}), "x").unwrap();
        assert_eq!(scoped.as_array().unwrap().len(), 1);
        // Query syntax is data, not FTS operators.
        assert!(call(store, "default", "search", &json!({"query": "\"unbalanced OR ( NEAR*"}), "x").is_ok());

        // Another workspace has its own `notes`, and neither sees the other's.
        let research = |verb: &str, args: serde_json::Value| call(store, "research", verb, &args, "x").unwrap();
        research("put", json!({"ns": "notes", "key": "prof:smith", "value": {"text": "algebra seminar Monday"}}));
        assert_eq!(research("get", json!({"ns": "notes", "key": "prof:smith"}))["text"], "algebra seminar Monday");
        assert_eq!(research("list", json!({"ns": "notes"})).as_array().unwrap().len(), 1);
        let found = research("search", json!({"query": "algebra monday"}));
        assert_eq!(found.as_array().unwrap().len(), 1);
        assert_eq!(found[0]["ns"], "notes", "namespaces are shown without the workspace");
        let mine = call(store, "default", "search", &json!({"query": "algebra monday"}), "x").unwrap();
        assert_eq!(mine.as_array().unwrap().len(), 1);
        assert_eq!(mine[0]["value"]["text"], "Grades due Monday for the algebra course");
        assert!(research("get", json!({"ns": "rules", "key": "deadline"})).is_null());

        assert_eq!(
            call(store, "default", "delete", &json!({"ns": "notes", "key": "prof:jones"}), "x").unwrap()["deleted"],
            true
        );
        assert_eq!(
            call(store, "default", "get", &json!({"ns": "notes", "key": "prof:jones"}), "x").unwrap(),
            json!(null)
        );

        assert!(
            call(store, "default", "put", &json!({"ns": "_proposals", "key": "k", "value": 1}), "x")
                .unwrap_err()
                .contains("reserved")
        );
        assert!(call(store, "default", "put", &json!({"ns": "Bad NS", "key": "k", "value": 1}), "x").is_err());
        assert!(call(store, "default", "put", &json!({"ns": "n", "key": "a/b", "value": 1}), "x").is_err());
        assert!(
            call(store, "default", "put", &json!({"ns": "n", "key": "big", "value": "x".repeat(MAX_VALUE_BYTES)}), "x")
                .unwrap_err()
                .contains("over")
        );
    }

    fn temp(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("composer-store-{name}-{}-{}", std::process::id(), super::now_ms()))
    }

    #[test]
    fn in_memory_store_meets_the_contract() {
        contract(open("memory").unwrap().as_ref());
    }

    #[test]
    fn sqlite_store_meets_the_contract_and_survives_reopening() {
        let path = temp("sqlite").with_extension("db");
        let spec = format!("sqlite:{}", path.display());
        contract(open(&spec).unwrap().as_ref());
        let again = open(&spec).unwrap();
        assert_eq!(
            call(again.as_ref(), "default", "get", &json!({"ns": "rules", "key": "deadline"}), "x").unwrap(),
            json!("subject contains deadline")
        );
    }

    #[test]
    fn file_store_meets_the_contract_and_is_plain_json() {
        let dir = temp("files");
        contract(open(&format!("files:{}", dir.display())).unwrap().as_ref());
        let text = std::fs::read_to_string(dir.join("rules").join("deadline.json")).unwrap();
        assert!(text.contains("subject contains deadline"));
    }
}
