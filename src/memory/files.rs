//! Files backend: `<dir>/<ns>/<key>.json` (`<dir>/<workspace>/<ns>/…` outside `default`), one
//! readable JSON file per item, for material
//! kept by hand and in git. Search scans the files; fine for the small sets this is meant for.

use std::path::{Path, PathBuf};

use serde_json::json;

use super::{Item, MemoryStore, words};

pub struct FileStore(PathBuf);

impl FileStore {
    pub fn open(dir: &str) -> anyhow::Result<Self> {
        std::fs::create_dir_all(dir)?;
        Ok(Self(PathBuf::from(dir)))
    }

    fn path(&self, ns: &str, key: &str) -> PathBuf {
        self.0.join(ns).join(format!("{}.json", encode(key)))
    }
}

/// Keys become file names: characters outside `A-Za-z0-9._:-` are percent-encoded.
fn encode(key: &str) -> String {
    key.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"._:-@".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

fn read(path: &Path, ns: &str) -> Option<Item> {
    let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).ok()?).ok()?;
    Some(Item {
        ns: ns.into(),
        key: v["key"].as_str()?.into(),
        value: v["value"].clone(),
        by: v["by"].as_str().unwrap_or("").into(),
        updated_at: v["updatedAt"].as_u64().unwrap_or(0),
    })
}

impl FileStore {
    fn items(&self, ns: &str) -> Vec<Item> {
        let mut out: Vec<Item> = std::fs::read_dir(self.0.join(ns))
            .into_iter()
            .flatten()
            .filter_map(|e| e.ok())
            .filter_map(|e| read(&e.path(), ns))
            .collect();
        out.sort_by(|a, b| a.key.cmp(&b.key));
        out
    }

    /// Folders, and the folders inside them: another workspace's namespaces are
    /// `<workspace>/<ns>`.
    fn namespaces(&self) -> Vec<String> {
        let dirs = |d: &Path| -> Vec<String> {
            std::fs::read_dir(d)
                .into_iter()
                .flatten()
                .filter_map(|e| e.ok())
                .filter(|e| e.path().is_dir())
                .filter_map(|e| e.file_name().into_string().ok())
                .collect()
        };
        dirs(&self.0)
            .into_iter()
            .flat_map(|top| {
                let inner: Vec<String> = dirs(&self.0.join(&top)).into_iter().map(|n| format!("{top}/{n}")).collect();
                std::iter::once(top).chain(inner)
            })
            .collect()
    }
}

impl MemoryStore for FileStore {
    fn put(&self, i: &Item) -> Result<(), String> {
        let path = self.path(&i.ns, &i.key);
        std::fs::create_dir_all(path.parent().expect("has parent")).map_err(|e| format!("store: {e}"))?;
        let body = json!({"key": i.key, "value": i.value, "by": i.by, "updatedAt": i.updated_at});
        // Write then rename, so a reader never sees half a file.
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_string_pretty(&body).unwrap_or_default() + "\n")
            .and_then(|_| std::fs::rename(&tmp, &path))
            .map_err(|e| format!("store: {e}"))
    }

    fn get(&self, ns: &str, key: &str) -> Result<Option<Item>, String> {
        Ok(read(&self.path(ns, key), ns))
    }

    fn delete(&self, ns: &str, key: &str) -> Result<bool, String> {
        match std::fs::remove_file(self.path(ns, key)) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(format!("store: {e}")),
        }
    }

    fn list(&self, ns: &str, prefix: &str, limit: usize) -> Result<Vec<Item>, String> {
        Ok(self.items(ns).into_iter().filter(|i| i.key.starts_with(prefix)).take(limit).collect())
    }

    fn search(&self, ns: &dyn Fn(&str) -> bool, query: &str, limit: usize) -> Result<Vec<Item>, String> {
        let w = words(query);
        let spaces: Vec<String> = self.namespaces().into_iter().filter(|n| ns(n)).collect();
        Ok(spaces
            .iter()
            .flat_map(|n| self.items(n))
            .filter(|i| {
                let text = format!("{} {}", i.key, i.value).to_lowercase();
                !w.is_empty() && w.iter().all(|w| text.contains(w))
            })
            .take(limit)
            .collect())
    }
}
