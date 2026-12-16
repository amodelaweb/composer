//! SQLite backend: one table plus an FTS5 index kept in sync by triggers. WAL mode, so the
//! server and the CLI can use the same file.

use std::sync::Mutex;

use rusqlite::{Connection, OptionalExtension, params};

use super::{Item, MemoryStore, words};

pub struct SqliteStore(Mutex<Connection>);

const SCHEMA: &str = "
PRAGMA journal_mode = WAL;
PRAGMA busy_timeout = 5000;
CREATE TABLE IF NOT EXISTS items (
  ns TEXT NOT NULL, key TEXT NOT NULL, value TEXT NOT NULL, by TEXT NOT NULL, updated_at INTEGER NOT NULL,
  PRIMARY KEY (ns, key)
);
CREATE VIRTUAL TABLE IF NOT EXISTS items_fts USING fts5(ns UNINDEXED, key, value, content='items', content_rowid='rowid');
CREATE TRIGGER IF NOT EXISTS items_ai AFTER INSERT ON items BEGIN
  INSERT INTO items_fts(rowid, ns, key, value) VALUES (new.rowid, new.ns, new.key, new.value);
END;
CREATE TRIGGER IF NOT EXISTS items_ad AFTER DELETE ON items BEGIN
  INSERT INTO items_fts(items_fts, rowid, ns, key, value) VALUES ('delete', old.rowid, old.ns, old.key, old.value);
END;
CREATE TRIGGER IF NOT EXISTS items_au AFTER UPDATE ON items BEGIN
  INSERT INTO items_fts(items_fts, rowid, ns, key, value) VALUES ('delete', old.rowid, old.ns, old.key, old.value);
  INSERT INTO items_fts(rowid, ns, key, value) VALUES (new.rowid, new.ns, new.key, new.value);
END;
";

impl SqliteStore {
    pub fn open(path: &str) -> anyhow::Result<Self> {
        if let Some(dir) = std::path::Path::new(path).parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(dir)?;
        }
        let conn = Connection::open(path)?;
        conn.execute_batch(SCHEMA)?;
        Ok(Self(Mutex::new(conn)))
    }
}

fn row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Item> {
    let value: String = r.get(2)?;
    Ok(Item {
        ns: r.get(0)?,
        key: r.get(1)?,
        value: serde_json::from_str(&value).unwrap_or(serde_json::Value::String(value)),
        by: r.get(3)?,
        updated_at: r.get::<_, i64>(4)? as u64,
    })
}

fn err(e: rusqlite::Error) -> String {
    format!("store: {e}")
}

impl MemoryStore for SqliteStore {
    fn put(&self, i: &Item) -> Result<(), String> {
        self.0
            .lock()
            .expect("store lock")
            .execute(
                "INSERT INTO items (ns, key, value, by, updated_at) VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(ns, key) DO UPDATE SET value = excluded.value, by = excluded.by, updated_at = excluded.updated_at",
                params![i.ns, i.key, i.value.to_string(), i.by, i.updated_at as i64],
            )
            .map(|_| ())
            .map_err(err)
    }

    fn get(&self, ns: &str, key: &str) -> Result<Option<Item>, String> {
        let c = self.0.lock().expect("store lock");
        c.query_row(
            "SELECT ns, key, value, by, updated_at FROM items WHERE ns = ?1 AND key = ?2",
            params![ns, key],
            row,
        )
        .optional()
        .map_err(err)
    }

    fn delete(&self, ns: &str, key: &str) -> Result<bool, String> {
        let c = self.0.lock().expect("store lock");
        c.execute("DELETE FROM items WHERE ns = ?1 AND key = ?2", params![ns, key]).map(|n| n > 0).map_err(err)
    }

    fn list(&self, ns: &str, prefix: &str, limit: usize) -> Result<Vec<Item>, String> {
        let c = self.0.lock().expect("store lock");
        // substr instead of LIKE, so `%` and `_` in a prefix are literal.
        let mut stmt = c
            .prepare(
                "SELECT ns, key, value, by, updated_at FROM items
                 WHERE ns = ?1 AND substr(key, 1, length(?2)) = ?2 ORDER BY key LIMIT ?3",
            )
            .map_err(err)?;
        let rows = stmt.query_map(params![ns, prefix, limit as i64], row).map_err(err)?;
        rows.collect::<Result<_, _>>().map_err(err)
    }

    fn search(&self, ns: &dyn Fn(&str) -> bool, query: &str, limit: usize) -> Result<Vec<Item>, String> {
        // Each word becomes a quoted FTS5 phrase: user text never acts as query syntax.
        let fts: Vec<String> = words(query).iter().map(|w| format!("\"{}\"", w.replace('"', "\"\""))).collect();
        if fts.is_empty() {
            return Ok(vec![]);
        }
        let c = self.0.lock().expect("store lock");
        let mut stmt = c
            .prepare(
                "SELECT i.ns, i.key, i.value, i.by, i.updated_at FROM items_fts f JOIN items i ON i.rowid = f.rowid
                 WHERE items_fts MATCH ?1 ORDER BY f.rank",
            )
            .map_err(err)?;
        // Rows stream in rank order; the namespace filter runs before the limit.
        let rows = stmt.query_map(params![fts.join(" ")], row).map_err(err)?;
        rows.filter(|r| r.as_ref().map_or(true, |i| ns(&i.ns))).take(limit).collect::<Result<_, _>>().map_err(err)
    }
}
