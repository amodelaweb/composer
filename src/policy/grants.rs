//! Grants: autonomy a human gave from an approval prompt, kept per workspace. A grant lets one
//! tool, or every tool of one risk class on one connection, run without asking. It never
//! overrides a manifest's `deny`, an unpinned or changed tool, or the hourly cap.

use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use crate::memory::{Item, MemoryStore, now_ms};

/// Store namespace; `_` keeps it out of the agent's reach.
const NS: &str = "_grants";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Grant {
    pub id: String,
    pub workspace: String,
    /// The connection's namespace, e.g. `todoist`.
    pub namespace: String,
    /// One tool, or (when `risk` is set) every tool of that class on the connection.
    pub tool: Option<String>,
    pub risk: Option<String>,
    /// Who gave it.
    pub by: String,
    /// Unix milliseconds.
    pub at: u64,
}

#[derive(Default)]
pub struct Grants {
    all: Mutex<Vec<Grant>>,
    store: Option<Arc<dyn MemoryStore>>,
}

impl Grants {
    pub fn with_store(store: Arc<dyn MemoryStore>) -> Result<Self, String> {
        let all =
            store.list(NS, "", usize::MAX)?.into_iter().filter_map(|i| serde_json::from_value(i.value).ok()).collect();
        Ok(Self { all: Mutex::new(all), store: Some(store) })
    }

    /// Lets `tool` (or, with `risk`, every tool of that class) of `namespace` run in `workspace`.
    /// Giving the same grant twice returns the first.
    pub fn give(&self, workspace: &str, namespace: &str, tool: Option<&str>, risk: Option<&str>, by: &str) -> Grant {
        let mut all = self.all.lock().expect("grants lock");
        let same = |g: &&Grant| {
            g.workspace == workspace
                && g.namespace == namespace
                && g.tool.as_deref() == tool
                && g.risk.as_deref() == risk
        };
        if let Some(g) = all.iter().find(same) {
            return g.clone();
        }
        let g = Grant {
            id: format!("g{}", super::approvals::random_id()),
            workspace: workspace.into(),
            namespace: namespace.into(),
            tool: tool.map(str::to_string),
            risk: risk.map(str::to_string),
            by: by.into(),
            at: now_ms(),
        };
        if let Some(store) = &self.store {
            let value = serde_json::to_value(&g).unwrap_or_default();
            let item = Item { ns: NS.into(), key: g.id.clone(), value, by: by.into(), updated_at: g.at };
            if let Err(e) = store.put(&item) {
                tracing::error!("saving grant {}: {e}", g.id);
            }
        }
        all.push(g.clone());
        g
    }

    pub fn revoke(&self, workspace: &str, id: &str) -> Result<(), String> {
        let mut all = self.all.lock().expect("grants lock");
        let before = all.len();
        all.retain(|g| !(g.id == id && g.workspace == workspace));
        if all.len() == before {
            return Err(format!("no grant {id}"));
        }
        if let Some(store) = &self.store {
            store.delete(NS, id)?;
        }
        Ok(())
    }

    pub fn list(&self, workspace: &str) -> Vec<Grant> {
        self.all.lock().expect("grants lock").iter().filter(|g| g.workspace == workspace).cloned().collect()
    }

    /// The grant that lets `tool` (of class `risk`) on `namespace` run in `workspace`, if any:
    /// one for the tool itself first, then one for its class.
    pub fn covering(&self, workspace: &str, namespace: &str, tool: &str, risk: &str) -> Option<Grant> {
        let all = self.all.lock().expect("grants lock");
        let mine = |g: &&Grant| g.workspace == workspace && g.namespace == namespace;
        all.iter()
            .filter(mine)
            .find(|g| g.tool.as_deref() == Some(tool))
            .or_else(|| all.iter().filter(mine).find(|g| g.tool.is_none() && g.risk.as_deref() == Some(risk)))
            .cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::Grants;

    #[test]
    fn grants_cover_a_tool_or_a_class_in_one_workspace_and_survive_a_restart() {
        let store = crate::memory::open("memory").unwrap();
        let g = Grants::with_store(store.clone()).unwrap();
        let tool = g.give("default", "todoist", Some("add-tasks"), None, "token:me");
        assert_eq!(g.give("default", "todoist", Some("add-tasks"), None, "token:me").id, tool.id, "no duplicates");
        g.give("default", "gmail", None, Some("write-soft"), "token:me");

        assert_eq!(g.covering("default", "todoist", "add-tasks", "write-soft").map(|x| x.id), Some(tool.id.clone()));
        assert!(g.covering("default", "todoist", "delete-object", "write-hard").is_none());
        assert!(g.covering("default", "gmail", "create_draft", "write-soft").is_some());
        assert!(g.covering("default", "gmail", "delete_message", "write-hard").is_none(), "only the granted class");
        assert!(g.covering("research", "todoist", "add-tasks", "write-soft").is_none(), "only the granted workspace");

        let again = Grants::with_store(store).unwrap();
        assert_eq!(again.list("default").len(), 2);
        assert!(again.revoke("research", &tool.id).is_err(), "another workspace cannot revoke it");
        again.revoke("default", &tool.id).unwrap();
        assert!(again.covering("default", "todoist", "add-tasks", "write-soft").is_none());
    }
}
