//! Tags group tools for progressive discovery: an agent lists the tags of its workspace first,
//! then the tools of one tag, and only then their TypeScript. A tool's tags come from its
//! manifest (`tags:` for the whole server, `tool_tags:` per tool), from what Composer knows
//! (risk class, capability, `script`), and from custom tags: a description and tool patterns
//! (`splitwise.*`, `gmail.search_*`) kept per workspace in the store, so one use case can
//! gather tools from several servers. A custom tag's description words also rank its tools
//! in `find`.

use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::memory::{Item, MemoryStore, now_ms};

/// Store namespace; keys are `<workspace>/<tag>`.
const NS: &str = "_tags";
const MAX_PATTERNS: usize = 200;

/// Lower-case letters, digits and `-`, starting with a letter or digit, at most 32 characters.
pub fn valid(tag: &str) -> bool {
    !tag.is_empty()
        && tag.len() <= 32
        && tag.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
        && tag.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// Every tag in `tags` is valid, or the first one that is not.
pub fn check(tags: &[String]) -> Result<(), String> {
    match tags.iter().find(|t| !valid(t)) {
        Some(t) => Err(format!("tag {t:?} must be lower-case letters, digits and -, at most 32 characters")),
        None => Ok(()),
    }
}

/// A tag someone defined for a use case.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Custom {
    pub name: String,
    #[serde(default)]
    pub description: String,
    /// Callable names, `*` matching any run of characters: `splitwise.*`, `scripts.today`.
    pub tools: Vec<String>,
}

impl Custom {
    pub fn covers(&self, name: &str) -> bool {
        self.tools.iter().any(|p| glob(p, name))
    }
}

/// `*` matches any run of characters (none included); everything else matches itself.
pub fn glob(pattern: &str, name: &str) -> bool {
    let parts: Vec<&str> = pattern.split('*').collect();
    if parts.len() == 1 {
        return pattern == name;
    }
    let (first, last) = (parts[0], parts[parts.len() - 1]);
    if !name.starts_with(first) || !name[first.len()..].ends_with(last) || name.len() < first.len() + last.len() {
        return false;
    }
    let mut rest = &name[first.len()..name.len() - last.len()];
    for part in &parts[1..parts.len() - 1] {
        match rest.find(part) {
            Some(i) => rest = &rest[i + part.len()..],
            None => return false,
        }
    }
    true
}

/// Custom tags, per workspace. Without a store (CLI, tests) there are none.
#[derive(Clone, Default)]
pub struct Tags {
    store: Option<Arc<dyn MemoryStore>>,
}

impl Tags {
    pub fn with_store(store: Arc<dyn MemoryStore>) -> Self {
        Self { store: Some(store) }
    }

    pub fn list(&self, workspace: &str) -> Vec<Custom> {
        let Some(store) = &self.store else { return vec![] };
        store
            .list(NS, &format!("{workspace}/"), usize::MAX)
            .unwrap_or_default()
            .into_iter()
            .filter_map(|i| serde_json::from_value(i.value).ok())
            .collect()
    }

    pub fn put(&self, workspace: &str, tag: Custom, by: &str) -> Result<(), String> {
        let store = self.store.as_ref().ok_or("custom tags need the store")?;
        check(std::slice::from_ref(&tag.name))?;
        if tag.tools.is_empty() || tag.tools.len() > MAX_PATTERNS {
            return Err(format!("a tag names between 1 and {MAX_PATTERNS} tool patterns"));
        }
        if let Some(bad) = tag.tools.iter().find(|p| p.is_empty() || p.chars().any(char::is_whitespace)) {
            return Err(format!("pattern {bad:?} must be a callable name like splitwise.* (no spaces)"));
        }
        let value = serde_json::to_value(&tag).map_err(|e| e.to_string())?;
        let key = format!("{workspace}/{}", tag.name);
        store.put(&Item { ns: NS.into(), key, value, by: by.into(), updated_at: now_ms() })
    }

    pub fn delete(&self, workspace: &str, name: &str) -> Result<bool, String> {
        let store = self.store.as_ref().ok_or("custom tags need the store")?;
        store.delete(NS, &format!("{workspace}/{name}"))
    }
}

#[cfg(test)]
mod tests {
    use super::{Custom, Tags, glob, valid};

    #[test]
    fn patterns_match_callable_names() {
        assert!(glob("splitwise.*", "splitwise.expense_create"));
        assert!(glob("gmail*.search_*", "gmailWork.search_threads"));
        assert!(glob("scripts.today", "scripts.today"));
        assert!(!glob("splitwise.*", "tricount.add"));
        assert!(!glob("*.delete_*", "proton.delete"));
        assert!(glob("*", "anything.at_all"));
        assert!(!glob("a*a", "a"), "the two ends may not overlap");
    }

    #[test]
    fn custom_tags_are_kept_per_workspace_and_checked() {
        let tags = Tags::with_store(crate::memory::open("memory").unwrap());
        let expenses = Custom {
            name: "shared-expenses".into(),
            description: "Split bills with friends".into(),
            tools: vec!["splitwise.*".into(), "tricount.*".into()],
        };
        tags.put("default", expenses.clone(), "admin").unwrap();
        assert_eq!(tags.list("default"), vec![expenses.clone()]);
        assert!(tags.list("research").is_empty());
        assert!(expenses.covers("tricount.add_transaction") && !expenses.covers("gmail.send"));

        let bad = |name: &str, tools: Vec<&str>| Custom {
            name: name.into(),
            description: String::new(),
            tools: tools.into_iter().map(String::from).collect(),
        };
        assert!(tags.put("default", bad("Bills", vec!["a.*"]), "admin").unwrap_err().contains("lower-case"));
        assert!(tags.put("default", bad("bills", vec![]), "admin").unwrap_err().contains("between 1"));
        assert!(tags.put("default", bad("bills", vec!["a b"]), "admin").unwrap_err().contains("no spaces"));
        assert!(valid("write-hard") && !valid("-x") && !valid(&"x".repeat(33)));
        assert!(tags.delete("default", "shared-expenses").unwrap());
        assert!(tags.list("default").is_empty());
    }
}
