//! Flows: which servers' data may reach which other servers' writes, kept per workspace. A run
//! remembers every upstream tool it has read from; a write to another server then needs a flow
//! from each of them. Calls within one server need none. Admins set flows on the admin page.
//! What a run saves in memory carries the servers it had read, so a later run that reads it
//! back has read them too; a proposal keeps them until it is approved.

use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use crate::memory::{Item, MemoryStore, now_ms};

/// Store namespace; `_` keeps it out of the agent's reach.
const NS: &str = "_flows";
/// Where the sources of memory items are kept, keyed `<stored namespace> <key>`.
const CARRIED: &str = "_flow_sources";

/// Upstream tools a run has read from, as `(namespace, tool)`.
pub type Sources = Vec<(String, String)>;

fn add(read: &mut Sources, more: impl IntoIterator<Item = (String, String)>) {
    for s in more {
        if !read.contains(&s) {
            read.push(s);
        }
    }
}

/// Keeps `read` up to date across `memory.<verb>(args)`, which returned `out`: a put records
/// the run's sources with the item, a read adds the item's sources to the run.
pub fn carry(
    store: &dyn MemoryStore,
    workspace: &str,
    verb: &str,
    args: &serde_json::Value,
    out: &serde_json::Value,
    read: &Mutex<Sources>,
) -> Result<(), String> {
    let key = |ns: &serde_json::Value, key: &serde_json::Value| {
        Some(format!("{} {}", crate::auth::scoped(workspace, ns.as_str()?), key.as_str()?))
    };
    let mut read = read.lock().expect("read lock");
    let items: Vec<String> = match verb {
        "put" | "delete" => {
            let Some(k) = key(&args["ns"], &args["key"]) else { return Ok(()) };
            if verb == "delete" || read.is_empty() {
                store.delete(CARRIED, &k)?;
            } else {
                let value = serde_json::to_value(&*read).map_err(|e| e.to_string())?;
                store.put(&Item { ns: CARRIED.into(), key: k, value, by: "composer".into(), updated_at: now_ms() })?;
            }
            return Ok(());
        }
        "get" if !out.is_null() => key(&args["ns"], &args["key"]).into_iter().collect(),
        "list" | "search" => out.as_array().into_iter().flatten().filter_map(|i| key(&i["ns"], &i["key"])).collect(),
        _ => vec![],
    };
    for k in items {
        if let Some(item) = store.get(CARRIED, &k)? {
            add(&mut read, serde_json::from_value::<Sources>(item.value).unwrap_or_default());
        }
    }
    Ok(())
}

/// The same for `files.<verb>(args)`, which returned `out`: a file made in a run that had read
/// something keeps those sources, and whoever opens it takes them on.
pub fn carry_file(
    store: &dyn MemoryStore,
    verb: &str,
    args: &serde_json::Value,
    out: &serde_json::Value,
    read: &Mutex<Sources>,
) -> Result<(), String> {
    let key = |id: &serde_json::Value| id.as_str().map(|id| format!("file {id}"));
    let mut read = read.lock().expect("read lock");
    match verb {
        "put" | "fetch" => {
            if let (Some(k), false) = (key(&out["id"]), read.is_empty()) {
                let value = serde_json::to_value(&*read).map_err(|e| e.to_string())?;
                store.put(&Item { ns: CARRIED.into(), key: k, value, by: "composer".into(), updated_at: now_ms() })?;
            }
        }
        "delete" => {
            if let Some(k) = key(&args["id"]) {
                store.delete(CARRIED, &k)?;
            }
        }
        "get" | "text" | "read" | "downloadUrl" | "putTo" => {
            if let Some(item) = key(&args["id"]).map(|k| store.get(CARRIED, &k)).transpose()?.flatten() {
                add(&mut read, serde_json::from_value::<Sources>(item.value).unwrap_or_default());
            }
        }
        _ => {}
    }
    Ok(())
}

/// Records that the run read `tool` of `ns`.
pub fn note(read: &Mutex<Sources>, ns: &str, tool: &str) {
    add(&mut read.lock().expect("read lock"), [(ns.to_string(), tool.to_string())]);
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Flow {
    pub id: String,
    pub workspace: String,
    /// `server` (every tool of it) or `server.tool`.
    pub source: String,
    pub sink: String,
    pub by: String,
    /// Unix milliseconds.
    pub at: u64,
}

/// `pattern` names `ns` or one of its tools, by upstream or JavaScript name. The server may be
/// written as its name (`rustfs-caro`) or its namespace (`rustfsCaro`).
fn covers(pattern: &str, ns: &str, tool: &str) -> bool {
    match pattern.split_once('.') {
        None => crate::registry::namespace(pattern) == ns,
        Some((p_ns, p_tool)) => {
            crate::registry::namespace(p_ns) == ns && (p_tool == tool || p_tool == crate::registry::js_name(tool))
        }
    }
}

fn check(pattern: &str) -> Result<(), String> {
    let ok = !pattern.is_empty()
        && !pattern.chars().any(char::is_whitespace)
        && pattern.split_once('.').is_none_or(|(ns, tool)| !ns.is_empty() && !tool.is_empty());
    if ok { Ok(()) } else { Err(format!("{pattern:?} must be a server or server.tool, without spaces")) }
}

#[derive(Default)]
pub struct Flows {
    all: Mutex<Vec<Flow>>,
    store: Option<Arc<dyn MemoryStore>>,
}

impl Flows {
    pub fn with_store(store: Arc<dyn MemoryStore>) -> Result<Self, String> {
        let all =
            store.list(NS, "", usize::MAX)?.into_iter().filter_map(|i| serde_json::from_value(i.value).ok()).collect();
        Ok(Self { all: Mutex::new(all), store: Some(store) })
    }

    /// Lets data read from `source` reach `sink` in `workspace`. Allowing the same flow twice
    /// returns the first.
    pub fn allow(&self, workspace: &str, source: &str, sink: &str, by: &str) -> Result<Flow, String> {
        check(source)?;
        check(sink)?;
        let mut all = self.all.lock().expect("flows lock");
        if let Some(f) = all.iter().find(|f| f.workspace == workspace && f.source == source && f.sink == sink) {
            return Ok(f.clone());
        }
        let f = Flow {
            id: format!("f{}", super::approvals::random_id()),
            workspace: workspace.into(),
            source: source.into(),
            sink: sink.into(),
            by: by.into(),
            at: now_ms(),
        };
        if let Some(store) = &self.store {
            let value = serde_json::to_value(&f).map_err(|e| e.to_string())?;
            store.put(&Item { ns: NS.into(), key: f.id.clone(), value, by: by.into(), updated_at: f.at })?;
        }
        all.push(f.clone());
        Ok(f)
    }

    pub fn remove(&self, workspace: &str, id: &str) -> Result<(), String> {
        let mut all = self.all.lock().expect("flows lock");
        let before = all.len();
        all.retain(|f| !(f.id == id && f.workspace == workspace));
        if all.len() == before {
            return Err(format!("no flow {id}"));
        }
        if let Some(store) = &self.store {
            store.delete(NS, id)?;
        }
        Ok(())
    }

    pub fn list(&self, workspace: &str) -> Vec<Flow> {
        self.all.lock().expect("flows lock").iter().filter(|f| f.workspace == workspace).cloned().collect()
    }

    /// Whether a run that read each `(ns, tool)` of `read` may call `tool` of `ns`, a write.
    /// The error names the first missing flow. Data moves freely between two servers that
    /// `trusted` names: an admin vetted both, so only untrusted ones are fenced by flows.
    pub fn check(
        &self,
        workspace: &str,
        read: &[(String, String)],
        ns: &str,
        tool: &str,
        trusted: impl Fn(&str) -> bool,
    ) -> Result<(), String> {
        let all = self.all.lock().expect("flows lock");
        let sink_trusted = trusted(ns);
        let mine: Vec<&Flow> = all.iter().filter(|f| f.workspace == workspace && covers(&f.sink, ns, tool)).collect();
        for (src_ns, src_tool) in read.iter().filter(|(src_ns, _)| src_ns != ns) {
            if sink_trusted && trusted(src_ns) {
                continue;
            }
            if !mine.iter().any(|f| covers(&f.source, src_ns, src_tool)) {
                let (src, sink) = (crate::registry::js_name(src_tool), crate::registry::js_name(tool));
                return Err(format!(
                    "denied: this run read {src_ns}.{src}, and data from {src_ns} may not reach {ns}.{sink} in this workspace; an admin can allow the flow {src_ns} -> {ns} (or {src_ns}.{src} -> {ns}.{sink}) on the admin page, or an admin can mark both servers trusted"
                ));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::Flows;

    fn none(_: &str) -> bool {
        false
    }

    fn read(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect()
    }

    #[test]
    fn cross_server_writes_need_a_flow_in_their_workspace() {
        let store = crate::memory::open("memory").unwrap();
        let f = Flows::with_store(store.clone()).unwrap();
        let gh = read(&[("github", "get_file")]);
        // Same server, or nothing read: no flow needed.
        assert!(f.check("default", &read(&[("linear", "list")]), "linear", "create_issue", none).is_ok());
        assert!(f.check("default", &[], "linear", "create_issue", none).is_ok());
        let err = f.check("default", &gh, "linear", "create_issue", none).unwrap_err();
        assert!(err.starts_with("denied") && err.contains("github -> linear"), "{err}");
        // A flow written with server names matches their namespaces.
        let named = Flows::default();
        named.allow("default", "rama-judicial", "rustfs-caro", "ana").unwrap();
        let judicial = read(&[("ramaJudicial", "publicaciones")]);
        assert!(named.check("default", &judicial, "rustfsCaro", "presigned_url", none).is_ok());
        assert!(named.check("default", &judicial, "other", "presigned_url", none).is_err());

        let rule = f.allow("default", "github", "linear.create_issue", "admin").unwrap();
        assert_eq!(f.allow("default", "github", "linear.create_issue", "admin").unwrap().id, rule.id, "no duplicates");
        assert!(f.check("default", &gh, "linear", "create_issue", none).is_ok());
        assert!(f.check("default", &gh, "linear", "delete_issue", none).is_err(), "only the named sink");
        assert!(f.check("research", &gh, "linear", "create_issue", none).is_err(), "only its workspace");
        // Every server read needs its own flow.
        assert!(
            f.check("default", &read(&[("github", "x"), ("gmail", "search")]), "linear", "create_issue", none).is_err()
        );

        f.allow("default", "gmail.search", "linear", "admin").unwrap();
        assert!(f.check("default", &read(&[("gmail", "search")]), "linear", "anything", none).is_ok());
        assert!(f.check("default", &read(&[("gmail", "get_message")]), "linear", "anything", none).is_err());

        assert!(f.allow("default", "git hub", "linear", "admin").is_err());
        assert!(f.allow("default", "github.", "linear", "admin").is_err());

        let again = Flows::with_store(store).unwrap();
        assert_eq!(again.list("default").len(), 2, "flows survive a restart");
        assert!(again.remove("research", &rule.id).is_err(), "another workspace cannot remove it");
        again.remove("default", &rule.id).unwrap();
        assert!(again.check("default", &gh, "linear", "create_issue", none).is_err());
    }

    #[test]
    fn trusted_servers_flow_freely_but_only_between_trusted_ones() {
        let f = Flows::with_store(crate::memory::open("memory").unwrap()).unwrap();
        let gh = read(&[("github", "get_file")]);
        let both = |n: &str| n == "github" || n == "linear";
        assert!(f.check("default", &gh, "linear", "create_issue", both).is_ok());
        let sink_only = |n: &str| n == "linear";
        assert!(f.check("default", &gh, "linear", "create_issue", sink_only).is_err(), "an untrusted source is fenced");
        let source_only = |n: &str| n == "github";
        assert!(f.check("default", &gh, "linear", "create_issue", source_only).is_err(), "an untrusted sink is fenced");
    }

    #[test]
    fn a_file_keeps_what_the_run_that_made_it_had_read() {
        use std::sync::Mutex;

        use serde_json::json;
        let store = crate::memory::open("memory").unwrap();
        let mail: Mutex<super::Sources> = Mutex::default();
        super::note(&mail, "gmail", "get_message");
        super::carry_file(store.as_ref(), "put", &json!({}), &json!({"id": "f_1"}), &mail).unwrap();
        // Another run opens the file and has read from gmail too, whatever it reads from there.
        let later: Mutex<super::Sources> = Mutex::default();
        super::carry_file(store.as_ref(), "text", &json!({"id": "f_1"}), &json!({}), &later).unwrap();
        assert_eq!(later.lock().unwrap().len(), 1);
        super::carry_file(store.as_ref(), "delete", &json!({"id": "f_1"}), &json!({}), &later).unwrap();
        let after: Mutex<super::Sources> = Mutex::default();
        super::carry_file(store.as_ref(), "text", &json!({"id": "f_1"}), &json!({}), &after).unwrap();
        assert!(after.lock().unwrap().is_empty(), "a deleted file carries nothing");
    }
}
