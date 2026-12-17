//! Leases: autonomy an agent asks for once, at the start of a task. A human approves it in the
//! chat; then, until it expires, the agent's runs that name it make the writes it covers without
//! asking. A lease never overrides a manifest's `deny`, nor an unpinned, changed or unclassified
//! tool: those are decided before any autonomy applies.

use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use crate::memory::{Item, MemoryStore, now_ms};

/// Store namespace; `_` keeps it out of the agent's reach.
const NS: &str = "_leases";
pub const DEFAULT_MINUTES: u64 = 120;
pub const MAX_MINUTES: u64 = 24 * 60;
/// Writes per tool per hour a lease allows, unless it asks for fewer.
pub const DEFAULT_PER_HOUR: usize = 200;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Lease {
    pub id: String,
    pub workspace: String,
    /// The principal that asked; only its runs may use the lease.
    pub client: String,
    pub purpose: String,
    /// What it covers; empty is every write on every server.
    pub scope: Vec<Allow>,
    pub minutes: u64,
    /// Unix milliseconds; set when approved.
    pub expires: Option<u64>,
    pub max_per_hour: usize,
    /// `pending`, `active` or `revoked`.
    pub status: String,
    /// Who approved it.
    pub by: Option<String>,
    pub at: u64,
}

/// One server, and on it some tools, one risk class, or (neither) all its writes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Allow {
    pub server: String,
    #[serde(default)]
    pub tools: Vec<String>,
    pub risk: Option<String>,
}

impl Lease {
    /// Whether it covers `tool` (upstream or JavaScript name) of class `risk` on the server
    /// called `server` or `namespace`.
    pub fn covers(&self, server: &str, namespace: &str, tool: &str, js: &str, risk: &str) -> bool {
        self.scope.is_empty()
            || self.scope.iter().any(|a| {
                (a.server == server || a.server == namespace)
                    && match (&a.tools[..], &a.risk) {
                        ([], None) => true,
                        (tools, risk_class) => {
                            tools.iter().any(|t| t == tool || t == js) || risk_class.as_deref() == Some(risk)
                        }
                    }
            })
    }

    /// In force now: approved, not revoked, not expired.
    pub fn live(&self, now: u64) -> bool {
        self.status == "active" && self.expires.is_some_and(|e| now < e)
    }

    /// What it covers, in words, for the human deciding.
    pub fn describe(&self) -> String {
        if self.scope.is_empty() {
            return "every write on every server".into();
        }
        let parts: Vec<String> = self
            .scope
            .iter()
            .map(|a| match (&a.tools[..], &a.risk) {
                ([], None) => format!("{}: every write", a.server),
                (tools, risk) => {
                    let mut what: Vec<String> = tools.to_vec();
                    what.extend(risk.iter().map(|r| format!("any {r}")));
                    format!("{}: {}", a.server, what.join(", "))
                }
            })
            .collect();
        parts.join("; ")
    }
}

#[derive(Default)]
pub struct Leases {
    all: Mutex<Vec<Lease>>,
    store: Option<Arc<dyn MemoryStore>>,
}

impl Leases {
    pub fn with_store(store: Arc<dyn MemoryStore>) -> Result<Self, String> {
        let all =
            store.list(NS, "", usize::MAX)?.into_iter().filter_map(|i| serde_json::from_value(i.value).ok()).collect();
        Ok(Self { all: Mutex::new(all), store: Some(store) })
    }

    /// A pending lease for `client`; nothing is allowed until a human approves it.
    pub fn request(
        &self,
        workspace: &str,
        client: &str,
        purpose: &str,
        scope: Vec<Allow>,
        minutes: Option<u64>,
        max_per_hour: Option<usize>,
    ) -> Result<Lease, String> {
        let minutes = minutes.unwrap_or(DEFAULT_MINUTES);
        if !(1..=MAX_MINUTES).contains(&minutes) {
            return Err(format!("a lease lasts 1 to {MAX_MINUTES} minutes"));
        }
        if purpose.trim().is_empty() {
            return Err("say what the lease is for (`purpose`)".into());
        }
        let lease = Lease {
            id: format!("l{}", super::approvals::random_id()),
            workspace: workspace.into(),
            client: client.into(),
            purpose: purpose.trim().into(),
            scope,
            minutes,
            expires: None,
            max_per_hour: max_per_hour.unwrap_or(DEFAULT_PER_HOUR).clamp(1, DEFAULT_PER_HOUR),
            status: "pending".into(),
            by: None,
            at: now_ms(),
        };
        self.save(&lease);
        self.all.lock().expect("leases lock").push(lease.clone());
        Ok(lease)
    }

    /// Approves a pending lease: it runs from now for its minutes.
    pub fn approve(&self, workspace: &str, id: &str, by: &str) -> Result<Lease, String> {
        self.change(workspace, id, |l| {
            if l.status != "pending" {
                return Err(format!("lease {id} is {}", l.status));
            }
            l.status = "active".into();
            l.expires = Some(now_ms() + l.minutes * 60_000);
            l.by = Some(by.into());
            Ok(())
        })
    }

    pub fn revoke(&self, workspace: &str, id: &str) -> Result<Lease, String> {
        self.change(workspace, id, |l| {
            l.status = "revoked".into();
            Ok(())
        })
    }

    /// The lease `id`, if `client` may use it in `workspace` right now.
    pub fn usable(&self, workspace: &str, client: &str, id: &str) -> Option<Lease> {
        let now = now_ms();
        self.all
            .lock()
            .expect("leases lock")
            .iter()
            .find(|l| l.id == id && l.workspace == workspace && l.client == client && l.live(now))
            .cloned()
    }

    /// Newest first; expired ones a day old are left out.
    pub fn list(&self, workspace: &str) -> Vec<Lease> {
        let cutoff = now_ms().saturating_sub(24 * 3_600_000);
        let mut out: Vec<Lease> = self
            .all
            .lock()
            .expect("leases lock")
            .iter()
            .filter(|l| l.workspace == workspace && l.expires.unwrap_or(l.at) > cutoff)
            .cloned()
            .collect();
        out.sort_by_key(|l| std::cmp::Reverse(l.at));
        out
    }

    fn change(
        &self,
        workspace: &str,
        id: &str,
        f: impl FnOnce(&mut Lease) -> Result<(), String>,
    ) -> Result<Lease, String> {
        let mut all = self.all.lock().expect("leases lock");
        let lease = all.iter_mut().find(|l| l.id == id && l.workspace == workspace).ok_or(format!("no lease {id}"))?;
        f(lease)?;
        let lease = lease.clone();
        drop(all);
        self.save(&lease);
        Ok(lease)
    }

    fn save(&self, l: &Lease) {
        if let Some(store) = &self.store {
            let value = serde_json::to_value(l).unwrap_or_default();
            let item = Item { ns: NS.into(), key: l.id.clone(), value, by: l.client.clone(), updated_at: now_ms() };
            if let Err(e) = store.put(&item) {
                tracing::error!("saving lease {}: {e}", l.id);
            }
        }
    }
}

/// `scope` as an agent writes it: `"all"`, or a list of `{server, tools?, risk?}`.
pub fn parse_scope(v: &serde_json::Value) -> Result<Vec<Allow>, String> {
    match v {
        serde_json::Value::String(s) if s == "all" => Ok(vec![]),
        serde_json::Value::Array(_) => {
            let list: Vec<Allow> = serde_json::from_value(v.clone())
                .map_err(|e| format!("scope: {e} (use [{{server, tools?, risk?}}])"))?;
            if list.is_empty() {
                return Err("scope: name at least one server, or \"all\"".into());
            }
            for a in &list {
                if let Some(r) = &a.risk
                    && !["write-soft", "write-hard"].contains(&r.as_str())
                {
                    return Err(format!("scope: risk {r:?} is not write-soft or write-hard"));
                }
            }
            Ok(list)
        }
        _ => Err("scope is \"all\" or a list of {server, tools?, risk?}".into()),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{Leases, parse_scope};

    #[test]
    fn leases_cover_what_was_approved_for_the_client_that_asked_until_they_end() {
        let store = crate::memory::open("memory").unwrap();
        let leases = Leases::with_store(store.clone()).unwrap();
        let scope = parse_scope(&json!([
            {"server": "google-calendar", "tools": ["delete_event", "moveEvent"]},
            {"server": "todoist", "risk": "write-soft"},
        ]))
        .unwrap();
        let l = leases.request("default", "me", "Clean up next week", scope, Some(60), None).unwrap();
        assert!(leases.usable("default", "me", &l.id).is_none(), "pending until approved");
        leases.approve("default", &l.id, "me").unwrap();
        assert!(leases.approve("default", &l.id, "me").is_err(), "approved once");
        let live = leases.usable("default", "me", &l.id).expect("active");
        assert!(live.covers("google-calendar", "googleCalendar", "delete_event", "deleteEvent", "write-hard"));
        assert!(live.covers("google-calendar", "googleCalendar", "move_event", "moveEvent", "write-soft"));
        assert!(!live.covers("google-calendar", "googleCalendar", "create_event", "createEvent", "write-soft"));
        assert!(live.covers("todoist", "todoist", "add-tasks", "addTasks", "write-soft"));
        assert!(!live.covers("todoist", "todoist", "delete-object", "deleteObject", "write-hard"));
        assert!(leases.usable("default", "someone-else", &l.id).is_none(), "only the client that asked");
        assert!(leases.usable("research", "me", &l.id).is_none(), "only its workspace");

        // Kept across a restart; revoking ends it.
        let again = Leases::with_store(store).unwrap();
        assert!(again.usable("default", "me", &l.id).is_some());
        again.revoke("default", &l.id).unwrap();
        assert!(again.usable("default", "me", &l.id).is_none());

        let all = parse_scope(&json!("all")).unwrap();
        let every = leases.request("default", "me", "Everything", all, None, None).unwrap();
        assert!(every.covers("any", "any", "x", "x", "write-hard"));
        assert!(parse_scope(&json!([{"server": "x", "risk": "read"}])).is_err());
        assert!(leases.request("default", "me", "", vec![], None, None).is_err());
        assert!(leases.request("default", "me", "x", vec![], Some(10_000), None).is_err());
    }
}
