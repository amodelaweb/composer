//! Proposals: writes waiting for a human. Approving runs the stored arguments exactly once.

use std::{
    collections::{HashMap, VecDeque},
    io::Read,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::memory::{Item, MemoryStore, now_ms};

const EXPIRY_MS: u64 = 24 * 3600 * 1000;
/// Store namespace for proposals; `_` keeps it out of the agent's reach.
const NS: &str = "_proposals";
const HOUR: Duration = Duration::from_secs(3600);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Pending,
    /// Approved and running; a second approval is refused.
    Running,
    Done,
    Failed,
    Rejected,
    Expired,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Pending => "pending",
            Status::Running => "running",
            Status::Done => "done",
            Status::Failed => "failed",
            Status::Rejected => "rejected",
            Status::Expired => "expired",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Proposal {
    pub id: String,
    /// The workspace whose run proposed it; only its approvers see and decide it.
    #[serde(default = "default_workspace")]
    pub workspace: String,
    /// Who ran the code that proposed it: a personal server's write runs with their
    /// credentials, whoever approves it.
    #[serde(default)]
    pub by: Option<String>,
    pub namespace: String,
    pub tool: String,
    pub args: Value,
    pub reason: String,
    /// Upstream tools the proposing run had read: approval checks their flows again.
    #[serde(default)]
    pub sources: Vec<(String, String)>,
    pub status: Status,
    pub result: Option<Value>,
    pub error: Option<String>,
    /// Unix milliseconds.
    pub created_at: u64,
}

fn default_workspace() -> String {
    crate::auth::DEFAULT_WORKSPACE.into()
}

/// Proposals in memory, written through to the store when there is one, so they survive a
/// restart. Rate counters stay in memory: losing them only resets an hourly window.
#[derive(Default)]
pub struct Approvals {
    proposals: Mutex<HashMap<String, Proposal>>,
    auto_writes: Mutex<HashMap<String, VecDeque<Instant>>>,
    store: Option<Arc<dyn MemoryStore>>,
}

impl Approvals {
    /// Loads stored proposals. One that was running when the server stopped is marked failed,
    /// not re-run: whether a half-finished write is safe to repeat is unknown.
    pub fn with_store(store: Arc<dyn MemoryStore>) -> Result<Self, String> {
        let mut proposals = HashMap::new();
        for item in store.list(NS, "", usize::MAX)? {
            let Ok(mut p) = serde_json::from_value::<Proposal>(item.value) else { continue };
            if p.status == Status::Running {
                p.status = Status::Failed;
                p.error = Some("interrupted by a restart; check the upstream before proposing again".into());
                save(&store, &p);
            }
            proposals.insert(p.id.clone(), p);
        }
        Ok(Self { proposals: Mutex::new(proposals), auto_writes: Mutex::default(), store: Some(store) })
    }

    fn persist(&self, p: &Proposal) {
        if let Some(store) = &self.store {
            save(store, p);
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn propose(
        &self,
        workspace: &str,
        by: Option<&str>,
        namespace: &str,
        tool: &str,
        args: Value,
        reason: String,
        sources: &[(String, String)],
    ) -> Proposal {
        let p = Proposal {
            id: random_id(),
            workspace: workspace.into(),
            by: by.map(str::to_string),
            namespace: namespace.into(),
            tool: tool.into(),
            args,
            reason,
            sources: sources.to_vec(),
            status: Status::Pending,
            result: None,
            error: None,
            created_at: now_ms(),
        };
        self.proposals.lock().expect("approvals lock").insert(p.id.clone(), p.clone());
        self.persist(&p);
        p
    }

    /// Moves a pending, unexpired proposal of `workspace` to running and hands it out. Single use.
    pub fn start(&self, workspace: &str, id: &str) -> Result<Proposal, String> {
        let mut all = self.proposals.lock().expect("approvals lock");
        let p = all.get_mut(id).filter(|p| p.workspace == workspace).ok_or_else(|| format!("no proposal {id}"))?;
        expire(p);
        if p.status != Status::Pending {
            return Err(format!("proposal {id} is {}", p.status.as_str()));
        }
        p.status = Status::Running;
        self.persist(p);
        Ok(p.clone())
    }

    pub fn finish(&self, id: &str, outcome: &Result<Value, String>) {
        if let Some(p) = self.proposals.lock().expect("approvals lock").get_mut(id) {
            match outcome {
                Ok(v) => (p.status, p.result) = (Status::Done, Some(v.clone())),
                Err(e) => (p.status, p.error) = (Status::Failed, Some(e.clone())),
            }
            self.persist(p);
        }
    }

    pub fn reject(&self, workspace: &str, id: &str) -> Result<(), String> {
        let mut all = self.proposals.lock().expect("approvals lock");
        let p = all.get_mut(id).filter(|p| p.workspace == workspace).ok_or_else(|| format!("no proposal {id}"))?;
        expire(p);
        if p.status != Status::Pending {
            return Err(format!("proposal {id} is {}", p.status.as_str()));
        }
        p.status = Status::Rejected;
        self.persist(p);
        Ok(())
    }

    /// Proposals of `workspace`, newest first, optionally filtered by status.
    pub fn list(&self, workspace: &str, status: Option<&str>) -> Vec<Proposal> {
        let mut all = self.proposals.lock().expect("approvals lock");
        all.values_mut().for_each(expire);
        let mut out: Vec<Proposal> = all
            .values()
            .filter(|p| p.workspace == workspace && status.is_none_or(|s| p.status.as_str() == s))
            .cloned()
            .collect();
        out.sort_by_key(|p| std::cmp::Reverse(p.created_at));
        out
    }

    pub fn get(&self, workspace: &str, id: &str) -> Option<Proposal> {
        let mut all = self.proposals.lock().expect("approvals lock");
        let p = all.get_mut(id).filter(|p| p.workspace == workspace)?;
        expire(p);
        Some(p.clone())
    }

    /// Auto writes by this key in the last hour.
    /// Counts one auto write of `key` against the hourly cap before it runs, and returns how
    /// many came before it in the last hour. Overlapping calls each see the others.
    pub fn reserve_auto(&self, key: &str) -> (usize, Instant) {
        let mut all = self.auto_writes.lock().expect("rate lock");
        let q = all.entry(key.to_string()).or_default();
        while q.front().is_some_and(|t| t.elapsed() > HOUR) {
            q.pop_front();
        }
        let (before, at) = (q.len(), Instant::now());
        q.push_back(at);
        (before, at)
    }

    /// Takes back a reservation whose write did not happen (failed, refused or held for approval).
    pub fn release_auto(&self, key: &str, at: Instant) {
        if let Some(q) = self.auto_writes.lock().expect("rate lock").get_mut(key)
            && let Some(i) = q.iter().position(|t| *t == at)
        {
            q.remove(i);
        }
    }
}

fn expire(p: &mut Proposal) {
    if p.status == Status::Pending && now_ms().saturating_sub(p.created_at) > EXPIRY_MS {
        p.status = Status::Expired;
    }
}

fn save(store: &Arc<dyn MemoryStore>, p: &Proposal) {
    let item = Item {
        ns: NS.into(),
        key: p.id.clone(),
        value: serde_json::to_value(p).unwrap_or_default(),
        by: "composer".into(),
        updated_at: now_ms(),
    };
    if let Err(e) = store.put(&item) {
        tracing::error!("saving proposal {}: {e}", p.id);
    }
}

pub(crate) fn random_id() -> String {
    let mut buf = [0u8; 8];
    std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut buf)).expect("read /dev/urandom");
    hex::encode(buf)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{Approvals, Status};
    use crate::memory;

    #[test]
    fn approval_is_single_use_and_rejection_is_final() {
        let a = Approvals::default();
        let p = a.propose("default", None, "gmail", "reply", json!({"to": "x"}), "needs approval".into(), &[]);
        let started = a.start("default", &p.id).unwrap();
        assert_eq!(started.args, json!({"to": "x"}));
        assert!(a.start("default", &p.id).unwrap_err().contains("running"));
        a.finish(&p.id, &Ok(json!({"id": "m1"})));
        assert_eq!(a.get("default", &p.id).unwrap().status, Status::Done);
        assert!(a.reject("default", &p.id).is_err());

        let q = a.propose("default", None, "gmail", "reply", json!({}), "r".into(), &[]);
        a.reject("default", &q.id).unwrap();
        assert!(a.start("default", &q.id).unwrap_err().contains("rejected"));
        assert_eq!(a.list("default", Some("rejected")).len(), 1);
        // Another workspace sees none of them and cannot decide them.
        assert!(a.list("research", None).is_empty());
        let r = a.propose("research", None, "gmail", "reply", json!({}), "r".into(), &[]);
        assert!(a.get("default", &r.id).is_none());
        assert_eq!(a.start("default", &r.id).unwrap_err(), format!("no proposal {}", r.id));
        assert!(a.reject("default", &r.id).is_err());
        assert!(a.start("research", &r.id).is_ok());
    }

    #[test]
    fn stale_proposals_expire() {
        let a = Approvals::default();
        let p = a.propose("default", None, "gmail", "reply", json!({}), "r".into(), &[]);
        a.proposals.lock().unwrap().get_mut(&p.id).unwrap().created_at -= 25 * 3600 * 1000;
        assert!(a.start("default", &p.id).unwrap_err().contains("expired"));
    }

    #[test]
    fn proposals_survive_a_restart_and_interrupted_ones_fail() {
        let store = memory::open("memory").unwrap();
        let a = Approvals::with_store(store.clone()).unwrap();
        let waiting = a.propose("default", None, "gmail", "reply", json!({"to": "dean"}), "needs approval".into(), &[]);
        let running = a.propose("default", None, "todoist", "add-tasks", json!({}), "r".into(), &[]);
        a.start("default", &running.id).unwrap();

        let b = Approvals::with_store(store).unwrap();
        assert_eq!(b.get("default", &waiting.id).unwrap().status, Status::Pending);
        assert_eq!(b.start("default", &waiting.id).unwrap().args, json!({"to": "dean"}));
        let interrupted = b.get("default", &running.id).unwrap();
        assert_eq!(interrupted.status, Status::Failed);
        assert!(interrupted.error.unwrap().contains("restart"));
    }

    #[test]
    fn auto_write_counter_counts_per_key() {
        let a = Approvals::default();
        assert_eq!(a.reserve_auto("gmail.trash_message").0, 0);
        let (before, second) = a.reserve_auto("gmail.trash_message");
        assert_eq!(before, 1);
        assert_eq!(a.reserve_auto("gmail.reply").0, 0);
        // A write that did not happen gives its place back.
        a.release_auto("gmail.trash_message", second);
        assert_eq!(a.reserve_auto("gmail.trash_message").0, 1);
    }
}
