//! Proposals: writes waiting for a human. Approving runs the stored arguments exactly once.

use std::{
    collections::{HashMap, VecDeque},
    io::Read,
    sync::Mutex,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use serde::Serialize;
use serde_json::Value;

const EXPIRY: Duration = Duration::from_secs(24 * 3600);
const HOUR: Duration = Duration::from_secs(3600);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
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

#[derive(Debug, Clone, Serialize)]
pub struct Proposal {
    pub id: String,
    pub namespace: String,
    pub tool: String,
    pub args: Value,
    pub reason: String,
    pub status: Status,
    pub result: Option<Value>,
    pub error: Option<String>,
    /// Unix milliseconds.
    pub created_at: u64,
    #[serde(skip)]
    created: Option<Instant>,
}

// shortcut: proposals live in memory and vanish on restart; the SQLite store of step 5 keeps them.
#[derive(Default)]
pub struct Approvals {
    proposals: Mutex<HashMap<String, Proposal>>,
    auto_writes: Mutex<HashMap<String, VecDeque<Instant>>>,
}

impl Approvals {
    pub fn propose(&self, namespace: &str, tool: &str, args: Value, reason: String) -> Proposal {
        let p = Proposal {
            id: random_id(),
            namespace: namespace.into(),
            tool: tool.into(),
            args,
            reason,
            status: Status::Pending,
            result: None,
            error: None,
            created_at: SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64),
            created: Some(Instant::now()),
        };
        self.proposals.lock().expect("approvals lock").insert(p.id.clone(), p.clone());
        p
    }

    /// Moves a pending, unexpired proposal to running and hands it out. Single use.
    pub fn start(&self, id: &str) -> Result<Proposal, String> {
        let mut all = self.proposals.lock().expect("approvals lock");
        let p = all.get_mut(id).ok_or_else(|| format!("no proposal {id}"))?;
        expire(p);
        if p.status != Status::Pending {
            return Err(format!("proposal {id} is {}", p.status.as_str()));
        }
        p.status = Status::Running;
        Ok(p.clone())
    }

    pub fn finish(&self, id: &str, outcome: &Result<Value, String>) {
        if let Some(p) = self.proposals.lock().expect("approvals lock").get_mut(id) {
            match outcome {
                Ok(v) => (p.status, p.result) = (Status::Done, Some(v.clone())),
                Err(e) => (p.status, p.error) = (Status::Failed, Some(e.clone())),
            }
        }
    }

    pub fn reject(&self, id: &str) -> Result<(), String> {
        let mut all = self.proposals.lock().expect("approvals lock");
        let p = all.get_mut(id).ok_or_else(|| format!("no proposal {id}"))?;
        expire(p);
        if p.status != Status::Pending {
            return Err(format!("proposal {id} is {}", p.status.as_str()));
        }
        p.status = Status::Rejected;
        Ok(())
    }

    /// Newest first, optionally filtered by status.
    pub fn list(&self, status: Option<&str>) -> Vec<Proposal> {
        let mut all = self.proposals.lock().expect("approvals lock");
        all.values_mut().for_each(expire);
        let mut out: Vec<Proposal> =
            all.values().filter(|p| status.is_none_or(|s| p.status.as_str() == s)).cloned().collect();
        out.sort_by_key(|p| std::cmp::Reverse(p.created_at));
        out
    }

    pub fn get(&self, id: &str) -> Option<Proposal> {
        let mut all = self.proposals.lock().expect("approvals lock");
        let p = all.get_mut(id)?;
        expire(p);
        Some(p.clone())
    }

    /// Auto writes by this key in the last hour.
    pub fn recent_auto(&self, key: &str) -> usize {
        let mut all = self.auto_writes.lock().expect("rate lock");
        let q = all.entry(key.to_string()).or_default();
        while q.front().is_some_and(|t| t.elapsed() > HOUR) {
            q.pop_front();
        }
        q.len()
    }

    pub fn record_auto(&self, key: &str) {
        self.auto_writes.lock().expect("rate lock").entry(key.to_string()).or_default().push_back(Instant::now());
    }
}

fn expire(p: &mut Proposal) {
    if p.status == Status::Pending && p.created.is_some_and(|c| c.elapsed() > EXPIRY) {
        p.status = Status::Expired;
    }
}

fn random_id() -> String {
    let mut buf = [0u8; 8];
    std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut buf)).expect("read /dev/urandom");
    hex::encode(buf)
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use serde_json::json;

    use super::{Approvals, Status};

    #[test]
    fn approval_is_single_use_and_rejection_is_final() {
        let a = Approvals::default();
        let p = a.propose("gmail", "reply", json!({"to": "x"}), "needs approval".into());
        let started = a.start(&p.id).unwrap();
        assert_eq!(started.args, json!({"to": "x"}));
        assert!(a.start(&p.id).unwrap_err().contains("running"));
        a.finish(&p.id, &Ok(json!({"id": "m1"})));
        assert_eq!(a.get(&p.id).unwrap().status, Status::Done);
        assert!(a.reject(&p.id).is_err());

        let q = a.propose("gmail", "reply", json!({}), "r".into());
        a.reject(&q.id).unwrap();
        assert!(a.start(&q.id).unwrap_err().contains("rejected"));
        assert_eq!(a.list(Some("rejected")).len(), 1);
    }

    #[test]
    fn stale_proposals_expire() {
        let a = Approvals::default();
        let p = a.propose("gmail", "reply", json!({}), "r".into());
        a.proposals.lock().unwrap().get_mut(&p.id).unwrap().created =
            Instant::now().checked_sub(Duration::from_secs(25 * 3600));
        assert!(a.start(&p.id).unwrap_err().contains("expired"));
    }

    #[test]
    fn auto_write_counter_counts_per_key() {
        let a = Approvals::default();
        a.record_auto("gmail.trash_message");
        a.record_auto("gmail.trash_message");
        assert_eq!(a.recent_auto("gmail.trash_message"), 2);
        assert_eq!(a.recent_auto("gmail.reply"), 0);
    }
}
