//! MCP Events (`io.modelcontextprotocol/events`, protocol 2026-07-28): the Composer offers
//! event types to its clients, so an agent can subscribe and start working when one happens.
//!
//! Events come from triggers (`plugins/triggers/*.yaml`): a schedule, an inbound webhook or
//! an upstream server's own events run a saved script, and the script calls `events.emit`
//! for what an agent should hear about. Every event type declares a small payload in the
//! same flat field language as `judge`, checked on emit, so what reaches an agent is minimal
//! and shaped, never a raw upstream document.
//!
//! Delivery is poll (`events/poll`) and push (`events/stream`). Occurrences are kept in the
//! store with ordered cursors, so a client that was away resumes where it stopped; past the
//! retention window it is told events were skipped (`truncated`).

use std::{
    collections::BTreeMap,
    sync::{Arc, RwLock},
};

use serde_json::{Value, json};
use tokio::sync::broadcast;

use crate::{
    judge::{self, Field},
    memory::{Item, MemoryStore, now_ms},
};

pub const EXTENSION: &str = "io.modelcontextprotocol/events";
const NS: &str = "_events";
/// Occurrences kept per event type.
const RETAIN: usize = 500;
const MAX_FIELD_CHARS: usize = 500;
const DEFAULT_MAX_EVENTS: usize = 50;
pub const NEXT_POLL_MS: u64 = 30_000;

/// An event type a trigger declared.
pub struct EventType {
    /// The workspace whose agents may subscribe.
    pub workspace: String,
    pub name: String,
    pub description: String,
    fields: BTreeMap<String, Field>,
}

impl EventType {
    pub fn new(name: &str, description: &str, payload: &Value) -> Result<Self, String> {
        let ok = !name.is_empty()
            && name.len() <= 80
            && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
        if !ok {
            return Err(format!("event name {name:?} must be letters, digits and . _ -"));
        }
        let fields = judge::parse_fields(payload, &format!("event {name}"))?;
        Ok(Self {
            workspace: crate::auth::DEFAULT_WORKSPACE.into(),
            name: name.into(),
            description: description.trim().into(),
            fields,
        })
    }

    pub fn in_workspace(self, workspace: &str) -> Self {
        Self { workspace: workspace.into(), ..self }
    }

    /// Where its occurrences are kept and how the bus knows it: see `auth::scoped`.
    pub fn key(&self) -> String {
        crate::auth::scoped(&self.workspace, &self.name)
    }

    /// As `events/list` describes it.
    pub fn describe(&self) -> Value {
        json!({
            "name": self.name,
            "description": self.description,
            "delivery": ["poll", "push"],
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": false},
            "payloadSchema": judge::json_schema(&self.fields),
        })
    }
}

/// One delivered event. `seq` is its position; cursors are `seq` as a string.
#[derive(Clone, Debug)]
pub struct Occurrence {
    pub seq: u64,
    pub event_id: String,
    /// The type's key (workspace-scoped); `name` is what subscribers see.
    pub key: String,
    pub name: String,
    pub timestamp: String,
    pub data: Value,
}

impl Occurrence {
    pub fn wire(&self, with_cursor: bool) -> Value {
        let mut v =
            json!({"eventId": self.event_id, "name": self.name, "timestamp": self.timestamp, "data": self.data});
        if with_cursor {
            v["cursor"] = json!(self.seq.to_string());
        }
        v
    }
}

pub struct Bus {
    store: Arc<dyn MemoryStore>,
    types: RwLock<BTreeMap<String, EventType>>,
    live: broadcast::Sender<Occurrence>,
    /// Serializes emits so positions are assigned once each.
    emitting: std::sync::Mutex<()>,
}

impl Bus {
    pub fn new(store: Arc<dyn MemoryStore>) -> Self {
        Self { store, types: RwLock::default(), live: broadcast::channel(256).0, emitting: std::sync::Mutex::default() }
    }

    /// Replaces the declared event types (triggers are reloaded as a set).
    pub fn set_types(&self, types: Vec<EventType>) {
        *self.types.write().expect("types lock") = types.into_iter().map(|t| (t.key(), t)).collect();
    }

    /// The event types of `workspace`.
    pub fn list(&self, workspace: &str) -> Vec<Value> {
        self.types
            .read()
            .expect("types lock")
            .values()
            .filter(|t| t.workspace == workspace)
            .map(EventType::describe)
            .collect()
    }

    /// Below, `key` is a type's key (`auth::scoped(workspace, name)`).
    pub fn has(&self, key: &str) -> bool {
        self.types.read().expect("types lock").contains_key(key)
    }

    fn name_of(&self, key: &str) -> String {
        self.types.read().expect("types lock").get(key).map_or_else(|| key.to_string(), |t| t.name.clone())
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Occurrence> {
        self.live.subscribe()
    }

    fn put(&self, key: &str, value: Value) -> Result<(), String> {
        self.store.put(&Item { ns: NS.into(), key: key.into(), value, by: "composer".into(), updated_at: now_ms() })
    }

    /// The position of the latest occurrence of `name` (0 before the first).
    pub fn head(&self, name: &str) -> Result<u64, String> {
        Ok(self.store.get(NS, &format!("seq:{name}"))?.and_then(|i| i.value.as_u64()).unwrap_or(0))
    }

    /// Checks `data` against the type's payload and records it. A repeated `event_id` is
    /// ignored (returns `false`), so a trigger may emit the same upstream event twice safely.
    pub fn emit(&self, name: &str, data: Value, event_id: Option<&str>) -> Result<bool, String> {
        let data = {
            let types = self.types.read().expect("types lock");
            let t = types
                .get(name)
                .ok_or_else(|| format!("no event type {name}; declare it under `emits` in a trigger"))?;
            judge::check(&t.fields, data, MAX_FIELD_CHARS, &format!("event {name}"))?
        };
        let _one = self.emitting.lock().expect("emit lock");
        if let Some(id) = event_id
            && self.store.get(NS, &format!("id:{name}:{id}"))?.is_some()
        {
            return Ok(false);
        }
        let seq = self.head(name)? + 1;
        let event_id = event_id.map_or_else(|| format!("{}-{seq}", self.name_of(name)), str::to_string);
        let occ = Occurrence {
            seq,
            event_id,
            key: name.into(),
            name: self.name_of(name),
            timestamp: rfc3339(now_ms()),
            data,
        };
        self.put(
            &format!("occ:{name}:{seq:020}"),
            json!({"eventId": occ.event_id, "timestamp": occ.timestamp, "data": occ.data}),
        )?;
        self.put(&format!("id:{name}:{}", occ.event_id), json!(seq))?;
        self.put(&format!("seq:{name}"), json!(seq))?;
        self.prune(name, seq)?;
        let _ = self.live.send(occ);
        Ok(true)
    }

    fn prune(&self, name: &str, head: u64) -> Result<(), String> {
        if head <= RETAIN as u64 {
            return Ok(());
        }
        let keep_from = head - RETAIN as u64 + 1;
        for item in self.store.list(NS, &format!("occ:{name}:"), usize::MAX)? {
            if position(&item.key).is_some_and(|s| s < keep_from) {
                self.store.delete(NS, &item.key)?;
                if let Some(id) = item.value["eventId"].as_str() {
                    self.store.delete(NS, &format!("id:{name}:{id}"))?;
                }
            }
        }
        Ok(())
    }

    /// Occurrences of `name` after `cursor`, oldest first: `(events, next cursor, truncated, has_more)`.
    /// No cursor means "from now". `max_age_ms` bounds replay from an old cursor.
    pub fn read(
        &self,
        name: &str,
        cursor: Option<&str>,
        max: Option<usize>,
        max_age_ms: Option<u64>,
    ) -> Result<(Vec<Occurrence>, u64, bool, bool), String> {
        if !self.has(name) {
            return Err(format!("no event type {name}"));
        }
        let head = self.head(name)?;
        let Some(cursor) = cursor else { return Ok((vec![], head, false, false)) };
        let after: u64 = cursor.parse().map_err(|_| format!("cursor {cursor:?} is not one this server gave"))?;
        let max = max.unwrap_or(DEFAULT_MAX_EVENTS).clamp(1, 500);
        let oldest_kept = head.saturating_sub(RETAIN as u64) + 1;
        let mut truncated = after + 1 < oldest_kept && after < head;
        let min_ms = max_age_ms.map(|a| now_ms().saturating_sub(a));
        let (mut events, plain) = (Vec::new(), self.name_of(name));
        for item in self.store.list(NS, &format!("occ:{name}:"), usize::MAX)? {
            let Some(seq) = position(&item.key) else { continue };
            if seq <= after {
                continue;
            }
            if let Some(min) = min_ms
                && item.updated_at < min
            {
                truncated = true;
                continue;
            }
            if events.len() == max {
                break;
            }
            events.push(Occurrence {
                seq,
                event_id: item.value["eventId"].as_str().unwrap_or_default().to_string(),
                key: name.into(),
                name: plain.clone(),
                timestamp: item.value["timestamp"].as_str().unwrap_or_default().to_string(),
                data: item.value["data"].clone(),
            });
        }
        let next = events.last().map_or(after.min(head), |e| e.seq);
        let has_more = next < head;
        Ok((events, next, truncated, has_more))
    }
}

fn position(key: &str) -> Option<u64> {
    key.rsplit(':').next()?.parse().ok()
}

/// Unix milliseconds as RFC 3339 UTC, e.g. `2026-12-15T20:04:05.123Z`.
pub fn rfc3339(ms: u64) -> String {
    let (secs, millis) = (ms / 1000, ms % 1000);
    let (days, rem) = (secs / 86_400, secs % 86_400);
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{millis:03}Z", rem / 3600, rem % 3600 / 60, rem % 60)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{Bus, EventType, rfc3339};
    use crate::memory;

    fn bus() -> Bus {
        let bus = Bus::new(memory::open("memory").unwrap());
        let payload = json!({"subject": "string", "kind": {"enum": ["task", "event"]}});
        bus.set_types(vec![EventType::new("mail.important", "Mail that needs me.", &payload).unwrap()]);
        bus
    }

    #[test]
    fn cursors_resume_where_a_client_stopped() {
        let bus = bus();
        // A client that subscribes now starts from now.
        let (events, now, truncated, _) = bus.read("mail.important", None, None, None).unwrap();
        assert_eq!((events.len(), now, truncated), (0, 0, false));
        for s in ["a", "b", "c"] {
            assert!(bus.emit("mail.important", json!({"subject": s, "kind": "task"}), Some(s)).unwrap());
        }
        // The same upstream event twice is one occurrence.
        assert!(!bus.emit("mail.important", json!({"subject": "a", "kind": "task"}), Some("a")).unwrap());
        let (events, cursor, _, more) = bus.read("mail.important", Some(&now.to_string()), Some(2), None).unwrap();
        assert_eq!(
            (events.iter().map(|e| e.event_id.as_str()).collect::<Vec<_>>(), cursor, more),
            (vec!["a", "b"], 2, true)
        );
        let (events, cursor, _, more) = bus.read("mail.important", Some(&cursor.to_string()), None, None).unwrap();
        assert_eq!((events[0].data["subject"].clone(), cursor, more), (json!("c"), 3, false));
        let (events, cursor, _, _) = bus.read("mail.important", Some("3"), None, None).unwrap();
        assert_eq!((events.len(), cursor), (0, 3));
    }

    #[test]
    fn payloads_are_checked_and_old_cursors_report_gaps() {
        let bus = bus();
        let err = bus.emit("mail.important", json!({"subject": "x", "kind": "delete all"}), None).unwrap_err();
        assert!(err.contains("kind is not a valid"), "{err}");
        assert!(bus.emit("nope", json!({}), None).unwrap_err().contains("declare it under `emits`"));
        // Extra fields never reach a client.
        bus.emit("mail.important", json!({"subject": "x", "kind": "task", "body": "secret"}), None).unwrap();
        let (events, ..) = bus.read("mail.important", Some("0"), None, None).unwrap();
        assert_eq!(events[0].data, json!({"subject": "x", "kind": "task"}));
        for i in 0..520 {
            bus.emit("mail.important", json!({"subject": format!("{i}"), "kind": "event"}), None).unwrap();
        }
        let (events, _, truncated, _) = bus.read("mail.important", Some("1"), Some(1), None).unwrap();
        assert!(truncated, "events before the kept window were dropped");
        assert_eq!(events[0].seq, 521 - 500 + 1);
    }

    #[test]
    fn timestamps_are_rfc3339_utc() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(rfc3339(1_797_370_221_726), "2026-12-15T21:30:21.726Z");
        assert_eq!(rfc3339(951_782_400_000), "2000-02-29T00:00:00.000Z");
    }
}
