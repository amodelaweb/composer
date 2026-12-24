//! Run log: one record per execute and per upstream call, in the store. Never stores code,
//! arguments, results or logs, only their shape (type errors keep their message, with the
//! literals cut out). `stats` turns it into usage numbers.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::memory::{Item, MemoryStore};

/// Rough tokens per byte of JSON or code, for estimates only.
const BYTES_PER_TOKEN: f64 = 4.0;

/// Store namespace; keys are `<ms, 20 digits>-<n, 20 digits>`, so they sort by time.
pub const NS: &str = "_runs";
/// Store namespace of each workspace's metrics setting, by workspace name.
const SHARING_NS: &str = "_metrics";

pub struct RunLog {
    store: Arc<dyn MemoryStore>,
    /// Tells apart records written in the same millisecond.
    n: AtomicU64,
}

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

impl RunLog {
    pub fn new(store: Arc<dyn MemoryStore>) -> Self {
        Self { store, n: AtomicU64::new(0) }
    }

    pub fn append(&self, line: Value) {
        let ts = line["ts"].as_u64().unwrap_or_else(now_ms);
        // Both parts fixed-width, so records of one millisecond sort in the order written.
        let key = format!("{ts:020}-{:020}", self.n.fetch_add(1, Ordering::Relaxed));
        let item = Item { ns: NS.into(), key, value: line, by: "composer".into(), updated_at: ts };
        if let Err(e) = self.store.put(&item) {
            tracing::error!("run log write failed: {e}");
        }
    }

    /// Usage over the last `days`, for one workspace or all, and one caller or everyone.
    pub fn stats(&self, days: u32, workspace: Option<&str>, user: Option<&str>) -> Value {
        let lines = self.store.list(NS, "", usize::MAX).unwrap_or_default().into_iter().map(|i| i.value);
        stats(lines.filter(|v| by_user(v, user)), days, workspace)
    }

    /// Whether members of `workspace` see its totals (shared) or only their own runs (private, the default).
    pub fn shared(&self, workspace: &str) -> bool {
        self.store.get(SHARING_NS, workspace).ok().flatten().is_some_and(|i| i.value["shared"] == true)
    }

    pub fn set_shared(&self, workspace: &str, shared: bool, by: &str) -> Result<(), String> {
        let value = json!({"shared": shared});
        self.store.put(&Item {
            ns: SHARING_NS.into(),
            key: workspace.into(),
            value,
            by: by.into(),
            updated_at: now_ms(),
        })
    }

    /// Whose runs `who` reads in `workspace`, asking for `want` (`mine` or `workspace`; by
    /// default an approver's is the workspace, anyone else's their own): `Some(who)` for their
    /// own, None for everyone's. Approvers see everyone's, with each caller's share; members
    /// see the totals only where the workspace shares them.
    pub fn view(
        &self,
        workspace: &str,
        who: &str,
        approver: bool,
        want: Option<&str>,
    ) -> Result<Option<String>, String> {
        match want.unwrap_or(if approver { "workspace" } else { "mine" }) {
            "mine" => Ok(Some(who.to_string())),
            "workspace" if approver || self.shared(workspace) => Ok(None),
            "workspace" => Err(format!("metrics in {workspace} are private: you see your own")),
            other => Err(format!("scope {other:?}: use mine or workspace")),
        }
    }

    /// Runs per hour over the last `hours`, oldest first: `{hour, ok, failed}`, `hour` in ms.
    pub fn hourly(&self, hours: u64, workspace: Option<&str>, user: Option<&str>) -> Vec<Value> {
        let now = now_ms();
        let start = (now / 3_600_000).saturating_sub(hours.saturating_sub(1)) * 3_600_000;
        let mut buckets: Vec<(u64, u64)> = vec![(0, 0); hours as usize];
        for v in self.since(start) {
            if !v["type"].is_null() || !in_workspace(&v, workspace) || !by_user(&v, user) {
                continue;
            }
            let i = ((v["ts"].as_u64().unwrap_or(0).saturating_sub(start)) / 3_600_000) as usize;
            if let Some(b) = buckets.get_mut(i) {
                if v["ok"].as_bool().unwrap_or(false) { b.0 += 1 } else { b.1 += 1 }
            }
        }
        buckets
            .iter()
            .enumerate()
            .map(|(i, (ok, failed))| json!({"hour": start + i as u64 * 3_600_000, "ok": ok, "failed": failed}))
            .collect()
    }

    /// The latest `limit` runs, newest first.
    pub fn recent(&self, limit: usize, workspace: Option<&str>, user: Option<&str>) -> Vec<Value> {
        let all = self.store.list(NS, "", usize::MAX).unwrap_or_default();
        all.into_iter()
            .rev()
            .map(|i| i.value)
            .filter(|v| v["type"] != "call" && in_workspace(v, workspace) && by_user(v, user))
            .take(limit)
            .collect()
    }

    /// Records written at or after `ms`.
    fn since(&self, ms: u64) -> impl Iterator<Item = Value> {
        let from = format!("{ms:020}");
        self.store
            .list(NS, "", usize::MAX)
            .unwrap_or_default()
            .into_iter()
            .filter(move |i| i.key >= from)
            .map(|i| i.value)
    }

    /// One execute. `code` is what the agent sent: the snippet, or the script invocation.
    #[allow(clippy::too_many_arguments)]
    pub fn record(
        &self,
        workspace: &str,
        code: &str,
        script: Option<&str>,
        client: Option<&str>,
        took: Duration,
        ok: bool,
        result_bytes: usize,
        log_lines: usize,
        calls: &[String],
    ) {
        self.append(json!({
            "ts": now_ms(),
            "workspace": workspace,
            "tool": "execute",
            "script": script,
            "client": client,
            "code_sha256": hex::encode(Sha256::digest(code.trim().as_bytes())),
            "code_bytes": code.trim().len(),
            "duration_ms": took.as_millis() as u64,
            "ok": ok,
            "result_bytes": result_bytes,
            "log_lines": log_lines,
            "calls": calls,
        }));
    }

    /// A snippet (`execute`) or script (`save_script`) refused for type errors, so it never
    /// ran. The one to `execute` counts as a failed run.
    #[allow(clippy::too_many_arguments)]
    pub fn record_type_errors(
        &self,
        workspace: &str,
        client: Option<&str>,
        tool: &str,
        code: &str,
        errors: &[String],
        calls: &[String],
        took: Duration,
    ) {
        let errors: Vec<String> = errors.iter().map(|e| redact(e)).collect();
        tracing::warn!(workspace, client, tool, ?calls, ?errors, "type errors");
        let mut line = json!({
            "ts": now_ms(),
            "workspace": workspace,
            "tool": tool,
            "client": client,
            "code_sha256": hex::encode(Sha256::digest(code.trim().as_bytes())),
            "code_bytes": code.trim().len(),
            "duration_ms": took.as_millis() as u64,
            "ok": false,
            "errors": errors,
            "calls": calls,
        });
        if tool == "save_script" {
            line["type"] = json!("save");
        }
        self.append(line);
    }

    /// One upstream call. Outcome: ok, pending (proposal made), denied or error.
    pub fn record_call(
        &self,
        workspace: &str,
        tool: &str,
        client: Option<&str>,
        outcome: &str,
        took: Duration,
        result_bytes: usize,
    ) {
        self.append(json!({
            "ts": now_ms(),
            "workspace": workspace,
            "type": "call",
            "tool": tool,
            "client": client,
            "outcome": outcome,
            "duration_ms": took.as_millis() as u64,
            "result_bytes": result_bytes,
        }));
    }

    /// A `judge` call: like a tool call, plus the tokens the model provider reports.
    #[allow(clippy::too_many_arguments)]
    pub fn record_model(
        &self,
        workspace: &str,
        tool: &str,
        client: Option<&str>,
        outcome: &str,
        took: Duration,
        result_bytes: usize,
        input_tokens: u64,
        output_tokens: u64,
    ) {
        self.append(json!({
            "ts": now_ms(),
            "type": "call",
            "tool": tool,
            "client": client,
            "outcome": outcome,
            "duration_ms": took.as_millis() as u64,
            "result_bytes": result_bytes,
            "workspace": workspace,
            "input_tokens": input_tokens,
            "output_tokens": output_tokens,
        }));
    }
}

/// A compiler message without the string literals it quotes, which may be the user's data.
fn redact(message: &str) -> String {
    let parts = message.split('"').enumerate().map(|(i, part)| if i % 2 == 1 { "…" } else { part });
    parts.collect::<Vec<_>>().join("\"")
}

#[derive(Default)]
struct Agg {
    count: u64,
    ok: u64,
    ms: Vec<u64>,
    bytes: u64,
    outcomes: BTreeMap<String, u64>,
    /// Model tokens, for `judge` calls.
    tokens: (u64, u64),
}

impl Agg {
    fn add(&mut self, ok: bool, ms: u64, bytes: u64) {
        self.count += 1;
        self.ok += u64::from(ok);
        self.ms.push(ms);
        self.bytes += bytes;
    }

    fn summary(&mut self) -> Value {
        self.ms.sort_unstable();
        let p = |q: f64| self.ms.get(((self.ms.len() as f64 - 1.0) * q).round() as usize).copied().unwrap_or(0);
        let mut v = json!({
            "count": self.count,
            "okRate": if self.count == 0 { 0.0 } else { round(self.ok as f64 / self.count as f64) },
            "p50Ms": p(0.5),
            "p95Ms": p(0.95),
            "avgResultBytes": self.bytes.checked_div(self.count).unwrap_or(0),
        });
        if !self.outcomes.is_empty() {
            v["outcomes"] = json!(self.outcomes);
        }
        if self.tokens != (0, 0) {
            v["modelTokens"] = json!({"input": self.tokens.0, "output": self.tokens.1});
        }
        v
    }
}

fn round(x: f64) -> f64 {
    (x * 1000.0).round() / 1000.0
}

/// Records written before workspaces existed count as `default`.
fn in_workspace(v: &Value, workspace: Option<&str>) -> bool {
    workspace.is_none_or(|w| v["workspace"].as_str().unwrap_or(crate::auth::DEFAULT_WORKSPACE) == w)
}

/// `client` is the caller's principal name; records without one (no caller) are no one's own.
fn by_user(v: &Value, user: Option<&str>) -> bool {
    user.is_none_or(|u| v["client"].as_str() == Some(u))
}

/// Usage over the last `days`: runs, scripts versus raw code, per-tool calls, estimated tokens,
/// and raw snippets that keep coming back (candidates to save as scripts). With `workspace`,
/// only that workspace's records (those written before workspaces count as `default`).
pub fn stats(lines: impl Iterator<Item = Value>, days: u32, workspace: Option<&str>) -> Value {
    let since = now_ms().saturating_sub(u64::from(days) * 86_400_000);
    let (mut runs, mut named, mut raw) = (Agg::default(), Agg::default(), Agg::default());
    let mut scripts: BTreeMap<String, Agg> = BTreeMap::new();
    let mut tools: BTreeMap<String, Agg> = BTreeMap::new();
    let mut clients: BTreeMap<String, Agg> = BTreeMap::new();
    let mut repeats: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    let (mut in_bytes_named, mut in_bytes_raw) = (0u64, 0u64);
    let mut rejected = 0u64;
    // Message without its line number -> (times, who hit it).
    let mut type_errors: BTreeMap<String, (u64, BTreeSet<String>)> = BTreeMap::new();

    for v in lines {
        if v["ts"].as_u64().unwrap_or(0) < since {
            continue;
        }
        if workspace.is_some_and(|w| v["workspace"].as_str().unwrap_or(crate::auth::DEFAULT_WORKSPACE) != w) {
            continue;
        }
        let (ms, bytes) = (v["duration_ms"].as_u64().unwrap_or(0), v["result_bytes"].as_u64().unwrap_or(0));
        if v["type"] == "call" {
            let outcome = v["outcome"].as_str().unwrap_or("error").to_string();
            let agg = tools.entry(v["tool"].as_str().unwrap_or("?").to_string()).or_default();
            agg.add(outcome == "ok", ms, bytes);
            *agg.outcomes.entry(outcome).or_default() += 1;
            agg.tokens.0 += v["input_tokens"].as_u64().unwrap_or(0);
            agg.tokens.1 += v["output_tokens"].as_u64().unwrap_or(0);
            continue;
        }
        if let Some(errors) = v["errors"].as_array() {
            rejected += 1;
            for e in errors.iter().filter_map(Value::as_str) {
                let message = e.split_once(": ").filter(|(at, _)| at.starts_with("type error")).map_or(e, |(_, m)| m);
                let seen = type_errors.entry(message.to_string()).or_default();
                seen.0 += 1;
                seen.1.insert(v["client"].as_str().unwrap_or("unknown").to_string());
            }
        }
        if v["type"] == "save" {
            continue;
        }
        let ok = v["ok"].as_bool().unwrap_or(false);
        let code_bytes = v["code_bytes"].as_u64().unwrap_or(0);
        runs.add(ok, ms, bytes);
        clients.entry(v["client"].as_str().unwrap_or("unknown").to_string()).or_default().add(ok, ms, bytes);
        match v["script"].as_str() {
            Some(name) => {
                named.add(ok, ms, bytes);
                in_bytes_named += code_bytes;
                scripts.entry(name.to_string()).or_default().add(ok, ms, bytes);
            }
            // Refused code is no candidate to save.
            None if v["errors"].is_array() => raw.add(ok, ms, bytes),
            None => {
                raw.add(ok, ms, bytes);
                in_bytes_raw += code_bytes;
                let r = repeats.entry(v["code_sha256"].as_str().unwrap_or("").to_string()).or_default();
                r.0 += 1;
                r.1 = code_bytes;
            }
        }
    }

    let tokens = |bytes: u64| (bytes as f64 / BYTES_PER_TOKEN).round() as u64;
    let per_run = |total: u64, n: u64| tokens(total).checked_div(n).unwrap_or(0);
    let mut candidates: Vec<(String, u64, u64)> =
        repeats.into_iter().filter(|(_, (n, _))| *n >= 3).map(|(h, (n, b))| (h, n, b)).collect();
    // Most tokens spent re-sending the same code first.
    candidates.sort_by_key(|(_, n, b)| std::cmp::Reverse(n * b));
    candidates.truncate(5);

    let mut top: Vec<_> = type_errors.into_iter().collect();
    top.sort_by_key(|(_, (n, _))| std::cmp::Reverse(*n));
    let top: Vec<Value> = top
        .into_iter()
        .map(|(message, (count, clients))| json!({"message": message, "count": count, "clients": clients}))
        .collect();

    json!({
        "days": days,
        "typeErrors": {"rejected": rejected, "messages": top},
        "runs": runs.summary(),
        "namedShare": if runs.count == 0 { 0.0 } else { round(named.count as f64 / runs.count as f64) },
        "estimatedTokens": {
            "note": "bytes / 4; code sent in, results sent back",
            "codePerRawRun": per_run(in_bytes_raw, raw.count),
            "codePerScriptRun": per_run(in_bytes_named, named.count),
            "resultPerRun": per_run(runs.bytes, runs.count),
            "total": tokens(in_bytes_raw + in_bytes_named + runs.bytes),
        },
        "scripts": scripts.iter_mut().map(|(k, a)| (k.clone(), a.summary())).collect::<serde_json::Map<_, _>>(),
        "clients": clients.iter_mut().map(|(k, a)| (k.clone(), a.summary())).collect::<serde_json::Map<_, _>>(),
        "tools": tools.iter_mut().map(|(k, a)| (k.clone(), a.summary())).collect::<serde_json::Map<_, _>>(),
        "saveAsScript": candidates.iter().map(|(h, n, b)| json!({"codeSha256": &h[..12], "runs": n, "tokensPerRun": tokens(*b)})).collect::<Vec<_>>(),
    })
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::RunLog;

    #[test]
    fn runs_of_one_millisecond_keep_their_order() {
        let log = RunLog::new(crate::memory::open("memory").unwrap());
        for seq in 0..12 {
            log.append(serde_json::json!({"ts": 1_000u64, "seq": seq}));
        }
        let order: Vec<u64> = log.recent(12, None, None).iter().map(|v| v["seq"].as_u64().unwrap()).collect();
        assert_eq!(order, (0..12).rev().collect::<Vec<_>>(), "newest first, past the tenth");
    }

    #[test]
    fn stats_split_scripts_raw_code_and_tools() {
        let log = RunLog::new(crate::memory::open("memory").unwrap());
        let snippet = "async () => (await todoist.findTasks({ searchText: 'grades' })).tasks.map(t => t.content)";
        for _ in 0..3 {
            log.record(
                "default",
                snippet,
                None,
                Some("token:dev"),
                Duration::from_millis(100),
                true,
                400,
                0,
                &["todoist.find-tasks".into()],
            );
        }
        log.record(
            "default",
            r#"async () => await scripts["today"]({})"#,
            Some("today"),
            Some("keycloak:santi"),
            Duration::from_millis(50),
            true,
            200,
            0,
            &[],
        );
        log.record("default", "async () => { throw 1 }", None, None, Duration::from_millis(5), false, 0, 0, &[]);
        log.record_call("default", "todoist.find-tasks", None, "ok", Duration::from_millis(80), 300);
        log.record_call("default", "todoist.find-tasks", None, "ok", Duration::from_millis(120), 300);
        log.record_call("default", "todoist.add-tasks", None, "pending", Duration::from_millis(3), 60);
        log.record_call("default", "todoist.delete-object", None, "denied", Duration::from_millis(1), 0);
        log.record_model("default", "judge.local.classify", None, "ok", Duration::from_millis(400), 20, 900, 12);
        log.record_model("default", "judge.local.classify", None, "ok", Duration::from_millis(300), 20, 700, 10);

        let s = log.stats(7, None, None);
        assert_eq!(s["runs"]["count"], 5);
        assert_eq!(s["runs"]["okRate"], 0.8);
        assert_eq!(s["namedShare"], 0.2);
        assert_eq!(s["scripts"]["today"]["count"], 1);
        assert_eq!(s["clients"]["token:dev"]["count"], 3);
        assert_eq!(s["clients"]["keycloak:santi"]["count"], 1);
        assert_eq!(s["tools"]["todoist.find-tasks"]["count"], 2);
        assert_eq!(s["tools"]["todoist.find-tasks"]["p95Ms"], 120);
        assert_eq!(s["tools"]["todoist.add-tasks"]["outcomes"]["pending"], 1);
        assert_eq!(s["tools"]["todoist.delete-object"]["okRate"], 0.0);
        assert_eq!(s["tools"]["judge.local.classify"]["modelTokens"], serde_json::json!({"input": 1600, "output": 22}));
        assert!(s["tools"]["todoist.find-tasks"].get("modelTokens").is_none());
        // The repeated raw snippet is the one worth saving as a script.
        assert_eq!(s["saveAsScript"].as_array().unwrap().len(), 1);
        assert_eq!(s["saveAsScript"][0]["runs"], 3);
        assert!(
            s["estimatedTokens"]["codePerRawRun"].as_u64().unwrap()
                > s["estimatedTokens"]["codePerScriptRun"].as_u64().unwrap()
        );
    }
}
