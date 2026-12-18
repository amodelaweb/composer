//! What a stdio server printed and how its starts went, kept in memory so people who cannot
//! read the host's logs can see why it is down. Everything is redacted before it is stored.

use std::{collections::VecDeque, sync::Mutex, time::SystemTime};

use serde::Serialize;

pub const MAX_LINES: usize = 200;
pub const MAX_ATTEMPTS: usize = 10;
pub const MAX_CHARS: usize = 500;
/// Secrets shorter than this are not worth hiding: they would blot out ordinary words.
const MIN_SECRET: usize = 6;
/// Keys whose value, as `key=value`, is hidden whatever it is.
const KEYS: [&str; 6] = ["token=", "access_token=", "api_key=", "apikey=", "password=", "secret="];

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Line {
    /// Milliseconds since the epoch.
    pub at: u64,
    pub text: String,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Attempt {
    pub at: u64,
    pub ok: bool,
    /// `started with N tools`, or the reason chain.
    pub outcome: String,
}

#[derive(Default)]
struct Inner {
    lines: VecDeque<Line>,
    attempts: VecDeque<Attempt>,
    secrets: Vec<String>,
}

/// One server's output for one owner of its credentials.
#[derive(Default)]
pub struct Output(Mutex<Inner>);

fn now() -> u64 {
    SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

fn push<T>(ring: &mut VecDeque<T>, item: T, max: usize) {
    if ring.len() == max {
        ring.pop_front();
    }
    ring.push_back(item);
}

impl Output {
    /// The values to hide from now on: what the server may read.
    pub fn hide(&self, secrets: Vec<String>) {
        let mut secrets: Vec<String> = secrets.into_iter().filter(|s| s.len() >= MIN_SECRET).collect();
        // The longest first, so a value that contains another is hidden whole.
        secrets.sort_by_key(|s| std::cmp::Reverse(s.len()));
        self.0.lock().expect("output lock").secrets = secrets;
    }

    /// `text` with the secrets, bearer tokens and `token=` values replaced by `***`.
    pub fn redact(&self, text: &str) -> String {
        let inner = self.0.lock().expect("output lock");
        redact(text, &inner.secrets)
    }

    /// Keeps one line of the server's output (cut, redacted); the caller forwards the raw one.
    pub fn line(&self, text: &str) {
        let mut inner = self.0.lock().expect("output lock");
        let text: String = redact(text.trim_end(), &inner.secrets).chars().take(MAX_CHARS).collect();
        push(&mut inner.lines, Line { at: now(), text }, MAX_LINES);
    }

    /// Records how a start went.
    pub fn attempt(&self, outcome: Result<usize, &str>) {
        let mut inner = self.0.lock().expect("output lock");
        let (ok, outcome) = match outcome {
            Ok(n) => (true, format!("started with {n} tool{}", if n == 1 { "" } else { "s" })),
            Err(reason) => (false, redact(reason, &inner.secrets)),
        };
        push(&mut inner.attempts, Attempt { at: now(), ok, outcome }, MAX_ATTEMPTS);
    }

    pub fn lines(&self) -> Vec<Line> {
        self.0.lock().expect("output lock").lines.iter().cloned().collect()
    }

    pub fn attempts(&self) -> Vec<Attempt> {
        self.0.lock().expect("output lock").attempts.iter().cloned().collect()
    }

    /// The last `n` lines as text, for an error message.
    pub fn tail(&self, n: usize) -> String {
        let inner = self.0.lock().expect("output lock");
        let skip = inner.lines.len().saturating_sub(n);
        inner.lines.iter().skip(skip).map(|l| l.text.as_str()).collect::<Vec<_>>().join("\n")
    }

    /// `reason`, then its output: what a person adding a server needs to see.
    pub fn explain(&self, reason: &str, n: usize) -> String {
        let tail = self.tail(n);
        if tail.is_empty() { reason.to_string() } else { format!("{reason}\nIts output:\n{tail}") }
    }
}

/// Hides every secret (already longest first), what follows `Bearer `, and `key=` values.
pub fn redact(text: &str, secrets: &[String]) -> String {
    let mut out = text.to_string();
    for s in secrets.iter().filter(|s| s.len() >= MIN_SECRET) {
        out = out.replace(s.as_str(), "***");
    }
    for prefix in ["bearer "].iter().chain(KEYS.iter()) {
        out = hide_after(&out, prefix);
    }
    out
}

/// Replaces the word that follows each `prefix` (any case) with `***`.
fn hide_after(text: &str, prefix: &str) -> String {
    // ASCII lowercasing keeps every byte offset.
    let lower = text.to_ascii_lowercase();
    let (mut out, mut at) = (String::new(), 0);
    while let Some(found) = lower[at..].find(prefix) {
        let start = at + found + prefix.len();
        let end = text[start..]
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '&' | ',' | ';'))
            .map_or(text.len(), |i| start + i);
        out.push_str(&text[at..start]);
        if end > start && &text[start..end] != "***" {
            out.push_str("***");
        }
        at = end;
    }
    out.push_str(&text[at..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hides_values_patterns_and_short_ones_stay() {
        let o = Output::default();
        o.hide(vec!["hunter2-long".into(), "abc".into()]);
        o.line("key hunter2-long and abc");
        o.line("Authorization: Bearer eyJabc.def now");
        o.line("GET /x?token=zzz&a=1");
        let got: Vec<_> = o.lines().into_iter().map(|l| l.text).collect();
        assert_eq!(got, ["key *** and abc", "Authorization: Bearer *** now", "GET /x?token=***&a=1"]);
    }

    #[test]
    fn rings_are_bounded() {
        let o = Output::default();
        for i in 0..MAX_LINES + 50 {
            o.line(&format!("{i}"));
        }
        o.line(&"x".repeat(MAX_CHARS * 3));
        for _ in 0..MAX_ATTEMPTS + 5 {
            o.attempt(Err("no"));
        }
        let lines = o.lines();
        assert_eq!((lines.len(), lines[0].text.as_str()), (MAX_LINES, "51"));
        assert_eq!(lines.last().unwrap().text.len(), MAX_CHARS);
        assert_eq!(o.attempts().len(), MAX_ATTEMPTS);
    }
}
