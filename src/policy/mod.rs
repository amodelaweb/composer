//! Policy gate: every upstream call is decided here before it leaves the Composer.

pub mod approvals;
pub mod flows;
pub mod grants;
pub mod leases;

use std::collections::BTreeMap;

use rmcp::model::Tool;
use serde::Deserialize;
use serde_json::Value;

pub const RISK_CLASSES: [&str; 3] = ["read", "write-soft", "write-hard"];

/// Automatic writes allowed per tool per hour unless a rule sets its own cap.
pub const DEFAULT_MAX_PER_HOUR: usize = 100;

/// Pin state of a tool definition against `pins.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pin {
    Ok,
    Unpinned,
    Changed,
}

impl Pin {
    pub fn as_str(self) -> &'static str {
        match self {
            Pin::Ok => "ok",
            Pin::Unpinned => "unpinned",
            Pin::Changed => "changed",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Runs without asking.
    Auto,
    /// Becomes a proposal that a human approves.
    Approve,
    /// Never runs.
    Deny,
}

/// One entry of a manifest's `autonomy` map: a bare mode, or a mode with conditions.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum Rule {
    Mode(Mode),
    Full {
        mode: Mode,
        /// Run without approval when every listed argument (a string or list of strings) is
        /// non-empty and all its values are in the allowlist, e.g. `{ to: [a@x.com] }`.
        #[serde(default)]
        auto_when: BTreeMap<String, Vec<String>>,
        max_per_hour: Option<usize>,
    },
}

impl Rule {
    pub fn mode(&self) -> Mode {
        match self {
            Rule::Mode(m) | Rule::Full { mode: m, .. } => *m,
        }
    }
    pub fn has_conditions(&self) -> bool {
        self.conditions().is_some()
    }
    pub fn conditions(&self) -> Option<&BTreeMap<String, Vec<String>>> {
        match self {
            Rule::Full { auto_when, .. } if !auto_when.is_empty() => Some(auto_when),
            _ => None,
        }
    }
    /// This rule with `n` as its hourly cap; its mode and conditions stay.
    pub fn capped(rule: Option<Rule>, n: usize) -> Rule {
        let (mode, auto_when) = match rule {
            None => (Mode::Auto, BTreeMap::new()),
            Some(Rule::Mode(m)) => (m, BTreeMap::new()),
            Some(Rule::Full { mode, auto_when, .. }) => (mode, auto_when),
        };
        Rule::Full { mode, auto_when, max_per_hour: Some(n) }
    }
    pub fn max_per_hour(&self) -> Option<usize> {
        match self {
            Rule::Full { max_per_hour: Some(n), .. } => Some(*n),
            _ => None,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Approve(String),
    Deny(String),
}

/// Every pinned, classified tool runs by default; writes are capped per hour, past which they
/// wait for approval. A manifest rule (or a `defaults` entry) can ask or deny instead.
/// `recent_auto` is how many auto writes this tool made in the last hour.
pub fn decide(
    plugin: &str,
    tool: &Tool,
    risk: &str,
    pin: Pin,
    rule: Option<&Rule>,
    args: &Value,
    recent_auto: usize,
) -> Decision {
    let name = &tool.name;
    match pin {
        Pin::Unpinned => {
            return Decision::Deny(format!("denied: {name} is not pinned; run `composer pin {plugin}` after review"));
        }
        Pin::Changed => {
            return Decision::Deny(format!("denied: {name} changed since it was pinned; review and re-pin {plugin}"));
        }
        Pin::Ok => {}
    }
    if !RISK_CLASSES.contains(&risk) {
        return Decision::Deny(format!(
            "denied: {name} is unclassified; add `{name}: {}` to the risk map of {plugin} to accept the suggested class",
            suggest(tool)
        ));
    }
    let mode = rule.map_or(Mode::Auto, Rule::mode);
    let cap = rule.and_then(Rule::max_per_hour).unwrap_or(DEFAULT_MAX_PER_HOUR);
    let under_cap = risk == "read" || recent_auto < cap;
    match mode {
        Mode::Deny => Decision::Deny(format!("denied: {name} is disabled for {plugin}")),
        Mode::Auto if under_cap => Decision::Allow,
        Mode::Auto => Decision::Approve(over_limit(name, cap)),
        Mode::Approve => match rule.and_then(Rule::conditions) {
            Some(cond) if matches(cond, args) && under_cap => Decision::Allow,
            Some(cond) if matches(cond, args) => Decision::Approve(over_limit(name, cap)),
            _ => Decision::Approve(format!("{plugin} is set to ask before {name} runs ({risk})")),
        },
    }
}

fn over_limit(name: &str, cap: usize) -> String {
    format!(
        "{name} hit its limit of {cap} automatic calls per hour (a server's admin can change it, or turn it off with 0, in the admin page: Servers, for all of them or on one server's card)"
    )
}

/// Every condition key must be present, non-empty, and contain only allowlisted values (case-insensitive).
fn matches(cond: &BTreeMap<String, Vec<String>>, args: &Value) -> bool {
    cond.iter().all(|(key, allowed)| {
        let values: Vec<&str> = match args.get(key) {
            Some(Value::String(s)) => vec![s.as_str()],
            Some(Value::Array(a)) => match a.iter().map(Value::as_str).collect::<Option<Vec<_>>>() {
                Some(v) => v,
                None => return false,
            },
            _ => return false,
        };
        !values.is_empty() && values.iter().all(|v| allowed.iter().any(|a| a.eq_ignore_ascii_case(v)))
    })
}

/// Class proposed from the upstream's own hints. Hints only ever suggest; they never set a class.
pub fn suggest(tool: &Tool) -> &'static str {
    let hints = tool.annotations.as_ref();
    if hints.and_then(|a| a.destructive_hint) == Some(true) {
        "write-hard"
    } else if hints.and_then(|a| a.read_only_hint) == Some(true) {
        "read"
    } else {
        "write-soft"
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rmcp::model::{Tool, ToolAnnotations};
    use serde_json::json;

    use super::{Decision, Pin, Rule, decide, suggest};

    fn tool(read_only: Option<bool>, destructive: Option<bool>) -> Tool {
        let mut t = Tool::new("t", "", Arc::new(Default::default()));
        let mut a = ToolAnnotations::default();
        a.read_only_hint = read_only;
        a.destructive_hint = destructive;
        t.annotations = Some(a);
        t
    }

    fn rule(yaml: &str) -> Rule {
        serde_norway::from_str(yaml).unwrap()
    }

    fn d(risk: &str, pin: Pin, r: Option<&Rule>, args: serde_json::Value, recent: usize) -> Decision {
        decide("p", &tool(None, None), risk, pin, r, &args, recent)
    }

    #[test]
    fn by_default_everything_runs_and_writes_are_capped() {
        assert_eq!(d("read", Pin::Ok, None, json!({}), 10_000), Decision::Allow);
        assert_eq!(d("write-soft", Pin::Ok, None, json!({}), 99), Decision::Allow);
        assert!(
            matches!(d("write-soft", Pin::Ok, None, json!({}), 100), Decision::Approve(m) if m.contains("limit of 100"))
        );
        assert_eq!(d("write-hard", Pin::Ok, None, json!({}), 99), Decision::Allow);
        assert!(
            matches!(d("write-hard", Pin::Ok, None, json!({}), 100), Decision::Approve(m) if m.contains("limit of 100"))
        );
        // A rule can still ask.
        assert!(matches!(d("write-soft", Pin::Ok, Some(&rule("approve")), json!({}), 0), Decision::Approve(_)));
    }

    #[test]
    fn pins_and_classes_deny_before_any_rule() {
        let auto = rule("auto");
        assert!(
            matches!(d("write-soft", Pin::Unpinned, Some(&auto), json!({}), 0), Decision::Deny(m) if m.contains("not pinned"))
        );
        assert!(
            matches!(d("write-soft", Pin::Changed, Some(&auto), json!({}), 0), Decision::Deny(m) if m.contains("changed"))
        );
        assert!(
            matches!(d("unclassified", Pin::Ok, Some(&auto), json!({}), 0), Decision::Deny(m) if m.contains("unclassified"))
        );
        assert!(matches!(d("read", Pin::Ok, Some(&rule("deny")), json!({}), 0), Decision::Deny(_)));
    }

    #[test]
    fn auto_writes_fall_back_to_approval_at_the_cap() {
        let r = rule("{ mode: auto, max_per_hour: 2 }");
        assert_eq!(d("write-soft", Pin::Ok, Some(&r), json!({}), 1), Decision::Allow);
        assert!(
            matches!(d("write-soft", Pin::Ok, Some(&r), json!({}), 2), Decision::Approve(m) if m.contains("limit of 2"))
        );
        assert_eq!(d("write-soft", Pin::Ok, Some(&rule("auto")), json!({}), 99), Decision::Allow);
        assert!(matches!(d("write-soft", Pin::Ok, Some(&rule("auto")), json!({}), 100), Decision::Approve(_)));
    }

    #[test]
    fn auto_when_needs_every_value_allowlisted() {
        let r = rule("{ mode: approve, auto_when: { to: [Ana@Uni.edu, bo@uni.edu] } }");
        assert_eq!(d("write-hard", Pin::Ok, Some(&r), json!({"to": ["ana@uni.edu"]}), 0), Decision::Allow);
        assert_eq!(d("write-hard", Pin::Ok, Some(&r), json!({"to": "bo@uni.edu"}), 0), Decision::Allow);
        for args in [json!({"to": ["ana@uni.edu", "evil@x.com"]}), json!({"to": []}), json!({}), json!({"to": [1]})] {
            assert!(matches!(d("write-hard", Pin::Ok, Some(&r), args, 0), Decision::Approve(_)));
        }
    }

    #[test]
    fn suggestion_prefers_the_stricter_hint() {
        assert_eq!(suggest(&tool(Some(true), None)), "read");
        assert_eq!(suggest(&tool(Some(true), Some(true))), "write-hard");
        assert_eq!(suggest(&tool(None, None)), "write-soft");
    }
}
