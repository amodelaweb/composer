//! Saved scripts: named, parameterized snippets the user keeps in their private repo. The agent
//! runs one by name instead of writing the code again, which saves the code's tokens and its
//! retries. Files are read on every use, so a new or edited script needs no restart.

use std::{collections::BTreeMap, path::Path};

use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::{
    capabilities,
    registry::{Registry, cli::CliParam, js_name},
};

/// Names a script may not take, because they are the Composer's own tools.
const RESERVED: [&str; 3] = ["search", "execute", "decide_proposal"];

/// `<scripts dir>/<name>.yaml`
#[derive(Debug, Clone, Deserialize)]
pub struct Script {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub params: BTreeMap<String, CliParam>,
    /// A JavaScript function expression taking one object argument.
    pub code: String,
    /// Also list it as its own MCP tool. Costs its definition in every request.
    #[serde(default)]
    pub tool: bool,
    /// A disabled script cannot run and is hidden from snippets.
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Upstreams it calls, keyed by plugin name: the version it was written against and the
    /// tools it may call. A script run can call nothing else.
    #[serde(default)]
    pub uses: BTreeMap<String, Uses>,
    /// Other saved scripts it calls.
    #[serde(default)]
    pub scripts: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Uses {
    /// Matched against the version the upstream reports: `24.2` accepts any `24.2.x`.
    pub version: Option<String>,
    /// Tool names as snippets call them (`findTasksByDate`); upstream names also work.
    #[serde(default)]
    pub tools: Vec<String>,
}

fn yes() -> bool {
    true
}

/// `24.2` matches `24.2`, `24.2.0` and `24.2.7`, but not `24.20`.
pub fn version_matches(spec: &str, actual: &str) -> bool {
    let parts = |s: &str| s.trim().trim_start_matches('v').split('.').map(str::to_string).collect::<Vec<_>>();
    let (want, have) = (parts(spec), parts(actual));
    want.len() <= have.len() && want.iter().zip(&have).all(|(w, h)| w == h)
}

/// Upstream tools a script run may call, as (namespace, upstream tool name).
pub type Allowed = std::collections::BTreeSet<(String, String)>;

/// Valid scripts, and one error line per file that could not be loaded.
/// Where `workspace`'s scripts live: the scripts folder itself for `default`, a subfolder
/// named after the workspace otherwise.
pub fn dir_for(base: &Path, workspace: &str) -> std::path::PathBuf {
    if workspace == crate::auth::DEFAULT_WORKSPACE { base.to_path_buf() } else { base.join(workspace) }
}

pub fn load(dir: &Path) -> (Vec<Script>, Vec<String>) {
    let (mut scripts, mut errors) = (Vec::new(), Vec::new());
    let Ok(items) = std::fs::read_dir(dir) else { return (scripts, errors) };
    let mut paths: Vec<_> =
        items.filter_map(|i| i.ok().map(|i| i.path())).filter(|p| p.extension().is_some_and(|e| e == "yaml")).collect();
    paths.sort();
    for path in paths {
        let file = path.file_name().map(|f| f.to_string_lossy().into_owned()).unwrap_or_default();
        let parsed = std::fs::read_to_string(&path)
            .map_err(|e| e.to_string())
            .and_then(|t| serde_norway::from_str::<Script>(&t).map_err(|e| e.to_string()));
        match parsed {
            Ok(s) if !valid_name(&s.name) => errors.push(format!("{file}: name {:?} must be a JS identifier", s.name)),
            Ok(s) if RESERVED.contains(&s.name.as_str()) => {
                errors.push(format!("{file}: name {:?} is reserved", s.name))
            }
            Ok(s) if scripts.iter().any(|o: &Script| o.name == s.name) => {
                errors.push(format!("{file}: duplicate name {:?}", s.name))
            }
            Ok(s) => scripts.push(s),
            Err(e) => errors.push(format!("{file}: {e}")),
        }
    }
    (scripts, errors)
}

fn valid_name(n: &str) -> bool {
    n.starts_with(|c: char| c.is_ascii_alphabetic()) && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

impl Script {
    /// Checks `uses` against what is connected now and returns the tools this script may call,
    /// including those of the scripts it calls. Errors name each mismatch.
    pub fn preflight(&self, registry: &Registry, ws: &str, all: &[Script]) -> Result<Allowed, Vec<String>> {
        let mut allowed = Allowed::new();
        let mut errors = Vec::new();
        let mut seen = vec![self.name.clone()];
        let mut queue = vec![self];
        while let Some(script) = queue.pop() {
            for (plugin, uses) in &script.uses {
                if plugin == "events" {
                    for verb in &uses.tools {
                        if verb == "emit" {
                            allowed.insert(("events".into(), verb.clone()));
                        } else {
                            errors.push(format!("{}: events has no {verb}; use emit", script.name));
                        }
                    }
                    continue;
                }
                if plugin == "judge" {
                    for verb in &uses.tools {
                        if crate::judge::VERBS.contains(&verb.as_str()) {
                            allowed.insert(("judge".into(), verb.clone()));
                        } else {
                            errors.push(format!("{}: judge has no {verb}; use classify or extract", script.name));
                        }
                    }
                    continue;
                }
                // A capability (`mail`) stands for every provider of it, through the tools each
                // adapter declares per verb.
                if capabilities::contract(plugin).is_some() {
                    let all = registry.entries_in(ws);
                    let providers: Vec<_> =
                        all.iter().filter(|e| e.provides.iter().any(|p| &p.capability == plugin)).collect();
                    if providers.is_empty() {
                        errors.push(format!("{}: uses {plugin}, but no plugin provides it", script.name));
                    }
                    for e in providers {
                        let calls = e.provides_calls.get(plugin.as_str());
                        for verb in &uses.tools {
                            match calls.and_then(|c| c.get(verb)) {
                                Some(tools) => {
                                    // Names may be written as snippets call them (`findTasks`).
                                    let live = e.snapshot().unwrap_or_default();
                                    allowed.extend(tools.iter().map(|t| {
                                        let raw = live.iter().find(|l| l.name == *t || js_name(&l.name) == *t);
                                        (e.namespace.clone(), raw.map_or(t.clone(), |l| l.name.to_string()))
                                    }))
                                }
                                None => errors.push(format!(
                                    "{}: {} does not declare which tools {plugin}.{verb} calls (`calls:` in its manifest)",
                                    script.name, e.name
                                )),
                            }
                        }
                    }
                    continue;
                }
                let Some(entry) =
                    registry.entries_in(ws).into_iter().find(|e| &e.name == plugin || &e.namespace == plugin)
                else {
                    errors.push(format!("{}: uses {plugin}, which is not installed", script.name));
                    continue;
                };
                let tools = match entry.snapshot() {
                    Ok(t) => t,
                    Err(e) => {
                        errors.push(format!("{}: uses {plugin}, which is not connected: {e}", script.name));
                        continue;
                    }
                };
                if let Some(spec) = &uses.version {
                    match entry.version.read().expect("version lock").as_deref() {
                        Some(actual) if version_matches(spec, actual) => {}
                        Some(actual) => {
                            errors.push(format!("{}: needs {plugin} {spec}, connected is {actual}", script.name))
                        }
                        None => errors
                            .push(format!("{}: needs {plugin} {spec}, but {plugin} reports no version", script.name)),
                    }
                }
                for wanted in &uses.tools {
                    match tools.iter().find(|t| t.name == *wanted || js_name(&t.name) == *wanted) {
                        Some(t) => {
                            allowed.insert((entry.namespace.clone(), t.name.to_string()));
                        }
                        None => errors.push(format!("{}: {plugin} has no tool {wanted}", script.name)),
                    }
                }
            }
            for name in &script.scripts {
                match all.iter().find(|s| &s.name == name) {
                    Some(s) if !s.enabled => {
                        errors.push(format!("{}: calls script {name}, which is disabled", script.name))
                    }
                    Some(s) if !seen.contains(&s.name) => {
                        seen.push(s.name.clone());
                        queue.push(s);
                    }
                    Some(_) => {}
                    None => errors.push(format!("{}: calls script {name}, which does not exist", script.name)),
                }
            }
        }
        if errors.is_empty() { Ok(allowed) } else { Err(errors) }
    }

    pub fn input_schema(&self) -> Value {
        let props: Map<String, Value> = self
            .params
            .iter()
            .map(|(k, p)| {
                let mut s = json!({"type": p.ty});
                if let Some(d) = &p.description {
                    s["description"] = json!(d);
                }
                if let Some(e) = &p.choices {
                    s["enum"] = json!(e);
                }
                (k.clone(), s)
            })
            .collect();
        let required: Vec<&String> = self.params.iter().filter(|(_, p)| !p.optional).map(|(k, _)| k).collect();
        json!({"type": "object", "properties": props, "required": required})
    }

    /// Arguments must match the declared parameters: types, required, choices, nothing extra.
    pub fn check_args(&self, args: &Value) -> Result<(), String> {
        let empty = Map::new();
        let obj = match args {
            Value::Object(o) => o,
            Value::Null => &empty,
            _ => return Err(format!("{}: arguments must be an object", self.name)),
        };
        if let Some(extra) = obj.keys().find(|k| !self.params.contains_key(*k)) {
            return Err(format!("{}: unknown argument {extra}", self.name));
        }
        for (name, p) in &self.params {
            let Some(v) = obj.get(name).filter(|v| !v.is_null()) else {
                if p.optional {
                    continue;
                }
                return Err(format!("{}: missing {name}", self.name));
            };
            let ok = match p.ty.as_str() {
                "string" => v.is_string(),
                "integer" => v.is_i64() || v.is_u64(),
                "number" => v.is_number(),
                "boolean" => v.is_boolean(),
                "array" => v.is_array(),
                "object" => v.is_object(),
                _ => false,
            };
            if !ok {
                return Err(format!("{}: {name} must be a {}", self.name, p.ty));
            }
            if let (Some(choices), Some(s)) = (&p.choices, v.as_str())
                && !choices.iter().any(|c| c == s)
            {
                return Err(format!("{}: {name} must be one of {}", self.name, choices.join(", ")));
            }
        }
        Ok(())
    }

    /// The snippet that runs this script with `args`, through the sandbox's `scripts` namespace.
    pub fn invocation(&self, args: &Value) -> String {
        let args = if args.is_null() { json!({}) } else { args.clone() };
        format!("async () => await scripts[{}]({args})", Value::String(self.name.clone()))
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::load;

    fn dir(files: &[(&str, &str)]) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!(
            "composer-scripts-{}",
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        std::fs::create_dir_all(&d).unwrap();
        for (name, text) in files {
            std::fs::write(d.join(name), text).unwrap();
        }
        d
    }

    const DEADLINES: &str = "name: deadlines\ndescription: Deadline mail from a domain.\nparams:\n  domain: { description: sender domain }\n  days: { type: integer, optional: true }\n  kind: { optional: true, enum: [exam, grades] }\ncode: |\n  async ({ domain, days = 7 }) => ({ domain, days })\n";

    #[test]
    fn loads_valid_scripts_and_reports_bad_files() {
        let d = dir(&[
            ("deadlines.yaml", DEADLINES),
            ("broken.yaml", "name: [nope"),
            ("bad-name.yaml", "name: 2fast\ncode: '() => 1'"),
            ("reserved.yaml", "name: execute\ncode: '() => 1'"),
            ("notes.txt", "ignored"),
        ]);
        let (scripts, errors) = load(&d);
        assert_eq!(scripts.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(), ["deadlines"]);
        assert_eq!(errors.len(), 3, "{errors:?}");
        assert!(errors.iter().any(|e| e.starts_with("reserved.yaml") && e.contains("reserved")));
    }

    #[test]
    fn arguments_are_checked_against_params() {
        let d = dir(&[("deadlines.yaml", DEADLINES)]);
        let s = &load(&d).0[0];
        assert!(s.check_args(&json!({"domain": "uni.edu"})).is_ok());
        assert!(s.check_args(&json!({"domain": "uni.edu", "days": 3, "kind": "exam"})).is_ok());
        assert!(s.check_args(&json!({})).unwrap_err().contains("missing domain"));
        assert!(s.check_args(&json!({"domain": 1})).unwrap_err().contains("must be a string"));
        assert!(s.check_args(&json!({"domain": "a", "days": 1.5})).unwrap_err().contains("must be a integer"));
        assert!(s.check_args(&json!({"domain": "a", "kind": "party"})).unwrap_err().contains("one of exam, grades"));
        assert!(s.check_args(&json!({"domain": "a", "x": 1})).unwrap_err().contains("unknown argument x"));
        assert_eq!(s.input_schema()["required"], json!(["domain"]));
    }
}
