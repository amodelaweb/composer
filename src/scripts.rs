//! Saved scripts: named, parameterized snippets. The agent runs one by name instead of writing
//! the code again, which saves the code's tokens and its retries. They come from two places:
//! files kept in git (`scripts/<workspace>/*.yaml`, read-only here) and scripts saved by agents
//! or the CLI, kept in the store. Both are read on every use, so a change needs no restart.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::Arc,
};

use serde::Deserialize;
use serde_json::{Map, Value, json};

use composer_extensions::cli::CliParam;

use crate::{
    capabilities,
    memory::{Item, MemoryStore, now_ms},
    registry::{Registry, js_name},
};

/// Store namespace of saved scripts; keys are `<workspace>/<name>`.
const NS: &str = "_scripts";
/// Tags set in the admin page, by `<workspace>/<name>`.
const RETAGS: &str = "_script_retags";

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
    /// Groups it belongs to, for discovery: `[finance]`.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Seconds of JavaScript each run may take; left out, the deployment default.
    #[serde(default)]
    pub timeout: Option<u64>,
    /// JSON Schema of its argument, for arguments `params` cannot describe (arrays of objects,
    /// nested objects). Give `params` or `input`, not both.
    pub input: Option<Value>,
    /// JSON Schema of what it returns. Callers see it as a TypeScript type, and every run's
    /// result is checked against it, so scripts compose: one's output is another's input.
    pub output: Option<Value>,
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

/// Every script source: the git folder and the store.
#[derive(Clone)]
pub struct Library {
    pub dir: PathBuf,
    pub store: Arc<dyn MemoryStore>,
}

/// One workspace's scripts.
#[derive(Clone)]
pub struct Shelf {
    lib: Library,
    pub workspace: String,
}

impl Library {
    pub fn new(dir: PathBuf, store: Arc<dyn MemoryStore>) -> Self {
        Self { dir, store }
    }

    pub fn shelf(&self, workspace: &str) -> Shelf {
        Shelf { lib: self.clone(), workspace: workspace.to_string() }
    }
}

impl Shelf {
    /// This workspace's folder in git.
    pub fn dir(&self) -> PathBuf {
        dir_for(&self.lib.dir, &self.workspace)
    }

    fn key(&self, name: &str) -> String {
        format!("{}/{name}", self.workspace)
    }

    /// Valid scripts, and one error line per script that could not be loaded. A file in git
    /// wins over a saved script of the same name. Tags set in the admin page replace a
    /// script's own.
    pub fn load(&self) -> (Vec<Script>, Vec<String>) {
        let (mut scripts, errors) = self.load_own();
        for s in &mut scripts {
            if let Some(tags) = self.retagged(&s.name) {
                s.tags = tags;
            }
        }
        (scripts, errors)
    }

    /// Tags the admin page set for `name`, if any.
    pub fn retagged(&self, name: &str) -> Option<Vec<String>> {
        let item = self.lib.store.get(RETAGS, &self.key(name)).ok().flatten()?;
        serde_json::from_value(item.value).ok()
    }

    /// Sets (or with `None` clears) the admin page's tags for `name`; git scripts too.
    pub fn retag(&self, name: &str, tags: Option<Vec<String>>) -> Result<(), String> {
        match tags {
            Some(tags) => {
                crate::tags::check(&tags)?;
                self.lib.store.put(&Item {
                    ns: RETAGS.into(),
                    key: self.key(name),
                    value: serde_json::to_value(tags).map_err(|e| e.to_string())?,
                    by: "admin".into(),
                    updated_at: now_ms(),
                })
            }
            None => self.lib.store.delete(RETAGS, &self.key(name)).map(|_| ()),
        }
    }

    fn load_own(&self) -> (Vec<Script>, Vec<String>) {
        let (mut scripts, mut errors) = load_dir(&self.dir());
        let prefix = self.key("");
        for item in self.lib.store.list(NS, &prefix, usize::MAX).unwrap_or_default() {
            let label = item.key.strip_prefix(&prefix).unwrap_or(&item.key).to_string();
            if scripts.iter().any(|s| s.name == label) {
                errors.push(format!("{label}: the saved copy is hidden by the file in git"));
                continue;
            }
            let parsed = serde_json::from_value::<Script>(item.value).map_err(|e| e.to_string());
            admit(&mut scripts, &mut errors, &label, parsed);
        }
        (scripts, errors)
    }

    /// Whether `name` is a file in git, which only git changes.
    pub fn in_git(&self, name: &str) -> bool {
        load_dir(&self.dir()).0.iter().any(|s| s.name == name)
    }

    /// The saved script `name` as stored.
    pub fn saved(&self, name: &str) -> Result<Option<Value>, String> {
        Ok(self.lib.store.get(NS, &self.key(name))?.map(|i| i.value))
    }

    /// Stores `script` (an object with `name`) as given, or deletes `name` when `None`.
    pub fn put(&self, name: &str, script: Option<Value>, by: &str) -> Result<(), String> {
        match script {
            Some(value) => self.lib.store.put(&Item {
                ns: NS.into(),
                key: self.key(name),
                value,
                by: by.into(),
                updated_at: now_ms(),
            }),
            None => self.lib.store.delete(NS, &self.key(name)).map(|_| ()),
        }
    }
}

/// Valid script files in `dir`, and one error line per file that could not be loaded.
pub fn load_dir(dir: &Path) -> (Vec<Script>, Vec<String>) {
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
        admit(&mut scripts, &mut errors, &file, parsed);
    }
    (scripts, errors)
}

fn admit(scripts: &mut Vec<Script>, errors: &mut Vec<String>, label: &str, parsed: Result<Script, String>) {
    match parsed {
        Ok(s) if !valid_name(&s.name) => errors.push(format!("{label}: name {:?} must be a JS identifier", s.name)),
        Ok(s) if RESERVED.contains(&s.name.as_str()) => errors.push(format!("{label}: name {:?} is reserved", s.name)),
        Ok(s) if s.input.is_some() && !s.params.is_empty() => {
            errors.push(format!("{label}: give params or input, not both"))
        }
        Ok(s) if [&s.input, &s.output].into_iter().flatten().any(|v| !v.is_object()) => {
            errors.push(format!("{label}: input and output must be JSON Schema objects"))
        }
        Ok(s) if scripts.iter().any(|o| o.name == s.name) => {
            errors.push(format!("{label}: duplicate name {:?}", s.name))
        }
        Ok(s) => scripts.push(s),
        Err(e) => errors.push(format!("{label}: {e}")),
    }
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
        if let Some(input) = &self.input {
            return input.clone();
        }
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
        json!({"type": "object", "properties": props, "required": required, "additionalProperties": false})
    }

    /// What it returns as a TypeScript type; `any` when it declares no output.
    pub fn output_type(&self) -> String {
        self.output.as_ref().map_or("any".into(), |o| crate::dts::ts(o, 1))
    }

    /// Arguments must match the declared parameters: types, required, choices, nothing extra.
    pub fn check_args(&self, args: &Value) -> Result<(), String> {
        if let Some(input) = &self.input {
            let args = if args.is_null() { &json!({}) } else { args };
            return crate::registry::args::conforms(input, args).map_err(|e| format!("{}: {e}", self.name));
        }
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

    use super::{Library, load_dir as load};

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
    fn saved_scripts_come_from_the_store_and_git_wins_a_clash() {
        let d = dir(&[("deadlines.yaml", DEADLINES)]);
        let shelf = Library::new(d, crate::memory::open("memory").unwrap()).shelf("default");
        let saved = |name: &str| json!({"name": name, "description": "saved", "code": "() => 1"});
        shelf.put("today", Some(saved("today")), "agent").unwrap();
        shelf.put("deadlines", Some(saved("deadlines")), "agent").unwrap();
        let (scripts, errors) = shelf.load();
        let found: Vec<(&str, &str)> = scripts.iter().map(|s| (s.name.as_str(), s.description.as_str())).collect();
        assert_eq!(found, [("deadlines", "Deadline mail from a domain."), ("today", "saved")]);
        assert!(errors[0].contains("hidden by the file in git"), "{errors:?}");
        assert!(shelf.in_git("deadlines") && !shelf.in_git("today"));
        // Another workspace sees none of them.
        let lab = Library::new("/nonexistent".into(), crate::memory::open("memory").unwrap()).shelf("research");
        assert!(lab.load().0.is_empty());
        shelf.put("today", None, "agent").unwrap();
        assert_eq!(shelf.load().0.len(), 1);
    }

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

    #[test]
    fn scripts_declare_their_input_and_output_types() {
        let d = dir(&[
            (
                "ranked.yaml",
                "name: ranked\ncode: 'async ({ ids }) => ids.map((id, i) => ({ id, rank: i }))'\n\
                 input: {type: object, properties: {ids: {type: array, items: {type: string}}}, required: [ids]}\n\
                 output: {type: array, items: {type: object, properties: {id: {type: string}, rank: {type: integer}}, required: [id, rank]}}\n",
            ),
            ("both.yaml", "name: both\ncode: '() => 1'\nparams: {n: {type: integer}}\ninput: {type: object}\n"),
            ("loose.yaml", "name: loose\ncode: '() => 1'\noutput: number\n"),
        ]);
        let (scripts, errors) = load(&d);
        assert_eq!(errors.len(), 2, "{errors:?}");
        assert!(errors.iter().any(|e| e.starts_with("both.yaml: give params or input")));
        assert!(errors.iter().any(|e| e.starts_with("loose.yaml: input and output must be JSON Schema")));
        let s = &scripts[0];
        assert_eq!(s.output_type(), "Array<{ id: string; rank: number }>");
        assert_eq!(s.check_args(&json!({"ids": ["a"]})), Ok(()));
        assert_eq!(s.check_args(&json!({"ids": [1]})).unwrap_err(), "ranked: ids[0] must be string, not number");
        assert_eq!(s.input_schema()["required"], json!(["ids"]));
    }
}
