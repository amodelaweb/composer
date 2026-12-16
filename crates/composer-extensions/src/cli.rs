//! CLI upstream: allowlisted command templates. No shell is involved: each template is an argv
//! list, and an argument only ever fills a `{param}` placeholder inside one argv element.

use std::{collections::BTreeMap, process::Stdio, sync::Arc, time::Duration};

use rmcp::model::Tool;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use tokio::io::AsyncReadExt;

const MAX_OUTPUT: usize = 1024 * 1024;

#[derive(Debug, Clone, Deserialize)]
pub struct CliCommand {
    pub name: String,
    #[serde(default)]
    pub description: String,
    /// e.g. `["gh", "issue", "list", "--repo", "{repo}", "--label={label}", "--json", "number,title"]`.
    /// An element holding an optional parameter that was not given is dropped.
    pub argv: Vec<String>,
    #[serde(default)]
    pub params: BTreeMap<String, CliParam>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CliParam {
    /// string, integer, number or boolean.
    #[serde(rename = "type", default = "string_type")]
    pub ty: String,
    pub description: Option<String>,
    #[serde(default)]
    pub optional: bool,
    #[serde(rename = "enum")]
    pub choices: Option<Vec<String>>,
}

fn string_type() -> String {
    "string".into()
}

pub fn tools(commands: &[CliCommand]) -> Vec<Tool> {
    commands
        .iter()
        .map(|c| {
            let props: Map<String, Value> = c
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
            let required: Vec<&String> = c.params.iter().filter(|(_, p)| !p.optional).map(|(k, _)| k).collect();
            let schema = json!({"type": "object", "properties": props, "required": required});
            let full = format!("{}\nRuns: {}", c.description, c.argv.join(" "));
            Tool::new(
                c.name.clone(),
                full.trim().to_string(),
                Arc::new(schema.as_object().cloned().unwrap_or_default()),
            )
        })
        .collect()
}

/// Fills the template. Values never split into new arguments, and a whole-element value may
/// not start with `-`, so an argument cannot turn into an option.
pub fn argv(cmd: &CliCommand, args: &Value) -> Result<Vec<String>, String> {
    let mut values = BTreeMap::new();
    for (name, p) in &cmd.params {
        let v = match args.get(name) {
            None | Some(Value::Null) if p.optional => continue,
            None | Some(Value::Null) => return Err(format!("{}: missing {name}", cmd.name)),
            Some(v) => v,
        };
        let s = match (p.ty.as_str(), v) {
            ("string", Value::String(s)) => s.clone(),
            ("integer", Value::Number(n)) if n.is_i64() || n.is_u64() => n.to_string(),
            ("number", Value::Number(n)) => n.to_string(),
            ("boolean", Value::Bool(b)) => b.to_string(),
            _ => return Err(format!("{}: {name} must be a {}", cmd.name, p.ty)),
        };
        if let Some(choices) = &p.choices
            && !choices.contains(&s)
        {
            return Err(format!("{}: {name} must be one of {}", cmd.name, choices.join(", ")));
        }
        if s.contains('\0') {
            return Err(format!("{}: {name} contains a NUL byte", cmd.name));
        }
        values.insert(name.clone(), s);
    }
    if let Some(extra) = args.as_object().and_then(|o| o.keys().find(|k| !cmd.params.contains_key(*k))) {
        return Err(format!("{}: unknown argument {extra}", cmd.name));
    }

    let mut out = Vec::new();
    'elements: for (i, element) in cmd.argv.iter().enumerate() {
        let mut filled = element.clone();
        for (name, p) in &cmd.params {
            let placeholder = format!("{{{name}}}");
            if !element.contains(&placeholder) {
                continue;
            }
            match values.get(name) {
                Some(v) => {
                    if i > 0 && element == &placeholder && v.starts_with('-') {
                        return Err(format!("{}: {name} may not start with '-'", cmd.name));
                    }
                    filled = filled.replace(&placeholder, v);
                }
                None if p.optional => continue 'elements,
                None => return Err(format!("{}: missing {name}", cmd.name)),
            }
        }
        out.push(filled);
    }
    Ok(out)
}

/// Runs `cmd` with `args` through `net`'s jail; it is killed after `timeout` (the upstream's
/// `timeout`).
pub async fn run(
    cmd: &CliCommand,
    args: &Value,
    net: &composer_sdk::Net,
    env: &[(String, std::ffi::OsString)],
    timeout: Duration,
) -> Result<Value, String> {
    let argv = argv(cmd, args)?;
    let (program, rest) = argv.split_first().ok_or_else(|| format!("{}: empty argv", cmd.name))?;
    let mut child = net
        .command(program)
        .args(rest)
        .envs(env.iter().map(|(k, v)| (k, v)))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("{}: cannot run {program}: {e}", cmd.name))?;
    let (out, err) = (child.stdout.take().expect("piped"), child.stderr.take().expect("piped"));
    let collect = async {
        let (mut o, mut e) = (Vec::new(), Vec::new());
        let (mut out, mut err) = (out.take(MAX_OUTPUT as u64 + 1), err.take(64 * 1024));
        let (r1, r2) = tokio::join!(out.read_to_end(&mut o), err.read_to_end(&mut e));
        r1.and(r2)?;
        Ok::<_, std::io::Error>((o, e, child.wait().await?))
    };
    let (stdout, stderr, status) = tokio::time::timeout(timeout, collect)
        .await
        .map_err(|_| format!("{}: timed out after {}s", cmd.name, timeout.as_secs()))?
        .map_err(|e| format!("{}: {e}", cmd.name))?;
    if stdout.len() > MAX_OUTPUT {
        return Err(format!("{}: output exceeds {MAX_OUTPUT} bytes", cmd.name));
    }
    if !status.success() {
        let first = String::from_utf8_lossy(&stderr).lines().next().unwrap_or("").to_string();
        return Err(format!("{}: exited with {status}: {first}", cmd.name));
    }
    let text = String::from_utf8_lossy(&stdout).trim_end().to_string();
    Ok(serde_json::from_str(&text).unwrap_or(Value::String(text)))
}

/// The CLI driver: `cli: [{name, argv, params}]`.
pub struct Cli;

fn commands_of(config: &composer_sdk::Config) -> anyhow::Result<Vec<CliCommand>> {
    serde_json::from_value(config.get("cli").cloned().unwrap_or_default())
        .map_err(|e| anyhow::anyhow!("reading `cli`: {e}"))
}

impl composer_sdk::Driver for Cli {
    fn accepts(&self, config: &composer_sdk::Config) -> bool {
        config.contains_key("cli")
    }

    fn kind(&self, _: &composer_sdk::Config) -> &'static str {
        "cli"
    }

    fn describe(&self, config: &composer_sdk::Config) -> String {
        match commands_of(config) {
            Ok(cmds) => {
                let programs: Vec<&str> = cmds.iter().filter_map(|c| c.argv.first().map(String::as_str)).collect();
                format!("runs: {}", programs.join(", "))
            }
            Err(_) => "upstream: (incomplete)".into(),
        }
    }

    fn connect<'a>(
        &'a self,
        config: &'a composer_sdk::Config,
        setup: composer_sdk::Setup<'a>,
    ) -> futures::future::BoxFuture<'a, anyhow::Result<composer_sdk::Connected>> {
        Box::pin(async move {
            let commands = commands_of(config)?;
            let tools = tools(&commands);
            Ok(composer_sdk::Connected {
                session: Box::new(CliSession { commands, env: setup.env, net: setup.net, timeout: setup.call_timeout }),
                tools,
                version: None,
            })
        })
    }

    fn probe<'a>(
        &'a self,
        _: &'a str,
        _: &'a composer_sdk::Net,
    ) -> futures::future::BoxFuture<'a, Option<composer_sdk::Detected>> {
        // Command templates are written by hand, not detected.
        Box::pin(async { None })
    }
}

struct CliSession {
    commands: Vec<CliCommand>,
    env: composer_sdk::ChildEnv,
    net: composer_sdk::Net,
    timeout: Duration,
}

impl composer_sdk::Session for CliSession {
    fn invoke<'a>(
        &'a self,
        tool: &'a str,
        args: Value,
    ) -> futures::future::BoxFuture<'a, Result<Value, composer_sdk::Failure>> {
        Box::pin(async move {
            let Some(cmd) = self.commands.iter().find(|c| c.name == tool) else {
                return Err(composer_sdk::Failure::Upstream(format!("{tool} does not exist")));
            };
            run(cmd, &args, &self.net, &(self.env)(), self.timeout).await.map_err(composer_sdk::Failure::Upstream)
        })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use std::time::Duration;

    use composer_sdk::Net;

    use super::{CliCommand, argv, run, tools};

    fn cmd() -> CliCommand {
        serde_norway::from_str(
            r#"
name: issues
description: List issues
argv: [gh, issue, list, --repo, "{repo}", "--label={label}", --limit, "{limit}", --json, "number,title"]
params:
  repo: { description: owner/name }
  label: { optional: true }
  limit: { type: integer }
"#,
        )
        .unwrap()
    }

    #[test]
    fn fills_placeholders_and_drops_absent_optionals() {
        let c = cmd();
        assert_eq!(
            argv(&c, &json!({"repo": "a/b", "limit": 5})).unwrap(),
            ["gh", "issue", "list", "--repo", "a/b", "--limit", "5", "--json", "number,title"]
        );
        assert_eq!(argv(&c, &json!({"repo": "a/b", "label": "bug", "limit": 5})).unwrap()[5], "--label=bug");
    }

    #[test]
    fn rejects_injection_and_bad_input() {
        let c = cmd();
        assert!(argv(&c, &json!({"repo": "--exec=rm", "limit": 1})).unwrap_err().contains("may not start with '-'"));
        assert!(
            argv(&c, &json!({"repo": "a b; rm -rf /", "limit": 1})).unwrap().contains(&"a b; rm -rf /".to_string())
        );
        assert!(argv(&c, &json!({"repo": "a/b", "limit": "5"})).unwrap_err().contains("must be a integer"));
        assert!(argv(&c, &json!({"limit": 1})).unwrap_err().contains("missing repo"));
        assert!(
            argv(&c, &json!({"repo": "a", "limit": 1, "extra": 1})).unwrap_err().contains("unknown argument extra")
        );
    }

    #[test]
    fn schema_marks_required_params() {
        let t = &tools(&[cmd()])[0];
        assert_eq!(t.input_schema["required"], json!(["limit", "repo"]));
        assert!(t.description.as_deref().unwrap().contains("Runs: gh issue list"));
    }

    #[tokio::test]
    async fn runs_without_a_shell_and_parses_json() {
        let c: CliCommand =
            serde_norway::from_str("name: echo\nargv: [/bin/echo, '{\"said\": \"{word}\"}']\nparams: { word: {} }")
                .unwrap();
        let path = std::env::var_os("PATH").unwrap();
        let second = Duration::from_secs(1);
        let out = run(&c, &json!({"word": "$(id)"}), &Net::open(), &[("PATH".into(), path)], second).await.unwrap();
        assert_eq!(out, json!({"said": "$(id)"}));
        let fail: CliCommand = serde_norway::from_str("name: f\nargv: [/bin/sh, -c, 'echo nope >&2; exit 3']").unwrap();
        assert!(run(&fail, &json!({}), &Net::open(), &[], second).await.unwrap_err().contains("nope"));
        // The upstream's `timeout` bounds each run.
        let slow: CliCommand = serde_norway::from_str("name: slow\nargv: [/bin/sleep, '5']").unwrap();
        assert_eq!(run(&slow, &json!({}), &Net::open(), &[], second).await.unwrap_err(), "slow: timed out after 1s");
    }
}
