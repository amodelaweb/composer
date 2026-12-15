//! `composer add`: installs a plugin from the official set, a git repo or a local folder.
//! Plugins are data, never scripts: requirements are declared and checked, and the human
//! confirms what will run and what it may do before anything connects or gets pinned.

use std::{
    io::Write,
    path::{Path, PathBuf},
    process::Command,
};

use anyhow::{Context as _, bail};
use serde::Deserialize;

use super::{Manifest, Registry, oauth};
use crate::policy::Mode;

/// Name, manifest text, adapter files (path in the plugin, content).
pub type Official = (&'static str, &'static str, &'static [(&'static str, &'static str)]);

/// Official plugins ship inside the binary, so they match the version that reviewed them:
/// name, manifest, and the adapter files it names.
pub const OFFICIAL: &[Official] = &[
    ("gmail", include_str!("../../official/gmail/manifest.yaml"), &[]),
    (
        "todoist",
        include_str!("../../official/todoist/manifest.yaml"),
        &[("tasks.js", include_str!("../../official/todoist/tasks.js"))],
    ),
];

/// A fetched plugin: manifest text, README, and adapter files (path in the plugin, content).
type Fetched = (String, Option<String>, Vec<(String, String)>);

#[derive(Debug, Default, Deserialize)]
struct Header {
    description: Option<String>,
    #[serde(default)]
    requires: Requires,
}

#[derive(Debug, Default, Deserialize)]
struct Requires {
    #[serde(default)]
    runtimes: Vec<RuntimeReq>,
    #[serde(default)]
    env: Vec<EnvReq>,
    oauth: Option<OAuthReq>,
}

#[derive(Debug, Deserialize)]
struct RuntimeReq {
    command: String,
    min_version: String,
}

#[derive(Debug, Deserialize)]
struct EnvReq {
    name: String,
    help: Option<String>,
}

#[derive(Debug, Deserialize)]
struct OAuthReq {
    help: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Source {
    Official(String),
    /// `https://host/repo.git#sub/dir`
    Git {
        url: String,
        subdir: Option<String>,
    },
    Path(PathBuf),
}

pub fn parse_source(s: &str) -> Source {
    if s.contains("://") || s.starts_with("git@") {
        let (url, subdir) = match s.split_once('#') {
            Some((u, d)) => (u.to_string(), Some(d.to_string())),
            None => (s.to_string(), None),
        };
        Source::Git { url, subdir }
    } else if s.contains('/') || s.starts_with('.') || s.starts_with('~') {
        Source::Path(oauth::expand(s))
    } else {
        Source::Official(s.to_string())
    }
}

/// Prints the official plugins.
pub fn list_official() {
    println!("Official plugins (composer add <name>):");
    for (name, text, _) in OFFICIAL {
        let h: Header = serde_norway::from_str(text).unwrap_or_default();
        println!("  {name:10} {}", h.description.unwrap_or_default());
    }
    println!("Also: composer add <path> | <git url>[#subdir]");
}

pub async fn add(plugins: &Path, source: &str) -> anyhow::Result<()> {
    let source = parse_source(source);
    let (text, readme, files) = fetch(&source)?;
    let manifest: Manifest = serde_norway::from_str(&text).context("parsing manifest.yaml")?;
    let header: Header = serde_norway::from_str(&text).context("parsing manifest.yaml")?;
    let name = manifest.name.clone();
    if name.is_empty() || !name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-') {
        bail!("plugin name {name:?} must be lowercase letters, digits and dashes");
    }
    if super::RESERVED.contains(&super::namespace(&name).as_str()) {
        bail!("plugin name {name:?} is reserved for a built-in namespace");
    }
    let dest = plugins.join(&name);
    if dest.exists() {
        bail!("{} already exists; remove it first to reinstall", dest.display());
    }

    println!("{name}: {}", header.description.as_deref().unwrap_or("(no description)"));
    if !matches!(source, Source::Official(_)) {
        println!("  ! third-party plugin: review what it runs and what it may do without asking");
    }
    println!("  {}", describe_upstream(&manifest));
    let classes = ["read", "write-soft", "write-hard"].map(|c| manifest.risk.values().filter(|r| *r == c).count());
    for prov in &manifest.provides {
        let account = prov.account.clone().unwrap_or_else(|| super::namespace(&name));
        println!("  provides {} as account {account} (adapter {})", prov.capability, prov.adapter);
    }
    println!("  risk map: {} read, {} write-soft, {} write-hard", classes[0], classes[1], classes[2]);
    let grants = grants(&manifest);
    if grants.is_empty() {
        println!("  runs without asking: reads only");
    } else {
        println!("  writes that run without asking:");
        grants.iter().for_each(|g| println!("    {g}"));
    }

    let mut ready = true;
    for r in &header.requires.runtimes {
        match runtime_version(&r.command) {
            Some(v) if version_ok(&v, &r.min_version) => println!("  ok   {} {v}", r.command),
            Some(v) => {
                ready = false;
                println!("  need {} >= {} (found {v})", r.command, r.min_version);
            }
            None => {
                ready = false;
                println!("  need {} >= {} (not found)", r.command, r.min_version);
            }
        }
    }
    for e in &header.requires.env {
        if std::env::var_os(&e.name).is_some() {
            println!("  ok   ${} is set", e.name);
        } else {
            ready = false;
            println!("  need ${}{}", e.name, e.help.as_ref().map(|h| format!(": {h}")).unwrap_or_default());
        }
    }
    if let Some(o) = &manifest.upstream.oauth {
        let creds = oauth::expand(o.credentials.as_deref().unwrap_or_default());
        if o.credentials.is_some() && creds.exists() {
            println!("  ok   OAuth credentials at {}", creds.display());
        } else {
            ready = false;
            let help = header.requires.oauth.as_ref().map_or("run `composer login`", |h| h.help.as_str());
            println!("  need OAuth login: {help}");
        }
    }

    if !confirm(&format!("Install {name} into {}?", dest.display()))? {
        println!("not installed");
        return Ok(());
    }
    std::fs::create_dir_all(&dest)?;
    std::fs::write(dest.join("manifest.yaml"), &text)?;
    if let Some(r) = readme {
        std::fs::write(dest.join("README.md"), r)?;
    }
    for (file, content) in &files {
        std::fs::write(dest.join(file), content)?;
    }
    println!("installed {}", dest.display());

    if !ready {
        println!("Finish the steps marked `need`, then run `composer pin {name}`.");
        return Ok(());
    }
    let registry = Registry::read(plugins)?;
    let entries = registry.entries();
    let entry = entries.iter().find(|e| e.name == name).context("installed plugin not found")?;
    let tools = entry.discover().await.with_context(|| format!("connecting to {name}"))?;
    println!("{name} offers {} tools:", tools.len());
    for t in &tools {
        println!("  {:12} {}", entry.risk_of(&t.name), t.name);
    }
    if confirm(&format!("Pin these {} tool definitions as reviewed?", tools.len()))? {
        println!("{}", super::write_pins(entry, &tools)?);
    } else {
        println!("not pinned; its tools stay denied until `composer pin {name}`");
    }
    Ok(())
}

fn fetch(source: &Source) -> anyhow::Result<Fetched> {
    match source {
        Source::Official(name) => {
            let (_, text, files) = OFFICIAL.iter().find(|(n, _, _)| n == name).with_context(|| {
                let names: Vec<&str> = OFFICIAL.iter().map(|(n, _, _)| *n).collect();
                format!("no official plugin {name:?}; official: {}", names.join(", "))
            })?;
            Ok((text.to_string(), None, files.iter().map(|(f, c)| (f.to_string(), c.to_string())).collect()))
        }
        Source::Path(p) => read_plugin_dir(p),
        Source::Git { url, subdir } => {
            let tmp = std::env::temp_dir().join(format!("composer-add-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&tmp);
            // `--` keeps a hostile URL from being read as a git option.
            let status =
                Command::new("git").args(["clone", "--quiet", "--depth", "1", "--", url]).arg(&tmp).status()?;
            if !status.success() {
                bail!("git clone {url} failed");
            }
            let dir = match subdir {
                Some(d) if d.split('/').any(|part| part == "..") => bail!("subdir must stay inside the repo"),
                Some(d) => tmp.join(d),
                None => tmp.clone(),
            };
            let out = read_plugin_dir(&dir);
            let _ = std::fs::remove_dir_all(&tmp);
            out
        }
    }
}

fn read_plugin_dir(p: &Path) -> anyhow::Result<Fetched> {
    let manifest = if p.is_file() { p.to_path_buf() } else { p.join("manifest.yaml") };
    let text = std::fs::read_to_string(&manifest).with_context(|| format!("reading {}", manifest.display()))?;
    let dir = manifest.parent().map(Path::to_path_buf).unwrap_or_default();
    let readme = std::fs::read_to_string(dir.join("README.md")).ok();
    // Copy only the adapter files the manifest names, and only from inside the plugin folder.
    let parsed: Manifest = serde_norway::from_str(&text).context("parsing manifest.yaml")?;
    let mut files = Vec::new();
    for p in &parsed.provides {
        let rel = Path::new(&p.adapter);
        if rel.is_absolute() || rel.components().any(|c| matches!(c, std::path::Component::ParentDir)) {
            bail!("adapter {} must be a file inside the plugin folder", p.adapter);
        }
        let content =
            std::fs::read_to_string(dir.join(rel)).with_context(|| format!("reading adapter {}", p.adapter))?;
        files.push((p.adapter.clone(), content));
    }
    Ok((text, readme, files))
}

fn describe_upstream(m: &Manifest) -> String {
    let u = &m.upstream;
    match (&u.command, &u.url) {
        (Some(cmd), _) => {
            let env = if u.env.is_empty() { String::new() } else { format!(" (gets env {})", u.env.join(", ")) };
            format!("runs: {cmd} {}{env}", u.args.join(" "))
        }
        (None, Some(url)) => {
            let auth = if u.oauth.is_some() {
                " with OAuth"
            } else if u.token_env.is_some() {
                " with a bearer token"
            } else {
                ""
            };
            format!("connects to: {url}{auth}")
        }
        _ => "upstream: (incomplete)".into(),
    }
}

/// Writes the plugin lets run without approval, phrased for a human to check.
pub fn grants(m: &Manifest) -> Vec<String> {
    m.autonomy
        .iter()
        .filter(|(tool, _)| m.risk.get(*tool).is_some_and(|r| r != "read"))
        .filter_map(|(tool, rule)| match (rule.mode(), rule.conditions()) {
            (Mode::Auto, _) => Some(format!("{tool}: always")),
            (Mode::Approve, Some(c)) => {
                let cond: Vec<String> = c.iter().map(|(k, v)| format!("{k} in [{}]", v.join(", "))).collect();
                Some(format!("{tool}: when {}", cond.join(" and ")))
            }
            _ => None,
        })
        .collect()
}

fn runtime_version(cmd: &str) -> Option<String> {
    let out = Command::new(cmd).arg("--version").output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    text.split_whitespace()
        .find(|w| w.trim_start_matches('v').starts_with(|c: char| c.is_ascii_digit()))
        .map(str::to_string)
}

/// Numeric, dot-separated comparison: `v24.1.0` >= `24`.
pub fn version_ok(found: &str, min: &str) -> bool {
    let parts = |s: &str| -> Vec<u64> {
        s.trim_start_matches('v')
            .split('.')
            .map(|p| p.chars().take_while(char::is_ascii_digit).collect::<String>().parse().unwrap_or(0))
            .collect()
    };
    let (f, m) = (parts(found), parts(min));
    for (i, want) in m.iter().enumerate() {
        let fv = f.get(i).copied().unwrap_or(0);
        if fv != *want {
            return fv > *want;
        }
    }
    true
}

fn confirm(question: &str) -> anyhow::Result<bool> {
    print!("{question} [y/N] ");
    std::io::stdout().flush()?;
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    Ok(answer.trim().eq_ignore_ascii_case("y"))
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::{Header, OFFICIAL, Source, grants, parse_source, version_ok};
    use crate::registry::Manifest;

    #[test]
    fn sources_are_told_apart() {
        assert_eq!(parse_source("todoist"), Source::Official("todoist".into()));
        assert_eq!(
            parse_source("https://github.com/x/plugins.git#mail/fastmail"),
            Source::Git { url: "https://github.com/x/plugins.git".into(), subdir: Some("mail/fastmail".into()) }
        );
        assert_eq!(
            parse_source("git@github.com:x/p.git"),
            Source::Git { url: "git@github.com:x/p.git".into(), subdir: None }
        );
        assert_eq!(parse_source("./my/plugin"), Source::Path(PathBuf::from("./my/plugin")));
    }

    #[test]
    fn versions_compare_numerically() {
        assert!(version_ok("v24.22.3", "24"));
        assert!(version_ok("v25.0.0", "24.1"));
        assert!(!version_ok("v22.22.2", "24"));
        assert!(!version_ok("24.0.9", "24.1"));
        assert!(version_ok("2.53.0", "2.40"));
    }

    #[test]
    fn official_plugins_parse_and_declare_their_grants() {
        for (name, text, _) in OFFICIAL {
            let m: Manifest = serde_norway::from_str(text).unwrap_or_else(|e| panic!("{name}: {e}"));
            let _: Header = serde_norway::from_str(text).unwrap();
            assert_eq!(&m.name, name);
            for tool in m.autonomy.keys() {
                assert!(m.risk.contains_key(tool), "{name}: autonomy for unclassified tool {tool}");
            }
        }
        let gmail: Manifest = serde_norway::from_str(OFFICIAL[0].1).unwrap();
        let g = grants(&gmail);
        assert!(g.contains(&"trash_message: always".to_string()));
        assert!(!g.iter().any(|x| x.starts_with("send_message") || x.starts_with("reply")));
    }

    #[test]
    fn conditional_grants_are_spelled_out() {
        let m: Manifest = serde_norway::from_str(
            "name: x\nupstream: { url: http://h }\nrisk: { reply: write-hard }\nautonomy:\n  reply: { mode: approve, auto_when: { threadId: [t1, t2] } }\n",
        )
        .unwrap();
        assert_eq!(grants(&m), vec!["reply: when threadId in [t1, t2]"]);
    }
}
