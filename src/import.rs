//! `composer import`: moves the app state an older Composer kept as files into the store, once.
//! Plugin folders the admin page wrote, saved scripts, triggers and the run log. Each item is
//! checked before it is stored, then moved into `<plugins>.imported/` beside the plugins folder,
//! so it is not also read from disk. Anything that does not load stays where it is.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::Arc,
};

use anyhow::{Context, bail};
use serde_json::Value;

use crate::{memory::MemoryStore, registry::Stored, scripts, telemetry::RunLog, triggers};

pub struct Paths {
    pub plugins: PathBuf,
    pub scripts: PathBuf,
    pub triggers: PathBuf,
    pub run_log: PathBuf,
}

/// What was imported and what was left, one line each.
pub fn run(paths: &Paths, store: Arc<dyn MemoryStore>, dry_run: bool) -> anyhow::Result<Vec<String>> {
    let name = paths.plugins.file_name().map_or("plugins".into(), |n| n.to_string_lossy().into_owned());
    let backup = paths.plugins.with_file_name(format!("{name}.imported"));
    let mut report = Vec::new();
    let moved = |from: &Path, what: String, report: &mut Vec<String>| -> anyhow::Result<()> {
        if !dry_run {
            let rel = from.strip_prefix(paths.plugins.parent().unwrap_or(Path::new("."))).unwrap_or(from);
            let mut to = backup.join(rel);
            // An earlier import kept a copy of the same name: keep both.
            if to.exists() {
                let name = to.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                to.set_file_name(format!("{name}.{}", crate::memory::now_ms()));
            }
            std::fs::create_dir_all(to.parent().context("no parent")?)?;
            std::fs::rename(from, &to).with_context(|| format!("moving {}", from.display()))?;
        }
        report.push(format!("imported {what}"));
        Ok(())
    };

    for dir in subdirs(&paths.plugins) {
        if !dir.join("manifest.yaml").is_file() {
            continue;
        }
        match plugin(&dir) {
            Ok(p) => {
                let name = p.manifest["name"].as_str().unwrap_or_default().to_string();
                if store.get(crate::registry::PLUGINS, &name).map_err(anyhow::Error::msg)?.is_some() {
                    report.push(format!("left plugin {name}: the store already has one"));
                    continue;
                }
                if !dry_run {
                    store
                        .put(&item(crate::registry::PLUGINS, &name, serde_json::to_value(&p)?))
                        .map_err(anyhow::Error::msg)?;
                }
                moved(&dir, format!("plugin {name}"), &mut report)?;
            }
            Err(e) => report.push(format!("left {}: {e:#}", dir.display())),
        }
    }

    let library = scripts::Library::new(paths.scripts.clone(), store.clone());
    for (workspace, folder) in workspaces(&paths.scripts) {
        let shelf = library.shelf(&workspace);
        for file in yaml_files(&folder) {
            match yaml::<scripts::Script>(&file) {
                Ok((s, value)) if shelf.saved(&s.name).map_err(anyhow::Error::msg)?.is_none() => {
                    if !dry_run {
                        shelf.put(&s.name, Some(value), "import").map_err(anyhow::Error::msg)?;
                    }
                    moved(&file, format!("script {workspace}/{}", s.name), &mut report)?;
                }
                Ok((s, _)) => report.push(format!("left script {workspace}/{}: the store already has one", s.name)),
                Err(e) => report.push(format!("left {}: {e:#}", file.display())),
            }
        }
    }

    for (workspace, folder) in workspaces(&paths.triggers) {
        for file in yaml_files(&folder) {
            let stored = yaml::<triggers::Trigger>(&file).and_then(|(t, value)| {
                if dry_run {
                    Ok(t.name)
                } else {
                    triggers::store(store.as_ref(), &workspace, &t.name, value).map(|()| t.name)
                }
            });
            match stored {
                Ok(name) => moved(&file, format!("trigger {workspace}/{name}"), &mut report)?,
                Err(e) => report.push(format!("left {}: {e:#}", file.display())),
            }
        }
    }

    if let Ok(text) = std::fs::read_to_string(&paths.run_log) {
        let lines: Vec<Value> = text.lines().filter_map(|l| serde_json::from_str(l).ok()).collect();
        if !dry_run {
            let log = RunLog::new(store.clone());
            for line in &lines {
                log.append(line.clone());
            }
            std::fs::rename(&paths.run_log, paths.run_log.with_extension("jsonl.imported"))?;
        }
        report.push(format!("imported {} run log records", lines.len()));
    }
    Ok(report)
}

/// A plugin folder as the store keeps it: manifest, pins and every other file in it.
fn plugin(dir: &Path) -> anyhow::Result<Stored> {
    let manifest: Value = serde_norway::from_str(&std::fs::read_to_string(dir.join("manifest.yaml"))?)?;
    let pins = match std::fs::read_to_string(dir.join("pins.json")) {
        Ok(s) => serde_json::from_str(&s).context("parsing pins.json")?,
        Err(_) => BTreeMap::new(),
    };
    let mut files = BTreeMap::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for path in std::fs::read_dir(&d)?.filter_map(|e| e.ok().map(|e| e.path())) {
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            let rel = path.strip_prefix(dir)?.to_string_lossy().into_owned();
            if rel == "manifest.yaml" || rel == "pins.json" {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&path) else {
                bail!("{rel} is not text; the store keeps text files only")
            };
            files.insert(rel, text);
        }
    }
    let p = Stored { manifest, files, pins };
    p.entry("homes".as_ref())?;
    Ok(p)
}

fn item(ns: &str, key: &str, value: Value) -> crate::memory::Item {
    crate::memory::Item {
        ns: ns.into(),
        key: key.into(),
        value,
        by: "import".into(),
        updated_at: crate::memory::now_ms(),
    }
}

/// `T` parsed from a YAML file, and the same document as JSON for the store.
fn yaml<T: serde::de::DeserializeOwned>(file: &Path) -> anyhow::Result<(T, Value)> {
    let value: Value = serde_norway::from_str(&std::fs::read_to_string(file)?)?;
    Ok((serde_json::from_value(value.clone())?, value))
}

fn subdirs(dir: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.is_dir())
        .collect();
    out.sort();
    out
}

fn yaml_files(dir: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.is_file() && p.extension().is_some_and(|e| e == "yaml" || e == "yml"))
        .collect();
    out.sort();
    out
}

/// `default` at the top of `dir`, then one subfolder per workspace.
fn workspaces(dir: &Path) -> Vec<(String, PathBuf)> {
    let mut out = vec![(crate::auth::DEFAULT_WORKSPACE.to_string(), dir.to_path_buf())];
    for sub in subdirs(dir) {
        let name = sub.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        if crate::auth::valid_workspace(&name) && name != crate::auth::DEFAULT_WORKSPACE {
            out.push((name, sub));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{Paths, run};

    #[test]
    fn moves_files_into_the_store_once_and_leaves_what_does_not_load() {
        let root = std::env::temp_dir().join(format!("composer-import-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let plugins = root.join("plugins");
        for d in ["notes", "broken", "scripts/research", "triggers"] {
            std::fs::create_dir_all(plugins.join(d)).unwrap();
        }
        let w = |rel: &str, text: &str| std::fs::write(plugins.join(rel), text).unwrap();
        w(
            "notes/manifest.yaml",
            "name: notes\nupstream:\n  openapi: { spec: api.yaml, base_url: https://notes.test }\nrisk: { list: read }\n",
        );
        w("notes/api.yaml", "openapi: 3.0.0\n");
        w("notes/pins.json", "{\"list\": \"abc\"}");
        w("broken/manifest.yaml", "name: [nope");
        w("scripts/today.yaml", "name: today\ncode: '() => 1'\n");
        w("scripts/research/lab.yaml", "name: lab\ncode: '() => 2'\n");
        w("triggers/daily.yaml", "name: daily\nwhen: { every: 1d }\nrun: today\n");
        std::fs::write(
            root.join("runs.jsonl"),
            "{\"ts\": 1, \"tool\": \"execute\"}\n{\"ts\": 2, \"tool\": \"execute\"}\n",
        )
        .unwrap();
        let paths = Paths {
            plugins: plugins.clone(),
            scripts: plugins.join("scripts"),
            triggers: plugins.join("triggers"),
            run_log: root.join("runs.jsonl"),
        };
        let store = crate::memory::open("memory").unwrap();

        let preview = run(&paths, store.clone(), true).unwrap();
        assert!(plugins.join("notes").exists() && store.get(crate::registry::PLUGINS, "notes").unwrap().is_none());
        let report = run(&paths, store.clone(), false).unwrap();
        assert_eq!(preview, report, "a dry run says what the import does");
        for line in [
            "imported plugin notes",
            "imported script default/today",
            "imported script research/lab",
            "imported trigger default/daily",
            "imported 2 run log records",
        ] {
            assert!(report.iter().any(|l| l == line), "{line} missing from {report:?}");
        }
        assert!(report.iter().any(|l| l.starts_with("left") && l.contains("broken")), "{report:?}");

        let notes: crate::registry::Stored =
            serde_json::from_value(store.get(crate::registry::PLUGINS, "notes").unwrap().unwrap().value).unwrap();
        assert_eq!((notes.files["api.yaml"].as_str(), notes.pins["list"].as_str()), ("openapi: 3.0.0\n", "abc"));
        let lib = crate::scripts::Library::new(paths.scripts.clone(), store.clone());
        assert_eq!(lib.shelf("research").load().0[0].name, "lab");
        assert_eq!(lib.shelf("default").load().0[0].name, "today", "read from the store now");
        assert!(!plugins.join("notes").exists() && root.join("plugins.imported/plugins/notes/api.yaml").exists());
        assert!(plugins.join("broken").exists(), "left in place");
        assert!(run(&paths, store.clone(), false).unwrap().iter().all(|l| l.starts_with("left")), "nothing twice");

        // A plugin removed from the store and written again imports again, beside the old copy.
        store.delete(crate::registry::PLUGINS, "notes").unwrap();
        std::fs::create_dir_all(plugins.join("notes")).unwrap();
        w(
            "notes/manifest.yaml",
            "name: notes\nupstream:\n  openapi: { spec: api.yaml, base_url: https://notes.test }\n",
        );
        w("notes/api.yaml", "openapi: 3.0.0\n");
        let again = run(&paths, store.clone(), false).unwrap();
        assert!(again.iter().any(|l| l == "imported plugin notes"), "{again:?}");
        assert!(!plugins.join("notes").exists(), "moved, not left behind");
        let kept: Vec<String> = std::fs::read_dir(root.join("plugins.imported/plugins"))
            .unwrap()
            .filter_map(|e| e.ok().map(|e| e.file_name().to_string_lossy().into_owned()))
            .filter(|n| n.starts_with("notes"))
            .collect();
        assert_eq!(kept.len(), 2, "both copies of notes are kept: {kept:?}");
        std::fs::remove_dir_all(root).unwrap();
    }
}
