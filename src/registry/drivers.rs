//! The protocol drivers this Composer knows: the built-in ones, then those of the extensions
//! it started. The registry picks the one that accepts an upstream; it holds no protocol code.

use std::sync::{Arc, RwLock};

use composer_sdk::{Config, Detected, Driver};

/// Drivers offered by running extensions (see `composer_plugin_host`).
static EXTENSIONS: RwLock<Vec<Arc<dyn Driver>>> = RwLock::new(Vec::new());

/// Adds drivers from extensions, after the built-in ones.
pub fn add(drivers: Vec<Arc<dyn Driver>>) {
    EXTENSIONS.write().expect("drivers lock").extend(drivers);
}

/// The drivers in the order detection tries them.
pub fn all() -> Vec<Arc<dyn Driver>> {
    let mut all = composer_extensions::builtin();
    all.extend(EXTENSIONS.read().expect("drivers lock").iter().cloned());
    all
}

/// The driver for an upstream section.
pub fn for_config(config: &Config) -> anyhow::Result<Arc<dyn Driver>> {
    let mut accepting = all().into_iter().filter(|d| d.accepts(config));
    match (accepting.next(), accepting.next()) {
        (Some(d), None) => Ok(d),
        (None, _) => {
            anyhow::bail!("no driver serves this upstream: it needs url, command, openapi, cli or an extension's key")
        }
        (Some(_), Some(_)) => anyhow::bail!("more than one driver serves this upstream; keep one of its keys"),
    }
}

/// What `input` (a URL or a command) is, asking each driver in turn.
/// A command it starts to find out runs jailed, under the name `_probe`, in learn mode; with
/// `image`, inside that image (an empty `input` runs its entrypoint).
pub async fn detect(input: &str, image: Option<&str>) -> Detected {
    let unknown = |detail: String| Detected { kind: "unknown".into(), detail, ..Default::default() };
    let image = match image.map(str::trim).filter(|i| !i.is_empty()) {
        Some(reference) => match crate::images::ensure(reference).await {
            Ok(i) => Some(i),
            Err(e) => return unknown(format!("{e:#}")),
        },
        None => None,
    };
    let mut net = match crate::egress::net_for("_probe", None, None, None, image.as_ref(), false) {
        Ok(net) => net,
        Err(e) => return unknown(format!("cannot set up its network: {e}")),
    };
    let mut input = input.trim().to_string();
    if let Some(i) = &image {
        net.env.extend(i.env.iter().map(|(k, v)| (k.clone(), v.into())));
        if input.is_empty() {
            input = i.entrypoint.join(" ");
        }
    }
    let mut found = composer_extensions::probe::detect(&input, &all(), &net).await;
    if let (Some(i), Some(up)) = (&image, found.upstream.as_object_mut()) {
        up.insert("image".into(), i.reference.clone().into());
    }
    found
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use crate::registry::{Registry, write_pins};

    /// The extension API's acceptance test: an extension written in Go and built apart from
    /// Composer serves a plugin through the same gate as the built-in drivers, keeps 64-bit
    /// integers exact, and is started again after it crashes.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_go_extension_serves_a_plugin_and_comes_back_after_a_crash() {
        let root = std::env::temp_dir().join(format!("composer-ext-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for d in ["extensions", "plugins/greeter"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        let built = std::process::Command::new("go")
            .args(["build", "-o"])
            .arg(root.join("extensions/composer-echo"))
            .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/examples/extensions/go/echo"))
            .status()
            .expect("Go builds the example extension; install it to run this test");
        assert!(built.success());
        std::fs::write(root.join("extensions/echo.yaml"), "name: echo\ncommand: ./composer-echo\n").unwrap();
        let (drivers, problems) = composer_plugin_host::start_all(&root.join("extensions")).await;
        assert!(problems.is_empty(), "{problems:?}");
        assert_eq!(drivers.len(), 1);
        super::add(drivers);

        std::fs::write(
            root.join("plugins/greeter/manifest.yaml"),
            "name: greeter\nupstream:\n  echo: { greeting: hello }\nrisk: { echo: read, add: read, crash: read }\n",
        )
        .unwrap();
        // Reviewed like any plugin: its tools run only once pinned.
        let first = Registry::read(&root.join("plugins"), "homes".into()).unwrap().connect_all().await;
        let entry = first.entries()[0].clone();
        assert_eq!(entry.kind(), "echo");
        write_pins(&entry, &entry.discover(None).await.unwrap()).unwrap();
        let registry = Registry::read(&root.join("plugins"), "homes".into()).unwrap().connect_all().await;
        let call = |tool: &'static str, args: serde_json::Value| registry.call("default", "greeter", tool, args, None);

        assert_eq!(call("echo", json!({"text": "world"})).await.unwrap(), json!({"text": "hello world"}));
        let big = 9_007_199_254_740_993_i64; // 2^53 + 1: a double would round it
        assert_eq!(call("add", json!({"a": big, "b": 2})).await.unwrap(), json!({"sum": big + 2}));
        assert!(
            call("echo", json!({})).await.unwrap_err().contains("text"),
            "arguments are checked before the extension sees them"
        );

        assert!(call("crash", json!({})).await.is_err());
        let mut back = None;
        for _ in 0..100 {
            if let Ok(v) = call("echo", json!({"text": "again"})).await {
                back = Some(v);
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert_eq!(back, Some(json!({"text": "hello again"})), "started again and reconnected");
        std::fs::remove_dir_all(root).unwrap();
    }
}
