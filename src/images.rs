//! Container images servers run in. A server that needs its own runtime (Node 24, Python 3.13,
//! a vendor's image) names it in `upstream.image`; the Composer pulls it with `crane`, flattens
//! it into a root filesystem once per digest, and the gVisor jail runs the server on that root
//! instead of the Composer's own. Nothing about the Composer's image has to change for it.

use std::{
    path::{Path, PathBuf},
    process::Stdio,
};

use anyhow::{Context, bail};
use serde_json::Value;

/// A pulled image, ready to run.
#[derive(Debug, Clone, PartialEq)]
pub struct Image {
    pub reference: String,
    pub rootfs: PathBuf,
    /// The image's `Env`, e.g. `PATH` and `NODE_VERSION`.
    pub env: Vec<(String, String)>,
    /// `Entrypoint` then `Cmd`: what runs when a manifest names no command.
    pub entrypoint: Vec<String>,
    pub workdir: Option<String>,
}

/// Where images are kept: `COMPOSER_IMAGES`, else `images` beside the data.
fn dir() -> PathBuf {
    std::env::var("COMPOSER_IMAGES").map_or_else(|_| PathBuf::from("images"), PathBuf::from)
}

/// This machine's platform, as registries name it.
fn platform() -> &'static str {
    match std::env::consts::ARCH {
        "aarch64" => "linux/arm64",
        _ => "linux/amd64",
    }
}

/// `crane`, on PATH (the image has it) or `COMPOSER_CRANE`.
fn crane() -> tokio::process::Command {
    let mut c = tokio::process::Command::new(std::env::var_os("COMPOSER_CRANE").unwrap_or_else(|| "crane".into()));
    c.args(["--platform", platform()]).kill_on_drop(true);
    c
}

async fn crane_out(args: &[&str]) -> anyhow::Result<String> {
    let out = crane().args(args).output().await.context("running crane (is it installed?)")?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        bail!("crane {}: {}", args[0], err.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("failed").trim());
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// The image `reference`, pulled and flattened if it is not here yet. The same digest is
/// pulled once, however many servers use it.
pub async fn ensure(reference: &str) -> anyhow::Result<Image> {
    ensure_in(&dir(), reference).await
}

pub async fn ensure_in(dir: &Path, reference: &str) -> anyhow::Result<Image> {
    // One pull at a time: two servers on one image must not unpack it twice.
    static PULLING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let digest = crane_out(&["digest", reference]).await.with_context(|| format!("image {reference}"))?;
    let hex = digest.strip_prefix("sha256:").filter(|h| h.len() == 64 && h.chars().all(|c| c.is_ascii_hexdigit()));
    let hex = hex.with_context(|| format!("image {reference}: unexpected digest {digest:?}"))?;
    let home = std::path::absolute(dir.join(hex))?;
    let _one = PULLING.lock().await;
    if !home.join("ready").exists() {
        pull(reference, &home).await.with_context(|| format!("pulling {reference}"))?;
    }
    let config: Value = serde_json::from_slice(&std::fs::read(home.join("config.json"))?)?;
    Ok(from_config(reference, home.join("rootfs"), &config))
}

async fn pull(reference: &str, home: &Path) -> anyhow::Result<()> {
    let _ = std::fs::remove_dir_all(home);
    let tmp = home.join("rootfs.partial");
    std::fs::create_dir_all(&tmp)?;
    std::fs::write(home.join("config.json"), crane_out(&["config", reference]).await?)?;
    // `crane export` writes the layers flattened (whiteouts applied); tar unpacks them as this
    // user, leaving out device nodes it may not create.
    let mut export = crane().args(["export", reference, "-"]).stdout(Stdio::piped()).spawn()?;
    let stdout: Stdio = export.stdout.take().context("crane export output")?.try_into()?;
    let untar = tokio::process::Command::new("tar")
        .args(["-x", "--no-same-owner", "--no-same-permissions", "--exclude=dev/*", "-C"])
        .arg(&tmp)
        .stdin(stdout)
        .output()
        .await?;
    let exported = export.wait().await?;
    if !exported.success() {
        bail!("crane export failed");
    }
    if !untar.status.success() {
        bail!("unpacking: {}", String::from_utf8_lossy(&untar.stderr).lines().next().unwrap_or("tar failed"));
    }
    std::fs::rename(&tmp, home.join("rootfs"))?;
    std::fs::write(home.join("ready"), reference)?;
    Ok(())
}

fn from_config(reference: &str, rootfs: PathBuf, config: &Value) -> Image {
    let c = &config["config"];
    let strings = |v: &Value| -> Vec<String> {
        v.as_array().into_iter().flatten().filter_map(Value::as_str).map(str::to_string).collect()
    };
    let env = strings(&c["Env"])
        .into_iter()
        .filter_map(|kv| kv.split_once('=').map(|(k, v)| (k.to_string(), v.to_string())))
        .collect();
    let mut entrypoint = strings(&c["Entrypoint"]);
    entrypoint.extend(strings(&c["Cmd"]));
    let workdir = c["WorkingDir"].as_str().filter(|w| !w.is_empty()).map(str::to_string);
    Image { reference: reference.to_string(), rootfs, env, entrypoint, workdir }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::from_config;

    #[test]
    fn an_images_config_gives_its_environment_and_entrypoint() {
        let config = json!({"config": {
            "Env": ["PATH=/usr/local/bin:/usr/bin:/bin", "NODE_VERSION=24.24.0", "BROKEN"],
            "Entrypoint": ["docker-entrypoint.sh"],
            "Cmd": ["node", "dist/server.js"],
            "WorkingDir": "/app",
        }});
        let image = from_config("ghcr.io/x/y:1", "/images/abc/rootfs".into(), &config);
        assert_eq!(image.env[0], ("PATH".into(), "/usr/local/bin:/usr/bin:/bin".into()));
        assert_eq!(image.env.len(), 2, "a line without = is skipped");
        assert_eq!(image.entrypoint, ["docker-entrypoint.sh", "node", "dist/server.js"]);
        assert_eq!(image.workdir.as_deref(), Some("/app"));
        let bare = from_config("busybox", "/r".into(), &json!({"config": {"Cmd": ["sh"], "WorkingDir": ""}}));
        assert_eq!((bare.entrypoint, bare.workdir), (vec!["sh".to_string()], None));
    }
}
