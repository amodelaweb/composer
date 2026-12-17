//! Where plugin child processes run. Every jail takes the network away but for the egress
//! proxy, and hides the Composer's data (its store, other plugins' homes, the secrets the
//! orchestrator mounts) while the plugin's own home and folder stay as they are.
//!
//! - gVisor (`runsc do`): a user-space kernel in front of the process, no network but a
//!   socket to the proxy, which a small forwarder inside (`composer egress-shim`) offers on
//!   127.0.0.1. Production.
//! - bubblewrap: a network namespace with the same forwarder, for Linux hosts without gVisor.
//! - Seatbelt (`sandbox-exec`): macOS; the process may connect only to the proxy's port.

use std::{
    ffi::OsString,
    io::{Read, Write},
    path::{Path, PathBuf},
    process::Command,
};

use anyhow::{Context, bail};

/// The forwarder's port inside a Linux jail, which has a loopback of its own.
pub const SHIM_PORT: u16 = 3128;

#[derive(Debug, Clone, PartialEq)]
pub enum Jail {
    Gvisor(PathBuf),
    Bwrap,
    Seatbelt,
    /// No jail: children reach the network directly if they ignore the proxy settings.
    Off,
}

/// What a jail needs to know about one plugin.
pub struct Inside<'a> {
    /// How to start the forwarder (Linux jails): `composer egress-shim`.
    pub shim: &'a [OsString],
    /// The plugin's own folder of the egress: its proxy socket (`s`, Linux jails) and the
    /// empty stand-in for hidden folders (`void`).
    pub dir: &'a Path,
    pub home: Option<&'a Path>,
    /// The plugin's own folder, kept visible.
    pub folder: Option<&'a Path>,
    pub hidden: &'a [PathBuf],
    /// The folder holding every plugin's socket.
    pub sockets: &'a Path,
    /// The proxy's TCP port (Seatbelt).
    pub port: u16,
    /// A server's own image (`crate::images`): its root filesystem, and where to start in it.
    pub root: Option<(&'a Path, Option<&'a Path>)>,
}

/// Where the host's C library and the Composer's binary appear inside an image, so the
/// forwarder runs whatever the image's own libraries are.
const IMAGE_LIB: &str = "/.composer/lib";
const IMAGE_BIN: &str = "/.composer/bin";

/// The host's dynamic loader: its folder holds the libraries the Composer links (libc, libm,
/// libgcc_s), and its name starts the forwarder inside an image.
fn host_loader() -> Option<(PathBuf, OsString)> {
    ["/lib/ld-linux-aarch64.so.1", "/lib64/ld-linux-x86-64.so.2"].iter().find_map(|l| {
        let real = Path::new(l).canonicalize().ok()?;
        Some((real.parent()?.to_path_buf(), real.file_name()?.to_os_string()))
    })
}

impl Jail {
    /// `COMPOSER_PLUGIN_JAIL` (gvisor, bwrap, seatbelt, off), else the strongest one that works
    /// here. Without any, the Composer refuses to start unless the sandbox opt-out is set.
    pub fn choose() -> anyhow::Result<Self> {
        let unsafe_ok = std::env::var(crate::sandbox::UNSAFE_ENV).is_ok_and(|v| v == "1");
        let jail = match std::env::var("COMPOSER_PLUGIN_JAIL").as_deref() {
            Ok("off") => return Ok(Self::Off),
            Ok("gvisor") => {
                Some(Self::Gvisor(runsc().context("COMPOSER_PLUGIN_JAIL=gvisor, but runsc is not on PATH")?))
            }
            Ok("bwrap") => Some(Self::Bwrap),
            Ok("seatbelt") => Some(Self::Seatbelt),
            Ok("auto") | Err(_) => None,
            Ok(other) => bail!("COMPOSER_PLUGIN_JAIL={other}: use gvisor, bwrap, seatbelt or off"),
        };
        let candidates = match jail {
            Some(j) => vec![j],
            None if cfg!(target_os = "macos") => vec![Self::Seatbelt],
            None => runsc().map(Self::Gvisor).into_iter().chain([Self::Bwrap]).collect(),
        };
        let mut why = Vec::new();
        for j in candidates {
            match j.works() {
                Ok(()) => return Ok(j),
                Err(e) => why.push(format!("{}: {e}", j.name())),
            }
        }
        if unsafe_ok {
            tracing::warn!("no jail for plugin processes ({}); they run unconfined", why.join("; "));
            return Ok(Self::Off);
        }
        bail!(
            "no jail for plugin processes works here ({}); set COMPOSER_PLUGIN_JAIL=off to run them unconfined (development only)",
            why.join("; ")
        )
    }

    pub fn name(&self) -> &'static str {
        match self {
            Self::Gvisor(_) => "gvisor",
            Self::Bwrap => "bwrap",
            Self::Seatbelt => "seatbelt",
            Self::Off => "off",
        }
    }

    /// Whether a server may run on its own image: only gVisor boots another root filesystem.
    pub fn runs_images(&self) -> bool {
        matches!(self, Self::Gvisor(_)) && host_loader().is_some()
    }

    /// Linux jails reach the proxy through a socket; Seatbelt and no jail through TCP.
    pub fn uses_socket(&self) -> bool {
        matches!(self, Self::Gvisor(_) | Self::Bwrap)
    }

    /// Runs `/bin/sh -c 'exit 0'` inside, to see that this jail starts here.
    fn works(&self) -> anyhow::Result<()> {
        let dir = std::env::temp_dir().join(format!("composer-jail-check-{}", std::process::id()));
        std::fs::create_dir_all(&dir)?;
        let empty: [PathBuf; 0] = [];
        // Any real port: Seatbelt refuses port 0.
        let inside = Inside {
            shim: &[],
            dir: &dir,
            home: None,
            folder: None,
            hidden: &empty,
            sockets: &dir,
            port: 1,
            root: None,
        };
        let mut argv = self.wrap(&inside);
        argv.extend(["/bin/sh", "-c", "exit 0"].map(OsString::from));
        let out = Command::new(&argv[0]).args(&argv[1..]).output();
        let _ = std::fs::remove_dir_all(&dir);
        let out = out?;
        if out.status.success() {
            Ok(())
        } else {
            let err = String::from_utf8_lossy(&out.stderr);
            bail!("{}", err.lines().find(|l| !l.trim().is_empty()).unwrap_or("exited with an error").trim())
        }
    }

    /// The argv a plugin's child starts behind: the jail, then (Linux) the forwarder.
    pub fn prefix(&self, i: &Inside) -> Vec<OsString> {
        let mut argv = self.wrap(i);
        if self.uses_socket() {
            match (i.root, i.shim.split_first(), host_loader()) {
                // In an image, the forwarder runs on the host's loader and libraries.
                (Some(_), Some((exe, rest)), Some((_, loader))) => {
                    let name = Path::new(exe).file_name().unwrap_or_default();
                    argv.push(Path::new(IMAGE_LIB).join(loader).into());
                    argv.extend(["--library-path".into(), IMAGE_LIB.into()]);
                    argv.push(Path::new(IMAGE_BIN).join(name).into());
                    argv.extend(rest.iter().cloned());
                }
                _ => argv.extend(i.shim.iter().cloned()),
            }
            if let Some((_, Some(workdir))) = i.root {
                let mut flag = OsString::from("--cwd=");
                flag.push(workdir);
                argv.push(flag);
            }
            argv.extend([i.dir.join("s").into(), SHIM_PORT.to_string().into(), "--".into()]);
        }
        argv
    }

    /// The jail around a command. `own` is the plugin's socket folder: visible inside, and the
    /// place its empty stand-ins for hidden folders live.
    fn wrap(&self, i: &Inside) -> Vec<OsString> {
        let Inside { dir: own, home, folder, hidden, sockets, port, root, shim, .. } = *i;
        // Mounts and profiles need real paths: `homes` is relative to the working folder, and
        // Seatbelt matches /private/var, not the /var symlink.
        let abs = |p: &Path| p.canonicalize().or_else(|_| std::path::absolute(p)).unwrap_or_else(|_| p.to_path_buf());
        let keep: Vec<PathBuf> = [Some(own), home, folder].into_iter().flatten().map(abs).collect();
        let hide: Vec<PathBuf> =
            hidden.iter().map(PathBuf::as_path).chain([sockets]).filter(|h| h.exists()).map(abs).collect();
        // runsc checks the working folder on the host before it enters an image's root, so the
        // jail starts in the home (the same path on both sides) and the forwarder moves to the
        // image's own working folder (`--cwd`).
        let cwd = home.map(abs).unwrap_or_else(|| PathBuf::from("/tmp"));
        let mut a: Vec<OsString> = Vec::new();
        match self {
            Self::Gvisor(runsc) => {
                let void = own.join("void");
                let _ = std::fs::create_dir_all(&void);
                a.push(runsc.into());
                if !is_root() {
                    a.push("--rootless".into());
                }
                a.extend(["--network=none", "--ignore-cgroups", "--host-uds=open"].map(OsString::from));
                a.push(format!("--root={}", sockets.join(".runsc").display()).into());
                a.extend(["do", "-force-overlay=false"].map(OsString::from));
                match root {
                    // Its own root: nothing of the host is there to hide; the forwarder and the
                    // libraries it needs are mounted beside the plugin's own folders.
                    Some((rootfs, _)) => {
                        a.extend(["-root".into(), rootfs.as_os_str().to_owned()]);
                        let exe_dir = shim.first().and_then(|e| Path::new(e).parent()).map(abs);
                        let lib = host_loader().map(|(dir, _)| dir);
                        for (host, inside) in [(lib, IMAGE_LIB), (exe_dir, IMAGE_BIN)] {
                            if let Some(host) = host {
                                let _ = std::fs::create_dir_all(rootfs.join(inside.trim_start_matches('/')));
                                a.extend(["-volume".into(), format!("{}:{inside}", host.display()).into()]);
                            }
                        }
                        for k in &keep {
                            let _ = std::fs::create_dir_all(rootfs.join(k.strip_prefix("/").unwrap_or(k)));
                        }
                    }
                    None => {
                        for h in &hide {
                            a.extend(["-volume".into(), format!("{}:{}", void.display(), h.display()).into()]);
                        }
                    }
                }
                for k in &keep {
                    a.extend(["-volume".into(), format!("{}:{}", k.display(), k.display()).into()]);
                }
                a.extend(["-cwd".into(), cwd.into_os_string()]);
            }
            Self::Bwrap => {
                a.extend(
                    ["/usr/bin/bwrap", "--dev-bind", "/", "/", "--unshare-net", "--die-with-parent"]
                        .map(OsString::from),
                );
                for h in &hide {
                    a.extend(["--tmpfs".into(), h.into()]);
                }
                for k in &keep {
                    a.extend(["--bind".into(), k.into(), k.into()]);
                }
                a.extend(["--chdir".into(), cwd.into_os_string(), "--".into()]);
            }
            Self::Seatbelt => {
                let quote = |p: &Path| serde_json::to_string(&p.to_string_lossy()).unwrap_or_default();
                let mut profile = format!(
                    "(version 1)(allow default)(deny network*)(allow network-outbound (remote ip \"localhost:{port}\"))"
                );
                for h in &hide {
                    profile.push_str(&format!("(deny file-read* file-write* (subpath {}))", quote(h)));
                }
                for k in &keep {
                    profile.push_str(&format!("(allow file-read* file-write* (subpath {}))", quote(k)));
                }
                a.extend(["/usr/bin/sandbox-exec".into(), "-p".into(), profile.into()]);
            }
            Self::Off => {}
        }
        a
    }
}

fn runsc() -> Option<PathBuf> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path).chain([PathBuf::from("/usr/local/bin")]).map(|d| d.join("runsc")).find(|p| p.is_file())
}

fn is_root() -> bool {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata("/proc/self").is_ok_and(|m| m.uid() == 0)
}

/// Where plugin sockets live: short, because Unix socket paths are capped near 104 bytes.
pub fn socket_root() -> std::io::Result<PathBuf> {
    let name = format!("composer-egress-{}", std::process::id());
    let base = std::env::temp_dir();
    let base = if base.join(&name).join("a-plugin-name-of-some-length").join("s").as_os_str().len() > 100 {
        PathBuf::from("/tmp")
    } else {
        base
    };
    let dir = base.join(name);
    std::fs::create_dir_all(&dir)?;
    std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
    Ok(dir.canonicalize().unwrap_or(dir))
}

/// `composer egress-shim [--cwd=<dir>] <socket> <port> -- <program> <args…>`: inside a Linux
/// jail, offers the proxy socket on 127.0.0.1:<port>, runs the program (in `dir`, an image's
/// working folder) and exits with its status.
pub fn shim_main(args: &[String]) -> ! {
    let code = match shim(args) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("composer egress-shim: {e:#}");
            127
        }
    };
    std::process::exit(code)
}

fn shim(args: &[String]) -> anyhow::Result<i32> {
    // `<socket> <port> -- <program> [args…]`; tests start it with test-runner flags in front.
    let sep = args.iter().position(|a| a == "--").context("expected -- before the program")?;
    let cwd = args[..sep].iter().find_map(|a| a.strip_prefix("--cwd="));
    let head: Vec<&String> = args[..sep].iter().filter(|a| !a.starts_with("--cwd=")).collect();
    let ([.., socket, port], [program, rest @ ..]) = (&head[..], &args[sep + 1..]) else {
        bail!("usage: composer egress-shim [--cwd=<dir>] <socket> <port> -- <program> [args…]");
    };
    let listener = std::net::TcpListener::bind(("127.0.0.1", port.parse::<u16>()?))?;
    let socket = PathBuf::from(socket);
    std::thread::spawn(move || {
        for conn in listener.incoming().flatten() {
            let socket = socket.clone();
            std::thread::spawn(move || {
                if let Ok(up) = std::os::unix::net::UnixStream::connect(&socket) {
                    pipe(conn, up);
                }
            });
        }
    });
    let mut command = Command::new(program);
    command.args(rest);
    if let Some(dir) = cwd {
        command.current_dir(dir);
    }
    let status = command.status().with_context(|| format!("cannot run {program}"))?;
    Ok(status.code().unwrap_or(1))
}

/// Copies both ways until either side closes.
fn pipe(tcp: std::net::TcpStream, unix: std::os::unix::net::UnixStream) {
    let (Ok(mut tcp_r), Ok(mut unix_r)) = (tcp.try_clone(), unix.try_clone()) else { return };
    let (mut tcp_w, mut unix_w) = (tcp, unix);
    let up = std::thread::spawn(move || {
        copy(&mut tcp_r, &mut unix_w);
        let _ = unix_w.shutdown(std::net::Shutdown::Write);
    });
    copy(&mut unix_r, &mut tcp_w);
    let _ = tcp_w.shutdown(std::net::Shutdown::Write);
    let _ = up.join();
}

fn copy(from: &mut impl Read, to: &mut impl Write) {
    let mut buf = [0u8; 16 * 1024];
    while let Ok(n) = from.read(&mut buf) {
        if n == 0 || to.write_all(&buf[..n]).is_err() {
            break;
        }
    }
}
