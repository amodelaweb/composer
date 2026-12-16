//! Process isolation for the executor. Each snippet runs in a child process (`composer
//! sandbox`) with an empty environment, under the OS sandbox (macOS `sandbox-exec`, Linux
//! bubblewrap): no network, no file writes, no secrets. Without an OS sandbox the Composer
//! refuses to start unless `COMPOSER_UNSAFE_NO_SANDBOX=1` says otherwise (development only).
//! The child talks JSON lines over stdin/stdout; every upstream call and every question comes
//! back to the parent, so the policy gate, approvals and telemetry stay in the parent. Calls
//! are served concurrently and answered by id. The parent kills a child that computes too
//! long without talking.

use std::{
    collections::HashMap,
    io::{BufRead, BufReader, Read, Write},
    path::Path,
    process::{Child, Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
        mpsc,
    },
    time::Duration,
};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::runtime::{self, Answer, Bridge, Question, RunResult};

/// Protocol lines carry this prefix; anything else on the child's stdout is ignored.
const TAG: &str = "\u{1}composer ";
/// How much longer than its JavaScript timeout a child may compute without a message before it
/// is killed: the outside backstop for the limit the child enforces itself.
const GRACE: Duration = Duration::from_secs(5);

/// What the child sees on Linux besides itself and /dev: programs and libraries, nothing with
/// data in it. Missing ones are skipped.
const LINUX_PATHS: [&str; 7] = ["/usr", "/bin", "/sbin", "/lib", "/lib64", "/nix/store", "/etc/ld.so.cache"];

/// macOS Seatbelt profile: no network, no writes, and reads only of the system, the Nix store
/// and the executor itself. Metadata stays readable so paths resolve.
fn macos_profile(exe: &Path) -> String {
    let quote = |p: &Path| serde_json::to_string(&p.to_string_lossy()).unwrap_or_default();
    format!(
        "(version 1)(allow default)(deny network*)(deny file-write*)(deny file-read-data)\
         (allow file-read-data (literal \"/\") (subpath \"/usr\") (subpath \"/System\") \
         (subpath \"/private/var/db/dyld\") (subpath \"/dev\") (subpath \"/nix/store\") (literal {}))",
        quote(exe)
    )
}

#[derive(Serialize, Deserialize)]
struct Job {
    code: String,
    namespaces: Vec<(String, Vec<(String, String)>)>,
    scripts: Vec<runtime::ScriptCode>,
    prelude: String,
    can_ask: bool,
    limits: runtime::Limits,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum ToParent {
    Call { id: u64, ns: String, tool: String, args: Value },
    Ask { id: u64, message: String, schema: Value },
    Done { result: Option<Value>, error: Option<String>, logs: Vec<String>, calls: Vec<String> },
}

#[derive(Serialize, Deserialize)]
struct Reply {
    id: u64,
    ok: Option<Value>,
    err: Option<String>,
    answer: Option<(String, Option<Value>)>,
}

/// Opt-out for machines without an OS sandbox: snippets then run as plain child processes.
pub const UNSAFE_ENV: &str = "COMPOSER_UNSAFE_NO_SANDBOX";

/// How to start the child. Production runs this binary as `composer sandbox`.
pub struct Launcher {
    pub exe: std::path::PathBuf,
    pub args: Vec<String>,
    /// Variables set after the environment is cleared (tests only).
    pub env: Vec<(String, String)>,
}

/// The OS sandbox this machine offers, if any.
fn available() -> Option<&'static str> {
    if cfg!(target_os = "macos") && Path::new("/usr/bin/sandbox-exec").exists() {
        Some("/usr/bin/sandbox-exec")
    } else if cfg!(target_os = "linux") && Path::new("/usr/bin/bwrap").exists() {
        Some("/usr/bin/bwrap")
    } else {
        None
    }
}

impl Launcher {
    /// Fails without an OS sandbox, unless `COMPOSER_UNSAFE_NO_SANDBOX=1`.
    pub fn current() -> anyhow::Result<Self> {
        if available().is_none() {
            if std::env::var(UNSAFE_ENV).as_deref() != Ok("1") {
                anyhow::bail!(
                    "no OS sandbox (macOS sandbox-exec or Linux bubblewrap) found; install bubblewrap, \
                     or set {UNSAFE_ENV}=1 to run snippets unconfined (development only)"
                );
            }
            tracing::warn!("{UNSAFE_ENV}=1: snippets run as plain child processes, with no OS sandbox");
        }
        Ok(Self { exe: std::env::current_exe()?, args: vec!["sandbox".into()], env: vec![] })
    }

    fn command(&self) -> Command {
        let mut cmd = if available() == Some("/usr/bin/sandbox-exec") {
            let mut c = Command::new("/usr/bin/sandbox-exec");
            c.arg("-p").arg(macos_profile(&self.exe)).arg(&self.exe);
            c
        } else if available() == Some("/usr/bin/bwrap") {
            // bubblewrap: only the system's programs and libraries, the executor itself and /dev,
            // all read-only; every namespace new (no network), a fresh /tmp, and the child dies
            // with the server. The data directory, home and the rest of /etc are not there. No
            // private /dev or /proc mounts: rootless containers refuse them, and the executor
            // needs neither.
            let mut c = Command::new("/usr/bin/bwrap");
            for p in LINUX_PATHS {
                let path = Path::new(p);
                match std::fs::read_link(path) {
                    // Merged /usr: /lib -> usr/lib and so on.
                    Ok(target) => c.arg("--symlink").arg(target).arg(path),
                    Err(_) if path.exists() => c.arg("--ro-bind").arg(path).arg(path),
                    Err(_) => continue,
                };
            }
            c.arg("--ro-bind").arg(&self.exe).arg(&self.exe);
            c.args(["--ro-bind", "/dev", "/dev", "--tmpfs", "/tmp"]).args([
                "--unshare-all",
                "--die-with-parent",
                "--new-session",
                "--clearenv",
            ]);
            // bwrap clears the environment itself, so variables meant for the child go through it.
            for (k, v) in &self.env {
                c.args(["--setenv", k, v]);
            }
            c.arg("--").arg(&self.exe);
            c
        } else {
            // Only reachable when `current` was allowed to proceed by the unsafe opt-out.
            Command::new(&self.exe)
        };
        cmd.args(&self.args).env_clear().envs(self.env.iter().cloned());
        cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
        cmd
    }
}

/// Runs `code` in a sandboxed child, serving its calls and questions with `bridge`.
pub fn run(launcher: &Launcher, code: &str, bridge: &Bridge) -> RunResult {
    match run_inner(launcher, code, bridge) {
        Ok(r) => r,
        Err(e) => RunResult { result: None, error: Some(e), logs: vec![], calls: vec![] },
    }
}

enum Event {
    Line(String),
    Broken(String),
    Closed,
    /// A call or question the parent served on its own thread has been answered.
    Answered,
}

fn send(w: &Mutex<std::process::ChildStdin>, v: &impl Serialize) -> std::io::Result<()> {
    let mut w = w.lock().map_err(|_| std::io::Error::other("stdin lock"))?;
    w.write_all((serde_json::to_string(v).unwrap_or_default() + "\n").as_bytes()).and_then(|_| w.flush())
}

fn run_inner(launcher: &Launcher, code: &str, bridge: &Bridge) -> Result<RunResult, String> {
    let mut child = launcher.command().spawn().map_err(|e| format!("cannot start the sandbox: {e}"))?;
    let stdin = Arc::new(Mutex::new(child.stdin.take().expect("piped")));
    let stdout = child.stdout.take().expect("piped");
    let job = Job {
        code: code.into(),
        namespaces: bridge.namespaces.clone(),
        scripts: bridge.scripts.clone(),
        prelude: bridge.prelude.clone(),
        can_ask: bridge.ask.is_some(),
        limits: bridge.limits,
    };
    // The longest line the parent reads; a bigger result is refused, not buffered.
    let max_line = bridge.limits.result_mb * 1024 * 1024;
    let silence = Duration::from_secs(bridge.limits.timeout) + GRACE;
    if send(&stdin, &job).is_err() {
        return Err(kill(child, "the sandbox exited before it started"));
    }

    let (tx, rx) = mpsc::channel::<Event>();
    let lines = tx.clone();
    std::thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        loop {
            let mut buf = Vec::new();
            // Read at most max_line + 1 bytes so a flood cannot exhaust the parent.
            match (&mut reader).take(max_line as u64 + 1).read_until(b'\n', &mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) if n > max_line => {
                    let _ = lines.send(Event::Broken(format!("result larger than {} MB", max_line / 1024 / 1024)));
                    return;
                }
                Ok(_) => {
                    let line = String::from_utf8_lossy(&buf).into_owned();
                    if let Some(msg) = line.trim_end().strip_prefix(TAG)
                        && lines.send(Event::Line(msg.to_string())).is_err()
                    {
                        return;
                    }
                }
            }
        }
        let _ = lines.send(Event::Closed);
    });

    // Calls and questions in flight. While any is, the child is waiting on us, not computing.
    let mut serving = 0usize;
    loop {
        let event = if serving == 0 {
            match rx.recv_timeout(silence) {
                Ok(e) => e,
                Err(_) => return Err(kill(child, &format!("killed: no progress for {}s", silence.as_secs()))),
            }
        } else {
            rx.recv().unwrap_or(Event::Closed)
        };
        let msg = match event {
            Event::Line(m) => m,
            Event::Answered => {
                serving -= 1;
                continue;
            }
            Event::Broken(e) => return Err(kill(child, &format!("killed: {e}"))),
            Event::Closed => return Err(kill(child, "the sandbox exited without a result")),
        };
        let serve: Box<dyn FnOnce() -> Reply + Send> = match serde_json::from_str::<ToParent>(&msg) {
            Ok(ToParent::Done { result, error, logs, calls }) => {
                let _ = child.wait();
                return Ok(RunResult { result, error, logs, calls });
            }
            Ok(ToParent::Call { id, ns, tool, args }) => {
                let call = bridge.call.clone();
                Box::new(move || match call(&ns, &tool, args) {
                    Ok(v) => Reply { id, ok: Some(v), err: None, answer: None },
                    Err(e) => Reply { id, ok: None, err: Some(e), answer: None },
                })
            }
            Ok(ToParent::Ask { id, message, schema }) => {
                let ask = bridge.ask.clone();
                Box::new(move || {
                    let a = match ask {
                        Some(ask) => ask(Question { message, schema }),
                        None => Answer::unavailable(),
                    };
                    Reply { id, ok: None, err: None, answer: Some((a.action, a.content)) }
                })
            }
            Err(e) => return Err(kill(child, &format!("sandbox protocol error: {e}"))),
        };
        serving += 1;
        let (stdin, done) = (stdin.clone(), tx.clone());
        std::thread::spawn(move || {
            // A child that died mid-run is noticed by the reader; the reply has nowhere to go.
            let _ = send(&stdin, &serve());
            let _ = done.send(Event::Answered);
        });
    }
}

fn kill(mut child: Child, why: &str) -> String {
    let _ = child.kill();
    let _ = child.wait();
    why.to_string()
}

/// `composer sandbox`: the child side. Reads one job, runs it, answers through the parent.
pub fn child_main() {
    let mut first = String::new();
    if std::io::stdin().lock().read_line(&mut first).is_err() {
        return;
    }
    let Ok(job) = serde_json::from_str::<Job>(&first) else { return };
    let next_id = Arc::new(AtomicU64::new(1));
    // Calls overlap: each waits for the reply carrying its id; one reader hands them out.
    let waiting: Arc<Mutex<HashMap<u64, mpsc::Sender<Reply>>>> = Arc::default();
    {
        let waiting = waiting.clone();
        std::thread::spawn(move || {
            for line in std::io::stdin().lines() {
                let Ok(line) = line else { break };
                if let Ok(reply) = serde_json::from_str::<Reply>(&line)
                    && let Some(tx) = waiting.lock().ok().and_then(|mut w| w.remove(&reply.id))
                {
                    let _ = tx.send(reply);
                }
            }
            // Parent gone: dropping the senders fails every waiting call.
            if let Ok(mut w) = waiting.lock() {
                w.clear();
            }
        });
    }
    let request = {
        let next_id = next_id.clone();
        move |make: &dyn Fn(u64) -> ToParent| -> Option<Reply> {
            let id = next_id.fetch_add(1, Ordering::Relaxed);
            let (tx, rx) = mpsc::channel();
            waiting.lock().ok()?.insert(id, tx);
            emit(&make(id));
            rx.recv().ok()
        }
    };
    let req_call = request.clone();
    let call = Arc::new(move |ns: &str, tool: &str, args: Value| -> Result<Value, String> {
        let r = req_call(&|id| ToParent::Call { id, ns: ns.into(), tool: tool.into(), args: args.clone() })
            .ok_or("lost the parent")?;
        match (r.ok, r.err) {
            (Some(v), _) => Ok(v),
            (_, Some(e)) => Err(e),
            _ => Ok(Value::Null),
        }
    });
    let ask: Option<Arc<runtime::AskFn>> = job.can_ask.then(|| {
        Arc::new(move |q: Question| -> Answer {
            match request(&|id| ToParent::Ask { id, message: q.message.clone(), schema: q.schema.clone() })
                .and_then(|r| r.answer)
            {
                Some((action, content)) => Answer { action, content },
                None => Answer::unavailable(),
            }
        }) as Arc<runtime::AskFn>
    });
    let bridge = Bridge {
        namespaces: job.namespaces,
        call,
        ask,
        scripts: job.scripts,
        prelude: job.prelude,
        limits: job.limits,
    };
    let out = runtime::run(&job.code, &bridge);
    emit(&ToParent::Done { result: out.result, error: out.error, logs: out.logs, calls: out.calls });
}

fn emit(msg: &ToParent) {
    let line = format!(
        "{TAG}{}\n",
        serde_json::to_string(msg).unwrap_or_else(|e| json!({"done": {"error": e.to_string()}}).to_string())
    );
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(line.as_bytes()).and_then(|_| out.flush());
}

#[cfg(test)]
impl Launcher {
    /// In tests the binary is the test harness; it re-enters `tests::child_entry` as the child.
    pub fn for_tests() -> Self {
        Self {
            exe: std::env::current_exe().expect("test binary path"),
            args: ["sandbox::tests::child_entry", "--exact", "--nocapture", "--test-threads=1", "-q"]
                .map(String::from)
                .to_vec(),
            env: vec![("COMPOSER_SANDBOX_CHILD".into(), "1".into())],
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        sync::{Arc, atomic::AtomicUsize},
        time::Instant,
    };

    use serde_json::json;

    use super::{Launcher, run};
    use crate::runtime::{Bridge, RunResult};

    fn go(code: &str) -> RunResult {
        run(&Launcher::for_tests(), code, &Bridge::none())
    }

    fn with_stub(calls: Arc<AtomicUsize>) -> Bridge {
        let mut b = Bridge::none();
        b.namespaces = vec![("gmail".into(), vec![("send".into(), "send".into())])];
        b.call = Arc::new(move |_, _, args| {
            calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(json!({"status": "pending", "to": args["to"]}))
        });
        b
    }

    #[test]
    fn escapes_find_nothing_to_escape_to() {
        let r = go(r#"async () => {
            const g = (() => {}).constructor.constructor("return this")();
            let imported;
            try { await import("os"); imported = "yes"; } catch (e) { imported = "no"; }
            return [typeof fetch, typeof process, typeof require, typeof XMLHttpRequest, typeof WebSocket,
                    typeof g.process, typeof g.std, typeof g.os, imported, eval("1 + 1")];
        }"#);
        assert_eq!(
            r.result,
            Some(json!([
                "undefined",
                "undefined",
                "undefined",
                "undefined",
                "undefined",
                "undefined",
                "undefined",
                "undefined",
                "no",
                2
            ])),
            "{:?}",
            r.error
        );
    }

    #[test]
    fn runaway_code_is_stopped() {
        for code in ["() => { while (1) {} }", "async () => { for (;;) await null; }"] {
            let started = Instant::now();
            let r = go(code);
            assert!(r.error.is_some(), "{code}");
            assert!(started.elapsed().as_secs() < 10, "{code} took {:?}", started.elapsed());
        }
    }

    #[test]
    fn a_regex_that_never_ends_is_killed_from_outside() {
        let started = Instant::now();
        let r = go(r#"() => /(a+)+b/.test("a".repeat(64))"#);
        assert!(r.error.is_some(), "{:?}", r.result);
        assert!(started.elapsed().as_secs() < 12, "took {:?}", started.elapsed());
    }

    #[test]
    fn memory_stack_and_output_are_bounded() {
        let r = go(r#"() => { const a = []; for (;;) a.push("x".repeat(1 << 20)); }"#);
        assert!(r.error.as_deref().unwrap_or("").contains("out of memory"), "{:?}", r.error);
        let r = go("() => { const f = (n) => f(n + 1) + 1; return f(0); }");
        assert!(r.error.as_deref().unwrap_or("").contains("stack"), "{:?}", r.error);
        let r = go(r#"() => "x".repeat(10 * 1024 * 1024)"#);
        assert_eq!(r.error, None, "10 MB fits the default limit");
        // The result limit is the deployment's, carried to the child with the run.
        let mut small = Bridge::none();
        small.limits.result_mb = 4;
        let r = run(&Launcher::for_tests(), r#"() => "x".repeat(10 * 1024 * 1024)"#, &small);
        assert!(r.error.as_deref().unwrap_or("").contains("larger than 4 MB"), "{:?}", r.error);
    }

    #[test]
    fn many_calls_go_through_the_child() {
        let calls = Arc::new(AtomicUsize::new(0));
        let b = with_stub(calls.clone());
        // No count per run (writes are capped per hour at the gate): every call reaches the host.
        let r = run(
            &Launcher::for_tests(),
            r#"async () => { for (let i = 0; i < 300; i++) await gmail.send({ to: "a" + (i % 7) + "@x.com" }); return "sent"; }"#,
            &b,
        );
        assert_eq!((r.result, r.error), (Some(serde_json::json!("sent")), None));
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 300);
    }

    #[test]
    fn calls_through_the_child_overlap() {
        let mut b = Bridge::none();
        b.namespaces = vec![("slow".into(), vec![("echo".into(), "echo".into())])];
        b.call = Arc::new(|_, _, args| {
            std::thread::sleep(std::time::Duration::from_millis(400));
            Ok(args["n"].clone())
        });
        let started = Instant::now();
        let r =
            run(&Launcher::for_tests(), "async () => Promise.all([1, 2, 3, 4, 5, 6].map(n => slow.echo({ n })))", &b);
        assert_eq!(r.result, Some(json!([1, 2, 3, 4, 5, 6])), "{:?}", r.error);
        assert!(started.elapsed().as_millis() < 1600, "took {:?}", started.elapsed());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn the_child_has_no_network_no_writes_and_no_environment() {
        // Run plain tools through the same launcher: what they cannot do, the executor cannot either.
        let probe = |exe: &str, args: &[&str]| {
            let l = Launcher { exe: exe.into(), args: args.iter().map(|s| s.to_string()).collect(), env: vec![] };
            let mut cmd = l.command();
            cmd.stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped());
            cmd.output().unwrap()
        };
        // A raw TCP connect: it reads no config, so only the network rule can stop it.
        let nc = probe("/usr/bin/nc", &["-z", "-w", "3", "1.1.1.1", "80"]);
        assert!(!nc.status.success(), "the child reached the network");
        let target = std::env::temp_dir().join(format!("composer-sandbox-write-{}", std::process::id()));
        let touch = probe("/usr/bin/touch", &[target.to_str().unwrap()]);
        assert!(!touch.status.success() && !target.exists());
        let env = probe("/usr/bin/env", &[]);
        assert_eq!(String::from_utf8_lossy(&env.stdout), "", "the child inherited environment variables");
        // The working directory stands for the data directory: not readable.
        assert_eq!(read_secret(|exe, args| probe(exe, args)), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_child_has_no_network_no_writes_and_no_environment() {
        let probe = |exe: &str, args: &[&str]| {
            let l = Launcher { exe: exe.into(), args: args.iter().map(|s| s.to_string()).collect(), env: vec![] };
            let mut cmd = l.command();
            cmd.stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped());
            cmd.output().unwrap()
        };
        assert!(std::path::Path::new("/usr/bin/bwrap").exists(), "tests expect bubblewrap on Linux");
        let curl =
            probe("/usr/bin/curl", &["-s", "-m", "5", "-o", "/dev/null", "-w", "%{http_code}", "https://example.com"]);
        assert_eq!(String::from_utf8_lossy(&curl.stdout), "000");
        // Only the executor itself is visible from the working tree, read-only: writing next to
        // it fails.
        let target = std::env::current_exe().unwrap().with_file_name("composer-sandbox-write-probe");
        let touch = probe("/usr/bin/touch", &[target.to_str().unwrap()]);
        assert!(!touch.status.success() && !target.exists(), "{}", String::from_utf8_lossy(&touch.stderr));
        // bubblewrap sets only PWD; nothing is inherited.
        let env = probe("/usr/bin/env", &[]);
        let vars: Vec<String> = String::from_utf8_lossy(&env.stdout).lines().map(str::to_string).collect();
        assert!(vars.iter().all(|v| v.starts_with("PWD=")), "the child inherited environment variables: {vars:?}");
        // The working directory stands for the data directory: not even there.
        assert_eq!(read_secret(|exe, args| probe(exe, args)), None);
    }

    /// Writes a file beside the server, as its data would be, and has `cat` in the sandbox
    /// read it: the contents if it could, None if it could not.
    fn read_secret(probe: impl Fn(&str, &[&str]) -> std::process::Output) -> Option<String> {
        let secret = std::env::current_dir().unwrap().join(format!("composer-secret-{}", std::process::id()));
        std::fs::write(&secret, "s3cret").unwrap();
        let out =
            probe(if cfg!(target_os = "macos") { "/bin/cat" } else { "/usr/bin/cat" }, &[secret.to_str().unwrap()]);
        std::fs::remove_file(&secret).unwrap();
        Some(String::from_utf8_lossy(&out.stdout).into_owned()).filter(|s| s.contains("s3cret"))
    }

    /// Not a test: the entry point of the child process when tests run the sandbox.
    #[test]
    fn child_entry() {
        if std::env::var_os("COMPOSER_SANDBOX_CHILD").is_some() {
            super::child_main();
            std::process::exit(0);
        }
    }
}
