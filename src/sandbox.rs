//! Process isolation for the executor. Each snippet runs in a child process (`composer
//! sandbox`) with an empty environment, under the OS sandbox (macOS `sandbox-exec`, Linux
//! `unshare`): no network, no file writes, no secrets. The child talks JSON lines over
//! stdin/stdout; every upstream call and every question comes back to the parent, so the
//! policy gate, approvals and telemetry stay in the parent. The parent kills a child that
//! computes too long without talking.

use std::{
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
/// Longest line the parent reads from a child; a bigger result is refused, not buffered.
const MAX_LINE: usize = 4 * 1024 * 1024;
/// How long a child may compute without a message before it is killed. JavaScript time is
/// capped at 30 s inside the child; this is the outside backstop.
const SILENCE: Duration = Duration::from_secs(if cfg!(test) { 6 } else { 35 });

/// macOS Seatbelt profile: everything a process needs to start, minus network and writes.
const MACOS_PROFILE: &str = "(version 1)(allow default)(deny network*)(deny file-write*)";

#[derive(Serialize, Deserialize)]
struct Job {
    code: String,
    namespaces: Vec<(String, Vec<(String, String)>)>,
    scripts: Vec<(String, String)>,
    prelude: String,
    can_ask: bool,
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

/// How to start the child. Production runs this binary as `composer sandbox`.
pub struct Launcher {
    pub exe: std::path::PathBuf,
    pub args: Vec<String>,
    /// Variables set after the environment is cleared (tests only).
    pub env: Vec<(String, String)>,
}

impl Launcher {
    pub fn current() -> std::io::Result<Self> {
        Ok(Self { exe: std::env::current_exe()?, args: vec!["sandbox".into()], env: vec![] })
    }

    fn command(&self) -> Command {
        let mut cmd = if cfg!(target_os = "macos") && Path::new("/usr/bin/sandbox-exec").exists() {
            let mut c = Command::new("/usr/bin/sandbox-exec");
            c.arg("-p").arg(MACOS_PROFILE).arg(&self.exe);
            c
        } else if cfg!(target_os = "linux") && Path::new("/usr/bin/bwrap").exists() {
            // bubblewrap: read-only view of the system, every namespace new (no network), a
            // fresh /tmp, and the child dies with the server. No private /dev or /proc mounts:
            // rootless containers refuse them, and the executor needs neither.
            let mut c = Command::new("/usr/bin/bwrap");
            c.args(["--ro-bind", "/", "/", "--ro-bind", "/dev", "/dev", "--tmpfs", "/tmp"]).args([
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
        } else if cfg!(target_os = "linux") && Path::new("/usr/bin/unshare").exists() {
            // Fallback without bubblewrap: new user and network namespaces, so no network.
            let mut c = Command::new("/usr/bin/unshare");
            c.args(["--user", "--map-root-user", "--net", "--"]).arg(&self.exe);
            c
        } else {
            tracing::warn!("no OS sandbox available; the executor runs as a plain child process");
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

fn run_inner(launcher: &Launcher, code: &str, bridge: &Bridge) -> Result<RunResult, String> {
    let mut child = launcher.command().spawn().map_err(|e| format!("cannot start the sandbox: {e}"))?;
    let mut stdin = child.stdin.take().expect("piped");
    let stdout = child.stdout.take().expect("piped");
    let job = Job {
        code: code.into(),
        namespaces: bridge.namespaces.clone(),
        scripts: bridge.scripts.clone(),
        prelude: bridge.prelude.clone(),
        can_ask: bridge.ask.is_some(),
    };
    let send = |w: &mut std::process::ChildStdin, v: &dyn erased::Line| {
        w.write_all(v.line().as_bytes()).and_then(|_| w.flush())
    };
    if send(&mut stdin, &job).is_err() {
        return Err(kill(child, "the sandbox exited before it started"));
    }

    let (tx, rx) = mpsc::channel::<Result<String, String>>();
    std::thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        loop {
            let mut buf = Vec::new();
            // Read at most MAX_LINE + 1 bytes so a flood cannot exhaust the parent.
            match (&mut reader).take(MAX_LINE as u64 + 1).read_until(b'\n', &mut buf) {
                Ok(0) => break,
                Ok(n) if n > MAX_LINE => {
                    let _ = tx.send(Err(format!("result larger than {} MB", MAX_LINE / 1024 / 1024)));
                    break;
                }
                Ok(_) => {
                    let line = String::from_utf8_lossy(&buf).into_owned();
                    if let Some(msg) = line.trim_end().strip_prefix(TAG)
                        && tx.send(Ok(msg.to_string())).is_err()
                    {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });

    loop {
        let msg = match rx.recv_timeout(SILENCE) {
            Ok(Ok(m)) => m,
            Ok(Err(e)) => return Err(kill(child, &format!("killed: {e}"))),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                return Err(kill(child, &format!("killed: no progress for {}s", SILENCE.as_secs())));
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Err(kill(child, "the sandbox exited without a result"));
            }
        };
        let reply = match serde_json::from_str::<ToParent>(&msg) {
            Ok(ToParent::Done { result, error, logs, calls }) => {
                let _ = child.wait();
                return Ok(RunResult { result, error, logs, calls });
            }
            Ok(ToParent::Call { id, ns, tool, args }) => match (bridge.call)(&ns, &tool, args) {
                Ok(v) => Reply { id, ok: Some(v), err: None, answer: None },
                Err(e) => Reply { id, ok: None, err: Some(e), answer: None },
            },
            Ok(ToParent::Ask { id, message, schema }) => {
                let a = match &bridge.ask {
                    Some(ask) => ask(Question { message, schema }),
                    None => Answer::unavailable(),
                };
                Reply { id, ok: None, err: None, answer: Some((a.action, a.content)) }
            }
            Err(e) => return Err(kill(child, &format!("sandbox protocol error: {e}"))),
        };
        if send(&mut stdin, &reply).is_err() {
            return Err(kill(child, "the sandbox exited mid-run"));
        }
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
    // One request in flight at a time: the executor thread blocks until the parent replies.
    let io = Arc::new(Mutex::new(()));
    let request = {
        let (next_id, io) = (next_id.clone(), io.clone());
        move |make: &dyn Fn(u64) -> ToParent| -> Option<Reply> {
            let _guard = io.lock().ok()?;
            let id = next_id.fetch_add(1, Ordering::Relaxed);
            emit(&make(id));
            let mut line = String::new();
            std::io::stdin().lock().read_line(&mut line).ok()?;
            serde_json::from_str::<Reply>(&line).ok().filter(|r| r.id == id)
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
    let bridge = Bridge { namespaces: job.namespaces, call, ask, scripts: job.scripts, prelude: job.prelude };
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

/// One JSON line per message, for both directions.
mod erased {
    pub trait Line {
        fn line(&self) -> String;
    }
    impl<T: serde::Serialize> Line for T {
        fn line(&self) -> String {
            serde_json::to_string(self).unwrap_or_default() + "\n"
        }
    }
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
        assert!(r.error.as_deref().unwrap_or("").contains("larger than 4 MB"), "{:?}", r.error);
    }

    #[test]
    fn call_floods_stop_at_the_budget() {
        let calls = Arc::new(AtomicUsize::new(0));
        let b = with_stub(calls.clone());
        // 10,000 calls, or 50 sends split across recipients: the budget ends both at 50.
        let r = run(
            &Launcher::for_tests(),
            r#"async () => { for (let i = 0; i < 10000; i++) await gmail.send({ to: "a" + (i % 7) + "@x.com" }); }"#,
            &b,
        );
        assert_eq!(r.error.as_deref(), Some("call budget of 50 per run exhausted"));
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 50);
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
        let curl =
            probe("/usr/bin/curl", &["-s", "-m", "5", "-o", "/dev/null", "-w", "%{http_code}", "https://example.com"]);
        assert_eq!(String::from_utf8_lossy(&curl.stdout), "000");
        let target = std::env::temp_dir().join(format!("composer-sandbox-write-{}", std::process::id()));
        let touch = probe("/usr/bin/touch", &[target.to_str().unwrap()]);
        assert!(!touch.status.success() && !target.exists());
        let env = probe("/usr/bin/env", &[]);
        assert_eq!(String::from_utf8_lossy(&env.stdout), "", "the child inherited environment variables");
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
        // The working tree is visible read-only: writing next to the binary fails.
        let target = std::env::current_exe().unwrap().with_file_name("composer-sandbox-write-probe");
        let touch = probe("/usr/bin/touch", &[target.to_str().unwrap()]);
        assert!(!touch.status.success() && !target.exists(), "{}", String::from_utf8_lossy(&touch.stderr));
        // bubblewrap sets only PWD; nothing is inherited.
        let env = probe("/usr/bin/env", &[]);
        let vars: Vec<String> = String::from_utf8_lossy(&env.stdout).lines().map(str::to_string).collect();
        assert!(vars.iter().all(|v| v.starts_with("PWD=")), "the child inherited environment variables: {vars:?}");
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
