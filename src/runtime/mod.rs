//! Executor: runs one block of model-written JavaScript once and returns result, error and logs.

use std::{
    cell::{Cell, RefCell},
    collections::{HashMap, VecDeque},
    rc::Rc,
    sync::{Arc, mpsc},
    time::{Duration, Instant},
};

use rquickjs::{
    Context, Ctx, Exception, Function, Object, Promise, Runtime, Value,
    prelude::{Opt, Rest},
};
use schemars::JsonSchema;
use serde::Serialize;

const MEMORY_LIMIT: usize = 64 * 1024 * 1024;
const STACK_LIMIT: usize = 1024 * 1024;
/// Time spent running JavaScript. Waiting on upstream calls and on the human does not count;
/// those waits have their own limits.
const WALL_TIME: Duration = Duration::from_secs(if cfg!(test) { 2 } else { 30 });
const MAX_CALLS: usize = 50;
/// Upstream calls one run keeps in flight; more wait their turn. `Promise.all` overlaps up to this many.
const MAX_PARALLEL: usize = 8;
const MAX_QUESTIONS: usize = 10;
const MAX_LOG_LINES: usize = 100;
const MAX_LOG_LINE: usize = 1000;

#[derive(Debug, Serialize, JsonSchema)]
pub struct RunResult {
    pub result: Option<serde_json::Value>,
    pub error: Option<String>,
    pub logs: Vec<String>,
    /// Upstream tools the snippet called, for the run log only.
    #[serde(skip)]
    #[schemars(skip)]
    pub calls: Vec<String>,
}

/// Host side of the sandbox: `call(namespace, tool, args)` runs on the host, behind the policy gate.
/// Calls of one run may overlap, each on its own thread.
pub type CallFn = dyn Fn(&str, &str, serde_json::Value) -> Result<serde_json::Value, String> + Send + Sync;

/// A question for the human: an elicitation form (flat object schema of primitives).
pub struct Question {
    pub message: String,
    pub schema: serde_json::Value,
}

/// The human's reply: action is accept, decline or cancel; `unavailable` when no host can ask.
#[derive(Debug, Clone)]
pub struct Answer {
    pub action: String,
    pub content: Option<serde_json::Value>,
}

impl Answer {
    pub fn unavailable() -> Self {
        Self { action: "unavailable".into(), content: None }
    }
}

/// Blocks until the human answers. Runs on the executor thread.
pub type AskFn = dyn Fn(Question) -> Answer + Send + Sync;

pub struct Bridge {
    /// namespace -> [(property name in JS, upstream tool name)]
    pub namespaces: Vec<(String, Vec<(String, String)>)>,
    pub call: Arc<CallFn>,
    pub ask: Option<Arc<AskFn>>,
    /// Saved scripts as (name, code), callable as `scripts.<name>(args)`.
    pub scripts: Vec<(String, String)>,
    /// JavaScript run after the namespaces exist (capability objects such as `mail`).
    pub prelude: String,
}

impl Bridge {
    #[cfg(test)]
    pub fn none() -> Self {
        Self {
            namespaces: vec![],
            call: Arc::new(|_, _, _| Err("no upstreams".into())),
            ask: None,
            scripts: vec![],
            prelude: String::new(),
        }
    }
}

/// Whether `code` parses as a function expression. Compiles only; nothing in it runs.
pub fn compiles(code: &str) -> Result<(), String> {
    let rt = Runtime::new().map_err(|e| e.to_string())?;
    let ctx = Context::full(&rt).map_err(|e| e.to_string())?;
    ctx.with(|ctx| {
        // Wrapped in a never-called function, so even a top-level expression is not evaluated.
        let probe = format!("(function () {{ return ({}\n); }})", code.trim().trim_end_matches(';'));
        ctx.eval::<Function, _>(probe).map(|_| ()).map_err(|e| describe(&ctx, e))
    })
}

// Runs inside the sandbox child (see `sandbox`), which the parent kills from outside if the
// cooperative interrupt below does not stop it.
pub fn run(code: &str, bridge: &Bridge) -> RunResult {
    let logs = Rc::new(RefCell::new(Vec::new()));
    let calls = Rc::new(RefCell::new(Vec::new()));
    let outcome = eval(code, bridge, logs.clone(), calls.clone());
    let (logs, calls) = (logs.take(), calls.take());
    match outcome {
        Ok(result) => RunResult { result: Some(result), error: None, logs, calls },
        Err(error) => RunResult { result: None, error: Some(error), logs, calls },
    }
}

fn eval(
    code: &str,
    bridge: &Bridge,
    logs: Rc<RefCell<Vec<String>>>,
    calls: Rc<RefCell<Vec<String>>>,
) -> Result<serde_json::Value, String> {
    let rt = Runtime::new().map_err(|e| e.to_string())?;
    rt.set_memory_limit(MEMORY_LIMIT);
    rt.set_max_stack_size(STACK_LIMIT);
    let deadline = Rc::new(Cell::new(Instant::now() + WALL_TIME));
    let watched = deadline.clone();
    rt.set_interrupt_handler(Some(Box::new(move || Instant::now() > watched.get())));
    let ctx = Context::full(&rt).map_err(|e| e.to_string())?;

    ctx.with(|ctx| {
        install_console(&ctx, logs).map_err(|e| e.to_string())?;
        let pump = install_host(&ctx, bridge, calls, deadline.clone()).map_err(|e| describe(&ctx, e))?;
        // The snippet is a function expression, e.g. `async () => { ... }`.
        let src = format!("Promise.resolve(({}\n)())", code.trim().trim_end_matches(';'));
        let settled = ctx.eval::<Promise, _>(src).and_then(|p| {
            loop {
                match p.finish::<Value>() {
                    // Waiting on upstream calls is off the JavaScript clock.
                    Err(rquickjs::Error::WouldBlock) => match off_the_clock(&deadline, || pump.settle_next(&ctx)) {
                        Ok(true) => continue,
                        Ok(false) => break Err(rquickjs::Error::WouldBlock),
                        Err(e) => break Err(e),
                    },
                    other => break other,
                }
            }
        });
        // Resolvers of calls still in flight would outlive the context.
        pump.clear();
        let value = settled.map_err(|e| describe(&ctx, e))?;
        let json = ctx
            .json_stringify(value)
            .map_err(|e| describe(&ctx, e))?
            .map(|s| s.to_string())
            .transpose()
            .map_err(|e| e.to_string())?;
        match json {
            Some(s) => serde_json::from_str(&s).map_err(|e| e.to_string()),
            None => Ok(serde_json::Value::Null), // undefined
        }
    })
}

type Settled = (u64, Result<serde_json::Value, String>);

/// Upstream calls of one run: each runs on its own thread, at most `MAX_PARALLEL` at once, and
/// settles its promise when the JavaScript side next waits.
struct Pump<'js> {
    call: Arc<CallFn>,
    state: RefCell<PumpState<'js>>,
    tx: mpsc::Sender<Settled>,
    rx: mpsc::Receiver<Settled>,
}

#[derive(Default)]
struct PumpState<'js> {
    next: u64,
    running: usize,
    queued: VecDeque<(u64, String, String, serde_json::Value)>,
    waiting: HashMap<u64, (Function<'js>, Function<'js>)>,
}

impl<'js> Pump<'js> {
    fn submit(&self, ns: String, tool: String, args: serde_json::Value, settle: (Function<'js>, Function<'js>)) {
        let mut s = self.state.borrow_mut();
        let id = s.next;
        s.next += 1;
        s.waiting.insert(id, settle);
        s.queued.push_back((id, ns, tool, args));
        drop(s);
        self.start();
    }

    fn start(&self) {
        let mut s = self.state.borrow_mut();
        while s.running < MAX_PARALLEL {
            let Some((id, ns, tool, args)) = s.queued.pop_front() else { break };
            s.running += 1;
            let (call, tx) = (self.call.clone(), self.tx.clone());
            std::thread::spawn(move || {
                let _ = tx.send((id, call(&ns, &tool, args)));
            });
        }
    }

    /// Blocks until a call returns and settles its promise; false when none is in flight.
    fn settle_next(&self, ctx: &Ctx<'js>) -> rquickjs::Result<bool> {
        if self.state.borrow().running == 0 {
            return Ok(false);
        }
        let Ok((id, out)) = self.rx.recv() else { return Ok(false) };
        let settle = {
            let mut s = self.state.borrow_mut();
            s.running -= 1;
            s.waiting.remove(&id)
        };
        self.start();
        if let Some((resolve, reject)) = settle {
            match out {
                Ok(v) => resolve.call::<_, ()>((ctx.json_parse(v.to_string())?,))?,
                Err(msg) => reject.call::<_, ()>((Exception::from_message(ctx.clone(), &msg)?,))?,
            }
        }
        Ok(true)
    }

    fn clear(&self) {
        let mut s = self.state.borrow_mut();
        s.waiting.clear();
        s.queued.clear();
    }
}

fn install_console<'js>(ctx: &Ctx<'js>, logs: Rc<RefCell<Vec<String>>>) -> rquickjs::Result<()> {
    let console = Object::new(ctx.clone())?;
    for name in ["log", "info", "warn", "error"] {
        let logs = logs.clone();
        let f = Function::new(ctx.clone(), move |ctx: Ctx<'js>, args: Rest<Value<'js>>| {
            let mut logs = logs.borrow_mut();
            if logs.len() >= MAX_LOG_LINES {
                return;
            }
            let line: Vec<String> = args.0.into_iter().map(|v| show(&ctx, v)).collect();
            logs.push(line.join(" ").chars().take(MAX_LOG_LINE).collect());
        })?;
        console.set(name, f)?;
    }
    ctx.globals().set("console", console)
}

/// Pushes the deadline back by however long `f` waited outside JavaScript.
fn off_the_clock<T>(deadline: &Cell<Instant>, f: impl FnOnce() -> T) -> T {
    let started = Instant::now();
    let out = f();
    deadline.set(deadline.get() + started.elapsed());
    out
}

fn to_json<'js>(ctx: &Ctx<'js>, v: Option<Value<'js>>) -> rquickjs::Result<serde_json::Value> {
    Ok(match v {
        Some(v) => match ctx.json_stringify(v)? {
            Some(s) => serde_json::from_str(&s.to_string()?).unwrap_or(serde_json::Value::Null),
            None => serde_json::Value::Null,
        },
        None => serde_json::Value::Null,
    })
}

/// Namespaces of async tool wrappers plus `ui`, over two host functions that are removed
/// from the global scope before the snippet runs.
fn install_host<'js>(
    ctx: &Ctx<'js>,
    bridge: &Bridge,
    calls: Rc<RefCell<Vec<String>>>,
    deadline: Rc<Cell<Instant>>,
) -> rquickjs::Result<Rc<Pump<'js>>> {
    let (tx, rx) = mpsc::channel();
    let pump = Rc::new(Pump { call: bridge.call.clone(), state: RefCell::default(), tx, rx });
    let submit = pump.clone();
    let host_call = Function::new(
        ctx.clone(),
        move |ctx: Ctx<'js>, ns: String, tool: String, args: Opt<Value<'js>>| -> rquickjs::Result<Promise<'js>> {
            // Waits (`sleep`, `setTimeout`) are not upstream calls: no budget, no run-log entry.
            if ns != HOST_NS {
                let mut made = calls.borrow_mut();
                if made.len() >= MAX_CALLS {
                    return Err(Exception::throw_message(
                        &ctx,
                        &format!("call budget of {MAX_CALLS} per run exhausted"),
                    ));
                }
                made.push(format!("{ns}.{tool}"));
            }
            let json = to_json(&ctx, args.0)?;
            let (promise, resolve, reject) = ctx.promise()?;
            submit.submit(ns, tool, json, (resolve, reject));
            Ok(promise)
        },
    )?;

    let ask = bridge.ask.clone();
    let asked = Rc::new(Cell::new(0usize));
    let host_ask = Function::new(
        ctx.clone(),
        move |ctx: Ctx<'js>, message: String, schema: Value<'js>| -> rquickjs::Result<Value<'js>> {
            if asked.get() >= MAX_QUESTIONS {
                return Err(Exception::throw_message(
                    &ctx,
                    &format!("question budget of {MAX_QUESTIONS} per run exhausted"),
                ));
            }
            asked.set(asked.get() + 1);
            let schema = to_json(&ctx, Some(schema))?;
            let answer = match &ask {
                // Agent-written text: labelled so the human can tell it from the Composer's own prompts.
                Some(ask) => {
                    off_the_clock(&deadline, || ask(Question { message: format!("The agent asks: {message}"), schema }))
                }
                None => Answer::unavailable(),
            };
            let reply = serde_json::json!({"action": answer.action, "content": answer.content});
            ctx.json_parse(reply.to_string())
        },
    )?;

    let q = |s: &str| serde_json::Value::String(s.to_string()).to_string();
    let mut prelude = String::from("((call, ask) => {\n");
    for (ns, tools) in &bridge.namespaces {
        let props: Vec<String> = tools
            .iter()
            .map(|(js, tool)| format!("  {}: async args => call({}, {}, args)", q(js), q(ns), q(tool)))
            .collect();
        prelude.push_str(&format!("globalThis[{}] = Object.freeze({{\n{}\n}});\n", q(ns), props.join(",\n")));
    }
    prelude.push_str(UI_PRELUDE);
    // Each script compiles on its own, so one broken file cannot break every run.
    let scripts: Vec<String> = bridge
        .scripts
        .iter()
        .map(|(name, code)| format!("[{}, {}]", q(name), q(code.trim().trim_end_matches(';'))))
        .collect();
    prelude.push_str(&format!(
        "globalThis.scripts = Object.freeze(Object.fromEntries([{}].map(([name, code]) => {{\n\
           try {{ const fn = (0, eval)(\"(\" + code + \"\\n)\"); return [name, async (args) => fn(args || {{}})]; }}\n\
           catch (e) {{ return [name, async () => {{ throw new Error(\"script \" + name + \" does not compile: \" + e.message); }}]; }}\n\
         }})));\n",
        scripts.join(", ")
    ));
    prelude.push_str("})");
    ctx.eval::<Function, _>(prelude)?.call::<_, ()>((host_call, host_ask))?;
    if !bridge.prelude.is_empty() {
        ctx.eval::<(), _>(bridge.prelude.clone())?;
    }
    Ok(pump)
}

/// `ui.*` builds elicitation forms; each resolves to null when the human declines, cancels or cannot be asked.
/// Namespace of the Composer's own host functions (`sleep`), served by the bridge.
pub const HOST_NS: &str = "__composer";

const UI_PRELUDE: &str = r#"
// Waiting happens on the host, off the JavaScript clock (see the bridge's `sleep`).
const pause = (ms) => call("__composer", "sleep", { ms: Math.max(0, Number(ms) || 0) });
globalThis.sleep = async (ms) => { await pause(ms); };
let timers = 0;
const cancelled = new Set();
globalThis.setTimeout = (fn, ms, ...args) => {
  const id = ++timers;
  pause(ms).then(() => { if (!cancelled.delete(id)) fn(...args); });
  return id;
};
globalThis.clearTimeout = (id) => { cancelled.add(id); };
const answer = (message, properties, required) => {
  const r = ask(String(message), { type: "object", properties, required });
  return r.action === "accept" ? (r.content || {}) : null;
};
globalThis.ui = Object.freeze({
  ask: async (message) => {
    const r = answer(message, { answer: { type: "string", title: "Answer" } }, ["answer"]);
    return r && r.answer !== undefined ? r.answer : null;
  },
  confirm: async (message) => {
    const r = answer(message, { confirm: { type: "boolean", title: "Confirm", default: false } }, ["confirm"]);
    return !!(r && r.confirm === true);
  },
  choose: async (message, options, opts = {}) => {
    const values = options.map(String);
    const choice = opts.multiple
      ? { type: "array", title: "Choose", minItems: 1, items: { type: "string", enum: values } }
      : { type: "string", title: "Choose", enum: values };
    const r = answer(message, { choice }, ["choice"]);
    return r && r.choice !== undefined ? r.choice : null;
  },
  form: async (message, fields) => {
    const properties = {}, required = [];
    for (const [name, f] of Object.entries(fields)) {
      const { optional, ...schema } = typeof f === "string" ? { type: f } : f;
      properties[name] = { title: name, ...schema };
      if (!optional) required.push(name);
    }
    return answer(message, properties, required);
  },
  // Views: return one of these from the snippet and the chat client renders it.
  table: (rows, opts = {}) => ({ $view: { type: "table", title: opts.title, rows,
    columns: opts.columns || [...new Set(rows.flatMap((r) => Object.keys(r || {})))] } }),
  list: (items, opts = {}) => ({ $view: { type: "list", title: opts.title, items } }),
  choices: (question, options) => ({ $view: { type: "choices", question: String(question), options: options.map(String) } }),
  approvals: (opts = {}) => ({ $view: { type: "approvals", title: opts.title } }),
});
"#;

fn show<'js>(ctx: &Ctx<'js>, v: Value<'js>) -> String {
    if let Some(s) = v.as_string() {
        return s.to_string().unwrap_or_default();
    }
    match ctx.json_stringify(v) {
        Ok(Some(s)) => s.to_string().unwrap_or_default(),
        _ => "undefined".into(),
    }
}

/// One-line error: the thrown message, never a stack trace.
fn describe(ctx: &Ctx<'_>, err: rquickjs::Error) -> String {
    let msg = match err {
        rquickjs::Error::Exception => {
            let thrown = ctx.catch();
            thrown.as_object().and_then(|o| o.get::<_, String>("message").ok()).unwrap_or_else(|| show(ctx, thrown))
        }
        rquickjs::Error::WouldBlock => "snippet awaited a promise that never settles".into(),
        other => other.to_string(),
    };
    msg.lines().next().unwrap_or("error").to_string()
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::json;

    use super::{Answer, Bridge, Question, run};

    fn fake() -> Bridge {
        Bridge {
            namespaces: vec![(
                "todoist".into(),
                vec![("findTasks".into(), "find-tasks".into()), ("addTasks".into(), "add-tasks".into())],
            )],
            call: Arc::new(|ns, tool, args| match tool {
                "find-tasks" => Ok(json!({"ns": ns, "tool": tool, "got": args})),
                _ => Err(format!("denied: {tool} is write-soft; writes need approval")),
            }),
            ask: None,
            scripts: vec![
                ("twice".into(), "async ({ n }) => (await todoist.findTasks({ n })).got.n * 2".into()),
                ("broken".into(), "async () => {".into()),
            ],
            prelude: String::new(),
        }
    }

    #[test]
    fn compile_check_runs_nothing() {
        assert!(super::compiles("async ({ n }) => n * 2").is_ok());
        assert!(super::compiles("async () => {").is_err());
        // A side effect in the expression would loop forever if it ran.
        assert!(super::compiles("(() => { for (;;) {} })()").is_ok());
    }

    #[test]
    fn scripts_are_callable_and_a_broken_one_stays_contained() {
        let r = run(
            r#"async () => [await scripts.twice({ n: 21 }), await scripts.broken().catch(e => e.message)]"#,
            &fake(),
        );
        let out = r.result.unwrap();
        assert_eq!(out[0], json!(42));
        assert!(out[1].as_str().unwrap().starts_with("script broken does not compile"), "{out}");
    }

    #[test]
    fn namespaces_call_the_host_with_json_args() {
        let r = run(r#"async () => await todoist.findTasks({ q: "grades" })"#, &fake());
        assert_eq!(r.result, Some(json!({"ns": "todoist", "tool": "find-tasks", "got": {"q": "grades"}})));
        assert_eq!(r.calls, vec!["todoist.find-tasks"]);
    }

    #[test]
    fn denials_reject_and_can_be_caught() {
        let r = run(r#"async () => { try { await todoist.addTasks({}); } catch (e) { return e.message; } }"#, &fake());
        assert_eq!(r.result, Some(json!("denied: add-tasks is write-soft; writes need approval")));
    }

    #[test]
    fn raw_host_function_is_unreachable_and_namespaces_are_frozen() {
        let r = run(
            r#"() => { let blocked; try { todoist.findTasks = 1; } catch (e) { blocked = e.message; } return [typeof call, typeof ask, typeof todoist.findTasks, blocked]; }"#,
            &fake(),
        );
        assert_eq!(
            r.result,
            Some(json!(["undefined", "undefined", "function", "'findTasks' is read-only"])),
            "{:?}",
            r.error
        );
    }

    fn asking(reply: fn(&str) -> Answer) -> Bridge {
        let seen = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let mut b = Bridge::none();
        b.ask = Some(Arc::new(move |q: Question| {
            seen.lock().unwrap().push(q.message.clone());
            assert_eq!(q.schema["type"], "object");
            reply(&q.message)
        }));
        b
    }

    #[test]
    fn ui_helpers_return_the_humans_answer() {
        let b = asking(|m| match m {
            m if m.ends_with("Archive 12?") => {
                Answer { action: "accept".into(), content: Some(json!({"confirm": true})) }
            }
            m if m.ends_with("Which?") => {
                Answer { action: "accept".into(), content: Some(json!({"choice": ["a", "c"]})) }
            }
            m if m.ends_with("Due?") => {
                Answer { action: "accept".into(), content: Some(json!({"date": "2026-12-20", "hours": 2})) }
            }
            _ => Answer { action: "decline".into(), content: None },
        });
        let r = run(
            r#"async () => [
                await ui.confirm("Archive 12?"),
                await ui.choose("Which?", ["a", "b", "c"], { multiple: true }),
                await ui.form("Due?", { date: { type: "string", format: "date" }, hours: "integer", note: { type: "string", optional: true } }),
                await ui.ask("Anything else?"),
                await ui.confirm("Declined?"),
            ]"#,
            &b,
        );
        assert_eq!(
            r.result,
            Some(json!([true, ["a", "c"], {"date": "2026-12-20", "hours": 2}, null, false])),
            "{:?}",
            r.error
        );
    }

    #[test]
    fn questions_are_labelled_budgeted_and_off_the_clock() {
        let b = asking(|m| {
            assert!(m.starts_with("The agent asks: "));
            std::thread::sleep(std::time::Duration::from_millis(300));
            Answer { action: "cancel".into(), content: None }
        });
        // 11 questions x 300 ms waiting exceeds the 2 s test clock; only JS time counts.
        let r = run(
            r#"async () => { let n = 0; try { for (;;) { await ui.ask("q"); n++; } } catch (e) { return [n, e.message]; } }"#,
            &b,
        );
        assert_eq!(r.result, Some(json!([10, "question budget of 10 per run exhausted"])), "{:?}", r.error);
    }

    #[test]
    fn without_a_host_questions_resolve_to_null() {
        let r = run(r#"async () => [await ui.choose("x", ["a"]), await ui.confirm("y")]"#, &Bridge::none());
        assert_eq!(r.result, Some(json!([null, false])));
    }

    #[test]
    fn independent_calls_overlap_and_settle_in_order() {
        let mut b = Bridge::none();
        b.namespaces = vec![("slow".into(), vec![("echo".into(), "echo".into())])];
        b.call = Arc::new(|_, _, args| {
            std::thread::sleep(std::time::Duration::from_millis(300));
            if args["n"] == 3 { Err("three failed".into()) } else { Ok(args["n"].clone()) }
        });
        let started = std::time::Instant::now();
        // Ten calls, eight at a time: two waves of 300 ms, not ten.
        let r = run(
            r#"async () => Promise.all([...Array(10).keys()].map(n => slow.echo({ n }).catch(e => e.message)))"#,
            &b,
        );
        let took = started.elapsed();
        assert_eq!(r.result, Some(json!([0, 1, 2, "three failed", 4, 5, 6, 7, 8, 9])), "{:?}", r.error);
        assert!(took.as_millis() >= 600 && took.as_millis() < 1500, "took {took:?}");
        assert_eq!(r.calls.len(), 10);
    }

    #[test]
    fn call_budget_is_enforced() {
        let r = run(r#"async () => { for (let i = 0; i < 60; i++) await todoist.findTasks({}); }"#, &fake());
        assert_eq!(r.error.as_deref(), Some("call budget of 50 per run exhausted"));
        assert_eq!(r.calls.len(), 50);
    }

    #[test]
    fn hello_world() {
        let r = run(r#"async () => { console.log("hi", {a: 1}); return { hello: "world" }; };"#, &Bridge::none());
        assert_eq!(r.result, Some(serde_json::json!({ "hello": "world" })));
        assert_eq!(r.logs, vec![r#"hi {"a":1}"#]);
        assert!(r.error.is_none());
    }

    #[test]
    fn thrown_error_is_one_line() {
        let r = run(r#"async () => { throw new Error("boom\nsecond line"); }"#, &Bridge::none());
        assert_eq!(r.error.as_deref(), Some("boom"));
        assert!(r.result.is_none());
    }

    #[test]
    fn infinite_loop_is_interrupted() {
        let r = run("() => { while (true) {} }", &Bridge::none());
        assert!(r.error.is_some());
    }

    #[test]
    fn no_network_or_host_globals() {
        let r = run("() => [typeof fetch, typeof process, typeof require]", &Bridge::none());
        assert_eq!(r.result, Some(serde_json::json!(["undefined", "undefined", "undefined"])));
    }
}
