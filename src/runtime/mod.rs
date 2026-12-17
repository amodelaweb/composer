//! Executor: runs one block of model-written JavaScript once and returns result, error and logs.

mod time;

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
use serde::{Deserialize, Serialize};

/// What one run may use. Every value is set at deploy time (`COMPOSER_RUN_*`, see
/// [`Limits::from_env`]); a run may ask for its own timeout up to `max_timeout`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Limits {
    pub memory_mb: usize,
    pub stack_kb: usize,
    /// Seconds of JavaScript a run gets when it names no timeout. Waiting on upstream calls,
    /// on `sleep` and on the human does not count.
    pub timeout: u64,
    /// Longest timeout a run may ask for.
    pub max_timeout: u64,
    /// Upstream calls one run keeps in flight; more wait their turn.
    pub parallel: usize,
    pub questions: usize,
    pub log_lines: usize,
    pub log_line_chars: usize,
    /// Largest result a run may hand back.
    pub result_mb: usize,
    /// Longest single `sleep` or `setTimeout`, and all of a run's waits together.
    pub sleep: u64,
    pub sleep_total: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            memory_mb: 256,
            stack_kb: 4096,
            timeout: if cfg!(test) { 2 } else { 60 },
            max_timeout: 1800,
            parallel: 16,
            questions: 20,
            log_lines: 500,
            log_line_chars: 4000,
            result_mb: 16,
            sleep: 300,
            sleep_total: 3600,
        }
    }
}

impl Limits {
    /// The deployment's limits: each `COMPOSER_RUN_*` variable set replaces its default.
    pub fn from_env() -> Result<Self, String> {
        Self::from_vars(|k| std::env::var(k).ok())
    }

    fn from_vars(var: impl Fn(&str) -> Option<String>) -> Result<Self, String> {
        let mut l = Self::default();
        let read = |name: &str, into: &mut u64| -> Result<(), String> {
            if let Some(v) = var(name) {
                *into = v
                    .trim()
                    .parse()
                    .ok()
                    .filter(|n| *n > 0)
                    .ok_or(format!("{name} must be a positive integer, not {v:?}"))?;
            }
            Ok(())
        };
        let size = |name: &str, into: &mut usize| -> Result<(), String> {
            let mut n = *into as u64;
            read(name, &mut n)?;
            *into = usize::try_from(n).map_err(|_| format!("{name} is too large"))?;
            Ok(())
        };
        size("COMPOSER_RUN_MEMORY_MB", &mut l.memory_mb)?;
        size("COMPOSER_RUN_STACK_KB", &mut l.stack_kb)?;
        read("COMPOSER_RUN_TIMEOUT", &mut l.timeout)?;
        read("COMPOSER_RUN_MAX_TIMEOUT", &mut l.max_timeout)?;
        size("COMPOSER_RUN_PARALLEL", &mut l.parallel)?;
        size("COMPOSER_RUN_QUESTIONS", &mut l.questions)?;
        size("COMPOSER_RUN_LOG_LINES", &mut l.log_lines)?;
        size("COMPOSER_RUN_LOG_LINE_CHARS", &mut l.log_line_chars)?;
        size("COMPOSER_RUN_RESULT_MB", &mut l.result_mb)?;
        read("COMPOSER_RUN_SLEEP", &mut l.sleep)?;
        read("COMPOSER_RUN_SLEEP_TOTAL", &mut l.sleep_total)?;
        if l.timeout > l.max_timeout {
            return Err(format!(
                "COMPOSER_RUN_TIMEOUT ({}) is above COMPOSER_RUN_MAX_TIMEOUT ({})",
                l.timeout, l.max_timeout
            ));
        }
        if l.sleep > l.sleep_total {
            return Err(format!(
                "COMPOSER_RUN_SLEEP ({}) is above COMPOSER_RUN_SLEEP_TOTAL ({})",
                l.sleep, l.sleep_total
            ));
        }
        Ok(l)
    }

    /// These limits with the timeout a run asked for, if any.
    pub fn with_timeout(self, timeout: Option<u64>) -> Result<Self, String> {
        match timeout {
            None => Ok(self),
            Some(t) if (1..=self.max_timeout).contains(&t) => Ok(Self { timeout: t, ..self }),
            Some(t) => Err(format!("timeout must be 1 to {} seconds, not {t}", self.max_timeout)),
        }
    }

    /// One line for tool descriptions, so agents know what they may ask for.
    pub fn describe(&self) -> String {
        format!(
            "Limits here: {} s of JavaScript per run unless it passes `timeout` (at most {} s); waits on upstream calls, sleep and the human do not count; sleep {} s at a time, {} s per run; {} MB of memory; {} calls at once.",
            self.timeout, self.max_timeout, self.sleep, self.sleep_total, self.memory_mb, self.parallel
        )
    }
}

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

/// Questions for the human, shared with extensions.
pub use composer_sdk::{Answer, AskFn, Question};

/// A saved script as the sandbox runs it. Its argument and its result are checked against
/// `input` and `output` on every call, also when another script calls it.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScriptCode {
    pub name: String,
    pub code: String,
    pub input: Option<serde_json::Value>,
    pub output: Option<serde_json::Value>,
}

pub struct Bridge {
    /// namespace -> [(property name in JS, upstream tool name)]
    pub namespaces: Vec<(String, Vec<(String, String)>)>,
    pub call: Arc<CallFn>,
    pub ask: Option<Arc<AskFn>>,
    /// Saved scripts, callable as `scripts.<name>(args)`.
    pub scripts: Vec<ScriptCode>,
    /// JavaScript run after the namespaces exist (capability objects such as `mail`).
    pub prelude: String,
    pub limits: Limits,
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
            limits: Limits::default(),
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
    // QuickJS checks its stack limit against the native stack, so the thread gets that much
    // and room to spare: a deep recursion then throws instead of crashing the process.
    let stack = bridge.limits.stack_kb * 1024 * 2 + 8 * 1024 * 1024;
    std::thread::scope(|scope| {
        let worker = std::thread::Builder::new().stack_size(stack).spawn_scoped(scope, || {
            let logs = Rc::new(RefCell::new(Vec::new()));
            let calls = Rc::new(RefCell::new(Vec::new()));
            let outcome = eval(code, bridge, logs.clone(), calls.clone());
            let (logs, calls) = (logs.take(), calls.take());
            match outcome {
                Ok(result) => RunResult { result: Some(result), error: None, logs, calls },
                Err(error) => RunResult { result: None, error: Some(error), logs, calls },
            }
        });
        match worker.map(|w| w.join()) {
            Ok(Ok(out)) => out,
            Ok(Err(_)) => {
                RunResult { result: None, error: Some("the executor crashed".into()), logs: vec![], calls: vec![] }
            }
            Err(e) => RunResult {
                result: None,
                error: Some(format!("cannot start the executor: {e}")),
                logs: vec![],
                calls: vec![],
            },
        }
    })
}

fn eval(
    code: &str,
    bridge: &Bridge,
    logs: Rc<RefCell<Vec<String>>>,
    calls: Rc<RefCell<Vec<String>>>,
) -> Result<serde_json::Value, String> {
    let rt = Runtime::new().map_err(|e| e.to_string())?;
    let limits = bridge.limits;
    rt.set_memory_limit(limits.memory_mb * 1024 * 1024);
    rt.set_max_stack_size(limits.stack_kb * 1024);
    let deadline = Rc::new(Cell::new(Instant::now() + Duration::from_secs(limits.timeout)));
    let watched = deadline.clone();
    rt.set_interrupt_handler(Some(Box::new(move || Instant::now() > watched.get())));
    let ctx = Context::full(&rt).map_err(|e| e.to_string())?;

    ctx.with(|ctx| {
        install_console(&ctx, logs, limits).map_err(|e| e.to_string())?;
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

/// Upstream calls of one run: each runs on its own thread, at most `Limits::parallel` at once, and
/// settles its promise when the JavaScript side next waits.
struct Pump<'js> {
    call: Arc<CallFn>,
    parallel: usize,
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
        while s.running < self.parallel {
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

fn install_console<'js>(ctx: &Ctx<'js>, logs: Rc<RefCell<Vec<String>>>, limits: Limits) -> rquickjs::Result<()> {
    let console = Object::new(ctx.clone())?;
    for name in ["log", "info", "warn", "error"] {
        let logs = logs.clone();
        let f = Function::new(ctx.clone(), move |ctx: Ctx<'js>, args: Rest<Value<'js>>| {
            let mut logs = logs.borrow_mut();
            if logs.len() >= limits.log_lines {
                return;
            }
            let line: Vec<String> = args.0.into_iter().map(|v| show(&ctx, v)).collect();
            logs.push(line.join(" ").chars().take(limits.log_line_chars).collect());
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
    let pump = Rc::new(Pump {
        call: bridge.call.clone(),
        parallel: bridge.limits.parallel,
        state: RefCell::default(),
        tx,
        rx,
    });
    let submit = pump.clone();
    let host_call = Function::new(
        ctx.clone(),
        move |ctx: Ctx<'js>, ns: String, tool: String, args: Opt<Value<'js>>| -> rquickjs::Result<Promise<'js>> {
            // No count per run: writes stay under each tool's hourly cap at the gate, and JavaScript
            // time is limited. Waits (`sleep`, `setTimeout`) are not upstream calls: no run-log entry.
            if ns != HOST_NS {
                calls.borrow_mut().push(format!("{ns}.{tool}"));
            }
            let json = to_json(&ctx, args.0)?;
            let (promise, resolve, reject) = ctx.promise()?;
            submit.submit(ns, tool, json, (resolve, reject));
            Ok(promise)
        },
    )?;

    let ask = bridge.ask.clone();
    let asked = Rc::new(Cell::new(0usize));
    let max_questions = bridge.limits.questions;
    let host_ask = Function::new(
        ctx.clone(),
        move |ctx: Ctx<'js>, message: String, schema: Value<'js>| -> rquickjs::Result<Value<'js>> {
            if asked.get() >= max_questions {
                return Err(Exception::throw_message(
                    &ctx,
                    &format!("question budget of {max_questions} per run exhausted"),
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

    // Checks a value against a JSON Schema: null when it fits, else where it does not.
    let host_conforms = Function::new(
        ctx.clone(),
        move |ctx: Ctx<'js>, schema: Value<'js>, value: Opt<Value<'js>>| -> rquickjs::Result<Option<String>> {
            let (schema, value) = (to_json(&ctx, Some(schema))?, to_json(&ctx, value.0)?);
            Ok(crate::registry::args::conforms(&schema, &value).err())
        },
    )?;

    // `time.*`: time zones, which QuickJS (no Intl) cannot do.
    let host_time = Function::new(
        ctx.clone(),
        move |ctx: Ctx<'js>, op: String, args: Opt<Value<'js>>| -> rquickjs::Result<Value<'js>> {
            match time::op(&op, &to_json(&ctx, args.0)?) {
                Ok(v) => ctx.json_parse(v.to_string()),
                Err(msg) => Err(Exception::throw_message(&ctx, &msg)),
            }
        },
    )?;

    let q = |s: &str| serde_json::Value::String(s.to_string()).to_string();
    let mut prelude = String::from("((call, ask, conforms, clock) => {\n");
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
        .map(|s| {
            let schema = |v: &Option<serde_json::Value>| v.as_ref().map_or("null".into(), serde_json::Value::to_string);
            format!(
                "[{}, {}, {}, {}]",
                q(&s.name),
                q(s.code.trim().trim_end_matches(';')),
                schema(&s.input),
                schema(&s.output)
            )
        })
        .collect();
    prelude.push_str(&format!(
        "globalThis.scripts = Object.freeze(Object.fromEntries([{}].map(([name, code, input, output]) => {{\n\
           let fn;\n\
           try {{ fn = (0, eval)(\"(\" + code + \"\\n)\"); }}\n\
           catch (e) {{ return [name, async () => {{ throw new Error(\"script \" + name + \" does not compile: \" + e.message); }}]; }}\n\
           return [name, async (args) => {{\n\
             args = args || {{}};\n\
             const bad = input && conforms(input, args);\n\
             if (bad) throw new Error(name + \": \" + bad);\n\
             const out = await fn(args);\n\
             const wrong = output && conforms(output, out);\n\
             if (wrong) throw new Error(\"script \" + name + \" returned what its output type does not allow: \" + wrong);\n\
             return out;\n\
           }}];\n\
         }})));\n",
        scripts.join(", ")
    ));
    prelude.push_str("})");
    ctx.eval::<Function, _>(prelude)?.call::<_, ()>((host_call, host_ask, host_conforms, host_time))?;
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
globalThis.autonomy = Object.freeze({ request: (o) => call("__composer", "lease", o || {}) });
globalThis.schedule = Object.freeze({
  at: (o) => call("__composer", "schedule", { ...o, op: "at" }),
  cron: (o) => call("__composer", "schedule", { ...o, op: "cron" }),
  cancel: (name) => call("__composer", "schedule", { op: "cancel", name }),
  list: () => call("__composer", "schedule", { op: "list" }),
});
let timers = 0;
const cancelled = new Set();
globalThis.setTimeout = (fn, ms, ...args) => {
  const id = ++timers;
  pause(ms).then(() => { if (!cancelled.delete(id)) fn(...args); });
  return id;
};
globalThis.clearTimeout = (id) => { cancelled.add(id); };
// A small standard library: time zones, trimming results, retries and paging.
const at = (v) => (v instanceof Date ? v.getTime() : v);
globalThis.time = Object.freeze({
  zoned: (when, tz) => clock("zoned", { at: at(when), tz }),
  at: (local, tz) => clock("at", { local, tz }),
  add: (when, span, tz) => clock("add", { at: at(when), span, tz }),
  startOf: (when, unit, tz) => clock("startOf", { at: at(when), unit, tz }),
  format: (when, tz, format) => clock("format", { at: at(when), tz, format }),
});
const path = (v, p) => p.split(".").reduce((o, k) => (o == null ? undefined : o[k]), v);
globalThis.pick = (v, fields) => {
  if (Array.isArray(v)) return v.map((x) => pick(x, fields));
  if (v === null || typeof v !== "object") return v;
  const out = {};
  for (const f of fields) {
    const x = path(v, f);
    if (x === undefined) continue;
    const keys = f.split(".");
    let into = out;
    for (const k of keys.slice(0, -1)) into = into[k] = into[k] && typeof into[k] === "object" ? into[k] : {};
    into[keys[keys.length - 1]] = x;
  }
  return out;
};
globalThis.retry = async (fn, opts = {}) => {
  const { tries = 3, delayMs = 500, factor = 2 } = opts;
  for (let i = 1, wait = delayMs; ; i++, wait *= factor) {
    try { return await fn(i); } catch (e) { if (i >= tries) throw e; await pause(wait); }
  }
};
globalThis.verify = async ({ write, read, check, ids }) => {
  const changed = await write();
  // Nothing changed yet: it waits for a human, or it is a dry run.
  if (changed && (changed.status === "pending" || changed.dryRun)) return { changed, ids: [], verified: false };
  const readBack = await read(changed);
  const verified = check
    ? !!(await check(readBack, changed))
    : readBack !== null && readBack !== undefined && !(Array.isArray(readBack) && readBack.length === 0);
  return { changed, ids: ids ? ids(changed).map(String) : [], readBack, verified };
};
globalThis.paginate = async (page, opts) => {
  const { items, next, max = 1000, pages = 100 } = opts;
  const out = [];
  let cursor;
  for (let n = 0; n < pages && out.length < max; n++) {
    const r = await page(cursor);
    out.push(...(items(r) || []));
    cursor = next(r);
    if (cursor === undefined || cursor === null || cursor === "") break;
  }
  return out.slice(0, max);
};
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

    use super::{Answer, Bridge, Limits, Question, ScriptCode, run};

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
                ScriptCode {
                    name: "twice".into(),
                    code: "async ({ n }) => (await todoist.findTasks({ n })).got.n * 2".into(),
                    ..Default::default()
                },
                ScriptCode { name: "broken".into(), code: "async () => {".into(), ..Default::default() },
                ScriptCode {
                    name: "typed".into(),
                    code: "async ({ n }) => n > 0 ? { ok: true, n } : { ok: \"no\" }".into(),
                    input: Some(
                        json!({"type": "object", "properties": {"n": {"type": "integer"}}, "required": ["n"], "additionalProperties": false}),
                    ),
                    output: Some(
                        json!({"type": "object", "properties": {"ok": {"type": "boolean"}, "n": {"type": "integer"}}, "required": ["ok"]}),
                    ),
                },
            ],
            prelude: String::new(),
            limits: Limits::default(),
        }
    }

    #[test]
    fn verify_reports_a_write_only_when_reading_it_back_confirms_it() {
        let bridge = Bridge {
            namespaces: vec![("crm".into(), vec![("add".into(), "add".into()), ("get".into(), "get".into())])],
            call: Arc::new(|_, tool, args| match tool {
                "add" if args["wait"] == true => Ok(json!({"status": "pending", "proposalId": "p1"})),
                "add" => Ok(json!({"id": 7})),
                "get" => Ok(if args["id"] == 7 { json!({"id": 7, "name": "Ana"}) } else { json!(null) }),
                _ => Err(format!("no {tool}")),
            }),
            ..fake()
        };
        let code = r#"async () => {
            const ok = await verify({ write: () => crm.add({}), read: (c) => crm.get({ id: c.id }), ids: (c) => [c.id] });
            const wrong = await verify({ write: () => crm.add({}), read: (c) => crm.get({ id: c.id }), check: (r) => r.name === "Bo" });
            const gone = await verify({ write: () => crm.add({}), read: () => crm.get({ id: 1 }) });
            const waiting = await verify({ write: () => crm.add({ wait: true }), read: () => { throw new Error("not read"); } });
            return [ok, wrong.verified, gone.verified, waiting];
        }"#;
        let out = run(code, &bridge);
        assert_eq!(out.error, None, "{out:?}");
        assert_eq!(
            out.result.unwrap(),
            json!([
                {"changed": {"id": 7}, "ids": ["7"], "readBack": {"id": 7, "name": "Ana"}, "verified": true},
                false,
                false,
                {"changed": {"status": "pending", "proposalId": "p1"}, "ids": [], "verified": false},
            ])
        );
    }

    #[test]
    fn snippets_have_time_zones_pick_retry_and_paging() {
        let bridge = Bridge {
            namespaces: vec![("crm".into(), vec![("list".into(), "list".into())])],
            call: Arc::new(|_, tool, args| match tool {
                "sleep" => Ok(json!(null)),
                "list" => {
                    let page = args["cursor"].as_u64().unwrap_or(0);
                    let next = if page < 2 { json!(page + 1) } else { json!(null) };
                    Ok(json!({"rows": [{"id": page * 2}, {"id": page * 2 + 1}], "next": next}))
                }
                _ => Err(format!("no {tool}")),
            }),
            ..fake()
        };
        let code = r#"async () => {
            const local = time.zoned("2026-12-18T14:00:00Z", "America/Bogota");
            const meeting = time.at("2026-12-18 09:00", "America/Bogota");
            const tomorrow = time.add(new Date(Date.UTC(2026, 11, 18, 14)), { days: 1 }, "America/Bogota");
            let tries = 0;
            const flaky = await retry(async () => { if (++tries < 3) throw new Error("busy"); return tries; });
            let failed;
            try { await retry(async () => { throw new Error("down"); }, { tries: 2 }); } catch (e) { failed = e.message; }
            const rows = await paginate((cursor) => crm.list({ cursor }), { items: (p) => p.rows, next: (p) => p.next, max: 5 });
            let bad;
            try { time.zoned(undefined, "Nowhere/Land"); } catch (e) { bad = e.message; }
            return {
              local: pick(local, ["iso", "weekday"]), meeting, tomorrow, flaky, failed,
              ids: pick(rows, ["id"]).map((r) => r.id),
              nested: pick({ a: { b: 1, c: 2 }, d: 3 }, ["a.b", "missing.x"]),
              bad,
            };
        }"#;
        let out = run(code, &bridge);
        assert_eq!(out.error, None, "{out:?}");
        assert_eq!(
            out.result.unwrap(),
            json!({
                "local": {"iso": "2026-12-18T09:00:00-05:00", "weekday": "Friday"},
                "meeting": "2026-12-18T14:00:00Z",
                "tomorrow": "2026-12-19T14:00:00Z",
                "flaky": 3,
                "failed": "down",
                "ids": [0, 1, 2, 3, 4],
                "nested": {"a": {"b": 1}},
                "bad": "unknown time zone \"Nowhere/Land\"",
            })
        );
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
    fn script_arguments_and_results_are_checked_against_their_types() {
        let r = run(
            r#"async () => {
                const err = (p) => p.then(() => "no error", e => e.message);
                return [await scripts.typed({ n: 2 }), await err(scripts.typed({ n: "2" })), await err(scripts.typed({ n: 1, m: 2 })), await err(scripts.typed({ n: 0 }))];
            }"#,
            &fake(),
        );
        assert_eq!(
            r.result,
            Some(json!([
                {"ok": true, "n": 2},
                "typed: n must be integer, not string",
                "typed: unknown field m (did you mean n?)",
                "script typed returned what its output type does not allow: ok must be boolean, not string"
            ])),
            "{:?}",
            r.error
        );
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
        let mut b = asking(|m| {
            assert!(m.starts_with("The agent asks: "));
            std::thread::sleep(std::time::Duration::from_millis(300));
            Answer { action: "cancel".into(), content: None }
        });
        b.limits.questions = 10;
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
        b.limits.parallel = 8;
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
    fn a_run_makes_as_many_calls_as_it_needs() {
        let r = run(
            r#"async () => { for (let i = 0; i < 200; i++) await todoist.findTasks({}); return "done"; }"#,
            &fake(),
        );
        assert_eq!((r.result, r.error), (Some(json!("done")), None));
        assert_eq!(r.calls.len(), 200);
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
    fn each_run_gets_the_timeout_it_asks_for() {
        let mut b = Bridge::none();
        b.limits = Limits::default().with_timeout(Some(1)).unwrap();
        let started = std::time::Instant::now();
        assert!(run("() => { while (true) {} }", &b).error.is_some());
        let took = started.elapsed().as_millis();
        assert!((1000..1900).contains(&took), "a 1 s run stopped after {took} ms");
        // A long run may last longer than the default, never longer than the deployment allows.
        b.limits = Limits::default().with_timeout(Some(4)).unwrap();
        let r = run("() => { const end = Date.now() + 3000; while (Date.now() < end) {} return 'done'; }", &b);
        assert_eq!((r.result, r.error), (Some(json!("done")), None));
        let max = Limits::default().max_timeout;
        assert_eq!(
            Limits::default().with_timeout(Some(max + 1)),
            Err(format!("timeout must be 1 to {max} seconds, not {}", max + 1))
        );
        assert!(Limits::default().with_timeout(Some(0)).is_err());
    }

    #[test]
    fn limits_come_from_the_deployment() {
        let vars = |pairs: &'static [(&'static str, &'static str)]| {
            move |k: &str| pairs.iter().find(|(n, _)| *n == k).map(|(_, v)| v.to_string())
        };
        assert_eq!(Limits::from_vars(vars(&[])), Ok(Limits::default()));
        let l = Limits::from_vars(vars(&[
            ("COMPOSER_RUN_MEMORY_MB", "1024"),
            ("COMPOSER_RUN_TIMEOUT", "120"),
            ("COMPOSER_RUN_MAX_TIMEOUT", "7200"),
            ("COMPOSER_RUN_PARALLEL", "32"),
        ]))
        .unwrap();
        assert_eq!((l.memory_mb, l.timeout, l.max_timeout, l.parallel), (1024, 120, 7200, 32));
        assert_eq!(l.questions, Limits::default().questions, "unset values keep their default");
        assert!(Limits::from_vars(vars(&[("COMPOSER_RUN_MEMORY_MB", "lots")])).is_err());
        assert!(Limits::from_vars(vars(&[("COMPOSER_RUN_PARALLEL", "0")])).is_err());
        assert!(
            Limits::from_vars(vars(&[("COMPOSER_RUN_TIMEOUT", "100"), ("COMPOSER_RUN_MAX_TIMEOUT", "50")])).is_err()
        );
    }

    #[test]
    fn no_network_or_host_globals() {
        let r = run("() => [typeof fetch, typeof process, typeof require]", &Bridge::none());
        assert_eq!(r.result, Some(serde_json::json!(["undefined", "undefined", "undefined"])));
    }
}
