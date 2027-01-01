//! `composer lint`: checks saved scripts against what is connected now, and typechecks them
//! against declarations generated from the live tool schemas.

use std::{collections::BTreeSet, process::Command};

use crate::{
    dts,
    registry::{Registry, js_name},
    runtime,
    scripts::{self, Script},
};

/// Pinned so a script typechecks the same way on every machine; the image installs the same
/// version (Containerfile).
const TYPESCRIPT: &str = "typescript@7.0.2";

#[derive(Debug, PartialEq, Eq)]
pub enum Level {
    Error,
    Warning,
}

#[derive(Debug)]
pub struct Problem {
    pub level: Level,
    pub message: String,
}

fn error(m: impl Into<String>) -> Problem {
    Problem { level: Level::Error, message: m.into() }
}

fn warning(m: impl Into<String>) -> Problem {
    Problem { level: Level::Warning, message: m.into() }
}

/// Problems per script (and per unreadable file), for `only` or all scripts.
pub fn lint(
    registry: &Registry,
    shelf: &scripts::Shelf,
    only: &[String],
    typecheck: bool,
) -> Vec<(String, Vec<Problem>)> {
    let ws = shelf.workspace.as_str();
    let (all, file_errors) = shelf.load();
    let mut report: Vec<(String, Vec<Problem>)> = file_errors
        .into_iter()
        .map(|e| {
            let (file, msg) = e.split_once(": ").unwrap_or(("?", e.as_str()));
            (file.to_string(), vec![error(msg)])
        })
        .filter(|(file, _)| only.is_empty() || only.iter().any(|o| file.starts_with(o.as_str())))
        .collect();
    for s in all.iter().filter(|s| only.is_empty() || only.contains(&s.name)) {
        let mut problems = check(s, &all, registry, ws);
        if typecheck && !problems.iter().any(|p| p.level == Level::Error) {
            problems.extend(self::typecheck(s, &all, registry, ws));
        }
        report.push((s.name.clone(), problems));
    }
    report
}

fn check(s: &Script, all: &[Script], registry: &Registry, ws: &str) -> Vec<Problem> {
    let mut out = Vec::new();
    if s.description.trim().is_empty() {
        out.push(warning("no description; the agent finds scripts by it"));
    }
    if s.output.is_none() {
        out.push(warning("no output type; callers get `any` and its result is not checked"));
    }
    for (name, p) in &s.params {
        if !["string", "integer", "number", "boolean", "array", "object"].contains(&p.ty.as_str()) {
            out.push(error(format!("param {name} has unknown type {}", p.ty)));
        }
        if !mentions(&s.code, name) {
            out.push(warning(format!("param {name} is never used in the code")));
        }
    }
    if let Err(e) = runtime::compiles(&s.code) {
        out.push(error(format!("code does not compile: {e}")));
        return out;
    }
    if let Err(errors) = s.preflight(registry, ws, all) {
        out.extend(errors.into_iter().map(|e| error(e.trim_start_matches(&format!("{}: ", s.name)).to_string())));
    }
    for (plugin, uses) in &s.uses {
        // Capabilities are contracts the Composer defines; only upstreams have versions.
        if uses.version.is_none()
            && crate::capabilities::contract(plugin).is_none()
            && plugin != "judge"
            && plugin != "events"
        {
            out.push(warning(format!("uses {plugin} without a version; it may change under the script")));
        }
    }

    // What the code calls, against what it declares.
    let entries = registry.entries_in(ws);
    let namespaces: Vec<&str> = entries.iter().map(|e| e.namespace.as_str()).collect();
    let called = calls(&s.code, &namespaces);
    let declared: BTreeSet<(String, String)> = s
        .uses
        .iter()
        .filter_map(|(plugin, u)| {
            let ns =
                registry.entries_in(ws).iter().find(|e| &e.name == plugin || &e.namespace == plugin)?.namespace.clone();
            Some(u.tools.iter().map(move |t| (ns.clone(), js_name(t))).collect::<Vec<_>>())
        })
        .flatten()
        .collect();
    // Capabilities: `mail.all.list` or `mail.<account>.list`, declared as `uses: { mail: { tools: [list] } }`.
    for c in crate::capabilities::CONTRACTS {
        let mut spaces = vec![format!("{}.all", c.name)];
        spaces.extend(
            registry
                .entries_in(ws)
                .iter()
                .flat_map(|e| e.provides.iter())
                .filter(|p| p.capability == c.name)
                .map(|p| format!("{}.{}", c.name, p.account)),
        );
        let refs: Vec<&str> = spaces.iter().map(String::as_str).collect();
        let declared_verbs: Vec<&String> = s.uses.get(c.name).map(|u| u.tools.iter().collect()).unwrap_or_default();
        // `calls` also reports `scripts.<name>`: a script, not a verb of this capability.
        for (_, verb) in calls(&s.code, &refs).into_iter().filter(|(ns, _)| ns != "scripts") {
            if !declared_verbs.contains(&&verb) {
                out.push(error(format!("calls {}.{verb} but does not declare it in `uses.{}`", c.name, c.name)));
            }
        }
    }
    let emit_declared = s.uses.get("events").is_some_and(|u| u.tools.iter().any(|t| t == "emit"));
    if !emit_declared && calls(&s.code, &["events"]).iter().any(|(ns, v)| ns == "events" && v == "emit") {
        out.push(error("calls events.emit but does not declare it in `uses.events`"));
    }
    // `judge.classify`, declared as `uses: { judge: { tools: [classify] } }`.
    let judge_declared: Vec<&String> = s.uses.get("judge").map(|u| u.tools.iter().collect()).unwrap_or_default();
    let judge_called: BTreeSet<(String, String)> =
        calls(&s.code, &["judge"]).into_iter().filter(|(ns, _)| ns == "judge").collect();
    for (_, verb) in &judge_called {
        if !judge_declared.contains(&verb) {
            out.push(error(format!("calls judge.{verb} but does not declare it in `uses.judge`")));
        }
    }
    for verb in judge_declared {
        if !judge_called.contains(&("judge".to_string(), verb.clone())) {
            out.push(warning(format!("declares judge.{verb} in `uses` but never calls it")));
        }
    }
    for (ns, method) in &called {
        if ns == "scripts" {
            if !s.scripts.contains(method) {
                out.push(error(format!("calls scripts.{method} but does not list it in `scripts`")));
            }
        } else if !declared.contains(&(ns.clone(), method.clone())) {
            out.push(error(format!("calls {ns}.{method} but does not declare it in `uses`; the run would be denied")));
        }
    }
    for (ns, method) in &declared {
        if !called.contains(&(ns.clone(), method.clone())) {
            out.push(warning(format!("declares {ns}.{method} in `uses` but never calls it")));
        }
    }
    // Writes inside a script still go through the gate; say so up front.
    let mut writes = Vec::new();
    for (ns, method) in &called {
        let Some(e) = entries.iter().find(|e| &e.namespace == ns) else { continue };
        let Some(raw) = e.snapshot().ok().and_then(|t| t.into_iter().find(|t| js_name(&t.name) == *method)) else {
            continue;
        };
        let risk = e.risk_of(&raw.name);
        if risk != "read" && risk != "unclassified" {
            out.push(warning(format!("{ns}.{method} is {risk}: runs of this script may wait for approval")));
            writes.push(format!("{ns}.{method}"));
        }
    }
    // A script that writes proves it: callers trust `verified`, read back, not the write's echo.
    let proves = s.output.as_ref().and_then(|o| o.pointer("/properties/verified/type")) == Some(&"boolean".into());
    if !writes.is_empty() && !proves {
        out.push(error(format!(
            "writes ({}) but its output has no `verified: boolean`: read back what changed with \
             verify({{ write, read }}) and return what it gives",
            writes.join(", ")
        )));
    }
    out
}

/// `ns.method(` occurrences for known namespaces and `scripts`, skipping strings and comments,
/// and names the code binds itself (`const github = …; github.length` is not a call).
pub(crate) fn calls(code: &str, namespaces: &[&str]) -> BTreeSet<(String, String)> {
    let src = strip(code);
    let local = bound(&src);
    let mut out = BTreeSet::new();
    let bytes: Vec<char> = src.chars().collect();
    for ns in namespaces.iter().copied().chain(["scripts"]).filter(|ns| !local.contains(*ns)) {
        let pat: Vec<char> = format!("{ns}.").chars().collect();
        let mut i = 0;
        while i + pat.len() <= bytes.len() {
            let boundary = i == 0
                || !(bytes[i - 1].is_alphanumeric()
                    || bytes[i - 1] == '_'
                    || bytes[i - 1] == '.'
                    || bytes[i - 1] == '$');
            if boundary && bytes[i..i + pat.len()] == pat[..] {
                let rest: String = bytes[i + pat.len()..]
                    .iter()
                    .take_while(|c| c.is_alphanumeric() || **c == '_' || **c == '$')
                    .collect();
                if !rest.is_empty() {
                    out.insert((ns.to_string(), rest));
                }
            }
            i += 1;
        }
    }
    out
}

/// Names `src` (stripped) declares: `const`/`let`/`var` (destructuring too), function and arrow
/// parameters, and `catch` bindings. In `{ key: alias }` only `alias` is bound; `{ key }` binds
/// `key`. Generous elsewhere: a name in a default value counts as bound too.
fn bound(src: &str) -> BTreeSet<String> {
    let mut tokens: Vec<String> = Vec::new();
    let chars: Vec<char> = src.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c.is_alphanumeric() || c == '_' || c == '$' {
            let start = i;
            while i < chars.len() && (chars[i].is_alphanumeric() || chars[i] == '_' || chars[i] == '$') {
                i += 1;
            }
            tokens.push(chars[start..i].iter().collect());
            continue;
        }
        if c == '=' && chars.get(i + 1) == Some(&'>') {
            tokens.push("=>".into());
            i += 2;
            continue;
        }
        if !c.is_whitespace() {
            tokens.push(c.to_string());
        }
        i += 1;
    }
    let ident = |t: &str| t.starts_with(|c: char| c.is_alphabetic() || c == '_' || c == '$');
    // Identifiers from `from` up to the closing bracket that balances the opening one at `from`,
    // except an object pattern's keys (`notes` in `{ notes: rows }`): those name a field.
    let group = |from: usize| -> (Vec<String>, usize) {
        let (mut open, mut names, mut j) = (Vec::<&str>::new(), Vec::new(), from);
        while j < tokens.len() {
            match tokens[j].as_str() {
                o @ ("(" | "[" | "{") => open.push(o),
                ")" | "]" | "}" => {
                    open.pop();
                    if open.is_empty() {
                        return (names, j);
                    }
                }
                t if ident(t) => {
                    let key = open.last() == Some(&"{") && tokens.get(j + 1).map(String::as_str) == Some(":");
                    if !key {
                        names.push(t.to_string());
                    }
                }
                _ => {}
            }
            j += 1;
        }
        (names, j)
    };
    let mut out = BTreeSet::new();
    for (i, t) in tokens.iter().enumerate() {
        match t.as_str() {
            "const" | "let" | "var" => match tokens.get(i + 1).map(String::as_str) {
                Some("{" | "[") => out.extend(group(i + 1).0),
                Some(name) if ident(name) => {
                    out.insert(name.to_string());
                }
                _ => {}
            },
            "function" | "catch" => {
                if let Some(open) = tokens[i + 1..].iter().position(|t| t == "(") {
                    out.extend(group(i + 1 + open).0);
                }
            }
            "=>" if i > 0 => {
                let prev = &tokens[i - 1];
                if ident(prev) {
                    out.insert(prev.clone());
                } else if prev == ")" {
                    // Back to the `(` that opens this parameter list.
                    let mut depth = 0i32;
                    for j in (0..i).rev() {
                        match tokens[j].as_str() {
                            ")" | "]" | "}" => depth += 1,
                            "(" | "[" | "{" => depth -= 1,
                            _ => {}
                        }
                        if depth == 0 {
                            out.extend(group(j).0);
                            break;
                        }
                    }
                }
            }
            _ => {}
        }
    }
    out
}

/// Blanks out string literals and comments so names inside them are not taken for calls.
fn strip(code: &str) -> String {
    let mut out = String::with_capacity(code.len());
    let mut chars = code.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '/' if chars.peek() == Some(&'/') => {
                for n in chars.by_ref() {
                    if n == '\n' {
                        out.push('\n');
                        break;
                    }
                }
            }
            '/' if chars.peek() == Some(&'*') => {
                chars.next();
                let mut prev = ' ';
                for n in chars.by_ref() {
                    if prev == '*' && n == '/' {
                        break;
                    }
                    prev = n;
                }
                out.push(' ');
            }
            '"' | '\'' | '`' => {
                let quote = c;
                let mut escaped = false;
                for n in chars.by_ref() {
                    if escaped {
                        escaped = false;
                    } else if n == '\\' {
                        escaped = true;
                    } else if n == quote {
                        break;
                    }
                }
                out.push_str("\"\"");
            }
            _ => out.push(c),
        }
    }
    out
}

fn mentions(code: &str, word: &str) -> bool {
    code.match_indices(word).any(|(i, _)| {
        let before = code[..i].chars().last();
        let after = code[i + word.len()..].chars().next();
        let ident = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || c == '_' || c == '$');
        !ident(before) && !ident(after)
    })
}

/// Typechecks the script against the generated declarations with the TypeScript compiler,
/// the way Code Mode gives models a typed API. Needs `npx`; skipped with a warning otherwise.
fn typecheck(s: &Script, all: &[Script], registry: &Registry, ws: &str) -> Vec<Problem> {
    if s.code.contains("@ts-nocheck") {
        return vec![];
    }
    // The code must take what `input` declares and return what `output` declares.
    let (params, output) = (dts::ts(&s.input_schema(), 1), s.output_type());
    let source = format!(
        "/** @type {{(args: {params}) => {output} | Promise<{output}>}} */ const __script = (\n{}\n);\nexport {{}};\n",
        s.code.trim().trim_end_matches(';')
    );
    tsc(&format!("script-{}", s.name), registry, ws, all, &source)
}

/// Lints every capability adapter: it compiles, the tools its `calls:` name exist, and it
/// typechecks against its contract with `up` typed as the provider's real API.
pub fn lint_adapters(registry: &Registry, ws: &str, all: &[Script], typecheck: bool) -> Vec<(String, Vec<Problem>)> {
    let mut report = Vec::new();
    for e in registry.entries_in(ws) {
        for p in &e.provides {
            let mut problems = Vec::new();
            if let Err(err) = runtime::compiles(&p.adapter) {
                problems.push(error(format!("adapter does not compile: {err}")));
            }
            match e.snapshot() {
                Ok(tools) => {
                    for (verb, names) in e.provides_calls.get(&p.capability).into_iter().flatten() {
                        for n in names {
                            if !tools.iter().any(|t| t.name == *n || js_name(&t.name) == *n) {
                                problems
                                    .push(error(format!("calls: {verb} names {n}, which {} does not have", e.name)));
                            }
                        }
                    }
                }
                Err(err) => problems.push(warning(format!("{} is not connected ({err}); tools not checked", e.name))),
            }
            if typecheck && problems.iter().all(|p| p.level != Level::Error) && e.snapshot().is_ok() {
                let contract = crate::capabilities::contract(&p.capability).expect("validated at load");
                let ty = crate::capabilities::adapter_type(contract, &e.namespace);
                let source = format!(
                    "/** @type {{{ty}}} */ const __adapter = (\n{}\n);\nexport {{}};\n",
                    p.adapter.trim().trim_end_matches(';')
                );
                problems.extend(tsc(&format!("adapter-{}-{}", e.name, p.capability), registry, ws, all, &source));
            }
            report.push((format!("{}/{} adapter", e.name, p.capability), problems));
        }
    }
    report
}

/// Runs the TypeScript compiler on `source` (whose code starts on line 2) against the
/// declarations of everything connected.
/// Typechecks one `execute` snippet (a function expression) against what it may call. A
/// snippet that mentions `@ts-nocheck` is not checked. Valid code the JavaScript check
/// refuses is let through: type annotations are stripped (the second value is then what to
/// run), and a loop over mixed pairs is checked with each slot keeping its own type.
pub fn typecheck_code(registry: &Registry, ws: &str, all: &[Script], code: &str) -> (Vec<Problem>, Option<String>) {
    if code.contains("@ts-nocheck") {
        return (vec![], None);
    }
    let check = |code: &str| {
        let source = format!(
            "/** @type {{() => unknown}} */ const __run = (\n{}\n);\nexport {{}};\n",
            code.trim().trim_end_matches(';')
        );
        tsc("snippet", registry, ws, all, &source)
    };
    let failed = |problems: &[Problem]| problems.iter().any(|p| p.level == Level::Error);
    let problems = check(code);
    if !failed(&problems) {
        return (problems, None);
    }
    if problems.iter().any(|p| p.message.contains("TypeScript files"))
        && let Some(js) = strip_types(code)
    {
        // Line numbers in what is left are those of the stripped code.
        let (problems, again) = typecheck_code(registry, ws, all, &js);
        return (problems, Some(again.unwrap_or(js)));
    }
    if let Some(cast) = const_pairs(code) {
        let retry = check(&cast);
        // The cast is a comment and parentheses: the code as sent does the same.
        if !failed(&retry) {
            return (retry, None);
        }
    }
    (problems, None)
}

/// The snippet as JavaScript, or None when the compiler cannot make it so.
fn strip_types(code: &str) -> Option<String> {
    let dir = scratch("strip").ok()?;
    let source = format!("const __run = (\n{}\n);\nexport {{}};\n", code.trim().trim_end_matches(';'));
    let out = std::fs::write(dir.join("strip.ts"), source).ok().and_then(|_| {
        tsc_command()
            .args(["--noCheck", "--target", "es2022", "--module", "es2022", "--outDir", "out", "strip.ts"])
            .current_dir(&dir)
            .output()
            .ok()
            .filter(|o| o.status.success())
    });
    let js = out.and_then(|_| std::fs::read_to_string(dir.join("out/strip.js")).ok());
    let _ = std::fs::remove_dir_all(&dir);
    let js = js?;
    let body = js.split_once("const __run = ")?.1.rsplit_once("export {}")?.0;
    Some(body.trim().trim_end_matches(';').to_string())
}

/// `for (const [k, v] of [["a", 1], ["b", {}]])` types every slot as the union of all of
/// them: casts each array literal looped over like that `as const`. None when there is none.
/// shortcut: only literals written in the loop head; a regex literal holding a bracket or
/// quote makes the retry fail, which keeps the first errors.
fn const_pairs(code: &str) -> Option<String> {
    // `code` with strings and comments blanked, byte for byte, so positions match.
    let mut mask = code.as_bytes().to_vec();
    let mut i = 0;
    while i < mask.len() {
        let end = match (mask[i], mask.get(i + 1)) {
            (b'/', Some(b'/')) => code[i..].find('\n').map_or(mask.len(), |n| i + n),
            (b'/', Some(b'*')) => code[i + 2..].find("*/").map_or(mask.len(), |n| i + n + 4),
            (q @ (b'"' | b'\'' | b'`'), _) => {
                let mut j = i + 1;
                while j < mask.len() && mask[j] != q {
                    j += if mask[j] == b'\\' { 2 } else { 1 };
                }
                (j + 1).min(mask.len())
            }
            _ => {
                i += 1;
                continue;
            }
        };
        mask[i..end].fill(b' ');
        i = end;
    }
    let mut at = vec![];
    for open in 0..mask.len() {
        let before = mask[..open].trim_ascii_end();
        let Some(head) = before.strip_suffix(b"of") else { continue };
        if mask[open] != b'[' || !head.trim_ascii_end().ends_with(b"]") {
            continue;
        }
        let mut depth = 0;
        let close = (open..mask.len()).find(|&j| {
            depth += match mask[j] {
                b'[' => 1,
                b']' => -1,
                _ => 0,
            };
            depth == 0
        })?;
        at.push((open, "/** @type {const} */ ("));
        at.push((close + 1, ")"));
    }
    if at.is_empty() {
        return None;
    }
    at.sort_by_key(|(i, _)| std::cmp::Reverse(*i));
    let mut out = code.to_string();
    for (i, text) in at {
        out.insert_str(i, text);
    }
    Some(out)
}

/// `COMPOSER_TSC`, else `tsc` on PATH when it is the pinned version (the image has it), else the
/// pinned one through npx, which downloads it on first use.
fn tsc_command() -> Command {
    static FOUND: std::sync::OnceLock<Option<std::path::PathBuf>> = std::sync::OnceLock::new();
    let found = FOUND.get_or_init(|| {
        if let Some(path) = std::env::var_os("COMPOSER_TSC") {
            return Some(path.into());
        }
        let version = TYPESCRIPT.rsplit('@').next().unwrap_or_default();
        let path = std::env::var_os("PATH")?;
        let tsc = std::env::split_paths(&path).map(|d| d.join("tsc")).find(|f| f.is_file())?;
        let out = Command::new(&tsc).arg("--version").output().ok()?;
        String::from_utf8_lossy(&out.stdout).contains(version).then_some(tsc)
    });
    match found {
        Some(tsc) => Command::new(tsc),
        None => {
            let mut c = Command::new("npx");
            c.args(["-y", "-p", TYPESCRIPT, "tsc"]);
            c
        }
    }
}

/// A new empty folder per compiler run: runs happen at the same time.
fn scratch(label: &str) -> std::io::Result<std::path::PathBuf> {
    static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("composer-lint-{}-{n}-{label}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn tsc(label: &str, registry: &Registry, ws: &str, all: &[Script], source: &str) -> Vec<Problem> {
    let dir = match scratch(label) {
        Ok(dir) => dir,
        Err(e) => return vec![warning(format!("typecheck skipped: {e}"))],
    };
    let decls = format!("{}{}", dts::PRELUDE, dts::declarations(registry, ws, all, None));
    if std::fs::write(dir.join("composer.d.ts"), &decls)
        .and_then(|_| std::fs::write(dir.join("check.js"), source))
        .is_err()
    {
        return vec![warning("typecheck skipped: cannot write temp files")];
    }
    let out = tsc_command()
        // Checked as the JavaScript it is: calls, arguments and nulls are checked strictly.
        // `noImplicitAny` stays on so that `let x = null` and `[]` take the type of what is put
        // in them later; what it would complain about is dropped below.
        .args([
            "--noEmit",
            "--strict",
            // `on_some_shape` reads the whole union.
            "--noErrorTruncation",
            // `catch (e) { e.message }` is how JavaScript reads errors.
            "--useUnknownInCatchVariables",
            "false",
            "--allowJs",
            "--checkJs",
            "--target",
            "es2022",
        ])
        .args(["--lib", "es2022", "--skipLibCheck", "--pretty", "false", "check.js", "composer.d.ts"])
        .current_dir(&dir)
        .output();
    let _ = std::fs::remove_dir_all(&dir);
    let out = match out {
        Ok(o) => o,
        Err(e) => return vec![warning(format!("typecheck skipped: cannot run tsc ({e})"))],
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let mut problems: Vec<Problem> = text
        .lines()
        .filter_map(|l| {
            let rest = l.strip_prefix("check.js(")?;
            let (pos, msg) = rest.split_once("): ")?;
            let (line, col) = pos.split_once(',')?;
            let (line, col): (usize, usize) = (line.parse().ok()?, col.parse().ok()?);
            let (code, msg) = msg.split_once(": ").unwrap_or(("", msg));
            // Valid JavaScript: an untyped helper parameter or key (TS7xxx), filling the `[]`
            // of `{ rows: [] }` or the null of `{ url: null }`, and `delete obj.key` (TS2790).
            if code.starts_with("error TS7")
                || msg.ends_with("type 'never'.")
                || (code == "error TS2322" && msg.ends_with("type 'null'."))
                || code == "error TS2790"
                || on_some_shape(msg, &decls)
                || (code == "error TS2339" && added_by_code(source, line, col))
            {
                return None;
            }
            Some(error(format!("type error at code line {}: {}", line.saturating_sub(1).max(1), shorten(msg))))
        })
        .collect();
    if !out.status.success() && problems.is_empty() && !text.contains("): error TS") {
        let first = String::from_utf8_lossy(&out.stderr).lines().chain(text.lines()).next().unwrap_or("").to_string();
        problems.push(warning(format!("typecheck did not run cleanly: {first}")));
    }
    problems
}

/// Reading a field that only some shapes of a value have (a task or a project, a result or the
/// `{ error }` of a `.catch`) is valid JavaScript: refused only when no shape has it.
/// shortcut: a field of that name nested inside a shape counts too; parse the type if typos slip by.
fn on_some_shape(msg: &str, decls: &str) -> bool {
    let Some((name, ty)) = msg.strip_prefix("Property '").and_then(|m| m.split_once("' does not exist on type '"))
    else {
        return false;
    };
    let ty = ty.split("'.").next().unwrap_or(ty);
    // The members of the union: `|` outside any bracket.
    let (mut depth, mut from, mut shapes) = (0i32, 0, vec![]);
    for (i, c) in ty.char_indices() {
        match c {
            '{' | '(' | '<' | '[' => depth += 1,
            '}' | ')' | ']' => depth -= 1,
            '>' if !ty[..i].ends_with('=') => depth -= 1,
            '|' if depth == 0 => {
                shapes.push(ty[from..i].trim());
                from = i + 1;
            }
            _ => {}
        }
    }
    shapes.push(ty[from..].trim());
    let keys = [format!("{name}:"), format!("{name}?:")];
    shapes.len() > 1
        && shapes.iter().any(|shape| {
            if shape.starts_with('{') {
                return keys.iter().any(|k| shape.contains(&format!(" {k} ")));
            }
            // A named result type: its fields are in the declarations.
            decls.split_once(&format!("interface {shape} {{")).is_some_and(|(_, body)| {
                body.lines()
                    .take_while(|l| !l.trim_start().starts_with("interface "))
                    .any(|l| keys.iter().any(|k| l.trim_start().starts_with(k.as_str())))
            })
        })
}

/// `const upd = { id }; upd.title = "x"` is valid JavaScript: a field the code itself adds may
/// be written and read. A field only read is still refused.
/// shortcut: matched by text, so the same `name.field =` elsewhere in the code counts too.
fn added_by_code(source: &str, line: usize, col: usize) -> bool {
    let ident = |c: char| c.is_alphanumeric() || c == '_' || c == '$';
    let Some(text) = line.checked_sub(1).and_then(|n| source.lines().nth(n)) else { return false };
    // tsc counts columns in UTF-16 units.
    let mut units = 0;
    let Some((at, _)) = text.char_indices().find(|(_, c)| {
        let here = units + 1 == col;
        units += c.len_utf16();
        here
    }) else {
        return false;
    };
    let end = at + text[at..].find(|c| !ident(c)).unwrap_or(text.len() - at);
    let Some(before) = text[..at].strip_suffix('.') else { return false };
    let start = before.trim_end_matches(ident).len();
    // `upd.title`, or `.title` after anything that is not a plain name.
    let target = &text[start..end];
    source.match_indices(target).any(|(i, _)| {
        let rest = source[i + target.len()..].trim_start();
        !source[..i].ends_with(|c| ident(c) && !target.starts_with('.'))
            && rest.starts_with('=')
            && !rest.starts_with("==")
            && !rest.starts_with("=>")
    })
}

/// A whole result type can run to kilobytes; the start names it well enough.
fn shorten(msg: &str) -> String {
    match msg.char_indices().nth(400) {
        Some((at, _)) => format!("{}…", &msg[..at]),
        None => msg.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::{calls, check, mentions, on_some_shape, typecheck_code};
    use crate::{registry::Registry, scripts::Script};

    #[test]
    fn emitting_events_must_be_declared() {
        let s: Script = serde_norway::from_str(
            "name: s\ndescription: d\ncode: |\n  async () => events.emit({ name: \"x\", data: {} })\n",
        )
        .unwrap();
        let problems: Vec<String> =
            check(&s, &[], &Registry::default(), "default").into_iter().map(|p| p.message).collect();
        assert!(
            problems.iter().any(|p| p == "calls events.emit but does not declare it in `uses.events`"),
            "{problems:?}"
        );
    }

    /// Calling another script is `scripts.<name>`: its name is never read as a verb of a
    /// capability, `events` or `judge`, whatever it is called.
    #[test]
    fn a_script_named_like_a_verb_is_only_a_script() {
        let s: Script = serde_norway::from_str(
            "name: s\ndescription: d\nscripts: [soon, emit, classify]\ncode: |\n  async () => [await scripts.soon({}), await scripts.emit({}), await scripts.classify({})]\n",
        )
        .unwrap();
        let problems: Vec<String> =
            check(&s, &[], &Registry::default(), "default").into_iter().map(|p| p.message).collect();
        assert!(!problems.iter().any(|p| p.contains("does not declare it")), "{problems:?}");
        // Not listing it is still the error that names `scripts`.
        let unlisted: Script =
            serde_norway::from_str("name: s\ndescription: d\ncode: |\n  async () => scripts.soon({})\n").unwrap();
        let problems: Vec<String> =
            check(&unlisted, &[], &Registry::default(), "default").into_iter().map(|p| p.message).collect();
        assert_eq!(problems.iter().filter(|p| p.contains("scripts.soon")).count(), 1, "{problems:?}");
        assert!(!problems.iter().any(|p| p.contains("mail.soon") || p.contains("judge.soon")), "{problems:?}");
    }

    #[test]
    fn only_upstreams_need_a_version() {
        let s: Script = serde_norway::from_str(
            "name: s\ndescription: d\nuses:\n  mail: { tools: [list] }\n  notes: { tools: [add] }\ncode: |\n  async () => 1\n",
        )
        .unwrap();
        let versions: Vec<String> = check(&s, &[], &Registry::default(), "default")
            .into_iter()
            .map(|p| p.message)
            .filter(|m| m.contains("without a version"))
            .collect();
        assert_eq!(versions, ["uses notes without a version; it may change under the script"]);
    }

    #[test]
    fn a_field_of_one_shape_in_a_union_may_be_read() {
        let s: Script = serde_norway::from_str(
            "name: get\ndescription: d\noutput: { anyOf: [{ type: object, properties: { content: { type: string } }, required: [content] }, { type: object, properties: { name: { type: string } }, required: [name] }] }\ncode: |\n  async () => ({ name: \"x\" })\n",
        )
        .unwrap();
        let problems = |code: &str| typecheck_code(&Registry::default(), "default", std::slice::from_ref(&s), code).0;
        assert!(problems("async () => (await scripts.get({})).content").is_empty());
        assert_eq!(problems("async () => (await scripts.get({})).title").len(), 1);
    }

    #[test]
    fn a_named_result_beside_a_catch_may_be_read() {
        let decls = "namespace mail {\n  interface searchOutput {\n    /** total: in a comment */\n    emails?: string[];\n  }\n  interface otherOutput {\n    count: number;\n  }\n}";
        let msg = |name: &str| format!("Property '{name}' does not exist on type 'searchOutput | {{ error: any; }}'.");
        assert!(on_some_shape(&msg("emails"), decls));
        assert!(!on_some_shape(&msg("count"), decls));
        assert!(!on_some_shape(&msg("total"), decls));
        assert!(!on_some_shape("Property 'emails' does not exist on type 'searchOutput'.", decls));
    }

    #[test]
    fn delete_and_filling_a_null_are_javascript() {
        let problems = |code: &str| typecheck_code(&Registry::default(), "default", &[], code).0.len();
        assert_eq!(problems("async () => { const a = { id: 1 }; delete a.id; return a; }"), 0);
        assert_eq!(problems("async () => { const a = { url: null }; a.url = \"x\"; return a; }"), 0);
    }

    #[test]
    fn a_field_the_code_adds_may_be_written_and_read() {
        let problems = |code: &str| typecheck_code(&Registry::default(), "default", &[], code).0;
        for ok in [
            "async () => { const upd = { id: 1 }; upd.title = \"x\"; return upd; }",
            "async () => { const upd = { id: 1 }; if (upd.id) upd.title = \"ñ\"; return upd.title; }",
            "async () => { const a = [{ id: 1 }]; a[0].title = \"x\"; return a; }",
        ] {
            assert!(problems(ok).is_empty(), "{ok}: {:?}", problems(ok).iter().map(|p| &p.message).collect::<Vec<_>>());
        }
        for bad in [
            "async () => { const upd = { id: 1 }; return upd.title; }",
            "async () => { const upd = { id: 1 }; return upd.title === 1; }",
            "async () => { const upd = { id: 1 }; const other = { id: 2 }; other.title = 1; return upd.title; }",
        ] {
            assert_eq!(problems(bad).len(), 1, "{bad}");
        }
    }

    #[test]
    fn finds_calls_outside_strings_and_comments() {
        let code = r#"async ({ limit }) => {
            // todoist.addTasks in a comment
            const note = "todoist.deleteObject in a string";
            const a = await todoist.findTasks({ limit });
            const b = await scripts.today();
            return other.todoist.fake(a, b, note);
        }"#;
        let found: Vec<(String, String)> = calls(code, &["todoist"]).into_iter().collect();
        assert_eq!(found, [("scripts".into(), "today".into()), ("todoist".into(), "findTasks".into())]);
        assert!(mentions(code, "limit"));
        assert!(!mentions(code, "lim"));
    }

    /// `{ notes: rows }` binds `rows`; `notes` is only the field it reads, so a call on an
    /// upstream called `notes` is still a call. A shorthand `{ tasks }` binds `tasks`.
    #[test]
    fn a_destructured_key_is_not_a_binding_but_its_alias_is() {
        let code = r#"async () => {
            const { notes: rows } = await notes.listNotes({});
            const { tasks } = await scripts.load();
            const { mail: { id: first } } = await mail.get({});
            return [rows, tasks, first];
        }"#;
        let found: Vec<(String, String)> = calls(code, &["notes", "tasks", "mail"]).into_iter().collect();
        assert_eq!(
            found,
            [("mail".into(), "get".into()), ("notes".into(), "listNotes".into()), ("scripts".into(), "load".into())]
        );
    }

    #[test]
    fn names_the_code_binds_are_not_namespaces() {
        let code = r#"async ({ events, ids }) => {
            const github = await todoist.findTasks({});
            const { gmail } = await scripts.today();
            const n = [1].map((calendar, i) => calendar + i);
            try { x(); } catch (notes) { notes.message; }
            return [github.length, events.length, gmail.id, ids.length, n];
        }"#;
        let found: Vec<(String, String)> =
            calls(code, &["todoist", "github", "events", "gmail", "calendar", "notes"]).into_iter().collect();
        assert_eq!(found, [("scripts".into(), "today".into()), ("todoist".into(), "findTasks".into())]);
    }
}
