//! Capabilities: canonical contracts (mail, calendar, tasks) that many providers implement.
//! A plugin provides one for an account with a JavaScript adapter that maps the provider's
//! own tools onto the contract's verbs and returns items in one shape. Adapters run in the
//! sandbox and call the provider through its namespace, so every call still passes the gate.
//!
//! In snippets: `mail.work.list(args)`, `mail.all.list(args)` (fan-out envelope),
//! `mail.accounts`, `mail.caps("work")`.

use serde_json::{Value, json};

use crate::registry::Registry;

pub struct Contract {
    pub name: &'static str,
    /// Verbs and their TypeScript argument types.
    pub verbs: &'static [(&'static str, &'static str)],
    /// TypeScript type of one item, as every adapter must return it.
    pub item: &'static str,
    /// Field fan-out sorts by, newest first.
    pub sort_by: &'static str,
}

pub const CONTRACTS: [Contract; 3] = [
    Contract {
        name: "mail",
        verbs: &[
            ("list", "{ query?: string; since?: string; unread?: boolean; limit?: number }"),
            ("get", "{ id: string }"),
            ("send", "{ to: string[]; subject: string; body: string; cc?: string[] }"),
            ("archive", "{ id: string }"),
            ("delete", "{ id: string }"),
        ],
        item: "{ id: string; account: string; from: string; subject: string; snippet: string; date: string; threadId?: string; unread?: boolean }",
        sort_by: "date",
    },
    Contract {
        name: "calendar",
        verbs: &[
            ("list", "{ from?: string; to?: string; limit?: number }"),
            ("create", "{ title: string; start: string; end: string; location?: string; attendees?: string[] }"),
            ("update", "{ id: string; title?: string; start?: string; end?: string; location?: string }"),
            ("freeBusy", "{ from: string; to: string }"),
        ],
        item: "{ id: string; account: string; title: string; start: string; end: string; location?: string }",
        sort_by: "start",
    },
    Contract {
        name: "tasks",
        verbs: &[
            ("find", "{ query?: string; due?: string; limit?: number }"),
            ("create", "{ title: string; due?: string; priority?: number; note?: string }"),
            ("update", "{ id: string; title?: string; due?: string; priority?: number; done?: boolean }"),
        ],
        item: "{ id: string; account: string; title: string; due?: string; priority?: number; done?: boolean }",
        sort_by: "due",
    },
];

pub fn contract(name: &str) -> Option<&'static Contract> {
    CONTRACTS.iter().find(|c| c.name == name)
}

/// One account of a capability, as loaded from a plugin.
#[derive(Debug, Clone)]
pub struct Provider {
    pub capability: String,
    pub account: String,
    /// The plugin's namespace the adapter calls.
    pub namespace: String,
    /// JavaScript object expression: `({ async list(args, up) { ... }, ... })`.
    pub adapter: String,
}

/// JavaScript that defines `mail`, `calendar` and `tasks` for the providers present. Runs after
/// the upstream namespaces exist. The fan-out, id prefixing and account checks live here, once,
/// so adapters only translate.
pub fn prelude(registry: &Registry, ws: &str) -> String {
    let entries = registry.entries_in(ws);
    let providers: Vec<&Provider> = entries.iter().flat_map(|e| e.provides.iter()).collect();
    if providers.is_empty() {
        return String::new();
    }
    let mut js = String::from(RUNTIME);
    for c in CONTRACTS {
        let mine: Vec<&&Provider> = providers.iter().filter(|p| p.capability == c.name).collect();
        if mine.is_empty() {
            continue;
        }
        let accounts: Vec<String> = mine
            .iter()
            .map(|p| {
                format!(
                    "[{}, {}, () => ({}\n)]",
                    json!(p.account),
                    json!(p.namespace),
                    p.adapter.trim().trim_end_matches(';')
                )
            })
            .collect();
        let verbs: Vec<&str> = c.verbs.iter().map(|(v, _)| *v).collect();
        js.push_str(&format!(
            "globalThis[{}] = __capability({}, {}, {}, [{}]);\n",
            json!(c.name),
            json!(c.name),
            json!(verbs),
            json!(c.sort_by),
            accounts.join(", ")
        ));
    }
    js.push_str("delete globalThis.__capability;\n");
    js
}

/// Shared by every capability: build accounts from adapters, wrap verbs, fan out.
const RUNTIME: &str = r#"
globalThis.__capability = (name, verbs, sortBy, accounts) => {
  const classify = (e) => {
    const m = String(e && e.message || e);
    if (/\b(401|403)\b|unauthori|auth|token|credential/i.test(m)) return "auth_expired";
    if (/\b429\b|rate.?limit|too many/i.test(m)) return "rate_limited";
    if (/\b404\b|not found|no such/i.test(m)) return "not_found";
    if (/timed out|timeout|unavailable|not connected|connect/i.test(m)) return "unavailable";
    return "error";
  };
  // A write the gate holds for approval comes back as {status: "pending"}; the verb stops
  // there and returns it, so adapters never have to handle it.
  class Pending { constructor(r) { this.proposal = r; } }
  // A plain wrapper: the provider namespace is frozen, so a Proxy may not alter what it returns.
  const watch = (ns) => Object.freeze(Object.fromEntries(Object.entries(ns || {}).map(([k, f]) => [k, async (a) => {
    const r = await f(a);
    if (r && r.status === "pending" && r.proposalId) throw new Pending(r);
    return r;
  }])));
  const cap = { accounts: [], all: {} };
  const supported = {};
  for (const [account, ns, load] of accounts) {
    let adapter;
    try { adapter = load(); } catch (e) { adapter = {}; }
    const up = watch(globalThis[ns]);
    const own = {};
    supported[account] = verbs.filter((v) => typeof adapter[v] === "function");
    for (const verb of supported[account]) {
      own[verb] = async (args = {}) => {
        const a = { ...args };
        // Ids are `account:native`; an id from another account never reaches this provider.
        if (typeof a.id === "string") {
          const [acct, ...rest] = a.id.split(":");
          if (acct !== account || !rest.length) throw new Error(`${name}.${account}.${verb}: id ${a.id} belongs to another account`);
          a.id = rest.join(":");
        }
        let out;
        try { out = await adapter[verb](a, up); }
        catch (e) { if (e instanceof Pending) return e.proposal; throw e; }
        const tag = (item) => item && typeof item === "object"
          ? { ...item, account, id: item.id === undefined ? undefined : `${account}:${item.id}` }
          : item;
        return Array.isArray(out) ? out.map(tag) : tag(out);
      };
    }
    cap[account] = Object.freeze(own);
    cap.accounts.push(account);
  }
  cap.caps = (account) => supported[account] || [];
  for (const verb of verbs) {
    // Fan-out: every account that supports the verb, failures reported, never silent.
    cap.all[verb] = async (args = {}) => {
      const targets = cap.accounts.filter((a) => supported[a].includes(verb));
      const settled = await Promise.all(targets.map(async (account) => {
        try { return { account, items: await cap[account][verb](args) }; }
        catch (e) { return { account, error: { account, code: classify(e), message: String(e && e.message || e).slice(0, 200) } }; }
      }));
      const items = settled.flatMap((s) => Array.isArray(s.items) ? s.items : s.items === undefined ? [] : [s.items]);
      items.sort((a, b) => String(b && b[sortBy] || "").localeCompare(String(a && a[sortBy] || "")));
      const errors = settled.filter((s) => s.error).map((s) => s.error);
      return { items, errors, partial: errors.length > 0 };
    };
  }
  cap.all = Object.freeze(cap.all);
  cap.accounts = Object.freeze(cap.accounts);
  return Object.freeze(cap);
};
"#;

/// TypeScript declarations for the capabilities present.
pub fn declarations(registry: &Registry, ws: &str) -> String {
    let mut out = String::from(
        "type Envelope<T> = { items: T[]; errors: { account: string; code: string; message: string }[]; partial: boolean };\n",
    );
    for c in CONTRACTS {
        let entries = registry.entries_in(ws);
        let accounts: Vec<&Provider> =
            entries.iter().flat_map(|e| e.provides.iter()).filter(|p| p.capability == c.name).collect();
        if accounts.is_empty() {
            continue;
        }
        let item = format!("{}Item", capitalize(c.name));
        out.push_str(&format!("type {item} = {};\n", c.item));
        let one: Vec<String> = c.verbs.iter().map(|(v, a)| format!("{v}(args: {a}): Promise<any>")).collect();
        let all: Vec<String> =
            c.verbs.iter().map(|(v, a)| format!("{v}(args?: {a}): Promise<Envelope<{item}>>")).collect();
        let per: Vec<String> =
            accounts.iter().map(|p| format!("{}: {{ {} }}", json!(p.account), one.join("; "))).collect();
        out.push_str(&format!(
            "declare const {}: {{ accounts: string[]; caps(account: string): string[]; all: {{ {} }}; {} }};\n",
            c.name,
            all.join("; "),
            per.join("; ")
        ));
    }
    out
}

fn capitalize(s: &str) -> String {
    let mut c = s.chars();
    c.next().map(|f| f.to_uppercase().collect::<String>() + c.as_str()).unwrap_or_default()
}

/// The TypeScript type an adapter for `c` must satisfy, calling the provider through `ns`.
/// Adapters return native ids and no `account`: the capability adds both.
pub fn adapter_type(c: &Contract, ns: &str) -> String {
    let item = format!("Omit<{}Item, \"account\">", capitalize(c.name));
    let verbs: Vec<String> = c
        .verbs
        .iter()
        .map(|(v, args)| {
            let out = match *v {
                "list" | "find" => format!("Array<{item}>"),
                "get" | "create" | "update" => item.clone(),
                _ => "any".into(),
            };
            format!("{v}?(args: {args}, up: typeof {ns}): Promise<{out}>")
        })
        .collect();
    format!("{{ {} }}", verbs.join("; "))
}

/// Catalog view of the providers: capability, account, plugin and supported verbs (static).
pub fn summary(registry: &Registry, ws: &str) -> Value {
    json!(
        registry
            .entries_in(ws)
            .iter()
            .flat_map(|e| e
                .provides
                .iter()
                .map(move |p| json!({"capability": p.capability, "account": p.account, "plugin": e.name})))
            .collect::<Vec<_>>()
    )
}
