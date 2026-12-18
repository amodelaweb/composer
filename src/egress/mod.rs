//! Egress: the one way plugins reach the network. Each plugin's child processes run in a jail
//! (gVisor, bubblewrap or macOS Seatbelt, see [`jail`]) whose only way out is this proxy, and
//! its in-process HTTP clients use the proxy too. The proxy lets a connection through only if
//! the plugin's `network:` list names the host; a plugin without a list is in learn mode: any
//! public host is allowed and recorded, so the admin page can suggest the list. Private
//! addresses (loopback, LAN, link-local, CGNAT) are refused unless a list names them, and then
//! only when the list was set by a full manager (or kept in git): a list an approver set never
//! reaches them, whatever it names or DNS says.

pub mod jail;
mod proxy;

use std::{
    collections::{BTreeMap, HashMap},
    ffi::OsString,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{Arc, OnceLock, RwLock},
};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::memory::{Item, MemoryStore};

/// Where observed hosts are kept: `<plugin>/<host>:<port>`.
const NS: &str = "_egress";

/// A manifest's `upstream.network`: the hosts its plugin may reach, `none`, or `learn`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum NetworkSpec {
    Hosts(Vec<String>),
    Word(String),
}

impl NetworkSpec {
    pub fn check(&self) -> Result<(), String> {
        match self {
            Self::Word(w) if w == "none" || w == "learn" => Ok(()),
            Self::Word(w) => Err(format!("network: {w:?} is not a list of hosts, `none` or `learn`")),
            Self::Hosts(hosts) => hosts.iter().try_for_each(|h| Pattern::parse(h).map(|_| ())),
        }
    }
}

/// One entry of a list: `api.example.com`, `*.example.com` (any subdomain) or either with
/// `:port`. Without a port it allows 80 and 443.
#[derive(Debug, Clone, PartialEq)]
pub struct Pattern {
    host: String,
    port: Option<u16>,
}

impl Pattern {
    pub fn parse(s: &str) -> Result<Self, String> {
        let s = s.trim().to_ascii_lowercase();
        let (host, port) = match s.rsplit_once(':') {
            Some((h, p)) if !h.contains(':') => {
                (h.to_string(), Some(p.parse::<u16>().map_err(|_| format!("network: bad port in {s:?}"))?))
            }
            _ => (s.clone(), None),
        };
        let name = host.strip_prefix("*.").unwrap_or(&host);
        let ok = !name.is_empty()
            && name.split('.').all(|l| !l.is_empty() && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'));
        if !ok {
            return Err(format!("network: {s:?} is not a host name (like api.example.com or *.example.com)"));
        }
        Ok(Self { host, port })
    }

    /// Names that mean the Composer's own network: IP literals, `localhost`, `*.local` and kin.
    fn lan_name(&self) -> bool {
        let h = self.host.strip_prefix("*.").unwrap_or(&self.host);
        h.parse::<IpAddr>().is_ok()
            || h.split('.').all(|l| l.chars().all(|c| c.is_ascii_digit()))
            || ["localhost", "local", "internal", "lan", "home", "localdomain", "arpa"]
                .iter()
                .any(|t| h == *t || h.ends_with(&format!(".{t}")))
    }

    fn matches(&self, host: &str, port: u16) -> bool {
        let host_ok = match self.host.strip_prefix("*.") {
            Some(domain) => host.ends_with(&format!(".{domain}")),
            None => host == self.host,
        };
        host_ok && self.port.map_or(port == 80 || port == 443, |p| p == port)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Policy {
    /// Any public host, recorded.
    Learn,
    /// Only these hosts (private ones included, when named).
    Allow(Vec<Pattern>),
}

impl Policy {
    /// The policy a manifest declares; `None` falls back to the deployment's default.
    pub fn of(spec: Option<&NetworkSpec>) -> Self {
        match spec {
            Some(NetworkSpec::Word(w)) if w == "learn" => Self::Learn,
            Some(NetworkSpec::Word(_)) => Self::Allow(vec![]),
            Some(NetworkSpec::Hosts(h)) => Self::Allow(h.iter().filter_map(|h| Pattern::parse(h).ok()).collect()),
            None if default_denies() => Self::Allow(vec![]),
            None => Self::Learn,
        }
    }

    /// Whether a connection to `host:port`, which resolves to `addrs`, may go through. Only a
    /// server whose list a full manager set (`lan`) may reach a private address, and then only a
    /// listed one.
    pub fn decide(&self, lan: bool, host: &str, port: u16, addrs: &[IpAddr]) -> Result<(), String> {
        let private_addr = addrs.iter().any(|a| private(*a));
        match self {
            Self::Allow(list) if list.is_empty() => Err("this plugin has no network".into()),
            Self::Allow(list) if !list.iter().any(|p| p.matches(host, port)) => {
                Err(format!("{host}:{port} is not in this plugin's network list"))
            }
            Self::Allow(_) | Self::Learn if private_addr && !lan => {
                Err(format!("{host} is a private address; an administrator must allow the host first"))
            }
            Self::Learn if private_addr => {
                Err(format!("{host} is a private address; name it under network: to allow it"))
            }
            _ => Ok(()),
        }
    }

    /// Whether a `network:` list names a private host (an IP, `localhost`, `*.local`...).
    pub fn names_lan(spec: &NetworkSpec) -> Option<String> {
        let NetworkSpec::Hosts(hosts) = spec else { return None };
        hosts.iter().find(|h| Pattern::parse(h).is_ok_and(|p| p.lan_name())).cloned()
    }
}

/// `COMPOSER_NETWORK_DEFAULT=deny` gives plugins without a `network:` list no network.
fn default_denies() -> bool {
    std::env::var("COMPOSER_NETWORK_DEFAULT").is_ok_and(|v| v == "deny")
}

/// Loopback, private, link-local, CGNAT (Tailscale and Ziti live there), unique-local and
/// unspecified addresses: the Composer's own machine and network.
pub fn private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || (a == 100 && (64..128).contains(&b))
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return private(IpAddr::V4(v4));
            }
            let first = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (first & 0xfe00) == 0xfc00
                || (first & 0xffc0) == 0xfe80
        }
    }
}

/// One host a plugin reached or tried to.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Seen {
    pub count: u64,
    pub denied: u64,
    pub last: u64,
    /// Why the last refused attempt was refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// The proxy, the jail and what each plugin may reach. One per server.
pub struct Egress {
    store: Option<Arc<dyn MemoryStore>>,
    jail: jail::Jail,
    /// Where each plugin's socket lives (Linux jails): `<dir>/<plugin>/s`.
    sockets: PathBuf,
    /// The TCP listener for in-process clients and Seatbelt children: 127.0.0.1:port.
    port: u16,
    /// Proxy password -> plugin, for clients on the TCP listener.
    tokens: RwLock<HashMap<String, String>>,
    /// Each plugin's policy and whether a full manager set its list (so it may reach private addresses).
    policies: RwLock<HashMap<String, (Policy, bool)>>,
    /// Paths a plugin's children must not see: the store and the other plugins' homes.
    hidden: Vec<PathBuf>,
    /// How jails start the forwarder: `<this binary> egress-shim`.
    shim: Vec<OsString>,
}

static CURRENT: OnceLock<Arc<Egress>> = OnceLock::new();

/// The server's egress, once [`Egress::start`] ran; CLI commands and tests have none.
pub fn current() -> Option<Arc<Egress>> {
    CURRENT.get().cloned()
}

/// How plugin `name` reaches the network: through the server's egress if it runs, else open.
/// `home` and `folder` (its files in git) stay visible to its children; `image`, when the
/// server has one, is the root they run on.
pub fn net_for(
    name: &str,
    spec: Option<&NetworkSpec>,
    home: Option<&Path>,
    folder: Option<&Path>,
    image: Option<&crate::images::Image>,
    lan: bool,
) -> std::io::Result<composer_sdk::Net> {
    match current() {
        Some(e) => e.net(name, (Policy::of(spec), lan), home, folder, image),
        None if image.is_some() => Err(std::io::Error::other("a server with an image runs only on a Composer server")),
        None => Ok(composer_sdk::Net::open()),
    }
}

/// Applies a changed server's policy and trust to the connections it already has, at once: a
/// server that just lost trust must not keep its old reach until it reconnects.
pub fn refresh(name: &str, spec: Option<&NetworkSpec>, lan: bool) {
    if let Some(e) = current() {
        e.update(name, (Policy::of(spec), lan));
    }
}

impl Egress {
    /// Starts the proxy and makes it the server's egress. `hidden` are paths plugin children
    /// must not see.
    pub async fn start(
        store: Option<Arc<dyn MemoryStore>>,
        jail: jail::Jail,
        hidden: Vec<PathBuf>,
    ) -> anyhow::Result<Arc<Self>> {
        let shim = vec![std::env::current_exe()?.into(), "egress-shim".into()];
        let egress = Self::new(store, jail, hidden, shim).await?;
        let _ = CURRENT.set(egress.clone());
        Ok(egress)
    }

    /// A running proxy that is not the server's egress (tests).
    async fn new(
        store: Option<Arc<dyn MemoryStore>>,
        jail: jail::Jail,
        hidden: Vec<PathBuf>,
        shim: Vec<OsString>,
    ) -> anyhow::Result<Arc<Self>> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let egress = Arc::new(Self {
            store,
            jail,
            sockets: jail::socket_root()?,
            port: listener.local_addr()?.port(),
            tokens: RwLock::default(),
            policies: RwLock::default(),
            hidden,
            shim,
        });
        tokio::spawn(proxy::serve_tcp(listener, egress.clone()));
        Ok(egress)
    }

    /// Registers `plugin`'s policy and returns its jail, proxy settings and HTTP client.
    pub fn net(
        self: &Arc<Self>,
        plugin: &str,
        policy: (Policy, bool),
        home: Option<&Path>,
        folder: Option<&Path>,
        image: Option<&crate::images::Image>,
    ) -> std::io::Result<composer_sdk::Net> {
        if image.is_some() && !self.jail.runs_images() {
            return Err(std::io::Error::other(format!(
                "{plugin} runs on its own image, which needs the gVisor jail (this server uses {})",
                self.jail.name()
            )));
        }
        self.policies.write().expect("policies lock").insert(plugin.to_string(), policy);
        let token = self.token(plugin);
        let tcp = format!("http://{plugin}:{token}@127.0.0.1:{}", self.port);
        let http = reqwest::Client::builder()
            .proxy(reqwest::Proxy::all(&tcp).map_err(std::io::Error::other)?)
            .build()
            .map_err(std::io::Error::other)?;
        let dir = self.sockets.join(plugin);
        std::fs::create_dir_all(&dir)?;
        // Linux jails reach the proxy through a socket of the plugin's own, forwarded to a port
        // inside the jail; Seatbelt children use the TCP listener with the plugin's password.
        let proxy_url = if self.jail.uses_socket() {
            self.listen(plugin, &dir)?;
            format!("http://127.0.0.1:{}", jail::SHIM_PORT)
        } else {
            tcp
        };
        let prefix = self.jail.prefix(&jail::Inside {
            shim: &self.shim,
            dir: &dir,
            home,
            folder,
            hidden: &self.hidden,
            sockets: &self.sockets,
            port: self.port,
            root: image.map(|i| (i.rootfs.as_path(), i.workdir.as_deref().map(Path::new))),
        });
        // Out of the Composer's folder, which the jail hides: the plugin's home, else /tmp.
        let cwd = Some(
            home.map_or_else(|| PathBuf::from("/tmp"), |h| std::path::absolute(h).unwrap_or_else(|_| h.to_path_buf())),
        );
        let mut env = proxy_env(&proxy_url);
        if let Some(workdir) = image.and_then(|i| i.workdir.as_deref()) {
            env.push((jail::SHIM_CWD.into(), workdir.into()));
        }
        Ok(composer_sdk::Net { prefix, env, http, cwd })
    }

    /// Replaces the policy of a plugin that already has one.
    fn update(&self, plugin: &str, policy: (Policy, bool)) {
        if let Some(slot) = self.policies.write().expect("policies lock").get_mut(plugin) {
            *slot = policy;
        }
    }

    fn token(&self, plugin: &str) -> String {
        let mut tokens = self.tokens.write().expect("tokens lock");
        if let Some((t, _)) = tokens.iter().find(|(_, p)| *p == plugin) {
            return t.clone();
        }
        let t = crate::registry::oauth::random_hex().unwrap_or_else(|_| format!("{:x}", now()));
        tokens.insert(t.clone(), plugin.to_string());
        t
    }

    /// The plugin's own socket (`<dir>/s`), listening for its jailed children.
    fn listen(self: &Arc<Self>, plugin: &str, dir: &Path) -> std::io::Result<()> {
        let path = dir.join("s");
        if !path.exists() {
            let listener = tokio::net::UnixListener::bind(&path)?;
            tokio::spawn(proxy::serve_unix(listener, self.clone(), plugin.to_string()));
        }
        Ok(())
    }

    fn plugin_of(&self, password: &str) -> Option<String> {
        self.tokens.read().expect("tokens lock").get(password).cloned()
    }

    fn policy_of(&self, plugin: &str) -> (Policy, bool) {
        self.policies.read().expect("policies lock").get(plugin).cloned().unwrap_or((Policy::Allow(vec![]), false))
    }

    /// Notes that `plugin` reached (or was refused) `host:port`.
    fn record(&self, plugin: &str, host: &str, port: u16, refused: Option<&str>) {
        let Some(store) = &self.store else { return };
        let key = format!("{plugin}/{host}:{port}");
        let mut seen: Seen =
            store.get(NS, &key).ok().flatten().and_then(|i| serde_json::from_value(i.value).ok()).unwrap_or_default();
        seen.count += 1;
        seen.last = now();
        if let Some(why) = refused {
            seen.denied += 1;
            seen.reason = Some(why.to_string());
        }
        let item = Item {
            ns: NS.into(),
            key: key.clone(),
            value: serde_json::to_value(&seen).unwrap_or(Value::Null),
            by: "composer".into(),
            updated_at: seen.last,
        };
        if let Err(e) = store.put(&item) {
            tracing::warn!("egress: cannot record {key}: {e}");
        }
    }
}

/// What `plugin` reached, by `host:port`.
pub fn observed(store: &dyn MemoryStore, plugin: &str) -> BTreeMap<String, Seen> {
    let prefix = format!("{plugin}/");
    store
        .list(NS, &prefix, 1000)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|i| {
            let host = i.key.strip_prefix(&prefix)?.to_string();
            Some((host, serde_json::from_value(i.value).ok()?))
        })
        .collect()
}

/// The `network:` list that allows what `plugin` reached without being refused: hosts on 80
/// and 443 by name, other ports spelled out.
pub fn suggest(seen: &BTreeMap<String, Seen>, lan: bool) -> Vec<String> {
    let mut out: Vec<String> = seen
        .iter()
        .filter(|(hp, s)| {
            s.count > s.denied
                && (lan || hp.rsplit_once(':').is_none_or(|(h, _)| !Pattern { host: h.into(), port: None }.lan_name()))
        })
        .map(|(hp, _)| match hp.rsplit_once(':') {
            Some((h, "80" | "443")) => h.to_string(),
            _ => hp.clone(),
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

/// A summary for the admin page: the policy in force, what was seen and the suggested list.
pub fn report(store: &dyn MemoryStore, plugin: &str, spec: Option<&NetworkSpec>, lan: bool) -> Value {
    let seen = observed(store, plugin);
    let mode = match Policy::of(spec) {
        Policy::Learn => "learn",
        Policy::Allow(l) if l.is_empty() => "none",
        Policy::Allow(_) => "list",
    };
    json!({"mode": mode, "network": spec, "seen": seen, "suggested": suggest(&seen, lan), "lan": lan})
}

/// Proxy settings every child gets; Node needs `NODE_USE_ENV_PROXY` to honour them.
fn proxy_env(url: &str) -> Vec<(String, OsString)> {
    let mut env: Vec<(String, OsString)> =
        ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"]
            .into_iter()
            .map(|k| (k.to_string(), url.into()))
            .collect();
    env.extend(
        [("NO_PROXY", ""), ("no_proxy", ""), ("NODE_USE_ENV_PROXY", "1")].map(|(k, v)| (k.to_string(), v.into())),
    );
    env
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

#[cfg(test)]
mod tests;
