//! Front door authentication: named static tokens and any number of OIDC providers
//! (Authentik, Keycloak, any OpenID issuer). Every caller becomes a `Principal` acting in one
//! workspace, with the Composer scopes it holds there; tools and routes check them.
//!
//! Scopes come from two places. Token scopes and OIDC grants apply to the `default`
//! workspace, as before workspaces existed. Memberships in `workspaces` give a role in a named
//! workspace to a user, a group (a value of the provider's scopes claim) or a token.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    time::{Duration, Instant},
};

use anyhow::{Context as _, bail};
use base64::Engine as _;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, jwk::JwkSet};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// What a caller may do. `search`: the catalog. `execute`: run code and scripts.
/// `approve`: decide pending writes.
pub const SCOPES: [&str; 3] = ["search", "execute", "approve"];

const JWKS_TTL: Duration = Duration::from_secs(600);
/// A token naming an unknown key refetches the key set, at most this often.
const JWKS_REFETCH: Duration = Duration::from_secs(60);
const LEEWAY_SECS: u64 = 60;

/// The workspace `/mcp` serves, and the one data from before workspaces belongs to.
pub const DEFAULT_WORKSPACE: &str = "default";

#[derive(Debug, Clone)]
pub struct Principal {
    /// `token:<name>` or `<provider>:<user>`.
    pub name: String,
    /// Values of the provider's scopes claim; memberships match on them.
    pub groups: BTreeSet<String>,
    /// Other names a `user` membership may give: `<provider>:<sub>`, and `<provider>:<email>`
    /// when the provider verified it, so a person is added before they first sign in.
    pub aliases: BTreeSet<String>,
    /// The workspace this request acts in.
    pub workspace: String,
    /// What it may do there.
    pub scopes: BTreeSet<String>,
    /// The provider's `email` claim, for the admin page's avatar only.
    pub email: Option<String>,
}

/// A workspace name from a person's: the part after the provider (`authentik:caro` -> `caro`),
/// in lowercase letters, digits and `-`, starting with a letter; short enough for a suffix.
fn home_name(principal: &str) -> String {
    let user = principal.split_once(':').map_or(principal, |(_, u)| u).to_ascii_lowercase();
    let dashed: String =
        user.chars().map(|c| if c.is_ascii_lowercase() || c.is_ascii_digit() { c } else { '-' }).collect();
    let words: Vec<&str> = dashed.split('-').filter(|w| !w.is_empty()).collect();
    let name = words.join("-");
    let name = name.trim_start_matches(|c: char| !c.is_ascii_lowercase());
    let mut name: String = name.chars().take(34).collect();
    name.truncate(name.trim_end_matches('-').len());
    if name.is_empty() { "home".into() } else { name }
}

/// Lowercase letters, digits and `-`, starting with a letter, at most 40.
pub fn valid_workspace(name: &str) -> bool {
    name.len() <= 40
        && name.starts_with(|c: char| c.is_ascii_lowercase())
        && name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Viewer,
    Runner,
    Approver,
}

impl Role {
    fn scopes(self) -> &'static [&'static str] {
        match self {
            Role::Viewer => &["search"],
            Role::Runner => &["search", "execute"],
            Role::Approver => &["search", "execute", "approve"],
        }
    }
}

/// One of `user` (`<provider>:<user>`), `group` or `token` (a token's name), and its role.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Member {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    pub role: Role,
}

/// `user`, `group` or `token`: exactly one names who an entry covers.
fn names_principal(user: &Option<String>, group: &Option<String>, token: &Option<String>, p: &Principal) -> bool {
    match (user, group, token) {
        (Some(u), None, None) => &p.name == u || p.aliases.contains(u),
        (None, Some(g), None) => p.groups.contains(g),
        (None, None, Some(t)) => p.name.strip_prefix("token:") == Some(t.as_str()),
        _ => false,
    }
}

impl Member {
    fn matches(&self, p: &Principal) -> bool {
        names_principal(&self.user, &self.group, &self.token, p)
    }

    /// The same person, group or token, whatever the role.
    pub fn same_ident(&self, other: &Member) -> bool {
        (&self.user, &self.group, &self.token) == (&other.user, &other.group, &other.token)
    }

    fn check(&self) -> Result<(), String> {
        if [&self.user, &self.group, &self.token].iter().filter(|x| x.as_ref().is_some_and(|v| !v.is_empty())).count()
            != 1
        {
            return Err("a member names exactly one of user, group or token".into());
        }
        Ok(())
    }
}

/// An organization admin: manages workspaces and their members from the admin page.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OrgAdmin {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
}

/// Store namespace of the memberships set in the admin page, by workspace name.
const WORKSPACES_NS: &str = "_workspaces";
/// Store namespace of workspace display names set in the admin page, by workspace name.
const TITLES_NS: &str = "_workspace_titles";
/// Store namespace of the people who signed in, by principal name.
const PEOPLE_NS: &str = "_people";
/// The people given a workspace of their own, by principal name: once each, ever.
const HOMES_NS: &str = "_homes";
/// Workspaces deleted in the admin page: their data stays, so their names are never a new home.
const TOMBSTONES_NS: &str = "_workspace_tombstones";
/// How often a person's last-seen time is written, at most.
const SEEN_EVERY: Duration = Duration::from_secs(3600);

#[derive(Debug, Default, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceConfig {
    #[serde(default)]
    pub members: Vec<Member>,
}

impl Principal {
    pub fn can(&self, scope: &str) -> bool {
        self.scopes.contains(scope)
    }
}

/// `auth.yaml` in the private repo.
#[derive(Debug, Default, Deserialize)]
pub struct AuthConfig {
    /// Public base URL of this Composer, e.g. `https://composer.example.com`. Used for the
    /// protected-resource metadata and as the default token audience (`<resource>/mcp`).
    pub resource: Option<String>,
    #[serde(default)]
    pub tokens: Vec<TokenEntry>,
    #[serde(default)]
    pub oidc: Vec<OidcConfig>,
    /// Sign-in through one of the `oidc` providers: for the admin page, and for MCP clients,
    /// which then need only this server's URL (it registers them and issues their tokens).
    pub login: Option<Login>,
    /// Workspaces besides `default` (which always exists), and who may act in each.
    #[serde(default)]
    pub workspaces: BTreeMap<String, WorkspaceConfig>,
    /// Organization admins: they manage every workspace and its members in the admin page.
    #[serde(default)]
    pub admins: Vec<OrgAdmin>,
}

/// People sign in with the authorization-code flow at the provider; the access token that comes
/// back is checked like any bearer token, and its scopes are what the person gets.
#[derive(Debug, Clone, Deserialize)]
pub struct Login {
    /// Name of an `oidc` provider.
    pub provider: String,
    pub client_id: String,
    /// Environment variable (or stored secret) holding the client secret; none for a public client.
    pub client_secret_env: Option<String>,
    #[serde(default = "default_login_scopes")]
    pub scopes: Vec<String>,
    /// Where MCP clients that register themselves may be sent back to. Loopback addresses
    /// (`http://localhost:<port>/…`, `http://127.0.0.1:<port>/…`) are always allowed.
    #[serde(default = "default_client_redirects")]
    pub client_redirects: Vec<String>,
}

fn default_login_scopes() -> Vec<String> {
    ["openid", "profile", "email"].map(String::from).to_vec()
}

fn default_client_redirects() -> Vec<String> {
    ["https://claude.ai/api/mcp/auth_callback", "https://claude.com/api/mcp/auth_callback"].map(String::from).to_vec()
}

#[derive(Debug, Deserialize)]
pub struct TokenEntry {
    pub name: String,
    /// `sha256:<hex>` of the token; the token itself is never stored.
    pub hash: String,
    pub scopes: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct OidcConfig {
    pub name: String,
    /// Exactly as the provider's discovery document states it.
    pub issuer: String,
    /// Accepted `aud` values. Defaults to `<resource>/mcp`.
    #[serde(default)]
    pub audience: Vec<String>,
    /// Claim holding scopes or groups: a space-separated string or an array.
    #[serde(default = "default_scopes_claim")]
    pub scopes_claim: String,
    /// Claim value -> Composer scopes, e.g. `composer-admins: [search, execute, approve]`.
    /// Values `composer:<scope>` map to that scope without an entry.
    #[serde(default)]
    pub grants: BTreeMap<String, Vec<String>>,
    /// Scopes every valid token from this provider gets.
    #[serde(default)]
    pub default_scopes: Vec<String>,
}

fn default_scopes_claim() -> String {
    "scope".into()
}

struct Provider {
    cfg: OidcConfig,
    audience: Vec<String>,
    keys: tokio::sync::RwLock<Option<(JwkSet, Instant)>>,
}

pub struct Auth {
    resource: Option<String>,
    /// The admin login and its provider's issuer.
    login: Option<(Login, String)>,
    tokens: Vec<(String, [u8; 32], BTreeSet<String>)>,
    providers: Vec<Provider>,
    http: reqwest::Client,
    /// Tokens this server issued to MCP clients (set once the store is open).
    issuer: std::sync::OnceLock<std::sync::Arc<crate::issuer::Issuer>>,
    /// Workspaces and members from auth.yaml: fixed while the server runs.
    workspaces: BTreeMap<String, Vec<Member>>,
    /// Workspaces and members added in the admin page, on top of auth.yaml's.
    stored: std::sync::RwLock<BTreeMap<String, Vec<Member>>>,
    /// Display names set in the admin page; the workspace name stays its key everywhere.
    titles: std::sync::RwLock<BTreeMap<String, String>>,
    store: std::sync::OnceLock<std::sync::Arc<dyn crate::memory::MemoryStore>>,
    admins: Vec<OrgAdmin>,
    /// When each person's last-seen time was last written.
    seen: std::sync::Mutex<std::collections::HashMap<String, Instant>>,
    /// Whether anything outside auth (a server's grant, a workspace value, scripts, triggers,
    /// tags, flows) names a workspace: such a name is never handed out as someone's home.
    in_use: std::sync::OnceLock<InUse>,
}

/// See `Auth::set_in_use`.
pub type InUse = Box<dyn Fn(&str) -> bool + Send + Sync>;

fn scopes(list: &[String], context: &str) -> anyhow::Result<BTreeSet<String>> {
    for s in list {
        if !SCOPES.contains(&s.as_str()) {
            bail!("{context}: unknown scope {s:?}; scopes are {}", SCOPES.join(", "));
        }
    }
    Ok(list.iter().cloned().collect())
}

pub fn hash_token(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

/// Gravatar image for `email`: an identicon when Gravatar has none.
pub fn avatar(email: &str) -> String {
    let hash = hex::encode(Sha256::digest(email.trim().to_lowercase().as_bytes()));
    format!("https://www.gravatar.com/avatar/{hash}?d=identicon&s=64")
}

impl Auth {
    /// Reads `auth.yaml` if present. The legacy env tokens become the entries `dev`
    /// (search, execute) and `approver` (approve).
    pub fn load(path: &Path, dev: Option<String>, approver: Option<String>) -> anyhow::Result<Self> {
        let config: AuthConfig = match std::fs::read_to_string(path) {
            Ok(text) => serde_norway::from_str(&text).with_context(|| format!("parsing {}", path.display()))?,
            Err(_) => AuthConfig::default(),
        };
        Self::from_config(config, dev, approver)
    }

    pub fn from_config(config: AuthConfig, dev: Option<String>, approver: Option<String>) -> anyhow::Result<Self> {
        if let (Some(d), Some(a)) = (&dev, &approver)
            && d == a
        {
            bail!("COMPOSER_APPROVER_TOKEN must differ from COMPOSER_DEV_TOKEN");
        }
        let mut tokens = Vec::new();
        for t in &config.tokens {
            let hex = t
                .hash
                .strip_prefix("sha256:")
                .with_context(|| format!("token {}: hash must start with sha256:", t.name))?;
            let bytes: [u8; 32] = hex::decode(hex)
                .ok()
                .and_then(|b| b.try_into().ok())
                .with_context(|| format!("token {}: bad hash", t.name))?;
            tokens.push((t.name.clone(), bytes, scopes(&t.scopes, &format!("token {}", t.name))?));
        }
        let legacy = [(dev, "dev", vec!["search", "execute"]), (approver, "approver", vec!["approve"])];
        for (secret, name, granted) in legacy {
            if let Some(secret) = secret {
                tokens.push((name.to_string(), hash_token(&secret), granted.into_iter().map(String::from).collect()));
            }
        }
        let resource = config.resource.map(|r| r.trim_end_matches('/').to_string());
        let mut providers = Vec::new();
        for p in config.oidc {
            for s in p.grants.values().chain(std::iter::once(&p.default_scopes)) {
                scopes(s, &format!("oidc {}", p.name))?;
            }
            let audience = if p.audience.is_empty() {
                vec![format!(
                    "{}/mcp",
                    resource
                        .as_deref()
                        .with_context(|| format!("oidc {}: set `audience`, or `resource` to default it", p.name))?
                )]
            } else {
                p.audience.clone()
            };
            providers.push(Provider { audience, cfg: p, keys: tokio::sync::RwLock::new(None) });
        }
        let login = match config.login {
            Some(l) => {
                let p = providers
                    .iter()
                    .find(|p| p.cfg.name == l.provider)
                    .with_context(|| format!("login: no oidc provider named {}", l.provider))?;
                if resource.is_none() {
                    bail!("login needs `resource`, the public URL its redirect goes to");
                }
                let issuer = p.cfg.issuer.clone();
                Some((l, issuer))
            }
            None => None,
        };
        if tokens.is_empty() && providers.is_empty() {
            bail!("no authentication configured: add tokens or oidc providers to auth.yaml, or set COMPOSER_DEV_TOKEN");
        }
        let mut workspaces = BTreeMap::from([(DEFAULT_WORKSPACE.to_string(), vec![])]);
        for (name, w) in config.workspaces {
            if !valid_workspace(&name) {
                bail!("workspace {name:?}: use lowercase letters, digits and -, starting with a letter");
            }
            for m in &w.members {
                m.check().map_err(|e| anyhow::anyhow!("workspace {name}: {e}"))?;
            }
            workspaces.insert(name, w.members);
        }
        Ok(Self {
            resource,
            login,
            tokens,
            providers,
            http: reqwest::Client::new(),
            issuer: Default::default(),
            workspaces,
            stored: Default::default(),
            titles: Default::default(),
            store: Default::default(),
            seen: Default::default(),
            in_use: Default::default(),
            admins: {
                for a in &config.admins {
                    if [&a.user, &a.group, &a.token].iter().filter(|x| x.is_some()).count() != 1 {
                        bail!("admins: each names exactly one of user, group or token");
                    }
                }
                config.admins
            },
        })
    }

    /// Who `bearer` is, with its token scopes and grants (those of `default`), before any
    /// workspace is chosen.
    pub async fn identify(&self, bearer: &str) -> Result<Principal, String> {
        let who = self.identify_bearer(bearer).await?;
        self.saw(&who);
        self.give_home(&who);
        Ok(who)
    }

    /// A person from a provider who holds no role in any workspace gets one of their own, named
    /// after them, where they approve: each person runs their own servers. Static tokens never
    /// do. The check and the creation hold one lock, so two sign-ins at once make one.
    /// Once: a person removed from every workspace later gets no new one.
    fn give_home(&self, who: &Principal) {
        let Some(store) = self.store.get() else { return };
        let had_one =
            |s: &std::sync::Arc<dyn crate::memory::MemoryStore>| s.get(HOMES_NS, &who.name).ok().flatten().is_some();
        if who.name.starts_with("token:") || had_one(store) || !self.workspaces_of(who).is_empty() {
            return;
        }
        let mut stored = self.stored.write().expect("workspaces lock");
        let holds_role = |w: &String, members: &Vec<Member>| {
            (w == DEFAULT_WORKSPACE && !who.scopes.is_empty()) || members.iter().any(|m| m.matches(who))
        };
        if had_one(store) || self.workspaces.iter().chain(stored.iter()).any(|(w, m)| holds_role(w, m)) {
            return;
        }
        let base = home_name(&who.name);
        // A name anything still refers to (a deleted workspace's data, a server granted it in
        // git) would hand that to them: taken too.
        let taken = |n: &str| {
            self.workspaces.contains_key(n)
                || stored.contains_key(n)
                || store.get(TOMBSTONES_NS, n).ok().flatten().is_some()
                || self.in_use.get().is_some_and(|used| used(n))
        };
        let Some(name) = std::iter::once(base.clone()).chain((2..).map(|i| format!("{base}-{i}"))).find(|n| !taken(n))
        else {
            return;
        };
        let members = vec![Member { user: Some(who.name.clone()), group: None, token: None, role: Role::Approver }];
        let home = crate::memory::Item {
            ns: HOMES_NS.into(),
            key: who.name.clone(),
            value: json!({"workspace": name}),
            by: "composer".into(),
            updated_at: crate::memory::now_ms(),
        };
        match store.put(&home).and_then(|()| self.persist(&name, Some(&members), &who.name)) {
            Ok(()) => {
                tracing::info!("{} signed in with no workspace: made {name}, where they approve", who.name);
                stored.insert(name, members);
            }
            Err(e) => tracing::warn!("making a workspace for {}: {e}", who.name),
        }
    }

    /// Tells `give_home` which workspace names the rest of the Composer still refers to.
    pub fn set_in_use(&self, used: InUse) {
        let _ = self.in_use.set(used);
    }

    async fn identify_bearer(&self, bearer: &str) -> Result<Principal, String> {
        if bearer.starts_with(crate::issuer::ACCESS_PREFIX) {
            return self.issuer.get().ok_or("no token issuer")?.verify(bearer);
        }
        // A JWT whose issuer is a configured provider is verified by that provider only.
        if let Some(iss) = unverified_issuer(bearer)
            && let Some(p) = self.providers.iter().find(|p| p.cfg.issuer == iss)
        {
            return p.verify(bearer, &self.http).await;
        }
        let hash = hash_token(bearer);
        // Compare every entry in full so timing does not reveal which one matched.
        let mut found = None;
        for (name, h, scopes) in &self.tokens {
            let same = h.iter().zip(hash.iter()).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0;
            if same {
                found = Some(Principal {
                    name: format!("token:{name}"),
                    groups: BTreeSet::new(),
                    aliases: BTreeSet::new(),
                    workspace: DEFAULT_WORKSPACE.into(),
                    scopes: scopes.clone(),
                    email: None,
                });
            }
        }
        found.ok_or_else(|| "invalid token".into())
    }

    /// `who` acting in `workspace`: its scopes there. None for a workspace that does not exist.
    pub fn resolve(&self, who: &Principal, workspace: &str) -> Option<Principal> {
        let members = self.members(workspace)?;
        let mut scopes = if workspace == DEFAULT_WORKSPACE { who.scopes.clone() } else { BTreeSet::new() };
        for m in members.iter().filter(|m| m.matches(who)) {
            scopes.extend(m.role.scopes().iter().map(|s| s.to_string()));
        }
        Some(Principal { workspace: workspace.into(), scopes, ..who.clone() })
    }

    /// The workspace made for `who` when they first signed in (`santi` for `authentik:santi`,
    /// `santi-2` if that name was taken), if they still hold a role in it.
    pub fn home_of(&self, who: &Principal) -> Option<String> {
        let base = home_name(&who.name);
        let numbered = |w: &str| w.strip_prefix(&format!("{base}-")).is_some_and(|n| n.parse::<u32>().is_ok());
        self.workspaces_of(who).into_iter().find(|w| *w == base || numbered(w))
    }

    /// Workspaces where `who` holds any scope.
    pub fn workspaces_of(&self, who: &Principal) -> Vec<String> {
        self.workspace_names()
            .into_iter()
            .filter(|w| self.resolve(who, w).is_some_and(|p| !p.scopes.is_empty()))
            .collect()
    }

    /// Every workspace: auth.yaml's and the admin page's.
    pub fn workspace_names(&self) -> Vec<String> {
        let stored = self.stored.read().expect("workspaces lock");
        self.workspaces.keys().chain(stored.keys()).cloned().collect::<BTreeSet<_>>().into_iter().collect()
    }

    /// The members of `workspace`, auth.yaml's first; None if it does not exist.
    pub fn members(&self, workspace: &str) -> Option<Vec<Member>> {
        let stored = self.stored.read().expect("workspaces lock");
        let (fixed, added) = (self.workspaces.get(workspace), stored.get(workspace));
        if fixed.is_none() && added.is_none() {
            return None;
        }
        Some(fixed.into_iter().chain(added).flatten().cloned().collect())
    }

    /// Whether `member` of `workspace` comes from auth.yaml, which only a file change alters.
    pub fn in_config(&self, workspace: &str, member: &Member) -> bool {
        self.workspaces.get(workspace).is_some_and(|ms| ms.contains(member))
    }

    /// Whether `workspace` is declared in auth.yaml (or is `default`).
    pub fn workspace_in_config(&self, workspace: &str) -> bool {
        self.workspaces.contains_key(workspace)
    }

    /// An organization admin: manages workspaces and members, and the whole admin page.
    pub fn is_admin(&self, p: &Principal) -> bool {
        self.admins.iter().any(|a| names_principal(&a.user, &a.group, &a.token, p))
    }

    pub fn admins(&self) -> &[OrgAdmin] {
        &self.admins
    }

    /// Reads the memberships and people kept in `store`, and keeps later changes there.
    pub fn use_store(&self, store: std::sync::Arc<dyn crate::memory::MemoryStore>) -> anyhow::Result<()> {
        let mut stored = BTreeMap::new();
        for item in store.list(WORKSPACES_NS, "", usize::MAX).map_err(anyhow::Error::msg)? {
            let members: Vec<Member> = serde_json::from_value(item.value["members"].clone())
                .with_context(|| format!("stored workspace {}", item.key))?;
            stored.insert(item.key, members);
        }
        *self.stored.write().expect("workspaces lock") = stored;
        let titles = store.list(TITLES_NS, "", usize::MAX).map_err(anyhow::Error::msg)?;
        *self.titles.write().expect("titles lock") =
            titles.into_iter().filter_map(|i| Some((i.key, i.value["title"].as_str()?.to_string()))).collect();
        let _ = self.store.set(store);
        Ok(())
    }

    fn persist(&self, workspace: &str, members: Option<&Vec<Member>>, by: &str) -> Result<(), String> {
        let store = self.store.get().ok_or("no store: workspaces cannot be changed here")?;
        match members {
            Some(m) => store.put(&crate::memory::Item {
                ns: WORKSPACES_NS.into(),
                key: workspace.into(),
                value: json!({"members": m}),
                by: by.into(),
                updated_at: crate::memory::now_ms(),
            }),
            None => store.delete(WORKSPACES_NS, workspace).map(|_| ()),
        }
    }

    /// A new, empty workspace.
    pub fn create_workspace(&self, name: &str, by: &str) -> Result<(), String> {
        if !valid_workspace(name) {
            return Err(format!("workspace {name:?}: use lowercase letters, digits and -, starting with a letter"));
        }
        let mut stored = self.stored.write().expect("workspaces lock");
        if self.workspaces.contains_key(name) || stored.contains_key(name) {
            return Err(format!("workspace {name} exists"));
        }
        self.persist(name, Some(&vec![]), by)?;
        stored.insert(name.into(), vec![]);
        Ok(())
    }

    /// Removes a workspace made in the admin page, with its members. Its data stays stored.
    pub fn delete_workspace(&self, name: &str) -> Result<(), String> {
        if self.workspaces.contains_key(name) {
            return Err(format!("{name} is declared in auth.yaml: remove it there"));
        }
        let mut stored = self.stored.write().expect("workspaces lock");
        if !stored.contains_key(name) {
            return Err(format!("no workspace {name}"));
        }
        self.persist(name, None, "")?;
        let store = self.store.get().ok_or("no store: workspaces cannot be changed here")?;
        store.put(&crate::memory::Item {
            ns: TOMBSTONES_NS.into(),
            key: name.into(),
            value: json!({}),
            by: "admin".into(),
            updated_at: crate::memory::now_ms(),
        })?;
        stored.remove(name);
        drop(stored);
        // A workspace made again under this name starts without the old display name.
        self.rename_workspace(name, "", "")
    }

    /// The display name of `workspace`, if one was set.
    pub fn workspace_title(&self, workspace: &str) -> Option<String> {
        self.titles.read().expect("titles lock").get(workspace).cloned()
    }

    /// Sets the display name of `workspace`; empty clears it. Its name, which scripts, memory,
    /// approvals and events key on, does not change.
    pub fn rename_workspace(&self, workspace: &str, title: &str, by: &str) -> Result<(), String> {
        let title = title.trim();
        if title.chars().count() > 60 || title.chars().any(char::is_control) {
            return Err("a display name is at most 60 characters, on one line".into());
        }
        let mut titles = self.titles.write().expect("titles lock");
        if !title.is_empty() && self.members(workspace).is_none() {
            return Err(format!("no workspace {workspace}"));
        }
        let store = self.store.get().ok_or("no store: workspaces cannot be changed here")?;
        if title.is_empty() {
            store.delete(TITLES_NS, workspace)?;
            titles.remove(workspace);
        } else {
            store.put(&crate::memory::Item {
                ns: TITLES_NS.into(),
                key: workspace.into(),
                value: json!({"title": title}),
                by: by.into(),
                updated_at: crate::memory::now_ms(),
            })?;
            titles.insert(workspace.into(), title.into());
        }
        Ok(())
    }

    /// Adds `member` to `workspace`, or changes the role of the one already added here.
    pub fn add_member(&self, workspace: &str, member: Member, by: &str) -> Result<(), String> {
        member.check()?;
        let mut stored = self.stored.write().expect("workspaces lock");
        if !self.workspaces.contains_key(workspace) && !stored.contains_key(workspace) {
            return Err(format!("no workspace {workspace}"));
        }
        let mut members = stored.get(workspace).cloned().unwrap_or_default();
        members.retain(|m| !m.same_ident(&member));
        members.push(member);
        self.persist(workspace, Some(&members), by)?;
        stored.insert(workspace.into(), members);
        Ok(())
    }

    /// Removes a member added in the admin page; auth.yaml's stay.
    pub fn remove_member(&self, workspace: &str, member: &Member, by: &str) -> Result<(), String> {
        let mut stored = self.stored.write().expect("workspaces lock");
        let mut members = stored.get(workspace).cloned().unwrap_or_default();
        let before = members.len();
        members.retain(|m| !m.same_ident(member));
        if members.len() == before {
            let fixed = self.workspaces.get(workspace).is_some_and(|ms| ms.iter().any(|m| m.same_ident(member)));
            return Err(if fixed {
                "this member is declared in auth.yaml: remove it there".into()
            } else {
                "no such member".into()
            });
        }
        self.persist(workspace, Some(&members), by)?;
        stored.insert(workspace.into(), members);
        Ok(())
    }

    /// Notes that `who` signed in, at most once an hour per person.
    fn saw(&self, who: &Principal) {
        let Some(store) = self.store.get() else { return };
        {
            let mut seen = self.seen.lock().expect("seen lock");
            if seen.get(&who.name).is_some_and(|at| at.elapsed() < SEEN_EVERY) {
                return;
            }
            seen.insert(who.name.clone(), Instant::now());
        }
        let item = crate::memory::Item {
            ns: PEOPLE_NS.into(),
            key: who.name.clone(),
            // Scopes as identified: the token's or the provider's grants, which apply in `default`.
            // The avatar, not the email: the page needs nothing more.
            value: json!({
                "groups": who.groups, "aliases": who.aliases, "scopes": who.scopes,
                "avatar": who.email.as_deref().map(avatar),
            }),
            by: "composer".into(),
            updated_at: crate::memory::now_ms(),
        };
        if let Err(e) = store.put(&item) {
            tracing::warn!("noting {} signed in: {e}", who.name);
        }
    }

    /// The people who signed in: name, groups, when last seen, and their avatar. A person is
    /// rebuilt from what was kept: groups, and the scopes their token or provider grants in `default`.
    pub fn people(&self) -> Vec<(Principal, u64, Option<String>)> {
        let Some(store) = self.store.get() else { return vec![] };
        let items = store.list(PEOPLE_NS, "", usize::MAX).unwrap_or_default();
        items
            .into_iter()
            .map(|i| {
                let field = |k: &str| serde_json::from_value(i.value[k].clone()).unwrap_or_default();
                let (groups, aliases, scopes) = (field("groups"), field("aliases"), field("scopes"));
                let avatar = i.value["avatar"].as_str().map(str::to_string);
                let p = Principal {
                    name: i.key,
                    groups,
                    aliases,
                    workspace: DEFAULT_WORKSPACE.into(),
                    scopes,
                    email: None,
                };
                (p, i.updated_at, avatar)
            })
            .collect()
    }

    pub fn set_issuer(&self, issuer: std::sync::Arc<crate::issuer::Issuer>) {
        let _ = self.issuer.set(issuer);
    }

    /// `bearer` acting in `workspace`. An unknown workspace is an error; a known one where the
    /// caller holds nothing yields a principal without scopes, which every check refuses.
    pub async fn authenticate_in(&self, bearer: &str, workspace: &str) -> Result<Principal, String> {
        let who = self.identify(bearer).await?;
        self.resolve(&who, workspace).ok_or_else(|| format!("no workspace {workspace}"))
    }

    /// `bearer` in the default workspace (the admin page and tests).
    pub async fn authenticate(&self, bearer: &str) -> Result<Principal, String> {
        self.authenticate_in(bearer, DEFAULT_WORKSPACE).await
    }

    /// `bearer` in the workspace its owner works in, for a URL that names none: the sign-in
    /// decides the tenant, not the URL. `default` where they hold a role (admins, static
    /// tokens), else the home made for them, else the first workspace they hold a role in.
    pub async fn authenticate_home(&self, bearer: &str) -> Result<Principal, String> {
        let who = self.identify(bearer).await?;
        let mine = self.workspaces_of(&who);
        let home = || {
            let item = self.store.get()?.get(HOMES_NS, &who.name).ok().flatten()?;
            item.value["workspace"].as_str().map(str::to_string)
        };
        let chosen = if mine.iter().any(|w| w == DEFAULT_WORKSPACE) {
            DEFAULT_WORKSPACE.to_string()
        } else {
            home().filter(|h| mine.contains(h)).or_else(|| mine.first().cloned()).unwrap_or(DEFAULT_WORKSPACE.into())
        };
        self.resolve(&who, &chosen).ok_or_else(|| format!("no workspace {chosen}"))
    }

    pub fn login(&self) -> Option<(&Login, &str)> {
        self.login.as_ref().map(|(l, i)| (l, i.as_str()))
    }

    pub fn resource(&self) -> Option<&str> {
        self.resource.as_deref()
    }

    /// RFC 9728 protected resource metadata for the MCP endpoint, so MCP clients can find the
    /// authorization servers.
    pub fn metadata(&self) -> Value {
        json!({
            "resource": self.resource.as_ref().map(|r| format!("{r}/mcp")),
            // With a login, this server is the authorization server MCP clients use (it can
            // register them); otherwise they go to the providers directly.
            "authorization_servers": match (&self.login, &self.resource) {
                (Some(_), Some(r)) => vec![r.clone()],
                _ => self.providers.iter().map(|p| p.cfg.issuer.clone()).collect::<Vec<_>>(),
            },
            "scopes_supported": SCOPES.iter().map(|s| format!("composer:{s}")).collect::<Vec<_>>(),
            "bearer_methods_supported": ["header"],
            "resource_name": "Composer",
        })
    }

    /// Hosts the MCP endpoint answers to: loopback, plus the public host of `resource`.
    pub fn allowed_hosts(&self) -> Vec<String> {
        let mut hosts = vec!["localhost".to_string(), "127.0.0.1".to_string(), "::1".to_string()];
        if let Some(host) = self
            .resource
            .as_deref()
            .and_then(|r| reqwest::Url::parse(r).ok())
            .and_then(|u| u.host_str().map(str::to_string))
        {
            hosts.push(host);
        }
        hosts
    }

    /// `WWW-Authenticate` value for a 401.
    pub fn challenge(&self) -> String {
        match &self.resource {
            Some(r) => {
                format!(r#"Bearer error="invalid_token", resource_metadata="{r}/.well-known/oauth-protected-resource""#)
            }
            None => r#"Bearer error="invalid_token""#.into(),
        }
    }
}

/// A name as stored for `workspace`: `default` keeps bare names (data from before workspaces),
/// others get `<workspace>/`. No user-facing name may contain `/`, so the two cannot collide.
pub fn scoped(workspace: &str, name: &str) -> String {
    if workspace == DEFAULT_WORKSPACE { name.to_string() } else { format!("{workspace}/{name}") }
}

/// The `iss` of a JWT, read without verifying it, only to pick the provider that will verify.
fn unverified_issuer(token: &str) -> Option<String> {
    let payload = token.split('.').nth(1)?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(payload.trim_end_matches('=')).ok()?;
    serde_json::from_slice::<Value>(&bytes).ok()?.get("iss")?.as_str().map(str::to_string)
}

impl Provider {
    async fn verify(&self, token: &str, http: &reqwest::Client) -> Result<Principal, String> {
        let header = jsonwebtoken::decode_header(token).map_err(|e| format!("bad token header: {e}"))?;
        // Asymmetric signatures only: no `none`, no HMAC (a public key must never act as a secret).
        let asymmetric = [
            Algorithm::RS256,
            Algorithm::RS384,
            Algorithm::RS512,
            Algorithm::PS256,
            Algorithm::PS384,
            Algorithm::PS512,
            Algorithm::ES256,
            Algorithm::ES384,
            Algorithm::EdDSA,
        ];
        if !asymmetric.contains(&header.alg) {
            return Err(format!("{}: algorithm {:?} not accepted", self.cfg.name, header.alg));
        }
        let key = self.key(header.kid.as_deref(), http).await?;
        let mut v = Validation::new(header.alg);
        v.set_issuer(&[&self.cfg.issuer]);
        v.set_audience(&self.audience);
        v.leeway = LEEWAY_SECS;
        v.set_required_spec_claims(&["exp", "iss", "aud"]);
        let claims =
            jsonwebtoken::decode::<Value>(token, &key, &v).map_err(|e| format!("{}: {e}", self.cfg.name))?.claims;

        let mut granted: BTreeSet<String> = self.cfg.default_scopes.iter().cloned().collect();
        let values: Vec<String> = match claims.get(&self.cfg.scopes_claim) {
            Some(Value::String(s)) => s.split_whitespace().map(str::to_string).collect(),
            Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).map(str::to_string).collect(),
            _ => vec![],
        };
        for v in &values {
            if let Some(mapped) = self.cfg.grants.get(v) {
                granted.extend(mapped.iter().cloned());
            } else if let Some(s) = v.strip_prefix("composer:").filter(|s| SCOPES.contains(s)) {
                granted.insert(s.to_string());
            }
        }
        let who = ["preferred_username", "email", "sub"]
            .iter()
            .find_map(|c| claims.get(*c).and_then(Value::as_str))
            .unwrap_or("unknown");
        let claim = |c: &str| claims.get(c).and_then(Value::as_str);
        // An email the person could set themselves names no one: only a verified one counts.
        let email = claim("email").filter(|_| claims.get("email_verified") == Some(&Value::Bool(true)));
        let aliases = [claim("sub"), email].into_iter().flatten().map(|v| format!("{}:{v}", self.cfg.name)).collect();
        Ok(Principal {
            name: format!("{}:{who}", self.cfg.name),
            groups: values.into_iter().collect(),
            aliases,
            workspace: DEFAULT_WORKSPACE.into(),
            scopes: granted,
            // Verified only: an avatar must not let anyone wear someone else's face.
            email: email.map(str::to_string),
        })
    }

    /// The signing key, from a cached key set refreshed on expiry or on an unknown `kid`.
    async fn key(&self, kid: Option<&str>, http: &reqwest::Client) -> Result<DecodingKey, String> {
        let pick = |set: &JwkSet| match kid {
            Some(k) => set.find(k).cloned(),
            None if set.keys.len() == 1 => set.keys.first().cloned(),
            None => None,
        };
        if let Some((set, at)) = self.keys.read().await.as_ref() {
            if let Some(jwk) = pick(set).filter(|_| at.elapsed() < JWKS_TTL) {
                return DecodingKey::from_jwk(&jwk).map_err(|e| e.to_string());
            }
            if at.elapsed() < JWKS_REFETCH {
                return Err(format!("{}: unknown signing key", self.cfg.name));
            }
        }
        let set = self.fetch(http).await.map_err(|e| format!("{}: {e:#}", self.cfg.name))?;
        let jwk = pick(&set).ok_or_else(|| format!("{}: unknown signing key", self.cfg.name));
        *self.keys.write().await = Some((set, Instant::now()));
        DecodingKey::from_jwk(&jwk?).map_err(|e| e.to_string())
    }

    async fn fetch(&self, http: &reqwest::Client) -> anyhow::Result<JwkSet> {
        let url = format!("{}/.well-known/openid-configuration", self.cfg.issuer.trim_end_matches('/'));
        let doc: Value = http.get(&url).send().await?.error_for_status()?.json().await?;
        // The discovery document must name the same issuer we were configured with.
        if doc["issuer"].as_str() != Some(self.cfg.issuer.as_str()) {
            bail!("discovery at {url} names issuer {}, not {}", doc["issuer"], self.cfg.issuer);
        }
        let jwks_uri = doc["jwks_uri"].as_str().context("discovery has no jwks_uri")?;
        Ok(http.get(jwks_uri).send().await?.error_for_status()?.json().await?)
    }
}

/// A new random token and the line that registers it in `auth.yaml`.
pub fn new_token(name: &str, scope_list: &[String]) -> anyhow::Result<(String, String)> {
    scopes(scope_list, "token")?;
    let mut buf = [0u8; 32];
    std::io::Read::read_exact(&mut std::fs::File::open("/dev/urandom")?, &mut buf)?;
    let token = format!("cmp_{}", hex::encode(buf));
    let entry = format!(
        "  - {{ name: {name}, hash: \"sha256:{}\", scopes: [{}] }}",
        hex::encode(hash_token(&token)),
        scope_list.join(", ")
    );
    Ok((token, entry))
}

#[cfg(test)]
pub(crate) mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use axum::{Json, Router, routing::get};
    use jsonwebtoken::{Algorithm, EncodingKey, Header};
    use serde_json::{Value, json};

    use super::{Auth, AuthConfig, new_token};

    /// Test-only Ed25519 key; its public half is in `jwks` below.
    pub(crate) const KEY: &str = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIL8T06Am2DqGYmKklQ6BnLygc7yKDmD9NvUGWlWD0pU8\n-----END PRIVATE KEY-----\n";
    pub(crate) const X: &str = "LtW9plhYy-FtSrzG4r9w9NKh65NgaiZPyHjuapvrEpg";

    /// A stand-in IdP: discovery document plus key set, like Authentik or Keycloak serve.
    async fn idp() -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let issuer = format!("{base}/realms/home");
        let (doc_issuer, jwks_uri) = (issuer.clone(), format!("{base}/certs"));
        let app = Router::new()
            .route("/realms/home/.well-known/openid-configuration", get(move || async move { Json(json!({"issuer": doc_issuer, "jwks_uri": jwks_uri})) }))
            .route("/certs", get(|| async { Json(json!({"keys": [{"kty": "OKP", "crv": "Ed25519", "x": X, "kid": "k1", "alg": "EdDSA", "use": "sig"}]})) }));
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        issuer
    }

    pub(crate) fn sign(claims: Value, kid: &str) -> String {
        let mut h = Header::new(Algorithm::EdDSA);
        h.kid = Some(kid.into());
        jsonwebtoken::encode(&h, &claims, &EncodingKey::from_ed_pem(KEY.as_bytes()).unwrap()).unwrap()
    }

    pub(crate) fn now() -> u64 {
        SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
    }

    async fn auth(issuer: &str) -> Auth {
        let config: AuthConfig = serde_norway::from_str(&format!(
            "resource: https://composer.test\noidc:\n  - name: keycloak\n    issuer: {issuer}\n    scopes_claim: groups\n    grants:\n      composer-admins: [search, execute, approve]\n    default_scopes: [search]\n"
        ))
        .unwrap();
        Auth::from_config(config, Some("devtok".into()), None).unwrap()
    }

    #[tokio::test]
    async fn oidc_tokens_map_claims_to_scopes() {
        let issuer = idp().await;
        let a = auth(&issuer).await;
        let base = json!({"iss": issuer, "aud": "https://composer.test/mcp", "exp": now() + 300, "preferred_username": "santi"});

        let mut admin = base.clone();
        admin["groups"] = json!(["composer-admins"]);
        let p = a.authenticate(&sign(admin, "k1")).await.unwrap();
        assert_eq!(p.name, "keycloak:santi");
        assert!(p.can("approve") && p.can("execute"));
        assert_eq!(p.email, None);

        let mut mailed = base.clone();
        mailed["email"] = json!(" Ana@Example.com ");
        let p = a.authenticate(&sign(mailed.clone(), "k1")).await.unwrap();
        assert_eq!(p.email, None, "an unverified address shows no one's avatar");
        mailed["email_verified"] = json!(true);
        let p = a.authenticate(&sign(mailed, "k1")).await.unwrap();
        // Gravatar hashes the trimmed, lowercased address: sha256("ana@example.com").
        assert_eq!(
            super::avatar(p.email.as_deref().unwrap()),
            "https://www.gravatar.com/avatar/8e43ca37701228e74983efdbd0cff5c16b3b1e5d4e29a7c05626d4d25a018e11?d=identicon&s=64"
        );

        let mut user = base.clone();
        user["groups"] = json!(["staff"]);
        let p = a.authenticate(&sign(user, "k1")).await.unwrap();
        assert!(p.can("search") && !p.can("execute"));
    }

    #[tokio::test]
    async fn bad_oidc_tokens_are_refused() {
        let issuer = idp().await;
        let a = auth(&issuer).await;
        let ok = json!({"iss": issuer, "aud": "https://composer.test/mcp", "exp": now() + 300, "sub": "u"});

        let mut other_aud = ok.clone();
        other_aud["aud"] = json!("https://elsewhere/mcp");
        assert!(a.authenticate(&sign(other_aud, "k1")).await.unwrap_err().contains("InvalidAudience"));

        let mut expired = ok.clone();
        expired["exp"] = json!(now() - 600);
        assert!(a.authenticate(&sign(expired, "k1")).await.unwrap_err().contains("ExpiredSignature"));

        assert!(a.authenticate(&sign(ok.clone(), "unknown-kid")).await.unwrap_err().contains("unknown signing key"));

        // Same claims, HMAC-signed with the public key as secret: the classic key-confusion attack.
        let forged = jsonwebtoken::encode(
            &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256),
            &ok,
            &EncodingKey::from_secret(X.as_bytes()),
        )
        .unwrap();
        assert!(a.authenticate(&forged).await.unwrap_err().contains("not accepted"));

        // A token from an issuer nobody configured falls through to static tokens and fails.
        let mut stranger = ok.clone();
        stranger["iss"] = json!("https://evil.example");
        assert_eq!(a.authenticate(&sign(stranger, "k1")).await.unwrap_err(), "invalid token");
    }

    #[tokio::test]
    async fn workspace_roles_come_from_memberships() {
        let issuer = idp().await;
        let cfg: AuthConfig = serde_norway::from_str(&format!(
            "resource: https://composer.test\noidc:\n  - name: keycloak\n    issuer: {issuer}\n    scopes_claim: groups\n    grants:\n      composer-admins: [search, execute, approve]\nworkspaces:\n  research:\n    members:\n      - {{ group: lab, role: runner }}\n      - {{ user: \"keycloak:ana\", role: approver }}\n      - {{ token: dev, role: viewer }}\n      - {{ user: \"keycloak:sub-carl\", role: runner }}\n      - {{ user: \"keycloak:dora@lab.org\", role: runner }}\n"
        ))
        .unwrap();
        let a = Auth::from_config(cfg, Some("devtok".into()), None).unwrap();
        let claims = |who: &str, groups: &[&str]| json!({"iss": issuer, "aud": "https://composer.test/mcp", "exp": now() + 300, "preferred_username": who, "groups": groups});

        // A lab member holds nothing in default and runs code in research.
        let ben = sign(claims("ben", &["lab"]), "k1");
        assert!(a.authenticate(&ben).await.unwrap().scopes.is_empty());
        // Without a workspace in the URL, who they are decides: research, not default. A token
        // that holds scopes in default stays there.
        let at_home = a.authenticate_home(&ben).await.unwrap();
        assert_eq!((at_home.workspace.as_str(), at_home.can("execute")), ("research", true));
        assert_eq!(a.authenticate_home("devtok").await.unwrap().workspace, "default");
        let in_lab = a.authenticate_in(&ben, "research").await.unwrap();
        assert_eq!(
            (in_lab.workspace.as_str(), in_lab.can("execute"), in_lab.can("approve")),
            ("research", true, false)
        );

        // A named user, and a token, by their own entries.
        let ana = sign(claims("ana", &[]), "k1");
        assert!(a.authenticate_in(&ana, "research").await.unwrap().can("approve"));
        let dev = a.authenticate_in("devtok", "research").await.unwrap();
        assert!(dev.can("search") && !dev.can("execute"));

        // Added before they ever signed in: by subject, or by an email the provider verified.
        let carl = json!({"iss": issuer, "aud": "https://composer.test/mcp", "exp": now() + 300, "preferred_username": "carl", "sub": "sub-carl"});
        assert!(a.authenticate_in(&sign(carl, "k1"), "research").await.unwrap().can("execute"));
        let dora = |verified: bool| {
            sign(
                json!({"iss": issuer, "aud": "https://composer.test/mcp", "exp": now() + 300, "preferred_username": "dora", "email": "dora@lab.org", "email_verified": verified}),
                "k1",
            )
        };
        assert!(a.authenticate_in(&dora(true), "research").await.unwrap().can("execute"));
        assert!(
            a.authenticate_in(&dora(false), "research").await.unwrap().scopes.is_empty(),
            "an unverified email names no one"
        );

        // Default-workspace grants do not carry over to another workspace.
        let admin = sign(claims("root", &["composer-admins"]), "k1");
        assert!(a.authenticate(&admin).await.unwrap().can("approve"));
        assert!(a.authenticate_in(&admin, "research").await.unwrap().scopes.is_empty());
        assert_eq!(a.workspaces_of(&a.identify(&admin).await.unwrap()), ["default"]);
        assert_eq!(a.workspaces_of(&a.identify(&ben).await.unwrap()), ["research"]);

        assert_eq!(a.authenticate_in("devtok", "nowhere").await.unwrap_err(), "no workspace nowhere");

        // Bad configs are refused at start.
        for bad in [
            "workspaces:\n  Research: {}\n",
            "workspaces:\n  r:\n    members:\n      - { group: a, user: b, role: runner }\n",
            "workspaces:\n  r:\n    members:\n      - { group: a, role: owner }\n",
        ] {
            let parsed = serde_norway::from_str::<AuthConfig>(bad);
            assert!(parsed.map_or(true, |c| Auth::from_config(c, Some("t".into()), None).is_err()), "{bad}");
        }
    }

    /// A person from the provider with no role anywhere gets one workspace of their own, where
    /// they approve, once; a member somewhere, or a static token, gets none.
    #[tokio::test]
    async fn a_person_with_no_role_gets_a_workspace_of_their_own() {
        let issuer = idp().await;
        let bot_hash = hex::encode(super::hash_token("bot-token"));
        let cfg = || -> AuthConfig {
            serde_norway::from_str(&format!(
                "resource: https://composer.test\noidc:\n  - name: authentik\n    issuer: {issuer}\ntokens:\n  - {{ name: bot, hash: \"sha256:{bot_hash}\", scopes: [] }}\nworkspaces:\n  research:\n    members:\n      - {{ user: \"authentik:ana\", role: runner }}\n"
            ))
            .unwrap()
        };
        let a = Auth::from_config(cfg(), None, None).unwrap();
        let store = crate::memory::open("memory").unwrap();
        a.use_store(store.clone()).unwrap();
        a.create_workspace("dora", "token:admin").unwrap();
        let person = |who: &str| {
            sign(
                json!({"iss": issuer, "aud": "https://composer.test/mcp", "exp": now() + 300, "preferred_username": who}),
                "k1",
            )
        };

        // Many sign-ins at once make one workspace.
        let caro = a.identify_bearer(&person("Caro.M")).await.unwrap();
        assert_eq!(caro.name, "authentik:Caro.M");
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| a.give_home(&caro));
            }
        });
        let p = a.authenticate_in(&person("Caro.M"), "caro-m").await.unwrap();
        assert!(p.can("approve"), "{p:?}");
        assert_eq!(a.workspace_names(), ["caro-m", "default", "dora", "research"]);
        a.authenticate(&person("Caro.M")).await.unwrap();
        assert_eq!(a.workspaces_of(&caro), ["caro-m"], "a second sign-in makes none");

        // A name taken by a workspace they are not in gets a suffix.
        let dora = a.identify(&person("dora")).await.unwrap();
        assert_eq!(a.workspaces_of(&dora), ["dora-2"]);
        assert!(a.resolve(&dora, "dora").unwrap().scopes.is_empty());

        // A member somewhere already has a home; a static token never gets one.
        let ana = a.identify(&person("ana")).await.unwrap();
        assert_eq!(a.workspaces_of(&ana), ["research"]);
        let bot = a.identify("bot-token").await.unwrap();
        assert!(a.workspaces_of(&bot).is_empty());
        assert_eq!(a.workspace_names(), ["caro-m", "default", "dora", "dora-2", "research"]);

        // Kept like the admin page's: a restart reads them back.
        let again = Auth::from_config(cfg(), None, None).unwrap();
        again.use_store(store).unwrap();
        assert_eq!(again.workspaces_of(&caro), ["caro-m"]);
        assert_eq!(again.home_of(&caro).as_deref(), Some("caro-m"), "their own, whatever sorts first");
        assert_eq!(super::home_name("authentik:9-Bob__Smith@x.org"), "bob-smith-x-org");
        assert_eq!(super::home_name("authentik:___"), "home");
    }

    /// A home never takes a name something still refers to (a deleted workspace, a server
    /// granted it in git, ...), and a person gets one once: removed later, they get none again.
    #[tokio::test]
    async fn homes_take_no_name_in_use_and_come_once() {
        use super::{Member, Role};
        let issuer = idp().await;
        let cfg = || -> AuthConfig {
            serde_norway::from_str(&format!(
                "resource: https://composer.test\noidc:\n  - name: authentik\n    issuer: {issuer}\n"
            ))
            .unwrap()
        };
        let a = Auth::from_config(cfg(), None, None).unwrap();
        a.use_store(crate::memory::open("memory").unwrap()).unwrap();
        let person = |who: &str| {
            sign(
                json!({"iss": issuer, "aud": "https://composer.test/mcp", "exp": now() + 300, "preferred_username": who}),
                "k1",
            )
        };

        // A workspace deleted in the admin page keeps its data: its name is not a new home.
        a.create_workspace("eve", "token:admin").unwrap();
        a.delete_workspace("eve").unwrap();
        let eve = a.identify(&person("eve")).await.unwrap();
        assert_eq!(a.workspaces_of(&eve), ["eve-2"]);
        // Nor one the rest of the Composer names (a server granted it in git, say).
        a.set_in_use(Box::new(|w| w == "fred"));
        let fred = a.identify(&person("fred")).await.unwrap();
        assert_eq!(a.workspaces_of(&fred), ["fred-2"]);

        // Removed from her home, Gina gets no new one.
        let gina = a.identify(&person("gina")).await.unwrap();
        assert_eq!(a.workspaces_of(&gina), ["gina"]);
        let her = Member { user: Some("authentik:gina".into()), group: None, token: None, role: Role::Approver };
        a.remove_member("gina", &her, "token:admin").unwrap();
        a.identify(&person("gina")).await.unwrap();
        assert!(a.workspaces_of(&gina).is_empty());
        assert_eq!(a.workspace_names(), ["default", "eve-2", "fred-2", "gina"], "none made again");

        // `/mcp` names no workspace: each person lands in their own, and keeps their home when
        // an admin adds them somewhere that sorts first.
        let at_home = a.authenticate_home(&person("hana")).await.unwrap();
        assert_eq!(at_home.workspace, "hana");
        a.create_workspace("aaa", "token:admin").unwrap();
        let hana = Member { user: Some("authentik:hana".into()), group: None, token: None, role: Role::Runner };
        a.add_member("aaa", hana, "token:admin").unwrap();
        assert_eq!(a.authenticate_home(&person("hana")).await.unwrap().workspace, "hana");
        assert_eq!(a.authenticate_in(&person("hana"), "aaa").await.unwrap().workspace, "aaa", "a path still selects");
    }

    /// Members added in the admin page act at once, survive a restart, and never touch
    /// auth.yaml's; only `admins` are organization admins.
    #[tokio::test]
    async fn stored_memberships_add_to_the_config() {
        use super::{Member, Role};
        let cfg = || -> AuthConfig {
            serde_norway::from_str(
                "admins:\n  - { token: dev }\nworkspaces:\n  research:\n    members:\n      - { token: ci, role: viewer }\n",
            )
            .unwrap()
        };
        let tokens = |c: AuthConfig| Auth::from_config(c, Some("devtok".into()), Some("apptok".into())).unwrap();
        let a = tokens(cfg());
        let store = crate::memory::open("memory").unwrap();
        a.use_store(store.clone()).unwrap();

        let dev = a.identify("devtok").await.unwrap();
        let approver = a.identify("apptok").await.unwrap();
        assert!(a.is_admin(&dev) && !a.is_admin(&approver));

        let member = |token: &str, role| Member { user: None, group: None, token: Some(token.into()), role };
        a.create_workspace("lab", "token:dev").unwrap();
        assert!(a.create_workspace("lab", "token:dev").is_err(), "exists");
        assert!(a.create_workspace("Lab", "token:dev").is_err(), "bad name");
        a.add_member("lab", member("approver", Role::Runner), "token:dev").unwrap();
        assert!(a.resolve(&approver, "lab").unwrap().can("execute"));
        a.add_member("lab", member("approver", Role::Viewer), "token:dev").unwrap();
        assert!(!a.resolve(&approver, "lab").unwrap().can("execute"), "a second add changes the role");
        assert!(a.add_member("nowhere", member("approver", Role::Viewer), "x").is_err());
        assert!(a.add_member("lab", Member { user: Some("u".into()), ..member("t", Role::Viewer) }, "x").is_err());

        // Added to a workspace of auth.yaml, beside its own members.
        a.add_member("research", member("approver", Role::Approver), "token:dev").unwrap();
        assert!(a.resolve(&approver, "research").unwrap().can("approve"));
        assert!(a.remove_member("research", &member("ci", Role::Viewer), "x").unwrap_err().contains("auth.yaml"));
        assert!(a.delete_workspace("research").unwrap_err().contains("auth.yaml"));

        // A restart reads them back.
        let again = tokens(cfg());
        again.use_store(store).unwrap();
        assert_eq!(again.workspace_names(), ["default", "lab", "research"]);
        assert_eq!(again.workspaces_of(&approver), ["default", "lab", "research"]);
        let people = again.people();
        assert_eq!(people.iter().map(|(p, ..)| p.name.as_str()).collect::<Vec<_>>(), ["token:approver", "token:dev"]);
        assert_eq!(again.workspaces_of(&people[1].0), ["default"], "a token's own scopes count in default");

        again.remove_member("research", &member("approver", Role::Approver), "x").unwrap();
        assert!(again.resolve(&approver, "research").unwrap().scopes.is_empty());
        again.delete_workspace("lab").unwrap();
        assert!(again.resolve(&approver, "lab").is_none());
    }

    #[tokio::test]
    async fn static_tokens_and_metadata() {
        let issuer = idp().await;
        let a = auth(&issuer).await;
        let p = a.authenticate("devtok").await.unwrap();
        assert_eq!(p.name, "token:dev");
        assert!(p.can("execute") && !p.can("approve"));
        assert!(a.authenticate("wrong").await.is_err());

        let (token, entry) = new_token("ci", &["search".into()]).unwrap();
        let cfg: AuthConfig = serde_norway::from_str(&format!("tokens:\n{entry}\n")).unwrap();
        let b = Auth::from_config(cfg, None, None).unwrap();
        assert_eq!(b.authenticate(&token).await.unwrap().name, "token:ci");
        assert!(new_token("x", &["root".into()]).is_err());

        let m = a.metadata();
        assert_eq!(m["resource"], "https://composer.test/mcp");
        assert_eq!(m["authorization_servers"], json!([issuer]));
        assert!(
            a.challenge().contains("resource_metadata=\"https://composer.test/.well-known/oauth-protected-resource\"")
        );
    }

    #[test]
    fn nothing_configured_means_no_server() {
        assert!(Auth::from_config(AuthConfig::default(), None, None).is_err());
        assert!(Auth::from_config(AuthConfig::default(), Some("a".into()), Some("a".into())).is_err());
    }
}
