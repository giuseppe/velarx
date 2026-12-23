// SPDX-License-Identifier: Apache-2.0
//! Registry credentials: auth files (the format of containers/image's and
//! Docker's), and credential helpers.
//!
//! The files are looked up in order and the first that has an answer for a
//! registry wins: `$REGISTRY_AUTH_FILE`,
//! `$XDG_RUNTIME_DIR/velarx/auth/auth.json` (`/run/velarx/auth/auth.json`
//! for root of the host), `$XDG_CONFIG_HOME/velarx/auth/auth.json` (or
//! `~/.config/...`) and
//! `$DOCKER_CONFIG/config.json` (or `~/.docker/config.json`).  In a file,
//! a `credHelpers` entry for the registry wins, then the `auths` entry with
//! the longest key that is the registry or a namespace or repository of it
//! (`quay.io/org` applies to `quay.io/org/img`), then `credsStore`.  A file
//! that cannot be read or parsed is an error, never skipped.
//!
//! `credential-helpers` of registries.conf is a list in which the auth files
//! are `containers-auth.json` and any other name is the credential helper
//! `docker-credential-NAME`: a lookup walks it in order (the first that has
//! credentials wins, an error is remembered and the next asked, and no
//! answer with an error is an error), `login` keeps the credentials in the
//! first that takes them, `logout` erases from all.  A file that was asked
//! for (`--authfile`) is used alone.  An entry of
//! `auths` that cannot be used is an error for the lookups it answers and
//! for no other.

use super::config::AUTH_FILE_HELPER;
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use tracing::{debug, warn};
use velarx_base::sync::Locked;

/// Largest auth file read.
const MAX_AUTH_FILE: u64 = 16 << 20;

/// What a credential helper may do: how long it runs and how much it
/// answers.
#[derive(Debug, Clone, Copy)]
pub(crate) struct HelperLimits {
    pub timeout: Duration,
    pub max_output: u64,
}

impl Default for HelperLimits {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(60),
            max_output: 1 << 20,
        }
    }
}

/// How long a helper that was killed for its timeout is waited for.
const KILL_GRACE: Duration = Duration::from_secs(5);
/// How long the answer of a helper is kept when it names no expiry.
const ANSWER_TTL: Duration = Duration::from_secs(5);

/// How much earlier than its expiry an answer is asked for again.
const ANSWER_MARGIN: u64 = 10;

/// The longest an answer is kept, whatever its expiry says: a `logout` or a
/// new login is seen at the latest this late (and a far expiry, or a clock
/// that is off, keeps nothing longer).
const ANSWER_MAX_TTL: Duration = Duration::from_secs(300);

/// What a helper answered: the credentials (none when it has none) and, if
/// it said when they expire (`ExpiresAt`), for how many seconds more.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct HelperAnswer {
    pub credentials: Option<Credentials>,
    pub valid_secs: Option<u64>,
}

/// An answer of a helper and the time it came: none for a helper with no
/// credentials for the server.
type KeptAnswer = (Instant, Option<Credentials>);

/// The answers of the helpers of a process, in memory only: one lookup of
/// a registry calls the helper once for the many requests of a pull.  An
/// answer is kept until its own expiry (a few seconds when it has none).
#[derive(Default)]
pub(crate) struct HelperAnswers {
    kept: std::sync::Mutex<std::collections::HashMap<(String, String), KeptAnswer>>,
}

impl std::fmt::Debug for HelperAnswers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HelperAnswers")
    }
}

impl HelperAnswers {
    /// The answer of `helper` for `server`: the one kept, else what `ask`
    /// gives (a failure is not kept).
    fn get(
        &self,
        helper: &str,
        server: &str,
        ask: impl FnOnce() -> Result<HelperAnswer, String>,
    ) -> Result<Option<Credentials>, String> {
        let key = (helper.to_string(), server.to_string());
        let now = Instant::now();
        {
            let mut kept = self.kept.locked();
            match kept.get(&key) {
                Some((until, c)) if *until > now => return Ok(c.clone()),
                Some(_) => {
                    kept.remove(&key);
                }
                None => {}
            }
        }
        let answer = ask()?;
        let ttl = match answer.valid_secs {
            Some(secs) => {
                Duration::from_secs(secs.saturating_sub(ANSWER_MARGIN)).min(ANSWER_MAX_TTL)
            }
            None => ANSWER_TTL,
        };
        if !ttl.is_zero() {
            let now = Instant::now();
            let mut kept = self.kept.locked();
            kept.retain(|_, (until, _)| *until > now);
            kept.insert(key, (now + ttl, answer.credentials.clone()));
        }
        Ok(answer.credentials)
    }
}

/// What authenticates to a registry.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Credentials {
    pub username: String,
    pub password: String,
    /// An OAuth2 refresh token, exchanged for a bearer token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_token: Option<String>,
    /// A bearer token sent as it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry_token: Option<String>,
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let hide = |s: Option<&str>| s.map(|_| "<redacted>");
        f.debug_struct("Credentials")
            .field("username", &self.username)
            .field(
                "password",
                &hide(Some(&*self.password).filter(|p| !p.is_empty())),
            )
            .field("identity_token", &hide(self.identity_token.as_deref()))
            .field("registry_token", &hide(self.registry_token.as_deref()))
            .finish()
    }
}

impl Credentials {
    pub fn basic(username: &str, password: &str) -> Self {
        Self {
            username: username.to_string(),
            password: password.to_string(),
            ..Default::default()
        }
    }

    /// Whether there is a user name and a password to send.
    pub fn has_basic(&self) -> bool {
        !self.username.is_empty() || !self.password.is_empty()
    }

    /// `USER:PASSWORD` of `--creds` (the password may be empty).
    pub fn parse_creds(creds: &str) -> Result<Self, String> {
        match creds.split_once(':') {
            Some((user, pass)) if !user.is_empty() => Ok(Self::basic(user, pass)),
            _ => Err("credentials must be USERNAME[:PASSWORD]".into()),
        }
    }
}

/// An entry of `auths`.
#[derive(Default, Deserialize)]
struct Entry {
    auth: Option<String>,
    username: Option<String>,
    password: Option<String>,
    identitytoken: Option<String>,
    registrytoken: Option<String>,
}

/// Why the `auth` field of an entry gives nothing.
enum AuthFault {
    /// It decodes and has no `:`: no credentials, not an error.
    NoColon,
    /// It is not base64 or not UTF-8.
    Undecodable,
}

impl Entry {
    /// The credentials of an entry from a header or a file, strictly.
    fn credentials(&self) -> Result<Option<Credentials>, String> {
        self.parsed().map_err(|f| match f {
            AuthFault::NoColon => "invalid `auth` field: missing `:`".to_string(),
            AuthFault::Undecodable => "invalid `auth` field".to_string(),
        })
    }

    fn parsed(&self) -> Result<Option<Credentials>, AuthFault> {
        let mut c = Credentials::default();
        match self.auth.as_deref().filter(|a| !a.is_empty()) {
            Some(auth) => {
                let decoded = BASE64
                    .decode(auth.trim())
                    .ok()
                    .and_then(|d| String::from_utf8(d).ok())
                    .ok_or(AuthFault::Undecodable)?;
                let (user, pass) = decoded.split_once(':').ok_or(AuthFault::NoColon)?;
                c.username = user.to_string();
                c.password = pass.to_string();
            }
            None => {
                if let Some(user) = self.username.as_deref().filter(|u| !u.is_empty()) {
                    c.username = user.to_string();
                    c.password = self.password.clone().unwrap_or_default();
                }
            }
        }
        c.identity_token = self.identitytoken.clone().filter(|t| !t.is_empty());
        c.registry_token = self.registrytoken.clone().filter(|t| !t.is_empty());
        if c.username.is_empty() && c.identity_token.is_none() && c.registry_token.is_none() {
            return Ok(None);
        }
        Ok(Some(c))
    }
}

/// An auth file as it is read.  Its `auths` are the secrets of the user:
/// it is never printed.
#[derive(Default, Deserialize)]
struct FileContent {
    #[serde(default)]
    auths: std::collections::BTreeMap<String, serde_json::Value>,
    #[serde(rename = "credsStore")]
    creds_store: Option<String>,
    #[serde(rename = "credHelpers", default)]
    cred_helpers: std::collections::BTreeMap<String, String>,
}

/// A credential under its key: normalized, and as it was written.
#[derive(Clone)]
struct Keyed {
    key: String,
    written: String,
    /// What the lookups of this key get: an entry that cannot be used is an
    /// error for them only.
    credentials: Result<Credentials, String>,
}

impl std::fmt::Debug for Keyed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Keyed")
            .field("key", &self.key)
            .field("written", &self.written)
            .field(
                "credentials",
                &self.credentials.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

/// A parsed auth file: keys normalized.
#[derive(Debug, Clone, Default)]
struct AuthFile {
    path: PathBuf,
    auths: Vec<Keyed>,
    /// (normalized registry, key as written, helper)
    helpers: Vec<(String, String, String)>,
    store: Option<String>,
}

impl std::fmt::Debug for Entry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let hide = |s: &Option<String>| s.as_ref().map(|_| "<redacted>");
        f.debug_struct("Entry")
            .field("auth", &hide(&self.auth))
            .field("username", &self.username)
            .field("password", &hide(&self.password))
            .field("identitytoken", &hide(&self.identitytoken))
            .field("registrytoken", &hide(&self.registrytoken))
            .finish()
    }
}

/// The credentials of a process: auth files, and credentials given on the
/// command line or by an API client, which come first.
#[derive(Debug, Clone, Default)]
pub struct AuthConfig {
    /// Credentials of the command line (`--creds`), for the endpoints on
    /// the host that was named.
    any: Option<Credentials>,
    explicit: Vec<Keyed>,
    files: Vec<AuthFile>,
    /// Why the files could not be loaded: every lookup fails with it.
    error: Option<String>,
    /// Where the credential helpers run when this process cannot run them
    /// (the confined fetcher).
    runner: Option<std::sync::Arc<super::helper::HelperRunner>>,
    /// The answers of the helpers, shared by the clones.
    answers: std::sync::Arc<HelperAnswers>,
    /// `credential-helpers` of registries.conf, in order, `containers-auth.json`
    /// for the auth files; empty: the files only
    listed: Vec<String>,
    /// One file was asked for (`--authfile`): the list is not used
    files_only: bool,
}

/// "index.docker.io", "registry-1.docker.io" -> "docker.io".
fn normalize_registry(r: &str) -> &str {
    if velarx_auth_core::hub_alias(r.as_bytes()) {
        "docker.io"
    } else {
        r
    }
}

/// A key of `auths`: no scheme and no trailing slash; a key with a scheme
/// is in the legacy Docker form and its path is dropped
/// (`https://index.docker.io/v1/` is `docker.io`).  A key of another
/// scheme, `s3://bucket`, is the key of a destination of a push transport:
/// no registry name, its scheme and authority in lower case as
/// `ImageLocation::credential_key` gives them, the rest as written.
pub fn normalize_auth_key(key: &str) -> String {
    String::from_utf8_lossy(&velarx_auth_core::normalize(key.as_bytes())).into_owned()
}

/// The value of an environment variable, if set and not empty.
fn env(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// velarx's auth file under a directory of its own (the runtime or the
/// configuration directory): in a directory that holds nothing else, the
/// one the confined fetcher may read (not the state of the
/// containers, config.toml or the API's token next to it).
pub const OWN_AUTH_FILE: &str = "velarx/auth/auth.json";

/// The auth file of the runtime directory: `/run/velarx/auth/auth.json`
/// for root of the host (the `$XDG_RUNTIME_DIR` `sudo` may leave is the
/// user's), else `$XDG_RUNTIME_DIR/velarx/auth/auth.json`.  It is the
/// login of the user, not state of an engine: as podman's login file of the
/// runtime directory, it does not follow `--runroot`, so that a `login` is found by every command and engine of that user,
/// whatever run root they are given.
fn runtime_auth_file() -> Result<Option<PathBuf>, velarx_base::ids::IdsError> {
    if velarx_base::ids::rootful()? {
        return Ok(Some(Path::new("/run").join(OWN_AUTH_FILE)));
    }
    Ok(env("XDG_RUNTIME_DIR").map(|d| d.join(OWN_AUTH_FILE)))
}

/// The auth files looked up, in order.
pub fn default_auth_files() -> Result<Vec<PathBuf>, velarx_base::ids::IdsError> {
    let home = env("HOME");
    let mut files = Vec::new();
    files.extend(env("REGISTRY_AUTH_FILE"));
    files.extend(runtime_auth_file()?);
    match env("XDG_CONFIG_HOME") {
        Some(x) => files.push(x.join(OWN_AUTH_FILE)),
        None => files.extend(home.as_ref().map(|h| h.join(".config").join(OWN_AUTH_FILE))),
    }
    match env("DOCKER_CONFIG") {
        Some(d) => files.push(d.join("config.json")),
        None => files.extend(home.map(|h| h.join(".docker/config.json"))),
    }
    Ok(files)
}

/// The file `login` writes: `$REGISTRY_AUTH_FILE`, else the one of the
/// runtime directory (`/run/velarx/auth/auth.json` for root of the host:
/// never a file in the home of the user `sudo` came from), else the user's
/// configuration.
pub fn default_auth_file() -> Result<PathBuf, String> {
    let explicit = env("REGISTRY_AUTH_FILE");
    let first = match explicit {
        Some(file) => Some(file),
        None => runtime_auth_file().map_err(|e| e.to_string())?,
    };
    first
        .or_else(|| env("XDG_CONFIG_HOME").map(|d| d.join(OWN_AUTH_FILE)))
        .or_else(|| env("HOME").map(|h| h.join(".config").join(OWN_AUTH_FILE)))
        .ok_or_else(|| "cannot determine the auth file location".to_string())
}

fn read_file(path: &Path, must_exist: bool) -> Result<Option<String>, String> {
    match super::read_config_file(path, MAX_AUTH_FILE) {
        Ok(c) => Ok(Some(c)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && !must_exist => Ok(None),
        Err(e) => Err(format!(
            "cannot read the auth file `{}`: {e}",
            path.display()
        )),
    }
}

impl AuthFile {
    fn parse(path: &Path, content: &str) -> Result<Self, String> {
        let bad = |e: String| format!("invalid auth file `{}`: {e}", path.display());
        let raw: FileContent = if content.trim().is_empty() {
            FileContent::default()
        } else {
            serde_json::from_str(content).map_err(|e| bad(e.to_string()))?
        };
        let mut file = AuthFile {
            path: path.to_path_buf(),
            store: raw.creds_store.filter(|s| !s.is_empty()),
            ..Default::default()
        };
        for (key, value) in raw.auths {
            let credentials = match value {
                serde_json::Value::Null => continue,
                value => match serde_json::from_value::<Entry>(value) {
                    Ok(entry) => match entry.parsed() {
                        Ok(Some(c)) => Ok(c),
                        Ok(None) => continue,
                        Err(AuthFault::NoColon) => {
                            if velarx_base::conf::first_time(&format!(
                                "auth entry without a colon: {} {key}",
                                path.display()
                            )) {
                                warn!(
                                    "The `auth` of `{key}` in `{}` has no `:`: no credentials from it",
                                    path.display()
                                );
                            }
                            continue;
                        }
                        Err(AuthFault::Undecodable) => {
                            Err(format!("entry `{key}`: invalid `auth` field"))
                        }
                    },
                    Err(_) => Err(format!("entry `{key}`: a field has the wrong type")),
                },
            };
            file.auths.push(Keyed {
                key: normalize_auth_key(&key),
                written: key,
                credentials,
            });
        }
        for (key, helper) in raw.cred_helpers {
            file.helpers.push((normalize_auth_key(&key), key, helper));
        }
        Ok(file)
    }

    /// The place of the `credHelpers` entry of `registry`.
    fn helper_place(&self, registry: &str) -> Option<usize> {
        let keys: Vec<Vec<u8>> = self
            .helpers
            .iter()
            .map(|(r, _, _)| r.as_bytes().to_vec())
            .collect();
        velarx_auth_core::exact(&keys, registry.as_bytes())
    }

    /// The helper that holds the credentials of `registry` (normalized)
    /// and the server name it is asked for: the `credHelpers` entry for it,
    /// else `credsStore`.
    pub(crate) fn helper_for(&self, registry: &str) -> Option<(String, String)> {
        if let Some(i) = self.helper_place(registry) {
            let (_, key, helper) = &self.helpers[i];
            return Some((helper.clone(), key.clone()));
        }
        self.store.as_deref().map(|store| {
            let server = if registry == "docker.io" {
                "https://index.docker.io/v1/"
            } else {
                registry
            };
            (store.to_string(), server.to_string())
        })
    }

    /// The answer of this file for `registry` (normalized) and
    /// `repository`: `None` when it has none and the next file is asked.
    fn lookup(
        &self,
        registry: &str,
        repository: &str,
        runner: Option<&super::helper::HelperRunner>,
        answers: &HelperAnswers,
    ) -> Result<Option<Option<Credentials>>, String> {
        let ask = |(name, server): (String, String)| {
            answers.get(&name, &server, || match runner {
                Some(r) => r.get(&self.path, registry),
                None => run_credential_helper(&name, &server),
            })
        };
        if self.helper_place(registry).is_some() {
            if let Some(h) = self.helper_for(registry) {
                return ask(h).map(Some);
            }
        }
        if let Some(c) = best_match(&self.auths, registry, repository) {
            return c.clone().map(|c| Some(Some(c)));
        }
        if self.store.is_some() {
            if let Some(h) = self.helper_for(registry) {
                if let Some(c) = ask(h)? {
                    return Ok(Some(Some(c)));
                }
            }
        }
        Ok(None)
    }
}

/// The credentials a helper gives for `registry`, the helper being the one
/// the auth file `path` names for it: what the helper runner does for a
/// process that cannot run helpers.  The helper is never taken from the
/// asker.
pub(crate) fn helper_credentials(
    path: &Path,
    registry: &str,
    limits: HelperLimits,
) -> Result<HelperAnswer, String> {
    let content = read_file(path, true)?.unwrap_or_default();
    let file = AuthFile::parse(path, &content)?;
    let registry = normalize_registry(registry);
    let (name, server) = file.helper_for(registry).ok_or_else(|| {
        format!(
            "no credential helper is configured for `{registry}` in `{}`",
            path.display()
        )
    })?;
    run_credential_helper_in(&name, &server, None, limits)
}

/// The credentials the helper `name` gives for `registry`, a name that the
/// runner found in `credential-helpers`.
pub(crate) fn helper_listed_credentials(
    name: &str,
    registry: &str,
    limits: HelperLimits,
) -> Result<HelperAnswer, String> {
    run_credential_helper_in(name, normalize_registry(registry), None, limits)
}

/// The credentials of the longest key that is `registry` or a namespace or
/// repository of `registry/repository`.
fn best_match<'a>(
    entries: &'a [Keyed],
    registry: &str,
    repository: &str,
) -> Option<&'a Result<Credentials, String>> {
    let keys: Vec<velarx_auth_core::Key> = entries
        .iter()
        .map(|e| velarx_auth_core::Key {
            kept: e.key.as_bytes().to_vec(),
            written: e.written.as_bytes().to_vec(),
        })
        .collect();
    velarx_auth_core::pick(&keys, registry.as_bytes(), repository.as_bytes())
        .map(|i| &entries[i].credentials)
}

/// What the auth files of the user are now (the inode, the time of the last
/// change and the size of each, none for a file that is not there): a
/// `login` or a `logout` changes it, for a process that lives longer than a
/// command to read the files again.
pub type AuthFilesStamp = Vec<Option<(u64, i64, i64, u64)>>;

/// [`AuthFilesStamp`] of `files` (those [`AuthConfig::load`] reads:
/// [`default_auth_files`], which a process asks once, they are its for its
/// whole life).
pub fn auth_files_stamp(files: &[PathBuf]) -> AuthFilesStamp {
    use std::os::unix::fs::MetadataExt;
    files
        .iter()
        .map(|f| {
            std::fs::metadata(f)
                .ok()
                .map(|m| (m.ino(), m.mtime(), m.mtime_nsec(), m.len()))
        })
        .collect()
}

impl AuthConfig {
    fn check(&self) -> Result<(), String> {
        match &self.error {
            Some(e) => Err(e.clone()),
            None => Ok(()),
        }
    }

    /// The auth files of the user (see the module documentation).  A file
    /// that cannot be read or parsed makes every lookup fail.
    pub fn load() -> Result<Self, velarx_base::ids::IdsError> {
        Ok(Self::load_paths(&default_auth_files()?, false))
    }

    /// The auth files `files` ([`default_auth_files`]) read again, with the
    /// helper runner of this one; why not when they cannot be read now.
    pub fn reloaded(&self, files: &[PathBuf]) -> Result<Self, String> {
        let mut config = Self::load_paths(files, false);
        if let Some(e) = config.error.take() {
            return Err(e);
        }
        config.runner = self.runner.clone();
        config.listed = self.listed.clone();
        config.files_only = self.files_only;
        Ok(config)
    }

    /// Only the file `path` (`--authfile`), which must exist.
    pub fn load_file(path: &Path) -> Self {
        Self {
            files_only: true,
            ..Self::load_paths(&[path.to_path_buf()], true)
        }
    }

    /// Look credentials up as `credential-helpers` of registries.conf says
    /// (`list`, see [`AUTH_FILE_HELPER`]):
    /// in its order, the first that has them wins.  Nothing changes for the
    /// default list, nor for one file that was asked for.
    pub fn with_credential_helpers(mut self, list: &[String]) -> Self {
        if self.files_only || list.iter().all(|n| n == AUTH_FILE_HELPER) {
            return self;
        }
        self.listed = list.to_vec();
        self
    }

    fn load_paths(paths: &[PathBuf], must_exist: bool) -> Self {
        let mut config = Self::default();
        for path in paths {
            let parsed = read_file(path, must_exist)
                .and_then(|c| c.map(|c| AuthFile::parse(path, &c)).transpose());
            match parsed {
                Ok(Some(file)) => {
                    debug!("Using the auth file {:?}", path);
                    config.files.push(file);
                }
                Ok(None) => {}
                Err(e) => {
                    config.error = Some(e);
                    break;
                }
            }
        }
        config
    }

    /// A configuration with these credentials and nothing else: no helpers,
    /// no file.  The keys are registries or `registry/namespace` prefixes.
    pub fn from_credentials<'a>(
        credentials: impl IntoIterator<Item = (&'a str, Credentials)>,
    ) -> Self {
        let mut config = Self::default();
        for (key, c) in credentials {
            config = config.with_credentials(key, c);
        }
        config
    }

    /// These credentials for `key` (a registry or a `registry/namespace`
    /// prefix) before anything of the files.
    pub fn with_credentials(mut self, key: &str, c: Credentials) -> Self {
        let key = normalize_auth_key(key);
        self.explicit.retain(|e| e.key != key);
        self.explicit.push(Keyed {
            written: key.clone(),
            key,
            credentials: Ok(c),
        });
        self
    }

    /// The credentials for `repository` of `registry`, if any.
    pub fn lookup(&self, registry: &str, repository: &str) -> Result<Option<Credentials>, String> {
        if let Some(c) = &self.any {
            return Ok(Some(c.clone()));
        }
        self.lookup_stored(registry, repository)
    }

    /// [`lookup`](Self::lookup) for an endpoint that is given the
    /// credentials of the command line only if it is on the host that was
    /// named (`command_line`), not a mirror or a registry on another one.
    pub fn lookup_for(
        &self,
        command_line: bool,
        registry: &str,
        repository: &str,
    ) -> Result<Option<Credentials>, String> {
        if command_line {
            self.lookup(registry, repository)
        } else {
            self.lookup_stored(registry, repository)
        }
    }

    /// The credentials for `repository` of `registry` that were given for
    /// it (a key of the explicit ones, an auth file, a helper), never the
    /// ones of the command line.
    fn lookup_stored(
        &self,
        registry: &str,
        repository: &str,
    ) -> Result<Option<Credentials>, String> {
        let registry = normalize_registry(registry);
        if let Some(c) = best_match(&self.explicit, registry, repository) {
            return c.clone().map(Some);
        }
        // (the key of a push transport is no server of a helper)
        if self.listed.is_empty() || registry.contains("://") {
            return self.lookup_files(registry, repository);
        }
        // (an error is remembered and the next one asked: nothing found and
        // an error is an error, never an anonymous pull)
        let mut failure: Option<String> = None;
        for name in &self.listed {
            let found = if name == AUTH_FILE_HELPER {
                self.lookup_files(registry, repository)
            } else {
                self.answers
                    .get(name, registry, || match &self.runner {
                        Some(r) => r.get_listed(name, registry),
                        None => run_credential_helper(name, registry),
                    })
                    .map_err(|e| format!("credential helper `{name}`: {e}"))
            };
            match found {
                Ok(Some(c)) => return Ok(Some(c)),
                Ok(None) => {}
                Err(e) => {
                    failure.get_or_insert(e);
                }
            }
        }
        match failure {
            Some(e) => Err(e),
            None => Ok(None),
        }
    }

    /// The answer of the auth files for `registry` (normalized).
    fn lookup_files(
        &self,
        registry: &str,
        repository: &str,
    ) -> Result<Option<Credentials>, String> {
        self.check()?;
        for file in &self.files {
            if let Some(answer) = file
                .lookup(registry, repository, self.runner.as_deref(), &self.answers)
                .map_err(|e| format!("auth file `{}`: {e}", file.path.display()))?
            {
                return Ok(answer);
            }
        }
        Ok(None)
    }

    /// Whether a lookup may run a credential helper.
    #[cfg(feature = "net")]
    pub(crate) fn runs_helpers(&self) -> bool {
        self.listed.iter().any(|n| n != AUTH_FILE_HELPER)
            || self
                .files
                .iter()
                .any(|f| f.store.is_some() || !f.helpers.is_empty())
    }

    /// Run the credential helpers in `runner` instead of this process.
    pub fn with_helper_runner(
        mut self,
        runner: std::sync::Arc<super::helper::HelperRunner>,
    ) -> Self {
        self.runner = Some(runner);
        self
    }

    /// This configuration with what a request brought first.
    pub fn with_access(&self, access: &RegistryAccess) -> Self {
        let mut c = self.clone();
        for (key, creds) in &access.auths {
            c = c.with_credentials(key, creds.clone());
        }
        if access.creds.is_some() {
            c.any = access.creds.clone();
        }
        c
    }

    /// The credentials of the `auths` of the files, by key (no helper is
    /// run): what a client sends to the daemon for `--authfile` when it
    /// does not know where the request goes.
    pub fn export(&self) -> Result<std::collections::BTreeMap<String, Credentials>, String> {
        self.check()?;
        let mut out = std::collections::BTreeMap::new();
        for f in self.files.iter().rev() {
            // of the keys that are one, the one written as it is kept goes
            // last: it is the one a lookup takes
            let mut entries: Vec<&Keyed> = f.auths.iter().collect();
            entries.sort_by_key(|e| e.key == e.written);
            for e in entries {
                match &e.credentials {
                    Ok(c) => {
                        out.insert(e.key.clone(), c.clone());
                    }
                    Err(why) => {
                        if velarx_base::conf::first_time(&format!(
                            "auth entry left out: {} {}",
                            f.path.display(),
                            e.written
                        )) {
                            warn!(
                                "Leaving `{}` of `{}` out of the credentials sent: {why}",
                                e.written,
                                f.path.display()
                            );
                        }
                    }
                }
            }
        }
        Ok(out)
    }

    /// The credentials the files have under exactly `key` (no prefix, no
    /// short name; the key of a destination of an external scheme,
    /// `SCHEME://AUTHORITY`): the one entry, if there is one.  What a client
    /// sends to the engine for `--authfile` of such a destination, and what
    /// the engine looks up for the pusher of that scheme.
    pub fn export_exact(
        &self,
        key: &str,
    ) -> Result<std::collections::BTreeMap<String, Credentials>, String> {
        self.check()?;
        let key = normalize_auth_key(key);
        let mut out = std::collections::BTreeMap::new();
        if let Some(c) = self.lookup(&key, "")? {
            out.insert(key, c);
        }
        Ok(out)
    }

    /// The credentials for each of `scopes` (`registry/repository`), the
    /// full lookup of each (helpers included) and nothing else of the
    /// files: what `image complete --authfile` sends for the layers that
    /// need credentials.
    pub fn export_for(
        &self,
        scopes: &[String],
    ) -> Result<std::collections::BTreeMap<String, Credentials>, String> {
        // (a file that cannot be read is an error even when no scope
        // asks for it, as with `export`)
        self.check()?;
        let mut out = std::collections::BTreeMap::new();
        for scope in scopes {
            let (registry, repository) = scope.split_once('/').unwrap_or((scope, ""));
            if let Some(c) = self.lookup(registry, repository)? {
                out.insert(normalize_auth_key(scope), c);
            }
        }
        Ok(out)
    }
}

/// What a client brings to reach the registries of one request: its
/// credentials (`--creds`, `--authfile`, `X-Registry-Auth`) and its
/// certificates (`--cert-dir`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RegistryAccess {
    /// For the endpoints of the request on the host that was named (the
    /// registry of the reference, and what is on its host).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creds: Option<Credentials>,
    /// By registry or `registry/namespace`.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub auths: std::collections::BTreeMap<String, Credentials>,
    /// CA certificates and a client certificate for every registry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certs: Option<super::certs::RawCerts>,
}

impl RegistryAccess {
    /// The credentials as what a call to the engine carries: the position of
    /// a sealed memory file with their JSON (the only descriptor) and the
    /// descriptor; none without credentials.
    pub fn sealed(&self) -> std::io::Result<(Option<u32>, Vec<std::os::fd::OwnedFd>)> {
        if self.is_empty() {
            return Ok((None, Vec::new()));
        }
        let bytes =
            zeroize::Zeroizing::new(serde_json::to_vec(self).map_err(std::io::Error::other)?);
        Ok((Some(0), vec![velarx_base::sealed::sealed_memory(&bytes)?]))
    }

    pub fn is_empty(&self) -> bool {
        self.creds.is_none() && self.auths.is_empty() && self.certs.is_none()
    }

    /// The `X-Registry-Auth` header of the Docker and podman APIs: the
    /// base64 (URL or standard alphabet) of the JSON of one credential
    /// (`username`, `password`, `auth`, `identitytoken`, `registrytoken`,
    /// with `serveraddress` it is for that registry only) or of a map
    /// from registries to credentials.
    pub fn from_registry_auth(header: &str) -> Result<Self, String> {
        let header = header.trim();
        let mut access = Self::default();
        if header.is_empty() {
            return Ok(access);
        }
        use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
        let raw = URL_SAFE
            .decode(header)
            .or_else(|_| URL_SAFE_NO_PAD.decode(header))
            .or_else(|_| BASE64.decode(header))
            .or_else(|_| STANDARD.decode(header.trim_end_matches('=')))
            .map_err(|_| "invalid X-Registry-Auth header".to_string())?;
        let v: serde_json::Value = serde_json::from_slice(&raw)
            .map_err(|_| "invalid X-Registry-Auth header".to_string())?;
        let obj = v.as_object().ok_or("invalid X-Registry-Auth header")?;
        let entry_keys = [
            "username",
            "password",
            "auth",
            "identitytoken",
            "registrytoken",
            "serveraddress",
            "email",
        ];
        let one = |o: &serde_json::Value| -> Result<Option<Credentials>, String> {
            let e: Entry = serde_json::from_value(o.clone())
                .map_err(|_| "invalid credentials in X-Registry-Auth".to_string())?;
            e.credentials()
        };
        if obj.keys().all(|k| entry_keys.contains(&k.as_str())) {
            let server = obj
                .get("serveraddress")
                .and_then(|s| s.as_str())
                .filter(|s| !s.is_empty());
            if let Some(c) = one(&v)? {
                match server {
                    Some(s) => {
                        access.auths.insert(normalize_auth_key(s), c);
                    }
                    None => access.creds = Some(c),
                }
            }
            return Ok(access);
        }
        for (k, e) in obj {
            if let Some(c) = one(e)? {
                access.auths.insert(normalize_auth_key(k), c);
            }
        }
        Ok(access)
    }
}

/// Write `root` to `path` atomically, readable by the owner only.
fn write_auth_file(path: &Path, root: &serde_json::Value) -> Result<(), String> {
    let err = |e: std::io::Error| format!("cannot write `{}`: {e}", path.display());
    let dir = match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => Path::new("."),
    };
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(err)?;
    let data = serde_json::to_vec_pretty(root).map_err(|e| e.to_string())?;
    // created 0600 from the start, never readable by others
    let mut tmp = tempfile::Builder::new()
        .prefix(".auth.json")
        .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o600))
        .tempfile_in(dir)
        .map_err(err)?;
    tmp.write_all(&data).map_err(err)?;
    tmp.as_file().sync_all().map_err(err)?;
    tmp.persist(path).map_err(|e| err(e.error))?;
    Ok(())
}

use std::os::unix::fs::DirBuilderExt;

/// The JSON of the auth file at `path` (an empty object if it does not
/// exist) and its `auths` object.
fn read_root(path: &Path) -> Result<serde_json::Value, String> {
    let root = match read_file(path, false)? {
        Some(c) if !c.trim().is_empty() => serde_json::from_str(&c)
            .map_err(|e| format!("invalid auth file `{}`: {e}", path.display()))?,
        _ => serde_json::json!({}),
    };
    if !root.is_object() || root.get("auths").is_some_and(|a| !a.is_object()) {
        return Err(format!("invalid auth file `{}`", path.display()));
    }
    Ok(root)
}

/// Remove the keys of `auths` that normalize to `key`; how many.
fn remove_keys(root: &mut serde_json::Value, key: &str) -> usize {
    let Some(auths) = root.get_mut("auths").and_then(|a| a.as_object_mut()) else {
        return 0;
    };
    let gone: Vec<String> = auths
        .keys()
        .filter(|k| normalize_auth_key(k) == key)
        .cloned()
        .collect();
    for k in &gone {
        auths.remove(k);
    }
    gone.len()
}

/// Which auth file `login` and `logout` change.
#[derive(Debug, Clone, Default)]
pub enum AuthTarget {
    /// [`default_auth_file`].
    #[default]
    Default,
    /// The file of `--authfile`.
    File(PathBuf),
    /// The Docker configuration of `--compat-auth-file`: Docker's key for
    /// the Hub, no namespaced key.
    Docker(PathBuf),
}

impl AuthTarget {
    /// The file.
    pub fn path(&self) -> Result<PathBuf, String> {
        match self {
            Self::Default => default_auth_file(),
            Self::File(p) | Self::Docker(p) => Ok(p.clone()),
        }
    }

    /// The file when it was named.
    pub fn named(&self) -> Option<&Path> {
        match self {
            Self::Default => None,
            Self::File(p) | Self::Docker(p) => Some(p),
        }
    }

    /// A Docker configuration holds registries, not their namespaces.
    fn check_key(&self, key: &str) -> Result<(), String> {
        if matches!(self, Self::Docker(_)) && key.contains('/') {
            return Err(format!(
                "credentials cannot be recorded in the Docker-compatible format with the namespaced key `{key}`"
            ));
        }
        Ok(())
    }
}

/// Where credentials were put.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoredIn {
    File(PathBuf),
    /// The credential helper of that name.
    Helper(String),
}

/// The helper the file names for `key` in its `credHelpers`, and the key as
/// it is written there (the server the helper knows it by).
fn file_helper(root: &serde_json::Value, key: &str) -> Option<(String, String)> {
    root.get("credHelpers")?
        .as_object()?
        .iter()
        .find(|(k, _)| normalize_auth_key(k) == key)
        .and_then(|(k, v)| Some((v.as_str()?.to_string(), k.clone())))
}

/// The default auth file once more, with `key` out of its `auths`, after a
/// helper kept or forgot the credentials: a running fetcher sees a login
/// by the change of that file, and no old clear text stays.  A failure is
/// only told at the debug level.
fn rewrite_without(path: &Path, key: &str) {
    let done = read_root(path).and_then(|mut root| {
        remove_keys(&mut root, key);
        write_auth_file(path, &root)
    });
    if let Err(e) = done {
        debug!("The auth file `{}` was not rewritten: {e}", path.display());
    }
}

/// The list of helpers that apply to `target`: the one of registries.conf
/// for the default file, none for a file that was asked for.
fn listed_for<'a>(target: &AuthTarget, helpers: &'a [String]) -> &'a [String] {
    match target {
        AuthTarget::Default => helpers,
        _ => &[],
    }
}

/// Fails if a helper that a lookup asks before the place of the new login
/// (`earlier`: they failed to keep it, or a namespaced key skipped them)
/// has credentials for `host`: its answer would hide the new login.  A
/// helper that has none, or fails, is no obstacle.  What it answers is
/// neither shown nor logged.
fn not_hidden_by(earlier: &[&str], host: &str) -> Result<(), String> {
    for name in earlier {
        if matches!(
            run_credential_helper(name, host),
            Ok(HelperAnswer {
                credentials: Some(_),
                ..
            })
        ) {
            return Err(format!(
                "the credential helper {name} already has credentials for {host} and is asked first: log out of {host}, or change the order"
            ));
        }
    }
    Ok(())
}

/// Store the credentials for `registry` (or a `registry/namespace`) in the
/// first entry of `helpers` (`credential-helpers`; for the default file
/// only) that takes them, as a lookup walks the list.  A name is the helper
/// of that name, and a namespaced key goes to the next entry.  At
/// `containers-auth.json` (also what a list that is empty or of a file that
/// was asked for comes to) the helper that the file names for it in
/// `credHelpers` gets them, else they are written in the auth file of
/// `target`.  A helper that fails is warned about and the next one is asked;
/// when none is left the error is the first one's.  A login that a lookup
/// would not find is refused: before it is stored at a later place, each
/// earlier helper that failed or was skipped is asked for the registry
/// (the key up to its first `/`), and one that has credentials stops the
/// login; so does a `credHelpers` entry of the file for the registry when
/// the key has a namespace, as that helper answers for all of it.  In a
/// Docker configuration the Hub is `https://index.docker.io/v1/`, as Docker
/// writes it.  A failure never has the password.
pub fn store_credentials(
    target: &AuthTarget,
    helpers: &[String],
    registry: &str,
    username: &str,
    password: &str,
) -> Result<StoredIn, String> {
    if registry.is_empty() {
        return Err("invalid empty registry".into());
    }
    if username.contains(':') {
        return Err("the user name cannot contain `:`".into());
    }
    let key = normalize_auth_key(registry);
    target.check_key(&key)?;
    let path = target.path()?;
    // (a file that cannot be read stops the login before a helper is asked)
    read_root(&path)?;
    // (the key of a push transport is kept in the file: no helper knows it)
    let list = if key.contains("://") {
        &[]
    } else {
        listed_for(target, helpers)
    };
    let host = key.split('/').next().unwrap_or(&key);
    let mut failure = None;
    let mut earlier: Vec<&str> = Vec::new();
    for name in list {
        if name == AUTH_FILE_HELPER {
            break;
        }
        if key.contains('/') {
            earlier.push(name);
            continue;
        }
        not_hidden_by(&earlier, host)?;
        match helper_store(name, &key, username, password) {
            Ok(()) => {
                rewrite_without(&path, &key);
                return Ok(StoredIn::Helper(name.clone()));
            }
            Err(e) => {
                warn!("The credential helper `{name}` did not keep the credentials: {e}");
                failure.get_or_insert(e);
                earlier.push(name);
            }
        }
    }
    if !list.is_empty() && !list.iter().any(|n| n == AUTH_FILE_HELPER) {
        return Err(failure.unwrap_or_else(|| {
            format!(
                "no credential helper of credential-helpers can keep the credentials of `{key}`"
            )
        }));
    }
    // the place of `containers-auth.json`: the file's own helper, else the file
    if !key.contains("://") {
        not_hidden_by(&earlier, host)?;
        let root = read_root(&path)?;
        if key.contains('/') {
            // (a lookup asks the helper of the host, and its answer is final)
            if let Some((name, _)) = file_helper(&root, host) {
                return Err(format!(
                    "the auth file gives {host} to the credential helper {name}, which answers for every namespace of it: log in to {host}, or take it out of credHelpers"
                ));
            }
        }
        if let Some((name, server)) = file_helper(&root, &key) {
            helper_store(&name, &server, username, password)?;
            rewrite_without(&path, &key);
            return Ok(StoredIn::Helper(name));
        }
    }
    // (read again: a helper may have taken long, and the file changed)
    store_in_file(target, read_root(&path)?, &path, &key, username, password)?;
    Ok(StoredIn::File(path))
}

fn store_in_file(
    target: &AuthTarget,
    mut root: serde_json::Value,
    path: &Path,
    key: &str,
    username: &str,
    password: &str,
) -> Result<(), String> {
    remove_keys(&mut root, key);
    let key = match target {
        AuthTarget::Docker(_) if key == "docker.io" => "https://index.docker.io/v1/".to_string(),
        _ => key.to_string(),
    };
    let auths = root
        .as_object_mut()
        .ok_or("invalid auth file")?
        .entry("auths")
        .or_insert_with(|| serde_json::json!({}));
    if let Some(auths) = auths.as_object_mut() {
        auths.insert(
            key,
            serde_json::json!({ "auth": BASE64.encode(format!("{username}:{password}")) }),
        );
    }
    write_auth_file(path, &root)
}

/// The errors of a logout that went on after them, as one.
fn together(errors: Vec<String>) -> Result<(), String> {
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

/// Remove the credentials for `registry` from every one of `helpers`
/// (default file only), from the helper the auth file names for it and from
/// the auth file; "not logged into" when none had them.  A helper that fails
/// does not stop the others, nor the removal from the file: the errors come
/// at the end.
pub fn remove_credentials(
    target: &AuthTarget,
    helpers: &[String],
    registry: &str,
) -> Result<(), String> {
    let key = normalize_auth_key(registry);
    target.check_key(&key)?;
    let path = target.path()?;
    let root = read_root(&path)?;
    let mut errors = Vec::new();
    let mut had = false;
    let mut erase = |name: &str, server: &str| match helper_erase(name, server) {
        Ok(erased) => had |= erased,
        Err(e) => errors.push(e),
    };
    if !key.contains("://") {
        if !key.contains('/') {
            for name in listed_for(target, helpers) {
                if name != AUTH_FILE_HELPER {
                    erase(name, &key);
                }
            }
        }
        if let Some((name, server)) = file_helper(&root, &key) {
            erase(&name, &server);
        }
    }
    // (read again: a helper may have taken long, and the file changed)
    let mut root = read_root(&path)?;
    let in_file = remove_keys(&mut root, &key) > 0;
    if in_file || had {
        write_auth_file(&path, &root)?;
    }
    if !(in_file || had) && errors.is_empty() {
        return Err(format!("not logged into {registry}"));
    }
    together(errors)
}

/// Remove every credential of the auth file of `target`, of the helpers
/// the file names in `credHelpers` and, for the default file, of every one
/// of `helpers` (`list` and `erase` for each; one that is not installed is
/// skipped).  A helper that fails does not stop the others, nor the removal
/// from the file: the errors come at the end.
pub fn remove_all_credentials(target: &AuthTarget, helpers: &[String]) -> Result<(), String> {
    let path = target.path()?;
    let root = read_root(&path)?;
    let mut errors = Vec::new();
    let mut servers: Vec<(String, String)> = Vec::new();
    if let Some(named) = root.get("credHelpers").and_then(|h| h.as_object()) {
        for (server, name) in named {
            if let Some(name) = name.as_str() {
                servers.push((name.to_string(), server.clone()));
            }
        }
    }
    for name in listed_for(target, helpers) {
        if name == AUTH_FILE_HELPER {
            continue;
        }
        match helper_list(name) {
            Ok(listed) => servers.extend(listed.into_iter().map(|s| (name.clone(), s))),
            Err(e) if e.contains("not found in the search path") => {}
            Err(e) => errors.push(e),
        }
    }
    for (name, server) in servers {
        match helper_erase(&name, &server) {
            Ok(_) => {}
            Err(e) if e.contains("not found in the search path") => {}
            Err(e) => errors.push(e),
        }
    }
    // (read again: a helper may have taken long, and the file changed)
    let mut root = read_root(&path)?;
    if let Some(o) = root.as_object_mut() {
        o.insert("auths".into(), serde_json::json!({}));
    }
    write_auth_file(&path, &root)?;
    together(errors)
}

/// A helper is named `docker-credential-NAME` and found in `$PATH`: the
/// name cannot make it a path.
pub(crate) fn valid_helper_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// The search path of the credential helpers of root, wherever they run
/// (`sudo` may keep the `PATH` of the user).
pub const ROOT_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin";

/// The executable `program` in the absolute entries of `search`: an empty
/// or relative entry would look in the current directory.
fn find_helper(program: &str, search: &std::ffi::OsStr) -> Option<std::path::PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    std::env::split_paths(search)
        .filter(|d| d.is_absolute())
        .map(|d| d.join(program))
        .find(|p| {
            std::fs::metadata(p)
                .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
                .unwrap_or(false)
        })
}

/// Run `docker-credential-NAME get` with `server` on its input: the
/// credentials, `None` if it has none.  It runs at most the time of
/// [`HelperLimits`], its answer is capped and its errors discarded.
fn run_credential_helper(name: &str, server: &str) -> Result<HelperAnswer, String> {
    run_credential_helper_in(name, server, None, HelperLimits::default())
}

/// Whether `fd` is readable (or hung up) before `deadline`.
fn wait_ready(fd: impl std::os::fd::AsFd, deadline: Instant) -> bool {
    use rustix::event::{poll, PollFd, PollFlags};
    let mut fds = [PollFd::new(&fd, PollFlags::IN)];
    loop {
        // (what is left of the time, again after a signal)
        let left = deadline.saturating_duration_since(Instant::now());
        let timeout = rustix::event::Timespec {
            tv_sec: i64::try_from(left.as_secs()).unwrap_or(i64::MAX),
            tv_nsec: i64::from(left.subsec_nanos()),
        };
        match poll(&mut fds, Some(&timeout)) {
            Err(rustix::io::Errno::INTR) => continue,
            Ok(n) => return n > 0,
            Err(_) => return false,
        }
    }
}

/// Read `from` to its end into `out`, or until `limit` bytes are there:
/// false when `deadline` came first.
fn read_until_end(
    from: &mut std::process::ChildStdout,
    out: &mut Vec<u8>,
    limit: u64,
    deadline: Instant,
) -> std::io::Result<bool> {
    while (out.len() as u64) < limit {
        if !wait_ready(&*from, deadline) {
            return Ok(false);
        }
        // (read into `out` itself: the answer holds a secret, no other
        // buffer gets a copy of it)
        let have = out.len();
        let want = 8192.min((limit - have as u64) as usize);
        out.resize(have + want, 0);
        let read = from.read(&mut out[have..]);
        out.truncate(have + *read.as_ref().unwrap_or(&0));
        match read {
            Ok(0) => break,
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

/// What a helper is asked to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verb {
    Get,
    Store,
    Erase,
    List,
}

impl Verb {
    fn arg(self) -> &'static str {
        match self {
            Self::Get => "get",
            Self::Store => "store",
            Self::Erase => "erase",
            Self::List => "list",
        }
    }
}

/// What a helper that ran to its end said: how it ended and its
/// output (it may hold a secret: kept in a buffer that is cleared).
pub(crate) struct HelperOut {
    pub status: std::process::ExitStatus,
    pub out: zeroize::Zeroizing<Vec<u8>>,
}

impl HelperOut {
    /// The first 300 printable characters of the output, for an error
    /// text: never what was sent to the helper.
    fn snippet(&self) -> String {
        String::from_utf8_lossy(&self.out)
            .chars()
            .filter(|c| !c.is_control())
            .take(300)
            .collect()
    }

    fn says_not_found(&self) -> bool {
        String::from_utf8_lossy(&self.out).contains("credentials not found")
    }
}

/// Run `docker-credential-NAME VERB` with `input` on its standard input,
/// the helper looked for in `dir` instead of `$PATH` when given, and
/// `limits` instead of the usual ones (a test does not change the
/// environment of the process, which its other tests share).  The input of
/// `store` goes in a sealed memory file (it holds a secret and may be longer
/// than a pipe takes at once), the others in a pipe.  It runs at most the
/// time of the limits, its answer is capped and its error output discarded.
fn call_helper(
    name: &str,
    verb: Verb,
    input: &[u8],
    dir: Option<&std::path::Path>,
    limits: HelperLimits,
) -> Result<HelperOut, String> {
    if !valid_helper_name(name) {
        return Err(format!("invalid credential helper name `{name}`"));
    }
    let program = format!("docker-credential-{name}");
    let path = match dir {
        Some(d) => d.join(&program),
        None => {
            let search = if velarx_base::ids::rootful().map_err(|e| e.to_string())? {
                Some(std::ffi::OsString::from(ROOT_PATH))
            } else {
                std::env::var_os("PATH")
            };
            find_helper(&program, search.as_deref().unwrap_or_default())
                .ok_or_else(|| format!("cannot run `{program}`: not found in the search path"))?
        }
    };
    let stdin = if verb == Verb::Store {
        let fd = velarx_base::sealed::sealed_memory(input)
            .map_err(|e| format!("cannot run `{program}`: {e}"))?;
        rustix::fs::seek(&fd, rustix::fs::SeekFrom::Start(0))
            .map_err(|e| format!("cannot run `{program}`: {e}"))?;
        Stdio::from(fd)
    } else {
        // (written whole before the answer is read: no longer than what a
        // pipe takes at once, so a helper that does not read it cannot block
        // this)
        if input.len() > libc::PIPE_BUF {
            return Err(format!(
                "cannot run `{program}`: the server name is too long"
            ));
        }
        Stdio::piped()
    };
    let mut child = Command::new(&path)
        .arg(verb.arg())
        .stdin(stdin)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("cannot run `{program}`: {e}"))?;
    let pidfd = rustix::process::pidfd_open(
        rustix::process::Pid::from_child(&child),
        rustix::process::PidfdFlags::empty(),
    )
    .map_err(|e| format!("cannot watch `{program}`: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        // a helper that does not read its input fails below
        let _ = stdin.write_all(input);
    }
    // (no thread reads for the caller: a caller that forks next has to be
    // single-threaded, and a thread that was joined is still counted by the
    // kernel for a moment)
    let deadline = Instant::now() + limits.timeout;
    let mut out = zeroize::Zeroizing::new(Vec::new());
    let read = match child.stdout.take() {
        Some(mut stdout) => read_until_end(&mut stdout, &mut out, limits.max_output + 1, deadline),
        None => Ok(true),
    };
    // (a helper that writes too much, or does not end, is killed by the
    // timeout)
    if matches!(read, Ok(false)) || !wait_ready(&pidfd, deadline) {
        let _ = rustix::process::pidfd_send_signal(&pidfd, rustix::process::Signal::KILL);
        if wait_ready(&pidfd, Instant::now() + KILL_GRACE) {
            let _ = child.wait();
        }
        return Err(format!("`{program}` timed out"));
    }
    let status = child.wait();
    read.map_err(|e| format!("cannot read the answer of `{program}`: {e}"))?;
    let status = status.map_err(|e| format!("`{program}`: {e}"))?;
    if out.len() as u64 > limits.max_output {
        return Err(format!("the answer of `{program}` is too big"));
    }
    Ok(HelperOut { status, out })
}

/// [`run_credential_helper`] with the helper looked for in `dir` when given.
fn run_credential_helper_in(
    name: &str,
    server: &str,
    dir: Option<&std::path::Path>,
    limits: HelperLimits,
) -> Result<HelperAnswer, String> {
    let none = HelperAnswer {
        credentials: None,
        valid_secs: None,
    };
    let program = format!("docker-credential-{name}");
    let HelperOut { status, out } = call_helper(name, Verb::Get, server.as_bytes(), dir, limits)?;
    let not_found = String::from_utf8_lossy(&out).contains("credentials not found");
    if !status.success() {
        if not_found {
            return Ok(none);
        }
        return Err(format!("`{program}` failed: {status}"));
    }
    if out.is_empty() || not_found {
        return Ok(none);
    }
    #[derive(Deserialize)]
    struct Answer {
        #[serde(rename = "Username", default)]
        username: String,
        #[serde(rename = "Secret", default)]
        secret: String,
        #[serde(rename = "ExpiresAt", default)]
        expires_at: Option<String>,
    }
    let answer: Answer =
        serde_json::from_slice(&out).map_err(|_| format!("invalid answer from `{program}`"))?;
    if answer.secret.is_empty() {
        return Ok(none);
    }
    // (an expiry that is not RFC 3339 is none)
    let valid_secs = answer
        .expires_at
        .as_deref()
        .and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok())
        .map(|t| {
            u64::try_from((t.with_timezone(&chrono::Utc) - chrono::Utc::now()).num_seconds())
                .unwrap_or(0)
        });
    Ok(HelperAnswer {
        credentials: Some(if answer.username == "<token>" {
            Credentials {
                identity_token: Some(answer.secret),
                ..Default::default()
            }
        } else {
            Credentials::basic(&answer.username, &answer.secret)
        }),
        valid_secs,
    })
}

/// The text of a failure of `erase` or `list` (nothing secret is sent to
/// them): what the helper printed, the first 300 printable characters.
fn failure_of(program: &str, what: &str, done: &HelperOut) -> String {
    let said = done.snippet();
    if said.is_empty() {
        format!("`{program}` failed to {what}: {}", done.status)
    } else {
        format!("`{program}` failed to {what}: {said}")
    }
}

/// The text of a failure of `store`: the name of the helper and its exit
/// status, never its text.  A helper may print its input back in another
/// form (base64, `\u003c` escapes), which no check of the text can tell
/// from any other.
fn store_failure(program: &str, done: &HelperOut) -> String {
    format!(
        "`{program}` failed to store the credentials: {}",
        done.status
    )
}

/// Give the credentials of `server` to `docker-credential-NAME store`.
pub fn helper_store(name: &str, server: &str, username: &str, secret: &str) -> Result<(), String> {
    helper_store_in(
        name,
        server,
        username,
        secret,
        None,
        HelperLimits::default(),
    )
}

fn helper_store_in(
    name: &str,
    server: &str,
    username: &str,
    secret: &str,
    dir: Option<&std::path::Path>,
    limits: HelperLimits,
) -> Result<(), String> {
    // (the secret is written once, into a buffer that never grows and is
    // wiped: JSON escapes a byte in six at most)
    #[derive(Serialize)]
    struct StoreInput<'a> {
        #[serde(rename = "ServerURL")]
        server: &'a str,
        #[serde(rename = "Username")]
        username: &'a str,
        #[serde(rename = "Secret")]
        secret: &'a str,
    }
    let mut input = zeroize::Zeroizing::new(Vec::with_capacity(
        (server.len() + username.len() + secret.len()) * 6 + 64,
    ));
    serde_json::to_writer(
        &mut *input,
        &StoreInput {
            server,
            username,
            secret,
        },
    )
    .map_err(|e| e.to_string())?;
    let done = call_helper(name, Verb::Store, &input, dir, limits)?;
    if done.status.success() {
        return Ok(());
    }
    Err(store_failure(&format!("docker-credential-{name}"), &done))
}

/// Have `docker-credential-NAME erase` forget `server`: whether it had it.
pub fn helper_erase(name: &str, server: &str) -> Result<bool, String> {
    helper_erase_in(name, server, None, HelperLimits::default())
}

fn helper_erase_in(
    name: &str,
    server: &str,
    dir: Option<&std::path::Path>,
    limits: HelperLimits,
) -> Result<bool, String> {
    let done = call_helper(name, Verb::Erase, server.as_bytes(), dir, limits)?;
    if done.status.success() {
        return Ok(true);
    }
    if done.says_not_found() {
        return Ok(false);
    }
    Err(failure_of(
        &format!("docker-credential-{name}"),
        "erase the credentials",
        &done,
    ))
}

/// The servers `docker-credential-NAME list` knows.
pub fn helper_list(name: &str) -> Result<Vec<String>, String> {
    helper_list_in(name, None, HelperLimits::default())
}

fn helper_list_in(
    name: &str,
    dir: Option<&std::path::Path>,
    limits: HelperLimits,
) -> Result<Vec<String>, String> {
    let done = call_helper(name, Verb::List, b"", dir, limits)?;
    if !done.status.success() {
        return Err(failure_of(
            &format!("docker-credential-{name}"),
            "list the credentials",
            &done,
        ));
    }
    let listed: std::collections::BTreeMap<String, serde_json::Value> =
        serde_json::from_slice(&done.out)
            .map_err(|_| format!("invalid answer from `docker-credential-{name}`"))?;
    Ok(listed.into_keys().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_answer_is_kept_at_most_answer_max_ttl() {
        let answers = HelperAnswers::default();
        let far = || {
            Ok(HelperAnswer {
                credentials: Some(Credentials::basic("u", "p")),
                valid_secs: Some(10 * 365 * 24 * 3600),
            })
        };
        answers.get("h", "s", far).unwrap();
        let kept = answers.kept.lock().unwrap();
        let (until, _) = kept.get(&("h".into(), "s".into())).unwrap();
        assert!(*until <= Instant::now() + ANSWER_MAX_TTL);
        drop(kept);
        // a failure is not kept: the next lookup asks again
        assert!(answers.get("h", "t", || Err("no".into())).is_err());
        let mut asked = false;
        answers
            .get("h", "t", || {
                asked = true;
                far()
            })
            .unwrap();
        assert!(asked);
    }

    /// The text of a failed `store` is the helper and its exit status: a
    /// helper may print its input as it was, in base64, or with the escapes
    /// of Go's JSON (`\u003c`), and no text of it is shown.  The text of an
    /// `erase` that fails is shown.
    #[test]
    fn a_failed_store_shows_no_text_of_the_helper() {
        let d = tempfile::tempdir().unwrap();
        let w = |name: &str, body: &str| {
            velarx_base::testing::write_script(
                &d.path().join(format!("docker-credential-{name}")),
                body,
            )
        };
        w("echo", "cat; exit 1");
        w("half", "head -c 330 | tail -c 100; exit 1");
        w("b64", "base64 -w0; exit 1");
        w("goescape", "sed 's/</\\\\u003c/g'; exit 1");
        w("quiet", "echo 'the vault is locked'; exit 1");
        w("eraser", "echo 'the vault is locked'; exit 1");
        let limits = HelperLimits::default();
        let long = "k".repeat(400) + "ZZZZ-rest-of-it";
        for (helper, secret) in [
            ("echo", "TOPSECRET"),
            ("echo", long.as_str()),
            ("echo", "pa\"ss\\word-with-a-quote"),
            ("half", long.as_str()),
            ("b64", "TOPSECRET-in-base64"),
            ("goescape", "pass<word>with<angle"),
            ("quiet", "TOPSECRET"),
        ] {
            let e =
                helper_store_in(helper, "r.io", "u", secret, Some(d.path()), limits).unwrap_err();
            assert!(
                e.starts_with(&format!(
                    "`docker-credential-{helper}` failed to store the credentials: "
                )) && e.contains("exit"),
                "{e}"
            );
            assert!(
                e.len() < 120 && !e.contains("kkkk") && !e.contains("vault"),
                "{helper}: {e}"
            );
        }
        let e = helper_erase_in("eraser", "r.io", Some(d.path()), limits).unwrap_err();
        assert!(e.contains("the vault is locked"), "{e}");
    }

    fn file(json: &str) -> AuthConfig {
        AuthConfig {
            files: vec![AuthFile::parse(Path::new("t.json"), json).unwrap()],
            ..Default::default()
        }
    }

    fn user(c: Option<Credentials>) -> String {
        c.map(|c| format!("{}:{}", c.username, c.password))
            .unwrap_or_default()
    }

    #[test]
    fn test_decode_auth() {
        let c = file(&format!(
            r#"{{"auths": {{"r.io": {{"auth": "{}"}}, "s.io": {{"username": "u", "password": "p"}}}}}}"#,
            BASE64.encode("myuser:my:complex:password")
        ));
        assert_eq!(
            user(c.lookup("r.io", "x").unwrap()),
            "myuser:my:complex:password"
        );
        assert_eq!(user(c.lookup("s.io", "x").unwrap()), "u:p");
        // an entry that cannot be decoded is an error of its own lookups
        let bad = file(r#"{"auths": {"r.io": {"auth": "%%"}}}"#);
        assert!(bad.lookup("r.io", "x").is_err());
        assert!(bad.lookup("s.io", "x").unwrap().is_none());
        // the file itself is still an error when it is not an object
        assert!(AuthFile::parse(Path::new("t"), "[]").is_err());
    }

    #[test]
    fn test_scoped_keys() {
        let c = file(&format!(
            r#"{{"auths": {{
                "quay.io": {{"auth": "{}"}},
                "quay.io/org": {{"auth": "{}"}},
                "quay.io/org/img": {{"auth": "{}"}},
                "https://index.docker.io/v1/": {{"auth": "{}"}}
            }}}}"#,
            BASE64.encode("a:1"),
            BASE64.encode("b:2"),
            BASE64.encode("c:3"),
            BASE64.encode("d:4")
        ));
        assert_eq!(user(c.lookup("quay.io", "other/x").unwrap()), "a:1");
        assert_eq!(user(c.lookup("quay.io", "org/x").unwrap()), "b:2");
        assert_eq!(user(c.lookup("quay.io", "org/img").unwrap()), "c:3");
        assert_eq!(user(c.lookup("quay.io", "organization/x").unwrap()), "a:1");
        assert_eq!(
            user(c.lookup("registry-1.docker.io", "library/a").unwrap()),
            "d:4"
        );
        assert!(c.lookup("ghcr.io", "x").unwrap().is_none());
    }

    /// What the keys of a file are for: the host of the key, nothing
    /// that only looks like it, and the forms Docker and podman write.
    #[test]
    fn the_keys_of_a_file_are_for_the_host_they_name() {
        let entry = |u: &str| format!(r#"{{"auth": "{}"}}"#, BASE64.encode(format!("{u}:x")));
        let json = format!(
            r#"{{"auths": {{
                "r.test/": {},
                "https://p.test:5000/v2/": {},
                "http://q.test/": {},
                "https://good@e.test/": {},
                "r.test/ns/": {},
                "docker.io": {},
                "https://index.docker.io/v1/": {}
            }}}}"#,
            entry("a"),
            entry("b"),
            entry("c"),
            entry("d"),
            entry("e"),
            entry("f"),
            entry("g"),
        );
        let c = file(&json);
        let who = |h: &str, r: &str| user(c.lookup(h, r).unwrap());
        // a trailing slash and a scheme are not part of the key; the path
        // after the host of a key with a scheme is dropped
        assert_eq!(who("r.test", "x"), "a:x");
        assert_eq!(who("p.test:5000", "x"), "b:x");
        assert_eq!(who("p.test", "x"), "");
        assert_eq!(who("q.test", "x"), "c:x");
        // user information is part of the host the key names
        assert_eq!(who("e.test", "x"), "");
        assert_eq!(who("good", "x"), "");
        assert_eq!(who("good@e.test", "x"), "d:x");
        assert_eq!(who("r.test", "ns/x"), "e:x");
        assert_eq!(who("r.test", "nsx/x"), "a:x");
        assert_eq!(who("r.test.evil.org", "ns/x"), "");
        // two keys of one name: the one written as it is kept
        assert_eq!(who("docker.io", "library/a"), "f:x");
        assert_eq!(who("index.docker.io", "library/a"), "f:x");
    }

    /// The `auth` value is split at its first colon; a password may have
    /// more, a user none; what is not the base64 of UTF-8 is an error of
    /// the lookups of that entry, a value without a colon is no entry.
    #[test]
    fn the_auth_value_is_split_at_the_first_colon() {
        let one = |decoded: &[u8]| {
            AuthFile::parse(
                Path::new("t"),
                &format!(
                    r#"{{"auths": {{"r.io": {{"auth": "{}"}}}}}}"#,
                    BASE64.encode(decoded)
                ),
            )
            .unwrap()
        };
        let c = |f: AuthFile| AuthConfig {
            files: vec![f],
            ..Default::default()
        };
        assert_eq!(
            user(c(one(b"u:p:q:")).lookup("r.io", "x").unwrap()),
            "u:p:q:"
        );
        assert_eq!(user(c(one(b"u:")).lookup("r.io", "x").unwrap()), "u:");
        // no user and no token: no credentials, not an empty user
        assert!(c(one(b":pw")).lookup("r.io", "x").unwrap().is_none());
        assert!(c(one(b"u\xff:p")).lookup("r.io", "x").is_err());
        assert!(c(one(b"nocolon")).lookup("r.io", "x").unwrap().is_none());
        // a NUL or a line end in the password is bytes of the base64 of the
        // `Basic` value, never a line of the request
        let got = c(one(b"u:p\r\nX: y\0"))
            .lookup("r.io", "x")
            .unwrap()
            .unwrap();
        assert_eq!(got.password, "p\r\nX: y\0");
        let b64 = BASE64.encode(format!("{}:{}", got.username, got.password));
        assert!(b64
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=')));
    }

    /// A `credHelpers` key is a host: the Hub under its names, nothing with
    /// a path and no other host.
    #[test]
    fn a_helper_is_the_one_of_the_host_only() {
        let f = AuthFile::parse(
            Path::new("t"),
            r#"{"credHelpers": {"r.test": "a", "https://index.docker.io/v1/": "h", "s.test/ns": "n", "t.test:5000": "t"}}"#,
        )
        .unwrap();
        let named = |r: &str| f.helper_for(r).map(|(h, _)| h);
        assert_eq!(named("r.test").as_deref(), Some("a"));
        assert_eq!(named("docker.io").as_deref(), Some("h"));
        assert_eq!(named("s.test"), None);
        assert_eq!(named("r.test.evil.org"), None);
        assert_eq!(named("t.test"), None);
        assert_eq!(named("t.test:5000").as_deref(), Some("t"));
    }

    #[test]
    fn test_tokens() {
        let c = file(
            r#"{"auths": {"r.io": {"identitytoken": "refresh"}, "s.io": {"registrytoken": "bearer"}}}"#,
        );
        assert_eq!(
            c.lookup("r.io", "x")
                .unwrap()
                .unwrap()
                .identity_token
                .as_deref(),
            Some("refresh")
        );
        assert_eq!(
            c.lookup("s.io", "x")
                .unwrap()
                .unwrap()
                .registry_token
                .as_deref(),
            Some("bearer")
        );
    }

    /// The credentials of a destination of an external scheme are the entry
    /// of exactly `SCHEME://AUTHORITY`: no entry of a registry, whatever the
    /// text could be taken for, and no prefix of a path.
    #[test]
    fn test_the_credentials_of_a_transport_key_are_the_entry_of_that_key() {
        let c = file(&format!(
            r#"{{"auths": {{"docker.io": {{"auth": "{}"}}, "s3://bucket": {{"auth": "{}"}}, "quay.io": {{"auth": "{}"}}}}}}"#,
            BASE64.encode("hub:1"),
            BASE64.encode("s3:2"),
            BASE64.encode("quay:3"),
        ));
        let got = c.export_exact("s3://bucket").unwrap();
        assert_eq!(got.keys().collect::<Vec<_>>(), ["s3://bucket"]);
        assert_eq!(user(got.get("s3://bucket").cloned()), "s3:2");
        // (what a docker reference would resolve to is not an entry of it)
        for key in ["s3://bucket2", "s3://other", "s3://"] {
            assert!(c.export_exact(key).unwrap().is_empty(), "{key}");
        }
        assert!(c.export_exact("fake://bucket").unwrap().is_empty());
        assert_eq!(normalize_auth_key("s3://bucket/"), "s3://bucket");
        assert_eq!(normalize_auth_key("S3://Bucket:9000/"), "s3://bucket:9000");
    }

    #[test]
    fn a_bad_entry_is_an_error_for_its_own_registry_only() {
        let c = file(&format!(
            r#"{{"auths": {{"a.io": {{"auth": "%%"}}, "b.io": {{"auth": "{}"}}, "c.io": {{}}, "d.io": {{"auth": 5}}}}}}"#,
            BASE64.encode("u:p")
        ));
        let err = c.lookup("a.io", "x").unwrap_err();
        assert!(err.contains("a.io"), "{err}");
        assert_eq!(user(c.lookup("b.io", "x").unwrap()), "u:p");
        assert!(c.lookup("c.io", "x").unwrap().is_none());
        let err = c.lookup("d.io", "x").unwrap_err();
        assert!(!err.contains('5'), "{err}");
        // what is sent for an unknown registry leaves the bad entries out
        let sent = c.export().unwrap();
        assert_eq!(sent.keys().collect::<Vec<_>>(), ["b.io"]);
        assert!(c.export_for(&["a.io/x".to_string()]).is_err());
        assert!(c.export_for(&["b.io/x".to_string()]).is_ok());
    }

    #[test]
    fn a_docker_file_keeps_dockers_key_for_the_hub() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("config.json");
        std::fs::write(
            &p,
            r#"{"auths":{"https://index.docker.io/v1/":{"auth":"b2xkOm9sZA=="},"index.docker.io":{"auth":"b2xkOm9sZA=="},"quay.io":{"auth":"b2xkOm9sZA=="}},"credsStore":"x"}"#,
        )
        .unwrap();
        let target = AuthTarget::Docker(p.clone());
        store_credentials(&target, &[], "docker.io", "u", "p").unwrap();
        let root: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
        let mut keys: Vec<_> = root["auths"].as_object().unwrap().keys().cloned().collect();
        keys.sort();
        assert_eq!(keys, ["https://index.docker.io/v1/", "quay.io"]);
        assert_eq!(root["credsStore"], "x");
        let c = AuthConfig::load_file(&p);
        assert_eq!(user(c.lookup("docker.io", "library/a").unwrap()), "u:p");
        // another file keeps the short key
        let q = d.path().join("auth.json");
        store_credentials(&AuthTarget::File(q.clone()), &[], "docker.io", "u", "p").unwrap();
        assert!(std::fs::read_to_string(&q)
            .unwrap()
            .contains("\"docker.io\""));
        remove_credentials(&target, &[], "docker.io").unwrap();
        let root: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
        assert_eq!(root["auths"].as_object().unwrap().len(), 1);
    }

    #[test]
    fn a_docker_file_takes_no_namespace() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("config.json");
        let target = AuthTarget::Docker(p.clone());
        let e = store_credentials(&target, &[], "quay.io/org", "u", "p").unwrap_err();
        assert!(e.contains("namespaced key"), "{e}");
        assert!(remove_credentials(&target, &[], "quay.io/org").is_err());
        assert!(!p.exists());
        store_credentials(&AuthTarget::File(p.clone()), &[], "quay.io/org", "u", "p").unwrap();
    }

    #[test]
    fn a_null_entry_is_no_entry() {
        let c = file(r#"{"auths": {"a.io": null}}"#);
        assert!(c.lookup("a.io", "x").unwrap().is_none());
    }

    #[test]
    fn a_longer_bad_key_does_not_hide_a_good_one_without_a_colon() {
        let c = file(&format!(
            r#"{{"auths": {{"quay.io": {{"auth": "{}"}}, "quay.io/org": {{"auth": "{}"}}}}}}"#,
            BASE64.encode("u:p"),
            BASE64.encode("nocolon")
        ));
        assert_eq!(user(c.lookup("quay.io", "org/img").unwrap()), "u:p");
    }

    #[test]
    fn test_explicit_credentials_come_first() {
        let c = file(&format!(
            r#"{{"auths": {{"r.io": {{"auth": "{}"}}}}}}"#,
            BASE64.encode("f:1")
        ))
        .with_credentials("r.io", Credentials::basic("cli", "2"));
        assert_eq!(user(c.lookup("r.io", "x").unwrap()), "cli:2");
        let broken = AuthConfig {
            error: Some("broken".into()),
            ..Default::default()
        };
        assert!(broken.lookup("r.io", "x").is_err());
        let broken = broken.with_credentials("r.io", Credentials::basic("cli", "2"));
        assert_eq!(user(broken.lookup("r.io", "x").unwrap()), "cli:2");
    }

    #[test]
    fn test_normalize_keys() {
        assert_eq!(
            normalize_auth_key("https://index.docker.io/v1/"),
            "docker.io"
        );
        assert_eq!(
            normalize_auth_key("http://localhost:5000/"),
            "localhost:5000"
        );
        assert_eq!(normalize_auth_key("quay.io/org/"), "quay.io/org");
        assert_eq!(
            normalize_auth_key("registry-1.docker.io/library"),
            "docker.io/library"
        );
        // the scheme is a scheme in any case, and a key is normalized once
        assert_eq!(normalize_auth_key("HTTPS://Host/v1/"), "Host");
        assert_eq!(normalize_auth_key("Host"), "Host");
    }

    #[test]
    fn of_the_names_of_the_hub_the_one_written_as_it_is_kept_wins() {
        // sorted, `docker.io` is first and `index.docker.io` last
        let c = file(&format!(
            r#"{{"auths": {{
                "docker.io": {{"auth": "{}"}},
                "https://index.docker.io/v1/": {{"auth": "{}"}},
                "index.docker.io": {{"auth": "{}"}}
            }}}}"#,
            BASE64.encode("exact:1"),
            BASE64.encode("url:2"),
            BASE64.encode("alias:3"),
        ));
        for host in ["docker.io", "index.docker.io", "registry-1.docker.io"] {
            assert_eq!(user(c.lookup(host, "library/x").unwrap()), "exact:1");
        }
        assert_eq!(c.export().unwrap()["docker.io"].username, "exact");
        // without it, the later of them
        let c = file(&format!(
            r#"{{"auths": {{
                "https://index.docker.io/v1/": {{"auth": "{}"}},
                "index.docker.io": {{"auth": "{}"}}
            }}}}"#,
            BASE64.encode("url:2"),
            BASE64.encode("alias:3"),
        ));
        assert_eq!(user(c.lookup("docker.io", "x").unwrap()), "alias:3");
    }

    #[test]
    fn test_registry_auth_header() {
        use base64::engine::general_purpose::URL_SAFE;
        let one = URL_SAFE.encode(r#"{"username":"u","password":"p"}"#);
        let a = RegistryAccess::from_registry_auth(&one).unwrap();
        assert_eq!(a.creds, Some(Credentials::basic("u", "p")));
        let scoped = URL_SAFE
            .encode(r#"{"username":"u","password":"p","serveraddress":"https://quay.io/"}"#);
        let a = RegistryAccess::from_registry_auth(&scoped).unwrap();
        assert!(a.creds.is_none());
        assert_eq!(a.auths["quay.io"], Credentials::basic("u", "p"));
        let map = URL_SAFE.encode(format!(
            r#"{{"quay.io":{{"auth":"{}"}},"docker.io":{{"identitytoken":"t"}}}}"#,
            BASE64.encode("x:y")
        ));
        let a = RegistryAccess::from_registry_auth(&map).unwrap();
        assert_eq!(a.auths["quay.io"], Credentials::basic("x", "y"));
        assert_eq!(a.auths["docker.io"].identity_token.as_deref(), Some("t"));
        assert!(RegistryAccess::from_registry_auth("").unwrap().is_empty());
        assert!(RegistryAccess::from_registry_auth("%%%").is_err());
        // an empty credential (podman sends `{}` without credentials)
        assert!(RegistryAccess::from_registry_auth(&URL_SAFE.encode("{}"))
            .unwrap()
            .is_empty());
        // --creds wins over everything
        let c = file(&format!(
            r#"{{"auths": {{"r.io": {{"auth": "{}"}}}}}}"#,
            BASE64.encode("f:1")
        ))
        .with_access(&RegistryAccess {
            creds: Some(Credentials::basic("cli", "2")),
            ..Default::default()
        });
        assert_eq!(user(c.lookup("r.io", "x").unwrap()), "cli:2");
        let exported = file(&format!(
            r#"{{"auths": {{"r.io/ns": {{"auth": "{}"}}}}}}"#,
            BASE64.encode("f:1")
        ))
        .export()
        .unwrap();
        assert_eq!(exported["r.io/ns"], Credentials::basic("f", "1"));
    }

    #[test]
    fn only_the_entries_of_the_scopes_are_exported() {
        let c = file(&format!(
            r#"{{"auths": {{
                "r.io": {{"auth": "{}"}},
                "other.io": {{"auth": "{}"}},
                "third.io/ns": {{"auth": "{}"}}
            }}}}"#,
            BASE64.encode("a:1"),
            BASE64.encode("b:2"),
            BASE64.encode("c:3")
        ));
        let out = c
            .export_for(&["r.io/team/app".to_string(), "none.io/x".to_string()])
            .unwrap();
        assert_eq!(out.len(), 1, "{out:?}");
        assert_eq!(out["r.io/team/app"], Credentials::basic("a", "1"));
        let out = c.export_for(&["third.io/ns/x".to_string()]).unwrap();
        assert_eq!(out.keys().collect::<Vec<_>>(), ["third.io/ns/x"]);
        assert!(c.export_for(&[]).unwrap().is_empty());
    }

    /// The Docker Hub aliases: an entry under Docker's
    /// `https://index.docker.io/v1/` reaches the endpoint the daemon looks
    /// up under any of the names of the Hub, and an auth file that cannot
    /// be read is an error with no scope too.
    #[test]
    fn the_exported_hub_entry_is_found_by_the_daemon() {
        let c = file(&format!(
            r#"{{"auths": {{"https://index.docker.io/v1/": {{"auth": "{}"}}}}}}"#,
            BASE64.encode("hub:1")
        ));
        for scope in [
            "docker.io/library/alpine",
            "registry-1.docker.io/library/alpine",
        ] {
            let auths = c.export_for(&[scope.to_string()]).unwrap();
            assert_eq!(
                auths.keys().collect::<Vec<_>>(),
                ["docker.io/library/alpine"]
            );
            let daemon = AuthConfig::default().with_access(&RegistryAccess {
                auths,
                ..Default::default()
            });
            for host in ["docker.io", "index.docker.io", "registry-1.docker.io"] {
                assert_eq!(
                    user(daemon.lookup(host, "library/alpine").unwrap()),
                    "hub:1"
                );
            }
            assert_eq!(
                user(daemon.lookup("docker.io", "library/other").unwrap()),
                ""
            );
        }
        let broken = AuthConfig {
            error: Some("bad".into()),
            ..Default::default()
        };
        assert_eq!(broken.export_for(&[]).unwrap_err(), "bad");
    }

    #[test]
    fn test_parse_creds() {
        assert_eq!(
            Credentials::parse_creds("u:p:q").unwrap(),
            Credentials::basic("u", "p:q")
        );
        assert!(Credentials::parse_creds(":p").is_err());
        assert!(Credentials::parse_creds("u").is_err());
        assert!(!format!("{:?}", Credentials::basic("u", "secret")).contains("secret"));
    }

    #[test]
    fn test_store_and_remove() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("sub/auth.json");
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(
            &p,
            r#"{"auths": {"https://quay.io/": {"auth": "eDp5"}}, "other": 1}"#,
        )
        .unwrap();
        store_credentials(&AuthTarget::File(p.clone()), &[], "quay.io", "u", "p").unwrap();
        let c = AuthConfig::load_file(&p);
        assert_eq!(user(c.lookup("quay.io", "x").unwrap()), "u:p");
        let root: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
        assert_eq!(root["other"], 1);
        assert_eq!(root["auths"].as_object().unwrap().len(), 1);
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(
            store_credentials(&AuthTarget::File(p.clone()), &[], "quay.io", "a:b", "p").is_err()
        );
        remove_credentials(&AuthTarget::File(p.clone()), &[], "https://quay.io").unwrap();
        assert!(AuthConfig::load_file(&p)
            .lookup("quay.io", "x")
            .unwrap()
            .is_none());
        assert!(remove_credentials(&AuthTarget::File(p.clone()), &[], "quay.io").is_err());
        store_credentials(&AuthTarget::File(p.clone()), &[], "a.io", "u", "p").unwrap();
        remove_all_credentials(&AuthTarget::File(p.clone()), &[]).unwrap();
        assert!(AuthConfig::load_file(&p)
            .lookup("a.io", "x")
            .unwrap()
            .is_none());
        // a new file in a new directory
        let q = d.path().join("new/dir/auth.json");
        store_credentials(&AuthTarget::File(q.clone()), &[], "a.io", "u", "p").unwrap();
        assert_eq!(
            std::fs::metadata(q.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
    }

    /// A process that lives longer than a command sees a `login` in the
    /// stamp of its auth files, and reads those same files again.
    #[test]
    fn a_login_changes_the_stamp_and_is_read_again() {
        let d = tempfile::tempdir().unwrap();
        let files = vec![d.path().join("auth.json")];
        let before = auth_files_stamp(&files);
        assert_eq!(before, vec![None]);
        let empty = AuthConfig::load_paths(&files, false);
        assert!(empty.lookup("quay.io", "x").unwrap().is_none());
        store_credentials(
            &AuthTarget::File(files[0].clone()),
            &[],
            "quay.io",
            "u",
            "p",
        )
        .unwrap();
        assert_ne!(auth_files_stamp(&files), before);
        let reloaded = empty.reloaded(&files).unwrap();
        assert_eq!(user(reloaded.lookup("quay.io", "x").unwrap()), "u:p");
        std::fs::write(&files[0], "{").unwrap();
        assert!(empty.reloaded(&files).is_err());
    }

    #[test]
    fn test_missing_and_broken_files() {
        let d = tempfile::tempdir().unwrap();
        let missing = d.path().join("missing.json");
        assert!(
            AuthConfig::load_paths(std::slice::from_ref(&missing), false)
                .lookup("a", "b")
                .unwrap()
                .is_none()
        );
        assert!(AuthConfig::load_file(&missing).lookup("a", "b").is_err());
        let broken = d.path().join("broken.json");
        std::fs::write(&broken, "{").unwrap();
        assert!(AuthConfig::load_paths(&[broken], false)
            .lookup("a", "b")
            .is_err());
    }

    #[test]
    fn test_helpers() {
        assert!(!valid_helper_name("../x"));
        assert!(!valid_helper_name("a/b"));
        assert!(!valid_helper_name(""));
        assert!(!valid_helper_name(".hidden"));
        assert!(valid_helper_name("secretservice"));
        assert!(valid_helper_name("ecr-login"));
        let c = file(r#"{"credHelpers": {"r.io": "../../bin/sh"}}"#);
        assert!(c.lookup("r.io", "x").is_err());
    }

    #[test]
    fn test_helper_answers_and_timeouts() {
        let d = tempfile::tempdir().unwrap();
        let helper = |name: &str, body: &str| {
            let p = d.path().join(format!("docker-credential-{name}"));
            velarx_base::testing::write_script(&p, body);
        };
        helper(
            "good",
            r#"read s; echo "{\"Username\":\"u-$s\",\"Secret\":\"p\"}""#,
        );
        helper("token", r#"echo '{"Username":"<token>","Secret":"rt"}'"#);
        helper(
            "none",
            "echo 'credentials not found in native keychain'; exit 1",
        );
        helper("fail", "echo boom >&2; exit 3");
        let head = velarx_base::testing::on_path("head").expect("head");
        helper(
            "big",
            &format!(
                "{} -c 2000000 /dev/zero",
                velarx_base::testing::sh_quote(&head.to_string_lossy())
            ),
        );
        let run = |name: &str| {
            run_credential_helper_in(name, "r.io", Some(d.path()), HelperLimits::default())
                .map(|a| a.credentials)
        };
        let good = run("good").unwrap().unwrap();
        let token = run("token").unwrap().unwrap();
        let none = run("none").unwrap();
        let fail = run("fail");
        let big = run("big");
        let missing = run("missing");
        assert_eq!(good, Credentials::basic("u-r.io", "p"));
        assert_eq!(token.identity_token.as_deref(), Some("rt"));
        assert!(none.is_none());
        assert!(fail.is_err());
        assert!(big.is_err());
        assert!(missing.is_err());
    }

    /// `store` gets the whole JSON on its input, a secret of 100 KB too; a
    /// failure says what the helper printed and never what was sent;
    /// `erase` tells a server it did not have; `list` is the keys.
    #[test]
    fn a_helper_stores_erases_and_lists() {
        let d = tempfile::tempdir().unwrap();
        let helper = |name: &str, body: &str| {
            let p = d.path().join(format!("docker-credential-{name}"));
            velarx_base::testing::write_script(&p, body);
        };
        let got = d.path().join("got");
        let cat = velarx_base::testing::on_path("cat").expect("cat");
        helper(
            "keep",
            &format!(
                "case \"$1\" in store) {} > {} ;; erase) read s; [ \"$s\" = r.io ] || {{ echo 'credentials not found in native keychain'; exit 1; }} ;; list) echo '{{\"a.io\":\"u\",\"b.io\":\"v\"}}' ;; esac",
                velarx_base::testing::sh_quote(&cat.to_string_lossy()),
                velarx_base::testing::sh_quote(&got.to_string_lossy())
            ),
        );
        helper(
            "echoing",
            "cat >&2; read x; echo \"cannot keep $x\"; exit 1",
        );
        helper("saying", "echo 'the vault is locked'; exit 1");
        let limits = HelperLimits::default();
        let big = "s".repeat(100 << 10);
        helper_store_in("keep", "r.io", "u", &big, Some(d.path()), limits).unwrap();
        let sent: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&got).unwrap()).unwrap();
        assert_eq!(sent["ServerURL"], "r.io");
        assert_eq!(sent["Username"], "u");
        assert_eq!(sent["Secret"].as_str(), Some(big.as_str()));
        assert!(helper_erase_in("keep", "r.io", Some(d.path()), limits).unwrap());
        assert!(!helper_erase_in("keep", "other.io", Some(d.path()), limits).unwrap());
        assert_eq!(
            helper_list_in("keep", Some(d.path()), limits).unwrap(),
            ["a.io", "b.io"]
        );
        let e = helper_store_in("saying", "r.io", "u", "TOPSECRET", Some(d.path()), limits)
            .unwrap_err();
        // (a failed store tells the helper and its status, not its text)
        assert!(!e.contains("the vault is locked"), "{e}");
        assert!(
            e.contains("docker-credential-saying") && e.contains("exit"),
            "{e}"
        );
        assert!(!e.contains("TOPSECRET"), "{e}");
        let e = helper_store_in("echoing", "r.io", "u", "TOPSECRET", Some(d.path()), limits)
            .unwrap_err();
        assert!(!e.contains("TOPSECRET"), "{e}");
        assert!(helper_erase_in("saying", "r.io", Some(d.path()), limits).is_err());
        assert!(helper_store_in("missing", "r.io", "u", "p", Some(d.path()), limits).is_err());
    }

    /// `credential-helpers` is walked in its order: the first that has
    /// credentials wins, a helper is asked for the registry (`docker.io` for
    /// the Hub) and never a repository, an error is remembered and the
    /// next one asked, and nothing found with an error is an error.
    #[test]
    fn credentials_are_looked_up_in_the_order_of_the_list() {
        velarx_base::testing::in_child(|| {
            let d = tempfile::tempdir().unwrap();
            let bin = d.path().join("bin");
            std::fs::create_dir_all(&bin).unwrap();
            let script = |name: &str, body: &str| {
                velarx_base::testing::write_script(
                    &bin.join(format!("docker-credential-{name}")),
                    body,
                );
            };
            script(
                "one",
                r#"read s; echo "{\"Username\":\"one\",\"Secret\":\"$s\"}""#,
            );
            script(
                "none",
                "echo 'credentials not found in native keychain'; exit 1",
            );
            script("broken", "echo boom; exit 3");
            // child-only
            std::env::set_var("PATH", format!("{}:/usr/bin:/bin", bin.display()));
            let in_file = file(&format!(
                r#"{{"auths": {{"r.io": {{"auth": "{}"}}}}}}"#,
                BASE64.encode("file:x")
            ));
            let with = |list: &[&str]| {
                let list: Vec<String> = list.iter().map(|s| s.to_string()).collect();
                in_file.clone().with_credential_helpers(&list)
            };
            let who = |c: &AuthConfig, r: &str| -> Result<String, String> {
                c.lookup(r, "org/img").map(user)
            };
            // both orders
            let files = "containers-auth.json";
            assert_eq!(who(&with(&[files, "one"]), "r.io").unwrap(), "file:x");
            assert_eq!(who(&with(&["one", files]), "r.io").unwrap(), "one:r.io");
            // the Hub is asked as docker.io, never with a repository
            assert_eq!(
                who(&with(&["one"]), "registry-1.docker.io").unwrap(),
                "one:docker.io"
            );
            // what a helper does not have falls to the next
            assert_eq!(who(&with(&["none", files]), "r.io").unwrap(), "file:x");
            assert_eq!(who(&with(&["none", "one"]), "s.io").unwrap(), "one:s.io");
            assert_eq!(who(&with(&["none"]), "s.io").unwrap(), "");
            // an error with a later answer is no error, without one it is
            assert_eq!(who(&with(&["broken", "one"]), "s.io").unwrap(), "one:s.io");
            let e = who(&with(&["broken", "none"]), "s.io").unwrap_err();
            assert!(e.contains("broken"), "{e}");
            // the key of a push transport is no server of a helper
            assert_eq!(who(&with(&["broken"]), "s3://bucket").unwrap(), "");
            // the default list and a file that was asked for change nothing
            assert!(with(&[files]).listed.is_empty());
            let explicit = AuthConfig::load_file(&d.path().join("none.json"))
                .with_credential_helpers(&["one".to_string()]);
            assert!(explicit.listed.is_empty());
        });
    }

    /// `login` and `logout` with `credential-helpers`: the first helper
    /// that takes the credentials gets them (whole, a secret of 100 KB too)
    /// and the file keeps none of them; a `credHelpers` entry of the file
    /// wins for its registry; a namespaced key goes to the file; an
    /// explicit file does not run the list; a failing helper falls to the
    /// next and, alone, is an error that has no secret.
    #[test]
    fn login_and_logout_follow_credential_helpers() {
        velarx_base::testing::in_child(|| {
            let d = tempfile::tempdir().unwrap();
            let bin = d.path().join("bin");
            std::fs::create_dir_all(&bin).unwrap();
            let cat = velarx_base::testing::sh_quote(
                &velarx_base::testing::on_path("cat")
                    .expect("cat")
                    .to_string_lossy(),
            );
            let note = |n: &str| d.path().join(n).display().to_string();
            let script = |name: &str, body: &str| {
                velarx_base::testing::write_script(
                    &bin.join(format!("docker-credential-{name}")),
                    body,
                );
            };
            for (name, tag) in [("vault", "vault"), ("other", "other")] {
                script(
                    name,
                    &format!(
                        "case \"$1\" in store) {cat} > {} ;; erase) read s; echo \"$s\" >> {} ;; list) echo '{{\"r.io\":\"u\",\"a.io\":\"v\"}}' ;; esac",
                        note(&format!("{tag}.stored")),
                        note(&format!("{tag}.erased")),
                    ),
                );
            }
            script("bad", "echo 'the vault is locked'; exit 1");
            script(
                "gone",
                "case \"$1\" in erase) echo 'credentials not found in native keychain'; exit 1 ;; list) echo '{}' ;; esac",
            );
            // child-only
            std::env::set_var("PATH", format!("{}:/usr/bin:/bin", bin.display()));
            let file = d.path().join("auth.json");
            // child-only
            std::env::set_var("REGISTRY_AUTH_FILE", &file);
            let key_of = |c: &AuthConfig| c.export().unwrap().into_keys().collect::<Vec<_>>();
            let list = |names: &[&str]| names.iter().map(|n| n.to_string()).collect::<Vec<_>>();
            let files = "containers-auth.json";
            let target = AuthTarget::Default;
            let secret = "S".repeat(100 << 10);
            // an old clear text entry goes when the helper took the new
            store_credentials(&target, &[], "r.io", "old", "oldpw").unwrap();
            let put =
                store_credentials(&target, &list(&["vault", files]), "r.io", "u", &secret).unwrap();
            assert_eq!(put, StoredIn::Helper("vault".into()));
            let sent: serde_json::Value =
                serde_json::from_slice(&std::fs::read(d.path().join("vault.stored")).unwrap())
                    .unwrap();
            assert_eq!(sent["ServerURL"], "r.io");
            assert_eq!(sent["Username"], "u");
            assert_eq!(sent["Secret"].as_str(), Some(secret.as_str()));
            let text = std::fs::read_to_string(&file).unwrap();
            assert!(!text.contains("r.io") && !text.contains(&BASE64.encode("old:oldpw")));
            // the helper of `credHelpers` of the file is used at the place of
            // the auth files in the list, as a lookup does
            std::fs::write(&file, r#"{"credHelpers": {"c.io": "other"}}"#).unwrap();
            let put = store_credentials(&target, &list(&["bad", files, "vault"]), "c.io", "u", "p")
                .unwrap();
            assert_eq!(put, StoredIn::Helper("other".into()));
            assert!(d.path().join("other.stored").exists());
            // a namespaced key goes to the file
            let put = store_credentials(&target, &list(&["vault", files]), "quay.io/org", "u", "p")
                .unwrap();
            assert_eq!(put, StoredIn::File(file.clone()));
            assert_eq!(key_of(&AuthConfig::load_file(&file)), ["quay.io/org"]);
            // an explicit file runs no helper of the list
            std::fs::remove_file(d.path().join("vault.stored")).unwrap();
            let put = store_credentials(
                &AuthTarget::File(file.clone()),
                &list(&["vault"]),
                "x.io",
                "u",
                "p",
            )
            .unwrap();
            assert_eq!(put, StoredIn::File(file.clone()));
            assert!(!d.path().join("vault.stored").exists());
            // a failing helper falls to the next; alone it is an error
            let put =
                store_credentials(&target, &list(&["bad", files]), "y.io", "u", &secret).unwrap();
            assert_eq!(put, StoredIn::File(file.clone()));
            let e = store_credentials(&target, &list(&["bad"]), "z.io", "u", &secret).unwrap_err();
            assert!(
                e.contains("docker-credential-bad") && !e.contains(&secret[..64]),
                "{e}"
            );
            let e =
                store_credentials(&target, &list(&["vault"]), "q.io/org", "u", "p").unwrap_err();
            assert!(e.contains("no credential helper"), "{e}");
            // logout asks every helper and the file
            std::fs::remove_file(d.path().join("vault.erased")).ok();
            remove_credentials(&target, &list(&["vault", files]), "y.io").unwrap();
            assert_eq!(
                std::fs::read_to_string(d.path().join("vault.erased")).unwrap(),
                "y.io\n"
            );
            assert!(!key_of(&AuthConfig::load_file(&file)).contains(&"y.io".to_string()));
            let e = remove_credentials(&target, &list(&["gone", files]), "nowhere.io").unwrap_err();
            assert_eq!(e, "not logged into nowhere.io");
            // logout --all: list and erase for each server of each helper
            std::fs::remove_file(d.path().join("vault.erased")).ok();
            remove_all_credentials(&target, &list(&["vault", "missing", files])).unwrap();
            let mut erased: Vec<String> = std::fs::read_to_string(d.path().join("vault.erased"))
                .unwrap()
                .lines()
                .map(str::to_string)
                .collect();
            erased.sort();
            assert_eq!(erased, ["a.io", "r.io"]);
            assert!(key_of(&AuthConfig::load_file(&file)).is_empty());
        });
    }

    /// A helper that keeps what `store` gets in a file of its own and gives
    /// it back for `get`.
    fn kv_helper(bin: &Path, name: &str, kept: &Path) {
        let cat = velarx_base::testing::on_path("cat").expect("cat");
        velarx_base::testing::write_script(
            &bin.join(format!("docker-credential-{name}")),
            &format!(
                "case \"$1\" in store) {cat} > {k} ;; erase) rm -f {k} ;; get) if [ -s {k} ]; then echo '{{\"Username\":\"u\",\"Secret\":\"p\"}}'; else echo 'credentials not found'; exit 1; fi ;; esac",
                cat = velarx_base::testing::sh_quote(&cat.to_string_lossy()),
                k = velarx_base::testing::sh_quote(&kept.to_string_lossy()),
            ),
        );
    }

    /// What `login` stored is found by a lookup, whatever the order of the
    /// list, also for a registry that the file gives a helper of its own.
    #[test]
    fn what_login_stored_is_found_by_a_lookup() {
        velarx_base::testing::in_child(|| {
            let d = tempfile::tempdir().unwrap();
            let bin = d.path().join("bin");
            std::fs::create_dir_all(&bin).unwrap();
            // child-only
            std::env::set_var("PATH", format!("{}:/usr/bin:/bin", bin.display()));
            let file = d.path().join("auth.json");
            // child-only
            std::env::set_var("REGISTRY_AUTH_FILE", &file);
            let files = "containers-auth.json";
            for (n, names) in [
                vec![],
                vec![files],
                vec![files, "kv"],
                vec!["kv", files],
                vec!["kv"],
                vec!["bad", files, "kv"],
            ]
            .into_iter()
            .enumerate()
            {
                let list: Vec<String> = names.iter().map(|s| s.to_string()).collect();
                for registry in ["r.io", "c.io", "quay.io/org"] {
                    kv_helper(&bin, "kv", &d.path().join("kv.kept"));
                    kv_helper(&bin, "kv2", &d.path().join("kv2.kept"));
                    velarx_base::testing::write_script(
                        &bin.join("docker-credential-bad"),
                        "echo no; exit 1",
                    );
                    for kept in ["kv.kept", "kv2.kept"] {
                        std::fs::remove_file(d.path().join(kept)).ok();
                    }
                    std::fs::write(&file, r#"{"credHelpers": {"c.io": "kv2"}}"#).unwrap();
                    let stored = store_credentials(&AuthTarget::Default, &list, registry, "u", "p");
                    if registry.contains('/') && !names.contains(&files) && !names.is_empty() {
                        // (a namespaced key needs the file)
                        assert!(stored.is_err(), "{names:?} {registry}");
                        continue;
                    }
                    stored.unwrap();
                    let c = AuthConfig::load()
                        .unwrap()
                        .with_credential_helpers(&list)
                        .lookup(
                            registry.split('/').next().unwrap(),
                            registry.split_once('/').map_or("", |x| x.1),
                        )
                        .unwrap();
                    assert_eq!(
                        c.map(|c| (c.username, c.password)),
                        Some(("u".to_string(), "p".to_string())),
                        "{n}: {names:?} {registry}"
                    );
                }
            }
            // a login that an older one found first would hide is refused
            let has = |name: &str, body: &str| {
                velarx_base::testing::write_script(
                    &bin.join(format!("docker-credential-{name}")),
                    body,
                );
            };
            // holds an old login, and keeps no new one
            has(
                "stuck",
                "case \"$1\" in get) echo '{\"Username\":\"u\",\"Secret\":\"old\"}' ;; store) exit 1 ;; esac",
            );
            has("missing-ok", "exit 1");
            kv_helper(&bin, "kv", &d.path().join("kv.kept"));
            kv_helper(&bin, "kv2", &d.path().join("kv2.kept"));
            let list = |names: &[&str]| names.iter().map(|n| n.to_string()).collect::<Vec<_>>();
            let login = |target: &AuthTarget, names: &[&str], registry: &str| {
                store_credentials(target, &list(names), registry, "u", "new")
            };
            let hidden = |r: Result<StoredIn, String>, by: &str, what: &str| {
                let e = r.unwrap_err();
                assert!(
                    e.contains(&format!("credential helper {by} already has"))
                        || e.contains(&format!("credential helper {by}, which")),
                    "{what}: {e}"
                );
                assert!(!e.contains("old") && !e.contains("new"), "{what}: {e}");
            };
            let fresh = |auth: &str| {
                for kept in ["kv.kept", "kv2.kept"] {
                    std::fs::remove_file(d.path().join(kept)).ok();
                }
                std::fs::write(&file, auth).unwrap();
            };
            // a helper before the file or another helper has an old login
            // and keeps no new one
            fresh("{}");
            hidden(
                login(&AuthTarget::Default, &["stuck", files], "r.io"),
                "stuck",
                "stuck, file",
            );
            hidden(
                login(&AuthTarget::Default, &["stuck", "kv"], "r.io"),
                "stuck",
                "stuck, kv",
            );
            assert!(!d.path().join("kv.kept").exists());
            assert!(AuthConfig::load_file(&file).export().unwrap().is_empty());
            // one that has none (it fails, or is not installed) is no obstacle
            fresh("{}");
            login(&AuthTarget::Default, &["missing-ok", files], "r.io").unwrap();
            login(&AuthTarget::Default, &["nothere", "kv"], "s.io").unwrap();
            // a namespaced key skips the helpers: the one of the registry hides it
            fresh("{}");
            login(&AuthTarget::Default, &["kv"], "quay.io").unwrap();
            hidden(
                login(&AuthTarget::Default, &["kv", files], "quay.io/org"),
                "kv",
                "namespace after kv",
            );
            // the credHelpers entry of the file for the registry answers for
            // all of it, even for an empty answer; with --authfile too
            fresh(r#"{"credHelpers": {"quay.io": "kv2"}}"#);
            hidden(
                login(&AuthTarget::Default, &[], "quay.io/org"),
                "kv2",
                "credHelpers, default",
            );
            hidden(
                login(&AuthTarget::Default, &[files], "quay.io/org"),
                "kv2",
                "credHelpers, list",
            );
            hidden(
                login(&AuthTarget::File(file.clone()), &[], "quay.io/org"),
                "kv2",
                "credHelpers, authfile",
            );
            // and the registry itself goes to that helper, as before
            assert_eq!(
                login(&AuthTarget::Default, &[files], "quay.io").unwrap(),
                StoredIn::Helper("kv2".into())
            );
        });
    }

    /// A helper that fails does not keep the others, nor the file, from a
    /// logout: the errors come after.
    #[test]
    fn logout_goes_on_after_a_failing_helper() {
        velarx_base::testing::in_child(|| {
            let d = tempfile::tempdir().unwrap();
            let bin = d.path().join("bin");
            std::fs::create_dir_all(&bin).unwrap();
            let erased = d.path().join("erased");
            let cat = velarx_base::testing::on_path("cat").expect("cat");
            let _ = cat;
            velarx_base::testing::write_script(
                &bin.join("docker-credential-broken"),
                "case \"$1\" in erase) echo 'the vault is locked'; exit 1 ;; list) echo '{\"x.io\":\"u\"}' ;; esac",
            );
            velarx_base::testing::write_script(
                &bin.join("docker-credential-fine"),
                &format!(
                    "case \"$1\" in erase) read s; echo \"$s\" >> {} ;; list) echo '{{\"x.io\":\"u\"}}' ;; esac",
                    velarx_base::testing::sh_quote(&erased.to_string_lossy())
                ),
            );
            // child-only
            std::env::set_var("PATH", format!("{}:/usr/bin:/bin", bin.display()));
            let file = d.path().join("auth.json");
            // child-only
            std::env::set_var("REGISTRY_AUTH_FILE", &file);
            let entry = |u: &str| format!(r#"{{"auth": "{}"}}"#, BASE64.encode(format!("{u}:x")));
            let files = "containers-auth.json";
            let list = |names: &[&str]| names.iter().map(|n| n.to_string()).collect::<Vec<_>>();
            // a helper that is not installed
            std::fs::write(&file, format!(r#"{{"auths": {{"y.io": {}}}}}"#, entry("y"))).unwrap();
            let e = remove_credentials(&AuthTarget::Default, &list(&["missing", files]), "y.io")
                .unwrap_err();
            assert!(e.contains("not found in the search path"), "{e}");
            assert!(AuthConfig::load_file(&file).export().unwrap().is_empty());
            // a helper that fails, before one that works
            std::fs::write(&file, format!(r#"{{"auths": {{"y.io": {}}}}}"#, entry("y"))).unwrap();
            let e = remove_credentials(
                &AuthTarget::Default,
                &list(&["broken", "fine", files]),
                "y.io",
            )
            .unwrap_err();
            assert!(e.contains("the vault is locked"), "{e}");
            assert_eq!(std::fs::read_to_string(&erased).unwrap(), "y.io\n");
            assert!(AuthConfig::load_file(&file).export().unwrap().is_empty());
            // --all: a credHelpers helper whose erase fails
            std::fs::write(
                &file,
                format!(
                    r#"{{"credHelpers": {{"b.io": "broken"}}, "auths": {{"y.io": {}}}}}"#,
                    entry("y")
                ),
            )
            .unwrap();
            let e =
                remove_all_credentials(&AuthTarget::Default, &list(&["fine", files])).unwrap_err();
            assert!(e.contains("the vault is locked"), "{e}");
            assert!(AuthConfig::load_file(&file).export().unwrap().is_empty());
            assert!(std::fs::read_to_string(&erased).unwrap().contains("x.io"));
        });
    }

    /// What another process wrote to the file while a helper ran is kept:
    /// the file is read again after the last helper.
    #[test]
    fn a_change_of_the_file_during_a_helper_is_not_lost() {
        velarx_base::testing::in_child(|| {
            let d = tempfile::tempdir().unwrap();
            let bin = d.path().join("bin");
            std::fs::create_dir_all(&bin).unwrap();
            let file = d.path().join("auth.json");
            let other = format!(
                r#"{{"auths": {{"other.io": {{"auth": "{}"}}}}}}"#,
                BASE64.encode("o:x")
            );
            let writes = velarx_base::testing::sh_quote(&file.to_string_lossy());
            let json = velarx_base::testing::sh_quote(&other);
            velarx_base::testing::write_script(
                &bin.join("docker-credential-slow"),
                &format!("printf '%s' {json} > {writes}; echo 'no'; exit 1"),
            );
            // child-only
            std::env::set_var("PATH", format!("{}:/usr/bin:/bin", bin.display()));
            // child-only
            std::env::set_var("REGISTRY_AUTH_FILE", &file);
            let files = "containers-auth.json";
            let list = |names: &[&str]| names.iter().map(|n| n.to_string()).collect::<Vec<_>>();
            std::fs::write(&file, "{}").unwrap();
            store_credentials(
                &AuthTarget::Default,
                &list(&["slow", files]),
                "r.io",
                "u",
                "p",
            )
            .unwrap();
            let keys = |f: &Path| {
                AuthConfig::load_file(f)
                    .export()
                    .unwrap()
                    .into_keys()
                    .collect::<Vec<_>>()
            };
            assert_eq!(keys(&file), ["other.io", "r.io"]);
            // logout
            std::fs::write(&file, "{}").unwrap();
            store_credentials(&AuthTarget::File(file.clone()), &[], "r.io", "u", "p").unwrap();
            remove_credentials(&AuthTarget::Default, &list(&["slow", files]), "r.io").unwrap_err();
            assert_eq!(keys(&file), ["other.io"]);
        });
    }

    /// A fetcher that lives on reads a login again, also when it went to a
    /// helper: the default file changes, with no old entry in it.
    #[test]
    fn a_login_to_a_helper_changes_the_stamp() {
        velarx_base::testing::in_child(|| {
            let d = tempfile::tempdir().unwrap();
            let bin = d.path().join("bin");
            std::fs::create_dir_all(&bin).unwrap();
            velarx_base::testing::write_script(
                &bin.join("docker-credential-vault"),
                "cat > /dev/null",
            );
            // child-only
            std::env::set_var("PATH", format!("{}:/usr/bin:/bin", bin.display()));
            let file = d.path().join("auth.json");
            // child-only
            std::env::set_var("REGISTRY_AUTH_FILE", &file);
            let files = vec![file.clone()];
            let before = auth_files_stamp(&files);
            store_credentials(
                &AuthTarget::Default,
                &["vault".to_string()],
                "r.io",
                "u",
                "p",
            )
            .unwrap();
            assert_ne!(auth_files_stamp(&files), before);
        });
    }

    /// The helpers that misbehave: each ends in time, with an error, and
    /// leaves no process behind.
    #[test]
    fn a_helper_that_misbehaves_is_refused_and_reaped() {
        let d = tempfile::tempdir().unwrap();
        let pid_of = |name: &str| d.path().join(format!("{name}.pid"));
        let helper = |name: &str, body: &str| {
            let p = d.path().join(format!("docker-credential-{name}"));
            velarx_base::testing::write_script(&p, body);
        };
        let pid_file = |name: &str| pid_of(name).display().to_string();
        let program = |name: &str| {
            let path = velarx_base::testing::on_path(name).unwrap_or_else(|| panic!("no {name}"));
            velarx_base::testing::sh_quote(&path.to_string_lossy())
        };
        let (sleep, head) = (program("sleep"), program("head"));
        helper(
            "hang",
            &format!("echo $$ > {}\nexec {sleep} 3600", pid_file("hang")),
        );
        helper(
            "closed",
            &format!(
                "echo $$ > {}\nexec >&-\nexec {sleep} 3600",
                pid_file("closed")
            ),
        );
        // its child keeps the output open after it answered and exited
        helper(
            "child",
            &format!(
                "{sleep} 3600 &\necho $! > {}\necho '{{\"Username\":\"u\",\"Secret\":\"p\"}}'",
                pid_file("child")
            ),
        );
        helper("huge", &format!("{head} -c 10485760 /dev/zero"));
        helper("partial", r#"printf '{"Username":"u","Sec'"#);
        helper("binary", r"printf '\377\376\375'");
        helper("refuses", r#"echo '{"Username":"u","Secret":"p"}'; exit 1"#);
        helper("deaf", r#"echo '{"Username":"u","Secret":"p"}'"#);
        // not executed
        std::fs::write(d.path().join("docker-credential-noexec"), "#!/bin/sh\n").unwrap();
        // (time enough for a shell to start and write its pid on a loaded
        // machine)
        let limits = HelperLimits {
            timeout: Duration::from_secs(1),
            ..HelperLimits::default()
        };
        let run = |name: &str, server: &str| {
            let start = Instant::now();
            let r = run_credential_helper_in(name, server, Some(d.path()), limits)
                .map(|a| a.credentials);
            assert!(
                start.elapsed() < KILL_GRACE,
                "{name} took {:?}",
                start.elapsed()
            );
            r
        };
        let gone = |name: &str| {
            let pid = std::fs::read_to_string(pid_of(name)).unwrap();
            // (a zombie is still listed)
            !Path::new(&format!("/proc/{}", pid.trim())).exists()
        };
        for name in ["hang", "closed"] {
            let e = run(name, "r.io").unwrap_err();
            assert!(e.contains("timed out"), "{name}: {e}");
            assert!(gone(name), "{name} is left");
        }
        let e = run("child", "r.io").unwrap_err();
        assert!(e.contains("timed out"), "{e}");
        let child = std::fs::read_to_string(pid_of("child")).unwrap();
        let _ = rustix::process::kill_process(
            rustix::process::Pid::from_raw(child.trim().parse().unwrap()).unwrap(),
            rustix::process::Signal::KILL,
        );
        let e = run("huge", "r.io").unwrap_err();
        assert!(e.contains("too big"), "{e}");
        for name in ["partial", "binary"] {
            let e = run(name, "r.io").unwrap_err();
            assert!(e.contains("invalid answer"), "{name}: {e}");
        }
        let e = run("refuses", "r.io").unwrap_err();
        assert!(e.contains("failed"), "{e}");
        let e = run("noexec", "r.io").unwrap_err();
        assert!(
            e.starts_with("cannot run `docker-credential-noexec`: "),
            "{e}"
        );
        // an input it does not read is no harm, up to the size a pipe takes
        // at once
        let deaf = run("deaf", &"r".repeat(libc::PIPE_BUF)).unwrap();
        assert_eq!(deaf, Some(Credentials::basic("u", "p")));
        let e = run("deaf", &"r".repeat(libc::PIPE_BUF + 1)).unwrap_err();
        assert!(e.contains("too long"), "{e}");
    }

    #[test]
    fn test_helpers_are_searched_in_absolute_entries_only() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("docker-credential-x");
        // not executed
        std::fs::write(&p, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        let find = |search: &str| find_helper("docker-credential-x", search.as_ref());
        let abs = format!("/nonexistent:{}", d.path().display());
        assert_eq!(find(&abs), Some(p.clone()));
        assert_eq!(find(""), None);
        assert_eq!(find(":/nonexistent"), None);
        assert_eq!(find(".:bin:../x"), None);
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(find(&abs), None);
    }

    /// The credentials stored for a registry are returned for that host
    /// only, the port being part of it; the names of Docker Hub are one
    /// host.
    #[test]
    fn credentials_of_a_registry_are_returned_for_its_host_only() {
        let who = |c: &AuthConfig, registry: &str, repository: &str| {
            user(c.lookup(registry, repository).unwrap())
        };
        let c = AuthConfig::default()
            .with_credentials("r.test", Credentials::basic("a", "1"))
            .with_credentials("p.test:5000", Credentials::basic("b", "2"))
            .with_credentials("r.test/ns", Credentials::basic("c", "3"))
            .with_credentials("https://index.docker.io/v1/", Credentials::basic("d", "4"));
        assert_eq!(who(&c, "r.test", "x"), "a:1");
        // a host with a port is another host, whichever side has it
        assert_eq!(who(&c, "r.test:5000", "x"), "");
        assert_eq!(who(&c, "p.test", "x"), "");
        assert_eq!(who(&c, "p.test:5000", "x"), "b:2");
        assert_eq!(who(&c, "p.test:50001", "x"), "");
        // a name that only starts with the key, and a sub-domain
        assert_eq!(who(&c, "r.test.evil", "x"), "");
        assert_eq!(who(&c, "xr.test", "x"), "");
        assert_eq!(who(&c, "sub.r.test", "x"), "");
        // the case of a host is not folded: no credentials, not other's
        assert_eq!(who(&c, "R.TEST", "x"), "");
        // a namespace key is a path component, the longest wins
        assert_eq!(who(&c, "r.test", "ns/img"), "c:3");
        assert_eq!(who(&c, "r.test", "nsx/img"), "a:1");
        // the three names of Docker Hub are one host, with no port
        for name in ["docker.io", "index.docker.io", "registry-1.docker.io"] {
            assert_eq!(who(&c, name, "library/alpine"), "d:4", "{name}");
        }
        assert_eq!(who(&c, "registry-1.docker.io:443", "x"), "");
        assert_eq!(who(&c, "docker.io:5000", "x"), "");
        assert_eq!(who(&c, "docker.io.evil", "x"), "");
    }

    /// The credentials of the command line (`--creds`, or an
    /// `X-Registry-Auth` without `serveraddress`) are the answer for every
    /// host; those with a `serveraddress` are for it only.
    #[test]
    fn credentials_of_the_command_line_answer_every_host() {
        let c = AuthConfig::default()
            .with_credentials("r.test", Credentials::basic("a", "1"))
            .with_access(&RegistryAccess {
                creds: Some(Credentials::basic("cli", "pw")),
                ..Default::default()
            });
        for host in ["r.test", "other.test", "other.test:5000", "docker.io"] {
            assert_eq!(user(c.lookup(host, "x").unwrap()), "cli:pw", "{host}");
        }
        // an endpoint that is not the one that was named (a mirror) is
        // not given them: it has what is stored for its own host
        let lookup = |command_line, host| user(c.lookup_for(command_line, host, "x").unwrap());
        assert_eq!(lookup(true, "other.test"), "cli:pw");
        assert_eq!(lookup(false, "other.test"), "");
        assert_eq!(lookup(false, "other.test:5000"), "");
        assert_eq!(lookup(false, "r.test"), "a:1");
        let header = BASE64
            .encode(r#"{"username":"u","password":"p","serveraddress":"https://s.test:5000/v2/"}"#);
        let access = RegistryAccess::from_registry_auth(&header).unwrap();
        assert!(access.creds.is_none());
        let c = AuthConfig::default().with_access(&access);
        assert_eq!(user(c.lookup("s.test:5000", "x").unwrap()), "u:p");
        assert_eq!(user(c.lookup("s.test", "x").unwrap()), "");
        let header = BASE64.encode(r#"{"username":"u","password":"p"}"#);
        let access = RegistryAccess::from_registry_auth(&header).unwrap();
        assert!(access.creds.is_some());
    }
}
