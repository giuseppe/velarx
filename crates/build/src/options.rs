// SPDX-License-Identifier: Apache-2.0
//! What a build is given: the options, the credential and agent sources, the
//! pull policy and the settings.

use super::*;

/// Where a build gets the credentials of the registries it reaches, one
/// request for the endpoints of each reference it pulls: the client keeps
/// its auth file and gives only these entries.
#[async_trait::async_trait]
pub trait CredentialSource: std::fmt::Debug + Send + Sync {
    /// The entries for `scopes` (`registry` or `registry/repository`).
    async fn credentials(
        &self,
        scopes: &[String],
    ) -> Result<std::collections::BTreeMap<String, velarx_registry::Credentials>, String>;
}

/// `access` with what `source` has for the endpoints of `reference`.
pub(super) async fn access_for(
    backend: &dyn BuildBackend,
    access: &velarx_registry::auth::RegistryAccess,
    source: Option<&Arc<dyn CredentialSource>>,
    reference: &str,
    push: bool,
) -> BuildResult<velarx_registry::auth::RegistryAccess> {
    let mut access = access.clone();
    let Some(source) = source else {
        return Ok(access);
    };
    let scopes = backend.credential_scopes(reference, push).await?;
    if scopes.is_empty() {
        return Ok(access);
    }
    let asked = source
        .credentials(&scopes)
        .await
        .map_err(|e| BuildError::Parse(format!("credentials for {reference}: {e}")))?;
    access.auths.extend(only_asked(&scopes, asked));
    Ok(access)
}

/// What a client answered for `scopes`, and nothing else: one that sends
/// more does not widen what the build takes.
fn only_asked(
    scopes: &[String],
    answer: std::collections::BTreeMap<String, velarx_registry::Credentials>,
) -> impl Iterator<Item = (String, velarx_registry::Credentials)> + '_ {
    answer.into_iter().filter(|(key, _)| {
        scopes
            .iter()
            .any(|s| velarx_registry::auth::normalize_auth_key(s) == *key)
    })
}

/// How to build.
#[derive(Debug, Clone)]
pub struct BuildOptions {
    pub tags: Vec<String>,
    pub build_args: HashMap<String, String>,
    pub labels: HashMap<String, String>,
    /// Do not take images from the build cache.
    pub no_cache: bool,
    /// Keep the intermediate images and record them in the build cache.
    pub layers: bool,
    pub target: Option<String>,
    /// `os/arch[/variant]`, several separated by commas: a build for each.
    pub platform: Option<String>,
    /// The manifest list the images are added to (created if missing): the
    /// build gives its id.
    pub manifest: Option<String>,
    /// A build for each platform all the base images have (their registries
    /// say), instead of `platform`.
    pub all_platforms: bool,
    /// The named contexts of `--build-context` (COPY --from=NAME, FROM NAME).
    pub contexts: HashMap<String, NamedContext>,
    pub squash: bool,
    /// `--squash-all`: the final image has one layer, the merged tree of
    /// all its layers, the base image's too.
    pub squash_all: bool,
    /// The network of the RUN containers.
    pub network: Option<String>,
    /// The entitlements the request allows (`build --allow`).
    pub allow: entitlement::Allow,
    /// `--digest`: `sha256` or `sha512`, the algorithm of every digest of
    /// the built image (the layers, the configuration, the manifest); none:
    /// `[build] digest`.
    pub digest: Option<String>,
    pub tls_verify: bool,
    /// What the RUN containers take from the command line.
    pub run: velarx_wire::request::BuildRun,
    /// `--env`: variables of the final image.
    pub env: Vec<(String, String)>,
    /// `--unsetenv`: variables the final image does not have.
    pub unset_env: Vec<String>,
    /// `--unsetlabel`: labels of the base image the final image does not have.
    pub unset_labels: Vec<String>,
    /// When the base images are pulled.
    pub pull: PullPolicy,
    /// Credentials and certificates for every registry the build pulls
    /// from (podman applies `--creds` to all of them too).
    pub access: velarx_registry::auth::RegistryAccess,
    /// The credentials of the auth file of the client, asked for each
    /// reference the build pulls.
    pub credentials: Option<Arc<dyn CredentialSource>>,
    /// `--secret`: the values of the secrets of `RUN --mount=type=secret`,
    /// by id.
    pub secrets: HashMap<String, SecretValue>,
    /// `--ssh`: the agents of the client for `RUN --mount=type=ssh`.
    pub agents: Option<Arc<dyn AgentSource>>,
    /// `--stdin`: the standard input of the client, which the RUN steps
    /// read (none: they read nothing).
    pub stdin: Option<Arc<std::os::fd::OwnedFd>>,
    /// `--from`, `--retry`, the times, `--omit-history`,
    /// `--inherit-labels`, `--skip-unused-stages`, `--cache-ttl`.
    pub flags: velarx_wire::buildopts::BuildFlags,
}

/// The value of a build secret: never printed, never in a key or a layer.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct SecretValue(pub Vec<u8>);

impl std::fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<redacted>")
    }
}

/// The largest value of a build secret (BuildKit's limit).
pub const MAX_BUILD_SECRET: usize = 500 * 1024;

/// The ssh agents of a build's client: each connection of a RUN step to
/// one is a new connection of the client to its agent.
#[async_trait::async_trait]
pub trait AgentSource: std::fmt::Debug + Send + Sync {
    /// The ids of the agents (`--ssh ID`).
    fn ids(&self) -> Vec<String>;
    /// A new connection to the agent `id`.
    async fn connect(&self, id: &str) -> std::io::Result<OwnedFd>;
}

/// A named context of a build.
#[derive(Debug, Clone)]
pub enum NamedContext {
    /// A directory: one of the engine's host, fetched, or one the command
    /// line holds open.
    Dir(crate::BuildContext),
    /// An image (`docker-image://` or podman's `image:`).
    Image(String),
}

/// When a build pulls its base images.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum PullPolicy {
    /// When the store does not have them.
    #[default]
    Missing,
    /// Every time.
    Always,
    /// When the registry serves another image than the store has (the one
    /// of the store when it cannot be asked).
    Newer,
    /// Never: they must be in the store.
    Never,
}

impl PullPolicy {
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "missing" | "ifmissing" | "notpresent" => Some(Self::Missing),
            "always" | "true" => Some(Self::Always),
            "newer" | "ifnewer" => Some(Self::Newer),
            "never" | "false" => Some(Self::Never),
            _ => None,
        }
    }
}

impl Default for BuildOptions {
    fn default() -> Self {
        Self {
            tags: Vec::new(),
            build_args: HashMap::new(),
            labels: HashMap::new(),
            no_cache: false,
            layers: true,
            target: None,
            platform: None,
            manifest: None,
            all_platforms: false,
            contexts: HashMap::new(),
            squash: false,
            squash_all: false,
            network: None,
            allow: Default::default(),
            digest: None,
            tls_verify: true,
            run: Default::default(),
            env: Vec::new(),
            unset_env: Vec::new(),
            unset_labels: Vec::new(),
            pull: PullPolicy::Missing,
            access: Default::default(),
            credentials: None,
            secrets: HashMap::new(),
            agents: None,
            stdin: None,
            flags: Default::default(),
        }
    }
}

/// The limits of the builds.
#[derive(Debug, Clone)]
pub struct BuildSettings {
    /// What one COPY, ADD or context extraction may write.
    pub limits: copy::Limits,
    /// A copy worker that runs longer is killed.
    pub worker_timeout: std::time::Duration,
    /// Builds that run at the same time.
    pub max_concurrent: usize,
    /// Builds that run or wait at the same time: each holds its context
    /// and its connection until it ends.
    pub max_pending: usize,
    /// Bytes of scratch space of all the builds together.
    pub max_scratch: u64,
    /// The entitlements builds may be allowed (`[build]
    /// insecure_entitlements`).
    pub entitlements: Vec<velarx_base::entitlement::Entitlement>,
    /// The directories of the store: no build reads them.
    pub store: Vec<std::path::PathBuf>,
}

impl Default for BuildSettings {
    fn default() -> Self {
        Self {
            limits: copy::Limits::default(),
            worker_timeout: std::time::Duration::from_secs(3600),
            max_concurrent: 4,
            max_pending: 16,
            max_scratch: 100 << 30,
            entitlements: Vec::new(),
            store: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_client_answer_is_cut_to_the_endpoints_asked() {
        use velarx_registry::Credentials;
        let scopes = vec!["r.io".to_string(), "s.io/app/".to_string()];
        let mut answer = std::collections::BTreeMap::new();
        for key in ["r.io", "s.io/app", "other.io", "r.io/more"] {
            answer.insert(key.to_string(), Credentials::basic("u", "p"));
        }
        let kept: Vec<String> = super::only_asked(&scopes, answer).map(|(k, _)| k).collect();
        assert_eq!(kept, ["r.io", "s.io/app"]);
    }
}
