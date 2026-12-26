// SPDX-License-Identifier: Apache-2.0
mod containers;
pub use containers::{log_size, ContainersConfig, CGROUPS_MODES};

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use thiserror::Error;
use velarx_base::sync::SyncMode;

#[derive(Error, Debug)]
pub enum ConfigError {
    #[error("failed to read config file: {0}")]
    ReadError(#[from] std::io::Error),
    #[error("failed to parse config: {0}")]
    ParseError(#[from] toml::de::Error),
    #[error("invalid config: {0}")]
    Invalid(String),
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    // (a default for each field: a struct-level one builds the whole default
    // first, the paths of the runtime directory among them)
    /// This engine adopts the store it finds when it is not the one it
    /// wrote to (its database lost, or the store replaced): what
    /// `system check --repair` asks.  Never in a file.
    #[serde(skip)]
    pub adopt_store: bool,
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default)]
    pub storage: StorageConfig,
    /// The stores of the images: none is one composefs store at
    /// `[storage] root`.
    #[serde(default)]
    pub store: Vec<StoreConfig>,
    #[serde(default)]
    pub userns: UserNamespaceConfig,
    #[serde(default)]
    pub network: NetworkConfig,
    #[serde(default)]
    pub pull: PullConfig,
    #[serde(default)]
    pub push: PushConfig,
    /// Processes that are the origin of a scheme of their own, for both
    /// directions
    #[serde(default)]
    pub transports: Vec<TransportConfig>,
    #[serde(default)]
    pub sources: SourcesConfig,
    #[serde(default)]
    pub sinks: SinksConfig,
    #[serde(default)]
    pub containers: ContainersConfig,
    #[serde(default)]
    pub build: BuildConfig,
    /// What the NRI plugins of the CRI frontend may change in a container.
    #[serde(default)]
    pub nri: NriConfig,
    /// The engine service (`org.velarx.Engine`).
    #[serde(default)]
    pub engine: EngineConfig,
    /// What `velarx-kube` reads of its own.
    #[serde(default)]
    pub kube: KubeConfig,
    /// The limits of the varlink services (the engine, the store service,
    /// the fetchers, the services of external programs).
    #[serde(default)]
    pub services: ServicesConfig,
    /// `velarx-api` reads this section itself; here it is checked.
    #[serde(default)]
    pub api: ApiConfig,
    /// The OCI runtimes a container can be made with besides the default one:
    /// a name and the path of the runtime, or a list of paths (the first
    /// that is there), or a table with the path and `args` for this runtime
    /// alone (`oci_runtime` of the API, the runtime handlers of the CRI,
    /// `[server] runtime` and `--runtime` by name).  The options of `[server]
    /// runtime_args` go to every runtime.
    #[serde(default)]
    pub runtimes: std::collections::BTreeMap<String, RuntimePaths>,
    /// The CPUs of the node for low latency: the reserved ones, the shared
    /// ones, and where the tuning of the CPUs of a container writes
    #[serde(default)]
    pub cpu: CpuConfig,
    /// The workloads of the node (CRI-O's `workloads`, OpenShift's workload
    /// partitioning): the pods with the activation annotation get these
    /// resources, by name of the workload.  `velarx-cri` applies them.
    #[serde(default)]
    pub workloads: std::collections::BTreeMap<String, WorkloadConfig>,
    /// The file this configuration was read from, when there was one.
    #[serde(skip)]
    pub source: Option<std::path::PathBuf>,
    /// `--storage-opt`: options of the store the engine writes to, over
    /// the `options` of its `[[store]]`.
    #[serde(skip)]
    pub storage_opts: toml::Table,
}

/// `[api]`: the keys of `velarx-api` (`crates/api/src/config.rs` reads them).
/// The engine reads `compat_api_enforce_docker_hub` (the routes it serves).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(default)]
pub struct ApiConfig {
    pub socket: Option<PathBuf>,
    pub listen: Vec<String>,
    pub idle_exit: Option<u64>,
    pub start_engine: Option<bool>,
    pub token_file: Option<PathBuf>,
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    pub tls_client_ca: Option<PathBuf>,
    pub allow_unauthenticated: bool,
    /// The short names of the Docker API are docker.io names, as Docker's
    /// (false: they are resolved as the libpod API resolves them)
    pub compat_api_enforce_docker_hub: bool,
    /// The socket of the builder, `velarx-build service` (default:
    /// `build.sock` in the services directory); see [`Config::build_socket`]
    pub build_socket: Option<PathBuf>,
    /// The `Builder-Version` of velarx-api's `GET /_ping` (1 or 2)
    pub builder_version: Option<u32>,
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            socket: None,
            listen: Vec::new(),
            idle_exit: None,
            start_engine: None,
            token_file: None,
            tls_cert: None,
            tls_key: None,
            tls_client_ca: None,
            allow_unauthenticated: false,
            compat_api_enforce_docker_hub: true,
            build_socket: None,
            builder_version: None,
        }
    }
}

/// `[nri]`: what the plugins of NRI (which the CRI frontend runs) may do
/// that the other rules of the engine leave to the operator.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(default)]
pub struct NriConfig {
    /// A plugin may add OCI hooks (they run on the host as root, like those
    /// of `hooks_dir`)
    pub allow_hooks: bool,
    /// A plugin may replace the seccomp profile of a container (never
    /// remove it)
    pub allow_seccomp: bool,
    /// A plugin may not adjust the seccomp profile of a container that has
    /// the runtime's default one (CRI-O's `reject_runtime_default_seccomp_adjustment`)
    pub reject_runtime_default_seccomp: bool,
    /// ... one that has none or is privileged
    /// (`reject_unconfined_seccomp_adjustment`)
    pub reject_unconfined_seccomp: bool,
    /// ... one that has a profile of its own (`reject_custom_seccomp_adjustment`)
    pub reject_custom_seccomp: bool,
}

impl Default for NriConfig {
    fn default() -> Self {
        Self {
            allow_hooks: true,
            allow_seccomp: false,
            reject_runtime_default_seccomp: false,
            reject_unconfined_seccomp: false,
            reject_custom_seccomp: false,
        }
    }
}

/// The engine service: the process that serves `org.velarx.Engine` to the
/// frontends (`velarx varlink`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(default)]
pub struct EngineConfig {
    /// The socket of the interface (default: `engine/engine.sock` next to the
    /// socket of the API)
    pub socket: Option<PathBuf>,
    /// An engine that its socket unit started leaves after this many
    /// seconds with no client connected, whatever containers run (their
    /// monitors go on and the next engine follows them again); the next
    /// connection to its socket starts it again.  0 keeps it.
    pub idle_exit: u64,
    /// When `run` and `create` pull the image, as `--pull` has it: `missing`
    /// (also when empty), `always`, `never` or `newer`
    pub pull_policy: String,
    /// How many times a pull or a push that fails on the way is tried again
    /// (none: 3)
    pub retry: Option<u32>,
    /// The time between the tries, as `--retry-delay` has it (empty: 1 s;
    /// 2 s for the pulls of a build)
    pub retry_delay: String,
    /// The seconds a container that gives none has to end when it is stopped,
    /// before it is killed (none: 10)
    pub stop_timeout: Option<u32>,
}

impl EngineConfig {
    /// `pull_policy`, read.
    pub fn default_pull_policy(&self) -> Result<velarx_proto::pull::PullPolicy, String> {
        velarx_proto::pull::parse_pull_policy(&self.pull_policy)
            .map_err(|e| format!("[engine] pull_policy: {e}"))
    }

    /// `retry` and `retry_delay`, read.
    pub fn retries(&self) -> Result<velarx_proto::retry::Retry, String> {
        let delay = self.retry_delay.trim();
        let delay_ms = if delay.is_empty() {
            None
        } else {
            let delay =
                velarx_proto::duration::parse_duration_or_seconds(delay).ok_or_else(|| {
                    format!("[engine] retry_delay = {delay:?}: a duration (500ms, 2s, 1m30s)")
                })?;
            Some(u64::try_from(delay.as_millis()).unwrap_or(u64::MAX))
        };
        Ok(velarx_proto::retry::Retry {
            count: self.retry,
            delay_ms,
        })
    }
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            socket: None,
            idle_exit: 30,
            pull_policy: String::new(),
            retry: None,
            retry_delay: String::new(),
            stop_timeout: None,
        }
    }
}

/// `[kube]`: what `velarx-kube` reads of its own, besides the socket of the
/// engine.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(default)]
pub struct KubeConfig {
    /// The sockets of the services that offer the interface
    /// `org.velarx.Peers`, which `velarx-kube peers` gives the nodes of its
    /// cluster as the peers of each.  No default: none is looked for.
    pub peers: Vec<PathBuf>,
    /// How long a socket of [`peers`](Self::peers) has to take a
    /// connection.
    pub connect_timeout_secs: u64,
    /// How long a service of the peers has to answer the first call on a
    /// connection.
    pub answer_timeout_secs: u64,
    /// The shortest life of a certificate that `velarx-kube certificate`
    /// takes of a signer.
    pub certificate_min_life_secs: u64,
}

impl Default for KubeConfig {
    fn default() -> Self {
        Self {
            peers: Vec::new(),
            connect_timeout_secs: 5,
            answer_timeout_secs: 10,
            certificate_min_life_secs: 600,
        }
    }
}

impl KubeConfig {
    /// The timeouts and the shortest life of a certificate are not 0.
    pub fn validate_timeouts(&self) -> Result<(), ConfigError> {
        for (key, secs) in [
            ("connect_timeout_secs", self.connect_timeout_secs),
            ("answer_timeout_secs", self.answer_timeout_secs),
            ("certificate_min_life_secs", self.certificate_min_life_secs),
        ] {
            if secs == 0 {
                return Err(ConfigError::Invalid(format!("[kube] {key} must not be 0")));
            }
        }
        Ok(())
    }

    /// The timeouts are not 0, and the sockets are absolute paths, each
    /// listed once.
    pub fn validate(&self) -> Result<(), ConfigError> {
        self.validate_timeouts()?;
        for (i, socket) in self.peers.iter().enumerate() {
            if !socket.is_absolute() {
                return Err(ConfigError::Invalid(format!(
                    "[kube] peers: `{}` is not an absolute path",
                    socket.display()
                )));
            }
            if self.peers[..i].contains(socket) {
                return Err(ConfigError::Invalid(format!(
                    "[kube] peers: `{}` is listed twice",
                    socket.display()
                )));
            }
        }
        Ok(())
    }
}

/// The limits of each varlink service of velarx.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(default)]
pub struct ServicesConfig {
    /// The most connections a service serves at once
    pub max_connections: usize,
    /// The most connections of one client process at once (its
    /// `SO_PEERCRED`): one frontend leaves room for the others
    pub max_per_client: usize,
    /// A connection that sends no call within this many seconds of its
    /// connect is closed
    pub first_call_secs: u64,
}

impl Default for ServicesConfig {
    fn default() -> Self {
        Self {
            max_connections: 256,
            max_per_client: 192,
            first_call_secs: 10,
        }
    }
}

/// The limits of builds.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(default)]
pub struct BuildConfig {
    /// What one COPY, ADD or context extraction may write, in GiB
    pub max_extract_gib: u64,
    /// Archive entries one ADD or context extraction may have
    pub max_extract_entries: u64,
    /// A copy worker that runs longer is killed
    pub worker_timeout_secs: u64,
    /// Builds that run at the same time; the others wait
    pub max_concurrent: usize,
    /// Builds that run or wait at the same time; above it a build is
    /// refused (429) before its context is read
    pub max_pending: usize,
    /// The scratch space of all the builds together (contexts, the layers
    /// of COPY and ADD, --squash), in GiB
    pub max_scratch_gib: u64,
    /// The entitlements builds may use (`network.host`, `security.insecure`):
    /// a RUN step with `--network=host` or `--security=insecure`, or a build
    /// with `--network=host`, fails unless the entitlement is listed here
    /// and the build request allows it too (`build --allow`); the REST
    /// build routes have no such parameter, so for them this list alone
    /// decides
    pub insecure_entitlements: Vec<velarx_base::entitlement::Entitlement>,
    /// The algorithm of the digests of the images the creating commands make
    /// (`build`, `import`, `manifest create`, `artifact add`) when
    /// `--digest` does not say: `sha256` or `sha512`.  Never applies to
    /// pulls, which use what the image uses, and `commit` follows the image
    /// of its container.
    #[serde(deserialize_with = "creation_algorithm")]
    pub digest: velarx_types::digest::Algorithm,
    /// BuildKit's API (buildx through velarx-api): how long a build waits
    /// for the session of its client, and a call of the gateway for its
    /// build, to show up
    pub session_wait_secs: u64,
    /// BuildKit's API: the most a build takes of the files of its session
    /// (the context, the Dockerfile and the named contexts together), in GiB
    pub max_session_context_gib: u64,
    /// `velarx-build service` that a frontend started leaves after this
    /// long with no connection and no build (0: never)
    pub service_idle_secs: u64,
}

/// `sha256` or `sha512` (the algorithms an image is made with), else the
/// word is refused by name.
fn creation_algorithm<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<velarx_types::digest::Algorithm, D::Error> {
    let word = String::deserialize(d)?;
    velarx_types::digest::Algorithm::from_name(&word).map_err(|_| {
        serde::de::Error::custom(format!("[build] digest = {word:?}: sha256 or sha512"))
    })
}

impl Default for BuildConfig {
    fn default() -> Self {
        Self {
            max_extract_gib: 64,
            max_extract_entries: 4 << 20,
            worker_timeout_secs: 3600,
            max_concurrent: 4,
            max_pending: 16,
            max_scratch_gib: 100,
            insecure_entitlements: Vec::new(),
            digest: velarx_types::digest::Algorithm::Sha256,
            session_wait_secs: 30,
            max_session_context_gib: 16,
            service_idle_secs: 60,
        }
    }
}

/// Content sources besides the registry (`org.velarx.Fetcher`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourcesConfig {
    /// Processes that provide content over a unix socket, to be named in
    /// `[pull] sources`
    #[serde(default)]
    pub external: Vec<ExternalSourceConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalSourceConfig {
    /// The name to use in `[pull] sources`
    pub name: String,
    /// The unix socket of a source that is a separate process, an absolute
    /// path.  The source must run as the user of the process that asks, or as
    /// root.
    #[serde(default)]
    pub socket: Option<PathBuf>,
    /// Or a program started for each use ([`Reach::Command`]): its absolute
    /// path and its arguments, no shell
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub command: Vec<String>,
    /// Or a directory of files named by the hex of their SHA-256, read by the
    /// process that pulls (no daemon, no socket)
    #[serde(default)]
    pub dir: Option<PathBuf>,
    /// Seconds without a byte after which the source is given up
    #[serde(default = "default_source_idle_secs")]
    pub idle_timeout_secs: u64,
    /// The settings of the program that serves the source, which reads this
    /// file itself: kept as they are, never read or checked here.
    #[serde(default, skip_serializing_if = "toml::Table::is_empty")]
    pub settings: toml::Table,
}

impl ExternalSourceConfig {
    /// How its process is reached, when it is not a `dir`.
    pub fn reach(&self) -> Reach {
        Reach::of(&self.socket, &self.command)
    }
}

/// How the engine reaches a program of the configuration (a source, a
/// sink, a transport): a socket where it runs, or the command that starts it for
/// each use.  A started program gets the connection to it as its descriptor
/// 3, nothing added to its arguments, an empty environment, and it is gone
/// when the connection is closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reach {
    /// The unix socket of a program that runs (or that a service manager
    /// starts)
    Socket(PathBuf),
    /// The program to start: its absolute path, then its arguments
    Command(Vec<String>),
}

impl Reach {
    /// The socket if there is one, else the command (an empty one, of a
    /// configuration that was not checked, fails to start).
    fn of(socket: &Option<PathBuf>, command: &[String]) -> Self {
        match socket {
            Some(socket) => Self::Socket(socket.clone()),
            None => Self::Command(command.to_vec()),
        }
    }
}

/// The `idle_timeout_secs` of a source that does not set it.
pub fn default_source_idle_secs() -> u64 {
    15
}

/// Names that `[pull] sources` knows without a definition, and that an
/// external source may not take.
pub const BUILTIN_SOURCES: [&str; 1] = ["registry"];

/// Whether `name` is a name of a source or a network driver: 1 to 32 of `a-z`,
/// `0-9`, `-` and `_`.
fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

/// The name of an entry of `section`: well formed, not one of the built-in
/// `builtin` (`taken` says why) and not one of `defined` before it.
fn check_entry(
    section: &str,
    name: &str,
    builtin: &[&str],
    taken: &str,
    defined: &[&str],
) -> Result<(), ConfigError> {
    let invalid = |msg: String| Err(ConfigError::Invalid(msg));
    if !valid_name(name) {
        return invalid(format!(
            "{section} name `{name}`: use 1 to 32 of a-z, 0-9, - and _"
        ));
    }
    if builtin.contains(&name) {
        return invalid(format!("{section} name `{name}` is {taken}"));
    }
    if defined.contains(&name) {
        return invalid(format!("{section} `{name}` is defined twice"));
    }
    Ok(())
}

/// The idle timeout of the entry `name` of `section` is not 0.
fn check_idle(section: &str, name: &str, secs: u64) -> Result<(), ConfigError> {
    if secs == 0 {
        return Err(ConfigError::Invalid(format!(
            "{section} `{name}`: idle_timeout_secs must not be 0"
        )));
    }
    Ok(())
}

/// Whether `socket` or `command` (exactly one of them) names a program
/// by an absolute path; `what` says whose they are.
fn check_reach(what: &str, socket: Option<&Path>, command: &[String]) -> Result<(), ConfigError> {
    let invalid = |msg: String| Err(ConfigError::Invalid(format!("{what}: {msg}")));
    match (socket, command.first()) {
        (Some(socket), None) if !socket.is_absolute() => {
            invalid(format!("`{}` is not an absolute path", socket.display()))
        }
        (None, Some(program)) if !Path::new(program).is_absolute() => {
            invalid("the first item of command must be an absolute path".into())
        }
        (Some(_), None) | (None, Some(_)) => Ok(()),
        _ => invalid("give a socket or a command, one of them".into()),
    }
}

/// Pushers besides the destination's own (`org.velarx.Pusher`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SinksConfig {
    /// Processes that place the objects of an image over a unix socket, to
    /// be named in `[push] sinks`
    #[serde(default)]
    pub external: Vec<ExternalSinkConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalSinkConfig {
    /// The name to use in `[push] sinks`
    pub name: String,
    /// The unix socket of a pusher that is a separate process, an absolute
    /// path.  The pusher must run as the user of the process that asks, or
    /// as root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socket: Option<PathBuf>,
    /// Or a program started for each use ([`Reach::Command`]): its absolute
    /// path and its arguments, no shell.  Exactly one of `socket` and
    /// `command`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub command: Vec<String>,
    /// Seconds without a byte after which the process is given up
    #[serde(default = "default_source_idle_secs")]
    pub idle_timeout_secs: u64,
    /// The pusher may be given the credentials of the destination (it
    /// places objects in a registry); by default it is not
    #[serde(default)]
    pub credentials: bool,
}

impl ExternalSinkConfig {
    /// How its process is reached.
    pub fn reach(&self) -> Reach {
        Reach::of(&self.socket, &self.command)
    }
}

/// The names of the destination's own pushers (`registry`, and `dir` for a
/// path): the engine adds them by the destination's scheme, they are not
/// helper sinks, and a helper sink may not take them.
pub const BUILTIN_SINKS: [&str; 2] = ["registry", "dir"];

/// A process that is the origin of a scheme of its own (`[[transports]]`):
/// `velarx pull SCHEME://...` is served by its `org.velarx.Fetcher` and
/// `velarx push IMAGE SCHEME://...` committed by its `org.velarx.Pusher`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransportConfig {
    /// The scheme of the destinations it serves (`s3` for `s3://...`):
    /// lowercase, and none of the transports velarx has
    pub scheme: String,
    /// The unix socket of the process, an absolute path: it serves
    /// `org.velarx.Fetcher` and/or `org.velarx.Pusher`.  It must run as the
    /// user of the process that asks, or as root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socket: Option<PathBuf>,
    /// Or a program started for each use ([`Reach::Command`]): its absolute
    /// path and its arguments, no shell.  Exactly one of `socket` and
    /// `command`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub command: Vec<String>,
    /// Seconds without a byte after which the process is given up
    #[serde(default = "default_source_idle_secs")]
    pub idle_timeout_secs: u64,
    /// The process may be given the credentials the client brought; by
    /// default it is not
    #[serde(default)]
    pub credentials: bool,
}

impl TransportConfig {
    /// How its process is reached.
    pub fn reach(&self) -> Reach {
        Reach::of(&self.socket, &self.command)
    }
}

/// How images are pushed.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(default)]
pub struct PushConfig {
    /// Layers regenerated and uploaded at the same time
    pub parallel_layers: usize,
    /// Size of the pieces of a blob upload (PATCH requests)
    pub chunk_mib: u64,
    /// The helper sinks of a push, in the order they are asked: names of
    /// `[[sinks.external]]`.  The destination's own pusher (by its scheme:
    /// `registry` for a registry, `dir` for a path, the one of
    /// `[[transports]]`) is always the last, added by the engine and
    /// never named here.  By default none.  What a sink says it placed is
    /// confirmed by the destination's own before the manifest is put; a sink
    /// that fails is skipped and the next one is asked.
    pub sinks: Option<Vec<String>>,
    /// The compression of the layers that are regenerated (`gzip`, `zstd`,
    /// `zstd:chunked`); by default each layer keeps its own, and one stored
    /// uncompressed is compressed as `zstd:chunked`
    pub compression: Option<String>,
    /// The level of the layers compressed (gzip 0-9, zstd 1-20); by default
    /// that of the compression
    pub compression_level: Option<i32>,
    /// Send the repositories known to have a blob, so a pusher can link it
    pub mount: bool,
    /// Ask the pushers what the destination has before regenerating a layer
    pub skip_existing: bool,
}

impl Default for PushConfig {
    fn default() -> Self {
        Self {
            parallel_layers: 3,
            chunk_mib: 16,
            sinks: None,
            compression: None,
            compression_level: None,
            mount: true,
            skip_existing: true,
        }
    }
}

/// How images are pulled.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(default)]
pub struct PullConfig {
    /// Layers fetched at the same time
    pub parallel_layers: usize,
    /// Range requests in flight for one zstd:chunked layer
    pub range_concurrency: usize,
    /// Memory for the chunks being decompressed and written, for a pull; a
    /// quarter more for the small files a fetcher holds until they are
    /// complete
    pub memory_budget_mib: u64,
    /// Threads decompressing and hashing chunks, and copying the files a
    /// fetcher unpacked; 0 uses three per CPU
    pub workers: usize,
    /// A layer that inflates to more than this is refused
    pub max_layer_gib: u64,
    /// A layer, or an archive, inflates to at most this many times its
    /// compressed size (plus `inflate_floor_mib`)
    pub max_inflate_ratio: u64,
    /// What a layer or an archive may always inflate to, in MiB, however
    /// small it is
    pub inflate_floor_mib: u64,
    /// A download that has not brought `min_speed_kib` KiB per second on
    /// average over `min_speed_secs` seconds fails (a server that sends a
    /// byte now and then never times out); either 0: no check
    pub min_speed_kib: u64,
    pub min_speed_secs: u64,
    /// How long a built-in fetcher (the registry's, the directory's) may be
    /// silent in a call before the call fails; not 0
    pub idle_timeout_secs: u64,
    /// Memory the workers of a pull may use before they are slowed down
    /// (cgroup `memory.high`), in MiB; 0: no limit
    pub memory_high_mib: u64,
    /// Memory above which the workers of a pull are killed (cgroup
    /// `memory.max`), in MiB; 0: no limit
    pub memory_max_mib: u64,
    /// Tasks the workers of a pull may have (cgroup `pids.max`); 0: no limit
    pub pids_max: u64,
    /// Fail a pull whose workers cannot be put in a cgroup of their own
    /// instead of starting them with the rlimits of their sandbox only
    pub require_cgroup: bool,
    /// An archive given to `load` that inflates to more than this is refused
    pub max_archive_gib: u64,
    /// The socket of the Docker daemon a pull from `docker-daemon:` reads
    /// the image of; the engine connects to it, the process that reads the
    /// image is handed the connection
    pub docker_socket: PathBuf,
    /// Signature policy file; by default ~/.config/velarx/policy.json
    /// (rootless) or /etc/velarx/policy.json; without either, the built-in
    /// policy accepts every image
    pub policy_path: Option<PathBuf>,
    /// A directory of signature policies for the namespaces of Kubernetes
    /// (CRI-O's `signature_policy_dir`): the pull of an image for a pod of
    /// the namespace NAME is judged by `NAME.json` there when it exists,
    /// else by `policy_path` or the default
    pub policy_dir: Option<PathBuf>,
    /// The registries.d directory of the signature storage, instead
    /// of the drop-in directories (the user's for a rootless engine,
    /// /etc/velarx/registries.d...); it must exist
    pub registries_d: Option<PathBuf>,
    /// The confined workers must have a user namespace of their own: a
    /// kernel without them fails the pulls, instead of confining the
    /// workers without one (Landlock, seccomp, no capability, nobody).
    pub require_userns: bool,
    /// The worker executable; by default the registry fetcher itself
    pub worker_path: Option<PathBuf>,
    /// The registry fetcher, `velarx-registry`; by default the one next to
    /// `velarx`
    pub registry_path: Option<PathBuf>,
    /// The fetcher of a directory, `velarx-dir`; by default the one next to
    /// `velarx`
    pub dir_path: Option<PathBuf>,
    /// Worker processes of a pull at the same time, each with its
    /// connection to the registry
    pub max_workers: usize,
    /// Remember, for each registry, how it asks for a token and where its
    /// blobs are served from (`$XDG_CACHE_HOME/velarx`, nothing secret):
    /// the next pull asks the token endpoint at once, and the workers
    /// connect to the CDN before the first range is asked; false: neither
    pub registry_hints: bool,
    /// Where the content comes from, in order: the names of
    /// `[[sources.external]]` and `registry`, the origin.  The list is used
    /// as written, in that order: one without `registry` never asks the
    /// registry.  Every digest a source sends is verified;
    /// a source that fails is skipped and the next one is asked.
    pub sources: Vec<String>,
    /// Where a tag is resolved to the digest of its manifest, in order: the
    /// names of `[[sources.external]]` and `registry`.  A source that is not
    /// the registry is believed for nothing: the tag is the newest signed
    /// record of a key that policy.json accepts for the name.  What follows
    /// `registry` is not asked.
    pub names: Vec<String>,
    /// Files of lazily pulled images fetched at the same time by one process
    pub lazy_fetches: usize,
    /// Groups of files the background completion of a lazy pull fetches at
    /// the same time (a pull a `run` or a `pull` waits for fetches
    /// `lazy_fetches` at a time)
    pub lazy_complete_fetches: usize,
    /// Lazy pulls the engine service of the store completes in the
    /// background at the same time; the others are queued (a pull a
    /// container is made on, or a command waits for, is not).  0: none is
    /// completed in the background, only when a command asks for it
    pub lazy_completers: usize,
    /// Seconds a completion waits at most between two tries of a fetch that
    /// failed for a reason that may pass (the network, a registry that
    /// answers 5xx or 429); it starts at one and doubles
    pub lazy_retry_max_secs: u64,
    /// The most connections the fetcher an engine starts serves
    /// at once (`[services] max_connections` is that of the other
    /// services): each monitor of a container with lazy layers holds one
    /// for its life, and one or two more while it fetches.
    pub fetcher_connections: usize,
    /// Files of its directory that follow a file a container missed in its
    /// layer, fetched with it in the background (0: only the file that was
    /// asked for)
    pub lazy_window_files: usize,
    /// KiB of the files of that window at most (0: no window); the window of
    /// a layer starts at 256 KiB and doubles with each miss of the layer
    pub lazy_window_kib: u64,
    /// Seconds a container of a lazily pulled image is watched for the files
    /// it looks up first, to fetch them first the next time (0: no profile)
    pub lazy_profile_secs: u64,
    /// Files a startup profile holds at most
    pub lazy_profile_files: usize,
    /// A pull of an image this node has no profile for asks the content
    /// sources (the peers) for theirs, and fetches in that order
    pub lazy_profile_peers: bool,
}

impl Default for PullConfig {
    fn default() -> Self {
        Self {
            parallel_layers: 6,
            range_concurrency: 4,
            memory_budget_mib: 128,
            workers: 0,
            max_layer_gib: 32,
            max_inflate_ratio: 128,
            inflate_floor_mib: 64,
            min_speed_kib: 1,
            min_speed_secs: 120,
            idle_timeout_secs: 120,
            memory_high_mib: 768,
            memory_max_mib: 1024,
            pids_max: 128,
            require_cgroup: false,
            max_archive_gib: 256,
            docker_socket: PathBuf::from("/var/run/docker.sock"),
            policy_path: None,
            policy_dir: None,
            registries_d: None,
            require_userns: false,
            worker_path: None,
            registry_path: None,
            dir_path: None,
            max_workers: 8,
            registry_hints: true,
            sources: default_sources(),
            names: default_sources(),
            lazy_fetches: 8,
            lazy_complete_fetches: 4,
            lazy_completers: 2,
            lazy_retry_max_secs: 600,
            fetcher_connections: 1024,
            lazy_window_files: 64,
            lazy_window_kib: 4096,
            lazy_profile_secs: 10,
            lazy_profile_files: 4096,
            lazy_profile_peers: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// The unix socket of the REST API (`velarx-api` listens on it unless
    /// it is told otherwise); its directory is the runtime directory of
    /// velarx, where the engine's socket and the services' are.
    #[serde(default = "default_socket")]
    pub socket: PathBuf,
    #[serde(default = "default_state_dir")]
    pub state_dir: PathBuf,
    #[serde(default = "default_root_dir")]
    pub root_dir: PathBuf,
    #[serde(default = "default_shutdown_timeout")]
    pub shutdown_timeout_secs: u64,
    /// Options passed to every call of the OCI runtime, before its command.
    /// By default none, and `--cgroup-manager disabled` in a rootless daemon
    /// that could not get a delegated cgroup (crun would spend a second per
    /// container trying to enable controllers).
    #[serde(default)]
    pub runtime_args: Vec<String>,
    /// The OCI runtime of the containers, like podman's `--runtime`: a name
    /// (`crun`, `runc`, ...) looked up in PATH and where runtimes are
    /// installed, or an absolute path.  The option of the command line takes
    /// the place of this; the default is crun.
    #[serde(default)]
    pub runtime: Option<String>,
    /// What makes the cgroups of the containers of the server: `cgroupfs`
    /// (the default: below the server's own cgroup) or `systemd` (a
    /// transient scope per container, `velarx-<id>.scope` in
    /// `machine.slice`, or in `user.slice` of the user's manager rootless,
    /// made by the runtime through systemd).
    #[serde(default)]
    pub cgroup_manager: CgroupDriver,
    /// Serve the store service (`org.velarx.Store`, the content of the
    /// store by digest, for the services that give it to others, such as a
    /// source of peers) from the daemon, unless another process serves it
    /// already (systemd, or the service that needs it).
    #[serde(default)]
    pub store_service: bool,
    /// Where the events are kept: `journald`, `file` or `none` (empty: the
    /// journal when it is there, else the file); `--events-backend` takes
    /// its place
    #[serde(default)]
    pub events_logger: String,
    /// The file of the `file` events backend (empty:
    /// `<root_dir>/events/events.log`)
    #[serde(default)]
    pub events_logfile_path: String,
    /// The size past which the events file is rotated (`1m`, `4096`...;
    /// empty or 0: 1 MiB)
    #[serde(default)]
    pub events_logfile_max_size: String,
}

impl ServerConfig {
    /// The events backend `events_logger` makes: journald, file or none
    /// (by default the journal when it is there, else the file).
    pub fn effective_events_logger(&self) -> &str {
        match self.events_logger.as_str() {
            l @ ("journald" | "file" | "none") => l,
            _ if Path::new("/run/systemd/journal/socket").exists() => "journald",
            _ => "file",
        }
    }
}

/// What the command line tells its processes of podman's global options.
pub const ENV_ROOT: &str = "VELARX_ROOT";
pub const ENV_RUNROOT: &str = "VELARX_RUNROOT";
pub const ENV_CGROUP_MANAGER: &str = "VELARX_CGROUP_MANAGER";
/// The flags of `--runtime-flag`, separated by U+001F.
pub const ENV_RUNTIME_FLAGS: &str = "VELARX_RUNTIME_FLAGS";
pub const ENV_RUNTIME: &str = "VELARX_RUNTIME";

/// The option of the OCI runtime that `--runtime-flag FLAG` gives:
/// `--FLAG` (`debug` is `--debug`, `log-format=json` is
/// `--log-format=json`).
pub fn runtime_flag(flag: &str) -> String {
    format!("--{flag}")
}

pub const ENV_HOOKS_DIR: &str = "VELARX_HOOKS_DIR";
/// The signature policy file of `--signature-policy`.
pub const ENV_SIGNATURE_POLICY: &str = "VELARX_SIGNATURE_POLICY";
pub const ENV_CDI_SPEC_DIRS: &str = "VELARX_CDI_SPEC_DIRS";
pub const ENV_EVENTS_LOGGER: &str = "VELARX_EVENTS_LOGGER";
/// The driver of `--storage-driver`: only the kind of the store.
pub const ENV_STORAGE_DRIVER: &str = "VELARX_STORAGE_DRIVER";
/// The `NAME=VALUE` options of `--storage-opt`, separated by U+001F.
pub const ENV_STORAGE_OPTS: &str = "VELARX_STORAGE_OPTS";

/// podman's `--runtime`: a path, or a name looked up in PATH and where
/// runtimes are installed (the first executable file of the name); podman's
/// words when there is none.
pub fn find_runtime(name: &str) -> Result<PathBuf, String> {
    use std::os::unix::fs::PermissionsExt;
    let wanted = PathBuf::from(name);
    if wanted.is_absolute() {
        return if wanted.is_file() {
            Ok(wanted)
        } else {
            Err(format!(
                "no valid executable found for OCI runtime {name}: invalid argument"
            ))
        };
    }
    let dirs = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&dirs)
        .chain(["/usr/bin", "/usr/local/bin", "/bin"].map(PathBuf::from))
        .map(|d| d.join(&wanted))
        .find(|p| {
            p.metadata()
                .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        })
        .ok_or_else(|| format!("default OCI runtime \"{name}\" not found: invalid argument"))
}

/// A runtime of `[runtimes]`: the path (or a list of paths, as podman's
/// `[engine.runtimes]` has: the first that is there is the runtime), or a
/// table `{ path = ..., args = [...] }` that adds options for this runtime
/// only (gVisor's `runsc` rootless needs `--rootless --ignore-cgroups`, which
/// no other runtime knows).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum RuntimePaths {
    Paths(RuntimePath),
    Table(RuntimeTable),
}

/// The table form of a runtime of `[runtimes]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeTable {
    pub path: RuntimePath,
    /// Options for every call of this runtime, after those of `[server]
    /// runtime_args`.
    #[serde(default)]
    pub args: Vec<String>,
    /// The pod annotations (patterns: `*`, `?`, `[a-z]`) a pod of this
    /// runtime handler passes on to the OCI configuration of its containers,
    /// the infra container's too (CRI-O's `allowed_annotations`): what a
    /// handler of virtual machines or sandboxes reads
    #[serde(default)]
    pub allowed_annotations: Vec<String>,
    /// Annotations every container of this runtime has in its OCI
    /// configuration, unless the request sets the key (CRI-O's
    /// `default_annotations`)
    #[serde(default)]
    pub default_annotations: std::collections::BTreeMap<String, String>,
    /// A privileged container of this runtime is given no device nodes of
    /// the host (CRI-O's `privileged_without_host_devices`): its device
    /// cgroup still allows every device
    #[serde(default)]
    pub privileged_without_host_devices: bool,
    /// The seccomp profile (a file) of the containers of this runtime that
    /// ask for none, in place of the engine's default one
    #[serde(default)]
    pub default_seccomp_profile: Option<PathBuf>,
    /// Whether a pod of this runtime has an infra container even when its
    /// containers share no PID namespace (a runtime of virtual machines or
    /// sandboxes); unset: yes unless the runtime is crun, runc or youki
    #[serde(default)]
    pub infra_container: Option<bool>,
    /// `first`: the processes of the execs of a container with exclusive
    /// CPUs run on its first CPU (the first shared one, when it has shared
    /// CPUs) (CRI-O's `exec_cpu_affinity`); empty: on all of its CPUs
    #[serde(default)]
    pub exec_cpu_affinity: String,
}

/// `[cpu]`: the CPUs of the node for low latency (CRI-O's
/// `infra_ctr_cpuset`, `shared_cpuset` and irqbalance settings), and the
/// files of the host the tuning of a container's CPUs writes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CpuConfig {
    /// The CPUs the infra containers and the monitors run on (the reserved
    /// CPUs of the kubelet); empty: all
    #[serde(default)]
    pub infra_ctr_cpuset: String,
    /// The CPUs a container with exclusive CPUs may get beside them
    /// (`cpu-shared.crio.io`); empty: none
    #[serde(default)]
    pub shared_cpuset: String,
    /// The configuration file of irqbalance, whose banned CPUs follow the
    /// containers that take their CPUs out of the interrupts
    #[serde(default = "default_irqbalance_file")]
    pub irqbalance_config_file: PathBuf,
    /// Where the banned CPUs of irqbalance of the host are kept, to be put
    /// back at the first start after a boot; `disable`: never
    #[serde(default = "default_irqbalance_restore_file")]
    pub irqbalance_config_restore_file: String,
    /// The unit of irqbalance restarted (when it runs) after its banned
    /// CPUs change; empty: none
    #[serde(default = "default_irqbalance_service")]
    pub irqbalance_service: String,
    /// The mount of sysfs (`devices/system/cpu` below it)
    #[serde(default = "default_sysfs")]
    pub sysfs: PathBuf,
    /// The mount of procfs (`irq/default_smp_affinity` below it)
    #[serde(default = "default_procfs")]
    pub procfs: PathBuf,
}

fn default_irqbalance_file() -> PathBuf {
    PathBuf::from("/etc/sysconfig/irqbalance")
}

fn default_irqbalance_restore_file() -> String {
    "/etc/sysconfig/orig_irq_banned_cpus".into()
}

fn default_irqbalance_service() -> String {
    "irqbalance.service".into()
}

fn default_sysfs() -> PathBuf {
    PathBuf::from("/sys")
}

fn default_procfs() -> PathBuf {
    PathBuf::from("/proc")
}

impl Default for CpuConfig {
    fn default() -> Self {
        Self {
            infra_ctr_cpuset: String::new(),
            shared_cpuset: String::new(),
            irqbalance_config_file: default_irqbalance_file(),
            irqbalance_config_restore_file: default_irqbalance_restore_file(),
            irqbalance_service: default_irqbalance_service(),
            sysfs: default_sysfs(),
            procfs: default_procfs(),
        }
    }
}

impl CpuConfig {
    /// The file the banned CPUs of irqbalance are saved in, unless `disable`.
    pub fn irqbalance_restore_file(&self) -> Option<&Path> {
        match self.irqbalance_config_restore_file.as_str() {
            "disable" | "" => None,
            f => Some(Path::new(f)),
        }
    }
}

/// A workload of `[workloads.NAME]` (CRI-O's `[crio.runtime.workloads.NAME]`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadConfig {
    /// The pod annotation that puts a pod in the workload (whatever its value)
    #[serde(default)]
    pub activation_annotation: String,
    /// The prefix of the pod annotation `PREFIX/CONTAINER` whose JSON value
    /// (`{"cpushares": 400, "cpuset": "0-1"}`) replaces the resources of the
    /// container `CONTAINER` (`POD`: of the monitors of the pod)
    #[serde(default)]
    pub annotation_prefix: String,
    /// More pod annotations a pod of the workload passes on (as the
    /// `allowed_annotations` of a runtime)
    #[serde(default)]
    pub allowed_annotations: Vec<String>,
    /// The resources of the containers of the workload that its annotation
    /// does not give
    #[serde(default)]
    pub resources: velarx_proto::request::WorkloadResources,
}

/// Whether `list` is a list of CPUs (`0-3,7`).
fn is_cpu_list(list: &str) -> bool {
    let mut mask = [0u8; velarx_limit_core::MASK_BYTES];
    velarx_limit_core::cpuset_mask(list.as_bytes(), &mut mask).is_some()
}

/// One path or a list of them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum RuntimePath {
    One(PathBuf),
    Many(Vec<PathBuf>),
}

impl RuntimePath {
    fn paths(&self) -> &[PathBuf] {
        match self {
            RuntimePath::One(p) => std::slice::from_ref(p),
            RuntimePath::Many(v) => v,
        }
    }
}

impl RuntimePaths {
    pub fn paths(&self) -> &[PathBuf] {
        match self {
            RuntimePaths::Paths(p) => p.paths(),
            RuntimePaths::Table(t) => t.path.paths(),
        }
    }

    /// The options of this runtime alone.
    pub fn args(&self) -> &[String] {
        match self {
            RuntimePaths::Table(t) => &t.args,
            _ => &[],
        }
    }
}

impl Config {
    /// The runtime of `[runtimes]` named `name`: the first of its paths that
    /// is there; `None` when the table has no such name.  The words of the
    /// failure are podman's.
    pub fn configured_runtime(&self, name: &str) -> Option<Result<PathBuf, String>> {
        let paths = self.runtimes.get(name)?.paths();
        Some(paths.iter().find(|p| p.is_file()).cloned().ok_or_else(|| {
            let list: Vec<_> = paths.iter().map(|p| p.display().to_string()).collect();
            format!(
                "no valid executable found for OCI runtime {name}: {}: invalid argument",
                list.join(", ")
            )
        }))
    }

    /// The settings of the runtime `name` of `[runtimes]` in its table form;
    /// the runtime of `[server] runtime` when `name` is empty.
    pub fn runtime_table(&self, name: &str) -> Option<&RuntimeTable> {
        let name = if name.is_empty() {
            self.server.runtime.as_deref()?
        } else {
            name
        };
        match self.runtimes.get(name)? {
            RuntimePaths::Table(t) => Some(t),
            RuntimePaths::Paths(_) => None,
        }
    }

    /// The options of the runtimes of `[runtimes]` that have their own, by
    /// name.
    pub fn runtime_args_by_name(&self) -> std::collections::HashMap<String, Vec<String>> {
        self.runtimes
            .iter()
            .filter(|(_, entry)| !entry.args().is_empty())
            .map(|(name, entry)| (name.clone(), entry.args().to_vec()))
            .collect()
    }

    /// The runtime asked for by `name` as `--runtime` and `[server] runtime`
    /// say it: one of `[runtimes]`, else a path or a name found in PATH.
    pub fn find_runtime(&self, name: &str) -> Result<PathBuf, String> {
        self.configured_runtime(name)
            .unwrap_or_else(|| find_runtime(name))
    }
}

/// The `cgroup_manager` of the server.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CgroupDriver {
    #[default]
    Cgroupfs,
    Systemd,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageConfig {
    #[serde(default = "default_storage_root")]
    pub root: PathBuf,
    #[serde(default = "default_gc_interval")]
    pub gc_interval_secs: u64,
    /// Enable fs-verity for stored files (requires kernel 5.4+ and supported filesystem)
    #[serde(default = "default_fsverity")]
    pub fsverity: bool,
    /// Every file of the store must have fs-verity: a file whose
    /// fs-verity cannot be enabled fails its pull, and a file without it is
    /// not served; the store must be on a file system that has it
    #[serde(default)]
    pub fsverity_require: bool,
    /// The EROFS images of the layers of root containers mounted by the
    /// kernel: "auto" where it can (root, a kernel that mounts them; FUSE
    /// serves them otherwise), or "off"
    #[serde(default)]
    pub composefs: ComposefsMode,
    /// `system check` takes a file of the store that nothing accounts for
    /// (a temporary file, an object no row names, the staging directory of a
    /// container that is gone) for a leftover once it has been unchanged for
    /// this many seconds: a pull that is running may be writing it.
    #[serde(default = "default_check_leftover_age")]
    pub check_leftover_age_secs: u64,
    /// How a pull or a commit makes its files durable: `syncfs` (the
    /// default: the staging file system before the files get their names,
    /// the store before their rows) or `none`, which leaves them to the
    /// kernel.
    #[serde(default)]
    pub sync: SyncMode,
    /// What a manifest must say of the fs-verity digests of the EROFS
    /// images of its layers (`io.containers.composefs.digest`): "check"
    /// (a list with the digest of the image made here is checked; one
    /// with none is another writer's and ignored) or "require" (every layer
    /// states one of ours)
    #[serde(default)]
    pub composefs_digests: ComposefsDigests,
    /// Whether a start holds the files of an image to the chain of trust
    /// (the digest it was made from, or a signature, down to the files) where
    /// the file system supports it: "auto" (the default), "off" (refused
    /// where signatures or digests are required) or "require" (a start that
    /// cannot hold the chain is refused, and `--security-opt verity=off` too).
    #[serde(default)]
    pub verity_chain: VerityChain,
}

/// The `[storage] verity_chain` setting.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VerityChain {
    /// Held where the file system supports it and the image has a root of
    /// trust
    #[default]
    Auto,
    /// Held only where the node or the container asks for it by name
    Off,
    /// Held for every start, whatever the image: a start whose image cannot
    /// be held (a layer made without fs-verity, a lazy image, a driver that
    /// checks at pull only, no digest and no accepted signature) is refused
    Require,
}

/// The kind of store a `[[store]]` is: a driver of the engine
/// (`storage_driver::open`), or a store in another process that serves
/// `org.velarx.Storage`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StoreKind {
    /// The files named by their fs-verity digest and one EROFS image for
    /// each layer, mounted as the root file system of a container
    #[default]
    Composefs,
    /// A program the engine starts for each of its processes (`command`)
    Command,
    /// A store that runs as a service, on a unix socket (`socket`)
    Socket,
}

impl StoreKind {
    /// The name in `[[store]] kind`, in the marker of the store, in the store
    /// and in `velarx info`.
    pub fn name(self) -> &'static str {
        match self {
            Self::Composefs => "composefs",
            Self::Command => "command",
            Self::Socket => "socket",
        }
    }

    /// The `options` of a store of this kind are ones it knows, with values
    /// it accepts.
    fn check_options(self, options: &toml::Table) -> Result<(), String> {
        match self {
            Self::Composefs => ComposefsStoreOptions::parse(options).map(drop),
            Self::Command | Self::Socket if options.is_empty() => Ok(()),
            Self::Command | Self::Socket => Err(format!(
                "a store of kind {} takes no options: its command line, or its service, has them",
                self.name()
            )),
        }
    }
}

/// The `options` of a composefs store.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ComposefsStoreOptions {
    /// The regular files of 1 to this many bytes that a layer made here
    /// (a pull, a load, a build, a commit, an import) holds in its EROFS
    /// image instead of as objects of the store: 0 (the default) none, -1
    /// every file.
    pub inline_threshold: i64,
}

impl ComposefsStoreOptions {
    /// The options in `options`: an error names the driver and the option
    /// when it is not one of them or its value is not one.
    pub fn parse(options: &toml::Table) -> Result<Self, String> {
        let mut parsed = Self::default();
        for (name, value) in options {
            match (name.as_str(), value.as_integer()) {
                ("inline_threshold", Some(t)) if t >= -1 => parsed.inline_threshold = t,
                ("inline_threshold", _) => {
                    let value = match value {
                        toml::Value::Integer(i) => i.to_string(),
                        toml::Value::String(s) => format!("{s:?}"),
                        other => format!("{other:?}"),
                    };
                    return Err(format!(
                        "the driver composefs: inline_threshold = {value}: -1 (every file), \
                         0 (none) or a size in bytes"
                    ));
                }
                _ => {
                    return Err(format!(
                        "the driver composefs has no option {name:?} (it has inline_threshold)"
                    ))
                }
            }
        }
        Ok(parsed)
    }
}

/// Whether the engine writes to a store.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StoreMode {
    /// The engine's own store: pulls, builds and commits write to it
    #[default]
    Rw,
    /// Only read: its images are found and run without a pull, and nothing
    /// in it is ever written, locked or collected
    Ro,
}

/// A `[[store]]`: a place that keeps the layers of the images.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoreConfig {
    pub name: String,
    pub kind: StoreKind,
    /// The directory of the store: for a `ro` one, the root of another
    /// velarx (its db.sqlite and its store), which it needs; for the `rw`
    /// one, `[storage] root` when it is not said, and on its file system.
    pub path: Option<PathBuf>,
    #[serde(default)]
    pub mode: StoreMode,
    /// What only the kind knows, which it checks.
    #[serde(default)]
    pub options: toml::Table,
    /// Read-only stores of other velarx instances (their roots): their
    /// images are found and run without a pull, and nothing in them is ever
    /// written or collected.
    #[serde(default)]
    pub additional: Vec<PathBuf>,
    /// The program of a store of kind `command`: its absolute path and its
    /// arguments, no shell.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub command: Vec<String>,
    /// The unix socket of a store of kind `socket`, an absolute path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socket: Option<PathBuf>,
}

impl Config {
    /// The store the engine writes to: the `rw` entry of `[[store]]`, else
    /// composefs at `[storage] root`.
    fn own_store(&self) -> Option<&StoreConfig> {
        self.store.iter().find(|s| s.mode == StoreMode::Rw)
    }

    pub fn store_kind(&self) -> StoreKind {
        self.own_store().map_or_else(StoreKind::default, |s| s.kind)
    }

    /// How the store the engine writes to is reached, when it is a store in
    /// another process (kind `command` or `socket`).
    pub fn store_reach(&self) -> Option<Reach> {
        let store = self.own_store()?;
        match store.kind {
            StoreKind::Composefs => None,
            StoreKind::Command | StoreKind::Socket => {
                Some(Reach::of(&store.socket, &store.command))
            }
        }
    }

    /// Where the engine keeps its files: see [`StorePaths`].
    pub fn paths(&self) -> StorePaths {
        let store = self.own_store().and_then(|s| s.path.as_deref());
        StorePaths {
            root: self.storage.root.clone(),
            store: store.unwrap_or(&self.storage.root).to_path_buf(),
        }
    }

    /// The options of the composefs store the engine writes to: those of
    /// its `[[store]]`, and over them `--storage-opt`.
    pub fn composefs_options(&self) -> Result<ComposefsStoreOptions, ConfigError> {
        let mut options = self
            .own_store()
            .map(|s| s.options.clone())
            .unwrap_or_default();
        options.extend(self.storage_opts.clone());
        ComposefsStoreOptions::parse(&options).map_err(ConfigError::Invalid)
    }

    /// The roots of the read-only stores: the `additional` of the entries
    /// and the paths of the `ro` ones.
    pub fn additional_stores(&self) -> Vec<PathBuf> {
        let mut roots = Vec::new();
        for store in &self.store {
            roots.extend(store.additional.iter().cloned());
            if store.mode == StoreMode::Ro {
                roots.extend(store.path.iter().cloned());
            }
        }
        roots
    }

    /// The `[[store]]` entries are ones the engine can use: it writes to
    /// one at most, and a read-only one has a path.
    fn check_stores(&self) -> Result<(), ConfigError> {
        let invalid = |name: &str, msg: String| {
            Err(ConfigError::Invalid(format!("[[store]] {name:?}: {msg}")))
        };
        for (i, store) in self.store.iter().enumerate() {
            let name = &store.name;
            if self.store[..i].iter().any(|s| s.name == *name) {
                return invalid(name, "the name is used by another store".into());
            }
            if let Err(e) = store.kind.check_options(&store.options) {
                return invalid(name, e);
            }
            if store.mode == StoreMode::Ro && store.path.is_none() {
                return invalid(name, "a read-only store needs a path".into());
            }
            let what = format!("[[store]] {name:?}");
            let reach = (store.socket.as_deref(), store.command.as_slice());
            match (store.kind, reach) {
                (StoreKind::Composefs, (None, [])) => {}
                (StoreKind::Composefs, _) => {
                    return invalid(
                        name,
                        "a store of kind composefs has no socket or command".into(),
                    )
                }
                (_, _) if store.mode == StoreMode::Ro => {
                    return invalid(
                        name,
                        format!(
                            "a store of kind {} is the one the engine writes to: a read-only \
                             store is the root of another velarx (kind composefs)",
                            store.kind.name()
                        ),
                    )
                }
                (StoreKind::Command, (None, [_, ..])) | (StoreKind::Socket, (Some(_), [])) => {
                    check_reach(&what, reach.0, reach.1)?
                }
                (StoreKind::Command, _) => {
                    return invalid(
                        name,
                        "a store of kind command has a command, and no socket".into(),
                    )
                }
                (StoreKind::Socket, _) => {
                    return invalid(
                        name,
                        "a store of kind socket has a socket, and no command".into(),
                    )
                }
            }
        }
        let writable: Vec<&str> = (self.store.iter())
            .filter(|s| s.mode == StoreMode::Rw)
            .map(|s| s.name.as_str())
            .collect();
        if writable.len() > 1 {
            return Err(ConfigError::Invalid(format!(
                "[[store]]: {} are writable (mode = \"rw\", the default): the engine \
                 writes to one store",
                writable.join(", ")
            )));
        }
        Ok(())
    }
}

/// The `[storage] composefs` setting.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ComposefsMode {
    /// The kernel mounts the images where it can
    #[default]
    Auto,
    /// The FUSE server serves every layer
    Off,
}

/// The `[storage] composefs_digests` setting.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ComposefsDigests {
    /// A list of digests that has the one of the image made here is
    /// checked; a list with none of them, or no list, is fine
    #[default]
    Check,
    /// Every layer of an image that is pulled or loaded states the one of
    /// the image made here
    Require,
}

impl std::fmt::Display for ComposefsDigests {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Check => "check",
            Self::Require => "require",
        })
    }
}

impl PullConfig {
    /// The largest file a process that fetches writes: a layer (`max_layer_gib`).
    pub fn max_file_bytes(&self) -> u64 {
        self.max_layer_gib.max(1).saturating_mul(1 << 30)
    }
}

#[cfg(feature = "engine")]
impl StorageConfig {
    /// What fs-verity the store has.
    pub fn verity_mode(&self) -> velarx_storage::VerityMode {
        velarx_storage::VerityMode::from_config(self.fsverity, self.fsverity_require)
    }
}

/// Where the engine keeps its files, the one place every user takes them
/// from.  The root (`[storage] root`) keeps the engine's state: the database,
/// the shared checkpoints, the build directory.  The store directory (the
/// `path` of the `rw` `[[store]]`, the root when it has none) keeps what the
/// store holds: its marker, the data of the driver, the files of the layers,
/// the staging area, the locks and the lock of the store.  The staging area
/// is there so that what a pull stages is on the file system of the files
/// it becomes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorePaths {
    pub root: PathBuf,
    pub store: PathBuf,
}

impl StorePaths {
    pub fn database(&self) -> PathBuf {
        self.root.join("db.sqlite")
    }

    pub fn staging(&self) -> PathBuf {
        self.store.join("staging")
    }

    /// The directory of the work of the builds.
    pub fn build(&self) -> PathBuf {
        self.root.join("build")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(default)]
pub struct UserNamespaceConfig {
    /// Ranges (`START-END`) that `--userns=auto` and `private` take ids from
    /// when the daemon runs as root.  Empty: the sub ids of `auto_user` in
    /// `/etc/subuid`.  Rootless the ids of the daemon's user namespace are
    /// used.
    pub uid_ranges: Vec<String>,
    pub gid_ranges: Vec<String>,
    /// Number of ids of `--userns=private`
    pub allocation_size: u32,
    /// The user of `/etc/subuid` and `/etc/subgid` that delegates the ids of
    /// `auto` to a daemon running as root (podman's `root-auto-userns-user`)
    pub auto_user: String,
    /// Smallest size of an automatic user namespace
    pub auto_min_size: u32,
    /// Largest size of an automatic user namespace, 0 for no limit
    pub auto_max_size: u32,
    /// Serve the files of an image whose owner has no id in the user
    /// namespace as owned by the root of the container (podman's
    /// `ignore_chown_errors`); otherwise such an image does not start
    pub squash_unmapped_owners: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(default)]
pub struct NetworkConfig {
    pub bridge: BridgeConfig,
    /// Where the subnets of the bridge networks created without one come
    /// from; none: the /24s of 10.90.0.0/16.
    pub subnet_pools: Vec<SubnetPool>,
    /// Network drivers that are processes of their own, over
    /// `org.velarx.Network` (`[[network.driver]]`): a network created with
    /// `--driver NAME` is theirs
    pub driver: Vec<NetworkDriverConfig>,
    /// CNI networks (`--network cni:NAME`)
    pub cni: CniConfig,
}

/// Where the CNI plugins, their configurations and the cache of their results
/// are (a daemon running as root executes the plugins).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(default)]
pub struct CniConfig {
    /// The directory of the network configurations (`.conflist`, `.conf`)
    pub conf_dir: PathBuf,
    /// The directories of the plugins, searched in this order
    pub bin_dirs: Vec<PathBuf>,
    /// The directory of the cache of the results (libcni's format, `results/` below;
    /// the daemon releases the attachments of the containers it does not know)
    pub cache_dir: PathBuf,
    /// Seconds a plugin may take for a command before it is killed
    pub timeout_secs: u64,
}

impl Default for CniConfig {
    fn default() -> Self {
        Self {
            conf_dir: "/etc/cni/net.d".into(),
            bin_dirs: vec!["/opt/cni/bin".into(), "/usr/libexec/cni".into()],
            cache_dir: "/var/lib/velarx/cni".into(),
            timeout_secs: 60,
        }
    }
}

/// The drivers of the engine's own, whose names a `[[network.driver]]`
/// may not take.
pub const BUILTIN_NETWORK_DRIVERS: [&str; 6] =
    ["bridge", "macvlan", "host", "none", "pasta", "cni"];

/// A network driver that is a separate process, serving
/// `org.velarx.Network` on a unix socket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkDriverConfig {
    /// The name that `network create --driver NAME` uses
    pub name: String,
    /// The unix socket of the driver, an absolute path.  The driver must
    /// run as the user of the process that asks, or as root.
    pub socket: PathBuf,
}

/// A pool of subnets: the subnets of SIZE bits of prefix in BASE.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubnetPool {
    pub base: String,
    pub size: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(default)]
pub struct BridgeConfig {
    pub default_bridge: String,
    pub subnet: String,
    pub gateway: String,
}

pub use velarx_base::dirs::DefaultDirs;

fn default_sources() -> Vec<String> {
    vec!["registry".to_string()]
}

/// The directories of this process for the defaults of a setting, which
/// cannot fail: the processes that read a configuration have asked for their
/// ids at their start ([`velarx_base::ids::settle`]), so this is where a
/// host without `/proc` is reported if nothing did before.
fn current_dirs() -> DefaultDirs {
    DefaultDirs::current().unwrap_or_else(|e| e.exit())
}

fn default_socket() -> PathBuf {
    current_dirs().run.join("velarx.sock")
}

fn default_state_dir() -> PathBuf {
    current_dirs().run
}

fn default_root_dir() -> PathBuf {
    current_dirs().data
}

fn default_storage_root() -> PathBuf {
    current_dirs().data
}

fn default_shutdown_timeout() -> u64 {
    30
}

fn default_gc_interval() -> u64 {
    3600
}

fn default_fsverity() -> bool {
    true
}

fn default_check_leftover_age() -> u64 {
    86400
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            socket: default_socket(),
            state_dir: default_state_dir(),
            root_dir: default_root_dir(),
            shutdown_timeout_secs: default_shutdown_timeout(),
            runtime_args: Vec::new(),
            runtime: None,
            cgroup_manager: CgroupDriver::default(),
            store_service: false,
            events_logger: String::new(),
            events_logfile_path: String::new(),
            events_logfile_max_size: String::new(),
        }
    }
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            root: default_storage_root(),
            gc_interval_secs: default_gc_interval(),
            fsverity: default_fsverity(),
            fsverity_require: false,
            composefs: ComposefsMode::default(),
            check_leftover_age_secs: default_check_leftover_age(),
            sync: SyncMode::default(),
            composefs_digests: ComposefsDigests::default(),
            verity_chain: VerityChain::default(),
        }
    }
}

impl Default for UserNamespaceConfig {
    fn default() -> Self {
        Self {
            uid_ranges: Vec::new(),
            gid_ranges: Vec::new(),
            allocation_size: 65536,
            auto_user: "containers".to_string(),
            auto_min_size: 1024,
            auto_max_size: 65536,
            squash_unmapped_owners: false,
        }
    }
}

impl Default for BridgeConfig {
    fn default() -> Self {
        Self {
            default_bridge: "velarx0".to_string(),
            subnet: "10.90.0.0/24".to_string(),
            gateway: "10.90.0.1".to_string(),
        }
    }
}

impl Config {
    /// The directory of the private sockets between the daemon and its
    /// helpers (mode 0700, next to the daemon socket)
    pub fn services_dir(&self) -> PathBuf {
        self.server
            .socket
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("services")
    }

    /// Socket of the builder, `velarx-build service`
    /// (`org.velarx.Builder`): `[api] build_socket`, else `build.sock` of
    /// the services directory
    pub fn build_socket(&self) -> PathBuf {
        self.api
            .build_socket
            .clone()
            .unwrap_or_else(|| self.services_dir().join("build.sock"))
    }

    /// Socket of the engine service (`org.velarx.Engine`)
    pub fn engine_socket(&self) -> PathBuf {
        self.engine.socket.clone().unwrap_or_else(|| {
            self.server
                .socket
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join("engine/engine.sock")
        })
    }

    pub fn load<P: AsRef<Path>>(path: P) -> Result<Self, ConfigError> {
        let path = path.as_ref();
        let content = std::fs::read_to_string(path)?;
        Ok(toml::from_str(&content)?)
    }

    /// Load config from path, returning default if file doesn't exist.
    /// Returns error if file exists but can't be read or parsed, or if
    /// whether it exists can't be told.
    /// What podman's global options say (`--root`, `--runroot`,
    /// `--cgroup-manager`, `--runtime-flag`, `--hooks-dir`,
    /// `--events-backend`, `--storage-opt`, which the command line gives
    /// its processes in the environment) takes the place of the file's.
    pub fn load_or_default<P: AsRef<Path>>(path: P) -> Result<Self, ConfigError> {
        let path = path.as_ref();
        let mut config = if path.try_exists()? {
            Self::load(path)?
        } else {
            Self::default()
        };
        config.apply_global_options(|name| std::env::var_os(name).filter(|v| !v.is_empty()))?;
        Ok(config)
    }

    /// The settings of podman's global options.
    fn apply_global_options(
        &mut self,
        env: impl Fn(&str) -> Option<std::ffi::OsString>,
    ) -> Result<(), ConfigError> {
        let root = env(ENV_ROOT).map(PathBuf::from);
        let mut runroot = env(ENV_RUNROOT).map(PathBuf::from);
        if let Some(root) = root.filter(|r| *r != self.storage.root) {
            // (a store has a run root of its own: its server, its monitors
            // and networks; another store's are never mixed with them)
            if runroot.is_none() {
                use sha2::Digest;
                let digest = hex::encode(sha2::Sha256::digest(root.as_os_str().as_encoded_bytes()));
                runroot = Some(
                    self.server
                        .state_dir
                        .join(format!("root-{}", &digest[..16])),
                );
            }
            self.storage.root = root.clone();
            self.server.root_dir = root;
        }
        if let Some(run) = runroot {
            // (the server of another run root is another one)
            self.server.socket = run.join("velarx.sock");
            self.engine.socket = Some(run.join("engine.sock"));
            self.server.state_dir = run;
        }
        match env(ENV_CGROUP_MANAGER).as_deref().and_then(|m| m.to_str()) {
            Some("systemd") => self.server.cgroup_manager = CgroupDriver::Systemd,
            Some("cgroupfs") => self.server.cgroup_manager = CgroupDriver::Cgroupfs,
            Some(m) => {
                return Err(ConfigError::Invalid(format!(
                    "{ENV_CGROUP_MANAGER}={m}: the cgroup manager is systemd or cgroupfs"
                )))
            }
            None => {}
        }
        if let Some(r) = env(ENV_RUNTIME) {
            self.server.runtime = Some(r.to_string_lossy().into_owned());
        }
        if let Some(dirs) = env(ENV_HOOKS_DIR) {
            self.containers.hooks_dir = std::env::split_paths(&dirs)
                .map(|d| d.to_string_lossy().into_owned())
                .collect();
        }
        if let Some(dirs) = env(ENV_CDI_SPEC_DIRS) {
            self.containers.cdi_spec_dirs = std::env::split_paths(&dirs)
                .map(|d| d.to_string_lossy().into_owned())
                .collect();
        }
        if let Some(p) = env(ENV_SIGNATURE_POLICY) {
            self.pull.policy_path = Some(PathBuf::from(p));
        }
        if let Some(l) = env(ENV_EVENTS_LOGGER) {
            self.server.events_logger = l.to_string_lossy().into_owned();
        }
        if let Some(d) = env(ENV_STORAGE_DRIVER) {
            let kind = self.store_kind().name();
            if d != kind {
                return Err(ConfigError::Invalid(format!(
                    "the storage driver {d:?} is not the store's: the store is {kind:?} \
                     ([[store]] kind; --storage-driver and {ENV_STORAGE_DRIVER} can name \
                     only it)"
                )));
            }
        }
        if let Some(opts) = env(ENV_STORAGE_OPTS) {
            self.apply_storage_opts(&opts.to_string_lossy())?;
        }
        if let Some(flags) = env(ENV_RUNTIME_FLAGS) {
            self.server.runtime_args.extend(
                flags
                    .to_string_lossy()
                    .split('\u{1f}')
                    .filter(|f| !f.is_empty())
                    .map(runtime_flag),
            );
        }
        Ok(())
    }

    /// `--storage-opt`: the `NAME=VALUE` options in `opts`, which the driver
    /// of the store checks.
    fn apply_storage_opts(&mut self, opts: &str) -> Result<(), ConfigError> {
        let invalid = |msg: String| ConfigError::Invalid(format!("--storage-opt: {msg}"));
        for opt in opts.split('\u{1f}').filter(|o| !o.is_empty()) {
            let (name, value) = opt
                .split_once('=')
                .ok_or_else(|| invalid(format!("{opt:?} is not NAME=VALUE")))?;
            let value = value
                .parse()
                .map_or_else(|_| toml::Value::String(value.into()), toml::Value::Integer);
            self.storage_opts.insert(name.into(), value);
        }
        self.store_kind()
            .check_options(&self.storage_opts)
            .map_err(invalid)
    }

    /// Refuse settings that do not mean what they say.  The processes that
    /// act on them (the daemon, the services) call this after loading; the
    /// client only reads the socket and does not carry the checks.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if let Some(runtime) = &self.server.runtime {
            if let Err(e) = self.find_runtime(runtime) {
                return Err(ConfigError::Invalid(format!("[server] runtime: {e}")));
            }
        }
        self.check_stores()?;
        let c = &self.containers.cgroups;
        if !c.is_empty() && !CGROUPS_MODES.contains(&c.as_str()) {
            return Err(ConfigError::Invalid(format!(
                "[containers] cgroups = {c:?}: one of {}",
                CGROUPS_MODES.join(", ")
            )));
        }
        self.engine
            .default_pull_policy()
            .map_err(ConfigError::Invalid)?;
        self.engine.retries().map_err(ConfigError::Invalid)?;
        self.containers
            .validate_defaults()
            .map_err(ConfigError::Invalid)?;
        let s = &self.containers.image_signature;
        if !matches!(s.as_str(), "policy" | "require") {
            return Err(ConfigError::Invalid(format!(
                "[containers] image_signature = {s:?}: policy or require"
            )));
        }
        if self.storage.verity_chain == VerityChain::Off {
            let required = match (
                &self.containers.image_signature[..],
                self.storage.composefs_digests,
            ) {
                ("require", _) => "[containers] image_signature = \"require\"",
                (_, ComposefsDigests::Require) => "[storage] composefs_digests = \"require\"",
                _ => "",
            };
            if !required.is_empty() {
                return Err(ConfigError::Invalid(format!(
                    "[storage] verity_chain = \"off\": {required} is held by the chain of trust, which cannot be turned off, and every start would be refused"
                )));
            }
        }
        let l = &self.server.events_logger;
        if !matches!(l.as_str(), "" | "journald" | "file" | "none") {
            return Err(ConfigError::Invalid(format!(
                "[server] events_logger = {l:?}: journald, file or none"
            )));
        }
        let m = &self.server.events_logfile_max_size;
        if !m.is_empty() && log_size(m).is_none() {
            return Err(ConfigError::Invalid(format!(
                "[server] events_logfile_max_size = {m:?}: a size (4096, 1m...)"
            )));
        }
        if let Some(e) = self
            .build
            .insecure_entitlements
            .iter()
            .enumerate()
            .find_map(|(i, e)| {
                self.build.insecure_entitlements[..i]
                    .contains(e)
                    .then_some(e)
            })
        {
            return Err(ConfigError::Invalid(format!(
                "[build] insecure_entitlements: `{e}` is listed twice"
            )));
        }
        if self.pull.idle_timeout_secs == 0 {
            return Err(ConfigError::Invalid(
                "[pull] idle_timeout_secs must not be 0".into(),
            ));
        }
        self.validate_cpu()?;
        self.kube.validate()?;
        self.validate_network_drivers()?;
        self.validate_cni()?;
        self.validate_sources()?;
        self.validate_sinks()
    }

    fn validate_cpu(&self) -> Result<(), ConfigError> {
        let invalid = |msg: String| Err(ConfigError::Invalid(msg));
        for (key, list) in [
            ("infra_ctr_cpuset", &self.cpu.infra_ctr_cpuset),
            ("shared_cpuset", &self.cpu.shared_cpuset),
        ] {
            if !is_cpu_list(list) {
                return invalid(format!("[cpu] {key} = {list:?}: a list of CPUs (0-3,7)"));
            }
        }
        for (name, entry) in &self.runtimes {
            if let RuntimePaths::Table(t) = entry {
                if !matches!(t.exec_cpu_affinity.as_str(), "" | "first") {
                    return invalid(format!(
                        "[runtimes.{name}] exec_cpu_affinity = {:?}: \"first\" or empty",
                        t.exec_cpu_affinity
                    ));
                }
            }
        }
        for (name, w) in &self.workloads {
            if w.activation_annotation.is_empty() {
                return invalid(format!(
                    "[workloads.{name}] activation_annotation: the annotation must be given"
                ));
            }
            let r = &w.resources;
            if !is_cpu_list(&r.cpuset) {
                return invalid(format!(
                    "[workloads.{name}.resources] cpuset = {:?}: a list of CPUs (0-3,7)",
                    r.cpuset
                ));
            }
            if r.cpuquota != 0 && r.cpuquota < r.cpushares as i64 {
                return invalid(format!(
                    "[workloads.{name}.resources] cpuquota {} cannot be less than cpushares {}",
                    r.cpuquota, r.cpushares
                ));
            }
            if r.cpuperiod != 0 && r.cpuperiod < 1000 {
                return invalid(format!(
                    "[workloads.{name}.resources] cpuperiod {} cannot be less than 1000 microseconds",
                    r.cpuperiod
                ));
            }
        }
        Ok(())
    }

    fn validate_cni(&self) -> Result<(), ConfigError> {
        let invalid = |msg: String| Err(ConfigError::Invalid(msg));
        let cni = &self.network.cni;
        let paths = std::iter::once(("conf_dir", &cni.conf_dir))
            .chain(std::iter::once(("cache_dir", &cni.cache_dir)))
            .chain(cni.bin_dirs.iter().map(|d| ("bin_dirs", d)));
        for (what, path) in paths {
            if !path.is_absolute() {
                return invalid(format!(
                    "[network.cni] {what}: `{}` is not an absolute path",
                    path.display()
                ));
            }
        }
        if cni.timeout_secs == 0 {
            return invalid("[network.cni] timeout_secs is at least 1".to_string());
        }
        Ok(())
    }

    fn validate_network_drivers(&self) -> Result<(), ConfigError> {
        let invalid = |msg: String| Err(ConfigError::Invalid(msg));
        let mut seen: Vec<&str> = Vec::new();
        for driver in &self.network.driver {
            let name = driver.name.as_str();
            check_entry(
                "[[network.driver]]",
                name,
                &BUILTIN_NETWORK_DRIVERS,
                "taken by a driver of the engine",
                &seen,
            )?;
            if !driver.socket.is_absolute() {
                return invalid(format!(
                    "[[network.driver]] `{name}`: `{}` is not an absolute path",
                    driver.socket.display()
                ));
            }
            seen.push(name);
        }
        Ok(())
    }

    fn validate_sinks(&self) -> Result<(), ConfigError> {
        let invalid = |msg: String| Err(ConfigError::Invalid(msg));
        let mut defined: Vec<&str> = Vec::new();
        for sink in &self.sinks.external {
            let name = sink.name.as_str();
            check_entry(
                "[[sinks.external]]",
                name,
                &BUILTIN_SINKS,
                "taken by a built-in sink",
                &defined,
            )?;
            check_reach(
                &format!("[[sinks.external]] `{name}`"),
                sink.socket.as_deref(),
                &sink.command,
            )?;
            check_idle("[[sinks.external]]", name, sink.idle_timeout_secs)?;
            defined.push(name);
        }
        let push = &self.push;
        if push.parallel_layers == 0 || push.chunk_mib == 0 {
            return invalid("[push] parallel_layers and chunk_mib must not be 0".into());
        }
        if let Some(c) = &push.compression {
            if !matches!(c.as_str(), "gzip" | "zstd" | "zstd:chunked" | "none") {
                return invalid(format!(
                    "[push] compression: `{c}` is not gzip, zstd, zstd:chunked or none"
                ));
            }
        }
        if let Some(list) = &push.sinks {
            let mut seen: Vec<&str> = Vec::new();
            for name in list {
                let name = name.as_str();
                if seen.contains(&name) {
                    return invalid(format!("[push] sinks lists `{name}` twice"));
                }
                seen.push(name);
                if BUILTIN_SINKS.contains(&name) {
                    return invalid(format!(
                        "[push] sinks: `{name}` is the destination's own pusher, the engine adds it: list helper sinks only"
                    ));
                }
                if !defined.contains(&name) {
                    return invalid(format!(
                        "[push] sinks: unknown sink `{name}` (defined in [[sinks.external]]: {})",
                        if defined.is_empty() {
                            "none".to_string()
                        } else {
                            defined.join(", ")
                        }
                    ));
                }
            }
        }
        self.validate_transports()
    }

    fn validate_transports(&self) -> Result<(), ConfigError> {
        let invalid = |msg: String| Err(ConfigError::Invalid(msg));
        let mut seen: Vec<&str> = Vec::new();
        for transport in &self.transports {
            let scheme = transport.scheme.as_str();
            if scheme.len() > 32 || !velarx_types::transport::is_scheme(scheme) {
                return invalid(format!(
                    "[[transports]] scheme `{scheme}`: use a lowercase letter, then at most 31 of a-z, 0-9, +, . and -"
                ));
            }
            if velarx_types::transport::ImageLocation::is_transport_name(scheme) {
                return invalid(format!(
                    "[[transports]] scheme `{scheme}` is a transport velarx has"
                ));
            }
            if seen.contains(&scheme) {
                return invalid(format!("[[transports]] `{scheme}` is defined twice"));
            }
            check_reach(
                &format!("[[transports]] `{scheme}`"),
                transport.socket.as_deref(),
                &transport.command,
            )?;
            check_idle("[[transports]]", scheme, transport.idle_timeout_secs)?;
            seen.push(scheme);
        }
        Ok(())
    }

    fn validate_sources(&self) -> Result<(), ConfigError> {
        let invalid = |msg: String| Err(ConfigError::Invalid(msg));
        let mut defined: Vec<&str> = Vec::new();
        for source in &self.sources.external {
            let name = source.name.as_str();
            check_entry(
                "[[sources.external]]",
                name,
                &BUILTIN_SOURCES,
                "taken by a built-in source",
                &defined,
            )?;
            let what = format!("[[sources.external]] `{name}`");
            let given = [
                source.socket.is_some(),
                !source.command.is_empty(),
                source.dir.is_some(),
            ];
            if given.iter().filter(|g| **g).count() != 1 {
                return invalid(format!(
                    "{what}: give a socket, a command or a dir, one of them"
                ));
            }
            match &source.dir {
                Some(dir) if !dir.is_absolute() => {
                    return invalid(format!(
                        "{what}: `{}` is not an absolute path",
                        dir.display()
                    ))
                }
                Some(_) => {}
                None => check_reach(&what, source.socket.as_deref(), &source.command)?,
            }
            check_idle("[[sources.external]]", name, source.idle_timeout_secs)?;
            defined.push(name);
        }
        let pull = &self.pull;
        if pull.lazy_fetches == 0
            || pull.lazy_complete_fetches == 0
            || pull.lazy_retry_max_secs == 0
        {
            return invalid("[pull] lazy_* settings must not be 0".into());
        }
        for (key, list) in [("sources", &pull.sources), ("names", &pull.names)] {
            for name in list {
                let name = name.as_str();
                if name != "registry" && !defined.contains(&name) {
                    let mut known = vec!["registry"];
                    known.extend(defined.iter().copied());
                    return invalid(format!(
                        "[pull] {key}: unknown source `{name}` (known: {})",
                        known.join(", ")
                    ));
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use velarx_types::digest::Algorithm;

    #[test]
    fn a_config_that_cannot_be_looked_up_is_an_error_not_the_defaults() {
        let dir = tempfile::tempdir().unwrap();
        assert!(Config::load_or_default(dir.path().join("none.toml")).is_ok());
        let file = dir.path().join("file");
        std::fs::write(&file, "").unwrap();
        // (a regular file is no directory: the lookup fails, root or not)
        let e = Config::load_or_default(file.join("velarx.toml")).unwrap_err();
        assert!(matches!(e, ConfigError::ReadError(_)), "{e}");
    }

    #[test]
    fn paths_that_are_set_need_no_runtime_directory() {
        // the defaults of the paths ask for the runtime directory of a
        // rootless user; a file that names them all does not
        velarx_base::testing::in_child(|| {
            // a user that has no `/run/user/UID`, with no `XDG_RUNTIME_DIR`
            // and no directory to make its own in: the defaults fail here
            if !velarx_base::testing::become_user(4242) {
                return;
            }
            // child-only
            std::env::remove_var("XDG_RUNTIME_DIR");
            // child-only
            std::env::set_var("TMPDIR", "/nonexistent/velarx");
            assert!(
                velarx_base::dirs::DefaultDirs::current().is_err(),
                "the defaults of the paths work here: the test proves nothing"
            );
            let config: Config = toml::from_str(
                "[server]\nsocket = \"/s/sock\"\nstate_dir = \"/s\"\nroot_dir = \"/r\"\n\
                 [storage]\nroot = \"/r\"\n",
            )
            .unwrap();
            assert_eq!(config.server.socket, Path::new("/s/sock"));
            assert_eq!(config.storage.root, Path::new("/r"));
        });
    }

    fn dirs(rootful: bool, env: &[(&str, &str)]) -> DefaultDirs {
        let env: HashMap<_, _> = env.iter().copied().collect();
        DefaultDirs::resolve(rootful, |n| env.get(n).map(PathBuf::from))
    }

    const USER: &[(&str, &str)] = &[
        ("HOME", "/home/u"),
        ("XDG_DATA_HOME", "/home/u/.local/share"),
        ("XDG_CONFIG_HOME", "/home/u/.config"),
        ("XDG_RUNTIME_DIR", "/run/user/1000"),
        ("XDG_STATE_HOME", "/home/u/.local/state"),
        ("SUDO_USER", "u"),
    ];

    #[test]
    fn composefs_at_the_storage_root_is_the_store_when_none_is_configured() {
        let c = parse("[storage]\nroot = \"/s/store\"\n").unwrap();
        assert!(c.store.is_empty());
        assert_eq!(c.store_kind(), StoreKind::Composefs);
        assert_eq!(c.paths().store, Path::new("/s/store"));
        assert!(c.additional_stores().is_empty());
    }

    #[test]
    fn a_store_entry_names_its_kind_path_and_read_only_roots() {
        let c = parse(
            r#"
[storage]
root = "/s/store"
[[store]]
name = "local"
kind = "composefs"
path = "/s/data"
additional = ["/mnt/a"]
[[store]]
name = "nfs"
kind = "composefs"
path = "/mnt/b"
mode = "ro"
"#,
        )
        .unwrap();
        assert_eq!(c.store_kind(), StoreKind::Composefs);
        // the store has its own directory, the engine's state stays at the root
        let paths = c.paths();
        assert_eq!(paths.store, Path::new("/s/data"));
        assert_eq!(paths.database(), Path::new("/s/store/db.sqlite"));
        assert_eq!(paths.staging(), Path::new("/s/data/staging"));
        assert_eq!(
            c.additional_stores(),
            [PathBuf::from("/mnt/a"), PathBuf::from("/mnt/b")]
        );
        // the path is the storage root's when it is not said
        let c = parse(
            "[storage]\nroot = \"/s/store\"\n[[store]]\nname = \"s\"\nkind = \"composefs\"\n",
        )
        .unwrap();
        assert_eq!(c.paths().store, Path::new("/s/store"));
    }

    #[test]
    fn another_kind_of_store_is_refused_naming_the_known_ones() {
        for other in ["vfs", "zfs", "overlay"] {
            let e = parse(&format!("[[store]]\nname = \"s\"\nkind = \"{other}\"\n"))
                .unwrap_err()
                .to_string();
            assert!(
                e.contains(&format!("unknown variant `{other}`")) && e.contains("`composefs`"),
                "{e}"
            );
        }
    }

    #[test]
    fn the_stores_are_ones_the_engine_can_use() {
        let store =
            |extra: &str| format!("[[store]]\nname = \"a\"\nkind = \"composefs\"\n{extra}\n");
        let refused = |text: String, words: &str| {
            let e = parse(&text).unwrap_err().to_string();
            assert!(e.contains(words), "{e}");
        };
        refused(
            store("options = { fsverity = 1 }"),
            "the driver composefs has no option \"fsverity\"",
        );
        for bad in ["-2", "\"4k\"", "true"] {
            refused(
                store(&format!("options = {{ inline_threshold = {bad} }}")),
                "the driver composefs: inline_threshold",
            );
        }
        refused(store("mode = \"ro\""), "needs a path");
        refused(
            "[[store]]\nkind = \"composefs\"\n".into(),
            "missing field `name`",
        );
        refused(
            store("mode = \"rw\"") + &store("mode = \"ro\"\npath = \"/x\""),
            "name is used",
        );
        refused(
            store("") + "[[store]]\nname = \"b\"\nkind = \"composefs\"\npath = \"/x\"\n",
            "a, b are writable",
        );
        refused(store("mode = \"rw\"\nsize = 1"), "unknown field `size`");
        refused(
            store("socket = \"/s.sock\""),
            "kind composefs has no socket",
        );
        // a store in another process: a command, or a socket
        let other = |kind: &str, extra: &str| {
            format!("[[store]]\nname = \"x\"\nkind = \"{kind}\"\n{extra}\n")
        };
        let c = parse(&other(
            "command",
            "command = [\"/usr/bin/store\", \"--fast\"]",
        ))
        .unwrap();
        assert_eq!(
            c.store_reach(),
            Some(Reach::Command(vec![
                "/usr/bin/store".into(),
                "--fast".into()
            ]))
        );
        assert_eq!(c.store_kind().name(), "command");
        let c = parse(&other("socket", "socket = \"/run/store.sock\"")).unwrap();
        assert_eq!(
            c.store_reach(),
            Some(Reach::Socket("/run/store.sock".into()))
        );
        assert_eq!(parse(&store("")).unwrap().store_reach(), None);
        refused(other("command", ""), "has a command, and no socket");
        refused(
            other("command", "socket = \"/s.sock\""),
            "has a command, and no socket",
        );
        refused(
            other("socket", "command = [\"/s\"]"),
            "has a socket, and no command",
        );
        refused(
            other("command", "command = [\"store\"]"),
            "must be an absolute path",
        );
        refused(
            other("socket", "socket = \"s.sock\""),
            "is not an absolute path",
        );
        refused(
            other("socket", "socket = \"/s.sock\"\noptions = { a = 1 }"),
            "kind socket takes no options",
        );
        refused(
            other(
                "command",
                "command = [\"/s\"]\nmode = \"ro\"\npath = \"/x\"",
            ),
            "the one the engine writes to",
        );
        // a read-only store alone: the engine writes to the one at the root
        let c = parse(&store("mode = \"ro\"\npath = \"/x\"")).unwrap();
        assert_eq!(c.paths().store, c.storage.root);
        assert_eq!(c.additional_stores(), [PathBuf::from("/x")]);
    }

    #[test]
    fn another_storage_driver_is_refused_naming_the_one_there_is() {
        for other in ["vfs", "varlink", "overlay", "zfs"] {
            // --storage-driver and its variable
            let mut c = parse("").unwrap();
            let e = c
                .apply_global_options(|n| (n == ENV_STORAGE_DRIVER).then(|| other.into()))
                .unwrap_err()
                .to_string();
            assert!(
                e.contains(&format!(
                    "{other:?} is not the store's: the store is \"composefs\""
                )),
                "{e}"
            );
        }
        parse("")
            .unwrap()
            .apply_global_options(|n| (n == ENV_STORAGE_DRIVER).then(|| "composefs".into()))
            .unwrap();
    }

    #[test]
    fn rootful_ignores_the_home_of_the_user_sudo_came_from() {
        for env in [USER, &[][..]] {
            let d = dirs(true, env);
            assert_eq!(d.data, PathBuf::from("/var/lib/velarx"));
            assert_eq!(d.run, PathBuf::from("/run/velarx"));
            assert_eq!(d.config_file, PathBuf::from("/etc/velarx/config.toml"));
        }
    }

    #[test]
    fn rootless_follows_xdg_then_home() {
        let d = dirs(false, USER);
        assert_eq!(d.data, PathBuf::from("/home/u/.local/share/velarx"));
        assert_eq!(d.run, PathBuf::from("/run/user/1000/velarx"));
        assert_eq!(
            d.config_file,
            PathBuf::from("/home/u/.config/velarx/config.toml")
        );
        let d = dirs(false, &[("HOME", "/home/v")]);
        assert_eq!(d.data, PathBuf::from("/home/v/.local/share/velarx"));
        assert_eq!(d.run, PathBuf::from("/run/velarx"));
        assert_eq!(
            d.config_file,
            PathBuf::from("/home/v/.config/velarx/config.toml")
        );
        let d = dirs(false, &[]);
        assert_eq!(d.data, PathBuf::from("/var/lib/velarx"));
        assert_eq!(d.config_file, PathBuf::from("/etc/velarx/config.toml"));
    }

    #[test]
    fn the_config_file_wins_over_the_defaults_in_both_modes() {
        // (the defaults are what serde fills in when the file says nothing)
        let c = parse("[server]\nsocket = \"/x/s.sock\"\nstate_dir = \"/x/run\"\nroot_dir = \"/x/d\"\n[storage]\nroot = \"/x/store\"\n").unwrap();
        assert_eq!(c.server.socket, PathBuf::from("/x/s.sock"));
        assert_eq!(c.server.state_dir, PathBuf::from("/x/run"));
        assert_eq!(c.server.root_dir, PathBuf::from("/x/d"));
        assert_eq!(c.storage.root, PathBuf::from("/x/store"));
    }

    use super::*;

    fn parse(text: &str) -> Result<Config, ConfigError> {
        let config: Config = toml::from_str(text)?;
        config.validate()?;
        Ok(config)
    }

    #[test]
    fn the_cpus_and_the_workloads_are_checked() {
        let c = parse(
            "[cpu]\ninfra_ctr_cpuset = \"0-1\"\nshared_cpuset = \"6,7\"\n\
             [runtimes.hp]\npath = \"/usr/bin/crun\"\nexec_cpu_affinity = \"first\"\n\
             [workloads.management]\nactivation_annotation = \"target.workload.openshift.io/management\"\n\
             annotation_prefix = \"resources.workload.openshift.io\"\n\
             [workloads.management.resources]\ncpushares = 2\ncpuset = \"0-1\"\n",
        )
        .unwrap();
        assert_eq!(c.cpu.infra_ctr_cpuset, "0-1");
        assert_eq!(c.workloads["management"].resources.cpushares, 2);
        assert_eq!(
            c.cpu.irqbalance_restore_file(),
            Some(Path::new("/etc/sysconfig/orig_irq_banned_cpus"))
        );
        for bad in [
            "[cpu]\nshared_cpuset = \"x\"\n",
            "[cpu]\ninfra_ctr_cpuset = \"3-1\"\n",
            "[runtimes.hp]\npath = \"/c\"\nexec_cpu_affinity = \"last\"\n",
            "[workloads.w]\nannotation_prefix = \"p\"\n",
            "[workloads.w]\nactivation_annotation = \"a\"\n[workloads.w.resources]\ncpuset = \"a\"\n",
            "[workloads.w]\nactivation_annotation = \"a\"\n[workloads.w.resources]\ncpushares = 10\ncpuquota = 5\n",
            "[workloads.w]\nactivation_annotation = \"a\"\n[workloads.w.resources]\ncpuperiod = 999\n",
            "[workloads.w]\nactivation_annotation = \"a\"\n[workloads.w.resources]\nshares = 1\n",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
        let c = parse("[cpu]\nirqbalance_config_restore_file = \"disable\"\n").unwrap();
        assert_eq!(c.cpu.irqbalance_restore_file(), None);
    }

    #[test]
    fn podman_s_global_options_take_the_place_of_the_file() {
        let mut c =
            parse("[server]\nsocket = \"/x/s.sock\"\n[storage]\nroot = \"/x/store\"\n").unwrap();
        let env = |name: &str| match name {
            ENV_ROOT => Some("/g/root".into()),
            ENV_RUNROOT => Some("/o/run".into()),
            ENV_CGROUP_MANAGER => Some("systemd".into()),
            ENV_RUNTIME => Some("/o/crun".into()),
            ENV_RUNTIME_FLAGS => Some("debug\u{1f}log-format=json".into()),
            ENV_HOOKS_DIR => Some("/h1:/h2".into()),
            ENV_CDI_SPEC_DIRS => Some("/c1:/c2".into()),
            ENV_EVENTS_LOGGER => Some("file".into()),
            ENV_SIGNATURE_POLICY => Some("/p/policy.json".into()),
            _ => None,
        };
        c.apply_global_options(env).unwrap();
        assert_eq!(c.storage.root, PathBuf::from("/g/root"));
        assert_eq!(c.server.root_dir, PathBuf::from("/g/root"));
        assert_eq!(c.server.state_dir, PathBuf::from("/o/run"));
        assert_eq!(c.server.socket, PathBuf::from("/o/run/velarx.sock"));
        assert_eq!(c.server.cgroup_manager, CgroupDriver::Systemd);
        assert_eq!(c.server.runtime_args, ["--debug", "--log-format=json"]);
        assert_eq!(c.server.runtime.as_deref(), Some("/o/crun"));
        assert_eq!(c.containers.hooks_dir, ["/h1", "/h2"]);
        assert_eq!(c.containers.cdi_spec_dirs, ["/c1", "/c2"]);
        assert_eq!(c.server.events_logger, "file");
        assert_eq!(c.pull.policy_path, Some(PathBuf::from("/p/policy.json")));
        let e = Config::default()
            .apply_global_options(|n| (n == ENV_CGROUP_MANAGER).then(|| "bogus".into()))
            .unwrap_err();
        assert!(e.to_string().contains("bogus"));
    }

    #[test]
    fn the_container_defaults_and_the_events_settings() {
        let c = parse(
            "[containers]\ncgroups = \"disabled\"\nnetns = \"host\"\nno_hosts = true\n\
             detach_keys = \"ctrl-a\"\ncdi_spec_dirs = [\"/cdi\"]\n\
             [server]\nevents_logger = \"file\"\nevents_logfile_max_size = \"2m\"\n\
             [api]\ncompat_api_enforce_docker_hub = false\n",
        )
        .unwrap();
        assert_eq!(c.containers.cgroups, "disabled");
        assert_eq!(c.containers.netns, "host");
        assert!(c.containers.no_hosts);
        assert_eq!(c.containers.detach_keys.as_deref(), Some("ctrl-a"));
        assert_eq!(c.containers.cdi_spec_dirs, ["/cdi"]);
        assert!(!c.containers.device_ownership_from_security_context);
        let on = parse("[containers]\ndevice_ownership_from_security_context = true\n").unwrap();
        assert!(on.containers.device_ownership_from_security_context);
        assert_eq!(c.server.effective_events_logger(), "file");
        assert!(!c.api.compat_api_enforce_docker_hub);
        assert!(Config::default().api.compat_api_enforce_docker_hub);
        for (text, what) in [
            ("[containers]\ncgroups = \"off\"\n", "[containers] cgroups"),
            ("[server]\nevents_logger = \"x\"\n", "events_logger"),
            (
                "[server]\nevents_logfile_max_size = \"x\"\n",
                "events_logfile_max_size",
            ),
        ] {
            let e = parse(text).unwrap_err().to_string();
            assert!(e.contains(what), "{text}: {e}");
        }
    }

    #[test]
    fn the_oci_runtime_of_the_file_must_be_there() {
        assert_eq!(parse("").unwrap().server.runtime, None);
        let dir = tempfile::tempdir().unwrap();
        let runtime = dir.path().join("runc");
        std::fs::File::create(&runtime).unwrap();
        let c = parse(&format!("[server]\nruntime = {:?}\n", runtime)).unwrap();
        assert_eq!(c.server.runtime.as_deref(), runtime.to_str());
        // the option of the command line takes the place of the file's
        let mut c = c;
        c.apply_global_options(|name| (name == ENV_RUNTIME).then(|| "/o/crun".into()))
            .unwrap();
        assert_eq!(c.server.runtime.as_deref(), Some("/o/crun"));
        let e = parse("[server]\nruntime = \"/no/such/runtime\"\n").unwrap_err();
        assert!(
            e.to_string().contains("[server] runtime"),
            "{e} says nothing of [server] runtime"
        );
    }

    #[test]
    fn a_runtime_table_has_the_options_of_its_runtime_alone() {
        let dir = tempfile::tempdir().unwrap();
        let runsc = dir.path().join("runsc");
        let runc = dir.path().join("runc");
        // not executed
        std::fs::write(&runsc, "#!/bin/sh\n").unwrap();
        // not executed
        std::fs::write(&runc, "#!/bin/sh\n").unwrap();
        let c = parse(&format!(
            "[runtimes]\nrunc = {runc:?}\n[runtimes.runsc]\npath = [\"/no/such\", {runsc:?}]\n\
             args = [\"--rootless\", \"--ignore-cgroups\"]\n",
        ))
        .unwrap();
        assert_eq!(c.find_runtime("runsc"), Ok(runsc.clone()));
        assert_eq!(c.find_runtime("runc"), Ok(runc.clone()));
        let by_name = c.runtime_args_by_name();
        assert_eq!(by_name.len(), 1);
        assert_eq!(by_name["runsc"], ["--rootless", "--ignore-cgroups"]);
        // a table takes no other key
        assert!(parse("[runtimes.x]\npath = \"/x\"\nflags = []\n").is_err());
    }

    #[test]
    fn a_runtime_table_has_the_settings_of_its_handler() {
        let c = parse(
            "[server]\nruntime = \"kata\"\n[runtimes]\nplain = \"/bin/sh\"\n\
             [runtimes.kata]\npath = \"/bin/sh\"\n\
             allowed_annotations = [\"io.katacontainers.*\"]\n\
             default_annotations = { \"a/b\" = \"c\" }\n\
             privileged_without_host_devices = true\n\
             default_seccomp_profile = \"/etc/kata-seccomp.json\"\n",
        )
        .unwrap();
        let kata = c.runtime_table("kata").unwrap();
        assert_eq!(kata.allowed_annotations, ["io.katacontainers.*"]);
        assert_eq!(kata.default_annotations["a/b"], "c");
        assert!(kata.privileged_without_host_devices);
        assert_eq!(
            kata.default_seccomp_profile.as_deref(),
            Some(std::path::Path::new("/etc/kata-seccomp.json"))
        );
        // the unnamed handler is the runtime of `[server]`
        assert_eq!(c.runtime_table(""), Some(kata));
        assert!(c.runtime_table("plain").is_none());
        assert!(c.runtime_table("none").is_none());
    }

    #[test]
    fn the_runtimes_of_the_configuration_are_found_by_name() {
        let dir = tempfile::tempdir().unwrap();
        let kata = dir.path().join("kata-runtime");
        // not executed
        std::fs::write(&kata, "#!/bin/sh\n").unwrap();
        let c = parse(&format!(
            "[runtimes]\nkata = \"{}\"\ngone = \"{}/gone\"\n",
            kata.display(),
            dir.path().display()
        ))
        .unwrap();
        assert_eq!(c.find_runtime("kata"), Ok(kata.clone()));
        // a name of the table whose file is not there is an error that says so
        let e = c.find_runtime("gone").unwrap_err();
        assert!(e.contains("gone") && e.contains("invalid argument"), "{e}");
        // a path, and a name that is neither
        assert_eq!(c.find_runtime(&kata.to_string_lossy()), Ok(kata.clone()));
        assert!(c.find_runtime("no-such-runtime-xyz").is_err());
        assert!(Config::default().runtimes.is_empty());
        // podman's shape: a list of paths, the first that is there
        let c = parse(&format!(
            "[server]\nruntime = \"kata\"\n[runtimes]\nkata = [\"/no/such\", {:?}]\n",
            kata
        ))
        .unwrap();
        assert_eq!(c.find_runtime("kata"), Ok(kata.clone()));
        // [server] runtime names one of the table, and one of the table
        // that is not there is refused at startup
        assert!(parse("[server]\nruntime = \"k\"\n[runtimes]\nk = [\"/no/such\"]\n").is_err());
    }

    #[test]
    fn another_root_without_a_run_root_has_a_run_root_of_its_own() {
        let mut c =
            parse("[server]\nstate_dir = \"/x/run\"\n[storage]\nroot = \"/x/store\"\n").unwrap();
        c.apply_global_options(|name| (name == ENV_ROOT).then(|| "/o/store".into()))
            .unwrap();
        assert_eq!(c.storage.root, PathBuf::from("/o/store"));
        let run = c.server.state_dir.clone();
        assert_eq!(run.parent(), Some(Path::new("/x/run")));
        assert!(run
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("root-"));
        assert_eq!(c.server.socket, run.join("velarx.sock"));
        // the root of the file is not another one
        let mut c =
            parse("[server]\nstate_dir = \"/x/run\"\n[storage]\nroot = \"/x/store\"\n").unwrap();
        c.apply_global_options(|name| (name == ENV_ROOT).then(|| "/x/store".into()))
            .unwrap();
        assert_eq!(c.server.state_dir, PathBuf::from("/x/run"));
    }

    #[test]
    fn composefs_digests_is_check_unless_the_storage_says_require() {
        assert_eq!(
            parse("").unwrap().storage.composefs_digests,
            ComposefsDigests::Check
        );
        let get = |v: &str| parse(&format!("[storage]\ncomposefs_digests = \"{v}\"\n"));
        assert_eq!(
            get("check").unwrap().storage.composefs_digests,
            ComposefsDigests::Check
        );
        assert_eq!(
            get("require").unwrap().storage.composefs_digests,
            ComposefsDigests::Require
        );
        for bad in ["on", "Require", "enforce"] {
            let err = get(bad).unwrap_err().to_string();
            assert!(
                err.contains("`check`") && err.contains("`require`"),
                "{err}"
            );
        }
        assert_eq!(ComposefsDigests::Require.to_string(), "require");
    }

    #[test]
    fn inline_threshold_is_zero_unless_the_store_says_otherwise() {
        let threshold = |c: &Config| c.composefs_options().unwrap().inline_threshold;
        assert_eq!(threshold(&parse("").unwrap()), 0);
        let get = |v: &str| {
            parse(&format!(
                "[[store]]\nname = \"s\"\nkind = \"composefs\"\noptions = {{ inline_threshold = {v} }}\n"
            ))
        };
        assert_eq!(threshold(&get("4096").unwrap()), 4096);
        assert_eq!(threshold(&get("-1").unwrap()), -1);
        assert!(get("-2").is_err());
        // the key of [storage] is gone
        assert!(parse("[storage]\ninline_threshold = 1\n").is_err());
    }

    #[test]
    fn storage_opt_replaces_the_options_of_the_store() {
        let with = |text: &str, opts: &str| {
            let mut c = parse(text).unwrap();
            c.apply_global_options(|n| (n == ENV_STORAGE_OPTS).then(|| opts.into()))
                .map(|()| c)
        };
        let threshold = |c: Config| c.composefs_options().unwrap().inline_threshold;
        // no [[store]]: the options of the store at [storage] root
        assert_eq!(threshold(with("", "inline_threshold=64").unwrap()), 64);
        assert_eq!(
            threshold(with("", "inline_threshold=64\u{1f}inline_threshold=-1").unwrap()),
            -1
        );
        assert!(with("", "inline_threshold=1").unwrap().store.is_empty());
        // over the entry's own
        let text = "[[store]]\nname = \"s\"\nkind = \"composefs\"\npath = \"/s\"\n\
                    options = { inline_threshold = 8 }\n";
        let c = with(text, "inline_threshold=16").unwrap();
        assert_eq!((c.store.len(), c.paths().store), (1, PathBuf::from("/s")));
        assert_eq!(threshold(c), 16);
        for (opts, words) in [
            (
                "fsverity=on",
                "the driver composefs has no option \"fsverity\"",
            ),
            ("inline_threshold=big", "inline_threshold = \"big\""),
            ("inline_threshold=-2", "inline_threshold = -2"),
            ("inline_threshold", "not NAME=VALUE"),
        ] {
            let e = with("", opts).unwrap_err().to_string();
            assert!(e.contains("--storage-opt") && e.contains(words), "{e}");
        }
    }

    #[test]
    fn the_verity_chain_is_held_unless_the_storage_says_off() {
        assert_eq!(parse("").unwrap().storage.verity_chain, VerityChain::Auto);
        let get = |v: &str| parse(&format!("[storage]\nverity_chain = \"{v}\"\n"));
        assert_eq!(get("auto").unwrap().storage.verity_chain, VerityChain::Auto);
        assert_eq!(get("off").unwrap().storage.verity_chain, VerityChain::Off);
        assert_eq!(
            get("require").unwrap().storage.verity_chain,
            VerityChain::Require
        );
        for bad in ["on", "Off", "enforce"] {
            let err = get(bad).unwrap_err().to_string();
            assert!(err.contains("`auto`") && err.contains("`require`"), "{err}");
        }
        // off with what is required of the images: every start would be
        // refused, so the engine does not start
        for (text, key) in [
            (
                "[containers]\nimage_signature = \"require\"\n[storage]\nverity_chain = \"off\"\n",
                "image_signature",
            ),
            (
                "[storage]\ncomposefs_digests = \"require\"\nverity_chain = \"off\"\n",
                "composefs_digests",
            ),
        ] {
            let err = parse(text).unwrap_err().to_string();
            assert!(err.contains("verity_chain") && err.contains(key), "{err}");
            assert!(parse(&text.replace("off", "auto")).is_ok());
        }
    }

    #[test]
    fn composefs_is_auto_unless_the_storage_says_off() {
        assert_eq!(parse("").unwrap().storage.composefs, ComposefsMode::Auto);
        let get = |v: &str| parse(&format!("[storage]\ncomposefs = \"{v}\"\n"));
        assert_eq!(get("auto").unwrap().storage.composefs, ComposefsMode::Auto);
        assert_eq!(get("off").unwrap().storage.composefs, ComposefsMode::Off);
        // (an unknown mode used to start the engine with composefs off)
        for bad in ["maybe", "Auto", "false", "no"] {
            let err = get(bad).unwrap_err().to_string();
            assert!(err.contains("composefs = "), "{err}");
            assert!(err.contains("expected `auto` or `off`"), "{err}");
        }
    }

    #[test]
    fn sync_is_syncfs_unless_the_storage_says_none() {
        assert_eq!(parse("").unwrap().storage.sync, SyncMode::Syncfs);
        let sync = |v: &str| parse(&format!("[storage]\nsync = \"{v}\"\n"));
        assert_eq!(sync("syncfs").unwrap().storage.sync, SyncMode::Syncfs);
        assert_eq!(sync("none").unwrap().storage.sync, SyncMode::None);
        for bad in ["fsync", "None", "false"] {
            let err = sync(bad).unwrap_err().to_string();
            assert!(err.contains("`syncfs`") && err.contains("`none`"), "{err}");
        }
        assert_eq!(SyncMode::None.to_string(), "none");
        assert_eq!(SyncMode::Syncfs.to_string(), "syncfs");
    }

    #[test]
    fn test_the_sources_default_to_the_registry() {
        assert_eq!(parse("").unwrap().pull.sources, ["registry"]);
        // A list is used as written, the empty one too.
        let config = parse("[pull]\nsources = []\n").unwrap();
        assert!(config.pull.sources.is_empty());
        let config = parse("[pull]\nsources = [\"registry\"]\n").unwrap();
        assert_eq!(config.pull.sources, ["registry"]);
    }

    #[test]
    fn test_the_names_default_to_the_registry_and_are_sources() {
        assert_eq!(parse("").unwrap().pull.names, ["registry"]);
        let config = parse(&format!(
            "{EXTERNAL}[pull]\nnames = [\"cache\", \"registry\"]\n"
        ))
        .unwrap();
        assert_eq!(config.pull.names, ["cache", "registry"]);
        let e = parse("[pull]\nnames = [\"ipfs\"]\n")
            .unwrap_err()
            .to_string();
        assert!(e.contains("[pull] names: unknown source `ipfs`"), "{e}");
    }

    const EXTERNAL: &str = "[[sources.external]]\nname = \"cache\"\nsocket = \"/run/cache.sock\"\n";

    const SINK: &str = "[[sinks.external]]\nname = \"backup\"\nsocket = \"/run/backup.sock\"\n";

    /// A transport is a top level table for both directions; the old place
    /// under `[push]` is not read.
    #[test]
    fn test_transports_are_one_table_for_both_directions() {
        let config = parse("[[transports]]\nscheme = \"s3\"\nsocket = \"/run/s3.sock\"\n").unwrap();
        assert_eq!(config.transports[0].scheme, "s3");
        assert_eq!(config.transports[0].idle_timeout_secs, 15);
        assert!(!config.transports[0].credentials);
        let old = "[[push.transports]]\nscheme = \"s3\"\nsocket = \"/run/s3.sock\"\n";
        assert!(parse(old).is_err());
        for (text, why) in [
            (
                "scheme = \"docker\"\nsocket = \"/run/a.sock\"",
                "is a transport velarx has",
            ),
            (
                "scheme = \"S3\"\nsocket = \"/run/a.sock\"",
                "lowercase letter",
            ),
            (
                "scheme = \"s3\"\nsocket = \"a.sock\"",
                "not an absolute path",
            ),
        ] {
            let e = parse(&format!("[[transports]]\n{text}\n"))
                .unwrap_err()
                .to_string();
            assert!(e.contains(why), "{e}");
        }
    }

    #[test]
    fn test_sinks_are_ordered_named_and_checked() {
        let err = |text: &str| parse(text).unwrap_err().to_string();
        let config = parse(&format!("{SINK}[push]\nsinks = [\"backup\"]\n")).unwrap();
        assert_eq!(
            config.push.sinks.as_deref(),
            Some(&["backup".to_string()][..])
        );
        assert!(!config.sinks.external[0].credentials);
        assert_eq!(config.sinks.external[0].idle_timeout_secs, 15);
        let e = err("[push]\nsinks = [\"ipfs\"]\n");
        assert!(e.contains("unknown sink `ipfs`"), "{e}");
        // (the destination's own pushers are the engine's, by the scheme)
        for own in ["registry", "dir"] {
            for list in [format!("[\"{own}\"]"), format!("[\"backup\", \"{own}\"]")] {
                let e = err(&format!("{SINK}[push]\nsinks = {list}\n"));
                assert!(e.contains("destination's own pusher"), "{e}");
            }
        }
        let e = err("[[sinks.external]]\nname = \"dir\"\nsocket = \"/s\"\n");
        assert!(e.contains("built-in"), "{e}");
        let e = err(&format!("{SINK}[push]\nsinks = [\"backup\", \"backup\"]\n"));
        assert!(e.contains("twice"), "{e}");
        let e = err("[[sinks.external]]\nname = \"registry\"\nsocket = \"/s\"\n");
        assert!(e.contains("built-in"), "{e}");
        let e = err("[[sinks.external]]\nname = \"a\"\nsocket = \"rel/s.sock\"\n");
        assert!(e.contains("not an absolute path"), "{e}");
        let e = err("[[sinks.external]]\nname = \"a\"\nsocket = \"/s\"\nidle_timeout_secs = 0\n");
        assert!(e.contains("idle_timeout_secs"), "{e}");
        let e = err(&format!("{SINK}{SINK}"));
        assert!(e.contains("twice"), "{e}");
        assert_eq!(parse("").unwrap().pull.idle_timeout_secs, 120);
        assert_eq!(
            parse("[pull]\nidle_timeout_secs = 9\n")
                .unwrap()
                .pull
                .idle_timeout_secs,
            9
        );
        let e = err("[pull]\nidle_timeout_secs = 0\n");
        assert!(e.contains("idle_timeout_secs"), "{e}");
        let e = err("[push]\ncompression = \"lz4\"\n");
        assert!(e.contains("compression"), "{e}");
        assert!(parse("[push]\ncompression = \"zstd:chunked\"\ncompression_level = 5\n").is_ok());
    }

    #[test]
    fn test_sources_are_ordered_and_named() {
        let config = parse(&format!(
            "{EXTERNAL}[pull]\nsources = [\"cache\", \"registry\"]\n"
        ))
        .unwrap();
        assert_eq!(config.pull.sources, ["cache", "registry"]);
        assert_eq!(config.sources.external[0].idle_timeout_secs, 15);
        // The registry is not added to a list.
        let config = parse(&format!("{EXTERNAL}[pull]\nsources = [\"cache\"]\n")).unwrap();
        assert_eq!(config.pull.sources, ["cache"]);
    }

    #[test]
    fn test_unknown_sources_are_errors() {
        let err = |text: &str| parse(text).unwrap_err().to_string();
        let e = err("[pull]\nsources = [\"ipfs\", \"registry\"]\n");
        assert!(
            e.contains("unknown source `ipfs`") && e.contains("registry"),
            "{e}"
        );
        // (the order is the one given: the registry is a name like another)
        let config = parse(&format!(
            "{EXTERNAL}[pull]\nsources = [\"registry\", \"cache\"]\n"
        ))
        .unwrap();
        assert_eq!(config.pull.sources, ["registry", "cache"]);
        // (an archive is no source of a pull: it is its origin, by scheme)
        for name in ["stores", "archive"] {
            let e = err(&format!("[pull]\nsources = [\"{name}\"]\n"));
            assert!(e.contains(&format!("unknown source `{name}`")), "{e}");
        }
    }

    /// A source or a transport is reached by a socket or by a command that
    /// starts it for each use, exactly one of them; a command is a list
    /// whose first item is an absolute path.
    #[test]
    fn test_a_program_is_reached_by_a_socket_or_a_command() {
        let source = |text: &str| parse(&format!("[[sources.external]]\nname = \"a\"\n{text}\n"));
        let sink = |text: &str| parse(&format!("[[sinks.external]]\nname = \"a\"\n{text}\n"));
        let transport = |text: &str| parse(&format!("[[transports]]\nscheme = \"s3\"\n{text}\n"));
        let command = "command = [\"/usr/libexec/velarx/dircache\", \"/var/cache/layers\"]";
        let started = Reach::Command(vec![
            "/usr/libexec/velarx/dircache".into(),
            "/var/cache/layers".into(),
        ]);
        assert_eq!(
            source(command).unwrap().sources.external[0].reach(),
            started
        );
        assert_eq!(sink(command).unwrap().sinks.external[0].reach(), started);
        assert_eq!(transport(command).unwrap().transports[0].reach(), started);
        assert_eq!(
            transport("socket = \"/s\"").unwrap().transports[0].reach(),
            Reach::Socket("/s".into())
        );
        for (text, why) in [
            (format!("socket = \"/s\"\n{command}"), "one of them"),
            (String::new(), "one of them"),
            ("command = []".into(), "one of them"),
            ("command = [\"dircache\"]".into(), "absolute path"),
        ] {
            for e in [source(&text), sink(&text), transport(&text)] {
                let e = e.unwrap_err().to_string();
                assert!(e.contains(why), "{text}: {e}");
            }
        }
        let e = source(&format!("dir = \"/d\"\n{command}"))
            .unwrap_err()
            .to_string();
        assert!(e.contains("one of them"), "{e}");
    }

    #[test]
    fn test_external_sources_are_checked() {
        let err = |text: &str| parse(text).unwrap_err().to_string();
        for name in ["", "Cache", "a b", "registry", &"x".repeat(33)] {
            let e = err(&format!(
                "[[sources.external]]\nname = \"{name}\"\nsocket = \"/s\"\n"
            ));
            assert!(e.contains("name"), "{name}: {e}");
        }
        let e = err("[[sources.external]]\nname = \"a\"\nsocket = \"rel/s.sock\"\n");
        assert!(e.contains("absolute"), "{e}");
        let e = err(&format!("{EXTERNAL}{EXTERNAL}"));
        assert!(e.contains("twice"), "{e}");
        let e = err("[[sources.external]]\nname = \"a\"\nsocket = \"/s\"\nidle_timeout_secs = 0\n");
        assert!(e.contains("idle_timeout"), "{e}");
        assert!(parse("[pull]\nlazy_fetches = 0\n").is_err());
        // a key of the engine is still refused when it is not one
        let e = err("[[sources.external]]\nname = \"a\"\nsocket = \"/s\"\nidle_timeout = 5\n");
        assert!(e.contains("idle_timeout"), "{e}");
    }

    /// The settings of an external source reach its program as they are
    /// written: any key, any value, sub-tables, none of them checked.
    #[test]
    fn test_the_settings_of_a_source_are_kept_as_they_are() {
        let text = "[[sources.external]]\nname = \"cache\"\nsocket = \"/run/cache.sock\"\n\
                    [sources.external.settings]\nanything = [\"a\", 1]\nport = 0\n\
                    [sources.external.settings.deeper]\nx = { y = true }\n";
        let config = parse(text).unwrap();
        let written: toml::Table = toml::from_str(text).unwrap();
        assert_eq!(
            toml::Value::Table(config.sources.external[0].settings.clone()),
            written["sources"]["external"][0]["settings"]
        );
        // (and none for a source that has no settings)
        let config = parse(EXTERNAL).unwrap();
        assert!(config.sources.external[0].settings.is_empty());
    }

    #[test]
    fn test_the_private_sockets_are_in_one_directory() {
        let config = parse("[server]\nsocket = \"/run/x/velarx.sock\"\n").unwrap();
        assert_eq!(config.services_dir(), Path::new("/run/x/services"));
    }

    #[test]
    fn test_network_drivers_are_checked() {
        let err = |text: &str| parse(text).unwrap_err().to_string();
        let ok = "[[network.driver]]\nname = \"overlay\"\nsocket = \"/run/o.sock\"\n";
        let config = parse(ok).unwrap();
        assert_eq!(config.network.driver[0].name, "overlay");
        for name in ["", "Over", "a:b", "a b", &"x".repeat(33)] {
            let e = err(&format!(
                "[[network.driver]]\nname = \"{name}\"\nsocket = \"/s\"\n"
            ));
            assert!(e.contains("name"), "{name}: {e}");
        }
        let e = err("[[network.driver]]\nname = \"bridge\"\nsocket = \"/s\"\n");
        assert!(e.contains("a driver of the engine"), "{e}");
        let e = err("[[network.driver]]\nname = \"a\"\nsocket = \"rel.sock\"\n");
        assert!(e.contains("absolute"), "{e}");
        let e = err(&format!("{ok}{ok}"));
        assert!(e.contains("twice"), "{e}");
    }

    #[test]
    fn a_key_that_is_not_a_setting_is_an_error() {
        for (text, key) in [
            ("[server]\nsocke = \"/x\"\n", "socke"),
            ("[storage]\nroott = \"/x\"\n", "roott"),
            ("[pull]\nparalel_layers = 2\n", "paralel_layers"),
            ("[network.bridge]\nnme = \"x\"\n", "nme"),
            ("[api]\nlisten_on = []\n", "listen_on"),
            ("[cgroup]\ndefault_shm_size = \"1\"\n", "cgroup"),
            ("[logging]\nlevel = \"debug\"\n", "logging"),
            ("[containers]\nlog_drivr = \"x\"\n", "log_drivr"),
            ("[build]\nx = 1\n", "x"),
            ("[userns]\nx = 1\n", "x"),
            ("[sources]\nx = 1\n", "x"),
            ("[push]\nx = 1\n", "x"),
            ("[engine]\nx = 1\n", "x"),
            ("[kube]\nx = 1\n", "x"),
            ("[services]\nx = 1\n", "x"),
            ("[network]\nx = 1\n", "x"),
        ] {
            let e = parse(text).unwrap_err().to_string();
            assert!(e.contains(key) && e.contains("unknown"), "{text}: {e}");
        }
    }

    #[test]
    fn the_cgroup_mode_of_the_engine() {
        for ok in ["enabled", "scope", "split", "disabled"] {
            assert!(parse(&format!("[containers]\ncgroups = \"{ok}\"\n")).is_ok());
        }
        assert!(parse("[containers]\ncgroups = \"slice\"\n").is_err());
        assert!(parse("[containers]\nimage_signature = \"require\"\n").is_ok());
        assert!(parse("[containers]\nimage_signature = \"policy\"\n").is_ok());
        assert!(parse("[containers]\nimage_signature = \"check\"\n").is_err());
        // the separate key of the engine section is gone
        assert!(parse("[engine]\ncgroup_mode = \"unit\"\n").is_err());
    }

    /// Every setting of the defaults is in the example file, as a line
    /// (commented or not) with its name.
    #[test]
    fn the_example_names_every_setting() {
        fn names(v: &toml::Value, out: &mut Vec<String>) {
            if let Some(t) = v.as_table() {
                for (k, v) in t {
                    out.push(k.clone());
                    names(v, out);
                }
            }
        }
        let example = include_str!("../../../config.toml.example");
        let v = toml::Value::try_from(Config::default()).unwrap();
        let mut keys = Vec::new();
        names(&v, &mut keys);
        let mut missing = Vec::new();
        for k in keys {
            let found = example.lines().any(|l| {
                l.trim_start_matches([' ', '#'])
                    .split(['.', '[', ']', '='])
                    .any(|p| p.trim() == k)
            });
            if !found {
                missing.push(k);
            }
        }
        assert!(missing.is_empty(), "config.toml.example has no {missing:?}");
    }

    #[test]
    fn the_defaults_of_the_engine_are_checked() {
        use velarx_proto::{pull::PullPolicy, retry::Retry};
        let c = parse("").unwrap().engine;
        assert_eq!(c.default_pull_policy(), Ok(PullPolicy::Missing));
        assert_eq!(c.retries().unwrap(), Retry::UNSET);
        assert_eq!(c.stop_timeout, None);
        let c = parse(
            "[engine]\npull_policy = \"newer\"\nretry = 0\nretry_delay = \"1m30s\"\nstop_timeout = 0",
        )
        .unwrap()
        .engine;
        assert_eq!(c.default_pull_policy(), Ok(PullPolicy::Newer));
        assert_eq!((c.retry, c.stop_timeout), (Some(0), Some(0)));
        assert_eq!(c.retries().unwrap().delay_ms, Some(90_000));
        for (key, bad) in [
            ("pull_policy", "\"often\""),
            ("retry_delay", "\"soon\""),
            ("retry", "-1"),
            ("stop_timeout", "-1"),
        ] {
            let e = parse(&format!("[engine]\n{key} = {bad}")).unwrap_err();
            assert!(e.to_string().contains(key), "{key}: {e}");
        }
    }

    #[test]
    fn the_peers_services_of_kube_are_a_list_of_absolute_sockets() {
        assert!(Config::default().kube.peers.is_empty());
        let c = parse("[kube]\npeers = [\"/run/a/peers.sock\", \"/run/b/peers.sock\"]\n").unwrap();
        assert_eq!(
            c.kube.peers,
            [
                PathBuf::from("/run/a/peers.sock"),
                PathBuf::from("/run/b/peers.sock")
            ]
        );
        for (text, what) in [
            ("[kube]\npeers = [\"peers.sock\"]\n", "not an absolute path"),
            (
                "[kube]\npeers = [\"/run/a.sock\", \"/run/a.sock\"]\n",
                "listed twice",
            ),
            ("[kube]\npeers = \"/run/a.sock\"\n", "invalid type"),
        ] {
            let e = parse(text).unwrap_err().to_string();
            assert!(e.contains(what), "{text}: {e}");
        }
    }

    #[test]
    fn the_timeouts_of_kube_peers_are_read_and_not_zero() {
        let c = Config::default();
        assert_eq!(
            (c.kube.connect_timeout_secs, c.kube.answer_timeout_secs),
            (5, 10)
        );
        let c = parse("[kube]\nconnect_timeout_secs = 2\nanswer_timeout_secs = 30\n").unwrap();
        assert_eq!(
            (c.kube.connect_timeout_secs, c.kube.answer_timeout_secs),
            (2, 30)
        );
        // (one that is set leaves the other at its default)
        let c = parse("[kube]\nanswer_timeout_secs = 30\n").unwrap();
        assert_eq!(c.kube.connect_timeout_secs, 5);
        assert_eq!(c.kube.certificate_min_life_secs, 600);
        let c = parse("[kube]\ncertificate_min_life_secs = 60\n").unwrap();
        assert_eq!(c.kube.certificate_min_life_secs, 60);
        for key in [
            "connect_timeout_secs",
            "answer_timeout_secs",
            "certificate_min_life_secs",
        ] {
            let e = parse(&format!("[kube]\n{key} = 0\n"))
                .unwrap_err()
                .to_string();
            assert!(e.contains(&format!("[kube] {key} must not be 0")), "{e}");
        }
    }

    #[test]
    fn the_build_entitlements_are_checked() {
        use velarx_base::entitlement::Entitlement;
        assert!(Config::default().build.insecure_entitlements.is_empty());
        let ok =
            parse("[build]\ninsecure_entitlements = [\"security.insecure\", \"network.host\"]\n")
                .unwrap();
        assert_eq!(
            ok.build.insecure_entitlements,
            [Entitlement::SecurityInsecure, Entitlement::NetworkHost]
        );
        for (text, what) in [
            ("[build]\ninsecure_entitlements = [\"host\"]\n", "host"),
            (
                "[build]\ninsecure_entitlements = [\"network.hosts\"]\n",
                "network.hosts",
            ),
            (
                "[build]\ninsecure_entitlements = \"network.host\"\n",
                "invalid type",
            ),
            (
                "[build]\ninsecure_entitlements = [\"network.host\", \"network.host\"]\n",
                "listed twice",
            ),
        ] {
            let e = parse(text).unwrap_err().to_string();
            assert!(e.contains(what), "{text}: {e}");
        }
    }

    #[test]
    fn the_digest_of_the_images_that_are_made_is_sha256_or_sha512() {
        assert_eq!(parse("").unwrap().build.digest, Algorithm::Sha256);
        assert_eq!(
            parse("[build]\ndigest = \"sha512\"\n")
                .unwrap()
                .build
                .digest,
            Algorithm::Sha512
        );
        for bad in ["sha384", "SHA512", "", "md5"] {
            let e = parse(&format!("[build]\ndigest = {bad:?}\n"))
                .unwrap_err()
                .to_string();
            assert!(
                e.contains("[build] digest")
                    && e.contains(&format!("{bad:?}"))
                    && e.contains("sha256 or sha512"),
                "{bad}: {e}"
            );
        }
        let e = parse("[build]\ndigest = 512\n").unwrap_err().to_string();
        assert!(e.contains("invalid type"), "{e}");
    }

    #[test]
    fn the_nri_policy_is_checked() {
        let d = Config::default().nri;
        assert!(d.allow_hooks && !d.allow_seccomp);
        let c = parse("[nri]\nallow_hooks = false\nallow_seccomp = true\n").unwrap();
        assert!(!c.nri.allow_hooks && c.nri.allow_seccomp);
        assert!(!d.reject_runtime_default_seccomp && !d.reject_unconfined_seccomp);
        let c = parse("[nri]\nreject_custom_seccomp = true\n").unwrap();
        assert!(c.nri.reject_custom_seccomp && !c.nri.reject_runtime_default_seccomp);
        for bad in ["[nri]\nallow_hooks = 1\n", "[nri]\nallow_cgroups = true\n"] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_cni_settings_are_checked() {
        let ok = parse("[network.cni]\nconf_dir = \"/c\"\nbin_dirs = [\"/b\"]\ncache_dir = \"/r\"\ntimeout_secs = 5\n").unwrap();
        assert_eq!(ok.network.cni.bin_dirs, [PathBuf::from("/b")]);
        assert_eq!(
            Config::default().network.cni.conf_dir,
            PathBuf::from("/etc/cni/net.d")
        );
        for bad in [
            "[network.cni]\nconf_dir = \"c\"\n",
            "[network.cni]\nbin_dirs = [\"/b\", \"b\"]\n",
            "[network.cni]\ncache_dir = \"r\"\n",
            "[network.cni]\ntimeout_secs = 0\n",
            "[network.cni]\nunknown = 1\n",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    /// The settings of config.toml.example, commented out or not, by
    /// table: the header (`[pull]`, `[[network.subnet_pools]]`) and its
    /// lines `key = value`.
    fn example_settings() -> Vec<(String, Vec<&'static str>)> {
        let table = |h: &str| {
            h.starts_with('[')
                && h.ends_with(']')
                && h.chars()
                    .all(|c| matches!(c, '[' | ']' | '.' | '_') || c.is_ascii_lowercase())
        };
        fn setting(l: &str) -> Option<&str> {
            let (key, value) = l.split_once(" = ")?;
            let plain = key.starts_with(|c: char| c.is_ascii_lowercase())
                && key
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
            let toml = value.starts_with(['"', '[', '{', 't', 'f'])
                || value.starts_with(|c: char| c.is_ascii_digit());
            (plain && toml).then_some(l)
        }
        let mut blocks: Vec<(String, Vec<&str>)> = Vec::new();
        for l in include_str!("../../../config.toml.example").lines() {
            let l = l.strip_prefix("# ").unwrap_or(l);
            if table(l) {
                blocks.push((l.to_string(), Vec::new()));
            } else if let (Some(s), Some(block)) = (setting(l), blocks.last_mut()) {
                block.1.push(s);
            }
        }
        blocks
    }

    /// Every setting the example shows commented out is accepted by the
    /// loader (the structures refuse unknown keys, so a stale name fails):
    /// the lines `# key = value` of each table, with the table.
    #[test]
    fn the_settings_of_the_example_are_accepted() {
        let mut checked = 0;
        for (header, settings) in &example_settings() {
            // the settings of a source are its program's to check
            if header.starts_with("[sources.external.settings") {
                continue;
            }
            let text = format!("{header}\n{}\n", settings.join("\n"));
            // the names and types: some values are valid only with other
            // settings of the file (the sources of [pull])
            if let Err(e) = toml::from_str::<Config>(&text) {
                panic!("config.toml.example: {text}{e}");
            }
            checked += settings.len();
        }
        assert!(checked > 80, "only {checked} settings found in the example");
    }

    /// The values the example gives the settings of its plain tables are
    /// their defaults: the ones it sets and the ones it shows commented out,
    /// except where the default is made at run time (an empty value, a
    /// directory of the user) and the comment says what it is.
    #[test]
    fn the_example_shows_the_defaults() {
        let defaults = toml::Value::try_from(Config::default()).unwrap();
        let example = include_str!("../../../config.toml.example");
        let made = |v: &toml::Value| match v {
            toml::Value::String(s) => s.is_empty() || s.contains("/velarx"),
            toml::Value::Array(a) => a.is_empty(),
            _ => false,
        };
        let mut wrong = Vec::new();
        for (header, settings) in &example_settings() {
            if header.starts_with("[[") {
                continue;
            }
            let path: Vec<&str> = header.trim_matches(['[', ']']).split('.').collect();
            let Some(table) = path.iter().try_fold(&defaults, |v, k| v.get(k)) else {
                continue;
            };
            for s in settings {
                let commented = !example.lines().any(|l| l == *s);
                let shown: toml::Table = toml::from_str(s).unwrap();
                for (key, value) in shown {
                    match table.get(&key) {
                        Some(d) if *d != value && !(commented && made(d)) => {
                            wrong.push(format!("{header} {s}: the default is {d:?}"))
                        }
                        None if !commented => wrong.push(format!("{header} {s}: no default")),
                        _ => {}
                    }
                }
            }
        }
        assert!(
            wrong.is_empty(),
            "config.toml.example:\n{}",
            wrong.join("\n")
        );
    }

    #[test]
    fn test_the_example_configuration_is_valid() {
        let config = parse(include_str!("../../../config.toml.example")).unwrap();
        assert_eq!(config.pull.sources, ["registry"]);
    }
}
