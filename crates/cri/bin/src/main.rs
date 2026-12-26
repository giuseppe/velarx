// SPDX-License-Identifier: Apache-2.0
//! `velarx-cri`: serves the Kubernetes CRI (runtime.v1) on a unix socket.

use clap::Parser;
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::sync::Arc;
use velarx_cri::config::Settings;
use velarx_cri::engine::checkpoint::{self, Checkpoints};
use velarx_cri::engine::varlink::{default_cri_socket, default_engine_socket, Varlink};
use velarx_cri::service::Cri;
use velarx_cri::stream::{Sessions, StreamServer};
use velarx_proto::confine::{self, Reach};

#[derive(Parser)]
#[command(name = "velarx-cri", version = concat!(env!("CARGO_PKG_VERSION"), " (", env!("VELARX_GIT_COMMIT"), ")"), about = "The Kubernetes CRI frontend of velarx")]
struct Args {
    /// The configuration file of this process (`cri.toml` next to the
    /// engine's `config.toml`: /etc/velarx/cri.toml), read at the start
    /// and at `SIGHUP`
    #[arg(long, value_name = "FILE")]
    config: Option<PathBuf>,
    /// The unix socket the CRI is served on
    #[arg(long)]
    socket: Option<PathBuf>,
    /// The socket of the engine (`org.velarx.Engine`); the engine is started
    /// by whoever serves it (systemd, its socket unit), not by this process
    #[arg(long)]
    engine_socket: Option<PathBuf>,
    /// The directory of the checkpoint archives, the kubelet's: the process
    /// may make and write files there and nowhere else (default:
    /// /var/lib/kubelet/checkpoints, left out when it cannot be made)
    #[arg(long)]
    checkpoint_dir: Option<PathBuf>,
    /// Seconds the containers of a pod may stay paused by CheckpointPod:
    /// past it the dump is given up and they are resumed
    #[arg(long, default_value_t = checkpoint::DEFAULT_TIMEOUT.as_secs())]
    checkpoint_timeout: u64,
    /// The network of the pods, as the engine names it: `cni:` (the first
    /// configuration of the CNI directory) or `cni:NAME`; empty
    /// (`--pod-network=`): the default network of the engine. The engine,
    /// which runs the plugins, has `[network.cni]` in its configuration.
    #[arg(long, default_value = "cni:")]
    pod_network: String,
    /// The image of the infra container of every sandbox (containerd's
    /// `sandbox_image`, what `crictl info` shows as `sandboxImage` and a
    /// kubeadm compares with its pause image); the engine pulls it when it
    /// is missing. Empty: `[cri] sandbox_image`, else the engine's
    /// `infra_image`.
    #[arg(long, default_value = "")]
    sandbox_image: String,
    /// The registry credentials (a `containers-auth.json` or Docker
    /// `config.json`, read at the start) the sandbox image is pulled with when
    /// it is missing, as CRI-O's `pause_image_auth_file`; without it the
    /// engine pulls it with its own.  It is the credentials of
    /// `--sandbox-image`, which it needs: the engine's own infra image is
    /// pulled by the engine
    #[arg(long, value_name = "FILE", requires = "sandbox_image")]
    sandbox_image_auth_file: Option<PathBuf>,
    /// A pattern (`*`, `?`, `[a-z]`) of the names and ids of the images the
    /// kubelet's garbage collection leaves, as CRI-O's `pinned_images`
    /// (repeat for more; given, `[cri] pinned_images` is not read); the
    /// sandbox image is always pinned
    #[arg(long = "pinned-image", value_name = "PATTERN")]
    pinned_images: Vec<String>,
    /// How the images of the pods are pulled, as `--lazy` of `velarx image
    /// pull`
    #[arg(long, value_name = "POLICY", num_args = 0..=1, require_equals = true, default_value = "full", default_missing_value = "progressive")]
    lazy: velarx_proto::lazy::LazyPolicy,
    /// The address of the streaming server (exec, attach, port-forward) the
    /// kubelet connects to
    #[arg(long, default_value = "127.0.0.1:0")]
    stream_address: String,
    /// The certificate chain (PEM) of the streaming server: given with
    /// `--stream-tls-key`, the server speaks TLS 1.3 and the URLs it gives
    /// the kubelet are `https`
    #[arg(long, requires = "stream_tls_key")]
    stream_tls_cert: Option<PathBuf>,
    /// The private key (PEM) of the certificate of the streaming server
    #[arg(long, requires = "stream_tls_cert")]
    stream_tls_key: Option<PathBuf>,
    /// The certificate authorities (PEM) of the clients of the streaming
    /// server: only a client whose certificate one of them signed is served
    #[arg(long, requires = "stream_tls_cert")]
    stream_tls_ca: Option<PathBuf>,
    /// The address to serve `GET /metrics` on (the calls of the CRI, the
    /// pulls, the containers killed for lack of memory..., in the text
    /// format of Prometheus); without it or `--metrics-socket` there are no
    /// metrics and no listener
    #[arg(long, value_name = "ADDRESS")]
    metrics_address: Option<String>,
    /// A unix socket to serve `GET /metrics` on too (or alone); its mode is
    /// the umask's, its directory must be there, and a stale socket is
    /// replaced
    #[arg(long, value_name = "PATH")]
    metrics_socket: Option<PathBuf>,
    /// Give the series of the metrics that CRI-O has under its names
    /// (`container_runtime_crio_*`) too, besides `velarx_cri_*`: the
    /// dashboards and alerts made for CRI-O read them
    #[arg(long)]
    metrics_crio_names: bool,
    /// A pattern (`*`, `?`, `[a-z]`) of the keys of the pod annotations that
    /// are given to the containers of the pod, which the OCI runtime reads
    /// (CRI-O's `allowed_annotations`, here for every runtime handler; repeat
    /// for more).  Never `run.oci.`, `io.velarx.` or `org.criu.`; the infra
    /// container of the pod gets them too
    #[arg(long = "allowed-annotation", value_name = "PATTERN")]
    allowed_annotations: Vec<String>,
    /// A host path whose absence refuses a container that mounts it (CRI-O's
    /// `absent_mount_sources_to_reject`; repeat for more); the engine makes
    /// any other absent source of a mount as a directory, as containerd and
    /// CRI-O do
    #[arg(long = "absent-mount-source-to-reject", value_name = "PATH")]
    absent_mount_sources_to_reject: Vec<PathBuf>,
    /// A group of the resctrl file system that a pod may join with the
    /// annotation `io.kubernetes.cri.rdt-class` (repeat for more; none: the
    /// annotation is refused).  The engine joins the group, which the
    /// operator made, and refuses one that is not there
    #[arg(long = "rdt-class", value_name = "GROUP")]
    rdt_classes: Vec<String>,
    /// A JSON file of block IO classes (CRI-O's `blockio_config_file`): a
    /// container or a pod that names one with the annotation
    /// `io.kubernetes.cri.blockio-class` gets its weights and its limits per
    /// device (`{"classes": {"slow": {"weight": 100, "devices": [{"path":
    /// "/dev/sda", "read_bps": 1048576}]}}}`); read at the start
    #[arg(long, value_name = "FILE")]
    blockio_config: Option<PathBuf>,
    /// Seconds after the network of the pods was last ready that `Status` still
    /// says `NetworkReady` when it is not (CRI-O's `cni_status_grace_period`:
    /// a plugin that is not ready for a moment does not make the node
    /// NotReady); 0: no grace
    #[arg(long, default_value_t = 0)]
    cni_status_grace_period: u64,
    /// A group of the metrics `ListPodSandboxMetrics` gives, as CRI-O's
    /// `included_pod_metrics` (`cpu`, `memory`, `network`, `disk`, `diskIO`,
    /// `process`, `oom`, `hugetlb`, `pressure`, `spec`; repeat for more);
    /// without any, all of them
    #[arg(long = "included-pod-metrics", value_name = "GROUP")]
    included_pod_metrics: Vec<String>,
    /// Send a trace of every call to the OTLP collector at this address (an
    /// IP address and a port, plain HTTP, `POST /v1/traces` with JSON), as a
    /// child of the span the kubelet's `traceparent` names; without it no
    /// trace is made and nothing connects
    #[arg(long, value_name = "IP:PORT")]
    tracing_endpoint: Option<std::net::SocketAddr>,
    /// Seconds after which a port-forward session with no connection open is
    /// closed (0: never)
    #[arg(long, default_value_t = 1800)]
    stream_idle_timeout: u64,
    /// NRI (the plugin interface of containerd and CRI-O) is on: the socket
    /// is bound when this process starts.  Given, it is asked for: a socket
    /// that cannot be bound ends the process; without it, it is a warning
    #[arg(long, conflicts_with = "no_nri")]
    nri: bool,
    /// Turn NRI off: no socket, no plugin is started
    #[arg(long)]
    no_nri: bool,
    /// The socket plugins connect to (its directory is made `0700`)
    #[arg(long, default_value = "/var/run/nri/nri.sock")]
    nri_socket: PathBuf,
    /// The directory of the plugins that are started with this process
    #[arg(long, default_value = "/opt/nri/plugins")]
    nri_plugin_dir: PathBuf,
    /// The directory of the configuration of the plugins (`NN-name.conf`,
    /// `name.conf`), the text a plugin gets when it is configured
    #[arg(long, default_value = "/etc/nri/conf.d")]
    nri_plugin_config_dir: PathBuf,
    /// Seconds a plugin has to register, to be configured and to
    /// synchronize
    #[arg(long, default_value_t = 5)]
    nri_registration_timeout: u64,
    /// Seconds a plugin has to answer a call
    #[arg(long, default_value_t = 2)]
    nri_request_timeout: u64,
    /// Plugins do not connect to the socket: only those started with this
    /// process are served
    #[arg(long)]
    nri_no_connections: bool,
    /// A plugin (`NN-name`) that must be connected for a container to be
    /// created (repeat for more)
    #[arg(long = "nri-required-plugin", value_name = "NN-NAME")]
    nri_required_plugins: Vec<String>,
    /// The annotation of a pod whose value lists, separated by commas, the
    /// required plugins that may be missing when a container of the pod is
    /// created (CRI-O's `tolerate_missing_plugins_annotation`)
    #[arg(long, value_name = "ANNOTATION", default_value = "")]
    nri_tolerate_missing_annotation: String,
}

/// The CRI socket, `0600` from its creation (no window with the mode of the
/// umask, and the umask is not touched: it is the process', and other
/// threads make files), a stale one replaced and one that something listens
/// on an error.
fn bind_socket(socket: &std::path::Path) -> anyhow::Result<std::os::unix::net::UnixListener> {
    if let Some(dir) = socket.parent() {
        // a directory created here is the caller's only (an existing one,
        // the engine's, keeps its mode)
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
    }
    let bound = velarx_base::ipc::bind_unique(socket, true)
        .map_err(|e| anyhow::anyhow!("cannot listen on {}: {e}", socket.display()))?;
    bound.set_nonblocking(true)?;
    Ok(bound)
}

/// The NRI socket, when NRI is on and plugins may connect to it.  A socket
/// that cannot be bound is a warning, an error when NRI was asked for.
fn bind_nri(args: &Args) -> anyhow::Result<Option<std::os::unix::net::UnixListener>> {
    if args.no_nri || args.nri_no_connections {
        return Ok(None);
    }
    match bind_socket(&args.nri_socket) {
        Ok(l) => Ok(Some(l)),
        Err(e) if args.nri => Err(e.context("NRI was asked for with --nri")),
        Err(e) => {
            tracing::warn!("NRI: plugins cannot connect: {e:#}");
            Ok(None)
        }
    }
}

/// The helper that starts the pre-installed plugins, forked now (this
/// process has one thread, and no `execve` once it is confined); none when
/// the directory has no plugin.  A file that is no plugin is an error.
fn start_launcher(args: &Args) -> anyhow::Result<Option<Arc<velarx_sys::launcher::Launcher>>> {
    if args.no_nri {
        return Ok(None);
    }
    let programs = velarx_sys::launcher::scan(&args.nri_plugin_dir)
        .map_err(|e| anyhow::anyhow!("NRI plugins in {}: {e}", args.nri_plugin_dir.display()))?;
    if programs.is_empty() {
        return Ok(None);
    }
    let launcher = velarx_sys::launcher::Launcher::start(&args.nri_plugin_dir, programs)
        .map_err(|e| anyhow::anyhow!("cannot start the launcher of the NRI plugins: {e}"))?;
    Ok(Some(Arc::new(launcher)))
}

/// The socket systemd passed (`LISTEN_FDS`: the first descriptor, 3), when
/// this process was started by a socket unit.
fn activated(
    startup: &velarx_sys::fd::Startup,
) -> anyhow::Result<Option<std::os::unix::net::UnixListener>> {
    let ours = std::env::var("LISTEN_PID")
        .ok()
        .and_then(|p| p.parse::<u32>().ok())
        == Some(std::process::id());
    let n: usize = std::env::var("LISTEN_FDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|_| ours)
        .unwrap_or(0);
    for k in ["LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"] {
        std::env::remove_var(k);
    }
    if n == 0 {
        return Ok(None);
    }
    if n > 1 {
        anyhow::bail!("{n} sockets were passed and the CRI is served on one");
    }
    // (systemd handed this descriptor to this process: LISTEN_PID is ours)
    let Some(fd) = startup.adopt(3) else {
        anyhow::bail!("LISTEN_FDS says a socket was passed and descriptor 3 is not open");
    };
    rustix::io::fcntl_setfd(&fd, rustix::io::FdFlags::CLOEXEC)?;
    let listener = std::os::unix::net::UnixListener::from(fd);
    listener.set_nonblocking(true)?;
    Ok(Some(listener))
}

/// The settings of the file `config`, with what the command line says
/// instead.
fn settings_of(config: &std::path::Path, args: &Overrides) -> anyhow::Result<Settings> {
    let mut s = Settings::load(config).map_err(|e| anyhow::anyhow!("{e}"))?;
    if !args.sandbox_image.is_empty() {
        s.sandbox_image = args.sandbox_image.clone();
    }
    if !args.pinned_images.is_empty() {
        s.pinned_images = args.pinned_images.clone();
    }
    Ok(s)
}

/// The options of the command line that take the place of keys of `[cri]`.
struct Overrides {
    sandbox_image: String,
    pinned_images: Vec<String>,
}

/// Read `[cri]` again, and the certificates of the streaming server, at
/// each `SIGHUP`: what cannot be read is logged and the settings stay what
/// they were.  The calls that are served go on with what they started with.
async fn reload_on_hangup(
    cri: Arc<Cri<Varlink>>,
    config: PathBuf,
    overrides: Overrides,
    level: LogLevel,
    tls: Option<velarx_cri::tls::Tls>,
) {
    let mut hangup = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()) {
        Ok(h) => h,
        Err(e) => {
            tracing::warn!("cannot handle SIGHUP: {e}");
            return;
        }
    };
    while hangup.recv().await.is_some() {
        if let Some(tls) = &tls {
            if let Err(e) = tls.reload() {
                tracing::error!("the TLS of the streaming server is not reloaded: {e}");
            }
        }
        match settings_of(&config, &overrides) {
            Ok(s) => {
                if let Err(e) = level.modify(|f| *f = s.log_level.into()) {
                    tracing::warn!("the log level: {e}");
                }
                cri.reload(s);
                tracing::info!("reloaded {}", config.display());
            }
            Err(e) => tracing::error!("the configuration is not reloaded: {e:#}"),
        }
    }
}

/// The level of the log, which a reload changes.
type LogLevel = tracing_subscriber::reload::Handle<
    tracing_subscriber::filter::LevelFilter,
    tracing_subscriber::Registry,
>;

fn main() -> anyhow::Result<()> {
    let startup = velarx_sys::fd::Startup::take().expect("main is the first to take it");
    // (first: nothing of this process owns a descriptor yet)
    let activated = activated(&startup)?;
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::util::SubscriberInitExt;
    let (level, log_level) =
        tracing_subscriber::reload::Layer::new(tracing_subscriber::filter::LevelFilter::WARN);
    tracing_subscriber::registry()
        .with(level)
        .with(tracing_subscriber::fmt::layer().with_writer(std::io::stderr))
        .init();
    let mut args = Args::parse();
    let config = match args.config.clone() {
        Some(file) => file,
        None => velarx_base::dirs::DefaultDirs::current()?
            .config_file
            .with_file_name("cri.toml"),
    };
    let overrides = Overrides {
        sandbox_image: args.sandbox_image.clone(),
        pinned_images: args.pinned_images.clone(),
    };
    let settings = settings_of(&config, &overrides)?;
    log_level
        .modify(|f| *f = settings.log_level.into())
        .map_err(|e| anyhow::anyhow!("the log level: {e}"))?;
    if args.pod_network == "cni" {
        args.pod_network = "cni:".into();
    }
    if !args.pod_network.is_empty() && !args.pod_network.starts_with("cni:") {
        anyhow::bail!(
            "--pod-network {}: the networks of the pods are CNI (`cni` or `cni:NAME`) or the default of the engine",
            args.pod_network
        );
    }
    let socket = match args.socket.clone() {
        Some(socket) => socket,
        None => default_cri_socket()?,
    };
    let engine_socket = match args.engine_socket.clone() {
        Some(socket) => socket,
        None => default_engine_socket()?,
    };
    // The connections to the engine come through a process forked now (one
    // thread so far): this one confines itself to look up no socket by name.
    let launcher = start_launcher(&args)?;
    let connector = velarx_sys::connector::Connector::start(&engine_socket)
        .map_err(|e| anyhow::anyhow!("cannot start the connector to the engine: {e}"))?;
    let dial = velarx_proto::connect::Dial::Connector(Arc::new(connector), engine_socket.clone());
    let mut engine = Varlink::reached(dial.clone());
    if let Some(c) = Checkpoints::configured(dial, args.checkpoint_dir.as_deref())
        .map_err(|e| anyhow::anyhow!("the checkpoint directory: {e}"))?
    {
        engine = engine.with_checkpoints(
            c.with_timeout(std::time::Duration::from_secs(args.checkpoint_timeout)),
        );
    }

    // Everything that needs the file system is done before the process
    // confines itself (it may then reach the engine through its connector and
    // serve the sockets it has, and nothing else).
    let tcp = std::net::TcpListener::bind(&args.stream_address)?;
    tcp.set_nonblocking(true)?;
    let stream_addr = tcp.local_addr()?.to_string();
    let metrics_tcp = match &args.metrics_address {
        Some(address) => {
            let l = std::net::TcpListener::bind(address)
                .map_err(|e| anyhow::anyhow!("--metrics-address {address}: {e}"))?;
            l.set_nonblocking(true)?;
            Some(l)
        }
        None => None,
    };
    let metrics_unix = match &args.metrics_socket {
        Some(path) => {
            let l = velarx_base::ipc::bind_unique(path, false)
                .map_err(|e| anyhow::anyhow!("--metrics-socket {}: {e}", path.display()))?;
            l.set_nonblocking(true)?;
            Some(l)
        }
        None => None,
    };
    let rdt_classes = args.rdt_classes.clone();
    let blockio_classes = match &args.blockio_config {
        Some(file) => velarx_cri::blockio::Classes::load(file)
            .map_err(|e| anyhow::anyhow!("--blockio-config {e}"))?,
        None => Default::default(),
    };
    let sandbox_access = match &args.sandbox_image_auth_file {
        Some(file) => {
            let auths = velarx_registry::auth::AuthConfig::load_file(file)
                .export()
                .map_err(|e| {
                    anyhow::anyhow!("--sandbox-image-auth-file {}: {e}", file.display())
                })?;
            Some(velarx_registry::auth::RegistryAccess {
                auths,
                ..Default::default()
            })
        }
        None => None,
    };
    let stream_tls = match (&args.stream_tls_cert, &args.stream_tls_key) {
        (Some(cert), Some(key)) => Some(
            velarx_cri::tls::Tls::load(cert, key, args.stream_tls_ca.as_deref())
                .map_err(|e| anyhow::anyhow!("the TLS of the streaming server: {e}"))?,
        ),
        _ => None,
    };
    let uds = match activated {
        Some(l) => l,
        None => bind_socket(&socket)?,
    };
    let nri_listener = bind_nri(&args)?;
    // Before the threads of the runtime: Landlock and seccomp apply to the
    // threads made afterwards.
    let mut reach = Reach {
        serves: true,
        ..Reach::default()
    };
    if let Some(c) = engine.checkpoints() {
        c.grant(&mut reach);
    }
    if let Some(address) = args.tracing_endpoint {
        reach.connect_tcp.push(address.port());
    }
    // (what a reload reads again: the configuration file, the mounts file,
    // the certificates of the streaming server)
    let mut again = Settings::read_dirs(&config, settings.mounts_file.as_deref());
    if let Some(tls) = &stream_tls {
        again.extend(tls.dirs());
    }
    again.sort();
    again.dedup();
    reach.read.extend(again.into_iter().filter(|d| d.is_dir()));
    // (the configuration of the plugins, when there is a directory of it)
    if !args.no_nri && args.nri_plugin_config_dir.is_dir() {
        reach.read.push(args.nri_plugin_config_dir.clone());
    }
    // (no /proc once confined, nor uname)
    velarx_base::ids::settle()?;
    velarx_cri::service::host_name();
    let enforced = confine::enter(&reach).map_err(|e| anyhow::anyhow!("cannot confine: {e}"))?;
    if !enforced.full {
        tracing::debug!("confined, not every Landlock right is enforced by this kernel");
    }

    if !args.nri_tolerate_missing_annotation.is_empty() && !args.nri_required_plugins.is_empty() {
        tracing::warn!(
            "a pod with the annotation {} can skip the required NRI plugins it lists",
            args.nri_tolerate_missing_annotation
        );
    }
    let nri = (!args.no_nri).then(|| velarx_cri::nri::Config {
        registration_timeout: std::time::Duration::from_secs(args.nri_registration_timeout),
        request_timeout: std::time::Duration::from_secs(args.nri_request_timeout),
        plugin_config_dir: args.nri_plugin_config_dir.clone(),
        accept_connections: !args.nri_no_connections,
        required_plugins: args.nri_required_plugins.clone(),
        tolerate_missing_annotation: args.nri_tolerate_missing_annotation.clone(),
    });
    let pod_network = args.pod_network;
    let lazy = args.lazy;
    let cni_grace = std::time::Duration::from_secs(args.cni_status_grace_period);
    let allowed_annotations = args.allowed_annotations;
    let absent_mount_sources_to_reject: Vec<String> = args
        .absent_mount_sources_to_reject
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    let included_pod_metrics = args.included_pod_metrics;
    let tracing_endpoint = args.tracing_endpoint;
    let metrics_crio_names = args.metrics_crio_names;
    let engine_gone = engine.engine_gone();
    let idle_timeout = std::time::Duration::from_secs(args.stream_idle_timeout);
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(async move {
            let engine = Arc::new(engine);
            let sessions = Arc::new(Sessions::default());
            tokio::spawn(
                Arc::new(StreamServer {
                    engine: engine.clone(),
                    sessions: sessions.clone(),
                    idle_timeout,
                })
                .serve(tokio::net::TcpListener::from_std(tcp)?, stream_tls.clone()),
            );
            let metrics = if metrics_tcp.is_some() || metrics_unix.is_some() {
                let mut m = velarx_cri::metrics::Metrics::default();
                if metrics_crio_names {
                    m = m.with_crio_names();
                }
                let m = Arc::new(m);
                if let Some(l) = metrics_tcp {
                    tokio::spawn(velarx_cri::metrics::serve(
                        tokio_stream::wrappers::TcpListenerStream::new(
                            tokio::net::TcpListener::from_std(l)?,
                        ),
                        m.clone(),
                    ));
                }
                if let Some(l) = metrics_unix {
                    tokio::spawn(velarx_cri::metrics::serve(
                        tokio_stream::wrappers::UnixListenerStream::new(
                            tokio::net::UnixListener::from_std(l)?,
                        ),
                        m.clone(),
                    ));
                }
                Some(m)
            } else {
                None
            };
            let tracer = tracing_endpoint.map(|a| Arc::new(velarx_cri::tracing::Tracer::start(a)));
            let observe = velarx_cri::server::Observe {
                metrics: metrics.clone(),
                tracer,
            };
            let mut cri = Cri::new(engine.clone(), sessions, stream_addr)
                .with_pod_network(&pod_network)
                .with_settings(settings)
                .with_lazy(lazy)
                .with_included_pod_metrics(included_pod_metrics)
                .with_allowed_annotations(allowed_annotations)
                .with_absent_mount_sources_to_reject(absent_mount_sources_to_reject)
                .with_cni_status_grace_period(cni_grace);
            cri = cri.with_blockio_classes(blockio_classes).with_rdt_classes(rdt_classes);
            if let Some(m) = metrics {
                cri = cri.with_metrics(m);
            }
            if let Some(access) = sandbox_access {
                cri = cri.with_sandbox_image_access(access);
            }
            if stream_tls.is_some() {
                cri = cri.with_stream_tls();
            }
            if let Some(config) = nri {
                let adaptation = velarx_cri::nri::Adaptation::new(
                    config,
                    Arc::new(velarx_cri::nri::host::EngineHost { engine }),
                );
                if let Some(listener) = nri_listener {
                    tokio::spawn(velarx_cri::nri::accept(
                        adaptation.clone(),
                        velarx_cri::peer::trusted_incoming(tokio::net::UnixListener::from_std(
                            listener,
                        )?),
                    ));
                }
                if let Some(launcher) = launcher {
                    velarx_cri::nri::start_plugins(&adaptation, launcher);
                }
                cri = cri.with_nri(adaptation);
            }
            if let Err(e) = cri.seed_nri().await {
                tracing::warn!("NRI: the state of the pods and containers cannot be read: {e}");
            }
            let cri = Arc::new(cri);
            cri.watch_events();
            tokio::spawn(reload_on_hangup(
                cri.clone(),
                config,
                overrides,
                log_level,
                stream_tls,
            ));
            // (the socket stays when this process ends: it may remove no file,
            // and the next start replaces a socket that nobody serves)
            let incoming =
                velarx_cri::peer::trusted_incoming(tokio::net::UnixListener::from_std(uds)?);
            let routes = tonic::service::Routes::new(cri.runtime_server())
                .add_service(cri.image_server());
            let served = velarx_cri::server::serve(routes, observe, incoming, async {
                let mut term =
                    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                        .inspect_err(|e| tracing::warn!("cannot handle SIGTERM: {e}"))
                        .ok();
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = async { match term.as_mut() { Some(t) => { t.recv().await; } None => std::future::pending().await } } => {}
                }
            });
            // (ending is what lets whoever runs this start it again, with
            // the engine and the confinement of the new directory)
            tokio::select! {
                () = served => Ok(()),
                () = engine_gone.notified() => {
                    anyhow::bail!("the engine can no longer be reached on {}", engine_socket.display())
                }
            }
        })
}
