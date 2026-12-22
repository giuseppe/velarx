// SPDX-License-Identifier: Apache-2.0
//! The daemon's side of the pull workers: processes started when a pull
//! needs them, each answering one request at a time.
//!
//! The daemon trusts nothing a worker says: lengths are bounded before
//! anything is allocated, the bytes of an answer are limited by what was
//! asked, and every digest is checked by the caller.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::sync::Semaphore;
use velarx_base::sync::Locked;
use velarx_registry::netpolicy::Resolver;
use velarx_registry::target::EndpointSpec;
use velarx_sys::spawner::Spawner;
use velarx_types::digest::Digest;
use velarx_types::{printable, ImageError};

mod auth;
mod exchange;
mod ops;
mod ports;
mod redirects;
mod spawn;
pub use exchange::{Event, Exchange, Failure};
pub use ops::{ChunkStream, LayerFrames, Listing};
pub use ports::connect_ports;
use ports::{authority_port, proxy_ports};
use spawn::Conn;
pub use spawn::{start_worker, worker_program, Worker};

/// Size of the buffers of the socket to a worker.
const SOCKET_BUFFER: usize = 4 * 1024 * 1024;

/// How long a worker may take to send the next message of a request (the
/// network has its own timeouts: this is for a worker that hangs).  A token
/// and the request it is for may each wait four times a minute for a
/// registry that answers 429, before the worker says anything.
const MESSAGE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(600);

/// How long the payload of a message may take to arrive once its header did.
const PAYLOAD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// How long a worker may take to say it is ready.
pub(crate) const START_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// How long a worker whose socket closed may take to exit.
pub(crate) const WAIT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);

/// Longest message of a worker shown.
const MAX_MESSAGE: usize = 1024;

/// The ports of the workers of a pool.
struct Ports {
    /// Those the next worker is started with: they only grow
    open: Vec<u16>,
    /// For each endpoint (one for a pool that has none), how many ports
    /// it has that a registry told: those of its hints and those a worker
    /// was refused
    opened: Vec<usize>,
}

pub struct Pool {
    /// What starts the workers
    spawner: Arc<Spawner>,
    endpoints: Vec<EndpointSpec>,
    /// The TCP ports its workers may connect to ([`connect_ports`], and the
    /// ones a registry sent them to)
    ports: Mutex<Ports>,
    /// For each brokered endpoint, the pool of the one worker that has its
    /// credentials and answers the `Authorization` of its requests.
    auth: Vec<Option<Arc<Pool>>>,
    idle: Mutex<Vec<Conn>>,
    slots: Arc<Semaphore>,
    max_workers: usize,
    /// Where the registry sent the blobs its workers asked for (the signed
    /// URLs of its CDN), told to the workers that ask for them next
    redirects: Mutex<HashMap<Digest, (String, std::time::Instant)>>,
    /// Workers being made ready (a request that finds no slot free takes
    /// one of them once it is idle)
    warming: std::sync::atomic::AtomicUsize,
    /// Where the workers run, if they are confined
    confinement: std::sync::OnceLock<super::cgroup::Confinement>,
    /// The user's hints about the registries, kept as the workers find out
    hints: std::sync::OnceLock<Arc<velarx_registry::hints::HintStore>>,
    /// Where the lines for the user go (the log when there is none)
    warning: std::sync::OnceLock<Warn>,
    warned: Mutex<Vec<String>>,
    /// The CDN host told to the hints (once)
    cdn_told: Mutex<HashMap<usize, String>>,
    /// The schemes the insecure endpoints were found to speak, told to the
    /// next workers
    schemes: Mutex<HashMap<String, velarx_registry::target::Scheme>>,
    /// The mirrors a worker could not connect to, and when: the next
    /// workers are told, so that they do not ask them again
    down: Mutex<HashMap<String, std::time::Instant>>,
    /// Whether the workers must have a user namespace (`[pull]
    /// require_userns`)
    require_userns: std::sync::atomic::AtomicBool,
    /// What resolves the names the workers ask for (this process' own
    /// resolver if none was given)
    names: std::sync::OnceLock<Arc<dyn Resolver>>,
}

/// Takes a line for the person who pulls.
pub type Warn = Arc<dyn Fn(String) + Send + Sync>;

/// Lines of workers shown for a pool: a worker is not trusted to fill a
/// terminal.
const WARNINGS_SHOWN: usize = 4;

fn worker_failed(msg: impl std::fmt::Display) -> ImageError {
    ImageError::Registry(format!("pull worker: {msg}"))
}

fn lost(e: std::io::Error) -> ImageError {
    worker_failed(format!("lost: {e}"))
}

impl Pool {
    /// The `namespace-proxy` of each endpoint.
    #[cfg(test)]
    pub(crate) fn namespaces(&self) -> Vec<Option<String>> {
        self.endpoints.iter().map(|e| e.ns.clone()).collect()
    }

    /// A pool of at most `max_workers` workers, started by `spawner`, talking
    /// to `endpoints`.
    pub fn new(
        spawner: Arc<Spawner>,
        endpoints: Vec<EndpointSpec>,
        max_workers: usize,
    ) -> Arc<Self> {
        let ports = connect_ports(&endpoints);
        Self::with_ports(spawner, endpoints, max_workers, ports, Vec::new())
    }

    /// A pool of one worker for the requests to `authority` (`host[:port]`
    /// of a URL or of a registry to log in to), which may connect to the
    /// port it names and to `default_ports` (a URL has none, a login 443
    /// and 80), besides those of the proxies ([`connect_ports`]).
    pub fn for_authority(
        spawner: Arc<Spawner>,
        authority: &str,
        default_ports: &[u16],
    ) -> Arc<Self> {
        let mut ports = default_ports.to_vec();
        ports.extend(authority_port(authority));
        ports.extend(proxy_ports());
        ports.sort_unstable();
        ports.dedup();
        Self::with_ports(spawner, Vec::new(), 1, ports, Vec::new())
    }

    fn with_ports(
        spawner: Arc<Spawner>,
        endpoints: Vec<EndpointSpec>,
        max_workers: usize,
        ports: Vec<u16>,
        auth: Vec<Option<Arc<Pool>>>,
    ) -> Arc<Self> {
        let told = if endpoints.is_empty() {
            vec![0]
        } else {
            endpoints.iter().map(ports::ports_told).collect()
        };
        Arc::new(Self {
            spawner,
            endpoints,
            ports: Mutex::new(Ports {
                open: ports,
                opened: told,
            }),
            auth,
            idle: Mutex::new(Vec::new()),
            slots: Arc::new(Semaphore::new(max_workers.max(1))),
            max_workers: max_workers.max(1),
            redirects: Mutex::default(),
            warming: std::sync::atomic::AtomicUsize::new(0),
            confinement: std::sync::OnceLock::new(),
            hints: std::sync::OnceLock::new(),
            warning: std::sync::OnceLock::new(),
            warned: Mutex::new(Vec::new()),
            cdn_told: Mutex::default(),
            schemes: Mutex::default(),
            down: Mutex::default(),
            require_userns: std::sync::atomic::AtomicBool::new(false),
            names: std::sync::OnceLock::new(),
        })
    }

    /// Resolve the names the workers of this pool, and of the pools that hold
    /// the credentials for it, ask for with `names` (a process that cannot
    /// resolve them itself has another do it).
    pub fn use_names(&self, names: Arc<dyn Resolver>) {
        let _ = self.names.set(names.clone());
        for pool in self.auth.iter().flatten() {
            pool.use_names(names.clone());
        }
    }

    /// Keep what the workers find out about the registries in `store`.
    pub fn set_hints(&self, store: Option<Arc<velarx_registry::hints::HintStore>>) {
        if let Some(store) = store {
            let _ = self.hints.set(store);
        }
        for pool in self.auth.iter().flatten() {
            pool.set_hints(self.hints.get().cloned());
        }
    }

    /// Give the lines the workers have for the user (a hint that did not
    /// work) to `warn`, once: a second call changes nothing.
    pub fn on_warning(&self, warn: Warn) {
        for pool in self.auth.iter().flatten() {
            pool.on_warning(warn.clone());
        }
        let _ = self.warning.set(warn);
    }

    /// What a worker found out: its warnings go to the user, once, and
    /// the hints of its registries are kept.
    fn absorb(&self, notices: velarx_registry::hints::Notices) {
        if notices.is_empty() {
            return;
        }
        if let Some(store) = self.hints.get() {
            let known: Vec<&str> = self.endpoints.iter().map(|e| e.host.as_str()).collect();
            store.apply(&notices.hints, &known);
        }
        for (host, scheme) in notices.schemes {
            if self.endpoints.iter().any(|e| e.insecure && e.host == host) {
                self.schemes.locked().insert(host, scheme);
            }
        }
        let last = self.endpoints.len().saturating_sub(1);
        for host in notices.down {
            // (a worker is not trusted: only the mirrors of this pool, and
            // never the registry itself, which is asked whatever happens)
            if self.endpoints[..last].iter().any(|e| e.host == host) {
                self.down.locked().insert(host, std::time::Instant::now());
            }
        }
        for line in notices.warnings {
            let line = printable(line.trim());
            {
                let mut warned = self.warned.locked();
                if warned.len() >= WARNINGS_SHOWN || warned.contains(&line) {
                    continue;
                }
                warned.push(line.clone());
            }
            match self.warning.get() {
                Some(warn) => warn(line),
                None => tracing::warn!("{line}"),
            }
        }
    }

    /// Have the workers of this pool, and of the pools that hold the
    /// credentials for it, refuse to run without a user namespace of their
    /// own.
    pub fn require_userns(&self, required: bool) {
        self.require_userns
            .store(required, std::sync::atomic::Ordering::Relaxed);
        for pool in self.auth.iter().flatten() {
            pool.require_userns(required);
        }
    }

    /// Run the workers of this pool, and of the pools that hold the
    /// credentials for it, under the limits of `config`.
    pub fn confine(self: &Arc<Self>, config: &velarx_config::PullConfig) {
        self.require_userns(config.require_userns);
        let _ = self
            .confinement
            .set(super::cgroup::Confinement::new(config));
        for pool in self.auth.iter().flatten() {
            pool.confine(config);
        }
    }
}

impl Pool {}

#[cfg(test)]
pub(crate) mod tests;
