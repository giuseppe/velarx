// SPDX-License-Identifier: Apache-2.0
//! The runtime side of NRI, what the `adaptation` package of containerd/nri
//! does in Go: the plugins that connect, their registration, what they
//! subscribe to, the calls the runtime makes to them in the order of their
//! index, and what becomes of a plugin that does not answer.
//!
//! # A plugin's way in
//!
//! [`Adaptation::connect`] takes the socket of one plugin (accepted on the
//! NRI socket, or the end of the pair of a pre-installed plugin):
//!
//! 1. the plugin calls `RegisterPlugin` (on the connection 2 of the socket)
//!    within the registration timeout; its index is two digits and its name
//!    is made of `[A-Za-z0-9_.+-]`, and a pre-installed plugin is the one
//!    its file name says;
//! 2. the runtime calls `Configure` with the text of the plugin's
//!    configuration file; the answer is the events the plugin subscribes to
//!    (none: all) and what to do when it does not answer;
//! 3. holding the sync gate for writing (so that no CRI call that changes
//!    the state is under way: [`Adaptation::hold`]), the runtime calls
//!    `Synchronize` with the pods and containers there are, cut in
//!    chunks when they do not fit a message, and puts the plugin in the
//!    table of the plugins: it is not called for an event before this, and
//!    it misses no change after it.
//!
//! # The calls
//!
//! The plugins subscribed to an event are called one after the other, in the
//! order of `index-name`, each with its own request timeout.  A plugin that
//! answers with an error fails the call ([`Failure::Rejected`]), whatever it
//! asked of the others.  A plugin that does not answer in time or whose
//! connection ends is dropped, and the call goes on without it, unless
//! its `failure_policy` says that the request fails; a plugin that
//! `keep_connected` is kept after a timeout, never after its connection
//! ended.  A dedicated call that a plugin does not implement is made as
//! `StateChange`.  An event whose errors are only logged ([`Adaptation::notify`]
//! not `strict`) is sent to every plugin whatever the others answered.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use prost::Message;
use tokio::sync::oneshot;
use tracing::{debug, info, warn};
use velarx_nri_core::{Update, Updates};
use velarx_nri_proto as p;
use velarx_nri_proto::services::{PLUGIN, RUNTIME};
use velarx_ttrpc::{
    serve, Answer, BoxFuture, Call, CallError, Client, Code, Handler, Mux, Status, PLUGIN_CONN,
    RUNTIME_CONN,
};

use super::convert;

/// What we say we are, to plugins (`Configure`) and the runtime's name.
const RUNTIME_NAME: &str = "velarx";
/// The version of NRI the messages are of.
pub const NRI_VERSION: &str = "0.12.5";

/// The bits of the events a plugin may subscribe to: `Event::Unknown` and
/// `Event::Last` have none.
const EVENT_BITS: i32 = (1 << (p::Event::Last as i32 - 1)) - 1;

/// What the runtime asks of NRI from outside: the timeouts, where the
/// configuration of the plugins is, and what must be there.
#[derive(Debug, Clone)]
pub struct Config {
    /// What a plugin has to register, configure and synchronize.
    pub registration_timeout: Duration,
    /// What a plugin has to answer a call.
    pub request_timeout: Duration,
    /// The directory of `NN-name.conf` and `name.conf`, the text the plugin
    /// gets in `Configure`.  It may be missing.
    pub plugin_config_dir: PathBuf,
    /// Plugins that connect to the socket are served; without it only the
    /// pre-installed ones (`--nri-no-connections`).
    pub accept_connections: bool,
    /// The plugins (`NN-name`) that must be connected for a container to be
    /// made.
    pub required_plugins: Vec<String>,
}

impl Default for Config {
    fn default() -> Config {
        Config {
            registration_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(2),
            plugin_config_dir: PathBuf::from("/etc/nri/conf.d"),
            accept_connections: true,
            required_plugins: Vec::new(),
        }
    }
}

/// The state NRI shows a plugin that connects.
#[derive(Debug, Clone, Default)]
pub struct Snapshot {
    pub pods: Vec<p::PodSandbox>,
    pub containers: Vec<p::Container>,
}

/// What the adaptation needs of the CRI.
pub trait Host: Send + Sync + 'static {
    /// The pods and containers there are now.  Called holding the sync gate
    /// for writing: nothing changes meanwhile.
    fn snapshot(&self) -> BoxFuture<'_, Result<Snapshot, String>>;

    /// Change the resources of containers, or stop them, as plugins asked
    /// outside of a call of the runtime (`UpdateContainers`), or in the
    /// answer to `Synchronize`.  The updates that failed are returned.
    fn update(
        &self,
        plugin: &str,
        updates: Updates,
        evictions: Vec<Eviction>,
    ) -> BoxFuture<'_, Vec<Update>>;
}

/// A container a plugin asks to stop, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Eviction {
    pub container: String,
    pub reason: String,
}

/// Why a call to the plugins fails.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Failure {
    /// The plugin answered with an error.
    #[error("NRI plugin {plugin}: {call}: {message}")]
    Rejected {
        plugin: String,
        call: String,
        message: String,
    },
    /// The plugin does not answer and its policy says the request fails.
    #[error("NRI plugin {plugin}: {call}: {why}")]
    Lost {
        plugin: String,
        call: String,
        why: String,
    },
    /// The request cannot be sent (a message over the limit).
    #[error("NRI {call}: {why}")]
    Local { call: String, why: String },
    /// A plugin that must be connected is not.
    #[error("NRI plugin {0} is required and is not connected")]
    Missing(String),
    /// Plugins answered what cannot be put together (two set one field).
    #[error("NRI: {0}")]
    Merge(String),
}

/// Why a plugin was not registered.
#[derive(Debug, thiserror::Error)]
pub enum RegisterError {
    #[error("the plugin did not register in {0:?}")]
    Timeout(Duration),
    #[error("the connection ended before the plugin registered: {0}")]
    Closed(String),
    #[error("plugin {0} is already registered")]
    Duplicate(String),
    #[error("{0}")]
    Invalid(String),
    #[error("Configure: {0}")]
    Configure(String),
    #[error("Synchronize: {0}")]
    Synchronize(String),
}

/// What a plugin does when it does not answer (`FailurePolicy`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Policy {
    pub fail_request: bool,
    pub keep_connected: bool,
}

/// A plugin that is registered, configured and synchronized.
pub struct Plugin {
    name: String,
    idx: String,
    client: Client,
    mux: Mux,
    /// The mask of `ConfigureResponse.events`; 0 is every event.
    events: i32,
    policy: Policy,
    /// It was dropped (it timed out or its connection ended): calls to it
    /// are not made.
    dropped: AtomicBool,
}

impl Plugin {
    /// `idx-name`, what the plugins are sorted by and called.
    pub fn id(&self) -> String {
        format!("{}-{}", self.idx, self.name)
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn index(&self) -> &str {
        &self.idx
    }

    pub fn policy(&self) -> Policy {
        self.policy
    }

    /// Whether the plugin subscribed to `event`.
    pub fn subscribed(&self, event: p::Event) -> bool {
        match event.mask_bit() {
            Some(bit) => self.events == 0 || self.events & bit != 0,
            None => false,
        }
    }
}

struct Inner {
    cfg: Config,
    host: Arc<dyn Host>,
    /// Sorted by `id`.
    plugins: Mutex<Vec<Arc<Plugin>>>,
    /// The ids of the plugins that registered and are not in the table
    /// yet.
    registering: Mutex<Vec<String>>,
    /// Shared by every CRI call that changes the state while NRI is told
    /// of it, exclusive while a plugin is synchronized.
    gate: Arc<tokio::sync::RwLock<()>>,
}

/// The runtime's side of NRI.  Cloning gives another handle.
#[derive(Clone)]
pub struct Adaptation {
    inner: Arc<Inner>,
}

/// A pre-installed plugin: what its file says it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Named {
    pub index: String,
    pub name: String,
}

/// A hold of the sync gate, shared: no plugin is synchronized while it is
/// kept.
pub struct Held(
    #[allow(dead_code, reason = "held for its drop")] tokio::sync::OwnedRwLockReadGuard<()>,
);

/// The index of a plugin: two digits.
pub fn check_index(idx: &str) -> Result<(), String> {
    if idx.len() == 2 && idx.bytes().all(|b| b.is_ascii_digit()) {
        Ok(())
    } else {
        Err(format!(
            "invalid plugin index {idx:?}: two digits are expected"
        ))
    }
}

/// The name of a plugin: made of `[A-Za-z0-9_.+-]`, not empty.
pub fn check_name(name: &str) -> Result<(), String> {
    let ok = !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'+' | b'-'));
    if ok {
        Ok(())
    } else {
        Err(format!(
            "invalid plugin name {name:?}: letters, digits and _ . + - are expected"
        ))
    }
}

impl Adaptation {
    pub fn new(cfg: Config, host: Arc<dyn Host>) -> Adaptation {
        Adaptation {
            inner: Arc::new(Inner {
                cfg,
                host,
                plugins: Mutex::new(Vec::new()),
                registering: Mutex::new(Vec::new()),
                gate: Arc::new(tokio::sync::RwLock::new(())),
            }),
        }
    }

    pub fn config(&self) -> &Config {
        &self.inner.cfg
    }

    /// The plugins that are registered, in the order they are called.
    pub fn plugins(&self) -> Vec<Arc<Plugin>> {
        self.inner.plugins.lock().expect("the plugins").clone()
    }

    /// Change the containers as plugins asked in answer to a call of the
    /// runtime: the host does it.  `who` is for its log.
    pub async fn update(&self, who: &str, updates: Updates, evictions: Vec<Eviction>) {
        self.inner.host.update(who, updates, evictions).await;
    }

    /// Whether any plugin is connected: when none is, there is nobody to
    /// tell and the pods and containers need not be read for them.
    pub fn has_plugins(&self) -> bool {
        !self.inner.plugins.lock().expect("the plugins").is_empty()
    }

    /// Hold the gate that keeps plugins from being synchronized: every CRI
    /// call that changes the state holds it from before it looks at the
    /// state to after the plugins were told of the change, so that a plugin
    /// that connects meanwhile is synchronized with the state before or
    /// after it, never between.
    pub async fn hold(&self) -> Held {
        Held(self.inner.gate.clone().read_owned().await)
    }

    /// The plugins of `required_plugins` that are not connected.
    pub fn missing(&self) -> Option<String> {
        let plugins = self.inner.plugins.lock().expect("the plugins");
        self.inner
            .cfg
            .required_plugins
            .iter()
            .find(|r| !plugins.iter().any(|p| p.id() == **r))
            .cloned()
    }

    // ---- registration

    /// Serve the plugin on `stream`, until it ends: register, configure and
    /// synchronize it, and put it in the table of the plugins.  `named` is
    /// what a pre-installed plugin is, which the plugin must say it is.
    pub async fn connect<S>(
        &self,
        stream: S,
        named: Option<Named>,
    ) -> Result<Arc<Plugin>, RegisterError>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + 'static,
    {
        let mux = Mux::new(stream);
        match self.register(&mux, named).await {
            Ok(plugin) => Ok(plugin),
            Err(e) => {
                mux.close();
                Err(e)
            }
        }
    }

    async fn register(
        &self,
        mux: &Mux,
        named: Option<Named>,
    ) -> Result<Arc<Plugin>, RegisterError> {
        let cfg = &self.inner.cfg;
        // (one time limit for the registration, the configuration and the
        // synchronization: the last holds the gate that every call that
        // changes the state waits for)
        let deadline = tokio::time::Instant::now() + cfg.registration_timeout;
        let late = || RegisterError::Timeout(cfg.registration_timeout);
        // (both connections are open before the plugin writes to them)
        let runtime = mux
            .open(RUNTIME_CONN)
            .map_err(|e| RegisterError::Closed(e.to_string()))?;
        let calls = mux
            .open(PLUGIN_CONN)
            .map_err(|e| RegisterError::Closed(e.to_string()))?;
        let (registered, registration) = oneshot::channel();
        let service = Arc::new(Runtime {
            adaptation: Arc::downgrade(&self.inner),
            named,
            registered: Mutex::new(Some(registered)),
            plugin: Mutex::new(None),
        });
        // (a plugin that breaks the protocol of the calls it makes is not
        // served any more: its connection ends, and it is dropped)
        let served = (mux.clone(), service.clone());
        tokio::spawn(async move {
            let (mux, service) = served;
            let e = serve(runtime, service).await;
            debug!("NRI: the calls of a plugin are not served: {e}");
            mux.close();
        });
        let client = Client::new(calls);

        let registration = tokio::select! {
            r = tokio::time::timeout_at(deadline, registration) => match r {
                Ok(Ok(Ok(r))) => r,
                Ok(Ok(Err(why))) => return Err(RegisterError::Invalid(why)),
                Ok(Err(_)) => return Err(RegisterError::Closed(mux.ended().await.to_string())),
                Err(_) => return Err(late()),
            },
            e = mux.ended() => return Err(RegisterError::Closed(e.to_string())),
        };
        let (name, idx) = registration;
        let id = format!("{idx}-{name}");
        let _claim = Claim::new(&self.inner, &id)?;

        let config = self.plugin_config(&idx, &name);
        let answer: p::ConfigureResponse = client
            .call(
                PLUGIN,
                "Configure",
                &p::ConfigureRequest {
                    config,
                    runtime_name: RUNTIME_NAME.into(),
                    runtime_version: env!("CARGO_PKG_VERSION").into(),
                    registration_timeout: millis(cfg.registration_timeout),
                    request_timeout: millis(cfg.request_timeout),
                    nri_version: NRI_VERSION.into(),
                },
                Some(deadline.saturating_duration_since(tokio::time::Instant::now())),
            )
            .await
            .map_err(|e| RegisterError::Configure(e.to_string()))?;
        if answer.events & !EVENT_BITS != 0 {
            return Err(RegisterError::Configure(format!(
                "invalid event mask {:#x}",
                answer.events
            )));
        }
        let failure = answer.failure_policy.unwrap_or_default();
        let plugin = Arc::new(Plugin {
            name,
            idx,
            client,
            mux: mux.clone(),
            events: answer.events,
            policy: Policy {
                fail_request: failure.fail_request,
                keep_connected: failure.keep_connected,
            },
            dropped: AtomicBool::new(false),
        });

        // No CRI call that changes the state runs while the plugin gets the
        // state and joins the others.
        let gate = tokio::time::timeout_at(deadline, self.inner.gate.write())
            .await
            .map_err(|_| late())?;
        let synchronized = tokio::time::timeout_at(deadline, async {
            let snapshot = self.inner.host.snapshot().await?;
            self.synchronize(&plugin, snapshot).await
        });
        let updates = synchronized
            .await
            .map_err(|_| RegisterError::Synchronize("the registration timeout passed".to_string()))?
            .map_err(RegisterError::Synchronize)?;
        {
            let mut table = self.inner.plugins.lock().expect("the plugins");
            table.push(plugin.clone());
            table.sort_by_key(|p| p.id());
        }
        *service.plugin.lock().expect("the plugin") = Some(plugin.clone());
        info!("NRI plugin {} is connected", plugin.id());
        self.watch(&plugin);
        drop(gate);
        // (what the plugin asked for while it synchronized is done once it
        // is one of the plugins, as when it asks later)
        if !updates.is_empty() {
            self.apply(&plugin, updates, Vec::new()).await;
        }
        Ok(plugin)
    }

    /// The text of the configuration of the plugin: `NN-name.conf`, else
    /// `name.conf`; empty without one.
    fn plugin_config(&self, idx: &str, name: &str) -> String {
        let dir = &self.inner.cfg.plugin_config_dir;
        for file in [format!("{idx}-{name}.conf"), format!("{name}.conf")] {
            if let Ok(text) = std::fs::read_to_string(dir.join(&file)) {
                return text;
            }
        }
        String::new()
    }

    /// Take the plugin out of the table when its connection ends.
    fn watch(&self, plugin: &Arc<Plugin>) {
        let inner = self.inner.clone();
        let plugin = plugin.clone();
        tokio::spawn(async move {
            let why = plugin.mux.ended().await;
            if !plugin.dropped.swap(true, Ordering::SeqCst) {
                info!("NRI plugin {} is gone: {why}", plugin.id());
            }
            inner
                .plugins
                .lock()
                .expect("the plugins")
                .retain(|p| !Arc::ptr_eq(p, &plugin));
        });
    }

    /// Drop a plugin that does not answer: its connection is closed and the
    /// calls are not made any more.
    fn drop_plugin(&self, plugin: &Arc<Plugin>, why: &str) {
        if !plugin.dropped.swap(true, Ordering::SeqCst) {
            warn!("NRI plugin {} is dropped: {why}", plugin.id());
        }
        self.inner
            .plugins
            .lock()
            .expect("the plugins")
            .retain(|p| !Arc::ptr_eq(p, plugin));
        plugin.mux.close();
    }

    // ---- synchronization

    /// Send the state to the plugin, in as many messages as it takes, and
    /// give back what it asked to change in its answer.  A message that is
    /// over the limit (that we cannot send, or that the plugin refuses) is
    /// sent in halves.
    async fn synchronize(
        &self,
        plugin: &Plugin,
        state: Snapshot,
    ) -> Result<Vec<p::ContainerUpdate>, String> {
        let (mut pods, mut containers) = (&state.pods[..], &state.containers[..]);
        let (mut pods_each, mut containers_each) = (pods.len(), containers.len());
        loop {
            let (np, nc) = (
                pods.len().min(pods_each),
                containers.len().min(containers_each),
            );
            let more = np < pods.len() || nc < containers.len();
            let request = p::SynchronizeRequest {
                pods: pods[..np].to_vec(),
                containers: containers[..nc].to_vec(),
                more,
            };
            let sent = plugin
                .client
                .call::<_, p::SynchronizeResponse>(
                    PLUGIN,
                    "Synchronize",
                    &request,
                    Some(self.inner.cfg.registration_timeout),
                )
                .await;
            match sent {
                Ok(answer) if more => {
                    if !answer.more || !answer.update.is_empty() {
                        return Err(format!(
                            "{} does not take the state in several messages",
                            plugin.id()
                        ));
                    }
                    (pods, containers) = (&pods[np..], &containers[nc..]);
                }
                Ok(answer) => return Ok(answer.update),
                Err(e) if too_large(&e) => {
                    if np <= 1 && nc <= 1 {
                        return Err(format!("a pod or a container is too large to send: {e}"));
                    }
                    (pods_each, containers_each) = ((np / 2).max(1), (nc / 2).max(1));
                }
                Err(e) => return Err(e.to_string()),
            }
        }
    }

    /// What a plugin asked for outside of a call: merge it, and have the
    /// host do it.  What a plugin asks that conflicts is dropped with a
    /// warning, as is what the host cannot do.
    async fn apply(
        &self,
        plugin: &Plugin,
        updates: Vec<p::ContainerUpdate>,
        evictions: Vec<p::ContainerEviction>,
    ) -> Vec<p::ContainerUpdate> {
        let mut merged = Updates::new(None);
        if let Err(e) = merged.merge(&plugin.id(), &convert::updates(&updates)) {
            warn!("NRI plugin {}: its updates are refused: {e}", plugin.id());
            return updates;
        }
        let evictions = evictions
            .into_iter()
            .map(|e| Eviction {
                container: e.container_id,
                reason: e.reason,
            })
            .collect();
        self.inner
            .host
            .update(&plugin.id(), merged, evictions)
            .await
            .iter()
            .map(convert::update_to)
            .collect()
    }

    // ---- the calls

    /// Call `method` on `plugin` with the protobuf `payload`: the bytes of
    /// its answer, or why the call fails or goes on without it.
    pub(super) async fn ask_raw(
        &self,
        plugin: &Arc<Plugin>,
        method: &str,
        payload: Vec<u8>,
    ) -> Result<Reply<Vec<u8>>, Failure> {
        if plugin.dropped.load(Ordering::SeqCst) {
            return self.lost(plugin, method, "it was dropped".into());
        }
        let sent = plugin
            .client
            .call_raw(
                PLUGIN,
                method,
                payload,
                Some(self.inner.cfg.request_timeout),
            )
            .await;
        match sent {
            Ok(r) => Ok(Reply::Answer(r)),
            Err(CallError::Status(s)) if s.code == Code::Unimplemented => Ok(Reply::Unimplemented),
            Err(CallError::Status(s)) => Err(Failure::Rejected {
                plugin: plugin.id(),
                call: method.into(),
                message: s.message,
            }),
            Err(CallError::TooLarge { len }) => Err(Failure::Local {
                call: method.into(),
                why: format!("the request of {len} bytes is over the limit of a message"),
            }),
            Err(e @ CallError::Timeout(_)) => {
                if plugin.policy.keep_connected {
                    warn!("NRI plugin {}: {method}: {e}", plugin.id());
                } else {
                    self.drop_plugin(plugin, &format!("{method}: {e}"));
                }
                self.lost(plugin, method, e.to_string())
            }
            Err(e) => {
                self.drop_plugin(plugin, &format!("{method}: {e}"));
                self.lost(plugin, method, e.to_string())
            }
        }
    }

    /// [`Adaptation::ask_raw`] with the messages of the call.
    pub(super) async fn ask<Req, Resp>(
        &self,
        plugin: &Arc<Plugin>,
        method: &str,
        request: &Req,
    ) -> Result<Reply<Resp>, Failure>
    where
        Req: Message,
        Resp: Message + Default + 'static,
    {
        Ok(
            match self
                .ask_raw(plugin, method, request.encode_to_vec())
                .await?
            {
                Reply::Answer(bytes) => {
                    // (before the decoding expands the entries, which are
                    // two bytes each on the wire and a hundred in memory)
                    if crowded::<Resp>(&bytes) {
                        return Err(Failure::Rejected {
                            plugin: plugin.id(),
                            call: method.into(),
                            message: format!(
                                "bad answer: more than {MAX_ENTRIES} entries in a list"
                            ),
                        });
                    }
                    Reply::Answer(Resp::decode(bytes.as_slice()).map_err(|e| {
                        Failure::Rejected {
                            plugin: plugin.id(),
                            call: method.into(),
                            message: format!("bad answer: {e}"),
                        }
                    })?)
                }
                Reply::Unimplemented => Reply::Unimplemented,
                Reply::Gone => Reply::Gone,
            },
        )
    }

    /// A plugin that cannot be reached: the call fails when its policy says
    /// so, else it goes on without it.
    fn lost<R>(&self, plugin: &Plugin, call: &str, why: String) -> Result<Reply<R>, Failure> {
        if plugin.policy.fail_request {
            Err(Failure::Lost {
                plugin: plugin.id(),
                call: call.into(),
                why,
            })
        } else {
            Ok(Reply::Gone)
        }
    }

    /// The plugins subscribed to `event`, in the order they are called.
    pub fn subscribers(&self, event: p::Event) -> Vec<Arc<Plugin>> {
        self.plugins()
            .into_iter()
            .filter(|p| p.subscribed(event))
            .collect()
    }

    /// Tell the plugins subscribed to `event` of it, one after the other.
    /// With `strict` the first plugin that fails fails the call and the
    /// others are not told; without, a failure is logged and the others are
    /// told.  A plugin that does not implement the dedicated call gets
    /// `StateChange`.
    pub async fn notify(&self, notice: Notice, strict: bool) -> Result<(), Failure> {
        for plugin in self.subscribers(notice.event) {
            let sent = self.tell(&plugin, &notice).await;
            match sent {
                Ok(()) => {}
                Err(e) if strict => return Err(e),
                Err(e) => warn!("{e}"),
            }
        }
        Ok(())
    }

    pub(super) async fn tell(&self, plugin: &Arc<Plugin>, n: &Notice) -> Result<(), Failure> {
        let (method, request) = n.request();
        if !matches!(
            self.ask_raw(plugin, method, request).await?,
            Reply::Unimplemented
        ) {
            return Ok(());
        }
        self.state_change(plugin, n).await
    }

    /// Tell the plugin of the event with `StateChange`, which a plugin that
    /// has no call of its own for the event takes.
    pub(super) async fn state_change(
        &self,
        plugin: &Arc<Plugin>,
        n: &Notice,
    ) -> Result<(), Failure> {
        debug!("NRI plugin {}: {:?}: StateChange", plugin.id(), n.event);
        let event = p::StateChangeEvent {
            event: n.event as i32,
            pod: n.pod.clone(),
            container: n.container.clone(),
        };
        match self
            .ask::<_, p::Empty>(plugin, "StateChange", &event)
            .await?
        {
            Reply::Unimplemented => Err(Failure::Rejected {
                plugin: plugin.id(),
                call: "StateChange".into(),
                message: "not implemented".into(),
            }),
            _ => Ok(()),
        }
    }

    /// Ask the plugins that validate whether they accept the adjustment of
    /// a container, all at once.  The first that rejects (in the order of
    /// the plugins) fails the creation.
    pub async fn validate(
        &self,
        request: &p::ValidateContainerAdjustmentRequest,
    ) -> Result<(), Failure> {
        let plugins = self.subscribers(p::Event::ValidateContainerAdjustment);
        let asked = plugins.iter().map(|plugin| async move {
            let answer = self
                .ask::<_, p::ValidateContainerAdjustmentResponse>(
                    plugin,
                    "ValidateContainerAdjustment",
                    request,
                )
                .await?;
            Ok::<_, Failure>(match answer {
                Reply::Answer(a) if a.reject => Some((plugin.id(), a.reason)),
                _ => None,
            })
        });
        for answer in futures::future::join_all(asked).await {
            if let Some((plugin, reason)) = answer? {
                return Err(Failure::Rejected {
                    plugin,
                    call: "ValidateContainerAdjustment".into(),
                    message: if reason.is_empty() {
                        "the adjustment was rejected".into()
                    } else {
                        reason
                    },
                });
            }
        }
        Ok(())
    }

    /// Call `method` on `plugin` as a call that fails (the others of
    /// this module go on without a plugin that is lost): for the calls
    /// with an answer the caller reads.
    pub async fn call<Req, Resp>(
        &self,
        plugin: &Arc<Plugin>,
        method: &str,
        request: &Req,
    ) -> Result<Reply<Resp>, Failure>
    where
        Req: Message,
        Resp: Message + Default + 'static,
    {
        self.ask(plugin, method, request).await
    }
}

/// The most entries a message of a plugin has in one list (the fields of
/// one level of it): an entry of a repeated field is two bytes on the wire
/// when it is empty and about a hundred in the decoded message, so a
/// payload of 4 MiB (the most a message has) would be hundreds of
/// megabytes.
const MAX_ENTRIES: usize = 16_384;

/// Where the lists are in a message of a plugin: the fields of a message
/// that hold messages with lists of their own.
struct Shape(&'static [(u64, &'static Shape)]);

const FLAT: Shape = Shape(&[]);
const RESOURCES_OF_UPDATE: Shape = Shape(&[(1, &FLAT)]);
const UPDATE: Shape = Shape(&[(2, &RESOURCES_OF_UPDATE)]);
const UPDATES: Shape = Shape(&[(1, &UPDATE)]);
const LINUX: Shape = Shape(&[(2, &FLAT)]);
const ADJUSTMENT: Shape = Shape(&[(5, &FLAT), (6, &LINUX)]);
const CREATED: Shape = Shape(&[(1, &ADJUSTMENT), (2, &UPDATE)]);

/// The shape of the answer `Resp`.
fn shape_of<Resp: 'static>() -> &'static Shape {
    use std::any::TypeId;
    let id = TypeId::of::<Resp>();
    if id == TypeId::of::<p::CreateContainerResponse>() {
        &CREATED
    } else if id == TypeId::of::<p::StopContainerResponse>()
        || id == TypeId::of::<p::UpdateContainerResponse>()
        || id == TypeId::of::<p::SynchronizeResponse>()
    {
        &UPDATES
    } else {
        &FLAT
    }
}

/// The fields of the protobuf message `bytes`, as (number, payload of a
/// length-delimited one); it ends at the first one that is not well formed
/// (the decoding says why).
fn wire_fields(mut bytes: &[u8]) -> impl Iterator<Item = (u64, Option<&[u8]>)> {
    fn varint(bytes: &mut &[u8]) -> Option<u64> {
        let mut v = 0u64;
        for i in 0..10 {
            let b = *bytes.get(i)?;
            v |= u64::from(b & 0x7f) << (7 * i);
            if b & 0x80 == 0 {
                *bytes = &bytes[i + 1..];
                return Some(v);
            }
        }
        None
    }
    std::iter::from_fn(move || {
        let key = varint(&mut bytes)?;
        let payload = match key & 7 {
            0 => {
                varint(&mut bytes)?;
                None
            }
            1 | 5 => {
                let n = if key & 7 == 1 { 8 } else { 4 };
                bytes = bytes.get(n..)?;
                None
            }
            2 => {
                let n = usize::try_from(varint(&mut bytes)?).ok()?;
                let (payload, rest) = (bytes.get(..n)?, &bytes[n..]);
                bytes = rest;
                Some(payload)
            }
            _ => return None,
        };
        Some((key >> 3, payload))
    })
}

/// Whether `bytes`, a message of the shape `shape`, has more than
/// [`MAX_ENTRIES`] fields in it or in a message of the shape inside it.
fn crowded_in(bytes: &[u8], shape: &Shape) -> bool {
    let mut seen = 0usize;
    for (number, payload) in wire_fields(bytes) {
        seen += 1;
        if seen > MAX_ENTRIES {
            return true;
        }
        let inner = payload.zip(shape.0.iter().find(|(n, _)| *n == number));
        if inner.is_some_and(|(p, (_, shape))| crowded_in(p, shape)) {
            return true;
        }
    }
    false
}

/// [`crowded_in`] for the answer `Resp`.
pub(crate) fn crowded<Resp: 'static>(bytes: &[u8]) -> bool {
    crowded_in(bytes, shape_of::<Resp>())
}

fn too_large(e: &CallError) -> bool {
    match e {
        CallError::TooLarge { .. } => true,
        CallError::Status(s) => s.code == Code::ResourceExhausted,
        _ => false,
    }
}

fn millis(d: Duration) -> i64 {
    i64::try_from(d.as_millis()).unwrap_or(i64::MAX)
}

/// What a call to a plugin came to.
#[derive(Debug)]
pub enum Reply<R> {
    /// The plugin answered.
    Answer(R),
    /// The plugin does not implement the call.
    Unimplemented,
    /// The plugin cannot be reached and the call goes on without it.
    Gone,
}

/// An event of the lifecycle of a pod or a container that plugins are told
/// of and that gets no answer they decide by.
#[derive(Debug, Clone)]
pub struct Notice {
    pub event: p::Event,
    pub pod: Option<p::PodSandbox>,
    pub container: Option<p::Container>,
}

impl Notice {
    pub fn pod(event: p::Event, pod: p::PodSandbox) -> Notice {
        Notice {
            event,
            pod: Some(pod),
            container: None,
        }
    }

    pub fn container(event: p::Event, pod: p::PodSandbox, container: p::Container) -> Notice {
        Notice {
            event,
            pod: Some(pod),
            container: Some(container),
        }
    }

    /// The dedicated call of the event and its request.
    fn request(&self) -> (&'static str, Vec<u8>) {
        let (pod, container) = (self.pod.clone(), self.container.clone());
        use p::Event::*;
        match self.event {
            RunPodSandbox => (
                "RunPodSandbox",
                p::RunPodSandboxRequest { pod }.encode_to_vec(),
            ),
            StopPodSandbox => (
                "StopPodSandbox",
                p::StopPodSandboxRequest { pod }.encode_to_vec(),
            ),
            StopContainer => (
                "StopContainer",
                p::StopContainerRequest { pod, container }.encode_to_vec(),
            ),
            RemovePodSandbox => (
                "RemovePodSandbox",
                p::RemovePodSandboxRequest { pod }.encode_to_vec(),
            ),
            PostUpdatePodSandbox => (
                "PostUpdatePodSandbox",
                p::PostUpdatePodSandboxRequest { pod }.encode_to_vec(),
            ),
            PostCreateContainer => (
                "PostCreateContainer",
                p::PostCreateContainerRequest { pod, container }.encode_to_vec(),
            ),
            StartContainer => (
                "StartContainer",
                p::StartContainerRequest { pod, container }.encode_to_vec(),
            ),
            PostStartContainer => (
                "PostStartContainer",
                p::PostStartContainerRequest { pod, container }.encode_to_vec(),
            ),
            PostUpdateContainer => (
                "PostUpdateContainer",
                p::PostUpdateContainerRequest { pod, container }.encode_to_vec(),
            ),
            RemoveContainer => (
                "RemoveContainer",
                p::RemoveContainerRequest { pod, container }.encode_to_vec(),
            ),
            // (the others have calls of their own with an answer: a notice
            // of them is the generic one)
            other => (
                "StateChange",
                p::StateChangeEvent {
                    event: other as i32,
                    pod,
                    container,
                }
                .encode_to_vec(),
            ),
        }
    }
}

/// The plugin's claim on its `idx-name` while it registers: two plugins
/// cannot register under one.
struct Claim<'a> {
    inner: &'a Inner,
    id: String,
}

impl<'a> Claim<'a> {
    fn new(inner: &'a Inner, id: &str) -> Result<Claim<'a>, RegisterError> {
        let table = inner.plugins.lock().expect("the plugins");
        let mut registering = inner.registering.lock().expect("the registrations");
        if table.iter().any(|p| p.id() == id) || registering.iter().any(|r| r == id) {
            return Err(RegisterError::Duplicate(id.to_string()));
        }
        registering.push(id.to_string());
        Ok(Claim {
            inner,
            id: id.to_string(),
        })
    }
}

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        self.inner
            .registering
            .lock()
            .expect("the registrations")
            .retain(|r| *r != self.id);
    }
}

/// What a plugin registered as (its name and index), or why it cannot.
type Registration = Result<(String, String), String>;

/// The `Runtime` service a plugin calls on its connection.
struct Runtime {
    adaptation: std::sync::Weak<Inner>,
    named: Option<Named>,
    registered: Mutex<Option<oneshot::Sender<Registration>>>,
    /// Set when the plugin is one of the plugins.
    plugin: Mutex<Option<Arc<Plugin>>>,
}

impl Handler for Runtime {
    fn call(&self, call: Call) -> BoxFuture<'_, Answer> {
        Box::pin(async move {
            if call.service != RUNTIME {
                return Err(Status::new(
                    Code::Unimplemented,
                    format!("no service {}", call.service),
                ));
            }
            match call.method.as_str() {
                "RegisterPlugin" => self.register_plugin(&call.payload),
                "UpdateContainers" => self.update_containers(&call.payload).await,
                other => Err(Status::new(
                    Code::Unimplemented,
                    format!("no method {other}"),
                )),
            }
        })
    }
}

impl Runtime {
    fn register_plugin(&self, payload: &[u8]) -> Answer {
        let r = p::RegisterPluginRequest::decode(payload)
            .map_err(|e| Status::new(Code::InvalidArgument, e.to_string()))?;
        let mut sender = self.registered.lock().expect("the registration");
        let Some(tx) = sender.take() else {
            return Err(Status::new(
                Code::AlreadyExists,
                "the plugin is registered already",
            ));
        };
        // (what is wrong ends the registration at once, with the reason)
        let named = check_index(&r.plugin_idx)
            .and_then(|()| check_name(&r.plugin_name))
            .and_then(|()| match &self.named {
                Some(n) if n.index != r.plugin_idx || n.name != r.plugin_name => Err(format!(
                    "the plugin is {}-{}, it registers as {}-{}",
                    n.index, n.name, r.plugin_idx, r.plugin_name
                )),
                _ => Ok(()),
            });
        match named {
            Ok(()) => {
                let _ = tx.send(Ok((r.plugin_name, r.plugin_idx)));
                Ok(p::Empty::default().encode_to_vec())
            }
            Err(why) => {
                let _ = tx.send(Err(why.clone()));
                Err(Status::new(Code::InvalidArgument, why))
            }
        }
    }

    async fn update_containers(&self, payload: &[u8]) -> Answer {
        if crowded_in(payload, &UPDATES) {
            return Err(Status::new(
                Code::InvalidArgument,
                format!("more than {MAX_ENTRIES} entries in a list"),
            ));
        }
        let r = p::UpdateContainersRequest::decode(payload)
            .map_err(|e| Status::new(Code::InvalidArgument, e.to_string()))?;
        let plugin = self.plugin.lock().expect("the plugin").clone();
        let (Some(plugin), Some(inner)) = (plugin, self.adaptation.upgrade()) else {
            return Err(Status::new(
                Code::FailedPrecondition,
                "the plugin is not synchronized yet",
            ));
        };
        let adaptation = Adaptation { inner };
        let failed = adaptation.apply(&plugin, r.update, r.evict).await;
        Ok(p::UpdateContainersResponse { failed }.encode_to_vec())
    }
}

/// The owners and names of the plugins that were consulted, for the
/// validators.
pub fn consulted(plugins: &[Arc<Plugin>]) -> Vec<p::PluginInstance> {
    plugins.iter().map(|p| p.instance()).collect::<Vec<_>>()
}

impl Plugin {
    fn instance(&self) -> p::PluginInstance {
        p::PluginInstance {
            name: self.name.clone(),
            index: self.idx.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn created(adjust: p::ContainerAdjustment) -> Vec<u8> {
        p::CreateContainerResponse {
            adjust: Some(adjust),
            ..Default::default()
        }
        .encode_to_vec()
    }

    #[test]
    fn a_list_of_entries_that_expands_in_memory_is_counted_before_it_is_decoded() {
        let mounts = |n: usize| p::ContainerAdjustment {
            mounts: vec![p::Mount::default(); n],
            ..Default::default()
        };
        let devices = |n: usize| p::ContainerAdjustment {
            linux: Some(p::LinuxContainerAdjustment {
                devices: vec![p::LinuxDevice::default(); n],
                ..Default::default()
            }),
            ..Default::default()
        };
        // (an empty entry is two bytes on the wire)
        assert_eq!(created(mounts(3)).len(), 2 + 3 * 2);
        for adjust in [mounts as fn(usize) -> _, devices] {
            assert!(!crowded::<p::CreateContainerResponse>(&created(adjust(
                MAX_ENTRIES
            ))));
            assert!(crowded::<p::CreateContainerResponse>(&created(adjust(
                MAX_ENTRIES + 1
            ))));
        }
        // the updates of other containers, in the answer and in the others
        let updates = |n: usize| p::CreateContainerResponse {
            update: vec![p::ContainerUpdate::default(); n],
            ..Default::default()
        };
        assert!(!crowded::<p::CreateContainerResponse>(
            &updates(MAX_ENTRIES).encode_to_vec()
        ));
        assert!(crowded::<p::CreateContainerResponse>(
            &updates(MAX_ENTRIES + 1).encode_to_vec()
        ));
        let stop = |n: usize| p::StopContainerResponse {
            update: vec![p::ContainerUpdate::default(); n],
        };
        assert!(crowded::<p::StopContainerResponse>(
            &stop(MAX_ENTRIES + 1).encode_to_vec()
        ));
        assert!(!crowded::<p::StopContainerResponse>(
            &stop(MAX_ENTRIES).encode_to_vec()
        ));
        let request = p::UpdateContainersRequest {
            update: vec![p::ContainerUpdate::default(); MAX_ENTRIES + 1],
            ..Default::default()
        };
        assert!(crowded_in(&request.encode_to_vec(), &UPDATES));
        // an answer of the kind that has no lists is not looked into
        assert!(!crowded::<p::Empty>(&created(mounts(MAX_ENTRIES + 1))));
        // and a message that is not well formed is the decoder's to refuse
        assert!(!crowded::<p::CreateContainerResponse>(&[0x0a, 0xff, 0xff]));
        assert!(!crowded::<p::CreateContainerResponse>(&[0x07]));
    }
}
