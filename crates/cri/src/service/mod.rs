// SPDX-License-Identifier: Apache-2.0
//! The CRI services: each RPC is a mapping to calls of `Engine`.

pub(crate) mod convert;
pub(crate) mod cputune;
pub use convert::host_name;
use velarx_base::sync::Locked;
mod creation;
mod image;
mod runtime;

use crate::engine::{Engine, EngineError, Followed};
use crate::stream::Sessions;
use std::sync::{Arc, Mutex};
use tonic::Status;

pub use convert::run_state;

/// The version of the CRI API this implements.
pub const CRI_API_VERSION: &str = "v1";
/// The version the kubelet is told (`VersionResponse.version`).
pub const KUBE_RUNTIME_API: &str = "0.1.0";

/// What the engine has of the runtime handlers (by name; the default
/// runtime is also under the empty name) and the workloads of the node.
pub(crate) struct Handlers {
    pub(crate) by_name:
        std::collections::HashMap<String, velarx_proto::engine::RuntimeHandlerSupport>,
    pub(crate) workloads: Vec<velarx_proto::engine::Workload>,
}

pub struct Cri<E: Engine> {
    pub(crate) engine: Arc<E>,
    pub(crate) streams: Arc<Sessions>,
    /// `host:port` the streaming server listens on
    pub(crate) stream_addr: String,
    /// The streaming server speaks TLS
    pub(crate) stream_tls: bool,
    /// The network of the pods, as the engine names it (`cni:`, `cni:NAME`);
    /// empty: the engine's default
    pub(crate) pod_network: String,
    /// The image of the infra container of every sandbox (containerd's
    /// `sandbox_image`); empty: the engine's `infra_image`
    pub(crate) sandbox_image: String,
    /// The patterns of the images the kubelet's garbage collection leaves
    /// (`--pinned-image`)
    pub(crate) pinned_images: Vec<String>,
    /// How the images of the pods are pulled and run (`--lazy`)
    pub(crate) lazy: velarx_proto::lazy::LazyPolicy,
    /// The credentials the sandbox image is pulled with when it is missing
    /// (`--sandbox-image-auth-file`)
    pub(crate) sandbox_image_access: Option<velarx_registry::auth::RegistryAccess>,
    /// The groups of pod metrics `ListPodSandboxMetrics` and
    /// `ListMetricDescriptors` give (`--included-pod-metrics`); none: all
    pub(crate) included_pod_metrics: Vec<String>,
    /// How long after the network was last ready a network that is not ready
    /// is still reported ready (`--cni-status-grace-period`)
    pub(crate) cni_grace: std::time::Duration,
    /// When `Status` last saw the network ready
    pub(crate) network_ready_at: Mutex<Option<std::time::Instant>>,
    /// The patterns of the keys of the pod annotations that reach the
    /// annotations of its containers (`--allowed-annotation`)
    pub(crate) allowed_annotations: Vec<String>,
    /// The host paths of bind mounts that are refused when they are absent
    /// (`--absent-mount-source-to-reject`); any other absent one is made
    pub(crate) absent_mount_sources_to_reject: Vec<String>,
    /// A pod on the host network and its containers have no SELinux label
    /// (`--hostnetwork-disable-selinux`)
    pub(crate) hostnetwork_disable_selinux: bool,
    /// The block IO classes of the node (`--blockio-config`)
    pub(crate) blockio_classes: crate::blockio::Classes,
    /// The groups of resctrl a pod may name as its RDT class (`--rdt-class`)
    pub(crate) rdt_classes: Vec<String>,
    /// The pod CIDR the kubelet gave with `UpdateRuntimeConfig`: the subnets
    /// (one for each address family) of the pods of this node
    pub(crate) pod_cidr: Mutex<Vec<String>>,
    /// What the engine has of each runtime handler (its settings in
    /// `[runtimes]`) and the workloads of the node, once asked
    pub(crate) handlers: tokio::sync::OnceCell<Handlers>,
    /// The cgroup controllers of the containers of the engine, once asked
    pub(crate) controllers: tokio::sync::OnceCell<Vec<String>>,
    /// The infra image of the engine (its configuration), once asked
    pub(crate) engine_infra_image: tokio::sync::OnceCell<String>,
    /// The containers being made, or made for a request that ended before it
    /// was answered
    pub(crate) creations: Arc<creation::Creations>,
    /// NRI, when it is on
    pub(crate) nri: Option<Arc<crate::nri::Nri>>,
    /// The metrics, when they are served
    pub(crate) metrics: Option<Arc<crate::metrics::Metrics>>,
}

impl<E: Engine> Cri<E> {
    pub fn new(engine: Arc<E>, streams: Arc<Sessions>, stream_addr: String) -> Self {
        Self {
            engine,
            streams,
            stream_addr,
            stream_tls: false,
            pod_network: String::new(),
            sandbox_image: String::new(),
            pinned_images: Vec::new(),
            lazy: Default::default(),
            sandbox_image_access: None,
            included_pod_metrics: Vec::new(),
            cni_grace: std::time::Duration::ZERO,
            network_ready_at: Mutex::new(None),
            allowed_annotations: Vec::new(),
            absent_mount_sources_to_reject: Vec::new(),
            hostnetwork_disable_selinux: false,
            blockio_classes: Default::default(),
            rdt_classes: Vec::new(),
            pod_cidr: Mutex::default(),
            handlers: tokio::sync::OnceCell::new(),
            controllers: tokio::sync::OnceCell::new(),
            engine_infra_image: tokio::sync::OnceCell::new(),
            creations: Default::default(),
            nri: None,
            metrics: None,
        }
    }

    /// Count the pulls and the events of the containers in `metrics`.
    pub fn with_metrics(mut self, metrics: Arc<crate::metrics::Metrics>) -> Self {
        self.metrics = Some(metrics);
        self
    }

    /// Whether the cgroups the engine makes for the containers have the
    /// controller `name` (the engine's are asked once).
    pub(crate) async fn has_controller(&self, name: &str) -> Result<bool, tonic::Status> {
        let list = self
            .controllers
            .get_or_try_init(|| async {
                self.engine
                    .version()
                    .await
                    .map(|v| v.cgroup_controllers)
                    .map_err(status)
            })
            .await?;
        Ok(list.iter().any(|c| c == name))
    }

    /// What the engine has of the runtime handlers and the workloads.
    pub(crate) async fn handlers(&self) -> Result<&Handlers, tonic::Status> {
        self.handlers
            .get_or_try_init(|| async {
                let v = self.engine.version().await.map_err(status)?;
                let mut by_name = std::collections::HashMap::new();
                for h in v.handler_support {
                    if h.name == v.oci_runtime {
                        by_name.insert(String::new(), h.clone());
                    }
                    by_name.insert(h.name.clone(), h);
                }
                Ok::<_, tonic::Status>(Handlers {
                    by_name,
                    workloads: v.workloads,
                })
            })
            .await
    }

    /// Whether `handler` names the engine's default runtime (true) or another
    /// runtime of its `[runtimes]` (false); the empty name is the default
    /// handler.  A name the engine does not have is `InvalidArgument`.
    pub(crate) async fn known_handler(&self, handler: &str) -> Result<bool, tonic::Status> {
        if handler.is_empty() {
            return Ok(false);
        }
        let v = self.engine.version().await.map_err(status)?;
        if handler == v.oci_runtime {
            return Ok(true);
        }
        if v.oci_runtimes.iter().any(|n| n == handler) {
            return Ok(false);
        }
        Err(tonic::Status::invalid_argument(format!(
            "unknown runtime handler {handler:?}: the engine has {}",
            std::iter::once(&v.oci_runtime)
                .chain(&v.oci_runtimes)
                .map(|n| n.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        )))
    }

    /// The patterns of the pod annotations that go to the containers of a
    /// pod of the runtime handler `handler`: the node's and the handler's,
    /// and those of the workload of the pod with the annotations `pod`.
    pub(crate) async fn allowed_annotations_of(
        &self,
        handler: &str,
        pod: &std::collections::BTreeMap<String, String>,
    ) -> Result<Vec<String>, tonic::Status> {
        let h = self.handlers().await?;
        let mut patterns = self.allowed_annotations.clone();
        if let Some(support) = h.by_name.get(handler) {
            patterns.extend(support.allowed_annotations.iter().cloned());
        }
        if let Some(w) = cputune::workload_of(&h.workloads, pod) {
            patterns.extend(w.allowed_annotations.iter().cloned());
        }
        Ok(patterns)
    }

    /// The pods are on the network NETWORK of the engine (`cni:` or
    /// `cni:NAME` for CNI, whose configurations and plugins are the engine's).
    pub fn with_pod_network(mut self, network: &str) -> Self {
        self.pod_network = network.to_string();
        self
    }

    /// Every sandbox is made with the infra image IMAGE (the engine pulls it
    /// when it is missing).
    pub fn with_sandbox_image(mut self, image: &str) -> Self {
        self.sandbox_image = image.to_string();
        self
    }

    /// The groups of resctrl a pod or a container may name as its RDT class.
    pub fn with_rdt_classes(mut self, classes: Vec<String>) -> Self {
        self.rdt_classes = classes;
        self
    }

    /// The block IO classes a pod or a container can name.
    pub fn with_blockio_classes(mut self, classes: crate::blockio::Classes) -> Self {
        self.blockio_classes = classes;
        self
    }

    /// A pod on the host network runs without an SELinux label, its
    /// containers too (CRI-O's `hostnetwork_disable_selinux`).
    pub fn with_hostnetwork_disable_selinux(mut self) -> Self {
        self.hostnetwork_disable_selinux = true;
        self
    }

    /// A bind mount whose host path is one of `paths` and is absent is
    /// refused; any other absent source is made as a directory (CRI-O's
    /// `absent_mount_sources_to_reject`).
    pub fn with_absent_mount_sources_to_reject(mut self, paths: Vec<String>) -> Self {
        // (as the mounts name them: no `/` at the end)
        self.absent_mount_sources_to_reject = paths
            .into_iter()
            .map(|p| match p.trim_end_matches('/') {
                "" => "/".to_string(),
                p => p.to_string(),
            })
            .collect();
        self
    }

    /// The annotations of a pod whose key matches one of PATTERNS are given
    /// to its containers (CRI-O's `allowed_annotations`, for the whole node).
    pub fn with_allowed_annotations(mut self, patterns: Vec<String>) -> Self {
        self.allowed_annotations = patterns;
        self
    }

    /// The sandbox image is pulled with ACCESS when it is missing.
    pub fn with_sandbox_image_access(
        mut self,
        access: velarx_registry::auth::RegistryAccess,
    ) -> Self {
        self.sandbox_image_access = Some(access);
        self
    }

    /// A network that stops being ready is still reported ready for GRACE.
    pub fn with_cni_status_grace_period(mut self, grace: std::time::Duration) -> Self {
        self.cni_grace = grace;
        self
    }

    /// Only the metrics of the GROUPS (CRI-O's `included_pod_metrics`: `cpu`,
    /// `memory`, `network`, `disk`, `diskIO`, `process`, `oom`, `hugetlb`,
    /// `pressure`, `spec`, ...) are given as pod metrics.
    pub fn with_included_pod_metrics(mut self, groups: Vec<String>) -> Self {
        self.included_pod_metrics = groups;
        self
    }

    /// The streaming server speaks TLS: the URLs of the sessions are
    /// `https`.
    pub fn with_stream_tls(mut self) -> Self {
        self.stream_tls = true;
        self
    }

    /// The URL of the session TOKEN of KIND (`exec`, `attach`,
    /// `portforward`) on the streaming server.
    pub(crate) fn stream_url(&self, kind: &str, token: &str) -> String {
        let scheme = if self.stream_tls { "https" } else { "http" };
        format!("{scheme}://{}/{kind}/{token}", self.stream_addr)
    }

    /// The images of the pods are pulled as `policy` says when they can be,
    /// and their containers run on a pull in progress.
    pub fn with_lazy(mut self, policy: velarx_proto::lazy::LazyPolicy) -> Self {
        self.lazy = policy;
        self
    }

    /// The images whose name or id matches one of PATTERNS are pinned: the
    /// kubelet's garbage collection leaves them.
    pub fn with_pinned_images(mut self, patterns: Vec<String>) -> Self {
        self.pinned_images = patterns;
        self
    }

    /// The plugins of NRI follow the pods and containers of this CRI.
    pub fn with_nri(mut self, nri: crate::nri::Adaptation) -> Self {
        self.nri = Some(Arc::new(crate::nri::Nri::new(nri)));
        self
    }

    /// What NRI must not tell its plugins twice, from the engine (call it
    /// once when the frontend starts).
    pub async fn seed_nri(&self) -> Result<(), crate::engine::EngineError> {
        match &self.nri {
            Some(nri) => nri.seed(self.engine.as_ref()).await,
            None => Ok(()),
        }
    }

    /// Follow the events of the engine, when NRI is on or the metrics are
    /// served: the plugins of NRI are told that a container stopped when it
    /// ends on its own, as the engine says, not only when the kubelet stops
    /// it; the metrics count what happens to the containers.  Runs until the
    /// process ends.
    pub fn watch_events(self: &Arc<Self>) {
        if self.nri.is_none() && self.metrics.is_none() {
            return;
        }
        let (nri, metrics) = (self.nri.clone(), self.metrics.clone());
        let engine = self.engine.clone();
        tokio::spawn(async move {
            loop {
                match engine.events().await {
                    Ok(mut events) => {
                        while let Some(followed) = events.recv().await {
                            let ev = match followed {
                                Followed::Event(ev) => ev,
                                Followed::Missed(n) => {
                                    if let Some(m) = &metrics {
                                        m.events_missed(n);
                                    }
                                    continue;
                                }
                            };
                            if ev.object != "container"
                                || !crate::meta::is_kind(&ev.attributes, "container")
                            {
                                continue;
                            }
                            if let Some(m) = &metrics {
                                count_event(m, &ev);
                            }
                            let Some(nri) = nri.clone().filter(|_| ev.action == "died") else {
                                continue;
                            };
                            let engine = engine.clone();
                            tokio::spawn(async move {
                                let _held = nri.adaptation.hold().await;
                                nri.container_stopped(engine.as_ref(), &ev.container_id)
                                    .await;
                            });
                        }
                    }
                    Err(e) => tracing::warn!("the events of the engine: {e}"),
                }
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            }
        });
    }

    pub(crate) fn pod_cidr(&self) -> Vec<String> {
        self.pod_cidr.locked().clone()
    }

    /// Whether the network of the pods can be used: a CNI network needs a
    /// configuration whose plugins say they are ready (STATUS; the kubelet
    /// makes the node not ready until then).
    pub(crate) async fn network_ready(&self) -> Result<(), String> {
        if !self.pod_network.starts_with("cni:") {
            return Ok(());
        }
        match self.engine.network_status(&self.pod_network).await {
            Ok(s) if s.ready => Ok(()),
            Ok(s) => Err(s.message),
            Err(e) => Err(e.to_string()),
        }
    }

    pub fn runtime_server(
        self: &Arc<Self>,
    ) -> crate::api::runtime_service_server::RuntimeServiceServer<Self> {
        crate::api::runtime_service_server::RuntimeServiceServer::from_arc(self.clone())
            .max_decoding_message_size(16 << 20)
            .max_encoding_message_size(16 << 20)
    }

    pub fn image_server(
        self: &Arc<Self>,
    ) -> crate::api::image_service_server::ImageServiceServer<Self> {
        crate::api::image_service_server::ImageServiceServer::from_arc(self.clone())
            .max_decoding_message_size(16 << 20)
            .max_encoding_message_size(16 << 20)
    }
}

impl From<crate::meta::MetaError> for Status {
    fn from(e: crate::meta::MetaError) -> Status {
        Status::internal(e.to_string())
    }
}

/// What the event `ev` of a container of the CRI counts in `m`.
fn count_event(m: &crate::metrics::Metrics, ev: &crate::engine::EngineEvent) {
    match ev.action.as_str() {
        "died" if ev.attributes.get("oomKilled").is_some_and(|v| v == "true") => {
            tracing::info!(
                "the kernel killed the container {} for lack of memory",
                ev.name
            );
            m.oom_killed(&ev.name)
        }
        "seccomp_notified" => {
            let (Some(syscall), Some(times)) = (
                ev.attributes.get("syscall"),
                ev.attributes.get("times").and_then(|t| t.parse().ok()),
            ) else {
                return;
            };
            tracing::info!(
                "the seccomp notifier of the container {} answered {syscall}: {times} time(s)",
                ev.name
            );
            m.seccomp_notified(&ev.name, syscall, times)
        }
        "monitor_lost" => {
            tracing::warn!(
                "the monitor of the container {} is gone while it runs",
                ev.name
            );
            m.monitor_lost(&ev.name)
        }
        "remove" => m.forget(&ev.name),
        _ => {}
    }
}

pub(crate) fn status(e: EngineError) -> Status {
    match e {
        EngineError::NotFound(m) => Status::not_found(m),
        EngineError::Conflict(m) => Status::already_exists(m),
        EngineError::Invalid(m) => Status::invalid_argument(m),
        EngineError::Unsupported(m) => Status::unimplemented(format!("velarx: {m}")),
        EngineError::Precondition(m) | EngineError::NotLazy(m) => Status::failed_precondition(m),
        EngineError::Denied(m) => Status::permission_denied(m),
        EngineError::Unauthenticated(m) => Status::unauthenticated(m),
        EngineError::Exhausted(m) => Status::resource_exhausted(m),
        EngineError::Unavailable(m) => Status::unavailable(m),
        EngineError::DataLoss(m) => Status::data_loss(m),
        EngineError::DeadlineExceeded(m) => Status::deadline_exceeded(m),
        EngineError::Changed(m) => Status::aborted(m),
        EngineError::Other(m) => Status::internal(m),
    }
}

pub(crate) type Stream<T> =
    std::pin::Pin<Box<dyn futures::Stream<Item = Result<T, Status>> + Send + 'static>>;

/// A stream of one answer.
pub(crate) fn once<T: Send + 'static>(v: T) -> Stream<T> {
    Box::pin(futures::stream::once(async move { Ok(v) }))
}
