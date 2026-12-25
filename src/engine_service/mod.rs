// SPDX-License-Identifier: Apache-2.0
//! The engine as a varlink service: `org.velarx.Engine` on `engine.sock`
//! (`velarx varlink`).
//!
//! The service is what the frontends call (the REST API,
//! later the CRI): one method decodes its arguments, runs the operation of
//! the services that the command line and the API server already use, and
//! encodes the answer.  The types and the client side are in
//! [`velarx_proto::engine`]; the definition file generated from them is
//! `interfaces/org.velarx.Engine.varlink` (a test keeps it current).
//!
//! The zlink servers are not `Send`, so the connections are served by a
//! thread of their own (a runtime that runs one thread and a `LocalSet`);
//! the work of a call runs on the runtime of the engine (`Engine::run`),
//! and the thread only reads and writes sockets.
//!
//! * Who may connect: `SO_PEERCRED` of every connection is checked (the
//!   user of the engine and root; the socket's mode decides for root's
//!   engine).  Whoever may connect can do what a client of the API can do.
//! * Documents: the replies shaped for podman are `object`s in the JSON.
//!   A small one is in the reply, a large one is the content of a pipe
//!   (`document_of_bytes`).

use crate::api::podman::error::{ApiError, Kind as ErrorKind};
use crate::api::podman::stream::{JsonLines, PipeSink};
use crate::api::podman::{self, ContainerListQuery, Filters};
use crate::api::AppState;
use serde_json::Value;
use std::collections::BTreeMap;
use std::future::Future;
use std::io;
use std::os::fd::OwnedFd;
use std::sync::Arc;
use tracing::{debug, warn};
use velarx_base::sync::Locked;
use velarx_content::activation::{self, Activity, IdleExit};
use velarx_core::services::build::front;
use velarx_proto::build::MAX_FRAME;
use velarx_proto::buildspec::{
    BuildClient, BuildContextKind, BuildContextSpec, BuildEntitlement, BuildEvent, BuildEventKind,
    BuildFlags, BuildOutput, BuildOutputKind, BuildPair, BuildPull, BuildSecretKind,
    BuildSecretSpec, BuildSpec, BuildStream, SbomFlags,
};
use velarx_proto::buildwork::{
    BuildHeld, ChangesOpened, DigestAlgorithm, LayerCommit, MaybeImage, Qualified, UrlFetched,
    MAX_LAYER_COMMIT,
};
use velarx_proto::descriptors::Descriptors;
use velarx_proto::engine::{
    Ack, ArtifactAddSpec, AttachOptions, ChangeKind, Changed, Changes, CheckpointFlags,
    CheckpointShared, Checkpointed, CniStatus, CommitSpec, Compression, Condition,
    ContainerCreated, ContainerRequested, ContainersPruned, DiffType, Document, EngineError,
    FileChange, Filter, Id, ImageDocumented, ImportSpec, InfoReply, InstanceSpec, LayerCompression,
    LogOptions, LoginReply, ManifestArtifactSpec, ManifestFormat, Mounted, MountedList, Names,
    NetworkRemoved, NotLazyLayer, PathStat, PlatformSpec, PodLogOptions, PodRan, PodRemoved,
    Preview, Processes, PullPolicy, PullSpec, PushSpec, Removed, RemovedContainer, Restarted,
    RestoreFlags, Restored, RuntimeInfo, SearchHit, SearchHits, SessionOpened, SessionPhase,
    SessionReply, SessionStreams, StartedAttached, Stopped, StorageUsage, Stream, SystemdSpec,
    Units, UpdateBlockIo, UpdateDevice, UpdateHealth, UpdateSpec, VolumeRemoved, Waited,
    MAX_CONTAINER_SPEC, MAX_FILTERS, MAX_POD_SPEC,
};
use velarx_proto::health::{
    Health, HealthResult, HealthStatus, Healthcheck, OnFailure, StartupHealthcheck,
};
use velarx_proto::lazy::LazyPolicy;
use velarx_proto::pod::{
    IdMapping, PodAction, PodDeviceLimit, PodDnsConfig, PodExitPolicy, PodPortMapping,
    PodResources, PodSecurityContext, PodSpec, PodUsage, RestartPolicy,
};
use velarx_proto::pod::{Pressure, Psi, PsiData};
use velarx_proto::request as req;
use velarx_proto::retry::Retry;
use velarx_proto::system::{
    CgroupManager, CheckAction, CheckProblem, CheckRemovedContainer, CheckReport, CheckSpec,
    Collected, ComponentHealth, ComponentStatus, ContainerUsage, CpuUtilization,
    DiskUsageInspected, DiskUsageRecord, GcReport, HealthReport, HostRecord, HostTool, ImageUsage,
    OciRuntimeRecord, PrunedVolume, RuntimePath, StoreRecord, StoreUsage, SubnetPool,
    SystemChecked, SystemInspected, SystemPruneReport, SystemPruned, SystemRecord, SystemdRecord,
    VersionInspected, VersionRecord, VolumeUsage,
};
use velarx_proto::transfer::{NotLazy, Placed};
use velarx_proto::wait::WaitCondition;
use velarx_proto::workload::{
    ArtifactInspected, ArtifactListed, ArtifactRecord, BuildPruned, BySource, CheckpointState,
    Committed, ComposefsLayer, ContainerInspected, ContainerInterface, ContainerListed,
    ContainerMetrics, ContainerMount, ContainerNetwork, ContainerPaths, ContainerPort,
    ContainerRecord, CriuStatistics, DeviceLimit, DeviceNode, DeviceSpec, Event as EventRecord,
    EventKind, EventListed, ExecInspected, ExecRecord, ExecSpec, HealthChecked, HostSettings,
    HugepageLimit, ImageCompleted, ImageConfigRecord, ImageHealthcheck, ImageHistoryEntry,
    ImageHistoryListed, ImageInspected, ImageListed, ImageMounted, ImagePlatform, ImagePruneListed,
    ImageRecord, ImageRemoved, ImageTreeChild, ImageTreeInspected, ImageTreeLayer, ImageTreeRecord,
    ImagesRemoved, InterfaceStats, LeaseRange, LogStream, ManifestDescriptor, ManifestInstance,
    ManifestListRecord, ManifestRemoved, MetricDescriptor, MetricDescriptorListed, MetricSample,
    MountKind, NetworkCreated, NetworkInspected, NetworkListed, NetworkMember, NetworkRecord,
    NetworkRoute, NetworkSpec, NetworkSubnet, PodInspected, PodListed, PodLogLine, PodLogListed,
    PodMember, PodMetrics, PodMetricsListed, PodRecord, PodStatus, ProcessConfig, ProcessUser,
    Pruned, PrunedImage, PullState, Pulled, PulledImage, PullingAnswer, PullsListed, Pushed,
    PushedImage, PushedTag, Reclaimed, RegistryDigested, RemoteImage, Resources, RunState, Scopes,
    SecretInspected, SecretListed, SecretRecord, StatsListed, StatsRecord, TransferProgress,
    TransferStats, TransferStatus, Ulimit, VolumeInspected, VolumeListed, VolumeRecord, VolumeSpec,
    VolumesPruned,
};
use velarx_proto::{DIGEST, INLINE_MAX, PROTO};

mod builds;
mod containers;
mod convert;
mod exec;
mod holds;
mod images;
mod leases;
mod manifests;
mod networks;
mod pipes;
mod pods;
mod secrets;
mod service;
mod sessions;
mod system;
mod volumes;

pub(crate) use convert::api_error;
use convert::*;
use holds::*;
pub use holds::{take_hold_fds, Holds, HoldsInner, HOLD_FDS_ENV};
use leases::*;
use pipes::*;
pub use sessions::Sessions;
use sessions::*;

/// The service of one engine process.
#[derive(Clone)]
pub struct Engine {
    state: Arc<AppState>,
    holds: Holds,
    /// Where the work of the calls runs
    runtime: tokio::runtime::Handle,
    /// The calls that change something and are in progress
    calls: Arc<Mutating>,
    /// The pauses that end by themselves
    leases: Arc<PauseLeases>,
    /// The attach and exec sessions in progress
    sessions: Arc<Sessions>,
    /// The engine of one command, served from its process for the length of
    /// the command: what a service keeps in its memory goes with it
    in_process: bool,
}

/// The calls in progress that change something: a restart waits for them
/// (the reads and the waits end with their connection).
#[derive(Default)]
pub struct Mutating {
    count: std::sync::atomic::AtomicUsize,
    /// Why new calls are refused (0: they are not)
    refusing: std::sync::atomic::AtomicU8,
    done: tokio::sync::Notify,
}

/// Why the engine takes no more calls that change something.
#[derive(Clone, Copy)]
enum Refusing {
    Restart = 1,
    Stop = 2,
}

/// A call that changes something, counted while it lives (and the engine
/// busy: it does not leave idle while the work of a call whose client went
/// away goes on).
pub struct Mutation {
    state: Arc<Mutating>,
    /// Held for the life of the call, never read.
    _busy: Option<activation::Busy>,
}

impl Mutation {
    /// The call counted once more, for the part of it that sends the reply:
    /// the engine does not stop before the reply is written (the service
    /// thread ends the poll that writes it first).
    fn also(&self) -> Mutation {
        self.state
            .count
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Mutation {
            state: self.state.clone(),
            _busy: None,
        }
    }
}

impl Drop for Mutation {
    fn drop(&mut self) {
        if self
            .state
            .count
            .fetch_sub(1, std::sync::atomic::Ordering::SeqCst)
            == 1
        {
            self.state.done.notify_waiters();
        }
    }
}

impl Mutating {
    /// Count a call that changes something, unless the engine is about to
    /// restart: such a call is refused, its client asks again of the engine
    /// that comes next.
    fn enter(self: &Arc<Self>, busy: Option<activation::Busy>) -> Result<Mutation, EngineError> {
        use std::sync::atomic::Ordering::SeqCst;
        self.count.fetch_add(1, SeqCst);
        let mutation = Mutation {
            state: self.clone(),
            _busy: busy,
        };
        match self.refusing.load(SeqCst) {
            0 => Ok(mutation),
            n => Err(EngineError::unavailable(
                if n == Refusing::Restart as u8 {
                    velarx_proto::RESTARTING
                } else {
                    "the engine is stopping: ask again"
                }
                .to_string(),
            )),
        }
    }

    /// Count a call that is not refused whatever the state (the restart
    /// that makes the engine refuse the others): a drain waits for it.
    fn count_always(self: &Arc<Self>) -> Mutation {
        self.count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Mutation {
            state: self.clone(),
            _busy: None,
        }
    }

    /// Refuse new calls that change something (they are told why): the
    /// engine restarts (`restarting`) or stops.
    pub fn refuse_new(&self, restarting: bool) {
        let why = if restarting {
            Refusing::Restart
        } else {
            Refusing::Stop
        };
        self.refusing
            .store(why as u8, std::sync::atomic::Ordering::SeqCst);
    }

    /// Refuse new calls that change something and wait until those in
    /// progress finished, at most `limit`.  Returns how many are left.
    pub async fn drain(self: &Arc<Self>, limit: std::time::Duration) -> usize {
        use std::sync::atomic::Ordering::SeqCst;
        if self.refusing.load(SeqCst) == 0 {
            self.refuse_new(false);
        }
        let finished = async {
            loop {
                let changed = self.done.notified();
                tokio::pin!(changed);
                // (registered before the count is read: no wakeup is lost)
                changed.as_mut().enable();
                if self.count.load(SeqCst) == 0 {
                    return;
                }
                changed.await;
            }
        };
        let _ = tokio::time::timeout(limit, finished).await;
        self.count.load(SeqCst)
    }
}

/// Until the next change of the database (a write of this process or
/// another): false when that cannot be watched (an error told already).
async fn next_change(changes: &mut std::io::Result<velarx_db::ChangeWatch>) -> bool {
    match changes {
        Ok(watch) => match watch.changed().await {
            Ok(()) => true,
            Err(e) => {
                warn!("Cannot watch the database: {e}");
                false
            }
        },
        Err(e) => {
            warn!("Cannot watch the database: {e}");
            false
        }
    }
}

/// Milliseconds since the epoch.
fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

impl Engine {
    /// Arm again the leases of the pauses that were recorded before the
    /// engine started (a restart, or a crash): the containers they paused
    /// are unpaused at their deadline, at once when it passed.  When the
    /// database cannot be read now the engine goes on, and they are read
    /// again at its next change (another write went through): the task that
    /// waits for it, then.
    pub async fn rearm_pause_leases(&self) -> Option<tokio::task::JoinHandle<()>> {
        // (made before the first read: a change after it is not missed)
        let mut changes = self.state.db.watch_changes();
        if self.arm_recorded_leases().await {
            return None;
        }
        let engine = self.clone();
        let busy = self.holds.busy();
        Some(tokio::spawn(async move {
            let _busy = busy;
            while next_change(&mut changes).await {
                if engine.arm_recorded_leases().await {
                    return;
                }
            }
        }))
    }

    /// Arm the leases the database has: false when it cannot be read.
    async fn arm_recorded_leases(&self) -> bool {
        let leases = match self.state.container_service.pause_leases().await {
            Ok(leases) => leases,
            Err(e) => {
                warn!(
                    "Cannot read the leases of the pauses ({e}): read again at the next change \
                     of the database"
                );
                return false;
            }
        };
        for (id, until) in leases {
            let after = std::time::Duration::from_millis(
                u64::try_from(until.saturating_sub(now_ms())).unwrap_or(0),
            );
            let busy = self.holds.busy();
            self.leases
                .arm_pause(&self.state, id, until, after, false, busy);
        }
        true
    }

    pub fn new(state: Arc<AppState>, holds: Holds) -> Self {
        Self {
            state,
            holds,
            runtime: tokio::runtime::Handle::current(),
            calls: Arc::default(),
            leases: Arc::default(),
            sessions: Arc::default(),
            in_process: false,
        }
    }

    /// This engine serves one command from its process (see
    /// the `in_process` field): the events its memory keeps go
    /// with the command, so it reads none when no backend keeps them.
    pub fn in_process(mut self) -> Self {
        self.in_process = true;
        self
    }

    /// The engine restarts: from here on it takes no connection (the one
    /// that comes waits for the engine that follows, it is not served and
    /// cut by this one) and no call that changes something.  Before the
    /// restart is answered.
    async fn stop_serving(&self) {
        self.calls.refuse_new(true);
        if let Some(activity) = self.holds.activity.get() {
            activity.stop_accepting().await;
        }
    }

    /// The daemon is asked to start again (`upgraded`: from the binary
    /// installed), then the engine takes no more connections.  In this
    /// order: the daemon sees the service stop accepting, it ends once the
    /// connections do, and must find the restart asked, not an engine that
    /// left.
    async fn restart_now(&self, upgraded: bool) {
        if upgraded {
            self.state.server_service.restart_upgraded();
        } else {
            let timeout = self
                .state
                .config
                .server
                .shutdown_timeout_secs
                .min(u64::from(u32::MAX)) as u32;
            self.state.server_service.restart(timeout).await;
        }
        self.stop_serving().await;
    }

    /// The calls in progress that change something.
    pub fn mutating(&self) -> Arc<Mutating> {
        self.calls.clone()
    }

    /// Run `work` on the runtime of the engine, off the thread that serves
    /// the sockets.  It is spawned here, not when the answer is awaited: the
    /// future of a call then holds a handle, not `work`.
    fn run<T, Fut>(
        &self,
        work: impl FnOnce(Arc<AppState>) -> Fut,
    ) -> impl Future<Output = Result<T, EngineError>>
    where
        T: Send + 'static,
        Fut: Future<Output = T> + Send + 'static,
    {
        self.run_fut(work(self.state.clone()))
    }

    /// [`Engine::run`] for work that is made of more than the state.
    fn run_fut<T: Send + 'static>(
        &self,
        work: impl Future<Output = T> + Send + 'static,
    ) -> impl Future<Output = Result<T, EngineError>> {
        let admitted = self.calls.enter(self.holds.busy()).map(|counted| {
            let replying = counted.also();
            // (counted until the work ended, whoever waits for it)
            let task = self.runtime.spawn(async move {
                let done = work.await;
                drop(counted);
                done
            });
            (task, replying)
        });
        async move {
            let (task, replying) = admitted?;
            let done = task
                .await
                .map_err(|e| EngineError::failed(format!("the call stopped: {e}")));
            // (the reply follows in the same turn of the service thread)
            drop(replying);
            done
        }
    }

    /// Run an operation of the API on the engine's runtime: its answer, or
    /// the error a podman client sees.
    fn api<T, Fut>(
        &self,
        kind: ErrorKind,
        work: impl FnOnce(Arc<AppState>) -> Fut,
    ) -> impl Future<Output = Result<T, EngineError>>
    where
        T: Send + 'static,
        Fut: Future<Output = crate::api::podman::error::ApiResult<T>> + Send + 'static,
    {
        self.api_fut(kind, work(self.state.clone()))
    }

    /// [`Engine::api`] for work that is made of more than the state.
    fn api_fut<T: Send + 'static>(
        &self,
        kind: ErrorKind,
        work: impl Future<Output = crate::api::podman::error::ApiResult<T>> + Send + 'static,
    ) -> impl Future<Output = Result<T, EngineError>> {
        let answer = self.run_fut(work);
        async move { answer.await?.map_err(|e| api_error(e, kind)) }
    }

    /// [`Engine::api`] for a call that reads or waits: its work stops when
    /// the call is dropped (the client closed the connection).
    fn api_cancelled<T, Fut>(
        &self,
        kind: ErrorKind,
        work: impl FnOnce(Arc<AppState>) -> Fut,
    ) -> impl Future<Output = Result<T, EngineError>>
    where
        T: Send + 'static,
        Fut: Future<Output = crate::api::podman::error::ApiResult<T>> + Send + 'static,
    {
        let mut task = Cancelled {
            task: self.runtime.spawn(work(self.state.clone())),
        };
        async move {
            (&mut task.task)
                .await
                .map_err(|e| EngineError::failed(format!("the call stopped: {e}")))?
                .map_err(|e| api_error(e, kind))
        }
    }

    /// Open a stream: a pipe whose write end `produce` gets, on the runtime
    /// of the engine; the reply carries the read end.  The engine counts as
    /// busy while the stream lasts.  It ends when `produce` returns or the
    /// reader closes its end (`produce` is to notice that when it waits, see
    /// [`Sink::gone`]); a pipe nobody reads does not cost a task for ever,
    /// and nothing times a stream out (a follow may be idle for hours).
    fn open_stream<F, Fut>(
        &self,
        tty: bool,
        produce: F,
    ) -> Result<(Stream, Vec<OwnedFd>), EngineError>
    where
        F: FnOnce(PipeSink) -> Fut,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let failed =
            |e: &dyn std::fmt::Display| EngineError::failed(format!("cannot open a stream: {e}"));
        let (read, write) =
            rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).map_err(|e| failed(&e))?;
        let _guard = self.runtime.enter();
        let sink = PipeSink::new(write, self.holds.busy()).map_err(|e| failed(&e))?;
        self.runtime.spawn(produce(sink));
        Ok((Stream { tty }, vec![read]))
    }

    /// The reply of a download: the frames of what `opened` gives, written
    /// to a pipe the reply carries (the engine counts as busy meanwhile).
    fn download(
        &self,
        opened: Result<crate::api::ops::ByteStream, EngineError>,
    ) -> Result<(Ack, Vec<OwnedFd>), EngineError> {
        let stream = opened?;
        let (sink, read) = self.reply_pipe()?;
        self.runtime.spawn(write_frames(stream, sink));
        Ok((Ack {}, vec![read]))
    }

    /// What the client named as the path of a pull: a file or a directory it
    /// opened, or the frames of an upload (the read end of a pipe).
    fn pull_target(&self, fd: OwnedFd) -> Result<podman::images::pull::PullTarget, EngineError> {
        use podman::images::pull::PullTarget;
        let kind = rustix::fs::fstat(&fd)
            .map_err(|e| EngineError::invalid(format!("the source: {e}")))?
            .st_mode;
        let kind = rustix::fs::FileType::from_raw_mode(kind);
        match kind {
            rustix::fs::FileType::RegularFile | rustix::fs::FileType::Directory => {
                Ok(PullTarget::Fd(fd))
            }
            rustix::fs::FileType::Fifo => {
                Ok(PullTarget::Upload(self.upload(vec![fd], "the source")?))
            }
            _ => Err(EngineError::invalid(
                "the source is a file, a directory or the read end of a pipe".into(),
            )),
        }
    }

    /// The bytes of an archive the client named: a regular file open for
    /// reading, read as it is, or the frames of the read end of a pipe.
    fn archive_stream(&self, fd: OwnedFd) -> Result<crate::api::ops::ByteStream, EngineError> {
        let kind = rustix::fs::FileType::from_raw_mode(
            rustix::fs::fstat(&fd)
                .map_err(|e| EngineError::invalid(format!("the archive: {e}")))?
                .st_mode,
        );
        match kind {
            rustix::fs::FileType::Fifo => self.upload(vec![fd], "the archive"),
            rustix::fs::FileType::RegularFile => {
                let file = tokio::fs::File::from_std(std::fs::File::from(fd));
                Ok(Box::pin(futures::stream::unfold(
                    file,
                    |mut file| async move {
                        use tokio::io::AsyncReadExt;
                        let mut buf = vec![0u8; 256 * 1024];
                        match file.read(&mut buf).await {
                            Ok(0) => None,
                            Ok(n) => {
                                buf.truncate(n);
                                Some((Ok(bytes::Bytes::from(buf)), file))
                            }
                            Err(e) => Some((Err(e), file)),
                        }
                    },
                )))
            }
            _ => Err(EngineError::invalid(
                "the archive is a regular file or the read end of a pipe".into(),
            )),
        }
    }

    /// The upload a call carries: the frames of its one pipe.
    fn upload(
        &self,
        fds: Vec<OwnedFd>,
        what: &str,
    ) -> Result<crate::api::ops::ByteStream, EngineError> {
        let bad = EngineError::invalid;
        let Ok([fd]) = <[OwnedFd; 1]>::try_from(fds) else {
            return Err(bad(format!(
                "{what} is one descriptor, the read end of a pipe"
            )));
        };
        let _guard = self.runtime.enter();
        let pipe = tokio::net::unix::pipe::Receiver::from_owned_fd(fd)
            .map_err(|e| bad(format!("{what}: {e}")))?;
        Ok(front::PipeSource(Some(pipe)).into_stream(what.to_string()))
    }

    /// The replies of an exec start: those of its session, one (the last)
    /// for a command that runs on its own; `input`: the client can send
    /// input.
    fn exec_streams(
        &self,
        started: Result<podman::exec::ExecStart, EngineError>,
        input: bool,
    ) -> SessionReplies {
        match started {
            Ok(podman::exec::ExecStart::Detached) => {
                let reply = SessionReply {
                    phase: SessionPhase::Ended,
                    opened: None,
                    streams: None,
                    exit: None,
                    message: None,
                };
                Box::pin(futures::stream::once(std::future::ready((
                    Ok(zlink::Reply::new(Some(reply)).set_continues(Some(false))),
                    Vec::new(),
                ))))
            }
            Ok(podman::exec::ExecStart::Attached(run)) => {
                let opened = run.opened(input);
                self.open_session(opened, move |out, _, busy| run.drive(out, input, busy))
            }
            Err(e) => session_failed(e),
        }
    }
}

/// The binary installed at the path of the one that runs, when it is
/// another file (an upgrade replaced it): what a restart into the new
/// version executes.
pub fn installed_binary() -> Option<std::path::PathBuf> {
    use std::os::unix::fs::MetadataExt;
    let link = std::fs::read_link("/proc/self/exe").ok()?;
    let text = link.to_string_lossy();
    let path = std::path::PathBuf::from(text.strip_suffix(" (deleted)").unwrap_or(&text));
    let running = std::fs::metadata("/proc/self/exe").ok()?;
    let installed = std::fs::metadata(&path).ok()?;
    ((running.dev(), running.ino()) != (installed.dev(), installed.ino())).then_some(path)
}

/// At most [`MAX_FILTERS`] names in a call.
fn bounded(names: &[String]) -> Result<(), EngineError> {
    if names.len() > MAX_FILTERS {
        return Err(EngineError::invalid(format!(
            "at most {MAX_FILTERS} names in a call"
        )));
    }
    Ok(())
}

impl Engine {
    /// Open a session for a frontend: its first reply (`opened`, given its
    /// name; with a `logs` the pipe of the log so far comes with it), and the replies of `drive`, which hands over the
    /// streams of the process once the monitor made them and follows the
    /// session; it ends with the process or when the frontend closes its
    /// connection.  The engine counts as busy meanwhile.  Nothing times it
    /// out, and nothing of the session passes through the engine.
    fn open_session<F, Fut>(
        &self,
        mut opened: velarx_proto::engine::SessionOpened,
        drive: F,
    ) -> SessionReplies
    where
        F: FnOnce(
            velarx_proto::stream::Out,
            Option<tokio::net::unix::pipe::Sender>,
            Option<activation::Busy>,
        ) -> Fut,
        Fut: Future<Output = ()> + Send + 'static,
    {
        use futures::StreamExt;
        let failed = |e: &dyn std::fmt::Display| {
            session_failed(EngineError::failed(format!("cannot open the streams: {e}")))
        };
        let mut raw = [0u8; 16];
        if let Err(e) = rustix::rand::getrandom(&mut raw, rustix::rand::GetRandomFlags::empty()) {
            return failed(&e);
        }
        let name: String = raw.iter().map(|b| format!("{b:02x}")).collect();
        opened.session.clone_from(&name);
        let _guard = self.runtime.enter();
        let mut log = None;
        let mut theirs = None;
        if opened.logs.is_some() {
            let made = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC)
                .map_err(std::io::Error::from)
                .and_then(|(r, w)| {
                    tokio::net::unix::pipe::Sender::from_owned_fd(w).map(|w| (r, w))
                });
            match made {
                Ok((r, w)) => (theirs, log) = (Some(r), Some(w)),
                Err(e) => return failed(&e),
            }
        }
        let (out, replies, controls) = velarx_proto::stream::out(opened, theirs);
        self.sessions.open.locked().insert(name.clone(), controls);
        let listed = Listed(self.sessions.clone(), name);
        let running = drive(out, log, self.holds.busy());
        self.runtime.spawn(async move {
            running.await;
            drop(listed);
        });
        Box::pin(
            tokio_stream::wrappers::ReceiverStream::new(replies).map(|(reply, fds)| {
                let last = reply.phase == SessionPhase::Ended;
                (
                    Ok(zlink::Reply::new(Some(reply)).set_continues(Some(!last))),
                    fds,
                )
            }),
        )
    }
}

/// The reply of a call that carries descriptors: the error has none.
fn with_fds<T>(
    result: Result<(T, Vec<OwnedFd>), EngineError>,
) -> (Result<T, EngineError>, Vec<OwnedFd>) {
    match result {
        Ok((reply, fds)) => (Ok(reply), fds),
        Err(e) => (Err(e), Vec::new()),
    }
}

/// The most bytes of the answer of a build to a question for credentials.
const MAX_BUILD_ANSWER: usize = 1 << 20;

impl Engine {
    /// A build of the command line: its progress is lines of events.
    /// The build goes on if the reader goes away.
    async fn cli_build(
        &self,
        spec: velarx_proto::buildspec::BuildSpec,
        access: velarx_registry::auth::RegistryAccess,
        context: front::PipeSource,
        broker: Option<OwnedFd>,
        stdin: Option<OwnedFd>,
    ) -> Result<(Stream, Vec<OwnedFd>), EngineError> {
        let state = self.state.clone();
        let request = velarx_wire::buildopts::BuildImageRequest::from_spec(spec, access)
            .map_err(EngineError::invalid)?;
        let upload = context.into_stream("the build context".into());
        let mut build = front::prepare_build(&state.build, request, upload)
            .await
            .map_err(|e| op_error(ErrorKind::Image, e.into()))?;
        if let Some(broker) = broker {
            let ids = build.ssh.clone();
            build = build.with_agents(Arc::new(front::BrokerAgents {
                ids,
                broker: Arc::new(tokio::sync::Mutex::new(broker)),
            }));
        }
        if let Some(stdin) = stdin {
            build = build.with_stdin(stdin);
        }
        let events = front::cli_events(state.build.clone(), build);
        self.open_stream(false, move |w| write_events(events, w))
    }

    /// The events of a build of a frontend, on a stream.
    fn build_stream(&self, run: front::BuildRun) -> Result<(Stream, Vec<OwnedFd>), EngineError> {
        let host = BuildHost(self.state.clone());
        self.open_stream(false, move |w| async move {
            run.run(&host, JsonLines::new(w)).await
        })
    }

    /// A pipe the engine writes an answer to (it counts as busy while it
    /// does), and the read end for the reply.
    fn reply_pipe(&self) -> Result<(PipeSink, OwnedFd), EngineError> {
        let failed =
            |e: &dyn std::fmt::Display| EngineError::failed(format!("cannot open a pipe: {e}"));
        let (read, write) =
            rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).map_err(|e| failed(&e))?;
        let _guard = self.runtime.enter();
        let sink = PipeSink::new(write, self.holds.busy()).map_err(|e| failed(&e))?;
        Ok((sink, read))
    }
}

/// What the builds have of the engine: its events, the export of a
/// container.
struct BuildHost(Arc<AppState>);

#[async_trait::async_trait]
impl front::Host for BuildHost {
    fn image_event(&self, action: &str, id: &str) {
        self.0.podman.events.emit(podman::events::Event::new(
            velarx_proto::workload::EventKind::Image,
            action,
            id,
            "",
        ));
    }

    async fn export(&self, id: &str) -> Result<velarx_core::services::ByteStream, String> {
        podman::archive::export_of(&self.0, id)
            .await
            .map_err(|e| e.message)
    }
}

/// A task that ends when this is dropped.
struct Cancelled<T> {
    task: tokio::task::JoinHandle<T>,
}

impl<T> Drop for Cancelled<T> {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// The text of the interface definition (`interfaces/org.velarx.Engine.varlink`),
/// made from the types and the methods above.
#[cfg(test)]
pub fn definition() -> String {
    format!(
        "# SPDX-License-Identifier: Apache-2.0\n\
         #\n\
         # The interface org.velarx.Engine: the engine of velarx as a varlink service,\n\
         # for its frontends (the REST API, the CRI, the command line)\n\
         # and for programs in other languages.  Generated\n\
         # from the Rust types of the engine (crates/proto, src/engine_service/service.rs) by the\n\
         # test `engine_service::tests::the_interface_file_is_current`:\n\
         # VELARX_WRITE_INTERFACES=1 cargo test --lib engine_service writes it.\n\
         #\n\
         # Names: mostly NounVerb (ContainerList, ImageRemove).  A method named\n\
         # Podman... takes the document of podman's or Docker's API for velarx-api.\n\
         #\n\
         # Descriptors cross in the SCM_RIGHTS of the message, named in the JSON by\n\
         # their position among the descriptors of the message; the comment of a\n\
         # method says what its call and its reply carry.  An upload or a download\n\
         # is a pipe of frames (a length, 4 bytes big endian, and that many bytes)\n\
         # ended by an empty frame: a pipe that ends before the empty frame was cut\n\
         # (the writer failed or went away), never the whole.\n\
         #\n\
         # Records that continue: the comment of a method that answers with more\n\
         # says \"one a reply\" (or the like).  It is called with `more`, answers one\n\
         # record in each reply, and `continues` is false in the last reply.\n\
         #\n\
         # Versions: GetInfo and Restart have this definition in every version.  A\n\
         # client calls GetInfo on each connection and uses the engine only when\n\
         # `interface` is its own, `version` is its own and `digest` is the FNV-1a\n\
         # (64 bits, hexadecimal) of this file; else it calls Restart, which starts\n\
         # the engine again from the binary installed after an upgrade, and\n\
         # connects again.  There is no compatibility between versions.\n\
         #\n\
         # Cancellation: closing the connection stops a call that reads or waits (lists,\n\
         # events, a wait, a pull); a call that changes something finishes once it\n\
         # started.  Limits: 256 connections, 192 of one process and 10 seconds\n\
         # for the first call of a connection (the defaults of `[services]` of\n\
         # config.toml); 32 KiB of arguments (what is larger is a pipe).\n\
         # Who may call: a peer of the same user or root (SO_PEERCRED); any\n\
         # accepted peer may make every call.\n\
         \n{}\n",
        service::description()
    )
}

/// The users that may use the engine's socket: its own and root, and for
/// the engine of root whoever the mode of the socket lets in.
pub fn trusted() -> Result<fn(u32) -> bool, velarx_base::ids::IdsError> {
    Ok(if velarx_base::ids::rootful()? {
        |_| true
    } else {
        velarx_base::ipc::trusted_uid
    })
}

/// The engine served from a thread of its own.
pub struct Server {
    /// Dropped to stop serving
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    /// Told when the service left (idle) or stopped
    ended: Option<tokio::sync::oneshot::Receiver<()>>,
    /// The connections, and what holds the engine
    pub activity: Arc<Activity>,
}

impl Server {
    /// Return when the service left: it was idle for `idle.after`, with no
    /// container held.  Never, after [`Server::stop`].
    pub async fn left(&mut self) {
        match self.ended.as_mut() {
            Some(ended) => {
                let _ = ended.await;
                self.ended = None;
            }
            None => std::future::pending().await,
        }
    }

    /// Stop serving: the connections end.
    pub fn stop(&mut self) {
        self.stop = None;
    }

    /// Return once the thread of the service has ended (after
    /// [`Server::stop`], or when it left): what it held, the engine and
    /// the descriptors of its state, is dropped then.
    pub async fn ended(&mut self) {
        if let Some(ended) = self.ended.take() {
            let _ = ended.await;
        }
    }
}

/// Serve `engine` on `listener` from a thread of its own, until the
/// service leaves (`idle`: after that long with no connection and nothing
/// held) or [`Server::stop`].
pub fn spawn(
    engine: Engine,
    listener: std::os::unix::net::UnixListener,
    idle: Option<IdleExit>,
) -> io::Result<Server> {
    spawn_on(engine, idle, move || {
        listener.set_nonblocking(true)?;
        Ok(tokio::net::UnixListener::from_std(listener)?.into())
    })
}

/// Serve `engine` from a thread of its own to this process only, until
/// [`Server::stop`]: each connection is one end of a socket pair sent on
/// the channel returned (no socket a name leads to: no other process, user
/// or container that shares the network namespace can connect to it).
pub fn spawn_in_process(
    engine: Engine,
) -> io::Result<(
    Server,
    tokio::sync::mpsc::UnboundedSender<std::os::unix::net::UnixStream>,
)> {
    let (hand, handed) = tokio::sync::mpsc::unbounded_channel();
    let server = spawn_on(engine, None, move || {
        Ok(activation::Connections::Handed(handed))
    })?;
    Ok((server, hand))
}

/// Serve `engine` on the connections `connections` makes in the runtime of
/// the thread of the service.
fn spawn_on(
    engine: Engine,
    idle: Option<IdleExit>,
    connections: impl FnOnce() -> io::Result<activation::Connections> + Send + 'static,
) -> io::Result<Server> {
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let (done, ended) = tokio::sync::oneshot::channel();
    let activity = Activity::new(activation::Limits::of(&engine.state.config.services));
    engine.holds.served_by(&activity);
    let served = activity.clone();
    std::thread::Builder::new()
        .name("engine-service".into())
        .spawn(move || {
            let result = (|| -> io::Result<()> {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?;
                let local = tokio::task::LocalSet::new();
                local.block_on(&runtime, async move {
                    let connections = connections()?;
                    let trusted = trusted().map_err(io::Error::other)?;
                    tokio::select! {
                        () = activation::serve_varlink_on(
                            connections, idle, trusted, served, "engine", engine,
                        ) => {}
                        // (the guard was dropped: the sender is gone)
                        _ = stopped => {}
                    }
                    Ok(())
                })
            })();
            if let Err(e) = result {
                warn!("engine service: {e}");
            }
            let _ = done.send(());
        })?;
    Ok(Server {
        stop: Some(stop),
        ended: Some(ended),
        activity,
    })
}

/// The check of a start the varlink methods ask for: a command of a user with
/// the digests typed on it (`run`: those of its references), or (`service`)
/// the start of a service that has no command line to give them, such as the
/// CRI or the start at boot.
fn start_check(
    verify_image: Vec<String>,
    service: Option<bool>,
    run: Option<bool>,
) -> Result<velarx_core::services::StartCheck, EngineError> {
    use velarx_core::services::StartCheck;
    if service.unwrap_or(false) {
        if !verify_image.is_empty() {
            return Err(EngineError::invalid(
                "--verify-image: a start of the service manager goes by the digests recorded in the container, it takes none"
                    .to_string(),
            ));
        }
        return Ok(StartCheck::Engine);
    }
    Ok(StartCheck::User {
        digests: velarx_core::services::verify_image_digests(&verify_image)
            .map_err(|e| EngineError::invalid(e.to_string()))?,
        option: !run.unwrap_or(false),
    })
}

#[cfg(test)]
mod tests;
