// SPDX-License-Identifier: Apache-2.0
//! The `org.velarx.Engine` interface: the one `#[zlink::service]` impl.  Each
//! method keeps its signature and its documentation (the definition file is
//! generated from them); its body is a call into the module of its subject.

#![allow(
    missing_docs,
    reason = "the methods are documented where the interface is (the definition file is generated from them)"
)]
use super::*;

#[zlink::service(
    interface = "org.velarx.Engine",
    description = |_| velarx_proto::interfaces::engine(),
    vendor = "org.velarx",
    product = "velarx",
    version = env!("CARGO_PKG_VERSION"),
    url = env!("CARGO_PKG_REPOSITORY"),
    types = [
        Filter, RemovedContainer, LeaseRange, NetworkRoute, NetworkSpec, NetworkSubnet, NetworkMember, NetworkRecord, SecretRecord, LogOptions, PodLogOptions, PodLogLine, LogStream, ImagePlatform, InstanceSpec, ManifestArtifactSpec, ManifestDescriptor, ManifestInstance, ArtifactRecord,
        AttachOptions, SessionPhase, SessionOpened, SessionStreams, SessionReply, CheckpointFlags, CriuStatistics, PodResources, PodDeviceLimit, RestoreFlags, FileChange, SearchHit, PlatformSpec, PullSpec, NotLazyLayer, PushSpec, CommitSpec, ImportSpec, ArtifactAddSpec, Retry, SystemdSpec, UpdateSpec, UpdateDevice, UpdateBlockIo, UpdateHealth, Compression, PodAction, DeviceSpec, Resources, HugepageLimit, MountKind, ContainerMount, HealthStatus, HealthResult, Health, StartupHealthcheck, Healthcheck, OnFailure, CheckpointState, ProcessConfig, ProcessUser, Ulimit, HostSettings, DeviceLimit, ContainerPort, ContainerInterface, ContainerNetwork, ContainerPaths, ContainerRecord, RunState, PodStatus, PodMember, DeviceNode, PodRecord, PodSpec, PodExitPolicy, PodDnsConfig, PodSecurityContext, PodPortMapping, IdMapping, RestartPolicy, ImageConfigRecord, ImageHealthcheck, ImageHistoryEntry, ComposefsLayer, ImageRecord, PrunedImage, ImageTreeLayer, ImageTreeChild, ImageTreeRecord, PulledImage, BySource, TransferStats, PushedTag, PushedImage, Placed, PullState, NotLazy, StatsRecord, InterfaceStats, Pressure, Psi, PsiData, ExecSpec, ExecRecord, MetricDescriptor, MetricSample, ContainerMetrics, PodUsage, PodMetrics, TransferProgress, EventRecord, WaitCondition, VolumeSpec, VolumeRecord, ChangeKind, DiffType, CgroupManager, PullPolicy, LazyPolicy, ManifestFormat, LayerCompression, TransferStatus, EventKind, VersionRecord, HostTool, RuntimePath, OciRuntimeRecord, SystemdRecord, SubnetPool, CpuUtilization, HostRecord, StoreRecord, SystemRecord, ImageUsage, ContainerUsage, VolumeUsage, StoreUsage, DiskUsageRecord, PrunedVolume, SystemPruneReport, CheckSpec, CheckAction, CheckProblem, CheckRemovedContainer, CheckReport, GcReport, ComponentStatus, ComponentHealth, BuildSpec, BuildEvent, BuildEventKind, BuildStream, BuildClient, BuildPair, BuildEntitlement, BuildPull, BuildSecretKind, BuildSecretSpec, BuildContextKind, BuildContextSpec, BuildOutputKind, BuildOutput, BuildFlags, SbomFlags, req::BuildRun, req::CreateContainerRequest, req::SecurityOptions, req::ResourceLimits, req::HugepageLimit, req::WeightDevice, req::ThrottleDevice, req::PortMapping, req::Ulimit, req::LogConfig, req::DeviceMapping, req::MountConfig, req::BindMountRequest, req::VolumeMountRequest, req::ImageMountRequest, req::OverlayMountConfig, req::InVolume, req::ImageMountConfig, req::ArtifactVolume, req::SecretRef, req::DeviceNumbers, req::DeviceRule, req::Owner, req::CpuTuning, req::IrqBalancing, req::WorkloadResources
    ]
)]
impl Engine {
    /// The engine lives while the other end of the socket this call
    /// carries is open (an engine a frontend started, with no service
    /// manager, is held by the other frontends that use it).
    /// The call carries one descriptor, the end of a connected unix
    /// socket whose other end the frontend keeps.
    async fn hold(&self, #[zlink(fds)] lifeline: Vec<OwnedFd>) -> Result<Ack, EngineError> {
        system::hold(self, lifeline).await
    }

    /// Who the engine is.
    async fn get_info(&self) -> Result<InfoReply, EngineError> {
        system::get_info().await
    }

    /// Start again from the binary installed when it is not the one
    /// that runs (an upgrade replaced it): the containers, the holds
    /// and the socket go on, the connections end.  The reply says whether
    /// it restarts.  A
    /// frontend of another version calls it when `GetInfo` is not its
    /// own, then connects again; called without arguments it has this
    /// meaning in every version of the engine, as `GetInfo` has.  With
    /// `running` the binary that runs starts again whatever is
    /// installed, and reads its configuration again (`velarx system
    /// restart`, as `SIGHUP`).
    async fn restart(&self, running: Option<bool>) -> Restarted {
        system::restart(self, running).await
    }

    /// The health of the engine and of its parts (its database, its
    /// storage, its runtime).
    async fn health(&self) -> Result<HealthReport, EngineError> {
        system::health(self).await
    }

    /// Nothing: the engine answers.
    async fn ping(&self) -> Ack {
        system::ping().await
    }

    /// The container is there.
    async fn container_exists(&self, name: String) -> Result<Ack, EngineError> {
        containers::exists(self, name).await
    }

    /// Ready to start, not started; `changed` is false for one that
    /// is initialized or runs already.
    async fn container_init(&self, name: String) -> Result<Changed, EngineError> {
        containers::init(self, name).await
    }

    /// Start a container; `changed` is false for one that runs
    /// already.
    async fn container_start(
        &self,
        name: String,
        verify_image: Vec<String>,
        service: Option<bool>,
        run: Option<bool>,
    ) -> Result<Changed, EngineError> {
        containers::start(self, name, verify_image, service, run).await
    }

    /// Start a container with its monitor waiting for the client to
    /// attach (`run`, `start --attach`): `changed` is false for one that
    /// runs already.
    async fn container_start_attached(
        &self,
        name: String,
        verify_image: Vec<String>,
        service: Option<bool>,
        run: Option<bool>,
    ) -> Result<StartedAttached, EngineError> {
        containers::start_attached(self, name, verify_image, service, run).await
    }

    /// Stop a container; `changed` is false for one that does not
    /// run, `warning` is podman's when the stop signal did not stop it
    /// in time.  `service`: a stop of the service manager (a shutdown),
    /// not of a user, so that an `unless-stopped` container starts
    /// again at the next boot.
    async fn container_stop(
        &self,
        name: String,
        timeout: Option<u64>,
        ignore: bool,
        service: Option<bool>,
    ) -> Result<Stopped, EngineError> {
        containers::stop(self, name, timeout, ignore, service).await
    }

    /// Send a signal to a container.
    async fn container_kill(
        &self,
        name: String,
        signal: Option<String>,
    ) -> Result<Ack, EngineError> {
        containers::kill(self, name, signal).await
    }

    /// Stop and start a container.
    async fn container_restart(
        &self,
        name: String,
        timeout: Option<u64>,
        verify_image: Vec<String>,
    ) -> Result<Ack, EngineError> {
        containers::restart(self, name, timeout, verify_image).await
    }

    /// Pause a container, or unpause it.  With `lease` (seconds) a pause
    /// ends by itself when nobody unpaused the container by then: the
    /// engine stays up until it does.
    async fn container_pause(
        &self,
        name: String,
        pause: bool,
        lease: Option<u64>,
    ) -> Result<Ack, EngineError> {
        containers::pause(self, name, pause, lease).await
    }

    /// Rename a container.
    async fn container_rename(&self, name: String, new_name: String) -> Result<Ack, EngineError> {
        containers::rename(self, name, new_name).await
    }

    /// Remove a container, and those that depend on it with `depend`;
    /// a running one with `force`, stopped with its stop signal and
    /// `timeout` seconds to obey it before the kill (none: its own).
    /// `warnings`: podman's, of the stops the kill was needed for.
    async fn container_remove(
        &self,
        name: String,
        force: bool,
        volumes: bool,
        ignore: bool,
        depend: bool,
        timeout: Option<u64>,
    ) -> Result<Removed, EngineError> {
        containers::remove(self, name, force, volumes, ignore, depend, timeout).await
    }

    /// Wait until a container meets one of `conditions` (none: its
    /// exit): the exit code and the condition met.  With `more`, a first
    /// reply without them says the wait is armed: an exit after it is
    /// not missed.  The wait ends when the client closes the connection.
    #[zlink(more)]
    async fn container_wait(
        &self,
        more: bool,
        name: String,
        conditions: Vec<WaitCondition>,
        interval_ns: i64,
    ) -> impl futures::Stream<Item = Result<zlink::Reply<Waited>, EngineError>> + Unpin {
        containers::wait(self, more, name, conditions, interval_ns).await
    }

    /// The image is there.
    async fn image_exists(&self, name: String) -> Result<Ack, EngineError> {
        images::exists(self, name).await
    }

    /// Give an image a name.
    async fn image_tag(
        &self,
        name: String,
        repo: String,
        tag: String,
        docker_hub: bool,
    ) -> Result<Ack, EngineError> {
        images::tag(self, name, repo, tag, docker_hub).await
    }

    /// Take names (or every name) from an image.
    async fn image_untag(&self, name: String, names: Vec<String>) -> Result<Ack, EngineError> {
        images::untag(self, name, names).await
    }

    /// Remove an image: with `force` the containers that use it go too,
    /// but those that run with `spare_running` (the image is then
    /// refused); `noprune`: its parents stay; `manifest_list`: the name
    /// is a manifest list's, which goes.
    async fn image_remove(
        &self,
        name: String,
        force: bool,
        spare_running: bool,
        noprune: bool,
        ignore: bool,
        manifest_list: bool,
    ) -> Result<ImageRemoved, EngineError> {
        images::remove(
            self,
            name,
            force,
            spare_running,
            noprune,
            ignore,
            manifest_list,
        )
        .await
    }

    /// Remove the unused images (all, else the dangling ones; with
    /// `all` the manifest lists too) that the filters select: what was
    /// removed, one a reply.
    #[zlink(more)]
    async fn image_prune(
        &self,
        more: bool,
        all: bool,
        filters: Vec<Filter>,
    ) -> impl futures::Stream<Item = Result<zlink::Reply<ImagePruneListed>, EngineError>> + Unpin
    {
        images::prune(self, more, all, filters).await
    }

    /// Remove the directories of RUN --mount=type=cache no build step
    /// uses: the bytes they took.
    async fn build_cache_prune(&self) -> Result<Reclaimed, EngineError> {
        images::build_cache_prune(self).await
    }

    /// Create a network; with `ignore_if_exists`, one of the name asked
    /// for is the answer (`changed` false).
    async fn network_create(
        &self,
        spec: NetworkSpec,
        ignore_if_exists: bool,
    ) -> Result<NetworkCreated, EngineError> {
        networks::create(self, spec, ignore_if_exists).await
    }

    /// A network, by name, id or unique prefix of an id (`podman` and
    /// `bridge` are the network of the configuration).
    async fn network_inspect(&self, name: String) -> Result<NetworkInspected, EngineError> {
        networks::inspect(self, name).await
    }

    /// The networks the filters select (podman's filters of `network
    /// ls`), one a reply.
    #[zlink(more)]
    async fn network_list(
        &self,
        more: bool,
        filters: Vec<Filter>,
    ) -> impl futures::Stream<Item = Result<zlink::Reply<NetworkListed>, EngineError>> + Unpin {
        networks::list(self, more, filters).await
    }

    /// The network is there.
    async fn network_exists(&self, name: String) -> Result<Ack, EngineError> {
        networks::exists(self, name).await
    }

    /// Remove a network; with `force` the containers that use it go
    /// first, stopped with `timeout` seconds (none: their own).
    /// `warnings`: podman's, of the stops the kill was needed for.
    async fn network_remove(
        &self,
        name: String,
        force: bool,
        timeout: Option<u64>,
    ) -> Result<NetworkRemoved, EngineError> {
        networks::remove(self, name, force, timeout).await
    }

    /// Remove the networks no container uses that the filters select
    /// (podman's filters of `network prune`): their names.
    async fn network_prune(&self, filters: Vec<Filter>) -> Result<Pruned, EngineError> {
        networks::prune(self, filters).await
    }

    /// Change the DNS servers of a network.
    async fn network_update(
        &self,
        name: String,
        add_dns_servers: Vec<String>,
        remove_dns_servers: Vec<String>,
    ) -> Result<Ack, EngineError> {
        networks::update(self, name, add_dns_servers, remove_dns_servers).await
    }

    /// Connect a container to a network.
    async fn network_connect(
        &self,
        name: String,
        container: String,
        ip: Option<String>,
        ip6: Option<String>,
        mac: Option<String>,
        aliases: Vec<String>,
    ) -> Result<Ack, EngineError> {
        networks::connect(self, name, container, ip, ip6, mac, aliases).await
    }

    /// Apply the firewall rules of the networks of a running container
    /// again.
    async fn network_reload(
        &self,
        container: String,
        if_configured: bool,
    ) -> Result<Id, EngineError> {
        networks::reload(self, container, if_configured).await
    }

    /// Disconnect a container from a network.
    async fn network_disconnect(
        &self,
        name: String,
        container: String,
        force: bool,
    ) -> Result<Ack, EngineError> {
        networks::disconnect(self, name, container, force).await
    }

    /// Create a volume; with `ignore_if_exists`, one of the name asked
    /// for is the answer.
    async fn volume_create(
        &self,
        spec: VolumeSpec,
        ignore_if_exists: bool,
    ) -> Result<VolumeInspected, EngineError> {
        volumes::create(self, spec, ignore_if_exists).await
    }

    /// The volumes the filters select (podman's filters of `volume ls`),
    /// one a reply.
    #[zlink(more)]
    async fn volume_list(
        &self,
        more: bool,
        filters: Vec<Filter>,
    ) -> impl futures::Stream<Item = Result<zlink::Reply<VolumeListed>, EngineError>> + Unpin {
        volumes::list(self, more, filters).await
    }

    /// A volume.
    async fn volume_inspect(&self, name: String) -> Result<VolumeInspected, EngineError> {
        volumes::inspect(self, name).await
    }

    /// The volume is there.
    async fn volume_exists(&self, name: String) -> Result<Ack, EngineError> {
        volumes::exists(self, name).await
    }

    /// Give a volume another name.
    async fn volume_rename(&self, name: String, new_name: String) -> Result<Ack, EngineError> {
        volumes::rename(self, name, new_name).await
    }

    /// Remove a volume; with `force` the containers that use it go
    /// first, given `timeout` seconds to stop (none: their own).
    /// `warnings`: podman's, of the stops the kill was needed for.
    async fn volume_remove(
        &self,
        name: String,
        force: bool,
        timeout: Option<u64>,
    ) -> Result<VolumeRemoved, EngineError> {
        volumes::remove(self, name, force, timeout).await
    }

    /// Remove the volumes no container uses that the filters select
    /// (podman's filters of `volume prune`): their names and the bytes
    /// they had.  With `dry_run`, only those: nothing is removed.  Without a
    /// filter only the anonymous volumes are candidates; `all`, or any other
    /// filter, makes candidates of the named ones too.
    async fn volume_prune(
        &self,
        filters: Vec<Filter>,
        dry_run: bool,
    ) -> Result<VolumesPruned, EngineError> {
        volumes::prune(self, filters, dry_run).await
    }

    /// Mount what the options of a volume ask for (a device, a file
    /// system): where its content is.
    async fn volume_mount(&self, name: String) -> Result<Mounted, EngineError> {
        volumes::mount(self, name).await
    }

    /// Unmount what `VolumeMount` mounted.
    async fn volume_unmount(&self, name: String) -> Result<Ack, EngineError> {
        volumes::unmount(self, name).await
    }

    /// Create a secret.
    #[allow(
        clippy::too_many_arguments,
        reason = "one parameter for each field of the varlink call"
    )]
    /// The data of the secret (at most 512,000 bytes) is one descriptor, the sealed
    /// memory file `data` names.
    async fn secret_create(
        &self,
        name: String,
        driver: Option<String>,
        driver_opts: BTreeMap<String, String>,
        labels: BTreeMap<String, String>,
        replace: bool,
        ignore: bool,
        data: u32,
        #[zlink(fds)] fds: Vec<OwnedFd>,
    ) -> Result<Id, EngineError> {
        secrets::create(
            self,
            name,
            driver,
            driver_opts,
            labels,
            replace,
            ignore,
            data,
            fds,
        )
        .await
    }

    /// The secrets the filters select (podman's filters of `secret
    /// ls`), one a reply.
    #[zlink(more)]
    async fn secret_list(
        &self,
        more: bool,
        filters: Vec<Filter>,
    ) -> impl futures::Stream<Item = Result<zlink::Reply<SecretListed>, EngineError>> + Unpin {
        secrets::list(self, more, filters).await
    }

    /// A secret.  With `show_data`, its data is the sealed memory file
    /// `data` names among the descriptors of the reply: it never crosses
    /// in the JSON of the reply.
    #[zlink(return_fds)]
    async fn secret_inspect(
        &self,
        name: String,
        show_data: bool,
    ) -> (Result<SecretInspected, EngineError>, Vec<OwnedFd>) {
        secrets::inspect(self, name, show_data).await
    }

    /// The secret is there.
    async fn secret_exists(&self, name: String) -> Result<Ack, EngineError> {
        secrets::exists(self, name).await
    }

    /// Remove a secret, or every secret.
    async fn secret_remove(&self, name: String, all: bool) -> Result<Ack, EngineError> {
        secrets::remove(self, name, all).await
    }

    /// Create a pod: its id.
    /// The call carries one descriptor, the read end of a pipe that
    /// `spec` names: the `PodSpec` as JSON, read to its end (at most 1 MiB).
    async fn pod_create(
        &self,
        spec: u32,
        #[zlink(fds)] fds: Vec<OwnedFd>,
    ) -> Result<Id, EngineError> {
        pods::create(self, spec, fds).await
    }

    /// The pod is there.
    async fn pod_exists(&self, name: String) -> Result<Ack, EngineError> {
        pods::exists(self, name).await
    }

    /// Replace the limits of the cgroup of a pod.
    async fn pod_update(&self, name: String, resources: PodResources) -> Result<Id, EngineError> {
        pods::update(self, name, resources).await
    }

    /// Start, stop, kill, pause, unpause or restart a pod.
    async fn pod_run(
        &self,
        name: String,
        op: PodAction,
        timeout: Option<u64>,
        signal: Option<String>,
        verify_image: Vec<String>,
        service: Option<bool>,
    ) -> Result<PodRan, EngineError> {
        pods::run(self, name, op, timeout, signal, verify_image, service).await
    }

    /// Remove a pod and its containers; with `force` the running ones
    /// stop with `timeout` seconds (none: their own).  `warnings`:
    /// podman's, of the stops the kill was needed for.
    async fn pod_remove(
        &self,
        name: String,
        force: bool,
        timeout: Option<u64>,
    ) -> Result<PodRemoved, EngineError> {
        pods::remove(self, name, force, timeout).await
    }

    /// The processes of the containers of a pod that run, as `ps` shows
    /// them with `ps_args`: podman's descriptors (`pid`, `user`,
    /// `args`...; none: podman's default ones), or the arguments of ps.
    async fn pod_top(&self, name: String, ps_args: Vec<String>) -> Result<Processes, EngineError> {
        pods::top(self, name, ps_args).await
    }

    /// Remove the pods none of whose containers runs: their ids.
    async fn pod_prune(&self) -> Result<Pruned, EngineError> {
        pods::prune(self).await
    }

    /// The manifest list is there.
    async fn manifest_exists(&self, name: String) -> Result<Ack, EngineError> {
        manifests::manifest_exists(self, name).await
    }

    /// Remove a manifest list (its instances stay): its id and names.
    async fn manifest_remove(&self, name: String) -> Result<ManifestRemoved, EngineError> {
        manifests::manifest_remove(self, name).await
    }

    /// The artifacts of the store, one a reply.
    #[zlink(more)]
    async fn artifact_list(
        &self,
        more: bool,
    ) -> impl futures::Stream<Item = Result<zlink::Reply<ArtifactListed>, EngineError>> + Unpin
    {
        manifests::artifact_list(self, more).await
    }

    /// An artifact of the store.
    async fn artifact_inspect(&self, name: String) -> Result<ArtifactInspected, EngineError> {
        manifests::artifact_inspect(self, name).await
    }

    /// Remove an artifact: its digest.
    async fn artifact_remove(&self, name: String) -> Result<Id, EngineError> {
        manifests::artifact_remove(self, name).await
    }

    /// Remove the name of an artifact only if it is still of the
    /// manifest `digest` (a name moved meanwhile stays): its digest.
    async fn artifact_remove_if(&self, name: String, digest: String) -> Result<Id, EngineError> {
        manifests::artifact_remove_if(self, name, digest).await
    }

    /// The logs of a container: the lines `opts` selects (neither
    /// stream: both), then those that follow.
    /// The reply carries the read end of a pipe (descriptor 0): the
    /// multiplexed frames of the log (one byte for the stream, three
    /// zero bytes, the length, the data); `tty` says the container has
    /// a terminal.
    #[zlink(return_fds)]
    async fn container_logs(
        &self,
        name: String,
        opts: LogOptions,
    ) -> (Result<Stream, EngineError>, Vec<OwnedFd>) {
        containers::logs(self, name, opts).await
    }

    /// The logs of the containers of a pod (`opts.containers`: those
    /// named, else all, the infra container first), merged by time, one
    /// line a reply and a last reply without one.  A follow is
    /// answered first with a reply without a line once the engine took
    /// it, and goes on until the containers have exited and their logs
    /// were read, or the client closes the connection.
    #[zlink(more)]
    async fn pod_logs(
        &self,
        more: bool,
        name: String,
        opts: PodLogOptions,
    ) -> impl futures::Stream<Item = Result<zlink::Reply<PodLogListed>, EngineError>> + Unpin {
        pods::logs(self, more, name, opts).await
    }

    /// The events, one a reply: those of `filters`
    /// (`container`, `pod`, `image`, `volume`, `network`, `type`,
    /// `event`, `label`), from `since_ns` (none: from now) to `until_ns`
    /// (none: for ever) when `follow`, else those kept, and the last
    /// reply without one.  A follow is answered first with a reply
    /// without an event once the engine took it: the events after that
    /// reply are sent.  A follow that is too slow to read them misses
    /// some: a reply without an event says how many (`missed`).  A follow
    /// ends when the client closes the connection.
    #[zlink(more)]
    async fn event_list(
        &self,
        more: bool,
        filters: Vec<Filter>,
        since_ns: Option<i64>,
        until_ns: Option<i64>,
        follow: bool,
    ) -> impl futures::Stream<Item = Result<zlink::Reply<EventListed>, EngineError>> + Unpin {
        system::event_list(self, more, filters, since_ns, until_ns, follow).await
    }

    /// Resize the terminal of an exec session: `height` and `width` in
    /// characters; `running`: only once the command runs.
    async fn exec_resize(
        &self,
        id: String,
        height: i64,
        width: i64,
        running: bool,
    ) -> Result<Ack, EngineError> {
        exec::resize(self, id, height, width, running).await
    }

    /// Remove an exec session; `force`: also one whose command runs.
    async fn exec_remove(&self, id: String, force: bool) -> Result<Ack, EngineError> {
        exec::remove(self, id, force).await
    }

    /// Send the signal `signal` (a name or a number) to the command of an
    /// exec session.
    async fn exec_kill(&self, id: String, signal: String) -> Result<Ack, EngineError> {
        exec::kill(self, id, signal).await
    }

    /// Attach to a container, called with `more` (see `SessionReply`):
    /// the replies carry descriptors, the streams of the process; with
    /// `opts.logs` the first one carries the pipe of the log so far,
    /// which the client is sent first.
    #[zlink(more, return_fds)]
    async fn container_attach(
        &self,
        more: bool,
        name: String,
        opts: AttachOptions,
    ) -> impl futures::Stream<
        Item = (
            Result<zlink::Reply<SessionReply>, EngineError>,
            Vec<OwnedFd>,
        ),
    > + Unpin {
        containers::attach(self, more, name, opts).await
    }

    /// The input of the session `session` ends once what the client
    /// wrote is read: the process's input is closed.  Called on a
    /// connection of its own; answered once the monitor was told.
    async fn session_close_stdin(&self, session: String) -> Result<Ack, EngineError> {
        containers::session_close_stdin(self, session).await
    }

    /// The client of the session `session` typed the detach keys: the
    /// session goes on without it.  Answered once the monitor was told.
    async fn session_detach(&self, session: String) -> Result<Ack, EngineError> {
        containers::session_detach(self, session).await
    }

    /// Resize the terminal of a container: `height` and `width` in
    /// characters.
    async fn container_resize(
        &self,
        name: String,
        height: i64,
        width: i64,
    ) -> Result<Ack, EngineError> {
        containers::resize(self, name, height, width).await
    }

    /// Build an image from the spec the descriptor `spec` names (the read end
    /// of a pipe) holds, read to its end.  `context`: the build context, the descriptor the
    /// client opened: a pipe, a tar in frames (with `sections`, the
    /// sections of a multipart body: the main context and the named
    /// ones), or a directory, which the build
    /// reads in place, through the descriptor (nothing is copied: COPY and
    /// ADD, the digests their steps are cached under, the Containerfile and
    /// the ignore files are looked up below it, no link followed out of it;
    /// a file that changes meanwhile is read as it is when a step reads it).
    /// A source of `RUN --mount` from it, and the context an SBOM scanner
    /// mounts, is a copy that the confined worker makes for the step (the
    /// kernel does not clone a mount of the client's mount namespace for the
    /// runtime); a directory carries no `sections`, agent or input;
    /// absent, the spec says where it is: `remote`, or `local_dir`, a
    /// directory of the host of the engine (podman's local route), which
    /// the engine opens as its own user.  After the pipes the call names come the socket of the
    /// broker of the ssh agents when the spec names agents, and the
    /// standard input of the client when the spec has `stdin`; the
    /// credentials are the sealed memory file `access` names.
    /// The reply carries the read end of a pipe: the progress, a
    /// `BuildEvent` each line.
    #[zlink(return_fds)]
    async fn image_build(
        &self,
        spec: u32,
        context: Option<u32>,
        sections: bool,
        access: Option<u32>,
        #[zlink(fds)] pipes: Vec<OwnedFd>,
    ) -> (Result<Stream, EngineError>, Vec<OwnedFd>) {
        images::build(self, spec, context, sections, access, pipes).await
    }

    /// Answer the question of a build for credentials (its event
    /// `credentials` with this `ask`).  `answer` names one descriptor, the sealed memory
    /// file with the answer (JSON: the credentials by `REGISTRY` or
    /// `REGISTRY/REPOSITORY`).
    /// `NoSuchObject` when no build waits for that answer (it was
    /// answered, or the build ended).
    async fn image_build_answer(
        &self,
        ask: String,
        answer: u32,
        #[zlink(fds)] fds: Vec<OwnedFd>,
    ) -> Result<Ack, EngineError> {
        images::build_answer(self, ask, answer, fds).await
    }

    /// The build cache nothing uses is removed: the ids of the images
    /// and the bytes freed.
    async fn build_prune(&self) -> Result<BuildPruned, EngineError> {
        images::build_prune(self).await
    }

    /// Open the log file of a container again.
    async fn container_log_reopen(&self, name: String) -> Result<Ack, EngineError> {
        containers::log_reopen(self, name).await
    }

    /// A connection to a port of the loopback of a container or a pod.
    /// The reply carries one descriptor, the connected socket.
    #[zlink(return_fds)]
    async fn port_connect(
        &self,
        pod: bool,
        name: String,
        port: u16,
    ) -> (Result<Ack, EngineError>, Vec<OwnedFd>) {
        containers::port_connect(self, pod, name, port).await
    }

    /// The build of the engine and the kernel it runs on (what
    /// `SystemInspect` says of it, without the rest).
    async fn version_inspect(&self) -> Result<VersionInspected, EngineError> {
        system::version_inspect(self).await
    }

    /// What the engine is and what it runs on: its build, its host
    /// (the CPUs, the memory, the cgroups, the runtimes, the tools it
    /// uses) and its store.
    async fn system_inspect(&self) -> Result<SystemInspected, EngineError> {
        system::inspect(self).await
    }

    /// What the images, the containers and the volumes use of the
    /// disk; with `store`, the files of the store too (the objects and
    /// what a collection would free of them now, the composefs
    /// images).
    async fn disk_usage_inspect(&self, store: bool) -> Result<DiskUsageInspected, EngineError> {
        system::disk_usage_inspect(self, store).await
    }

    /// Remove what is not in use (`system prune`): the pods
    /// that do not run, the containers that do not run (`build`: the
    /// containers of builds that are gone too), the networks no
    /// container uses, the volumes with `volumes`, the dangling images
    /// (all those no container uses with `all`), as the filters
    /// (`label`, `label!`, `until`) select; then the garbage of the
    /// store is collected.
    async fn system_prune(
        &self,
        all: bool,
        volumes: bool,
        build: bool,
        filters: Vec<Filter>,
    ) -> Result<SystemPruned, EngineError> {
        system::prune(self, all, volumes, build, filters).await
    }

    /// Check the store, and repair it as `spec` asks (podman's `system
    /// check`).
    async fn system_check(&self, spec: CheckSpec) -> Result<SystemChecked, EngineError> {
        system::check(self, spec).await
    }

    /// Remove everything the store holds (`system reset`): the
    /// containers, the pods, the networks, the volumes, the images, the
    /// secrets and the artifacts, then what the storage driver keeps and
    /// the engine's state of the store (the database, the shared
    /// checkpoints, the work of the builds).  Refused while a container
    /// runs or another process uses the store.  The engine starts
    /// again, on a new store.
    async fn system_reset(&self) -> Result<Ack, EngineError> {
        system::reset(self).await
    }

    /// Collect the garbage of the store: the files (`files`) and the
    /// layers (`layers`) no image and no container uses, the leftovers
    /// of pulls that are gone; with `dry_run`, only what would go.
    async fn system_collect(
        &self,
        dry_run: bool,
        files: bool,
        layers: bool,
    ) -> Result<Collected, EngineError> {
        system::collect(self, dry_run, files, layers).await
    }

    /// Log in to a registry.  The credentials are one descriptor, the
    /// sealed memory file `access` names.
    async fn registry_login(
        &self,
        host: String,
        access: Option<u32>,
        #[zlink(fds)] fds: Vec<OwnedFd>,
    ) -> Result<LoginReply, EngineError> {
        images::registry_login(self, host, access, fds).await
    }

    /// The descriptors of the metrics of pods, one a reply.
    #[zlink(more)]
    async fn metric_descriptor_list(
        &self,
        more: bool,
    ) -> impl futures::Stream<Item = Result<zlink::Reply<MetricDescriptorListed>, EngineError>> + Unpin
    {
        system::metric_descriptor_list(more).await
    }

    /// The metrics of the pods that run (of `name` only, with a name),
    /// one pod a reply.
    #[zlink(more)]
    async fn pod_metrics_list(
        &self,
        more: bool,
        name: Option<String>,
    ) -> impl futures::Stream<Item = Result<zlink::Reply<PodMetricsListed>, EngineError>> + Unpin
    {
        pods::metrics_list(self, more, name).await
    }

    /// What the registry has for a name, without pulling it.
    async fn image_remote_inspect(
        &self,
        name: String,
        tls_verify: bool,
    ) -> Result<RemoteImage, EngineError> {
        images::remote_inspect(self, name, tls_verify).await
    }

    /// Who the engine is for the CRI: its version and the runtimes it has.
    async fn runtime_inspect(&self) -> Result<RuntimeInfo, EngineError> {
        system::runtime_inspect(self).await
    }

    /// Create a container (the one creation record of the command line
    /// and the CRI): its id.
    /// The call carries one descriptor, the read end of a pipe that
    /// `spec` names: the request as JSON, read to its end (at most 4 MiB).
    async fn container_create(
        &self,
        spec: u32,
        #[zlink(fds)] fds: Vec<OwnedFd>,
    ) -> Result<Id, EngineError> {
        containers::create(self, spec, fds).await
    }

    /// What `ContainerCreate` would make of the request, and does not
    /// make: its OCI configuration, the image it is made from and the
    /// draft the create that applies the answers of NRI plugins says it
    /// saw (a create whose draft is another is refused with the cause
    /// `nri-draft-changed`).  The call carries one descriptor, the read
    /// end of a pipe that `spec` names: the request of `ContainerCreate`
    /// as JSON.  The configuration is in `spec.inline`, or when it is
    /// large the content of the pipe the reply carries (descriptor
    /// `spec.fd`).
    #[zlink(return_fds)]
    async fn container_preview(
        &self,
        spec: u32,
        #[zlink(fds)] fds: Vec<OwnedFd>,
    ) -> (Result<Preview, EngineError>, Vec<OwnedFd>) {
        containers::preview(self, spec, fds).await
    }

    /// Create a container as another was made: the request of the
    /// original again, under `new_name` (`NAME-clone` without), with
    /// `image` and `pod` when given.  Its id.
    async fn container_clone(
        &self,
        name: String,
        new_name: Option<String>,
        image: Option<String>,
        pod: Option<String>,
    ) -> Result<Id, EngineError> {
        containers::clone(self, name, new_name, image, pod).await
    }

    /// The request that made a container, as it was asked (with what
    /// `update` changed since): an error when it was not kept.
    /// The request is in `request.inline`, or when it is large the content
    /// of the pipe the reply carries (descriptor `request.fd`).
    #[zlink(return_fds)]
    async fn container_request(
        &self,
        name: String,
    ) -> (Result<ContainerRequested, EngineError>, Vec<OwnedFd>) {
        containers::request(self, name).await
    }

    /// A container; with `size`, the size of its changes, and of them
    /// and its image.
    async fn container_inspect(
        &self,
        name: String,
        size: bool,
    ) -> Result<ContainerInspected, EngineError> {
        containers::inspect(self, name, size).await
    }

    /// The OCI configuration of a container (its `config.json`), once it
    /// is created.
    /// The document is in `inline`, or when it is large the content of the
    /// pipe the reply carries (descriptor `fd`, `length` bytes of JSON).
    #[zlink(return_fds)]
    async fn container_runtime_spec(
        &self,
        name: String,
    ) -> (Result<Document, EngineError>, Vec<OwnedFd>) {
        containers::runtime_spec(self, name).await
    }

    /// The containers the filters (podman's of `ps`) select, the infra
    /// containers of the pods too, the newest first, one a reply: those
    /// that run, all with `all`, the `limit` newest (-1: all); with
    /// `size` the size of their changes, with `namespace` the
    /// namespaces of their processes.
    #[zlink(more)]
    async fn container_list(
        &self,
        more: bool,
        filters: Vec<Filter>,
        all: bool,
        size: bool,
        namespace: bool,
        limit: i64,
    ) -> impl futures::Stream<Item = Result<zlink::Reply<ContainerListed>, EngineError>> + Unpin
    {
        containers::list(self, more, filters, all, size, namespace, limit).await
    }

    /// A pod, with what its infra container says of its network.
    async fn pod_inspect(&self, name: String) -> Result<PodInspected, EngineError> {
        pods::inspect(self, name).await
    }

    /// The pods the filters select (podman's filters of `pod ps`), one
    /// a reply.
    #[zlink(more)]
    async fn pod_list(
        &self,
        more: bool,
        filters: Vec<Filter>,
    ) -> impl futures::Stream<Item = Result<zlink::Reply<PodListed>, EngineError>> + Unpin {
        pods::list(self, more, filters).await
    }

    /// An image.
    async fn image_inspect(&self, name: String) -> Result<ImageInspected, EngineError> {
        images::inspect(self, name).await
    }

    /// The images the filters select (podman's filters of `images`),
    /// the oldest first, one a reply: with `all` the intermediate images
    /// of the builds too, with `manifest_lists` the manifest lists too.
    #[zlink(more)]
    async fn image_list(
        &self,
        more: bool,
        filters: Vec<Filter>,
        all: bool,
        manifest_lists: bool,
    ) -> impl futures::Stream<Item = Result<zlink::Reply<ImageListed>, EngineError>> + Unpin {
        images::list(self, more, filters, all, manifest_lists).await
    }

    /// The steps of the history of an image, the newest first, one a
    /// reply.
    #[zlink(more)]
    async fn image_history(
        &self,
        more: bool,
        name: String,
    ) -> impl futures::Stream<Item = Result<zlink::Reply<ImageHistoryListed>, EngineError>> + Unpin
    {
        images::history(self, more, name).await
    }

    /// Pull an image.  With more: the progress, one a reply, then what
    /// was pulled (the last reply); without, what was pulled once it is
    /// in the store.  The pull stops when the client closes the
    /// connection.
    /// The credentials are one descriptor, the sealed memory file `access` names.
    #[zlink(more)]
    async fn image_pull(
        &self,
        more: bool,
        spec: PullSpec,
        access: Option<u32>,
        #[zlink(fds)] fds: Vec<OwnedFd>,
    ) -> impl futures::Stream<Item = Result<zlink::Reply<Pulled>, EngineError>> + Unpin {
        images::pull(self, more, spec, access, fds).await
    }

    /// Mount a local image for the caller: one detached mount, the
    /// descriptor `mount` of the reply.  With `writable`, the descriptor of
    /// a directory of the caller that holds the `upper` and `work`
    /// directories of the mount.  The directory must be in the mount
    /// namespace of the engine (a mount of another one cannot be used: the
    /// call says so) and, for an engine of a user, in its user namespace.
    /// A mount of the same directory while another is alive is undefined.
    #[zlink(return_fds)]
    async fn image_mount(
        &self,
        reference: String,
        writable: Option<u32>,
        #[zlink(fds)] fds: Vec<OwnedFd>,
    ) -> (Result<ImageMounted, EngineError>, Vec<OwnedFd>) {
        images::mount(self, reference, writable, fds).await
    }

    /// Samples of what the containers `names` use (none: those that
    /// run; with `all` all of them, those that do not run with zeros;
    /// a container named that does not run has zeros), a container a
    /// reply and a reply without one at the end of a sample; `size`:
    /// with what they wrote.  With `stream` another sample follows
    /// every `interval_ms` milliseconds (5 seconds if absent), its CPU
    /// use since the one before, until the client closes the
    /// connection (or the containers named are gone).
    #[zlink(more)]
    async fn container_stats(
        &self,
        more: bool,
        names: Vec<String>,
        all: bool,
        size: bool,
        stream: bool,
        interval_ms: Option<u64>,
    ) -> impl futures::Stream<Item = Result<zlink::Reply<StatsListed>, EngineError>> + Unpin {
        containers::stats(self, more, names, all, size, stream, interval_ms).await
    }

    /// Create an exec session in the container `name`: its id.
    async fn exec_create(&self, name: String, spec: ExecSpec) -> Result<Id, EngineError> {
        exec::create(self, name, spec).await
    }

    /// Start an exec session, called with `more` (see `SessionReply`;
    /// the replies carry descriptors, the streams of the command),
    /// whose only reply is the last one with `detach` (the command runs
    /// on its own); with `input` the client can send the input of the
    /// command; `height` and `width` (characters, 0: not known) are the
    /// size of the terminal.  The call carries `preserved`, descriptors
    /// the command gets as 3, 4, ..., but in the slots of
    /// `preserve_holes` (slot 0 is 3), where it gets none (a `/dev/null`
    /// stands in).
    #[allow(
        clippy::too_many_arguments,
        reason = "one parameter for each field of the varlink call"
    )]
    #[zlink(more, return_fds)]
    async fn exec_start(
        &self,
        more: bool,
        #[zlink(fds)] preserved: Vec<OwnedFd>,
        id: String,
        input: bool,
        detach: bool,
        height: i64,
        width: i64,
        preserve_holes: Vec<u32>,
    ) -> impl futures::Stream<
        Item = (
            Result<zlink::Reply<SessionReply>, EngineError>,
            Vec<OwnedFd>,
        ),
    > + Unpin {
        exec::start(
            self,
            more,
            preserved,
            id,
            input,
            detach,
            height,
            width,
            preserve_holes,
        )
        .await
    }

    /// An exec session.
    async fn exec_inspect(&self, id: String) -> Result<ExecInspected, EngineError> {
        exec::inspect(self, id).await
    }

    /// What the images and the containers use of the storage.
    async fn storage_inspect(&self) -> Result<StorageUsage, EngineError> {
        system::storage_inspect(self).await
    }

    /// Whether the plugins of the CNI network `network` (`cni:NAME`)
    /// say it is ready.
    async fn cni_status(&self, network: String) -> Result<CniStatus, EngineError> {
        system::cni_status(self, network).await
    }

    /// The content of a volume, a tar archive.
    /// The reply carries the read end of a pipe (descriptor 0): the
    /// frames of a download.
    #[zlink(return_fds)]
    async fn volume_export(&self, name: String) -> (Result<Ack, EngineError>, Vec<OwnedFd>) {
        volumes::export(self, name).await
    }

    /// Extract the tar archive of the upload into a volume.
    /// The call carries one descriptor, the read end of a pipe: the
    /// upload, as frames.
    async fn volume_import(
        &self,
        name: String,
        #[zlink(fds)] archive: Vec<OwnedFd>,
    ) -> Result<Ack, EngineError> {
        volumes::import(self, name, archive).await
    }

    /// Create a container from the document of a podman client the pipe
    /// carries: libpod's SpecGenerator, or Docker's configuration with
    /// `docker` (`name` and `platform` are of Docker's query).
    /// The call carries one descriptor, the read end of a pipe that
    /// `spec` names: the document of the request as JSON, read to its end.
    async fn podman_container_create(
        &self,
        docker: bool,
        name: Option<String>,
        platform: Option<String>,
        spec: u32,
        #[zlink(fds)] fds: Vec<OwnedFd>,
    ) -> Result<ContainerCreated, EngineError> {
        containers::podman_container_create(self, docker, name, platform, spec, fds).await
    }

    /// Remove the containers that do not run and the filters select.
    async fn container_prune(&self, filters: Vec<Filter>) -> Result<ContainersPruned, EngineError> {
        containers::prune(self, filters).await
    }

    /// Change the limits, the environment, the restart policy, the
    /// rlimits and the health check of a container: its id.
    async fn container_amend(&self, name: String, spec: UpdateSpec) -> Result<Id, EngineError> {
        containers::amend(self, name, spec).await
    }

    /// Run the health check of a container that runs now: its health
    /// after it (the result last in its log).
    async fn container_healthcheck(&self, name: String) -> Result<HealthChecked, EngineError> {
        containers::healthcheck(self, name).await
    }

    /// Checkpoint a container.  `archive` names a descriptor the client
    /// opened: an empty regular file open for writing (not appending), in
    /// which the engine writes the archive, or the write end of a pipe,
    /// to which it writes the frames of a download.  Without it the
    /// checkpoint is kept with the container for a restore in place.
    async fn container_checkpoint(
        &self,
        name: String,
        flags: CheckpointFlags,
        archive: Option<u32>,
        #[zlink(fds)] fds: Vec<OwnedFd>,
    ) -> Result<Checkpointed, EngineError> {
        containers::checkpoint(self, name, flags, archive, fds).await
    }

    /// Restore a container: `name` alone from its own checkpoint; with
    /// `archive` (a descriptor the client opened: a regular file open
    /// for reading, or the read end of a pipe of frames) or `reference` (one a node shares) a new container
    /// made of the archive; with `stage` the archive is staged in the
    /// container `name`, which was never started.
    async fn container_restore(
        &self,
        name: Option<String>,
        flags: RestoreFlags,
        archive: Option<u32>,
        reference: Option<String>,
        stage: bool,
        #[zlink(fds)] fds: Vec<OwnedFd>,
    ) -> Result<Restored, EngineError> {
        containers::restore(self, name, flags, archive, reference, stage, fds).await
    }

    /// What is at `path` in a container and, with `content`, its tar
    /// archive.
    /// With `content` the reply carries the read end of a pipe
    /// (descriptor 0): the frames of a download.
    #[zlink(return_fds)]
    async fn container_archive_get(
        &self,
        name: String,
        path: String,
        content: bool,
    ) -> (Result<PathStat, EngineError>, Vec<OwnedFd>) {
        containers::archive_get(self, name, path, content).await
    }

    /// Extract the tar archive of the upload into the directory `path`
    /// of a container.
    /// The call carries one descriptor, the read end of a pipe: the
    /// upload, as frames.
    async fn container_archive_put(
        &self,
        name: String,
        path: String,
        rename: BTreeMap<String, String>,
        chown: bool,
        overwrite_dir_non_dir: bool,
        #[zlink(fds)] archive: Vec<OwnedFd>,
    ) -> Result<Ack, EngineError> {
        containers::archive_put(
            self,
            name,
            path,
            rename,
            chown,
            overwrite_dir_non_dir,
            archive,
        )
        .await
    }

    /// The root file system of a container as a tar archive.
    /// The reply carries the read end of a pipe (descriptor 0): the
    /// frames of a download.
    #[zlink(return_fds)]
    async fn container_export(&self, name: String) -> (Result<Ack, EngineError>, Vec<OwnedFd>) {
        containers::export(self, name).await
    }

    /// The changes of a container to the files of its image, or of an
    /// image to its parent's.
    async fn container_diff(
        &self,
        name: String,
        diff_type: Option<DiffType>,
        parent: Option<String>,
    ) -> Result<Changes, EngineError> {
        containers::diff(self, name, diff_type, parent).await
    }

    /// Share the checkpoint archive (of `ContainerCheckpoint`)
    /// the pipe the call carries holds with the other nodes.
    /// The call carries one descriptor, the read end of a pipe: the
    /// archive.
    async fn checkpoint_share(
        &self,
        #[zlink(fds)] archive: Vec<OwnedFd>,
    ) -> Result<CheckpointShared, EngineError> {
        containers::checkpoint_share(self, archive).await
    }

    /// Stop sharing the checkpoint of `reference` (its manifest, the
    /// public part of a reference).
    async fn checkpoint_unshare(&self, reference: String) -> Result<Ack, EngineError> {
        containers::checkpoint_unshare(self, reference).await
    }

    /// The processes of a container that runs, as `ps` shows them with
    /// `ps_args`: podman's descriptors (`pid`, `user`, `args`...; none:
    /// podman's default ones), or the arguments of ps.
    async fn container_top(
        &self,
        name: String,
        ps_args: Vec<String>,
    ) -> Result<Processes, EngineError> {
        containers::top(self, name, ps_args).await
    }

    /// Mount the root of a container that runs: where.
    async fn container_mount(&self, name: String) -> Result<Mounted, EngineError> {
        containers::mount(self, name).await
    }

    /// Unmount the root of a container.
    async fn container_unmount(&self, name: String) -> Result<Ack, EngineError> {
        containers::unmount(self, name).await
    }

    /// Search registries for `term`.
    /// The credentials are one descriptor, the sealed memory file `access` names.
    #[allow(
        clippy::too_many_arguments,
        reason = "one parameter for each field of the varlink call"
    )]
    async fn image_search(
        &self,
        term: String,
        limit: u32,
        filters: Vec<String>,
        list_tags: bool,
        tls_verify: Option<bool>,
        access: Option<u32>,
        #[zlink(fds)] fds: Vec<OwnedFd>,
    ) -> Result<SearchHits, EngineError> {
        images::search(
            self, term, limit, filters, list_tags, tls_verify, access, fds,
        )
        .await
    }

    /// The names a pull of `name` would try.
    async fn image_resolve(&self, name: String) -> Result<Names, EngineError> {
        images::resolve(self, name).await
    }

    /// The layers of an image, the images they are the top layer of,
    /// and the images built on it.
    async fn image_tree(&self, name: String) -> Result<ImageTreeInspected, EngineError> {
        images::tree(self, name).await
    }

    /// Remove images: libpod's report.
    async fn image_remove_many(
        &self,
        names: Vec<String>,
        force: bool,
        ignore: bool,
        noprune: bool,
        all: bool,
        manifest_list: bool,
    ) -> Result<ImagesRemoved, EngineError> {
        images::remove_many(self, names, force, ignore, noprune, all, manifest_list).await
    }

    /// Where the credentials of the completion of a lazily pulled image
    /// go.
    async fn image_credential_scopes(&self, name: String) -> Result<Scopes, EngineError> {
        images::credential_scopes(self, name).await
    }

    /// Where the credentials of a pull or a push of `reference` go.
    async fn registry_credential_scopes(
        &self,
        reference: String,
        push: bool,
    ) -> Result<Scopes, EngineError> {
        images::registry_credential_scopes(self, reference, push).await
    }

    /// The pulls in progress: images whose layers are not all in the
    /// store (`images` lists only complete ones).
    async fn image_pulls(&self) -> Result<PullsListed, EngineError> {
        images::pulls(self).await
    }

    /// Whether a pull in progress has the name or the id `name`.
    async fn image_pulling(&self, name: String) -> Result<PullingAnswer, EngineError> {
        images::pulling(self, name).await
    }

    /// Fetch what a lazily pulled image lacks and prove its layers.
    /// The credentials are one descriptor, the sealed memory file `access` names.
    async fn image_complete(
        &self,
        name: String,
        repository: Option<String>,
        access: Option<u32>,
        #[zlink(fds)] fds: Vec<OwnedFd>,
    ) -> Result<ImageCompleted, EngineError> {
        images::complete(self, name, repository, access, fds).await
    }

    /// The digest of the manifest the registry has for `reference` now.
    /// The credentials are one descriptor, the sealed memory file `access` names.
    async fn registry_digest(
        &self,
        reference: String,
        tls_verify: bool,
        platform: Option<String>,
        access: Option<u32>,
        #[zlink(fds)] fds: Vec<OwnedFd>,
    ) -> Result<RegistryDigested, EngineError> {
        images::registry_digest(self, reference, tls_verify, platform, access, fds).await
    }

    /// Create an image from a tar: the upload, or what `spec.url` has.
    /// The call carries the tar as the upload (one descriptor, the read
    /// end of a pipe of frames), none with `spec.url`.
    async fn image_import(
        &self,
        spec: ImportSpec,
        #[zlink(fds)] archive: Vec<OwnedFd>,
    ) -> Result<Id, EngineError> {
        images::import(self, spec, archive).await
    }

    /// The changes of a container as a new image.  With more: the
    /// progress of its layer, one a reply, then the id of the image (the
    /// last reply); without, the id.  The commit goes on when the client
    /// goes.
    /// The call carries a descriptor when `changes` names one: the read
    /// end of a pipe with the settings of the configuration (JSON, read
    /// to its end).
    #[zlink(more)]
    async fn container_commit(
        &self,
        more: bool,
        spec: CommitSpec,
        changes: Option<u32>,
        #[zlink(fds)] config: Vec<OwnedFd>,
    ) -> impl futures::Stream<Item = Result<zlink::Reply<Committed>, EngineError>> + Unpin {
        containers::commit(self, more, spec, changes, config).await
    }

    /// Add a file to an artifact.  Exactly one of `file`, the position
    /// of the descriptor the client opened (a regular file, or the read
    /// end of a pipe: the upload, as frames), and `path`, a file of the
    /// host of the engine, which the engine opens as its own user, for
    /// whoever calls it: the socket of the engine is as trusted as that
    /// user (root for a rootful engine), and so is a frontend that passes
    /// a client's path.
    async fn artifact_add(
        &self,
        spec: ArtifactAddSpec,
        file: Option<u32>,
        path: Option<String>,
        #[zlink(fds)] fds: Vec<OwnedFd>,
    ) -> Result<Id, EngineError> {
        manifests::artifact_add(self, spec, file, path, fds).await
    }

    /// A tar of the blobs of an artifact (those of `digest` or `title`),
    /// named by their titles (by their digests with `by_digest`).
    /// The reply carries the read end of a pipe (descriptor 0): the
    /// frames of a download.
    #[zlink(return_fds)]
    async fn artifact_extract(
        &self,
        name: String,
        digest: Option<String>,
        title: Option<String>,
        by_digest: bool,
    ) -> (Result<Ack, EngineError>, Vec<OwnedFd>) {
        manifests::artifact_extract(self, name, digest, title, by_digest).await
    }

    /// Make a manifest list of images.  `digest` (`sha256` or `sha512`)
    /// is the algorithm of the digest of the list (none: the engine's
    /// `[build] digest`).
    /// The credentials are one descriptor, the sealed memory file `access` names.
    #[allow(
        clippy::too_many_arguments,
        reason = "one parameter for each field of the varlink call"
    )]
    async fn manifest_create(
        &self,
        name: String,
        images: Vec<String>,
        amend: bool,
        all: bool,
        tls_verify: bool,
        annotations: BTreeMap<String, String>,
        instance: InstanceSpec,
        subject: Option<String>,
        digest: Option<String>,
        access: Option<u32>,
        #[zlink(fds)] fds: Vec<OwnedFd>,
    ) -> Result<Id, EngineError> {
        manifests::manifest_create(
            self,
            name,
            images,
            amend,
            all,
            tls_verify,
            annotations,
            instance,
            subject,
            digest,
            access,
            fds,
        )
        .await
    }

    /// The manifest of the registry for a name, never a list of the store.
    /// The credentials are one descriptor, the sealed memory file `access` names.
    async fn manifest_remote(
        &self,
        name: String,
        tls_verify: bool,
        access: Option<u32>,
        #[zlink(fds)] fds: Vec<OwnedFd>,
    ) -> Result<ManifestListRecord, EngineError> {
        manifests::manifest_remote(self, name, tls_verify, access, fds).await
    }

    /// A manifest list, of the store or of its registry, as OCI's index.
    /// The credentials are one descriptor, the sealed memory file `access` names.
    async fn manifest_inspect(
        &self,
        name: String,
        tls_verify: bool,
        access: Option<u32>,
        #[zlink(fds)] fds: Vec<OwnedFd>,
    ) -> Result<ManifestListRecord, EngineError> {
        manifests::manifest_inspect(self, name, tls_verify, access, fds).await
    }

    /// Add images to a list: its id.
    /// The credentials are one descriptor, the sealed memory file `access` names.
    #[allow(
        clippy::too_many_arguments,
        reason = "one parameter for each field of the varlink call"
    )]
    async fn manifest_add_images(
        &self,
        name: String,
        images: Vec<String>,
        all: bool,
        instance: InstanceSpec,
        tls_verify: bool,
        access: Option<u32>,
        #[zlink(fds)] fds: Vec<OwnedFd>,
    ) -> Result<Id, EngineError> {
        manifests::manifest_add_images(self, name, images, all, instance, tls_verify, access, fds)
            .await
    }

    /// Remove the instance `digest` from a list: its id.
    async fn manifest_remove_instance(
        &self,
        name: String,
        digest: String,
    ) -> Result<Id, EngineError> {
        manifests::manifest_remove_instance(self, name, digest).await
    }

    /// Annotate an instance of a list (an image or a digest; none: the
    /// list), set the annotations of the index and its subject: its id.
    async fn manifest_annotate(
        &self,
        name: String,
        instance: Option<String>,
        spec: InstanceSpec,
        index_annotations: BTreeMap<String, String>,
        subject: Option<String>,
    ) -> Result<Id, EngineError> {
        manifests::manifest_annotate(self, name, instance, spec, index_annotations, subject).await
    }

    /// Add an artifact made of files to a list: its digest.
    /// The call carries the sealed memory file of the credentials `access`
    /// names and one descriptor for each title of the spec (at most 64): a
    /// regular file open for reading.
    async fn manifest_add_artifact(
        &self,
        name: String,
        spec: ManifestArtifactSpec,
        tls_verify: bool,
        access: Option<u32>,
        #[zlink(fds)] pipes: Vec<OwnedFd>,
    ) -> Result<Id, EngineError> {
        manifests::manifest_add_artifact(self, name, spec, tls_verify, access, pipes).await
    }

    /// The systemd units of a container or a pod.
    async fn systemd_generate(
        &self,
        name: String,
        spec: SystemdSpec,
    ) -> Result<Units, EngineError> {
        system::systemd_generate(self, name, spec).await
    }

    /// Push an image (or a manifest list).  With more: where the push
    /// goes (the first reply), the progress of its blobs, one a reply,
    /// then what was pushed (the last reply); without, what was pushed.
    /// The push stops when the client closes the connection.
    /// The credentials are one descriptor, the sealed memory file `access` names.
    #[zlink(more)]
    async fn image_push(
        &self,
        more: bool,
        spec: PushSpec,
        access: Option<u32>,
        #[zlink(fds)] fds: Vec<OwnedFd>,
    ) -> impl futures::Stream<Item = Result<zlink::Reply<Pushed>, EngineError>> + Unpin {
        images::push(self, more, spec, access, fds).await
    }

    /// The containers whose root is mounted.
    async fn container_mount_list(&self) -> Result<MountedList, EngineError> {
        containers::mount_list(self).await
    }

    /// A new hold of a build: the images pinned in it (`ImagePin`, a pull
    /// or a commit that names it, `BuildCacheGet`) stay in the store while
    /// it lives.  The reply carries its directory as the descriptor `hold`,
    /// locked: the hold lives while the build keeps that descriptor open (an
    /// engine that restarts meanwhile keeps nothing of it), and ends when the
    /// build closes it, however it ends, or with `ImageHoldRelease`.  The
    /// build gives the descriptor to no other process.
    #[zlink(return_fds)]
    async fn image_hold(&self) -> (Result<BuildHeld, EngineError>, Vec<OwnedFd>) {
        builds::image_hold(self).await
    }

    /// End the hold `name`, whose descriptor `hold` names (the one of
    /// `ImageHold`).  A hold that ended already is no error.
    async fn image_hold_release(
        &self,
        name: String,
        hold: u32,
        #[zlink(fds)] fds: Vec<OwnedFd>,
    ) -> Result<Ack, EngineError> {
        builds::image_hold_release(self, name, hold, fds).await
    }

    /// The image `reference` (a name or an id) pinned in the hold `hold`,
    /// looked up and pinned at once: its id, none when there is no such
    /// image.  `InvalidState` (`hold-ended`) when the hold is not live.
    async fn image_pin(&self, hold: String, reference: String) -> Result<MaybeImage, EngineError> {
        builds::image_pin(self, hold, reference).await
    }

    /// The image the build cache has for the step `key` on `parent` (an
    /// image id, or `scratch` for a step on no image), pinned in the hold
    /// `hold` first: none when the cache has none.
    async fn build_cache_get(
        &self,
        hold: String,
        parent: String,
        key: String,
    ) -> Result<MaybeImage, EngineError> {
        builds::cache_get(self, hold, parent, key).await
    }

    /// Record the image `id` (pinned in the live hold `hold`) as the one of
    /// the step `key` on `parent`.
    async fn build_cache_put(
        &self,
        hold: String,
        parent: String,
        key: String,
        id: String,
    ) -> Result<Ack, EngineError> {
        builds::cache_put(self, hold, parent, key, id).await
    }

    /// Commit the files of a directory as a new image: `spec` names the
    /// pipe of what goes in it besides the files (a `LayerCommit` as JSON,
    /// read to its end), `dir` the directory, a descriptor the client
    /// opened (none: the configuration only).  The replies are the
    /// progress of the layer, then the id of the image.
    #[zlink(more)]
    async fn image_commit_dir(
        &self,
        more: bool,
        spec: u32,
        dir: Option<u32>,
        #[zlink(fds)] fds: Vec<OwnedFd>,
    ) -> impl futures::Stream<Item = Result<zlink::Reply<Committed>, EngineError>> + Unpin {
        builds::commit_dir(self, more, spec, dir, fds).await
    }

    /// Commit the writable layer of the container `name` (of a build: it
    /// does not run) as a new image, as `ImageCommitDir` does a directory:
    /// `spec` is the descriptor of the pipe of its `LayerCommit`.
    #[zlink(more)]
    async fn container_commit_writable(
        &self,
        more: bool,
        name: String,
        spec: u32,
        #[zlink(fds)] fds: Vec<OwnedFd>,
    ) -> impl futures::Stream<Item = Result<zlink::Reply<Committed>, EngineError>> + Unpin {
        builds::commit_writable(self, more, name, spec, fds).await
    }

    /// The changes of the writable layer of the container `name` (of a
    /// build: it does not run) as a directory in the overlay's form
    /// (whiteouts, opaque directories), and the id mappings of its user
    /// namespace: the reply carries the directory as the descriptor `dir`,
    /// none when the container has no writable layer.
    #[zlink(return_fds)]
    async fn container_changes(
        &self,
        name: String,
    ) -> (Result<ChangesOpened, EngineError>, Vec<OwnedFd>) {
        builds::changes(self, name).await
    }

    /// The algorithm of the digests of a new image: `requested` (`sha256`,
    /// `sha512`), else the engine's `[build] digest`; an error when the
    /// store cannot take images of it.
    async fn check_digest_algorithm(
        &self,
        requested: Option<String>,
    ) -> Result<DigestAlgorithm, EngineError> {
        builds::check_digest_algorithm(self, requested).await
    }

    /// The one fully qualified name a short name stands for: the image
    /// built here (`localhost/NAME`) or the first candidate the store has
    /// an image of, else the first a pull tries.  A name with a registry or
    /// a digest, or an image id, is itself.
    async fn image_qualify(&self, name: String) -> Result<Qualified, EngineError> {
        builds::qualify(self, name).await
    }

    /// The image `name` as the store has it: its ids, digests, manifest and
    /// configuration (an `ImageDocuments` in the document of the reply, or
    /// in the pipe of its descriptor).
    #[zlink(return_fds)]
    async fn image_documents(
        &self,
        name: String,
    ) -> (Result<ImageDocumented, EngineError>, Vec<OwnedFd>) {
        builds::documents(self, name).await
    }

    /// Download `url` (http or https, through the proxies and with the
    /// certificates of the registries) into `file`, the descriptor of a
    /// regular file the client opened for writing: at most `limit` bytes (more is the error
    /// `InvalidArgument` with the cause `too large`).
    async fn url_fetch(
        &self,
        url: String,
        limit: u64,
        file: u32,
        #[zlink(fds)] fds: Vec<OwnedFd>,
    ) -> Result<UrlFetched, EngineError> {
        builds::url_fetch(self, url, limit, file, fds).await
    }
}

/// The interface as the macro described it (the binary serves the file).
#[cfg(test)]
pub(super) fn description() -> String {
    format!("{}", __Engine_INTERFACE_0)
}
