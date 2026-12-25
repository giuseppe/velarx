// SPDX-License-Identifier: Apache-2.0
//! The control API of BuildKit (`moby.buildkit.v1.Control`) and the
//! gateway of a client's build function (`moby.buildkit.v1.frontend.
//! LLBBridge`), served on a connection a client opened with `POST /grpc`.
//!
//! A `Solve` is a job, named by the client (`Ref`): `Status` follows its
//! progress, from its start whenever it is asked.  A `Solve` without a
//! frontend is buildx's: the client runs its build function, which calls
//! the gateway (each call carries the job as `buildid`): its `Solve` with
//! `dockerfile.v0` builds, its `Return` hands the result to the job, which
//! answers what the exporter made of it.

use crate::attrs::{self, ContextSource, DOCKERFILE_FRONTEND};
use crate::proto::moby::buildkit::v1::{apicaps::ApiCap, types};
use crate::proto::moby::buildkit::v1::{
    control_server::{Control, ControlServer},
    frontend::{
        self as gateway,
        llb_bridge_server::{LlbBridge, LlbBridgeServer},
    },
    BuildHistoryEvent, BuildHistoryRequest, BytesMessage, DiskUsageRequest, DiskUsageResponse,
    InfoRequest, InfoResponse, ListWorkersRequest, ListWorkersResponse, PruneRequest, SolveRequest,
    SolveResponse, StatusRequest, StatusResponse, UpdateBuildHistoryRequest,
    UpdateBuildHistoryResponse, UsageRecord,
};
use crate::session::{Session, Sessions};
use crate::status::{now, Progress};
use crate::{filesync, BuildRequest, Builds};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::os::fd::OwnedFd;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_stream::Stream;
use tonic::{Code, Request, Response, Status};
use velarx_proto::buildspec::{
    BuildContextKind, BuildContextSpec, BuildEventKind, BuildSecretKind, BuildSecretSpec,
};

/// The version of BuildKit's API this is (that of the vendored protos),
/// as `Info` and the workers tell it.
const API_VERSION: &str = "v0.35.2";

/// The finished jobs whose progress is kept for a `Status` that comes late.
const KEPT_JOBS: usize = 64;

/// The metadata key that names the job of a call of the gateway.
const BUILD_ID: &str = "buildid";

type Streamed<T> = Pin<Box<dyn Stream<Item = Result<T, Status>> + Send>>;

/// An image a build made.
#[derive(Debug, Clone)]
struct Built {
    id: String,
    tags: Vec<String>,
}

impl Built {
    /// The digest of the image (its id), as BuildKit's clients read it.
    fn digest(&self) -> String {
        if self.id.contains(':') {
            self.id.clone()
        } else {
            format!("sha256:{}", self.id)
        }
    }
}

/// What a job's `Return` brings: the image of the build function, none
/// when it built nothing.
type Returned = Result<Option<Built>, Status>;

/// The build function of a client, while it runs.
struct Gateway {
    solver: Arc<Solver>,
    /// The images its `Solve`s made, by the ids of their refs
    results: Mutex<HashMap<String, Built>>,
    returned: Mutex<Option<tokio::sync::oneshot::Sender<Returned>>>,
}

/// A `Solve`: its progress, and the gateway of its build function.
pub(crate) struct Job {
    name: String,
    log: Mutex<Vec<StatusResponse>>,
    /// The number of messages of the log, and whether the job ended
    tick: tokio::sync::watch::Sender<(usize, bool)>,
    /// The build function, once the `Solve` took it
    gateway: tokio::sync::watch::Sender<Option<Arc<Gateway>>>,
}

impl Job {
    fn push(&self, m: StatusResponse) {
        let n = {
            let mut log = self.log.lock().unwrap_or_else(|e| e.into_inner());
            log.push(m);
            log.len()
        };
        self.tick.send_modify(|t| t.0 = n);
    }

    fn finish(&self) {
        self.tick.send_modify(|t| t.1 = true);
    }

    /// Its progress from the start, until it ended.
    fn follow(self: Arc<Self>) -> impl Stream<Item = Result<StatusResponse, Status>> + Send {
        let mut tick = self.tick.subscribe();
        async_stream_of(move |tx| async move {
            let mut sent = 0;
            loop {
                let (n, done) = *tick.borrow_and_update();
                let new: Vec<StatusResponse> = {
                    let log = self.log.lock().unwrap_or_else(|e| e.into_inner());
                    log[sent.min(log.len())..n.min(log.len())].to_vec()
                };
                sent = n;
                for m in new {
                    if tx.send(Ok(m)).await.is_err() {
                        return;
                    }
                }
                if done || tick.changed().await.is_err() {
                    return;
                }
            }
        })
    }
}

/// The stream of what `body` sends on its channel.
fn async_stream_of<T, F, Fut>(body: F) -> impl Stream<Item = Result<T, Status>> + Send
where
    T: Send + 'static,
    F: FnOnce(tokio::sync::mpsc::Sender<Result<T, Status>>) -> Fut,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let (tx, rx) = tokio::sync::mpsc::channel(16);
    tokio::spawn(body(tx));
    tokio_stream::wrappers::ReceiverStream::new(rx)
}

/// The jobs of a builder, the running ones and the last that ended.
#[derive(Clone, Default)]
pub(crate) struct Jobs {
    inner: Arc<Mutex<JobsInner>>,
    added: Arc<tokio::sync::watch::Sender<u64>>,
}

#[derive(Default)]
struct JobsInner {
    jobs: HashMap<String, Arc<Job>>,
    ended: VecDeque<String>,
}

impl Jobs {
    fn locked(&self) -> std::sync::MutexGuard<'_, JobsInner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Start the job `name`: it ends when what is returned is dropped.
    fn start(&self, name: &str) -> Result<Running, Status> {
        let job = Arc::new(Job {
            name: name.to_string(),
            log: Mutex::new(Vec::new()),
            tick: tokio::sync::watch::channel((0, false)).0,
            gateway: tokio::sync::watch::channel(None).0,
        });
        {
            let mut inner = self.locked();
            if inner.jobs.contains_key(name) {
                return Err(Status::already_exists(format!("the build {name} exists")));
            }
            inner.jobs.insert(name.to_string(), job.clone());
        }
        self.added.send_modify(|n| *n += 1);
        Ok(Running {
            jobs: self.clone(),
            job,
        })
    }

    fn ended(&self, job: &Job) {
        job.gateway.send_replace(None);
        job.finish();
        let mut inner = self.locked();
        inner.ended.push_back(job.name.clone());
        while inner.ended.len() > KEPT_JOBS {
            if let Some(old) = inner.ended.pop_front() {
                inner.jobs.remove(&old);
            }
        }
    }

    fn lookup(&self, name: &str) -> Option<Arc<Job>> {
        self.locked().jobs.get(name).cloned()
    }

    /// The job `name`, once it started.
    async fn wait(&self, name: &str) -> Arc<Job> {
        let mut added = self.added.subscribe();
        loop {
            if let Some(job) = self.lookup(name) {
                return job;
            }
            if added.changed().await.is_err() {
                std::future::pending::<()>().await;
            }
        }
    }
}

/// A job that runs: it ends when this is dropped, when its `Solve`
/// answered or the client went away.
struct Running {
    jobs: Jobs,
    job: Arc<Job>,
}

impl Drop for Running {
    fn drop(&mut self) {
        self.jobs.ended(&self.job);
    }
}

/// What builds the Dockerfiles of a job.
struct Solver {
    sessions: Sessions,
    builds: Arc<dyn Builds>,
    session: String,
    names: Vec<String>,
    entitlements: Vec<String>,
    cache_from: Vec<String>,
    cache_to: Vec<String>,
}

fn internal(e: impl std::fmt::Display) -> Status {
    Status::internal(e.to_string())
}

/// A directory made for what is received into it.
async fn made(dir: std::path::PathBuf) -> Result<std::path::PathBuf, Status> {
    tokio::fs::create_dir(&dir).await.map_err(internal)?;
    Ok(dir)
}

/// The text of `path` when it is there.
async fn text_of(path: &std::path::Path) -> Result<Option<String>, Status> {
    match tokio::fs::read_to_string(path).await {
        Ok(t) => Ok(Some(t)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(Status::invalid_argument(format!(
            "{}: {e}",
            path.file_name().unwrap_or_default().to_string_lossy()
        ))),
    }
}

impl Solver {
    /// Build with the `dockerfile.v0` frontend and the attributes `attrs`
    /// (more caches to read: `cache_from`).
    async fn dockerfile(
        &self,
        job: &Job,
        attrs: &HashMap<String, String>,
        cache_from: &[String],
    ) -> Result<Built, Status> {
        let mut fe = attrs::frontend_of(attrs, &self.entitlements)?;
        let spec = &mut fe.spec;
        spec.tags = self.names.clone();
        spec.flags
            .cache_from
            .extend(self.cache_from.iter().cloned());
        spec.flags.cache_from.extend(cache_from.iter().cloned());
        spec.flags.cache_to.extend(self.cache_to.iter().cloned());
        let session = self.sessions.get(&self.session).await?;
        let options = &self.sessions.options;
        let work = tempfile::Builder::new()
            .prefix("buildkit-")
            .tempdir_in(&options.work_dir)
            .map_err(|e| internal(format!("{}: {e}", options.work_dir.display())))?;
        let mut budget = options.max_context;
        // the Dockerfile, and the ignore file next to it
        let mut excludes = None;
        let containerfile = match &fe.dockerfile_local {
            Some(local) => {
                let dir = made(work.path().join("dockerfile")).await?;
                let ignore = format!("{}.dockerignore", fe.filename);
                let wanted = [fe.filename.clone(), ignore.clone()];
                filesync::receive(&session, local, &wanted, &[], &dir, &mut budget).await?;
                if let Some(text) = text_of(&dir.join(&ignore)).await? {
                    excludes = Some(filesync::ignore_patterns(&text));
                }
                Some(text_of(&dir.join(&fe.filename)).await?.ok_or_else(|| {
                    Status::invalid_argument(format!(
                        "failed to read dockerfile: open {}: no such file or directory",
                        fe.filename
                    ))
                })?)
            }
            None => None,
        };
        // the context, without what its .dockerignore leaves out
        let context = match &fe.context {
            ContextSource::Local(name) => {
                let excludes = match excludes {
                    Some(e) => e,
                    None => {
                        let dir = made(work.path().join("ignore")).await?;
                        let wanted = [".dockerignore".to_string()];
                        filesync::receive(&session, name, &wanted, &[], &dir, &mut budget).await?;
                        text_of(&dir.join(".dockerignore"))
                            .await?
                            .map(|t| filesync::ignore_patterns(&t))
                            .unwrap_or_default()
                    }
                };
                let dir = made(work.path().join("context")).await?;
                filesync::receive(&session, name, &[], &excludes, &dir, &mut budget).await?;
                Some(open_dir(&dir)?)
            }
            ContextSource::Remote(_) => None,
        };
        for (n, (name, local)) in fe.named_locals.iter().enumerate() {
            let dir = made(work.path().join(format!("named-{n}"))).await?;
            filesync::receive(&session, local, &[], &[], &dir, &mut budget).await?;
            fe.spec.contexts.push(BuildContextSpec {
                name: name.clone(),
                kind: BuildContextKind::Host,
                source: dir.to_string_lossy().into_owned(),
            });
        }
        // what the Dockerfile mounts of the client
        let mounts = containerfile
            .as_deref()
            .map(attrs::mounts_of)
            .unwrap_or_default();
        for id in mounts.secrets {
            if let Some(data) = session.secret(&id).await? {
                use base64::Engine as _;
                fe.spec.secrets.push(BuildSecretSpec {
                    id,
                    kind: BuildSecretKind::Value,
                    source: base64::engine::general_purpose::STANDARD.encode(data),
                });
            }
        }
        let mut agents = Vec::new();
        for id in mounts.ssh {
            if session.has_agent(&id).await {
                agents.push(id);
            }
        }
        let broker = if agents.is_empty() {
            None
        } else {
            fe.spec.ssh = agents.clone();
            Some(crate::ssh::broker(session.clone(), agents).map_err(internal)?)
        };
        let (agents, broker_task) = match broker {
            Some((fd, task)) => (Some(fd), Some(task)),
            None => (None, None),
        };
        let events = self
            .builds
            .build(BuildRequest {
                spec: fe.spec,
                context,
                containerfile,
                access: Default::default(),
                agents,
            })
            .await
            .map_err(Status::invalid_argument)?;
        let built = self.follow(job, events, &session).await;
        if let Some(task) = broker_task {
            task.abort();
        }
        drop(work);
        built
    }

    /// The events of a build until its end: its progress to the job, its
    /// questions for credentials to the session.
    async fn follow(
        &self,
        job: &Job,
        mut events: tokio::sync::mpsc::Receiver<velarx_proto::buildspec::BuildEvent>,
        session: &Arc<Session>,
    ) -> Result<Built, Status> {
        let mut progress = Progress::new(&job.name);
        while let Some(ev) = events.recv().await {
            if let Some(m) = progress.event(&ev, now()) {
                job.push(m);
            }
            match ev.kind {
                BuildEventKind::Credentials => {
                    let (builds, session) = (self.builds.clone(), session.clone());
                    tokio::spawn(async move {
                        let creds = credentials_of(&session, &ev.scopes).await;
                        if let Err(e) = builds.answer(&ev.ask, creds).await {
                            tracing::debug!("the answer to the question {}: {e}", ev.ask);
                        }
                    });
                }
                BuildEventKind::Complete => {
                    return Ok(Built {
                        id: ev.text,
                        tags: ev.tags,
                    })
                }
                BuildEventKind::Error => return Err(Status::unknown(ev.text)),
                _ => {}
            }
        }
        Err(Status::aborted("the build ended without a result"))
    }
}

/// The registry a scope of a question for credentials is on, as the
/// clients name it.
fn registry_of(scope: &str) -> &str {
    match scope.split('/').next().unwrap_or(scope) {
        "docker.io" | "index.docker.io" => "registry-1.docker.io",
        host => host,
    }
}

/// What the session has for the registries of `scopes`, by scope.
async fn credentials_of(
    session: &Session,
    scopes: &[String],
) -> BTreeMap<String, velarx_registry::auth::Credentials> {
    let mut out = BTreeMap::new();
    for scope in scopes {
        match session.credentials(registry_of(scope)).await {
            Ok(Some(c)) => {
                out.insert(scope.clone(), c);
            }
            Ok(None) => {}
            Err(e) => tracing::debug!("the credentials of {scope} of the client: {e}"),
        }
    }
    out
}

/// `dir`, opened as a directory.
fn open_dir(dir: &std::path::Path) -> Result<OwnedFd, Status> {
    use rustix::fs::{Mode, OFlags};
    rustix::fs::open(
        dir,
        OFlags::DIRECTORY | OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| internal(format!("{}: {e}", dir.display())))
}

/// What a `Solve` answers of `built`.
fn exported(built: Option<Built>) -> SolveResponse {
    let mut r = SolveResponse::default();
    if let Some(b) = built {
        r.exporter_response
            .insert("containerimage.digest".into(), b.digest());
        r.exporter_response
            .insert("containerimage.config.digest".into(), b.digest());
        if !b.tags.is_empty() {
            r.exporter_response
                .insert("image.name".into(), b.tags.join(","));
        }
    }
    r
}

/// The platform of this host, as Go names it.
fn host_platform() -> crate::proto::pb::Platform {
    let (architecture, variant) = match std::env::consts::ARCH {
        "x86_64" => ("amd64", ""),
        "x86" => ("386", ""),
        "aarch64" => ("arm64", ""),
        "arm" => ("arm", "v7"),
        "powerpc64" => ("ppc64le", ""),
        "loongarch64" => ("loong64", ""),
        other => (other, ""),
    };
    crate::proto::pb::Platform {
        architecture: architecture.into(),
        os: "linux".into(),
        variant: variant.into(),
        ..Default::default()
    }
}

fn version() -> types::BuildkitVersion {
    types::BuildkitVersion {
        package: "github.com/velarx-project/velarx".into(),
        version: format!("{API_VERSION}+velarx-{}", env!("CARGO_PKG_VERSION")),
        revision: String::new(),
        dockerfile_version: String::new(),
    }
}

fn worker() -> types::WorkerRecord {
    types::WorkerRecord {
        id: "velarx".into(),
        labels: HashMap::from([(
            "org.mobyproject.buildkit.worker.executor".to_string(),
            "velarx".to_string(),
        )]),
        platforms: vec![host_platform()],
        buildkit_version: Some(version()),
        ..Default::default()
    }
}

/// The capabilities of the gateway: what a build function may call.
fn frontend_caps() -> Vec<ApiCap> {
    [
        "solve.base",
        "return",
        "proto.refarray",
        "gateway.solve.metadata",
        "gateway.solve.evaluate",
        "gateway.evaluate",
        "gateway.warnings",
        "frontend.caps",
    ]
    .into_iter()
    .map(|id| ApiCap {
        id: id.into(),
        enabled: true,
        ..Default::default()
    })
    .collect()
}

struct ControlService {
    sessions: Sessions,
    builds: Arc<dyn Builds>,
}

impl ControlService {
    async fn solve_job(&self, job: &Job, req: SolveRequest) -> Result<SolveResponse, Status> {
        if req.definition.is_some() {
            return Err(Status::unimplemented(
                "velarx builds Dockerfiles (the dockerfile.v0 frontend), not LLB definitions",
            ));
        }
        if !req.frontend_inputs.is_empty() {
            return Err(Status::unimplemented(
                "velarx does not build with frontend inputs",
            ));
        }
        let solver = self.solver(&req)?;
        match req.frontend.as_str() {
            DOCKERFILE_FRONTEND => {
                let built = solver.dockerfile(job, &req.frontend_attrs, &[]).await?;
                Ok(exported(Some(built)))
            }
            other => Err(Status::unimplemented(format!(
                "velarx builds Dockerfiles itself (the dockerfile.v0 frontend), not with the \
                 frontend {other:?} (# syntax= images, BUILDKIT_SYNTAX)"
            ))),
        }
    }

    /// buildx's `Solve`: the client's build function calls the gateway,
    /// and its `Return` is the result.
    async fn gateway_job(&self, job: &Job, req: SolveRequest) -> Result<SolveResponse, Status> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        job.gateway.send_replace(Some(Arc::new(Gateway {
            solver: Arc::new(self.solver(&req)?),
            results: Mutex::new(HashMap::new()),
            returned: Mutex::new(Some(tx)),
        })));
        match rx.await {
            Ok(returned) => returned.map(exported),
            Err(_) => Err(Status::cancelled(
                "the build function of the client ended without a result",
            )),
        }
    }

    fn solver(&self, req: &SolveRequest) -> Result<Solver, Status> {
        let names = attrs::names_of(
            &req.exporters,
            &req.exporter_deprecated,
            &req.exporter_attrs_deprecated,
            req.enable_session_exporter,
        )?;
        let (cache_from, cache_to) = attrs::cache_of(req.cache.as_ref())?;
        Ok(Solver {
            sessions: self.sessions.clone(),
            builds: self.builds.clone(),
            session: req.session.clone(),
            names,
            entitlements: req.entitlements.clone(),
            cache_from,
            cache_to,
        })
    }
}

#[tonic::async_trait]
impl Control for ControlService {
    async fn disk_usage(
        &self,
        _: Request<DiskUsageRequest>,
    ) -> Result<Response<DiskUsageResponse>, Status> {
        Ok(Response::new(DiskUsageResponse::default()))
    }

    type PruneStream = Streamed<UsageRecord>;

    async fn prune(&self, _: Request<PruneRequest>) -> Result<Response<Self::PruneStream>, Status> {
        let (ids, space) = self.builds.prune().await.map_err(Status::unknown)?;
        let mut space = Some(i64::try_from(space).unwrap_or(i64::MAX));
        let records: Vec<Result<UsageRecord, Status>> = ids
            .into_iter()
            .map(|id| {
                Ok(UsageRecord {
                    id,
                    // (the bytes freed are the first's: the clients add
                    // them up)
                    size: space.take().unwrap_or(0),
                    record_type: "regular".into(),
                    ..Default::default()
                })
            })
            .collect();
        Ok(Response::new(Box::pin(tokio_stream::iter(records))))
    }

    async fn solve(&self, req: Request<SolveRequest>) -> Result<Response<SolveResponse>, Status> {
        let req = req.into_inner();
        if req.r#ref.is_empty() {
            return Err(Status::invalid_argument("a Solve without a Ref"));
        }
        let running = self.sessions.jobs.start(&req.r#ref)?;
        let job = &running.job;
        let answer = if req.frontend.is_empty() && req.definition.is_none() {
            self.gateway_job(job, req).await
        } else {
            self.solve_job(job, req).await
        };
        answer.map(Response::new)
    }

    type StatusStream = Streamed<StatusResponse>;

    async fn status(
        &self,
        req: Request<StatusRequest>,
    ) -> Result<Response<Self::StatusStream>, Status> {
        let name = req.into_inner().r#ref;
        let jobs = self.sessions.jobs.clone();
        let wait = self.sessions.options.session_wait;
        let stream = async_stream_of(move |tx| async move {
            // (a Status may come before its Solve, not long before)
            let job = tokio::select! {
                job = tokio::time::timeout(wait, jobs.wait(&name)) => match job {
                    Ok(job) => job,
                    Err(_) => {
                        let _ = tx.send(Err(Status::not_found(format!("no build {name}")))).await;
                        return;
                    }
                },
                _ = tx.closed() => return,
            };
            let mut follow = std::pin::pin!(job.follow());
            while let Some(m) = tokio_stream::StreamExt::next(&mut follow).await {
                if tx.send(m).await.is_err() {
                    return;
                }
            }
        });
        Ok(Response::new(Box::pin(stream)))
    }

    type SessionStream = Streamed<BytesMessage>;

    async fn session(
        &self,
        _: Request<tonic::Streaming<BytesMessage>>,
    ) -> Result<Response<Self::SessionStream>, Status> {
        Err(Status::unimplemented(
            "the session of a client is a connection of its own (POST /session)",
        ))
    }

    async fn list_workers(
        &self,
        _: Request<ListWorkersRequest>,
    ) -> Result<Response<ListWorkersResponse>, Status> {
        Ok(Response::new(ListWorkersResponse {
            record: vec![worker()],
        }))
    }

    async fn info(&self, _: Request<InfoRequest>) -> Result<Response<InfoResponse>, Status> {
        Ok(Response::new(InfoResponse {
            buildkit_version: Some(version()),
        }))
    }

    type ListenBuildHistoryStream = Streamed<BuildHistoryEvent>;

    async fn listen_build_history(
        &self,
        _: Request<BuildHistoryRequest>,
    ) -> Result<Response<Self::ListenBuildHistoryStream>, Status> {
        Err(Status::unimplemented("velarx keeps no history of builds"))
    }

    async fn update_build_history(
        &self,
        _: Request<UpdateBuildHistoryRequest>,
    ) -> Result<Response<UpdateBuildHistoryResponse>, Status> {
        Err(Status::unimplemented("velarx keeps no history of builds"))
    }
}

struct Bridge {
    sessions: Sessions,
}

impl Bridge {
    /// The job the call names (`buildid`) and its build function, once its
    /// `Solve` came.
    async fn gateway<T>(&self, req: &Request<T>) -> Result<(Arc<Job>, Arc<Gateway>), Status> {
        let id = req
            .metadata()
            .get(BUILD_ID)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| Status::invalid_argument("a call of the gateway without a buildid"))?
            .to_string();
        let wait = async {
            let job = self.sessions.jobs.wait(&id).await;
            let mut gateway = job.gateway.subscribe();
            let mut tick = job.tick.subscribe();
            loop {
                if let Some(g) = gateway.borrow_and_update().clone() {
                    return Ok((job, g));
                }
                if tick.borrow_and_update().1 {
                    return Err(Status::failed_precondition(format!(
                        "the build {id} has no build function"
                    )));
                }
                tokio::select! {
                    _ = gateway.changed() => {}
                    _ = tick.changed() => {}
                }
            }
        };
        tokio::time::timeout(self.sessions.options.session_wait, wait)
            .await
            .map_err(|_| Status::not_found(format!("no build {id}")))?
    }
}

fn not_here(what: &str) -> Status {
    Status::unimplemented(format!("velarx does not serve {what} to a build function"))
}

#[tonic::async_trait]
impl LlbBridge for Bridge {
    async fn resolve_image_config(
        &self,
        _: Request<gateway::ResolveImageConfigRequest>,
    ) -> Result<Response<gateway::ResolveImageConfigResponse>, Status> {
        Err(not_here("the configurations of images"))
    }

    async fn resolve_source_meta(
        &self,
        _: Request<gateway::ResolveSourceMetaRequest>,
    ) -> Result<Response<gateway::ResolveSourceMetaResponse>, Status> {
        Err(not_here("the metadata of sources"))
    }

    async fn solve(
        &self,
        req: Request<gateway::SolveRequest>,
    ) -> Result<Response<gateway::SolveResponse>, Status> {
        let (job, gateway) = self.gateway(&req).await?;
        let req = req.into_inner();
        if req.definition.is_some() {
            return Err(Status::unimplemented(
                "velarx builds Dockerfiles (the dockerfile.v0 frontend), not LLB definitions",
            ));
        }
        if !req.frontend_inputs.is_empty() {
            return Err(Status::unimplemented(
                "velarx does not build with frontend inputs",
            ));
        }
        if req.frontend.is_empty() {
            return Ok(Response::new(gateway::SolveResponse {
                result: Some(gateway::Result::default()),
                ..Default::default()
            }));
        }
        if req.frontend != DOCKERFILE_FRONTEND {
            return Err(Status::unimplemented(format!(
                "velarx builds Dockerfiles itself (the dockerfile.v0 frontend), not with the \
                 frontend {:?}",
                req.frontend
            )));
        }
        let mut cache_from = Vec::new();
        for e in &req.cache_imports {
            let entry = crate::proto::moby::buildkit::v1::CacheOptionsEntry {
                r#type: e.r#type.clone(),
                attrs: e.attrs.clone(),
            };
            let options = crate::proto::moby::buildkit::v1::CacheOptions {
                imports: vec![entry],
                ..Default::default()
            };
            cache_from.extend(attrs::cache_of(Some(&options))?.0);
        }
        let built = gateway
            .solver
            .dockerfile(&job, &req.frontend_opt, &cache_from)
            .await?;
        let id = built.id.clone();
        gateway
            .results
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id.clone(), built);
        Ok(Response::new(gateway::SolveResponse {
            r#ref: String::new(),
            result: Some(gateway::Result {
                result: Some(gateway::result::Result::Ref(gateway::Ref { id, def: None })),
                ..Default::default()
            }),
        }))
    }

    async fn read_file(
        &self,
        _: Request<gateway::ReadFileRequest>,
    ) -> Result<Response<gateway::ReadFileResponse>, Status> {
        Err(not_here("the files of a result"))
    }

    async fn read_dir(
        &self,
        _: Request<gateway::ReadDirRequest>,
    ) -> Result<Response<gateway::ReadDirResponse>, Status> {
        Err(not_here("the directories of a result"))
    }

    async fn stat_file(
        &self,
        _: Request<gateway::StatFileRequest>,
    ) -> Result<Response<gateway::StatFileResponse>, Status> {
        Err(not_here("the files of a result"))
    }

    async fn evaluate(
        &self,
        req: Request<gateway::EvaluateRequest>,
    ) -> Result<Response<gateway::EvaluateResponse>, Status> {
        // (a result is built when its Solve answers)
        self.gateway(&req).await?;
        Ok(Response::new(gateway::EvaluateResponse {}))
    }

    async fn ping(
        &self,
        _: Request<gateway::PingRequest>,
    ) -> Result<Response<gateway::PongResponse>, Status> {
        Ok(Response::new(gateway::PongResponse {
            frontend_api_caps: frontend_caps(),
            llb_caps: Vec::new(),
            workers: vec![worker()],
        }))
    }

    async fn r#return(
        &self,
        req: Request<gateway::ReturnRequest>,
    ) -> Result<Response<gateway::ReturnResponse>, Status> {
        let (_, gateway) = self.gateway(&req).await?;
        let req = req.into_inner();
        let returned = match (req.error, req.result.and_then(|r| r.result)) {
            (Some(e), _) if e.code != 0 => Err(Status::new(Code::from(e.code), e.message)),
            (_, None) => Ok(None),
            (_, Some(gateway::result::Result::Ref(r))) if r.id.is_empty() => Ok(None),
            (_, Some(gateway::result::Result::Ref(gateway::Ref { id, .. })))
            | (_, Some(gateway::result::Result::RefDeprecated(id))) => gateway
                .results
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&id)
                .cloned()
                .map(Some)
                .ok_or_else(|| Status::invalid_argument(format!("no result {id}"))),
            (_, Some(_)) => Err(Status::unimplemented(
                "velarx builds one image at a time, not a map of results",
            )),
        };
        let sender = gateway
            .returned
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
            .ok_or_else(|| Status::failed_precondition("the build returned already"))?;
        let _ = sender.send(returned);
        Ok(Response::new(gateway::ReturnResponse {}))
    }

    async fn inputs(
        &self,
        _: Request<gateway::InputsRequest>,
    ) -> Result<Response<gateway::InputsResponse>, Status> {
        Ok(Response::new(gateway::InputsResponse::default()))
    }

    async fn new_container(
        &self,
        _: Request<gateway::NewContainerRequest>,
    ) -> Result<Response<gateway::NewContainerResponse>, Status> {
        Err(not_here("containers"))
    }

    async fn release_container(
        &self,
        _: Request<gateway::ReleaseContainerRequest>,
    ) -> Result<Response<gateway::ReleaseContainerResponse>, Status> {
        Err(not_here("containers"))
    }

    type ExecProcessStream = Streamed<gateway::ExecMessage>;

    async fn exec_process(
        &self,
        _: Request<tonic::Streaming<gateway::ExecMessage>>,
    ) -> Result<Response<Self::ExecProcessStream>, Status> {
        Err(not_here("containers"))
    }

    async fn read_file_container(
        &self,
        _: Request<gateway::ReadFileRequest>,
    ) -> Result<Response<gateway::ReadFileResponse>, Status> {
        Err(not_here("containers"))
    }

    async fn read_dir_container(
        &self,
        _: Request<gateway::ReadDirRequest>,
    ) -> Result<Response<gateway::ReadDirResponse>, Status> {
        Err(not_here("containers"))
    }

    async fn stat_file_container(
        &self,
        _: Request<gateway::StatFileRequest>,
    ) -> Result<Response<gateway::StatFileResponse>, Status> {
        Err(not_here("containers"))
    }

    async fn warn(
        &self,
        req: Request<gateway::WarnRequest>,
    ) -> Result<Response<gateway::WarnResponse>, Status> {
        let w = req.into_inner();
        tracing::debug!(
            "a warning of a build function: {}",
            String::from_utf8_lossy(&w.short)
        );
        Ok(Response::new(gateway::WarnResponse {}))
    }
}

/// Serve BuildKit's control API and the gateway on the connection a
/// client opened on `io` (`POST /grpc`, upgraded to h2c and relayed): this
/// end is the HTTP/2 server.  It returns when the connection ends.  The
/// builds are `builds`'; their sessions, jobs and progress are those of
/// `sessions`, which every connection of the builder shares.  `headers`
/// are the request's, by their names in lower case (none is read).
pub async fn serve_control<I>(
    io: I,
    headers: &BTreeMap<String, Vec<String>>,
    sessions: &Sessions,
    builds: Arc<dyn Builds>,
) -> Result<(), String>
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    tracing::debug!("a control connection ({} headers)", headers.len());
    let routes = tonic::service::Routes::new(ControlServer::new(ControlService {
        sessions: sessions.clone(),
        builds,
    }))
    .add_service(LlbBridgeServer::new(Bridge {
        sessions: sessions.clone(),
    }));
    crate::h2::serve(io, routes)
        .await
        .map_err(|e| format!("the control connection: {e}"))
}
