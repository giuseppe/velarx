// SPDX-License-Identifier: Apache-2.0
//! The builder: the builds of one `velarx-build` process over the engine
//! it is a client of, and the service `org.velarx.Builder` that the
//! frontends (velarx-api, velarx-kube) call (`velarx-build service`).  The
//! command line runs its build in the process, through the same
//! [`Builder`].

use crate::front::{self, EventOut, Front, FrontError, Host};
use crate::{BuildService, BuildSettings, ByteStream};
use std::os::fd::OwnedFd;
use std::sync::Arc;
use tracing::warn;
use velarx_proto::buildspec::{BuildClient, BuildEvent, BuildSpec};
use velarx_proto::connect::{self, Dial};
use velarx_proto::descriptors::Descriptors;
use velarx_proto::engine::{Ack, EngineError, EngineProxy, Stream};

/// The most bytes of the answer of a build to a question for credentials,
/// and of the credentials a call carries.
const MAX_ACCESS: u64 = 1 << 20;

/// The builds of this process.
pub struct Builder {
    pub front: Arc<Front>,
    pub host: Arc<EngineHost>,
    /// The engine, for what the builder asks it itself
    dial: Dial,
    /// The connections of the service: a build counts as one while it
    /// runs, so that the service does not leave idle under it
    activity: std::sync::OnceLock<Arc<velarx_activation::Activity>>,
    #[cfg(feature = "buildkit")]
    sessions: velarx_buildkit::Sessions,
}

impl Builder {
    /// The builder of `config`, a client of the engine `dial` reaches.
    pub fn new(config: Arc<velarx_config::Config>, dial: Dial) -> anyhow::Result<Arc<Self>> {
        let backend = crate::varlink::VarlinkBackend::new(
            dial.clone(),
            config.server.state_dir.join("build"),
        );
        let build = &config.build;
        let builds = BuildService::new(
            Arc::new(backend),
            // (contexts and layers can be large: on the disk of the store,
            // not in the state directory, a tmpfs)
            config.paths().build(),
            // (the worker and the git helper are modes of this binary, even
            // if it was replaced since it started)
            Some(std::path::PathBuf::from("/proc/self/exe")),
            BuildSettings {
                limits: crate::copy::Limits {
                    max_bytes: build.max_extract_gib.saturating_mul(1 << 30),
                    max_entries: build.max_extract_entries,
                },
                worker_timeout: std::time::Duration::from_secs(build.worker_timeout_secs),
                max_concurrent: build.max_concurrent,
                max_pending: build.max_pending,
                max_scratch: build.max_scratch_gib.saturating_mul(1 << 30),
                entitlements: build.insecure_entitlements.clone(),
                store: store_paths(&config),
            },
        )?;
        #[cfg(feature = "buildkit")]
        let sessions = velarx_buildkit::Sessions::new(velarx_buildkit::Options {
            work_dir: config.paths().build().join("buildkit"),
            session_wait: std::time::Duration::from_secs(build.session_wait_secs),
            max_context: build.max_session_context_gib.saturating_mul(1 << 30),
        });
        Ok(Arc::new(Self {
            front: Arc::new(Front::new(Arc::new(builds), config)),
            host: Arc::new(EngineHost { dial: dial.clone() }),
            dial,
            activity: std::sync::OnceLock::new(),
            #[cfg(feature = "buildkit")]
            sessions,
        }))
    }

    /// The service serves the builds with `activity`.
    pub fn serving(&self, activity: Arc<velarx_activation::Activity>) {
        let _ = self.activity.set(activity);
    }

    /// What keeps the service from leaving while a build runs.
    pub fn busy(&self) -> Option<velarx_activation::Busy> {
        self.activity.get().map(velarx_activation::Busy::new)
    }

    /// The builds stop as builds asked to stop do (their RUN containers
    /// are removed): how many did not in `limit`.
    pub async fn stop(&self, limit: std::time::Duration) -> usize {
        self.front.builds.stop_all(limit).await
    }

    /// Remove the build cache nothing uses: the engine's (`BuildPrune`).
    pub async fn prune(&self) -> Result<velarx_proto::workload::BuildPruned, String> {
        let mut conn = connect::connect_checked_via(&self.dial)
            .await
            .map_err(|e| e.to_string())?;
        conn.build_prune()
            .await
            .map_err(|e| format!("the engine: {e}"))?
            .map_err(|e| e.to_string())
    }
}

/// The directories of the store of `config`: a build writes in them, so
/// they are no part of what it reads.
pub(crate) fn store_paths(config: &velarx_config::Config) -> Vec<std::path::PathBuf> {
    vec![config.server.root_dir.clone(), config.storage.root.clone()]
}

/// What the builds have of the engine: its events, the export of a
/// container.
pub struct EngineHost {
    dial: Dial,
}

#[async_trait::async_trait]
impl Host for EngineHost {
    async fn image_event(&self, action: &str, id: &str) {
        let emitted = async {
            let mut conn = connect::connect_checked_via(&self.dial)
                .await
                .map_err(|e| e.to_string())?;
            conn.event_emit(velarx_proto::workload::EventKind::Image, action, id)
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())
        };
        if let Err(e) = emitted.await {
            warn!("the event {action} of the image {id}: {e}");
        }
    }

    async fn export(&self, id: &str) -> Result<ByteStream, String> {
        let mut conn = connect::connect_checked_via(&self.dial)
            .await
            .map_err(|e| e.to_string())?;
        let (reply, fds) = conn
            .container_export(id)
            .await
            .map_err(|e| format!("the engine: {e}"))?;
        reply.map_err(|e| e.to_string())?;
        let fd = connect::take_fd(fds, 0).ok_or("the engine sent no export")?;
        let pipe =
            tokio::net::unix::pipe::Receiver::from_owned_fd(fd).map_err(|e| e.to_string())?;
        Ok(front::PipeSource(Some(pipe)).into_stream("the export".into()))
    }
}

/// The events of a build, as JSON lines on the write end of a pipe; the
/// reader that closes its end stops the build.
pub struct PipeEvents(tokio::net::unix::pipe::Sender);

impl PipeEvents {
    pub fn new(write: OwnedFd) -> std::io::Result<Self> {
        Ok(Self(tokio::net::unix::pipe::Sender::from_owned_fd(write)?))
    }
}

impl EventOut for PipeEvents {
    async fn send(&mut self, event: &BuildEvent) -> bool {
        use tokio::io::AsyncWriteExt;
        let Ok(mut line) = serde_json::to_vec(event) else {
            return true;
        };
        line.push(b'\n');
        self.0.write_all(&line).await.is_ok()
    }

    async fn while_there<T: Send>(
        &self,
        f: impl std::future::Future<Output = T> + Send,
    ) -> Option<T> {
        // (the error condition of a pipe whose readers are all gone)
        let gone = async {
            if self.0.ready(tokio::io::Interest::ERROR).await.is_err() {
                std::future::pending::<()>().await;
            }
        };
        tokio::select! {
            v = f => Some(v),
            () = gone => None,
        }
    }
}

/// An error of the front as the interface says it.
fn engine_error(e: FrontError) -> EngineError {
    use velarx_proto::engine::Condition as C;
    let condition = match &e {
        FrontError::Invalid(_) => C::InvalidArgument,
        FrontError::NotFound(_) => C::NoSuchObject,
        FrontError::Stalled(_) | FrontError::Busy(_) => C::Unavailable,
        FrontError::TooLarge(_) => C::TooLarge,
        FrontError::NoRoom(_) => C::NoSpace,
        FrontError::Image(i) if i.is_refusal() => C::Unauthorized,
        FrontError::Image(velarx_types::ImageError::NotFound(_)) => C::NoSuchImage,
        FrontError::Io(_) | FrontError::Failed(_) | FrontError::Image(_) => C::Failed,
    };
    EngineError::of(condition, String::new(), e.to_string())
}

/// The credentials a call names as `access`: the JSON of a
/// `RegistryAccess` in a sealed memory file, none without one.
fn registry_access_in(
    fds: &mut Descriptors,
    access: Option<u32>,
) -> Result<velarx_registry::auth::RegistryAccess, EngineError> {
    let Some(file) = fds
        .take_opt("the credentials", access)
        .map_err(EngineError::invalid)?
    else {
        return Ok(Default::default());
    };
    let bytes = velarx_base::sealed::read_sealed_whole(&std::fs::File::from(file), MAX_ACCESS)
        .map_err(|why| EngineError::invalid(format!("the credentials {why}")))?;
    let bytes = zeroize::Zeroizing::new(bytes);
    // (the error says nothing of what the credentials are)
    serde_json::from_slice(&bytes)
        .map_err(|_| EngineError::invalid("the credentials are not a registry access".into()))
}

/// The spec of a build, from its pipe, read to its end.
async fn build_spec(fd: OwnedFd) -> Result<BuildSpec, EngineError> {
    use tokio::io::AsyncReadExt;
    let bad = |e: &dyn std::fmt::Display| EngineError::invalid(format!("a build spec: {e}"));
    let max = velarx_proto::build::MAX_BUILD_SPEC;
    let mut reader = tokio::net::unix::pipe::Receiver::from_owned_fd(fd).map_err(|e| bad(&e))?;
    let mut bytes = Vec::new();
    tokio::time::timeout(
        velarx_proto::build::CONTEXT_STALL,
        (&mut reader).take(max as u64 + 1).read_to_end(&mut bytes),
    )
    .await
    .map_err(|_| bad(&"it did not arrive in time"))?
    .map_err(|e| bad(&e))?;
    if bytes.len() > max {
        return Err(bad(&format_args!("it is at most {max} bytes")));
    }
    serde_json::from_slice(&bytes).map_err(|e| bad(&e))
}

fn is_directory(fd: &OwnedFd) -> std::io::Result<bool> {
    let st = rustix::fs::fstat(fd)?;
    Ok(rustix::fs::FileType::from_raw_mode(st.st_mode) == rustix::fs::FileType::Directory)
}

/// `ImageBuild`: the build of a frontend, its events on the pipe returned.
async fn image_build(
    builder: &Arc<Builder>,
    spec: u32,
    context: Option<u32>,
    sections: bool,
    access: Option<u32>,
    pipes: Vec<OwnedFd>,
) -> Result<(Stream, Vec<OwnedFd>), EngineError> {
    let refused = |m: &str| EngineError::invalid(m.into());
    let mut named = Descriptors::new(pipes);
    let spec = named.take("the spec", spec).map_err(EngineError::invalid)?;
    let context = named
        .take_opt("the context", context)
        .map_err(EngineError::invalid)?;
    let access = registry_access_in(&mut named, access)?;
    let spec = build_spec(spec).await?;
    let mut pipes = named.rest().into_iter();
    let broker =
        if spec.ssh.is_empty() {
            None
        } else {
            Some(pipes.next().ok_or_else(|| {
                refused("a build with ssh agents carries the socket of their broker")
            })?)
        };
    if pipes.next().is_some() {
        return Err(refused("a build carries no pipe but those of its call"));
    }
    if spec.stdin || spec.client == BuildClient::Cli {
        return Err(refused(
            "the command line builds in its own process: no build of a frontend reads its input",
        ));
    }
    if sections && context.is_none() {
        return Err(refused("sections are the content of a context"));
    }
    let front = &builder.front;
    let run = if spec.local_dir.is_some() || spec.containerfile_host.is_some() {
        // A directory of the host: no context is sent.
        if context.is_some() || broker.is_some() {
            return Err(refused(
                "a build of a directory of the host carries no context or agent",
            ));
        }
        front::local_build_of(front, spec, access).await
    } else {
        match context {
            // A directory the client opened: the build reads what the
            // descriptor is, no path.
            Some(fd)
                if is_directory(&fd)
                    .map_err(|e| EngineError::failed(format!("the build context: {e}")))? =>
            {
                if sections {
                    return Err(refused(
                        "sections are the content of a stream, not a directory",
                    ));
                }
                if broker.is_some() {
                    return Err(refused("a build of a directory carries no agent"));
                }
                front::dir_build_of(front, spec, access, fd).await
            }
            other => {
                let source = match other {
                    Some(fd) => front::PipeSource(Some(
                        tokio::net::unix::pipe::Receiver::from_owned_fd(fd)
                            .map_err(|e| EngineError::failed(format!("the build context: {e}")))?,
                    )),
                    None => front::PipeSource(None),
                };
                Box::pin(front::build_of(front, spec, access, source, sections)).await
            }
        }
    }
    .map_err(engine_error)?;
    let run = match broker {
        Some(broker) => run.with_broker(broker),
        None => run,
    };
    let (read, write) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC)
        .map_err(|e| EngineError::failed(format!("cannot open a pipe: {e}")))?;
    let out = PipeEvents::new(write)
        .map_err(|e| EngineError::failed(format!("cannot open a pipe: {e}")))?;
    let host = builder.host.clone();
    let busy = builder.busy();
    tokio::spawn(async move {
        run.run(&*host, out).await;
        drop(busy);
    });
    Ok((Stream { tty: false }, vec![read]))
}

/// `ImageBuildAnswer`: the answer of a client to the question of a build.
fn image_build_answer(
    builder: &Builder,
    ask: &str,
    answer: u32,
    fds: Vec<OwnedFd>,
) -> Result<Ack, EngineError> {
    let mut fds = Descriptors::new(fds);
    let file = fds
        .take("the answer", answer)
        .map_err(EngineError::invalid)?;
    fds.finish().map_err(EngineError::invalid)?;
    let bytes = velarx_base::sealed::read_sealed_whole(&std::fs::File::from(file), MAX_ACCESS)
        .map_err(|why| EngineError::invalid(format!("the answer {why}")))?;
    let bytes = zeroize::Zeroizing::new(bytes);
    // (not serde's words: they quote what they could not read)
    let answer = serde_json::from_slice(&bytes).map_err(|_| {
        EngineError::invalid("the answer is not the credentials by registry".into())
    })?;
    if builder.front.asks.answer(ask, answer) {
        Ok(Ack {})
    } else {
        Err(EngineError::NoSuchObject {
            cause: String::new(),
            message: "no build asks for credentials".into(),
        })
    }
}

/// `Connect`: serve an endpoint of BuildKit on the connection the call
/// carries.
#[cfg(feature = "buildkit")]
async fn connect_endpoint(
    builder: &Arc<Builder>,
    endpoint: String,
    headers: std::collections::BTreeMap<String, Vec<String>>,
    conn: u32,
    fds: Vec<OwnedFd>,
) -> Result<Ack, EngineError> {
    let mut fds = Descriptors::new(fds);
    let socket = fds
        .take("the connection", conn)
        .map_err(EngineError::invalid)?;
    fds.finish().map_err(EngineError::invalid)?;
    let stream = std::os::unix::net::UnixStream::from(socket);
    stream
        .set_nonblocking(true)
        .and_then(|()| tokio::net::UnixStream::from_std(stream))
        .map_err(|e| EngineError::failed(format!("the connection: {e}")))
        .map(|io| {
            let builder = builder.clone();
            match endpoint.as_str() {
                velarx_proto::builder::ENDPOINT_SESSION => {
                    tokio::spawn(async move {
                        if let Err(e) =
                            velarx_buildkit::serve_session(io, &headers, &builder.sessions).await
                        {
                            warn!("a BuildKit session: {e}");
                        }
                    });
                    Ok(Ack {})
                }
                velarx_proto::builder::ENDPOINT_GRPC => {
                    tokio::spawn(async move {
                        let builds: Arc<dyn velarx_buildkit::Builds> =
                            Arc::new(crate::buildkit::Builds(builder.clone()));
                        if let Err(e) =
                            velarx_buildkit::serve_control(io, &headers, &builder.sessions, builds)
                                .await
                        {
                            warn!("a BuildKit control connection: {e}");
                        }
                    });
                    Ok(Ack {})
                }
                other => Err(EngineError::invalid(format!("no endpoint {other}"))),
            }
        })?
}

/// The service `org.velarx.Builder` of a [`Builder`].
#[derive(Clone)]
pub struct BuilderService(pub Arc<Builder>);

#[allow(
    missing_docs,
    reason = "the methods are documented where the interface is (crates/proto/src/builder.rs)"
)]
mod service {
    use super::*;

    #[zlink::service(
        interface = "org.velarx.Builder",
        description = |_| velarx_proto::interfaces::builder(),
        vendor = "org.velarx",
        product = "velarx",
        version = env!("CARGO_PKG_VERSION"),
        url = env!("CARGO_PKG_REPOSITORY")
    )]
    impl BuilderService {
        /// Serve `endpoint` (`session` or `grpc`, BuildKit's) on the
        /// descriptor `conn` names (a connected stream socket, the
        /// connection the client upgraded, relayed); `headers` are those of
        /// the client's request that the endpoint reads, by their names in
        /// lower case.  The reply comes once the builder took the
        /// connection; it then serves it until either end closes it.
        async fn connect(
            &self,
            endpoint: String,
            headers: std::collections::BTreeMap<String, Vec<String>>,
            conn: u32,
            #[zlink(fds)] fds: Vec<OwnedFd>,
        ) -> Result<Ack, EngineError> {
            #[cfg(feature = "buildkit")]
            {
                connect_endpoint(&self.0, endpoint, headers, conn, fds).await
            }
            #[cfg(not(feature = "buildkit"))]
            {
                let _ = (endpoint, headers, conn, fds);
                Err(EngineError::NotSupported {
                    cause: String::new(),
                    message: "this velarx-build was built without BuildKit's API".into(),
                })
            }
        }

        /// Build an image from the spec (`BuildSpec`, JSON) that the
        /// descriptor `spec` names (the read end of a pipe) holds, with the
        /// context the descriptor `context` names: a pipe of frames (a tar,
        /// or with `sections` the sections of a multipart body), or a
        /// directory read in place; none when the spec names a remote
        /// context or a directory of the host.  After the pipes the call
        /// names comes the socket of the broker of the ssh agents when the
        /// spec names agents; `access` names the credentials (a sealed
        /// memory file).  The reply is the progress as a stream: a
        /// `BuildEvent` as JSON each line, the last one `complete` or
        /// `error`.  The build stops when the reader of the stream closes
        /// it.
        #[zlink(return_fds)]
        async fn image_build(
            &self,
            spec: u32,
            context: Option<u32>,
            sections: bool,
            access: Option<u32>,
            #[zlink(fds)] pipes: Vec<OwnedFd>,
        ) -> (Result<Stream, EngineError>, Vec<OwnedFd>) {
            // (on a thread of the runtime: what reads the context blocks in
            // places, which this local task of the serving thread may not)
            let builder = self.0.clone();
            let prepared = tokio::spawn(async move {
                super::image_build(&builder, spec, context, sections, access, pipes).await
            })
            .await
            .unwrap_or_else(|e| Err(EngineError::failed(format!("the build: {e}"))));
            match prepared {
                Ok((stream, fds)) => (Ok(stream), fds),
                Err(e) => (Err(e), Vec::new()),
            }
        }

        /// Answer the question of a build for credentials (a `BuildEvent`
        /// of the kind `credentials` with this `ask`).  `answer` is one
        /// descriptor, the sealed memory file with the answer (JSON: the
        /// credentials by `REGISTRY` or `REGISTRY/REPOSITORY`).
        /// `NoSuchObject` when no build asks it.
        async fn image_build_answer(
            &self,
            ask: String,
            answer: u32,
            #[zlink(fds)] fds: Vec<OwnedFd>,
        ) -> Result<Ack, EngineError> {
            super::image_build_answer(&self.0, &ask, answer, fds)
        }
    }

    #[cfg(test)]
    pub(super) fn description() -> String {
        format!("{}", __BuilderService_INTERFACE_0)
    }
}

/// The text of the interface definition
/// (`interfaces/org.velarx.Builder.varlink`), made from the methods above.
#[cfg(test)]
pub fn definition() -> String {
    format!(
        "# SPDX-License-Identifier: Apache-2.0\n\
         #\n\
         # The interface org.velarx.Builder: the builds of images, served by\n\
         # `velarx-build service` on services/build.sock to the frontends\n\
         # (velarx-api, velarx-kube).  Generated from the Rust types\n\
         # (crates/build/src/builder.rs) by the test\n\
         # `builder::tests::the_interface_file_is_current`:\n\
         # VELARX_WRITE_INTERFACES=1 cargo test -p velarx-build --lib builder writes it.\n\
         #\n\
         # The builder is a client of org.velarx.Engine: what a build makes\n\
         # (images, containers, the build cache) is the engine's.  Descriptors\n\
         # cross in the SCM_RIGHTS of a message, named in the JSON by their\n\
         # position.  Who may call: a peer of the same user or root\n\
         # (SO_PEERCRED).\n\
         \n{}\n",
        service::description()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_description_served_is_what_the_types_say() {
        assert_eq!(velarx_proto::interfaces::builder(), service::description());
    }

    /// `VELARX_WRITE_INTERFACES=1` writes it.
    #[test]
    fn the_interface_file_is_current() {
        velarx_base::testing::assert_interface_file(
            "interfaces/org.velarx.Builder.varlink",
            &definition(),
        );
    }

    #[test]
    fn the_socket_is_the_one_of_the_configuration() {
        let config = velarx_config::Config::default();
        assert!(config
            .build_socket()
            .ends_with(format!("services/{}", velarx_proto::builder::SOCKET)));
    }

    #[test]
    fn the_errors_of_the_front_keep_their_condition() {
        let e = engine_error(FrontError::Busy("x".into()));
        assert!(matches!(e, EngineError::Unavailable { .. }), "{e:?}");
        let e = engine_error(FrontError::invalid("y"));
        assert!(matches!(e, EngineError::InvalidArgument { .. }), "{e:?}");
    }
}
