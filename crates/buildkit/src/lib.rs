// SPDX-License-Identifier: Apache-2.0
//! BuildKit's API for buildx, over the builds of velarx.
//!
//! buildx's `docker` driver opens two connections to the Docker API, each
//! an HTTP upgrade to HTTP/2 without TLS: `POST /session`, the client's
//! session, on which the client serves gRPC (its files, its secrets, its
//! ssh agents, its registry credentials), and `POST /grpc`, on which it
//! calls the control API of BuildKit (`moby.buildkit.v1.Control`: `Solve`,
//! `Status`, `ListWorkers`, `Info`, `Prune`...) and the gateway of its
//! build function (`moby.buildkit.v1.frontend.LLBBridge`).  velarx-api
//! relays both, byte for byte, to the builder; the builder hands each to
//! [`serve_session`] and [`serve_control`], which share a [`Sessions`]:
//! a `Solve` names its session by the id the client gave it
//! (`X-Docker-Expose-Session-Uuid`), and waits for it when the session
//! comes after the build.
//!
//! A build is the `dockerfile.v0` frontend, done by the builder through
//! [`Builds`]: the frontend attributes (`build-arg:NAME`, `label:NAME`,
//! `target`, `platform`, `no-cache`, `filename`, `context:NAME`,
//! `add-hosts`, `force-network-mode`, `shm-size`, `ulimit`,
//! `cgroup-parent`, `image-resolve-mode`, `cache-imports`) are a
//! `BuildSpec`, and the exporter (`image`/`moby`, buildx's `--load`) the
//! names of the image.  buildx runs its build function on the client
//! (`Solve` without a frontend, then the gateway's `Solve` with
//! `dockerfile.v0` and its `Return`); `buildctl` asks `dockerfile.v0` of
//! `Solve` itself: both are served.
//!
//! What a build takes of the session:
//! * the context and the Dockerfile: their directories are synced
//!   (`FileSync.DiffCopy`) into a private temporary directory under
//!   [`Options::work_dir`]; the Dockerfile first, then the
//!   `.dockerignore` of the context (or the Dockerfile's own
//!   `NAME.dockerignore`), whose patterns the client applies to what it
//!   sends of the context.  The build gets the context as a directory
//!   descriptor ([`BuildRequest::context`]) and the text of the Dockerfile
//!   ([`BuildRequest::containerfile`]).  A named context that is a
//!   directory of the client (`context:NAME=local:DIR`) is synced next to
//!   it and named in the spec as a directory of the host
//!   (`BuildContextKind::Host`, an absolute path in that temporary
//!   directory, which lives until the build ends).
//! * the secrets: those the Dockerfile mounts (`RUN
//!   --mount=type=secret,id=ID`, or the name of its `target`) are asked of
//!   the session before the build and are in the spec as values
//!   (`BuildSecretKind::Value`, base64); a secret the client does not
//!   have is left out, and the build fails as it would without it.  An
//!   id that is a variable of the Dockerfile cannot be known before it
//!   runs: it is not asked.
//! * the ssh agents: those the Dockerfile mounts (`--mount=type=ssh`,
//!   `default` without an id) that the session forwards are the
//!   `ssh` of the spec, and [`BuildRequest::agents`] is a broker socket
//!   (`velarx_wire::buildopts`) whose connections are relayed to the
//!   session's `SSH.ForwardAgent`.
//! * the credentials: a question of the build for credentials (an event
//!   `credentials`) is asked of the session's `Auth.Credentials` for each
//!   registry of its scopes, and answered with [`Builds::answer`].
//!
//! The progress of a build is BuildKit's `Status`: a vertex for each step,
//! the output of a step as its logs, the blobs as its statuses.  What
//! velarx does not do is a gRPC error `Unimplemented` that names it (LLB
//! definitions, frontends of images, `# syntax=` images through
//! `gateway.v0`, attestations, several platforms or exporters at once,
//! exporters to files or directories, caches other than a registry, the
//! containers of the gateway, the build history), never a panic.

pub mod proto;

mod attrs;
mod control;
mod filesync;
mod h2;
mod session;
mod ssh;
mod status;

pub use control::serve_control;
pub use session::{serve_session, Sessions};

use std::collections::BTreeMap;
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::time::Duration;
use velarx_proto::buildspec::{BuildEvent, BuildSpec};
use velarx_registry::auth::{Credentials, RegistryAccess};

/// What the builder sets: the knobs of its configuration.
#[derive(Debug, Clone)]
pub struct Options {
    /// A private directory of the builder, where the directories of a
    /// session are synced (a temporary directory each build, removed when
    /// the build ends)
    pub work_dir: PathBuf,
    /// How long a build waits for its session, and a call of the gateway
    /// for its build, to show up
    pub session_wait: Duration,
    /// The most bytes of the files a build takes of its session (the
    /// context, the Dockerfile and the named contexts, together)
    pub max_context: u64,
}

/// A build the builder runs: what `org.velarx.Engine.ImageBuild` takes.
pub struct BuildRequest {
    /// The build (`client` is `docker`; the names are those of the
    /// exporter)
    pub spec: BuildSpec,
    /// The context, a directory read in place; none when the spec names a
    /// remote one
    pub context: Option<OwnedFd>,
    /// The text of the Dockerfile; none when it is in the remote context
    /// (at the spec's `containerfile`)
    pub containerfile: Option<String>,
    /// The credentials the build starts with (it asks for others)
    pub access: RegistryAccess,
    /// The broker of the ssh agents of the spec's `ssh`, in their order
    pub agents: Option<OwnedFd>,
}

impl std::fmt::Debug for BuildRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BuildRequest")
            .field("spec", &self.spec)
            .field("context", &self.context)
            .field(
                "containerfile",
                &self.containerfile.as_ref().map(String::len),
            )
            .field("agents", &self.agents)
            .finish()
    }
}

/// The builds, as the builder runs them.
#[async_trait::async_trait]
pub trait Builds: Send + Sync + 'static {
    /// Start a build: its events come on the receiver, the last one
    /// `complete` (the id of the image and its names) or `error`.  The
    /// build stops when the receiver is dropped (the client went away).
    async fn build(
        &self,
        req: BuildRequest,
    ) -> Result<tokio::sync::mpsc::Receiver<BuildEvent>, String>;

    /// Answer the question for credentials of a build (its event
    /// `credentials` with this `ask`): the credentials by `REGISTRY` or
    /// `REGISTRY/REPOSITORY`, none for an anonymous access.
    async fn answer(&self, ask: &str, creds: BTreeMap<String, Credentials>) -> Result<(), String>;

    /// Remove the build cache nothing uses: the ids removed and the bytes
    /// freed.
    async fn prune(&self) -> Result<(Vec<String>, u64), String>;
}
