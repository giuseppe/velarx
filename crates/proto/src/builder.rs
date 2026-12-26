// SPDX-License-Identifier: Apache-2.0
//! The varlink interface `org.velarx.Builder`, which `velarx-build` serves
//! on `build.sock` in the services directory: the builds of images, apart
//! from the engine.  `ImageBuild` and `ImageBuildAnswer` are those of the
//! frontends (velarx-api, velarx-kube; `velarx build` runs its build in
//! the process of `velarx-build`); the build itself is a client of
//! `org.velarx.Engine`.
//!
//! [`Connect`](BuilderProxy::connect) hands the builder a connection a
//! client upgraded on the REST API (`POST /session`, `POST /grpc` of
//! buildx): the frontend answers the upgrade, passes one end of a socket
//! pair and relays the client's bytes to the other; the builder speaks
//! HTTP/2 and gRPC on its end.  The frontend links no gRPC, and the socket
//! of the builder carries nothing but varlink.

use crate::engine::{Ack, EngineError, Stream};
use std::collections::BTreeMap;
use std::os::fd::OwnedFd;

/// The varlink interface.
pub const INTERFACE: &str = "org.velarx.Builder";

/// The name of the builder's socket in the services directory.
pub const SOCKET: &str = "build.sock";

/// The endpoint of `POST /session`: the session of a BuildKit client
/// (its files, secrets, ssh agents and credentials), the builder the HTTP/2
/// client of it.
pub const ENDPOINT_SESSION: &str = "session";

/// The endpoint of `POST /grpc`: the BuildKit control API, the builder the
/// HTTP/2 server of it.
pub const ENDPOINT_GRPC: &str = "grpc";

/// The calls of the interface, as a client makes them.
#[zlink::proxy("org.velarx.Builder")]
pub trait BuilderProxy {
    /// Serve `endpoint` ([`ENDPOINT_SESSION`] or [`ENDPOINT_GRPC`]) on the
    /// descriptor `conn` names (a connected stream socket, the
    /// connection the client upgraded, relayed); `headers` are those of the
    /// client's request that the endpoint reads (the
    /// `X-Docker-Expose-Session-*` of a session), by their names in lower
    /// case.  The reply comes once the builder took the connection; it then
    /// serves it until either end closes it.
    async fn connect(
        &mut self,
        endpoint: &str,
        headers: &BTreeMap<String, Vec<String>>,
        conn: u32,
        #[zlink(fds)] fds: Vec<OwnedFd>,
    ) -> zlink::Result<Result<Ack, EngineError>>;

    /// Build an image from the spec ([`crate::buildspec::BuildSpec`], JSON)
    /// that the descriptor `spec` names (the read end of a pipe) holds: the builder reads it to its end, at
    /// most `MAX_BUILD_SPEC` bytes.  `context`: the build context, as
    /// the descriptor the client opened: a pipe, a tar in frames the
    /// frontend streams from its client (never held in memory; the call
    /// ends when it was all read and unpacked), or a directory, which the build
    /// reads in place, through the descriptor (nothing is copied: COPY and
    /// ADD, the digests their steps are cached under, the Containerfile and
    /// the ignore files are looked up below it, no link followed out of it;
    /// a file that changes meanwhile is read as it is when a step reads it).
    /// A source of `RUN --mount` from it, and the context an SBOM scanner
    /// mounts, is a copy that the confined worker makes for the step (the
    /// kernel does not clone a mount of the client's mount namespace for the
    /// runtime);
    /// absent the spec names where the context is: a
    /// `remote` one, or `local_dir`, a directory of the host of the builder
    /// (podman's local route).  After the pipes the call names comes the
    /// socket of the broker of the ssh agents when the spec names agents;
    /// `access` names the credentials (a sealed memory file).  With
    /// `sections` the context pipe carries the main context and the named
    /// contexts of a multipart body, each as its name, its content in
    /// frames and the empty frame (see `crate::build`).  The reply is the
    /// progress as a stream: a `BuildEvent` as JSON each line, the last one
    /// `complete` or `error` (the frontends lay them out for podman's and
    /// Docker's clients).  The build stops when the reader of the stream
    /// closes it.
    #[zlink(return_fds)]
    async fn image_build(
        &mut self,
        spec: u32,
        context: Option<u32>,
        sections: bool,
        access: Option<u32>,
        #[zlink(fds)] pipes: Vec<OwnedFd>,
    ) -> zlink::Result<(Result<Stream, EngineError>, Vec<OwnedFd>)>;

    /// Answer the question of a build for credentials (a `BuildEvent` of the
    /// kind `credentials` with this `ask`).  `answer` is one descriptor, the sealed memory
    /// file with the answer (JSON: the credentials by `REGISTRY` or
    /// `REGISTRY/REPOSITORY`, the object `auths` of a `RegistryAccess`).
    /// `NoSuchObject` when no build asks it.
    async fn image_build_answer(
        &mut self,
        ask: &str,
        answer: u32,
        #[zlink(fds)] fds: Vec<OwnedFd>,
    ) -> zlink::Result<Result<Ack, EngineError>>;
}
