// SPDX-License-Identifier: Apache-2.0
//! The varlink interface `org.velarx.Builder`, which `velarx-build` serves
//! on `build.sock` in the services directory: the builds of images, apart
//! from the engine.
//!
//! [`Connect`](BuilderProxy::connect) hands the builder a connection a
//! client upgraded on the REST API (`POST /session`, `POST /grpc` of
//! buildx): the frontend answers the upgrade, passes one end of a socket
//! pair and relays the client's bytes to the other; the builder speaks
//! HTTP/2 and gRPC on its end.  The frontend links no gRPC, and the socket
//! of the builder carries nothing but varlink.

use crate::engine::{Ack, EngineError};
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
}
