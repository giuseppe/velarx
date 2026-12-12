// SPDX-License-Identifier: Apache-2.0
//! The varlink interface `org.velarx.Peers`
//! (`interfaces/org.velarx.Peers.varlink`): the peers of a node, changed
//! while the service that keeps them runs.  What discovers the nodes of a
//! cluster adds their addresses and removes those that are gone.
//!
//! The types, the errors and the proxy (the client side) are here, and the
//! service ([`PeersService`]) that answers the calls by the
//! [`PeersBackend`] of the program that serves it.  The text of the
//! interface is generated from the service by the test
//! `peers::tests::the_interface_file_is_current`.

use crate::info::Info;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use zlink::introspect;

/// The name of the interface.
pub const INTERFACE: &str = "org.velarx.Peers";

/// The version of the protocol of the interface.
pub const PROTO: u32 = 1;

/// The limit of `GetInfo` that is the number of connections the service
/// keeps up.
pub const MIN_PEERS: &str = "min_peers";

/// What GetInfo answers: what every service says of itself ([`Info`]) and
/// where the peers of this one listen.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, introspect::Type)]
pub struct PeersInfo {
    pub name: String,
    /// The version of the package
    pub version: String,
    /// The version of the protocol (1): compared for equality, it changes
    /// only for a deliberate break
    pub proto: u32,
    /// Words; a client ignores those it does not know
    pub capabilities: Vec<String>,
    /// Named limits (`max_objects`, ...); a client ignores those it does not know
    pub limits: BTreeMap<String, u64>,
    /// The TCP port the peers of the service listen on (1 to 65535); none
    /// when it has no one port to tell (several, or one picked at each start)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<i64>,
}

impl PeersInfo {
    /// What a service that says `info` of itself, and listens on `port`,
    /// answers.
    pub fn new(info: Info, port: Option<u16>) -> Self {
        let Info {
            name,
            version,
            proto,
            capabilities,
            limits,
        } = info;
        Self {
            name,
            version,
            proto,
            capabilities,
            limits,
            port: port.map(i64::from),
        }
    }

    /// What every service says of itself, and the port as it came.
    pub fn into_parts(self) -> (Info, Option<i64>) {
        let info = Info {
            name: self.name,
            version: self.version,
            proto: self.proto,
            capabilities: self.capabilities,
            limits: self.limits,
        };
        (info, self.port)
    }
}

/// What a call that returns nothing answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, introspect::Type)]
pub struct Ack {}

/// What ListPeers answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, introspect::Type)]
pub struct Listed {
    /// The peers that were added and not removed since, as AddPeer was
    /// given them, in the order they were added
    pub addresses: Vec<String>,
}

/// Why a call of `org.velarx.Peers` failed.
#[derive(Debug, Clone, PartialEq, zlink::ReplyError, introspect::ReplyError)]
#[zlink(interface = "org.velarx.Peers")]
pub enum PeersError {
    /// Not a multiaddress of an IP address, a TCP port and at most the
    /// peer's id (`/ip4/192.0.2.7/tcp/4001`, followed by the id of the peer
    /// or not)
    InvalidAddress { reason: String },
    /// An address the service refuses (loopback, link-local...)
    Refused { reason: String },
    /// A peer of the settings of the service: only the settings remove it
    Configured { reason: String },
    /// The service is stopping
    Failed { reason: String },
    /// The service is at its limit of connections and refuses this one, as
    /// the answer to its first call: the caller asks again later
    Unavailable { reason: String },
}

impl std::fmt::Display for PeersError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidAddress { reason } => write!(f, "invalid address: {reason}"),
            Self::Refused { reason } => write!(f, "refused: {reason}"),
            Self::Configured { reason } => write!(f, "of the settings: {reason}"),
            Self::Failed { reason } | Self::Unavailable { reason } => write!(f, "{reason}"),
        }
    }
}

impl std::error::Error for PeersError {}

/// The calls of the interface, as a client makes them.
#[zlink::proxy("org.velarx.Peers")]
pub trait PeersProxy {
    async fn get_info(&mut self) -> zlink::Result<Result<PeersInfo, PeersError>>;

    async fn add_peer(&mut self, address: &str) -> zlink::Result<Result<Ack, PeersError>>;

    async fn remove_peer(&mut self, address: &str) -> zlink::Result<Result<Ack, PeersError>>;

    async fn list_peers(&mut self) -> zlink::Result<Result<Listed, PeersError>>;
}

/// The end of a call of a [`PeersBackend`].
#[cfg(feature = "service")]
pub type Call<'a, T> =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<T, PeersError>> + Send + 'a>>;

/// What a program that serves the interface does for each call.
#[cfg(feature = "service")]
pub trait PeersBackend: Send + Sync {
    /// Who serves the interface: its name and version, `PROTO`, and the
    /// limit `MIN_PEERS`.
    fn info(&self) -> Info;

    /// The TCP port the peers of the service listen on, when it has one to
    /// tell (`PeersInfo`).
    fn port(&self) -> Option<u16>;

    /// Add the peer at `address`, as the caller wrote it: the backend
    /// checks it (a multiaddress of an IP address, a TCP port and at most
    /// the peer's id, one the service accepts) and answers
    /// `InvalidAddress` or `Refused`.
    fn add_peer(&self, address: String) -> Call<'_, ()>;

    /// Remove the peer at `address`, written as `add_peer` was given it:
    /// the backend checks it as it does there.
    fn remove_peer(&self, address: String) -> Call<'_, ()>;

    /// The peers that were added and not removed since, as they were
    /// given.
    fn list_peers(&self) -> Call<'_, Vec<String>>;
}

/// The calls of `org.velarx.Peers`, answered by a [`PeersBackend`].
#[cfg(feature = "service")]
#[derive(Clone)]
pub struct PeersService(pub std::sync::Arc<dyn PeersBackend>);

#[cfg(feature = "service")]
#[zlink::service(
    interface = "org.velarx.Peers",
    description = |_| crate::interfaces::peers(),
    vendor = "org.velarx",
    product = "velarx",
    version = env!("CARGO_PKG_VERSION"),
    url = env!("CARGO_PKG_REPOSITORY")
)]
impl PeersService {
    /// Who serves the interface and what it can do.  The limit `min_peers`
    /// is the number of connections the service keeps up (what adds the
    /// peers of a cluster adds a few times as many, not all).  `port` is
    /// where the peers of this service listen, for who tells the other
    /// nodes to give them this one.
    async fn get_info(&self) -> PeersInfo {
        PeersInfo::new(self.0.info(), self.0.port())
    }

    /// Add the peer at `address` (a multiaddress), until it is removed or
    /// the service stops: the service connects to it at once, and again
    /// while it has fewer peers than it keeps up.  Adding one that is there
    /// already does nothing.
    async fn add_peer(&self, address: String) -> Result<Ack, PeersError> {
        self.0.add_peer(address).await?;
        Ok(Ack {})
    }

    /// Remove the peer at `address`, written as AddPeer was given it (with
    /// the id of the peer or without, the same): it is not connected to again,
    /// and a connection to it stays.  Removing one that is not there does
    /// nothing.
    async fn remove_peer(&self, address: String) -> Result<Ack, PeersError> {
        self.0.remove_peer(address).await?;
        Ok(Ack {})
    }

    /// The peers that were added and not removed since (those of the
    /// settings of the service are not told: no call removes them).  What
    /// adds the peers and started again asks, to remove those it added
    /// before and no longer knows.
    async fn list_peers(&self) -> Result<Listed, PeersError> {
        Ok(Listed {
            addresses: self.0.list_peers().await?,
        })
    }
}

/// The text of the interface definition
/// (`interfaces/org.velarx.Peers.varlink`), made from the types and the
/// methods above, with the rules in its header.
#[cfg(all(test, feature = "service"))]
fn definition() -> String {
    format!(
        "# SPDX-License-Identifier: Apache-2.0\n\
         #\n\
         # The interface org.velarx.Peers: the peers of a node, changed while the\n\
         # service that keeps them runs.  What discovers the nodes adds their\n\
         # addresses and removes those that are gone.  An added peer is connected\n\
         # to at once and again while the service has fewer peers than it keeps\n\
         # up; none is kept across a restart, so the caller adds them again.  An\n\
         # added peer is subject to what the service refuses to connect to\n\
         # (loopback and link-local addresses, say: the error Refused).  A\n\
         # service at its limit of connections answers the first call of one it\n\
         # refuses with the error Unavailable: ask again later.  A\n\
         # client calls GetInfo on each connection and refuses a `proto` other\n\
         # than its own (1).  Generated from the Rust types\n\
         # (crates/proto/src/peers.rs) by the test\n\
         # `peers::tests::the_interface_file_is_current`:\n\
         # VELARX_WRITE_INTERFACES=1 cargo test -p velarx-proto --lib peers\n\
         # writes it.\n\
         # Who may call: a peer of the same user or root (SO_PEERCRED); any\n\
         # accepted peer may make every call.\n\
         \n{}\n",
        __PeersService_INTERFACE_0
    )
}

#[cfg(all(test, feature = "service"))]
mod tests {
    use super::*;

    #[test]
    fn the_interface_file_is_current() {
        let text = definition();
        velarx_base::testing::assert_interface_file("interfaces/org.velarx.Peers.varlink", &text);
        for method in ["GetInfo", "AddPeer", "RemovePeer", "ListPeers"] {
            assert!(text.contains(&format!("method {method}(")), "{method}");
        }
        assert!(text.contains(&format!("than its own ({PROTO})")));
    }

    /// The service answers with the description of the file.
    #[test]
    fn the_service_describes_the_file() {
        let file = include_str!("../../../interfaces/org.velarx.Peers.varlink");
        assert!(file.ends_with(&format!("{}\n", crate::interfaces::peers())));
    }
}
