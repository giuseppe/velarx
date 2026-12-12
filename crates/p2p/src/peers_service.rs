// SPDX-License-Identifier: Apache-2.0
//! The bootstrap peers of the service, changed while it runs
//! (`org.velarx.Peers`, on `p2p-peers.sock` next to the control socket):
//! what discovers the nodes (the nodes of a Kubernetes cluster) adds their
//! addresses and removes those that are gone.  An added peer is dialed at
//! once and again while the node has fewer than `min_peers` peers
//! ([`crate::bootstrap`]); none is kept across a restart.  Unlike the
//! bootstrap peers of the settings an added one is not exempt from the dial
//! filter: its address comes from what the caller was told, not from the
//! operator.

use crate::{P2PError, P2PNode};
use libp2p::Multiaddr;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use velarx_proto::info::Info;
use zlink::introspect;

/// The version of the protocol of `org.velarx.Peers`.
const PROTO: u32 = 1;

/// The limit of GetInfo that is `min_peers` of the settings.
const MIN_PEERS: &str = "min_peers";

/// What a call that returns nothing answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, introspect::Type)]
struct Ack {}

/// What ListPeers answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, introspect::Type)]
struct Listed {
    /// The bootstrap peers that were added and not removed since, as
    /// AddPeer was given them, in the order they were added
    addresses: Vec<String>,
}

/// Why a call of `org.velarx.Peers` failed.
#[derive(Debug, Clone, PartialEq, zlink::ReplyError, introspect::ReplyError)]
#[zlink(interface = "org.velarx.Peers")]
enum PeersError {
    /// Not a multiaddress of an IP address, a TCP port and at most the
    /// peer's id (`/ip4/192.0.2.7/tcp/4001`, `.../p2p/ID`)
    InvalidAddress { reason: String },
    /// An address the dial filter refuses (loopback, link-local...);
    /// `dial_allow` of the settings lets it through
    Refused { reason: String },
    /// A bootstrap peer of the settings: only the settings remove it
    Configured { reason: String },
    /// The node is stopping
    Failed { reason: String },
}

/// The address `text` of a call: one the node dials, whatever the dial
/// filter says of it, so that a removal is held to what an addition is.
fn address(text: &str) -> Result<Multiaddr, PeersError> {
    let invalid = |reason: String| PeersError::InvalidAddress {
        reason: format!("`{text}`: {reason}"),
    };
    let addr: Multiaddr = text.parse().map_err(|e| invalid(format!("{e}")))?;
    crate::dial_filter::tcp_target(&addr)
        .map_err(|_| invalid("not an IP address, a TCP port and at most the peer's id".into()))?;
    Ok(addr)
}

/// The error of the node as the interface names it.
fn failed(e: P2PError) -> PeersError {
    use crate::dial_filter::Refusal;
    let reason = e.to_string();
    match e {
        P2PError::Refused {
            reason: Refusal::Unsupported,
            ..
        } => PeersError::InvalidAddress { reason },
        P2PError::Refused { .. } => PeersError::Refused { reason },
        P2PError::Configured(_) => PeersError::Configured { reason },
        _ => PeersError::Failed { reason },
    }
}

/// The description of the interface as zlink sends it: its checked-in
/// definition without the comment that opens the file.
fn description() -> String {
    let file = include_str!("../../../interfaces/org.velarx.Peers.varlink");
    let (_, text) = file.split_once("\n\n").expect("a comment, an empty line");
    text.strip_suffix('\n').unwrap_or(text).to_string()
}

/// The calls of `org.velarx.Peers`, and the `min_peers` of the settings (the
/// connections the node keeps up), which GetInfo tells as a limit.
#[derive(Clone)]
pub(crate) struct Peers(pub(crate) Arc<P2PNode>, pub(crate) u64);

#[zlink::service(
    interface = "org.velarx.Peers",
    description = |_| description(),
    vendor = "org.velarx",
    product = "velarx",
    version = env!("CARGO_PKG_VERSION"),
    url = env!("CARGO_PKG_REPOSITORY")
)]
impl Peers {
    /// Who serves the interface and what it can do.  The limit `min_peers`
    /// is the one of the settings: the connections the node keeps up (what
    /// adds the peers of a cluster adds a few times as many, not all).
    async fn get_info(&self) -> Info {
        Info {
            name: "p2p".into(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            proto: PROTO,
            limits: [(MIN_PEERS.to_string(), self.1)].into(),
            ..Info::default()
        }
    }

    /// Add the bootstrap peer at `address` (a multiaddress), until it is
    /// removed or the service stops: it is dialed at once, and again while
    /// the node has fewer than `min_peers` peers.  Adding one that is there
    /// already does nothing.
    async fn add_peer(&self, address: String) -> Result<Ack, PeersError> {
        let address = self::address(&address)?;
        self.0.add_peer(address).await.map_err(failed)?;
        Ok(Ack {})
    }

    /// Remove the bootstrap peer at `address`, written as AddPeer was given
    /// it (with its `/p2p/ID` or without, the same): it is not dialed again,
    /// and a connection to it stays.  Removing one that is not there does
    /// nothing.
    async fn remove_peer(&self, address: String) -> Result<Ack, PeersError> {
        let address = self::address(&address)?;
        self.0.remove_peer(address).await.map_err(failed)?;
        Ok(Ack {})
    }

    /// The bootstrap peers that were added and not removed since (those of
    /// the settings are not told: no call removes them).  What adds the
    /// peers and started again asks, to remove those it added before and no
    /// longer knows.
    async fn list_peers(&self) -> Result<Listed, PeersError> {
        let addresses = self.0.added_peers().await.map_err(failed)?;
        Ok(Listed {
            addresses: addresses.iter().map(ToString::to_string).collect(),
        })
    }
}

/// The text of the interface definition
/// (`interfaces/org.velarx.Peers.varlink`), made from the types and the
/// methods above, with the rules in its header.
#[cfg(test)]
fn definition() -> String {
    format!(
        "# SPDX-License-Identifier: Apache-2.0\n\
         #\n\
         # The interface org.velarx.Peers: the bootstrap peers of velarx-p2p,\n\
         # changed while it runs.  What discovers the nodes adds their addresses\n\
         # and removes those that are gone.  An added peer is dialed at once and\n\
         # again while the node has fewer than `min_peers` peers; none is kept\n\
         # across a restart, so the caller adds them again.  Unlike the bootstrap\n\
         # peers of the settings an added one is not exempt from the dial filter\n\
         # (`dial_allow`).  A client calls GetInfo on each connection and refuses a\n\
         # `proto` other than its own (1).  Generated from the Rust types\n\
         # (crates/p2p/src/peers_service.rs) by the test\n\
         # `peers_service::tests::the_interface_file_is_current`:\n\
         # VELARX_WRITE_INTERFACES=1 cargo test -p velarx-p2p --lib peers_service\n\
         # writes it.\n\
         # The socket is p2p-peers.sock, next to the control socket of the service.\n\
         # Who may call: a peer of the same user or root (SO_PEERCRED); any\n\
         # accepted peer may make every call.\n\
         \n{}\n",
        __Peers_INTERFACE_0
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_interface_file_is_current() {
        let text = definition();
        velarx_base::testing::assert_interface_file("interfaces/org.velarx.Peers.varlink", &text);
        for method in ["GetInfo", "AddPeer", "RemovePeer", "ListPeers"] {
            assert!(text.contains(&format!("method {method}(")), "{method}");
        }
    }

    /// An address that is no multiaddress, or none the node dials, is
    /// `InvalidAddress`; one the filter refuses `Refused`.
    #[test]
    fn the_errors_of_an_address_are_named() {
        use crate::dial_filter::Refusal;
        for text in [
            "10.0.0.1:4001",
            "/dns4/example.com/tcp/4001",
            "/ip4/10.0.0.1/tcp/0",
            "/ip4/10.0.0.1/udp/4001/quic-v1",
        ] {
            assert!(
                matches!(address(text), Err(PeersError::InvalidAddress { .. })),
                "{text}"
            );
        }
        assert!(address("/ip4/10.0.0.1/tcp/4001").is_ok());
        assert!(
            address("/ip4/127.0.0.1/tcp/4001").is_ok(),
            "the filter is the node's"
        );
        let refused = |reason| P2PError::Refused {
            addr: "/ip4/127.0.0.1/tcp/4001".parse().unwrap(),
            reason,
        };
        assert!(matches!(
            failed(refused(Refusal::Unsupported)),
            PeersError::InvalidAddress { .. }
        ));
        assert!(matches!(
            failed(refused(Refusal::Loopback)),
            PeersError::Refused { .. }
        ));
        assert!(matches!(
            failed(P2PError::Configured(
                "/ip4/10.0.0.1/tcp/4001".parse().unwrap()
            )),
            PeersError::Configured { .. }
        ));
        assert!(matches!(
            failed(P2PError::NotConnected),
            PeersError::Failed { .. }
        ));
    }
}
