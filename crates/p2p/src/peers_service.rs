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
use std::sync::Arc;
use velarx_proto::info::Info;
use velarx_proto::peers::{Call, PeersBackend, PeersError, PeersService, MIN_PEERS, PROTO};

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

/// What the calls of the interface do on the node, and the
/// `min_peers` of the settings (the connections the node keeps up), which
/// `GetInfo` tells as a limit.
#[derive(Clone)]
pub(crate) struct Backend(pub(crate) Arc<P2PNode>, pub(crate) u64);

impl Backend {
    /// The interface served by this backend.
    pub(crate) fn service(self) -> PeersService {
        PeersService(Arc::new(self))
    }
}

impl PeersBackend for Backend {
    fn info(&self) -> Info {
        Info {
            name: "p2p".into(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            proto: PROTO,
            limits: [(MIN_PEERS.to_string(), self.1)].into(),
            ..Info::default()
        }
    }

    fn add_peer(&self, address: String) -> Call<'_, ()> {
        Box::pin(async move {
            let address = self::address(&address)?;
            self.0.add_peer(address).await.map_err(failed)
        })
    }

    fn remove_peer(&self, address: String) -> Call<'_, ()> {
        Box::pin(async move {
            let address = self::address(&address)?;
            self.0.remove_peer(address).await.map_err(failed)
        })
    }

    fn list_peers(&self) -> Call<'_, Vec<String>> {
        Box::pin(async move {
            let addresses = self.0.added_peers().await.map_err(failed)?;
            Ok(addresses.iter().map(ToString::to_string).collect())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
