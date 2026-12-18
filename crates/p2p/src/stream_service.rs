// SPDX-License-Identifier: Apache-2.0
//! The byte streams between members, for the programs of the node
//! (`org.velarx.Stream`, on `p2p-stream.sock` next to the control socket):
//! they listen on services of this node and connect to those of the
//! members ([`crate::stream`]).

use crate::stream::Refused;
use crate::P2PNode;
use std::os::fd::OwnedFd;
use std::sync::Arc;
use velarx_proto::byte_stream::{
    Call, Incoming, StreamBackend, StreamError, StreamService, MAX_PER_PEER, MAX_STREAMS,
    OPEN_TIMEOUT_SECS, PROTO,
};
use velarx_proto::info::Info;

/// The refusal of the node as the interface names it.
fn failed(e: Refused) -> StreamError {
    match e {
        Refused::InvalidService(service) => StreamError::InvalidService { service },
        Refused::ServiceTaken(service) => StreamError::ServiceTaken { service },
        Refused::NoListener { peer, service } => StreamError::NoListener {
            peer: peer.to_string(),
            service,
        },
        Refused::Unreachable { peer, reason } => StreamError::Unreachable {
            peer: peer.to_string(),
            reason,
        },
        Refused::Limited(reason) => StreamError::Limited { reason },
        e @ Refused::Off => StreamError::Unavailable {
            reason: e.to_string(),
        },
    }
}

/// What the calls of the interface do on the node, whose streams run on
/// `runtime` (the service answers on a thread of its own).
#[derive(Clone)]
pub(crate) struct Backend {
    pub(crate) node: Arc<P2PNode>,
    pub(crate) runtime: tokio::runtime::Handle,
}

impl Backend {
    /// The interface served by this backend.
    pub(crate) fn service(self) -> StreamService {
        StreamService(Arc::new(self))
    }
}

impl StreamBackend for Backend {
    fn info(&self) -> Info {
        let limits = self
            .node
            .streams()
            .map(|s| s.limits().clone())
            .unwrap_or_default();
        Info {
            name: "p2p".into(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            proto: PROTO,
            limits: [
                (MAX_STREAMS.to_string(), limits.max_streams as u64),
                (MAX_PER_PEER.to_string(), limits.max_per_peer as u64),
                (OPEN_TIMEOUT_SECS.to_string(), limits.open_timeout.as_secs()),
            ]
            .into(),
            ..Info::default()
        }
    }

    fn peer(&self) -> String {
        self.node.peer_id().to_string()
    }

    fn listen(&self, service: String) -> Result<Incoming, StreamError> {
        let listening = self.node.listen_streams(&service).map_err(failed)?;
        Ok(Box::pin(futures::stream::unfold(
            listening,
            |mut listening| async move {
                let (peer, fd) = listening.next().await?;
                Some((Ok((peer.to_string(), fd)), listening))
            },
        )))
    }

    fn connect(&self, peer: String, service: String) -> Call<'_, OwnedFd> {
        Box::pin(async move {
            let id = peer.parse().map_err(|_| StreamError::Unreachable {
                peer: peer.clone(),
                reason: "not a peer id".into(),
            })?;
            let node = self.node.clone();
            self.runtime
                .spawn(async move { node.open_stream(id, &service).await })
                .await
                .map_err(|e| StreamError::Failed {
                    reason: format!("the node is stopping: {e}"),
                })?
                .map_err(failed)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    const WITHIN: Duration = Duration::from_secs(10);

    async fn node(key: &std::path::Path) -> Arc<P2PNode> {
        Arc::new(
            P2PNode::with_config(crate::P2PConfig {
                dial: crate::dial_filter::Rules::on_one_host(),
                listen_addrs: vec!["/ip4/127.0.0.1/tcp/0".into()],
                enable_mdns: false,
                min_peers: 0,
                private_key_path: Some(key.to_path_buf()),
                stream: Some(crate::stream::Limits::default()),
                ..Default::default()
            })
            .await
            .unwrap(),
        )
    }

    /// The interface of `node` served on `path` as the service serves it,
    /// on a thread of its own.
    fn serve(node: &Arc<P2PNode>, path: &std::path::Path) -> tokio::sync::oneshot::Sender<()> {
        let listener = std::os::unix::net::UnixListener::bind(path).unwrap();
        crate::service::serve_on_thread(
            listener,
            "p2p-stream",
            velarx_content::activation::Limits::default(),
            Backend {
                node: node.clone(),
                runtime: tokio::runtime::Handle::current(),
            }
            .service(),
        )
        .unwrap()
    }

    async fn client(path: &std::path::Path) -> zlink::Connection<zlink::tokio::unix::Stream> {
        let stream = tokio::net::UnixStream::connect(path).await.unwrap();
        zlink::Connection::new(zlink::tokio::unix::Stream::try_from(stream).unwrap())
    }

    #[tokio::test]
    async fn a_stream_is_listened_to_and_connected_through_the_interface() {
        use futures::StreamExt;
        use std::io::{Read, Write};
        use velarx_proto::byte_stream::StreamProxy;
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("swarm.key");
        crate::control::generate_swarm_key(&key).unwrap();
        let (a, b) = (node(&key).await, node(&key).await);
        let mut status = b.status_updates();
        let up = tokio::time::timeout(WITHIN, status.wait_for(|s| !s.listen_addresses.is_empty()))
            .await
            .unwrap()
            .unwrap()
            .listen_addresses[0]
            .clone();
        a.dial(up).await.unwrap();
        let (to_a, to_b) = (a.peer_id(), b.peer_id());
        let mut status = a.status_updates();
        tokio::time::timeout(WITHIN, status.wait_for(|s| s.quic_peers.contains(&to_b)))
            .await
            .unwrap()
            .unwrap();
        let mut status = b.status_updates();
        tokio::time::timeout(WITHIN, status.wait_for(|s| s.connected.contains(&to_a)))
            .await
            .unwrap()
            .unwrap();
        let (at_a, at_b) = (dir.path().join("a.sock"), dir.path().join("b.sock"));
        let (_a, _b) = (serve(&a, &at_a), serve(&b, &at_b));

        let mut listener = client(&at_b).await;
        let info = listener.get_info().await.unwrap().unwrap();
        assert_eq!(info.peer, to_b.to_string());
        let mut listening = Box::pin(listener.listen("svc").await.unwrap());
        let (armed, _) = listening.next().await.unwrap().unwrap();
        assert_eq!(armed.unwrap().peer, None);

        let mut caller = client(&at_a).await;
        let (connected, fds) = caller.connect(&to_b.to_string(), "svc").await.unwrap();
        assert_eq!(connected.unwrap().stream, 0);
        let mut mine = std::os::unix::net::UnixStream::from(fds.into_iter().next().unwrap());
        let (given, fds) = tokio::time::timeout(WITHIN, listening.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(given.unwrap().peer, Some(to_a.to_string()));
        let mut theirs = std::os::unix::net::UnixStream::from(fds.into_iter().next().unwrap());

        let copied = tokio::task::spawn_blocking(move || {
            mine.write_all(b"ping").unwrap();
            mine.shutdown(std::net::Shutdown::Write).unwrap();
            let mut got = String::new();
            theirs.read_to_string(&mut got).unwrap();
            theirs.write_all(b"pong").unwrap();
            drop(theirs);
            let mut back = String::new();
            mine.read_to_string(&mut back).unwrap();
            (got, back)
        });
        let (got, back) = tokio::time::timeout(WITHIN, copied).await.unwrap().unwrap();
        assert_eq!((got.as_str(), back.as_str()), ("ping", "pong"));

        let refused = caller.connect(&to_b.to_string(), "other").await.unwrap().0;
        assert!(
            matches!(refused, Err(StreamError::NoListener { .. })),
            "{refused:?}"
        );
    }

    #[test]
    fn the_refusals_are_named() {
        let peer = libp2p::PeerId::random();
        assert_eq!(
            failed(Refused::NoListener {
                peer,
                service: "s".into()
            }),
            StreamError::NoListener {
                peer: peer.to_string(),
                service: "s".into()
            }
        );
        assert!(matches!(
            failed(Refused::Off),
            StreamError::Unavailable { reason } if reason.contains("settings.stream")
        ));
        assert!(matches!(
            failed(Refused::Limited("x".into())),
            StreamError::Limited { .. }
        ));
    }
}
