// SPDX-License-Identifier: Apache-2.0
//! Messages to every member: a node passes on what it takes, on a topic it
//! subscribes to or not, so a message reaches a member its origin is not
//! connected to.  Real nodes on the loopback, in a line.

use super::support::{address, connected_now, connected_within, key};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use velarx_p2p::broadcast::{Dropped, Limits};
use velarx_p2p::{P2PConfig, P2PError, P2PNode};

const WITHIN: Duration = Duration::from_secs(10);

/// A node with broadcasts that looks for no peers of its own (no
/// mDNS, no exchange of peers: `min_peers` 0), so that the line stays one.
async fn node(key: &Path) -> Arc<P2PNode> {
    Arc::new(
        P2PNode::with_config(P2PConfig {
            dial: velarx_p2p::dial_filter::Rules::on_one_host(),
            listen_addrs: vec!["/ip4/127.0.0.1/tcp/0".into()],
            enable_mdns: false,
            min_peers: 0,
            private_key_path: Some(key.to_path_buf()),
            broadcast: Some(Limits::default()),
            ..Default::default()
        })
        .await
        .unwrap(),
    )
}

#[tokio::test]
async fn a_message_reaches_a_member_through_the_one_between() {
    let dir = tempfile::tempdir().unwrap();
    let swarm = key(dir.path(), "swarm.key");
    let (a, b, c) = (node(&swarm).await, node(&swarm).await, node(&swarm).await);
    let at = address(&b).await;
    a.dial(at.clone()).await.unwrap();
    c.dial(at).await.unwrap();
    for (x, y) in [(&a, &b), (&b, &a), (&c, &b), (&b, &c)] {
        assert!(connected_within(x, y, WITHIN).await);
    }
    let mut to_a = a.broadcasts().unwrap().subscribe("t").unwrap();
    let mut to_c = c.broadcasts().unwrap().subscribe("t").unwrap();
    assert!(!connected_now(&a, &c));
    a.broadcast("t".into(), "hello".into()).await.unwrap();
    for rx in [&mut to_c, &mut to_a] {
        let got = tokio::time::timeout(WITHIN, rx.recv())
            .await
            .expect("not received")
            .unwrap();
        assert_eq!((got.origin, got.payload.as_str()), (a.peer_id(), "hello"));
    }
    assert!(matches!(
        a.broadcast("a b".into(), "x".into()).await,
        Err(P2PError::Broadcast(Dropped::InvalidTopic(_)))
    ));
}
