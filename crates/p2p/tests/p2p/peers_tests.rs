// SPDX-License-Identifier: Apache-2.0
//! Bootstrap peers added and removed while a node runs: an added one is
//! dialed again while the node has too few peers, a removed one is not.  A
//! real node on the loopback; the peers are plain TCP listeners, which see
//! each dial as a connection and are never a peer.

use super::support::key;
use libp2p::Multiaddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use velarx_p2p::dial_filter::{Refusal, Rules};
use velarx_p2p::{P2PConfig, P2PError, P2PNode};

const WAIT: Duration = Duration::from_secs(20);

/// A node that wants one peer and tries again in milliseconds (the tests
/// wait for the dials, not for the time).
async fn node(key: &Path, tune: impl FnOnce(&mut P2PConfig)) -> Arc<P2PNode> {
    let mut config = P2PConfig {
        dial: Rules::on_one_host(),
        listen_addrs: vec!["/ip4/127.0.0.1/tcp/0".into()],
        enable_mdns: false,
        private_key_path: Some(key.to_path_buf()),
        min_peers: 1,
        bootstrap_backoff: (Duration::from_millis(20), Duration::from_millis(200)),
        ..Default::default()
    };
    tune(&mut config);
    Arc::new(P2PNode::with_config(config).await.unwrap())
}

fn address_of(port: u16) -> Multiaddr {
    format!("/ip4/127.0.0.1/tcp/{port}").parse().unwrap()
}

/// A listener on the loopback, and its address.
async fn listener() -> (TcpListener, Multiaddr) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = address_of(l.local_addr().unwrap().port());
    (l, at)
}

/// The next dial of `l`.
async fn dialed(l: &TcpListener) {
    tokio::time::timeout(WAIT, l.accept())
        .await
        .expect("not dialed")
        .unwrap();
}

#[tokio::test]
async fn a_peer_added_while_the_node_runs_is_dialed_again_while_it_has_too_few_peers() {
    let dir = tempfile::tempdir().unwrap();
    let node = node(&key(dir.path(), "swarm.key"), |_| {}).await;
    let (peer, at) = listener().await;
    node.add_peer(at).await.unwrap();
    // at once, then again: what answers there is no node of the swarm
    dialed(&peer).await;
    dialed(&peer).await;
}

#[tokio::test]
async fn a_removed_peer_is_not_dialed_again() {
    let dir = tempfile::tempdir().unwrap();
    let node = node(&key(dir.path(), "swarm.key"), |_| {}).await;
    let (removed, gone) = listener().await;
    let port = removed.local_addr().unwrap().port();
    node.add_peer(gone.clone()).await.unwrap();
    dialed(&removed).await;
    drop(removed);
    node.remove_peer(gone).await.unwrap();
    let (kept, at) = listener().await;
    node.add_peer(at).await.unwrap();
    // (the dials the node made before are made by now: in order)
    dialed(&kept).await;
    let removed = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
    removed.set_nonblocking(true).unwrap();
    // two attempts of the retry later
    dialed(&kept).await;
    dialed(&kept).await;
    let err = removed.accept().expect_err("the removed peer was dialed");
    assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock);
}

/// A peer added is not exempt from the dial filter as those of the
/// settings are, and those cannot be removed.
#[tokio::test]
async fn an_address_the_filter_refuses_is_not_added_and_a_peer_of_the_settings_not_removed() {
    let dir = tempfile::tempdir().unwrap();
    let swarm = key(dir.path(), "swarm.key");
    let (_peer, at) = listener().await;
    let strict = node(&swarm, |c| {
        c.dial = Rules::default();
        c.bootstrap_peers = vec![at.to_string()];
    })
    .await;
    let (_other, loopback) = listener().await;
    for (addr, why) in [
        (loopback, Refusal::Loopback),
        (
            "/ip4/169.254.169.254/tcp/80".parse().unwrap(),
            Refusal::LinkLocal,
        ),
        (
            "/dns4/example.com/tcp/4001".parse().unwrap(),
            Refusal::Unsupported,
        ),
    ] {
        let err = strict.add_peer(addr).await.unwrap_err();
        assert!(
            matches!(err, P2PError::Refused { reason, .. } if reason == why),
            "{err}"
        );
    }
    let err = strict.remove_peer(at).await.unwrap_err();
    assert!(matches!(err, P2PError::Configured(_)), "{err}");
}

/// The peers that were added are listed in the order they came, without
/// those of the settings, until they are removed.
#[tokio::test]
async fn the_added_peers_are_listed_until_they_are_removed() {
    let dir = tempfile::tempdir().unwrap();
    let (_configured, of_settings) = listener().await;
    let node = node(&key(dir.path(), "swarm.key"), |c| {
        c.bootstrap_peers = vec![of_settings.to_string()];
    })
    .await;
    let (_first, first) = listener().await;
    let (_second, second) = listener().await;
    assert_eq!(node.added_peers().await.unwrap(), Vec::new());
    node.add_peer(first.clone()).await.unwrap();
    node.add_peer(second.clone()).await.unwrap();
    node.add_peer(first.clone()).await.unwrap();
    node.add_peer(of_settings).await.unwrap();
    let added = node.added_peers().await.unwrap();
    assert_eq!(added, [first.clone(), second.clone()]);
    node.remove_peer(first).await.unwrap();
    assert_eq!(node.added_peers().await.unwrap(), [second]);
}
