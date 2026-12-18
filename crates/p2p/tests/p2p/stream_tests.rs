// SPDX-License-Identifier: Apache-2.0
//! Byte streams between members: a program of a node listens on a
//! service, one of another node connects to it, and each has one end of a
//! unix socket; the bytes, the half-closes and the resets go across.  Real
//! nodes on the loopback.

use super::support::{connected_within, key, quic_known_within};
use std::os::fd::OwnedFd;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use velarx_p2p::stream::{Limits, Refused};
use velarx_p2p::{P2PConfig, P2PNode};

const WITHIN: Duration = Duration::from_secs(10);

/// A node with streams within `limits`, that looks for no peers of its own.
async fn node(key: &Path, limits: Limits) -> Arc<P2PNode> {
    Arc::new(
        P2PNode::with_config(P2PConfig {
            dial: velarx_p2p::dial_filter::Rules::on_one_host(),
            listen_addrs: vec!["/ip4/127.0.0.1/tcp/0".into()],
            enable_mdns: false,
            min_peers: 0,
            private_key_path: Some(key.to_path_buf()),
            stream: Some(limits),
            ..Default::default()
        })
        .await
        .unwrap(),
    )
}

/// Two nodes of one swarm, `a` connected to `b` and knowing its QUIC
/// endpoint, and `b` connected to `a`.
async fn pair(dir: &Path, b_limits: Limits) -> (Arc<P2PNode>, Arc<P2PNode>) {
    let swarm = key(dir, "swarm.key");
    let (a, b) = (
        node(&swarm, Limits::default()).await,
        node(&swarm, b_limits).await,
    );
    a.dial(super::support::address(&b).await).await.unwrap();
    assert!(connected_within(&a, &b, WITHIN).await);
    assert!(connected_within(&b, &a, WITHIN).await);
    assert!(quic_known_within(&a, &b, WITHIN).await);
    (a, b)
}

fn socket(fd: OwnedFd) -> UnixStream {
    let s = std::os::unix::net::UnixStream::from(fd);
    s.set_nonblocking(true).unwrap();
    UnixStream::from_std(s).unwrap()
}

/// `a` connects to `service` on `b`, which listens: both ends.
async fn opened(
    a: &P2PNode,
    b: &P2PNode,
    listening: &mut velarx_p2p::stream::Listening,
    service: &str,
) -> (UnixStream, UnixStream) {
    let mine = a.open_stream(b.peer_id(), service).await.unwrap();
    let (peer, theirs) = tokio::time::timeout(WITHIN, listening.next())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(peer, a.peer_id());
    (socket(mine), socket(theirs))
}

fn pattern(seed: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31) ^ seed)
        .collect()
}

/// Write `data` to `s`, then the end of it; read what comes to the end.
async fn exchange(s: UnixStream, data: Vec<u8>) -> Vec<u8> {
    let (mut r, mut w) = s.into_split();
    let write = async move {
        w.write_all(&data).await.unwrap();
        w.shutdown().await.unwrap();
        w
    };
    let read = async move {
        let mut got = Vec::new();
        r.read_to_end(&mut got).await.unwrap();
        got
    };
    let (_w, got) =
        tokio::time::timeout(Duration::from_secs(60), async { tokio::join!(write, read) })
            .await
            .expect("the exchange did not end");
    got
}

#[tokio::test]
async fn bytes_go_both_ways_at_once_and_their_ends_too() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = pair(dir.path(), Limits::default()).await;
    let mut listening = b.listen_streams("echo").unwrap();
    let (mine, theirs) = opened(&a, &b, &mut listening, "echo").await;
    let (up, down) = (pattern(1, 8 << 20), pattern(2, 8 << 20));
    let (at_b, at_a) = tokio::join!(
        tokio::spawn(exchange(theirs, down.clone())),
        tokio::spawn(exchange(mine, up.clone())),
    );
    assert!(at_b.unwrap() == up, "what b read is not what a sent");
    assert!(at_a.unwrap() == down, "what a read is not what b sent");
    let mut open = a.streams().unwrap().open();
    tokio::time::timeout(WITHIN, open.wait_for(|n| *n == 0))
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn the_end_of_one_way_leaves_the_other_open() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = pair(dir.path(), Limits::default()).await;
    let mut listening = b.listen_streams("half").unwrap();
    for first_a in [true, false] {
        let (mine, theirs) = opened(&a, &b, &mut listening, "half").await;
        let (mut first, mut second) = match first_a {
            true => (mine, theirs),
            false => (theirs, mine),
        };
        first.write_all(b"before").await.unwrap();
        first.shutdown().await.unwrap();
        let mut got = Vec::new();
        second.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"before");
        second.write_all(b"after").await.unwrap();
        second.shutdown().await.unwrap();
        let mut got = Vec::new();
        first.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"after");
    }
}

#[tokio::test]
async fn an_end_that_goes_away_closes_the_other_both_ways() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = pair(dir.path(), Limits::default()).await;
    let mut listening = b.listen_streams("gone").unwrap();
    let (mine, mut theirs) = opened(&a, &b, &mut listening, "gone").await;
    theirs.write_all(b"unread").await.unwrap();
    // (closed with bytes it did not read: a reset)
    mine.readable().await.unwrap();
    drop(mine);
    let mut got = Vec::new();
    let read = tokio::time::timeout(WITHIN, theirs.read_to_end(&mut got))
        .await
        .unwrap();
    assert!(read.is_ok_and(|n| n == 0) || got.is_empty(), "{got:?}");
    let e = theirs.write_all(b"more").await.unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::BrokenPipe, "{e}");
}

#[tokio::test]
async fn a_service_nobody_listens_on_is_told() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = pair(dir.path(), Limits::default()).await;
    assert!(matches!(
        a.open_stream(b.peer_id(), "nobody").await,
        Err(Refused::NoListener { .. })
    ));
    let listening = b.listen_streams("svc").unwrap();
    assert!(matches!(
        b.listen_streams("svc"),
        Err(Refused::ServiceTaken(_))
    ));
    drop(listening);
    assert!(matches!(
        a.open_stream(b.peer_id(), "svc").await,
        Err(Refused::NoListener { .. })
    ));
    assert!(matches!(
        a.open_stream(b.peer_id(), "a b").await,
        Err(Refused::InvalidService(_))
    ));
    assert_eq!(*a.streams().unwrap().open().borrow(), 0);
}

#[tokio::test]
async fn the_streams_of_a_member_are_limited_and_given_back() {
    let dir = tempfile::tempdir().unwrap();
    let limits = Limits {
        max_per_peer: 2,
        ..Limits::default()
    };
    let (a, b) = pair(dir.path(), limits).await;
    let mut listening = b.listen_streams("svc").unwrap();
    let first = opened(&a, &b, &mut listening, "svc").await;
    let _second = opened(&a, &b, &mut listening, "svc").await;
    let refused = a.open_stream(b.peer_id(), "svc").await;
    assert!(matches!(&refused, Err(Refused::Limited(r)) if r.contains("max_per_peer")));
    assert_eq!(*a.streams().unwrap().open().borrow(), 2);

    // (both ends closed: the stream ends, and its place is free again)
    drop(first);
    let mut open = b.streams().unwrap().open();
    tokio::time::timeout(WITHIN, open.wait_for(|n| *n == 1))
        .await
        .unwrap()
        .unwrap();
    let _third = opened(&a, &b, &mut listening, "svc").await;
}

#[tokio::test]
async fn a_node_of_another_swarm_cannot_open_a_stream() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = pair(dir.path(), Limits::default()).await;
    let other = node(&key(dir.path(), "other.key"), Limits::default()).await;
    let _listening = b.listen_streams("svc").unwrap();
    let _ = other.dial(super::support::address(&b).await).await;
    assert!(matches!(
        other.open_stream(b.peer_id(), "svc").await,
        Err(Refused::Unreachable { .. })
    ));
    assert!(matches!(
        b.open_stream(other.peer_id(), "svc").await,
        Err(Refused::Unreachable { .. })
    ));
    assert!(matches!(
        a.open_stream(a.peer_id(), "svc").await,
        Err(Refused::Unreachable { .. })
    ));
}

#[tokio::test]
async fn a_stream_ends_when_its_node_stops() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = pair(dir.path(), Limits::default()).await;
    let mut listening = b.listen_streams("svc").unwrap();
    let (mut mine, _theirs) = opened(&a, &b, &mut listening, "svc").await;
    b.shutdown().await.unwrap();
    let mut got = Vec::new();
    let read = tokio::time::timeout(WITHIN, mine.read_to_end(&mut got))
        .await
        .expect("the stream did not end");
    assert!(read.is_err() || got.is_empty());
    let e = mine.write_all(b"more").await.unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::BrokenPipe, "{e}");
    let mut open = a.streams().unwrap().open();
    tokio::time::timeout(WITHIN, open.wait_for(|n| *n == 0))
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn a_stream_half_closed_ends_when_the_node_of_the_other_end_stops() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = pair(dir.path(), Limits::default()).await;
    let mut listening = b.listen_streams("svc").unwrap();
    let (mut mine, mut theirs) = opened(&a, &b, &mut listening, "svc").await;
    // (b's way ends; a's program sends nothing: what relays a's way waits
    // on a's socket, not on the stream)
    theirs.shutdown().await.unwrap();
    let mut got = Vec::new();
    tokio::time::timeout(WITHIN, mine.read_to_end(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert!(got.is_empty());
    b.shutdown().await.unwrap();
    let mut open = a.streams().unwrap().open();
    tokio::time::timeout(WITHIN, open.wait_for(|n| *n == 0))
        .await
        .expect("the stream was not given up")
        .unwrap();
    let e = mine.write_all(b"more").await.unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::BrokenPipe, "{e}");
}
