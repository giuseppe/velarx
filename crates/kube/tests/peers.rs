// SPDX-License-Identifier: Apache-2.0
//! `kube peers`, against an API server on the loopback and a service of
//! the peers (`org.velarx.Peers`) on a socket of the test: what the service
//! is told as the pods come, go and change.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::path::Path;
use std::sync::mpsc;
use tokio::sync::mpsc::UnboundedReceiver;
use velarx_kube::apply::{Secrets, Server};
use velarx_kube::peers::{chosen, run, Cluster, Options};
use velarx_proto::connect::Dial;

mod common;
use common::{api, changed, list, pod, Fake, Reply};

fn cluster(port: u16, token_file: Option<&Path>) -> Cluster {
    Cluster {
        server: Server {
            url: format!("http://127.0.0.1:{port}"),
            port,
            insecure: false,
            secrets: Secrets {
                token: Some("fixed".into()),
                ..Default::default()
            },
        },
        token_file: token_file.map(Path::to_path_buf),
        namespace: "peers".into(),
    }
}

fn ip(last: u8) -> IpAddr {
    IpAddr::from([10, 0, 0, last])
}

fn address(last: u8) -> String {
    format!("/ip4/10.0.0.{last}/tcp/4001")
}

/// The line of a watch that says its version and nothing else.
fn bookmark(version: u32) -> String {
    format!(
        "{{\"type\":\"BOOKMARK\",\"object\":{{\"metadata\":{{\"resourceVersion\":\"{version}\"}}}}}}\n"
    )
}

/// The line of a watch whose version is gone.
fn expired() -> String {
    "{\"type\":\"ERROR\",\"object\":{\"kind\":\"Status\",\"code\":410,\"message\":\"too old\"}}\n"
        .into()
}

const PODS: &str = "/api/v1/namespaces/peers/pods?labelSelector=app%3Dpeers";

type Command = tokio::task::JoinHandle<Result<std::convert::Infallible, String>>;

/// The command for the node `10.0.0.1`, as a task of the test.
fn start(cluster: Cluster, socket: &Path) -> Command {
    start_all(cluster, &[socket])
}

/// The command for the node `10.0.0.1` with several services.
fn start_all(cluster: Cluster, sockets: &[&Path]) -> Command {
    // (no test but the one of the timeout depends on how soon a service
    // answers)
    start_within(cluster, sockets, std::time::Duration::from_secs(60))
}

/// [`start_all`] with `answer` for a service to answer `GetInfo` in.
fn start_within(cluster: Cluster, sockets: &[&Path], answer: std::time::Duration) -> Command {
    let dials: Vec<Dial> = sockets
        .iter()
        .map(|s| Dial::Path(s.to_path_buf()))
        .collect();
    let options = Options {
        selector: "app=peers".into(),
        own: ip(1),
        port: 4001,
        answer,
    };
    tokio::task::spawn_local(async move { run(&cluster, &dials, &options).await })
}

/// The next of `events`; the command is not to end before.
async fn next(events: &mut UnboundedReceiver<String>, command: &mut Command) -> String {
    tokio::select! {
        event = events.recv() => event.expect("the test server lives"),
        ended = command => panic!("the command ended: {ended:?}"),
    }
}

/// The two nodes of `nodes` the node `10.0.0.1` takes, in the order it adds
/// them.
fn two_of(nodes: &[u8]) -> Vec<String> {
    let all: BTreeSet<IpAddr> = nodes.iter().map(|n| ip(*n)).collect();
    chosen(ip(1), &all, 2)
        .into_iter()
        .map(|ip| format!("/ip4/{ip}/tcp/4001"))
        .collect()
}

#[tokio::test]
async fn the_peers_follow_the_pods() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let (replies, to_send) = mpsc::channel();
            let (port, mut requests) = api(to_send);
            // (the service was given a node that is gone, by the command
            // that ran before; one connection kept up: two bootstrap peers)
            let mut fake = Fake::start(&["/ip4/10.9.9.9/tcp/4001"], 1, 1, &[]);
            let token = fake.dir.path().join("token");
            std::fs::write(&token, "first\n").unwrap();
            let mut command = start(cluster(port, Some(&token)), &fake.socket);

            assert_eq!(next(&mut fake.calls, &mut command).await, "GetInfo");

            // the list, in two pages: this node, two that are ready and one
            // that is not
            assert_eq!(
                next(&mut requests, &mut command).await,
                format!("GET {PODS}&limit=500 HTTP/1.1 [first]")
            );
            replies
                .send(list(&[pod(1, true, 3), pod(2, true, 4)], 9, "page-2"))
                .unwrap();
            assert_eq!(
                next(&mut requests, &mut command).await,
                format!("GET {PODS}&limit=500&continue=page-2 HTTP/1.1 [first]")
            );
            // (the kubelet writes a new token before the last page is
            // answered: the watch, which comes after it, is sent with it)
            std::fs::write(&token, "second\n").unwrap();
            replies
                .send(list(&[pod(3, true, 5), pod(4, false, 6)], 10, ""))
                .unwrap();
            let mut want = two_of(&[2, 3]);
            for address in &want {
                assert_eq!(
                    next(&mut fake.calls, &mut command).await,
                    format!("AddPeer {address}")
                );
            }
            assert_eq!(
                next(&mut fake.calls, &mut command).await,
                "RemovePeer /ip4/10.9.9.9/tcp/4001"
            );

            // the watch, from the version of the list, with the token the
            // kubelet wrote since
            let watch = next(&mut requests, &mut command).await;
            assert!(
                watch.starts_with(&format!(
                    "GET {PODS}&watch=true&allowWatchBookmarks=true&resourceVersion=10&timeoutSeconds="
                )),
                "{watch}"
            );
            assert!(watch.ends_with(" HTTP/1.1 [second]"), "{watch}");
            let (lines, to_watch) = mpsc::channel();
            replies.send(Reply::Lines(to_watch)).unwrap();

            // a pod that changes nothing of its node
            lines.send(changed("MODIFIED", &pod(2, true, 11))).unwrap();
            // the first peer is not ready any more: the fourth node, ready
            // now, takes its place
            let gone: u8 = want[0]
                .strip_prefix("/ip4/10.0.0.")
                .and_then(|a| a.strip_suffix("/tcp/4001"))
                .unwrap()
                .parse()
                .unwrap();
            lines.send(changed("MODIFIED", &pod(gone, false, 13))).unwrap();
            assert_eq!(
                next(&mut fake.calls, &mut command).await,
                format!("RemovePeer {}", want[0])
            );
            // (and a peer another caller gave the service meanwhile is removed)
            fake.give("/ip4/10.7.7.7/tcp/4001");
            lines.send(changed("ADDED", &pod(4, true, 14))).unwrap();
            assert_eq!(
                next(&mut fake.calls, &mut command).await,
                format!("AddPeer {}", address(4))
            );
            assert_eq!(
                next(&mut fake.calls, &mut command).await,
                "RemovePeer /ip4/10.7.7.7/tcp/4001"
            );
            want[0] = address(4);

            // a bookmark, in two pieces, then the server ends the watch: the
            // next one is from the version of the bookmark
            let line = bookmark(15);
            let (head, tail) = line.split_at(30);
            lines.send(head.into()).unwrap();
            lines.send(tail.into()).unwrap();
            drop(lines);
            let watch = next(&mut requests, &mut command).await;
            assert!(watch.contains("&resourceVersion=15&"), "{watch}");
            let (lines, to_watch) = mpsc::channel();
            replies.send(Reply::Lines(to_watch)).unwrap();

            // that version is gone: the pods are listed again, and the one
            // deleted meanwhile is removed
            lines.send(expired()).unwrap();
            // (the server of the test answers one request at a time)
            drop(lines);
            assert_eq!(
                next(&mut requests, &mut command).await,
                format!("GET {PODS}&limit=500 HTTP/1.1 [second]")
            );
            let left: u8 = want[1]
                .strip_prefix("/ip4/10.0.0.")
                .and_then(|a| a.strip_suffix("/tcp/4001"))
                .unwrap()
                .parse()
                .unwrap();
            replies
                .send(list(&[pod(1, true, 3), pod(left, true, 20)], 21, ""))
                .unwrap();
            assert_eq!(
                next(&mut fake.calls, &mut command).await,
                format!("RemovePeer {}", want[0])
            );
            let watch = next(&mut requests, &mut command).await;
            assert!(watch.contains("&resourceVersion=21&"), "{watch}");
            let (_lines, to_watch) = mpsc::channel();
            replies.send(Reply::Lines(to_watch)).unwrap();

            // the service ends its connection: the command fails
            fake.end();
            let failed = command.await.unwrap().unwrap_err();
            assert!(failed.contains("ended the connection"), "{failed}");
        })
        .await;
}

#[tokio::test]
async fn a_node_the_service_refuses_leaves_its_place_to_another() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let (replies, to_send) = mpsc::channel();
            let (port, mut requests) = api(to_send);
            let first = two_of(&[2, 3, 4]);
            let mut fake = Fake::start(&[], 1, 1, &[&first[0]]);
            let mut command = start(cluster(port, None), &fake.socket);
            assert_eq!(next(&mut fake.calls, &mut command).await, "GetInfo");
            assert_eq!(
                next(&mut requests, &mut command).await,
                format!("GET {PODS}&limit=500 HTTP/1.1 [fixed]")
            );
            replies
                .send(list(
                    &[pod(2, true, 1), pod(3, true, 2), pod(4, true, 3)],
                    4,
                    "",
                ))
                .unwrap();
            let third = [2u8, 3, 4]
                .map(address)
                .into_iter()
                .find(|a| !first.contains(a))
                .unwrap();
            for call in [
                format!("AddPeer {}", first[0]),
                format!("AddPeer {}", first[1]),
                format!("AddPeer {third}"),
            ] {
                assert_eq!(next(&mut fake.calls, &mut command).await, call);
            }
            // (the watch is next: nothing was removed)
            let watch = next(&mut requests, &mut command).await;
            assert!(watch.contains("&watch=true&"), "{watch}");
            fake.assert_no_call();
            command.abort();
        })
        .await;
}

/// The command until it watches: the service has `added`, the list is
/// `pods` at version 5.
async fn until_the_watch(
    added: &[&str],
    pods: &[String],
) -> (
    Fake,
    UnboundedReceiver<String>,
    mpsc::Sender<Reply>,
    Command,
) {
    let (replies, to_send) = mpsc::channel();
    let (port, mut requests) = api(to_send);
    let mut fake = Fake::start(added, 1, 1, &[]);
    let mut command = start(cluster(port, None), &fake.socket);
    assert_eq!(next(&mut fake.calls, &mut command).await, "GetInfo");
    next(&mut requests, &mut command).await;
    replies.send(list(pods, 5, "")).unwrap();
    let watch = next(&mut requests, &mut command).await;
    assert!(watch.contains("&watch=true&"), "{watch}");
    assert!(watch.contains("&resourceVersion=5&"), "{watch}");
    (fake, requests, replies, command)
}

#[tokio::test]
async fn a_watch_refused_as_gone_lists_the_pods_again_and_a_pod_moves() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let (mut fake, mut requests, replies, mut command) =
                until_the_watch(&[&address(2)], &[pod(2, true, 1)]).await;
            let (lines, to_watch) = mpsc::channel();
            replies.send(Reply::Lines(to_watch)).unwrap();
            lines.send(bookmark(6)).unwrap();
            drop(lines);
            // the next watch is refused: its version is gone
            let watch = next(&mut requests, &mut command).await;
            assert!(watch.contains("&resourceVersion=6&"), "{watch}");
            replies.send(Reply::Whole(410, "gone".into())).unwrap();
            assert_eq!(
                next(&mut requests, &mut command).await,
                format!("GET {PODS}&limit=500 HTTP/1.1 [fixed]")
            );
            // the same pod, on another node now
            let moved = pod(2, true, 8).replace("10.0.0.2", "10.0.0.7");
            replies.send(list(&[moved], 9, "")).unwrap();
            assert_eq!(
                next(&mut fake.calls, &mut command).await,
                format!("AddPeer {}", address(7))
            );
            assert_eq!(
                next(&mut fake.calls, &mut command).await,
                format!("RemovePeer {}", address(2))
            );
            command.abort();
        })
        .await;
}

/// The next request is a list of the pods, after a wait: a server that
/// failed is not asked again at once.
async fn listed_again_after_a_while(
    since: std::time::Instant,
    requests: &mut UnboundedReceiver<String>,
    command: &mut Command,
) {
    assert_eq!(
        next(requests, command).await,
        format!("GET {PODS}&limit=500 HTTP/1.1 [fixed]")
    );
    // (the first wait is a second, cut by half at most)
    let waited = since.elapsed();
    assert!(
        waited >= std::time::Duration::from_millis(500),
        "{waited:?}"
    );
}

#[tokio::test]
async fn a_server_that_keeps_no_watch_is_asked_again_after_a_while() {
    tokio::task::LocalSet::new()
        .run_until(async {
            // a watch that ends as it starts, whatever it said: the next
            // one is after a wait, and the one after that after a longer one
            let (fake, mut requests, replies, mut command) =
                until_the_watch(&[&address(2)], &[pod(2, true, 1)]).await;
            let mut since = std::time::Instant::now();
            for (version, at_least) in [(6, 500), (7, 1000)] {
                let (lines, to_watch) = mpsc::channel::<String>();
                replies.send(Reply::Lines(to_watch)).unwrap();
                lines.send(bookmark(version)).unwrap();
                drop(lines);
                let watch = next(&mut requests, &mut command).await;
                assert!(
                    watch.contains(&format!("&resourceVersion={version}&")),
                    "{watch}"
                );
                let waited = since.elapsed();
                assert!(
                    waited >= std::time::Duration::from_millis(at_least),
                    "{waited:?}"
                );
                since = std::time::Instant::now();
            }
            // the service ends its connection: the command fails, whether it
            // reads the watch or waits
            let (lines, to_watch) = mpsc::channel::<String>();
            replies.send(Reply::Lines(to_watch)).unwrap();
            drop(lines);
            fake.end();
            let failed = command.await.unwrap().unwrap_err();
            assert!(failed.contains("ended the connection"), "{failed}");

            // the version of the list is gone at once: as a refusal, and as
            // an event
            let (_fake, mut requests, replies, mut command) =
                until_the_watch(&[&address(2)], &[pod(2, true, 1)]).await;
            let since = std::time::Instant::now();
            replies.send(Reply::Whole(410, "gone".into())).unwrap();
            listed_again_after_a_while(since, &mut requests, &mut command).await;
            command.abort();
            let (_fake, mut requests, replies, mut command) =
                until_the_watch(&[&address(2)], &[pod(2, true, 1)]).await;
            let since = std::time::Instant::now();
            let (lines, to_watch) = mpsc::channel();
            replies.send(Reply::Lines(to_watch)).unwrap();
            lines.send(expired()).unwrap();
            drop(lines);
            listed_again_after_a_while(since, &mut requests, &mut command).await;
            command.abort();

            // an event that is too large
            let (_fake, mut requests, replies, mut command) =
                until_the_watch(&[&address(2)], &[pod(2, true, 1)]).await;
            let since = std::time::Instant::now();
            let (lines, to_watch) = mpsc::channel();
            replies.send(Reply::Lines(to_watch)).unwrap();
            lines.send("x".repeat(4 * 1024 * 1024 + 2) + "\n").unwrap();
            drop(lines);
            listed_again_after_a_while(since, &mut requests, &mut command).await;
            command.abort();
        })
        .await;
}

#[tokio::test]
async fn an_api_server_that_refuses_is_asked_again_and_the_peers_stay() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let (replies, to_send) = mpsc::channel();
            let (port, mut requests) = api(to_send);
            let mut fake = Fake::start(&[&address(2)], 4, 1, &[]);
            let mut command = start(cluster(port, None), &fake.socket);
            assert_eq!(next(&mut fake.calls, &mut command).await, "GetInfo");
            next(&mut requests, &mut command).await;
            let since = std::time::Instant::now();
            replies
                .send(Reply::Whole(403, "pods is forbidden".into()))
                .unwrap();
            listed_again_after_a_while(since, &mut requests, &mut command).await;
            // (the service was told nothing meanwhile: it keeps what it has)
            fake.assert_no_call();
            replies
                .send(list(&[pod(2, true, 1), pod(3, true, 2)], 3, ""))
                .unwrap();
            assert_eq!(
                next(&mut fake.calls, &mut command).await,
                format!("AddPeer {}", address(3))
            );
            let watch = next(&mut requests, &mut command).await;
            assert!(watch.contains("&resourceVersion=3&"), "{watch}");
            fake.assert_no_call();
            command.abort();
        })
        .await;
}

#[tokio::test]
async fn a_service_of_another_protocol_or_none_is_refused() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let (_replies, to_send) = mpsc::channel();
            let (port, _requests) = api(to_send);
            let fake = Fake::start(&[], 4, 2, &[]);
            let failed = start(cluster(port, None), &fake.socket)
                .await
                .unwrap()
                .unwrap_err();
            assert!(
                failed.contains("speaks version 2 of the protocol"),
                "{failed}"
            );
            let nowhere = fake.dir.path().join("none.sock");
            let failed = start(cluster(port, None), &nowhere)
                .await
                .unwrap()
                .unwrap_err();
            assert!(
                failed.starts_with("the service of the peers does not answer on "),
                "{failed}"
            );
        })
        .await;
}

/// A service on a socket in `dir`, that the command connects to.
fn service_in(dir: &Path, name: &str) -> Fake {
    let socket = dir.join(name);
    Fake::start_at(tempfile::tempdir().unwrap(), socket, &[], 1, 1, &[])
}

#[tokio::test]
async fn each_service_of_the_list_is_given_the_same_peers() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let (replies, to_send) = mpsc::channel();
            let (port, mut requests) = api(to_send);
            let mut first = Fake::start(&["/ip4/10.9.9.9/tcp/4001"], 1, 1, &[]);
            let mut second = Fake::start(&[], 1, 1, &[]);
            let mut command = start_all(cluster(port, None), &[&first.socket, &second.socket]);
            // (each service has a connection and a list of the pods of its own)
            assert_eq!(next(&mut first.calls, &mut command).await, "GetInfo");
            assert_eq!(next(&mut second.calls, &mut command).await, "GetInfo");
            // (each service asks for its list and then its watch, the one before
            // the other's whatever: each request is answered as what it is)
            let mut watches = Vec::new();
            for _ in 0..4 {
                let request = next(&mut requests, &mut command).await;
                if request.contains("&watch=true&") {
                    let (lines, to_watch) = mpsc::channel();
                    replies.send(Reply::Lines(to_watch)).unwrap();
                    watches.push(lines);
                } else {
                    assert!(request.contains("&limit=500 "), "{request}");
                    replies
                        .send(list(
                            &[pod(1, true, 1), pod(2, true, 2), pod(3, true, 3)],
                            4,
                            "",
                        ))
                        .unwrap();
                }
            }
            let want = two_of(&[2, 3]);
            for fake in [&mut first, &mut second] {
                for address in &want {
                    assert_eq!(
                        next(&mut fake.calls, &mut command).await,
                        format!("AddPeer {address}")
                    );
                }
            }
            // (the one given a peer by another caller before is cleaned up)
            assert_eq!(
                next(&mut first.calls, &mut command).await,
                "RemovePeer /ip4/10.9.9.9/tcp/4001"
            );
            // a node that goes is removed from both
            let gone: u8 = want[0]
                .strip_prefix("/ip4/10.0.0.")
                .and_then(|a| a.strip_suffix("/tcp/4001"))
                .unwrap()
                .parse()
                .unwrap();
            for lines in &watches {
                lines
                    .send(changed("MODIFIED", &pod(gone, false, 9)))
                    .unwrap();
            }
            for fake in [&mut first, &mut second] {
                assert_eq!(
                    next(&mut fake.calls, &mut command).await,
                    format!("RemovePeer {}", want[0])
                );
            }
            // one service ends its connection: the command fails, naming it
            second.end();
            let failed = command.await.unwrap().unwrap_err();
            assert!(failed.contains("ended the connection"), "{failed}");
            assert!(
                failed.starts_with(&second.socket.display().to_string()),
                "{failed}"
            );
        })
        .await;
}

/// Each service is given the addresses with the port it says its peers
/// listen on, one that says none with the port of the command.
#[tokio::test]
async fn each_service_is_given_the_peers_at_its_own_port() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let (replies, to_send) = mpsc::channel();
            let (port, mut requests) = api(to_send);
            let dir = tempfile::tempdir().unwrap();
            let mut fakes = [
                service_in(dir.path(), "a"),
                service_in(dir.path(), "b"),
                service_in(dir.path(), "c"),
            ];
            fakes[0].listens_on(5001);
            fakes[1].listens_on(65535);
            let sockets: Vec<&Path> = fakes.iter().map(|f| f.socket.as_path()).collect();
            let mut command = start_all(cluster(port, None), &sockets);
            for fake in &mut fakes {
                assert_eq!(next(&mut fake.calls, &mut command).await, "GetInfo");
            }
            // (a service may ask for its watch before another asks for its
            // list: each request is answered as what it is)
            let mut watches = Vec::new();
            let mut lists = 0;
            while lists < fakes.len() {
                let request = next(&mut requests, &mut command).await;
                if request.contains("&watch=true&") {
                    let (lines, to_watch) = mpsc::channel();
                    replies.send(Reply::Lines(to_watch)).unwrap();
                    watches.push(lines);
                } else {
                    assert!(request.contains("&limit=500 "), "{request}");
                    replies.send(list(&[pod(2, true, 4)], 9, "")).unwrap();
                    lists += 1;
                }
            }
            for (fake, port) in fakes.iter_mut().zip([5001, 65535, 4001]) {
                assert_eq!(
                    next(&mut fake.calls, &mut command).await,
                    format!("AddPeer /ip4/10.0.0.2/tcp/{port}")
                );
            }
            command.abort();
        })
        .await;
}

/// A port that is none of TCP is not cut to one that is: the service is
/// not one the command uses.
#[tokio::test]
async fn a_service_that_tells_no_tcp_port_is_refused() {
    tokio::task::LocalSet::new()
        .run_until(async {
            for told in [0, 65536, 65537, -1] {
                let (_replies, to_send) = mpsc::channel();
                let (port, _requests) = api(to_send);
                let fake = Fake::start(&[], 1, 1, &[]);
                fake.listens_on(told);
                let e = start(cluster(port, None), &fake.socket)
                    .await
                    .unwrap()
                    .unwrap_err();
                assert!(e.contains(&format!("on the port {told}, ")), "{e}");
            }
        })
        .await;
}

#[tokio::test]
async fn a_service_that_is_down_does_not_hold_up_the_other() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let (replies, to_send) = mpsc::channel();
            let (port, mut requests) = api(to_send);
            let dir = tempfile::tempdir().unwrap();
            let late = dir.path().join("late.sock");
            let mut up = Fake::start(&[], 1, 1, &[]);
            let mut command = start_all(cluster(port, None), &[&late, &up.socket]);
            // the one that answers is served while the other does not exist
            assert_eq!(next(&mut up.calls, &mut command).await, "GetInfo");
            next(&mut requests, &mut command).await;
            replies
                .send(list(
                    &[pod(1, true, 1), pod(2, true, 2), pod(3, true, 3)],
                    4,
                    "",
                ))
                .unwrap();
            let want = two_of(&[2, 3]);
            for address in &want {
                assert_eq!(
                    next(&mut up.calls, &mut command).await,
                    format!("AddPeer {address}")
                );
            }
            let watch = next(&mut requests, &mut command).await;
            assert!(watch.contains("&watch=true&"), "{watch}");
            let (_lines, to_watch) = mpsc::channel::<String>();
            replies.send(Reply::Lines(to_watch)).unwrap();

            // the other starts later: it is connected after a wait, reconciled
            // with the nodes of its own list, and given the same peers
            let mut late = service_in(dir.path(), "late.sock");
            assert_eq!(next(&mut late.calls, &mut command).await, "GetInfo");
            let listed = next(&mut requests, &mut command).await;
            assert!(listed.contains("&limit=500 "), "{listed}");
            replies
                .send(list(
                    &[pod(1, true, 1), pod(2, true, 2), pod(3, true, 3)],
                    4,
                    "",
                ))
                .unwrap();
            for address in &want {
                assert_eq!(
                    next(&mut late.calls, &mut command).await,
                    format!("AddPeer {address}")
                );
            }
            up.assert_no_call();
            command.abort();
        })
        .await;
}

#[tokio::test]
async fn the_command_fails_when_no_service_of_the_list_answers() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let (_replies, to_send) = mpsc::channel();
            let (port, _requests) = api(to_send);
            let dir = tempfile::tempdir().unwrap();
            let (a, b) = (dir.path().join("a.sock"), dir.path().join("b.sock"));
            let failed = start_all(cluster(port, None), &[&a, &b])
                .await
                .unwrap()
                .unwrap_err();
            for socket in [&a, &b] {
                assert!(
                    failed.contains(&format!("does not answer on {}", socket.display())),
                    "{failed}"
                );
            }
            let failed = run(
                &cluster(port, None),
                &[],
                &Options {
                    selector: "app=peers".into(),
                    own: ip(1),
                    port: 4001,
                    answer: std::time::Duration::from_millis(300),
                },
            )
            .await
            .unwrap_err();
            assert!(failed.contains("no service of the peers"), "{failed}");
        })
        .await;
}

#[tokio::test]
async fn a_service_of_another_protocol_ends_the_command_whatever_the_others_are() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let (_replies, to_send) = mpsc::channel();
            let (port, _requests) = api(to_send);
            let good = Fake::start(&[], 1, 1, &[]);
            let odd = Fake::start(&[], 1, 2, &[]);
            let failed = start_all(cluster(port, None), &[&good.socket, &odd.socket])
                .await
                .unwrap()
                .unwrap_err();
            assert!(
                failed.contains("speaks version 2 of the protocol"),
                "{failed}"
            );
            assert!(
                failed.starts_with(&odd.socket.display().to_string()),
                "{failed}"
            );
        })
        .await;
}

#[tokio::test]
async fn a_service_that_never_answers_is_not_waited_for() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let (_replies, to_send) = mpsc::channel();
            let (port, _requests) = api(to_send);
            let dir = tempfile::tempdir().unwrap();
            let (silent, _held) = scripted(dir.path(), "silent.sock", Script::Silent);
            // alone, it is the same as none: the command fails
            let failed = tokio::time::timeout(
                std::time::Duration::from_secs(10),
                start_within(
                    cluster(port, None),
                    &[&silent],
                    std::time::Duration::from_millis(300),
                ),
            )
            .await
            .expect("the command does not wait for GetInfo for ever")
            .unwrap()
            .unwrap_err();
            assert!(failed.contains("no answer to GetInfo"), "{failed}");
            assert!(
                failed.contains(&format!("does not answer on {}", silent.display())),
                "{failed}"
            );
        })
        .await;
}

#[tokio::test]
async fn a_service_that_ends_the_connection_is_tried_again_not_refused() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let (replies, to_send) = mpsc::channel();
            let (port, mut requests) = api(to_send);
            let dir = tempfile::tempdir().unwrap();
            let (closing, _) = scripted(dir.path(), "closing.sock", Script::Close);
            let mut up = Fake::start(&[], 1, 1, &[]);
            let mut command = start_all(cluster(port, None), &[&closing, &up.socket]);
            // (a refusal would end the command: the other is served)
            assert_eq!(next(&mut up.calls, &mut command).await, "GetInfo");
            next(&mut requests, &mut command).await;
            replies
                .send(list(&[pod(1, true, 1), pod(2, true, 2)], 3, ""))
                .unwrap();
            assert_eq!(
                next(&mut up.calls, &mut command).await,
                format!("AddPeer {}", address(2))
            );
            command.abort();
        })
        .await;
}

/// What a `scripted` socket does with each connection.
enum Script {
    /// Says nothing: the connection is handed to the test, which ends it
    Silent,
    /// Closes it at once
    Close,
    /// Answers every call with this message of the varlink protocol
    /// (without its end)
    Reply(&'static str),
}

/// The connections of a `scripted` socket, each told as it is made (with
/// the connection itself when it is a silent one, open as long as it is
/// kept).
type Connections = UnboundedReceiver<Option<std::os::unix::net::UnixStream>>;

/// A socket whose service does `script` with each connection.
fn scripted(dir: &Path, name: &str, script: Script) -> (std::path::PathBuf, Connections) {
    use std::io::{Read, Write};
    let socket = dir.join(name);
    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    let (told, connections) = tokio::sync::mpsc::unbounded_channel();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut s = stream.unwrap();
            // (a test that keeps no receiver is told nothing, and a silent
            // connection then ends)
            match script {
                Script::Silent => drop(told.send(Some(s))),
                Script::Close => drop(told.send(None)),
                Script::Reply(reply) => {
                    let _ = told.send(None);
                    std::thread::spawn(move || {
                        let mut byte = [0u8; 1];
                        while s.read(&mut byte).unwrap_or(0) == 1 {
                            if byte[0] == 0 && s.write_all(format!("{reply}\0").as_bytes()).is_err()
                            {
                                return;
                            }
                        }
                    });
                }
            }
        }
    });
    (socket, connections)
}

fn odd(dir: &Path, name: &str, reply: &'static str) -> std::path::PathBuf {
    scripted(dir, name, Script::Reply(reply)).0
}

/// The next connection of a `scripted` socket: the command has tried it.
async fn tried(
    connections: &mut Connections,
    command: &mut Command,
) -> Option<std::os::unix::net::UnixStream> {
    // (the bound is how long the test waits before it fails)
    let next = tokio::time::timeout(std::time::Duration::from_secs(60), connections.recv());
    tokio::select! {
        connection = next => connection.expect("the command tries it").expect("it is served"),
        ended = command => panic!("the command ended: {ended:?}"),
    }
}

#[tokio::test]
async fn a_reply_that_is_not_the_one_of_the_interface_is_refused_not_retried() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let (_replies, to_send) = mpsc::channel();
            let (port, _requests) = api(to_send);
            let dir = tempfile::tempdir().unwrap();
            // (no `proto`)
            let odd = odd(dir.path(), "odd.sock", r#"{"parameters":{"name":"x"}}"#);
            let good = Fake::start(&[], 1, 1, &[]);
            let failed = tokio::time::timeout(
                std::time::Duration::from_secs(10),
                start_all(cluster(port, None), &[&good.socket, &odd]),
            )
            .await
            .expect("it is not tried again")
            .unwrap()
            .unwrap_err();
            assert!(failed.starts_with(&odd.display().to_string()), "{failed}");
            assert!(
                failed.contains("what the interface does not say"),
                "{failed}"
            );
        })
        .await;
}

#[tokio::test]
async fn a_service_that_connects_on_a_retry_keeps_the_command_when_another_fails() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let (replies, to_send) = mpsc::channel();
            let (port, mut requests) = api(to_send);
            let dir = tempfile::tempdir().unwrap();
            let (silent, mut held) = scripted(dir.path(), "silent.sock", Script::Silent);
            // a ends the connections it takes at first, and is tried again
            // after a wait; b takes one and says nothing until the test ends
            // it, when a is connected
            let (late, mut connections) = scripted(dir.path(), "late.sock", Script::Close);
            let mut command = start_all(cluster(port, None), &[&late, &silent]);
            let first_of_b = tried(&mut held, &mut command).await;
            // (the first attempt of a was made and failed: the service comes
            // now)
            tried(&mut connections, &mut command).await;
            std::fs::remove_file(&late).unwrap();
            let mut late = service_in(dir.path(), "late.sock");
            assert_eq!(next(&mut late.calls, &mut command).await, "GetInfo");
            next(&mut requests, &mut command).await;
            replies
                .send(list(&[pod(1, true, 1), pod(2, true, 2)], 3, ""))
                .unwrap();
            assert_eq!(
                next(&mut late.calls, &mut command).await,
                format!("AddPeer {}", address(2))
            );
            let watch = next(&mut requests, &mut command).await;
            assert!(watch.contains("&watch=true&"), "{watch}");
            let (lines, to_watch) = mpsc::channel();
            replies.send(Reply::Lines(to_watch)).unwrap();
            // the first attempt of b fails: the command is not ended by it, b
            // is tried again and a goes on being fed
            drop(first_of_b);
            let _second_of_b = tried(&mut held, &mut command).await;
            lines.send(changed("ADDED", &pod(3, true, 4))).unwrap();
            assert_eq!(
                next(&mut late.calls, &mut command).await,
                format!("AddPeer {}", address(3))
            );
            command.abort();
        })
        .await;
}

#[tokio::test]
async fn a_service_of_another_interface_is_refused_not_retried() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let (_replies, to_send) = mpsc::channel();
            let (port, _requests) = api(to_send);
            let dir = tempfile::tempdir().unwrap();
            let good = Fake::start(&[], 1, 1, &[]);
            for (name, error) in [
                ("interface.sock", "InterfaceNotFound"),
                ("method.sock", "MethodNotFound"),
            ] {
                let reply: &'static str = Box::leak(
                    format!(
                        r#"{{"error":"org.varlink.service.{error}","parameters":{{"interface":"org.velarx.Peers","method":"GetInfo"}}}}"#
                    )
                    .into_boxed_str(),
                );
                let other = odd(dir.path(), name, reply);
                let failed = tokio::time::timeout(
                    std::time::Duration::from_secs(10),
                    start_all(cluster(port, None), &[&good.socket, &other]),
                )
                .await
                .expect("it is not tried again")
                .unwrap()
                .unwrap_err();
                assert!(
                    failed.starts_with(&other.display().to_string()),
                    "{failed}"
                );
                assert!(failed.contains("what the interface does not say"), "{failed}");
            }
        })
        .await;
}

#[tokio::test]
async fn a_service_at_its_limit_is_tried_again_and_served_when_it_recovers() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let (replies, to_send) = mpsc::channel();
            let (port, mut requests) = api(to_send);
            let dir = tempfile::tempdir().unwrap();
            let mut good = Fake::start(&[], 1, 1, &[]);
            // (what a service at its limit of connections answers to the first
            // call of the connection it refuses)
            let (busy, mut connections) = scripted(
                dir.path(),
                "busy.sock",
                Script::Reply(r#"{"error":"org.velarx.Peers.Unavailable","parameters":{"reason":"too many connections (64)"}}"#),
            );
            let mut command = start_all(cluster(port, None), &[&good.socket, &busy]);
            // the good one is served, and the command is not ended by the other
            assert_eq!(next(&mut good.calls, &mut command).await, "GetInfo");
            next(&mut requests, &mut command).await;
            replies
                .send(list(&[pod(1, true, 1), pod(2, true, 2)], 3, ""))
                .unwrap();
            assert_eq!(
                next(&mut good.calls, &mut command).await,
                format!("AddPeer {}", address(2))
            );
            let watch = next(&mut requests, &mut command).await;
            assert!(watch.contains("&watch=true&"), "{watch}");
            let (_lines, to_watch) = mpsc::channel::<String>();
            replies.send(Reply::Lines(to_watch)).unwrap();
            // it was refused, and is asked again: it recovers
            tried(&mut connections, &mut command).await;
            tried(&mut connections, &mut command).await;
            std::fs::remove_file(&busy).unwrap();
            let mut back = service_in(dir.path(), "busy.sock");
            assert_eq!(next(&mut back.calls, &mut command).await, "GetInfo");
            let listed = next(&mut requests, &mut command).await;
            assert!(listed.contains("&limit=500 "), "{listed}");
            replies
                .send(list(&[pod(1, true, 1), pod(2, true, 2)], 3, ""))
                .unwrap();
            assert_eq!(
                next(&mut back.calls, &mut command).await,
                format!("AddPeer {}", address(2))
            );
            command.abort();
        })
        .await;
}
