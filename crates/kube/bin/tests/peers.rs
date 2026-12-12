// SPDX-License-Identifier: Apache-2.0
//! `velarx-kube peers`, the built binary: confined as it is in a pod, it
//! reaches the API server and the service of the peers, stops on a signal
//! and fails when the service ends its connection.

use std::io::Read;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;
use tokio::sync::mpsc::UnboundedReceiver;

#[path = "../../tests/common/mod.rs"]
mod common;
use common::{api, changed, list, pod, Fake, Reply};

const KUBE: &str = env!("CARGO_BIN_EXE_velarx-kube");

/// The command for the node `10.0.0.1`, with a kubeconfig of the API
/// server of the test.
fn start(fake: &Fake, port: u16) -> Child {
    let kubeconfig = fake.dir.path().join("kubeconfig");
    std::fs::write(
        &kubeconfig,
        format!(
            "apiVersion: v1\nclusters:\n- cluster:\n    server: http://127.0.0.1:{port}\n  \
             name: c\nusers:\n- name: u\n  user:\n    token: t0k\n"
        ),
    )
    .unwrap();
    Command::new(KUBE)
        .arg("peers")
        .arg("--kubeconfig")
        .arg(&kubeconfig)
        .args(["--ns", "peers", "--selector", "app=peers"])
        .args(["--address", "10.0.0.1"])
        .arg("--socket")
        .arg(&fake.socket)
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

/// The next of `events`: a command that fails tells none, and the test
/// says so after a minute.
fn next(events: &mut UnboundedReceiver<String>) -> String {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap()
        .block_on(async { tokio::time::timeout(Duration::from_secs(60), events.recv()).await })
        .expect("the command goes on")
        .expect("the test server lives")
}

/// The command until it watches the pods: it was told of this node and of
/// one other, which it added.
fn until_the_watch(
    fake: &mut Fake,
    requests: &mut UnboundedReceiver<String>,
    replies: &mpsc::Sender<Reply>,
) -> mpsc::Sender<String> {
    assert_eq!(next(&mut fake.calls), "GetInfo");
    let listed = next(requests);
    assert!(
        listed.starts_with("GET /api/v1/namespaces/peers/pods?labelSelector=app%3Dpeers&limit="),
        "{listed}"
    );
    assert!(listed.ends_with(" [t0k]"), "{listed}");
    replies
        .send(list(&[pod(1, true, 1), pod(2, true, 2)], 3, ""))
        .unwrap();
    assert_eq!(next(&mut fake.calls), "AddPeer /ip4/10.0.0.2/tcp/4001");
    let watch = next(requests);
    assert!(watch.contains("&watch=true&"), "{watch}");
    let (lines, to_watch) = mpsc::channel();
    replies.send(Reply::Lines(to_watch)).unwrap();
    lines
}

fn stderr(child: &mut Child) -> String {
    let mut text = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut text)
        .unwrap();
    text
}

#[test]
fn the_confined_command_follows_the_pods_and_stops_on_a_signal() {
    let (replies, to_send) = mpsc::channel();
    let (port, mut requests) = api(to_send);
    let mut fake = Fake::start(&[], 1, 1, &[]);
    let mut child = start(&fake, port);
    let lines = until_the_watch(&mut fake, &mut requests, &replies);
    // (a peer another caller gave the service is removed with the next change)
    fake.give("/ip4/10.7.7.7/tcp/4001");
    lines.send(changed("ADDED", &pod(3, true, 4))).unwrap();
    assert_eq!(next(&mut fake.calls), "AddPeer /ip4/10.0.0.3/tcp/4001");
    assert_eq!(next(&mut fake.calls), "RemovePeer /ip4/10.7.7.7/tcp/4001");
    rustix::process::kill_process(
        rustix::process::Pid::from_child(&child),
        rustix::process::Signal::TERM,
    )
    .unwrap();
    let status = child.wait().unwrap();
    assert_eq!(status.code(), Some(0), "{}", stderr(&mut child));
}

#[test]
fn the_command_fails_when_the_service_ends_its_connection() {
    let (replies, to_send) = mpsc::channel();
    let (port, mut requests) = api(to_send);
    let mut fake = Fake::start(&[], 1, 1, &[]);
    let mut child = start(&fake, port);
    let _lines = until_the_watch(&mut fake, &mut requests, &replies);
    fake.end();
    let status = child.wait().unwrap();
    let said = stderr(&mut child);
    assert_eq!(status.code(), Some(125), "{said}");
    assert!(
        said.contains("the service of the peers ended the connection"),
        "{said}"
    );
}
