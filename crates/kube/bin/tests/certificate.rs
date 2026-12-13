// SPDX-License-Identifier: Apache-2.0
//! `velarx-kube certificate`, the built binary: confined as it is in a pod,
//! it reaches the API server, writes the certificate a signer gave and the
//! one that replaces it, and stops on a signal.

use std::io::Read;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;
use tokio::sync::mpsc::UnboundedReceiver;

#[path = "../../tests/common/api.rs"]
mod api;
use api::{api, Reply};
#[path = "../../tests/common/certs.rs"]
mod certs;
use certs::{certificate, changed, csr, key, request, signed, soon_replaced, watch_of, REQUESTS};

const KUBE: &str = env!("CARGO_BIN_EXE_velarx-kube");

/// The command, killed when the test is done with it, also when it fails
/// before the command ended.
struct Kube(Child);

impl Drop for Kube {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The command for a node whose files are in `dir`, with a kubeconfig of
/// the API server of the test.
fn start(dir: &std::path::Path, port: u16) -> Kube {
    let kubeconfig = dir.join("kubeconfig");
    std::fs::write(
        &kubeconfig,
        format!(
            "apiVersion: v1\nclusters:\n- cluster:\n    server: http://127.0.0.1:{port}\n  \
             name: c\nusers:\n- name: u\n  user:\n    token: t0k\n"
        ),
    )
    .unwrap();
    let child = Command::new(KUBE)
        .arg("certificate")
        .arg("--kubeconfig")
        .arg(&kubeconfig)
        // (the certificates of the test live nine seconds)
        .args(["--signer", "example.test/nodes", "--min-life", "1"])
        .arg("--request")
        .arg(dir.join("node.csr"))
        .arg("--certificate")
        .arg(dir.join("kept/node.crt"))
        .arg("--authorities")
        .arg(dir.join("kept/ca.crt"))
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    Kube(child)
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

/// The command asks for a certificate, and the request `name` it is
/// answered with is signed with the certificates `chain` makes then.
fn asked_and_signed(
    requests: &mut UnboundedReceiver<String>,
    replies: &mpsc::Sender<Reply>,
    name: &str,
    chain: impl FnOnce() -> Vec<u8>,
) {
    let post = next(requests);
    assert!(
        post.starts_with(&format!("POST {REQUESTS} HTTP/1.1 [t0k] ")),
        "{post}"
    );
    replies.send(Reply::Whole(201, csr(name, 5, "{}"))).unwrap();
    let watch = next(requests);
    assert!(watch.starts_with(&watch_of(name, 5)), "{watch}");
    let (lines, to_watch) = mpsc::channel();
    replies.send(Reply::Lines(to_watch)).unwrap();
    lines
        .send(changed("MODIFIED", &csr(name, 6, &signed(&chain()))))
        .unwrap();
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
fn the_confined_command_writes_the_certificate_replaces_it_and_stops_on_a_signal() {
    let (replies, to_send) = mpsc::channel();
    let (port, mut requests) = api(to_send);
    let dir = tempfile::tempdir().unwrap();
    let (node, signer) = (key(), key());
    std::fs::write(dir.path().join("node.csr"), request(&node)).unwrap();
    let kept = dir.path().join("kept");
    std::fs::create_dir(&kept).unwrap();
    // (a certificate of another key was left there: it is not kept)
    std::fs::write(
        kept.join("node.crt"),
        certificate(&key(), "another node", &signer, -60, 3600),
    )
    .unwrap();
    let mut child = start(dir.path(), port);

    let authority = certificate(&signer, "the signer", &signer, -60, 3600);
    let mut first = Vec::new();
    let chain = || {
        first = soon_replaced(&node, "first", &signer);
        [first.clone(), authority.clone()].concat()
    };
    asked_and_signed(&mut requests, &replies, "velarx-kube-a", chain);

    // it asks again when the first is to be replaced, which is written by
    // then (and read before the second is given: it takes its place)
    let mut second = Vec::new();
    let chain = || {
        assert_eq!(std::fs::read(kept.join("node.crt")).unwrap(), first);
        assert_eq!(std::fs::read(kept.join("ca.crt")).unwrap(), authority);
        second = soon_replaced(&node, "second", &signer);
        [second.clone(), authority.clone()].concat()
    };
    asked_and_signed(&mut requests, &replies, "velarx-kube-b", chain);

    let post = next(&mut requests);
    assert!(post.starts_with(&format!("POST {REQUESTS} ")), "{post}");
    assert_eq!(std::fs::read(kept.join("node.crt")).unwrap(), second);
    assert_eq!(std::fs::read(kept.join("ca.crt")).unwrap(), authority);
    let mut left: Vec<_> = std::fs::read_dir(&kept)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    left.sort();
    assert_eq!(left, ["ca.crt", "node.crt"], "no other file is left");

    rustix::process::kill_process(
        rustix::process::Pid::from_child(&child.0),
        rustix::process::Signal::TERM,
    )
    .unwrap();
    let status = child.0.wait().unwrap();
    assert_eq!(status.code(), Some(0), "{}", stderr(&mut child.0));
}

#[test]
fn the_command_fails_when_the_request_is_denied_or_its_files_have_no_place() {
    let (replies, to_send) = mpsc::channel();
    let (port, mut requests) = api(to_send);
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("node.csr"), request(&key())).unwrap();

    // no directory for the files: nothing is asked of the API server
    let mut child = start(dir.path(), port);
    let status = child.0.wait().unwrap();
    let said = stderr(&mut child.0);
    assert_eq!(status.code(), Some(125), "{said}");
    assert!(said.contains("the directory"), "{said}");
    assert!(said.contains("kept"), "{said}");
    // (the first request the server is asked is one of the test's own)
    std::io::Write::write_all(
        &mut std::net::TcpStream::connect(("127.0.0.1", port)).unwrap(),
        b"GET /own HTTP/1.1\r\n\r\n",
    )
    .unwrap();
    assert_eq!(next(&mut requests), "GET /own HTTP/1.1 [-]");
    replies.send(Reply::Whole(200, String::new())).unwrap();

    std::fs::create_dir(dir.path().join("kept")).unwrap();
    let mut child = start(dir.path(), port);
    let post = next(&mut requests);
    assert!(post.starts_with(&format!("POST {REQUESTS} ")), "{post}");
    let denied =
        r#"{"conditions":[{"type":"Denied","status":"True","reason":"NotANode","message":"no"}]}"#;
    replies
        .send(Reply::Whole(201, csr("velarx-kube-a", 5, denied)))
        .unwrap();
    // (the answer said so already, which the command reads from the watch)
    let watch = next(&mut requests);
    assert!(watch.starts_with(&watch_of("velarx-kube-a", 5)), "{watch}");
    let (lines, to_watch) = mpsc::channel();
    replies.send(Reply::Lines(to_watch)).unwrap();
    lines
        .send(changed("MODIFIED", &csr("velarx-kube-a", 6, denied)))
        .unwrap();
    let status = child.0.wait().unwrap();
    let said = stderr(&mut child.0);
    assert_eq!(status.code(), Some(125), "{said}");
    assert!(
        said.contains("the request velarx-kube-a was denied: NotANode no"),
        "{said}"
    );
    assert!(!dir.path().join("kept/node.crt").exists());
}
