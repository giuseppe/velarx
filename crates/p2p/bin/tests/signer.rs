// SPDX-License-Identifier: Apache-2.0
//! `velarx-p2p ca signer`, the built binary: confined, it reaches the API
//! server of a cluster, signs the request of a node with the authority of
//! its directory, denies one that is not to sign, stops on a signal, and
//! ends when its authority is gone.

use std::io::Read;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;
use tokio::sync::mpsc::UnboundedReceiver;

#[path = "../../../kube/tests/common/api.rs"]
mod api;
use api::{api, Reply};

const BIN: &str = env!("CARGO_BIN_EXE_velarx-p2p");
const REQUESTS: &str = "/apis/certificates.k8s.io/v1/certificatesigningrequests";
const ACCOUNT: &str = "system:serviceaccount:velarx:node";

/// The command, killed when the test is done with it, also when it fails
/// before the command ended.
struct Signer(Child);

impl Drop for Signer {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// What the command `args` prints.
fn printed(args: &[&std::ffi::OsStr]) -> String {
    let out = Command::new(BIN).args(args).output().unwrap();
    assert!(out.status.success(), "{out:?}");
    String::from_utf8(out.stdout).unwrap()
}

/// The signer of the authority of `dir/ca`, with a kubeconfig of the API
/// server of the test.
fn start(dir: &Path, port: u16) -> Signer {
    let kubeconfig = dir.join("kubeconfig");
    std::fs::write(
        &kubeconfig,
        format!(
            "apiVersion: v1\nclusters:\n- cluster:\n    server: http://127.0.0.1:{port}\n  \
             name: c\nusers:\n- name: u\n  user:\n    token: t0k\n"
        ),
    )
    .unwrap();
    let child = Command::new(BIN)
        .args(["ca", "signer", "--ca"])
        .arg(dir.join("ca"))
        .arg("--kubeconfig")
        .arg(&kubeconfig)
        .args(["--name", "example.test/nodes"])
        .args(["--service-account", "velarx:node"])
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    Signer(child)
}

/// The next request to the server: a command that fails asks none, and the
/// test says so after a minute.
fn next(requests: &mut UnboundedReceiver<String>) -> String {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap()
        .block_on(async { tokio::time::timeout(Duration::from_secs(60), requests.recv()).await })
        .expect("the command goes on")
        .expect("the test server lives")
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

/// The request `name` as the API server tells it: `request`, made by the
/// service account with a token of a pod on the node `node-1`.
fn csr(name: &str, request: &str, status: serde_json::Value) -> serde_json::Value {
    use base64::Engine;
    serde_json::json!({
        "metadata": {"name": name, "uid": format!("uid-of-{name}"), "resourceVersion": "4"},
        "spec": {
            "signerName": "example.test/nodes",
            "username": ACCOUNT,
            "extra": {
                "authentication.kubernetes.io/pod-name": ["a-pod"],
                "authentication.kubernetes.io/node-name": ["node-1"],
            },
            "usages": ["digital signature", "client auth", "server auth"],
            "request": base64::engine::general_purpose::STANDARD.encode(request),
        },
        "status": status,
    })
}

/// The command lists the requests and is told `items`.
fn listed(
    requests: &mut UnboundedReceiver<String>,
    replies: &mpsc::Sender<Reply>,
    items: &[serde_json::Value],
) {
    let list = next(requests);
    let of_signer = "fieldSelector=spec.signerName%3Dexample.test%2Fnodes";
    assert_eq!(
        list,
        format!("GET {REQUESTS}?{of_signer}&limit=10 HTTP/1.1 [t0k]")
    );
    let list = serde_json::json!({"metadata": {"resourceVersion": "4"}, "items": items});
    replies.send(Reply::Whole(200, list.to_string())).unwrap();
}

/// The command writes the part `part` of the request `name`: what it sent.
fn put(requests: &mut UnboundedReceiver<String>, name: &str, part: &str) -> serde_json::Value {
    let put = next(requests);
    let sent = put
        .strip_prefix(&format!("PUT {REQUESTS}/{name}/{part} HTTP/1.1 [t0k] "))
        .unwrap_or_else(|| panic!("{put}"));
    serde_json::from_str(sent).unwrap()
}

/// An authority in `dir/ca`, and a node: its PKCS#10 request and its peer.
fn authority_and_node(dir: &Path) -> (String, String) {
    let os = std::ffi::OsStr::new;
    let (ca, identity) = (dir.join("ca"), dir.join("identity.key"));
    printed(&[os("ca"), os("init"), ca.as_os_str()]);
    let of = [
        os("ca"),
        os("request"),
        os("--identity"),
        identity.as_os_str(),
    ];
    let file = dir.join("node.csr");
    let written = printed(&[&of[..], &[os("--pkcs10"), os("--output"), file.as_os_str()]].concat());
    assert_eq!(written, "");
    let request = std::fs::read_to_string(&file).unwrap();
    assert!(request.starts_with("-----BEGIN CERTIFICATE REQUEST-----\n"));
    let peer = printed(&of)
        .lines()
        .find_map(|l| l.strip_prefix("peer ").map(str::to_string))
        .unwrap();
    (request, peer)
}

#[test]
fn the_confined_command_signs_the_request_of_a_node_and_stops_on_a_signal() {
    use base64::Engine;
    let (replies, to_send) = mpsc::channel();
    let (port, mut requests) = api(to_send);
    let dir = tempfile::tempdir().unwrap();
    let (request, peer) = authority_and_node(dir.path());
    let mut child = start(dir.path(), port);

    let pending = csr("r1", &request, serde_json::json!({}));
    let junk = csr("r2", "junk", serde_json::json!({}));
    listed(&mut requests, &replies, &[pending.clone(), junk.clone()]);

    let sent = put(&mut requests, "r1", "approval");
    assert_eq!(sent["status"]["conditions"][0]["type"], "Approved");
    let approved = csr("r1", &request, sent["status"].clone());
    replies
        .send(Reply::Whole(200, approved.to_string()))
        .unwrap();
    let sent = put(&mut requests, "r1", "status");
    let certificates = base64::engine::general_purpose::STANDARD
        .decode(sent["status"]["certificate"].as_str().unwrap())
        .unwrap();
    replies.send(Reply::Whole(200, sent.to_string())).unwrap();

    // the certificate of the node, by the name of its node in the cluster,
    // then the certificate of the authority
    let given = dir.path().join("given.crt");
    std::fs::write(&given, &certificates).unwrap();
    let os = std::ffi::OsStr::new;
    let shown = printed(&[os("ca"), os("show"), given.as_os_str()]);
    let shown: Vec<&str> = shown.lines().collect();
    assert_eq!(shown.len(), 2, "{shown:?}");
    assert_eq!(
        shown[0],
        format!("node node-1: peer {peer}, zone -, role both")
    );
    assert!(shown[1].starts_with("authority: key "), "{shown:?}");
    let of_authority = std::fs::read(dir.path().join("ca/ca.crt")).unwrap();
    assert!(certificates.ends_with(&of_authority));

    let sent = put(&mut requests, "r2", "approval");
    assert_eq!(sent["status"]["conditions"][0]["type"], "Denied");
    replies.send(Reply::Whole(200, junk.to_string())).unwrap();

    // it watches from the list, confined by then
    let watch = next(&mut requests);
    assert!(watch.contains("&watch=true&"), "{watch}");
    let (_lines, to_watch) = mpsc::channel();
    replies.send(Reply::Lines(to_watch)).unwrap();
    let pid = child.0.id();
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    for line in ["NoNewPrivs:\t1", "Seccomp:\t2"] {
        assert!(status.lines().any(|l| l == line), "{line}: {status}");
    }

    rustix::process::kill_process(
        rustix::process::Pid::from_child(&child.0),
        rustix::process::Signal::TERM,
    )
    .unwrap();
    let status = child.0.wait().unwrap();
    assert_eq!(status.code(), Some(0), "{}", stderr(&mut child.0));
}

#[test]
fn the_command_ends_when_its_authority_cannot_sign() {
    let (replies, to_send) = mpsc::channel();
    let (port, mut requests) = api(to_send);
    let dir = tempfile::tempdir().unwrap();

    // no authority in the directory: nothing is asked of the API server
    let mut child = start(dir.path(), port);
    let status = child.0.wait().unwrap();
    let said = stderr(&mut child.0);
    assert_eq!(status.code(), Some(1), "{said}");
    assert!(said.contains("the authority of "), "{said}");

    // the key is gone when a request comes: the request is left as it is
    let (request, _) = authority_and_node(dir.path());
    let mut child = start(dir.path(), port);
    listed(&mut requests, &replies, &[]);
    let watch = next(&mut requests);
    assert!(watch.contains("&watch=true&"), "{watch}");
    let (lines, to_watch) = mpsc::channel();
    replies.send(Reply::Lines(to_watch)).unwrap();
    std::fs::remove_file(dir.path().join("ca/ca.key")).unwrap();
    let pending = csr("r1", &request, serde_json::json!({}));
    lines
        .send(format!("{{\"type\":\"ADDED\",\"object\":{pending}}}\n"))
        .unwrap();
    let status = child.0.wait().unwrap();
    let said = stderr(&mut child.0);
    assert_eq!(status.code(), Some(1), "{said}");
    assert!(said.contains("the authority of "), "{said}");
    // (the first request the server is asked now is one of the test's own)
    std::io::Write::write_all(
        &mut std::net::TcpStream::connect(("127.0.0.1", port)).unwrap(),
        b"GET /own HTTP/1.1\r\n\r\n",
    )
    .unwrap();
    assert_eq!(next(&mut requests), "GET /own HTTP/1.1 [-]");
}
