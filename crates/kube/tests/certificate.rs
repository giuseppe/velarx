// SPDX-License-Identifier: Apache-2.0
//! `kube certificate`, against an API server on the loopback: what the
//! server is asked as a request is signed, denied or lost, and what is
//! written to the files of the node.

use std::path::Path;
use std::sync::mpsc;
use std::time::Duration;
use tokio::sync::mpsc::UnboundedReceiver;
use velarx_kube::apply::{Secrets, Server};
use velarx_kube::certificate::{run, Files, Options, Request};
use velarx_kube::peers::Cluster;

#[path = "common/api.rs"]
mod api;
use api::{api, Reply};
#[path = "common/certs.rs"]
mod certs;
use certs::{
    certificate, changed, csr, csr_of, key, request, signed, soon_replaced, watch_of, REQUESTS,
};

fn cluster(port: u16) -> Cluster {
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
        token_file: None,
        namespace: "default".into(),
    }
}

type Command = tokio::task::JoinHandle<Result<std::convert::Infallible, String>>;

/// A node: its key, its request in a file, and the files it keeps.
struct Node {
    key: openssl::pkey::PKey<openssl::pkey::Private>,
    dir: tempfile::TempDir,
}

impl Node {
    fn new() -> Self {
        let node = Self {
            key: key(),
            dir: tempfile::tempdir().unwrap(),
        };
        std::fs::write(node.path("node.csr"), request(&node.key)).unwrap();
        node
    }

    fn path(&self, name: &str) -> std::path::PathBuf {
        self.dir.path().join(name)
    }

    fn request(&self) -> Request {
        Request::read(&self.path("node.csr")).unwrap()
    }

    /// The command for the node, as a task of the test; the authorities go
    /// to a file of their own when `apart`.
    fn start(&self, port: u16, apart: bool) -> Command {
        // (the certificates of the tests live nine seconds)
        self.start_taking(port, apart, Duration::from_secs(1))
    }

    /// [`Node::start`], taking no certificate that lives less than
    /// `min_life`.
    fn start_taking(&self, port: u16, apart: bool, min_life: Duration) -> Command {
        let authorities = self.path("ca.crt");
        let request = self.request();
        let files = Files::open(&self.path("node.crt"), apart.then_some(&*authorities)).unwrap();
        let options = Options {
            signer: "example.test/nodes".into(),
            kept: files.kept(&request),
            min_life,
            request,
            files,
        };
        let cluster = cluster(port);
        tokio::task::spawn_local(async move { run(&cluster, options).await })
    }

    fn read(&self, name: &str) -> Vec<u8> {
        std::fs::read(self.path(name)).unwrap()
    }
}

/// How long a test waits for what the command is to do next: a command
/// that does not do it fails the test, which would wait without end.
const AT_MOST: Duration = Duration::from_secs(60);

/// The next of `events`; the command is not to end before.
async fn next(events: &mut UnboundedReceiver<String>, command: &mut Command) -> String {
    let told = async {
        tokio::select! {
            event = events.recv() => event.expect("the test server lives"),
            ended = command => panic!("the command ended: {ended:?}"),
        }
    };
    tokio::time::timeout(AT_MOST, told)
        .await
        .expect("the command goes on")
}

/// The first request the server is asked now is one of the test's own:
/// the command asked nothing that is not told yet.
async fn nothing_more_was_asked(port: u16, requests: &mut UnboundedReceiver<String>) {
    use std::io::Write;
    let mut own = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    own.write_all(b"GET /own HTTP/1.1\r\n\r\n").unwrap();
    let asked = tokio::time::timeout(AT_MOST, requests.recv()).await;
    assert_eq!(asked.unwrap().unwrap(), "GET /own HTTP/1.1 [-]");
}

/// The command asks for a certificate: what it sent.  The API server
/// names the request `name`, at the version 5.
async fn asked(
    requests: &mut UnboundedReceiver<String>,
    command: &mut Command,
    replies: &mpsc::Sender<Reply>,
    name: &str,
) -> serde_json::Value {
    let post = next(requests, command).await;
    let sent = post
        .strip_prefix(&format!("POST {REQUESTS} HTTP/1.1 [fixed] "))
        .unwrap_or_else(|| panic!("{post}"));
    replies.send(Reply::Whole(201, csr(name, 5, "{}"))).unwrap();
    serde_json::from_str(sent).unwrap()
}

/// The command watches the request `name` from `version`: the lines of the
/// watch.
async fn watched(
    requests: &mut UnboundedReceiver<String>,
    command: &mut Command,
    replies: &mpsc::Sender<Reply>,
    name: &str,
    version: u32,
) -> mpsc::Sender<String> {
    let watch = next(requests, command).await;
    assert!(watch.starts_with(&watch_of(name, version)), "{watch}");
    let (lines, to_watch) = mpsc::channel();
    replies.send(Reply::Lines(to_watch)).unwrap();
    lines
}

#[tokio::test]
async fn the_certificate_a_signer_gave_is_written_and_replaced_in_time() {
    tokio::task::LocalSet::new()
        .run_until(async {
            use base64::Engine;
            let (replies, to_send) = mpsc::channel();
            let (port, mut requests) = api(to_send);
            let (node, signer) = (Node::new(), key());
            let mut command = node.start(port, true);

            let sent = asked(&mut requests, &mut command, &replies, "velarx-kube-a").await;
            assert_eq!(sent["apiVersion"], "certificates.k8s.io/v1");
            assert_eq!(sent["kind"], "CertificateSigningRequest");
            assert_eq!(sent["metadata"]["generateName"], "velarx-kube-");
            assert_eq!(sent["spec"]["signerName"], "example.test/nodes");
            assert_eq!(
                sent["spec"]["usages"],
                serde_json::json!(["digital signature", "client auth", "server auth"])
            );
            let carried = base64::engine::general_purpose::STANDARD
                .decode(sent["spec"]["request"].as_str().unwrap())
                .unwrap();
            assert_eq!(carried, node.read("node.csr"));

            // approved, which is not signed yet, then signed
            let lines = watched(&mut requests, &mut command, &replies, "velarx-kube-a", 5).await;
            let approved = r#"{"conditions":[{"type":"Approved","status":"True"}]}"#;
            lines
                .send(changed("MODIFIED", &csr("velarx-kube-a", 6, approved)))
                .unwrap();
            let authority = certificate(&signer, "the signer", &signer, -60, 3600);
            let first = soon_replaced(&node.key, "first", &signer);
            let chain = [first.clone(), authority.clone()].concat();
            lines
                .send(changed(
                    "MODIFIED",
                    &csr("velarx-kube-a", 7, &signed(&chain)),
                ))
                .unwrap();

            // it asks again when the certificate is to be replaced: the
            // first one is in its file by then, the authority in its own
            asked(&mut requests, &mut command, &replies, "velarx-kube-b").await;
            assert_eq!(node.read("node.crt"), first);
            assert_eq!(node.read("ca.crt"), authority);
            let mode = std::fs::metadata(node.path("node.crt")).unwrap();
            assert_eq!(std::os::unix::fs::MetadataExt::nlink(&mode), 1);

            // the second takes the place of the first, with another
            // authority next to the one there was
            let lines = watched(&mut requests, &mut command, &replies, "velarx-kube-b", 5).await;
            let other = certificate(&signer, "another signer", &signer, -60, 3600);
            let second = soon_replaced(&node.key, "second", &signer);
            let chain = [second.clone(), authority.clone(), other.clone()].concat();
            lines
                .send(changed(
                    "MODIFIED",
                    &csr("velarx-kube-b", 6, &signed(&chain)),
                ))
                .unwrap();
            asked(&mut requests, &mut command, &replies, "velarx-kube-c").await;
            assert_eq!(node.read("node.crt"), second);
            assert_eq!(node.read("ca.crt"), [authority, other].concat());
            let left: Vec<_> = std::fs::read_dir(node.dir.path())
                .unwrap()
                .map(|e| e.unwrap().file_name())
                .collect();
            assert_eq!(left.len(), 3, "{left:?}");
            command.abort();
        })
        .await;
}

#[tokio::test]
async fn the_certificates_are_one_file_when_the_authorities_have_none_of_their_own() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let (replies, to_send) = mpsc::channel();
            let (port, mut requests) = api(to_send);
            let (node, signer) = (Node::new(), key());
            let mut command = node.start(port, false);
            asked(&mut requests, &mut command, &replies, "velarx-kube-a").await;
            let lines = watched(&mut requests, &mut command, &replies, "velarx-kube-a", 5).await;
            let authority = certificate(&signer, "the signer", &signer, -60, 3600);
            let chain = [soon_replaced(&node.key, "first", &signer), authority].concat();
            lines
                .send(changed("ADDED", &csr("velarx-kube-a", 7, &signed(&chain))))
                .unwrap();
            asked(&mut requests, &mut command, &replies, "velarx-kube-b").await;
            assert_eq!(node.read("node.crt"), chain);
            assert!(!node.path("ca.crt").exists());
            command.abort();
        })
        .await;
}

/// The command until the request `velarx-kube-a` has the status `status`:
/// how it ends.
async fn ended_by(node: &Node, apart: bool, status: &str) -> String {
    ended_taking(node, apart, Duration::from_secs(1), status).await
}

/// [`ended_by`], for a command that takes no certificate that lives less
/// than `min_life`.
async fn ended_taking(node: &Node, apart: bool, min_life: Duration, status: &str) -> String {
    let (replies, to_send) = mpsc::channel();
    let (port, mut requests) = api(to_send);
    let mut command = node.start_taking(port, apart, min_life);
    asked(&mut requests, &mut command, &replies, "velarx-kube-a").await;
    let lines = watched(&mut requests, &mut command, &replies, "velarx-kube-a", 5).await;
    lines
        .send(changed("MODIFIED", &csr("velarx-kube-a", 6, status)))
        .unwrap();
    let ended = async {
        tokio::select! {
            ended = &mut command => ended.unwrap().unwrap_err(),
            asked = requests.recv() => panic!("the command went on: {asked:?}"),
        }
    };
    tokio::time::timeout(AT_MOST, ended)
        .await
        .expect("the command ends")
}

#[tokio::test]
async fn a_request_that_is_never_signed_ends_the_command() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let node = Node::new();
            let denied = r#"{"conditions":[{"type":"Denied","status":"True","reason":"NotANode","message":"the pod is not of the DaemonSet"}]}"#;
            assert_eq!(
                ended_by(&node, true, denied).await,
                "the request velarx-kube-a was denied: NotANode the pod is not of the DaemonSet"
            );
            let failed = r#"{"conditions":[{"type":"Approved","status":"True"},{"type":"Failed","status":"True","reason":"NoKey","message":"the key of the signer is gone"}]}"#;
            assert_eq!(
                ended_by(&node, true, failed).await,
                "the request velarx-kube-a was not signed (the signer failed): NoKey the key of \
                 the signer is gone"
            );
            assert!(!node.path("node.crt").exists());
        })
        .await;
}

#[tokio::test]
async fn what_is_not_a_certificate_of_the_node_for_now_is_not_written() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let (node, signer) = (Node::new(), key());
            let authority = certificate(&signer, "the signer", &signer, -60, 3600);
            let with = |leaf: Vec<u8>| signed(&[leaf, authority.clone()].concat());

            let of_another = with(certificate(&key(), "another node", &signer, -60, 3600));
            let e = ended_by(&node, true, &of_another).await;
            assert!(e.contains("not for the key of the request"), "{e}");

            let expired = with(certificate(&node.key, "late", &signer, -3600, 600));
            let e = ended_by(&node, true, &expired).await;
            assert!(e.contains("it is to be replaced already"), "{e}");
            // (valid, and older than two thirds of its life)
            let old = with(certificate(&node.key, "old", &signer, -3000, 3600));
            let e = ended_by(&node, true, &old).await;
            assert!(e.contains("it is to be replaced already"), "{e}");

            let e = ended_by(&node, true, &signed(b"not PEM")).await;
            assert!(e.contains("no certificate"), "{e}");
            let e = ended_by(
                &node,
                true,
                r#"{"conditions":[{"type":"Approved","status":"True"}],"certificate":"not base64"}"#,
            )
            .await;
            assert!(e.contains("is not base64"), "{e}");

            // for the key of the node, and signed by none of what follows it
            let stranger = with(certificate(&node.key, "this node", &key(), -60, 3600));
            let e = ended_by(&node, true, &stranger).await;
            assert!(
                e.contains("none of the certificates after its first signed it"),
                "{e}"
            );
            let e = ended_by(&node, false, &stranger).await;
            assert!(
                e.contains("none of the certificates after its first signed it"),
                "{e}"
            );

            // one certificate, and the authorities are to have a file
            let alone = signed(&certificate(&node.key, "alone", &signer, -60, 3600));
            let e = ended_by(&node, true, &alone).await;
            assert!(e.contains("no authority after it"), "{e}");

            // more than the next start would read
            let many = signed(&authority.repeat(200));
            let e = ended_by(&node, true, &many).await;
            assert!(e.contains("more than 65536 bytes"), "{e}");

            // a certificate that lives less than the command takes: a signer
            // of those would be asked without end
            let short = with(certificate(&node.key, "short", &signer, -60, 599));
            let e = ended_taking(&node, true, Duration::from_secs(600), &short).await;
            assert!(e.contains("less than the 600 seconds of --min-life"), "{e}");
            // (and one that lives no time, whatever the command takes: it
            // starts later, so it is not past any part of its life)
            let none = with(certificate(&node.key, "none", &signer, 100, 0));
            let e = ended_taking(&node, true, Duration::ZERO, &none).await;
            assert!(e.contains("less than the 1 seconds of --min-life"), "{e}");

            let left: Vec<_> = std::fs::read_dir(node.dir.path())
                .unwrap()
                .map(|e| e.unwrap().file_name())
                .collect();
            assert_eq!(left, ["node.csr"], "nothing was written");
        })
        .await;
}

#[tokio::test]
async fn a_watch_that_is_gone_reads_the_request_and_a_request_that_is_gone_is_made_again() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let (replies, to_send) = mpsc::channel();
            let (port, mut requests) = api(to_send);
            let (node, signer) = (Node::new(), key());
            let mut command = node.start(port, true);
            asked(&mut requests, &mut command, &replies, "velarx-kube-a").await;

            // the version of the watch is gone: the request is read, and
            // watched from the version it has
            let lines = watched(&mut requests, &mut command, &replies, "velarx-kube-a", 5).await;
            let expired = r#"{"kind":"Status","code":410,"message":"too old"}"#;
            lines.send(changed("ERROR", expired)).unwrap();
            assert_eq!(
                next(&mut requests, &mut command).await,
                format!("GET {REQUESTS}/velarx-kube-a HTTP/1.1 [fixed]")
            );
            replies
                .send(Reply::Whole(200, csr("velarx-kube-a", 9, "{}")))
                .unwrap();

            // the request is removed (it waited too long): another is made
            let lines = watched(&mut requests, &mut command, &replies, "velarx-kube-a", 9).await;
            lines
                .send(changed("DELETED", &csr("velarx-kube-a", 10, "{}")))
                .unwrap();
            asked(&mut requests, &mut command, &replies, "velarx-kube-b").await;

            // a watch refused as gone, and the request signed meanwhile
            assert!(next(&mut requests, &mut command)
                .await
                .starts_with(&watch_of("velarx-kube-b", 5)));
            replies.send(Reply::Whole(410, "gone".into())).unwrap();
            assert_eq!(
                next(&mut requests, &mut command).await,
                format!("GET {REQUESTS}/velarx-kube-b HTTP/1.1 [fixed]")
            );
            let authority = certificate(&signer, "the signer", &signer, -60, 3600);
            let leaf = soon_replaced(&node.key, "first", &signer);
            let chain = [leaf.clone(), authority].concat();
            replies
                .send(Reply::Whole(200, csr("velarx-kube-b", 12, &signed(&chain))))
                .unwrap();
            asked(&mut requests, &mut command, &replies, "velarx-kube-c").await;
            assert_eq!(node.read("node.crt"), leaf);

            // the request is not there any more when it is read
            assert!(next(&mut requests, &mut command)
                .await
                .starts_with(&watch_of("velarx-kube-c", 5)));
            replies.send(Reply::Whole(410, "gone".into())).unwrap();
            assert_eq!(
                next(&mut requests, &mut command).await,
                format!("GET {REQUESTS}/velarx-kube-c HTTP/1.1 [fixed]")
            );
            replies.send(Reply::Whole(404, "none".into())).unwrap();
            asked(&mut requests, &mut command, &replies, "velarx-kube-d").await;

            command.abort();
        })
        .await;
}

/// A watch that ended is asked again from the last version it told, that
/// of a line that says nothing else included.
#[tokio::test]
async fn a_watch_that_ended_is_asked_again_from_where_it_was() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let (replies, to_send) = mpsc::channel();
            let (port, mut requests) = api(to_send);
            let node = Node::new();
            let mut command = node.start(port, true);
            asked(&mut requests, &mut command, &replies, "velarx-kube-a").await;
            let lines = watched(&mut requests, &mut command, &replies, "velarx-kube-a", 5).await;
            lines
                .send(changed("MODIFIED", &csr("velarx-kube-a", 6, "{}")))
                .unwrap();
            drop(lines);
            let lines = watched(&mut requests, &mut command, &replies, "velarx-kube-a", 6).await;
            lines
                .send(changed("BOOKMARK", &csr("velarx-kube-a", 9, "{}")))
                .unwrap();
            drop(lines);
            watched(&mut requests, &mut command, &replies, "velarx-kube-a", 9).await;
            command.abort();
        })
        .await;
}

/// A request the server made and does not tell from another of its name
/// (it has no uid) is not followed: another is made.
#[tokio::test]
async fn a_request_that_nothing_tells_from_another_is_not_followed() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let (replies, to_send) = mpsc::channel();
            let (port, mut requests) = api(to_send);
            let node = Node::new();
            let mut command = node.start(port, true);
            let post = format!("POST {REQUESTS} ");
            assert!(next(&mut requests, &mut command).await.starts_with(&post));
            let unnamed = csr_of("velarx-kube-a", "", 5, "{}");
            replies.send(Reply::Whole(201, unnamed)).unwrap();
            assert!(next(&mut requests, &mut command).await.starts_with(&post));
            command.abort();
        })
        .await;
}

/// The certificate the node has stays when the files that take its place
/// cannot both be written: nothing is removed for a file that is not whole.
#[tokio::test]
async fn a_certificate_is_not_removed_for_files_that_cannot_be_written() {
    use std::os::unix::fs::PermissionsExt;
    tokio::task::LocalSet::new()
        .run_until(async {
            let (replies, to_send) = mpsc::channel();
            let (port, mut requests) = api(to_send);
            let (node, signer) = (Node::new(), key());
            if rustix::process::geteuid().is_root() {
                eprintln!("skipped: root makes files where the mode of a directory forbids it");
                return;
            }
            let authority = certificate(&signer, "the signer", &signer, -60, 3600);
            // (a certificate with no authorities next to it: it is not
            // kept, and it is there)
            let had = certificate(&node.key, "this node", &signer, -60, 3600);
            std::fs::write(node.path("node.crt"), &had).unwrap();
            let apart = node.path("authorities");
            std::fs::create_dir(&apart).unwrap();
            let request = node.request();
            let files = Files::open(&node.path("node.crt"), Some(&apart.join("ca.crt"))).unwrap();
            let options = Options {
                signer: "example.test/nodes".into(),
                kept: files.kept(&request),
                min_life: Duration::from_secs(1),
                request,
                files,
            };
            let cluster = cluster(port);
            let mut command = tokio::task::spawn_local(async move { run(&cluster, options).await });
            asked(&mut requests, &mut command, &replies, "velarx-kube-a").await;
            let lines = watched(&mut requests, &mut command, &replies, "velarx-kube-a", 5).await;
            // the directory of the authorities takes no file any more
            let mode = |mode| std::fs::set_permissions(&apart, PermissionsExt::from_mode(mode));
            mode(0o555).unwrap();
            let new = certificate(&node.key, "this node", &signer, -60, 3600);
            let chain = signed(&[new, authority].concat());
            lines
                .send(changed("MODIFIED", &csr("velarx-kube-a", 6, &chain)))
                .unwrap();
            let e = tokio::time::timeout(AT_MOST, &mut command).await;
            mode(0o755).unwrap();
            let e = e.expect("the command ends").unwrap().unwrap_err();
            assert!(e.contains("ca.crt"), "{e}");
            assert_eq!(node.read("node.crt"), had, "the certificate is there");
        })
        .await;
}

/// A request is removed after a while, and whoever may make requests can
/// take its name: what is signed for that one is not for this node.
#[tokio::test]
async fn a_request_of_the_same_name_that_is_another_is_not_followed() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let (replies, to_send) = mpsc::channel();
            let (port, mut requests) = api(to_send);
            let node = Node::new();
            let mut command = node.start(port, true);
            asked(&mut requests, &mut command, &replies, "velarx-kube-a").await;

            // it is read, and has a certificate for the key of the node
            assert!(next(&mut requests, &mut command)
                .await
                .starts_with(&watch_of("velarx-kube-a", 5)));
            replies.send(Reply::Whole(410, "gone".into())).unwrap();
            assert_eq!(
                next(&mut requests, &mut command).await,
                format!("GET {REQUESTS}/velarx-kube-a HTTP/1.1 [fixed]")
            );
            let stranger = key();
            let theirs = [
                certificate(&node.key, "this node", &stranger, -60, 3600),
                certificate(&stranger, "a stranger", &stranger, -60, 3600),
            ]
            .concat();
            let other = csr_of("velarx-kube-a", "another", 12, &signed(&theirs));
            replies.send(Reply::Whole(200, other.clone())).unwrap();
            asked(&mut requests, &mut command, &replies, "velarx-kube-b").await;

            // and so when a watch tells it
            let lines = watched(&mut requests, &mut command, &replies, "velarx-kube-b", 5).await;
            let other = other.replace("velarx-kube-a", "velarx-kube-b");
            lines.send(changed("MODIFIED", &other)).unwrap();
            asked(&mut requests, &mut command, &replies, "velarx-kube-c").await;
            assert!(!node.path("node.crt").exists());
            assert!(!node.path("ca.crt").exists());
            command.abort();
        })
        .await;
}

#[tokio::test]
async fn an_api_server_that_refuses_is_asked_again_with_the_same_request() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let (replies, to_send) = mpsc::channel();
            let (port, mut requests) = api(to_send);
            let node = Node::new();
            let mut command = node.start(port, true);

            // no request was made: it is made again
            assert!(next(&mut requests, &mut command)
                .await
                .starts_with(&format!("POST {REQUESTS} ")));
            replies.send(Reply::Whole(403, "forbidden".into())).unwrap();
            assert!(next(&mut requests, &mut command)
                .await
                .starts_with(&format!("POST {REQUESTS} ")));
            // (it was made, and the answer is not one of a request)
            replies.send(Reply::Whole(201, "{}".into())).unwrap();
            asked(&mut requests, &mut command, &replies, "velarx-kube-a").await;

            // the watch of a request that was made fails: the request is
            // read and watched again, and none is made
            assert!(next(&mut requests, &mut command)
                .await
                .starts_with(&watch_of("velarx-kube-a", 5)));
            replies.send(Reply::Whole(500, "down".into())).unwrap();
            assert_eq!(
                next(&mut requests, &mut command).await,
                format!("GET {REQUESTS}/velarx-kube-a HTTP/1.1 [fixed]")
            );
            replies.send(Reply::Whole(503, "down".into())).unwrap();
            assert_eq!(
                next(&mut requests, &mut command).await,
                format!("GET {REQUESTS}/velarx-kube-a HTTP/1.1 [fixed]")
            );
            replies
                .send(Reply::Whole(200, csr("velarx-kube-a", 8, "{}")))
                .unwrap();
            watched(&mut requests, &mut command, &replies, "velarx-kube-a", 8).await;
            command.abort();
        })
        .await;
}

#[tokio::test]
async fn a_request_the_api_server_says_is_not_valid_ends_the_command() {
    tokio::task::LocalSet::new()
        .run_until(async {
            for status in [400, 422] {
                let (replies, to_send) = mpsc::channel();
                let (port, mut requests) = api(to_send);
                let node = Node::new();
                let mut command = node.start(port, true);
                next(&mut requests, &mut command).await;
                replies
                    .send(Reply::Whole(status, "the signer name is not valid".into()))
                    .unwrap();
                let e = command.await.unwrap().unwrap_err();
                assert!(
                    e.ends_with(&format!("status {status}: the signer name is not valid")),
                    "{e}"
                );
            }
        })
        .await;
}

#[tokio::test]
async fn a_directory_that_takes_no_file_is_told_before_a_signer_is_asked() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let (_replies, to_send) = mpsc::channel::<Reply>();
            let (port, mut requests) = api(to_send);
            let node = Node::new();
            // (a file system that has no file without a name, and no file
            // with one: /proc)
            let request = node.request();
            let options = Options {
                signer: "example.test/nodes".into(),
                files: Files::open(Path::new("/proc/node.crt"), None).unwrap(),
                kept: None,
                min_life: Duration::ZERO,
                request,
            };
            let cluster = cluster(port);
            let e = run(&cluster, options).await.unwrap_err();
            assert!(e.starts_with("a file next to /proc/node.crt: "), "{e}");
            nothing_more_was_asked(port, &mut requests).await;
        })
        .await;
}

#[test]
fn a_request_in_the_other_form_of_its_first_line_is_sent_in_the_one_the_server_takes() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("node.csr");
    let pem = String::from_utf8(request(&key())).unwrap();
    std::fs::write(
        &file,
        pem.replace(" CERTIFICATE REQUEST", " NEW CERTIFICATE REQUEST"),
    )
    .unwrap();
    let files = Files::open(&dir.path().join("node.crt"), None).unwrap();
    let options = Options {
        signer: "example.test/nodes".into(),
        request: Request::read(&file).unwrap(),
        kept: None,
        min_life: Duration::ZERO,
        files,
    };
    let (replies, to_send) = mpsc::channel();
    let (port, mut requests) = api(to_send);
    let cluster = cluster(port);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let sent = runtime.block_on(async {
        tokio::select! {
            ended = run(&cluster, options) => panic!("the command ended: {ended:?}"),
            sent = requests.recv() => sent.unwrap(),
        }
    });
    drop(replies);
    let sent: serde_json::Value = serde_json::from_str(sent.split_once("] ").unwrap().1).unwrap();
    use base64::Engine;
    let carried = base64::engine::general_purpose::STANDARD
        .decode(sent["spec"]["request"].as_str().unwrap())
        .unwrap();
    assert_eq!(String::from_utf8(carried).unwrap(), pem);
}

#[tokio::test]
async fn a_command_stopped_between_the_two_files_leaves_no_certificate() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let (node, signer) = (Node::new(), key());
            let authority = certificate(&signer, "the signer", &signer, -60, 3600);
            // the node has a certificate, and its authorities cannot be
            // replaced (a directory has their name): the certificate is not
            // kept, and the new one is not written next to what is there
            let had = certificate(&node.key, "this node", &signer, -60, 3600);
            std::fs::write(node.path("node.crt"), had).unwrap();
            std::fs::create_dir(node.path("ca.crt")).unwrap();
            let new = certificate(&node.key, "this node", &signer, -60, 3600);
            let e = ended_by(&node, true, &signed(&[new, authority].concat())).await;
            assert!(e.contains("ca.crt"), "{e}");
            assert!(!node.path("node.crt").exists(), "no certificate is left");
        })
        .await;
}

#[test]
fn a_certificate_of_the_node_that_has_not_expired_is_kept() {
    let (node, signer) = (Node::new(), key());
    let request = node.request();
    let file = node.path("node.crt");
    let alone = Files::open(&file, None).unwrap();
    let kept = |pem: Option<Vec<u8>>| {
        match pem {
            Some(pem) => std::fs::write(&file, pem).unwrap(),
            None => drop(std::fs::remove_file(&file)),
        }
        alone.kept(&request).is_some()
    };
    assert!(!kept(None));
    let authority = certificate(&signer, "the signer", &signer, -60, 3600);
    let valid = certificate(&node.key, "this node", &signer, -60, 3600);
    assert!(kept(Some(valid.clone())));
    // (with the authorities after it, as it is written without a file for them)
    assert!(kept(Some([valid, authority.clone()].concat())));
    // (and not with authorities after it that did not sign it)
    let stranger = certificate(&node.key, "this node", &key(), -60, 3600);
    assert!(!kept(Some([stranger, authority.clone()].concat())));
    assert!(!kept(Some(certificate(
        &node.key, "late", &signer, -3600, 600
    ))));
    assert!(!kept(Some(certificate(
        &key(),
        "another",
        &signer,
        -60,
        3600
    ))));
    assert!(!kept(Some(authority.clone())));
    assert!(!kept(Some(b"not PEM".to_vec())));
    // (one that would be kept, with more after it than is read)
    let valid = certificate(&node.key, "this node", &signer, -60, 3600);
    assert!(!kept(Some([valid, authority.repeat(200)].concat())));
    // what has the name and is not a file is not read: a link to a
    // certificate that would be kept, a pipe nobody writes to
    let valid = certificate(&node.key, "this node", &signer, -60, 3600);
    std::fs::write(node.path("elsewhere.crt"), &valid).unwrap();
    std::fs::remove_file(&file).unwrap();
    std::os::unix::fs::symlink(node.path("elsewhere.crt"), &file).unwrap();
    assert!(alone.kept(&request).is_none());
    std::fs::remove_file(&file).unwrap();
    rustix::fs::mknodat(
        rustix::fs::CWD,
        &file,
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .unwrap();
    assert!(alone.kept(&request).is_none());
    std::fs::remove_file(&file).unwrap();

    // with a file for the authorities, the certificate is kept with them
    // only: the command was stopped between the two files
    let (valid, ca) = (
        certificate(&node.key, "this node", &signer, -60, 3600),
        node.path("ca.crt"),
    );
    std::fs::write(&file, valid).unwrap();
    let apart = Files::open(&file, Some(&ca)).unwrap();
    let with = |authorities: Option<&[u8]>| {
        match authorities {
            Some(pem) => std::fs::write(&ca, pem).unwrap(),
            None => drop(std::fs::remove_file(&ca)),
        }
        apart.kept(&request).is_some()
    };
    assert!(!with(None));
    assert!(!with(Some(b"")));
    assert!(!with(Some(b"not PEM")));
    // (the authorities of another signer: the pair is not one)
    let other = key();
    assert!(!with(Some(&certificate(
        &other,
        "another signer",
        &other,
        -60,
        3600
    ))));
    assert!(with(Some(&certificate(
        &signer,
        "the signer",
        &signer,
        -60,
        3600
    ))));
}

#[test]
fn a_request_is_one_its_own_key_signed() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("node.csr");
    let read = |pem: &[u8]| {
        std::fs::write(&file, pem).unwrap();
        Request::read(&file).map(|_| ()).map_err(|e| {
            e.strip_prefix(&format!("{}: ", file.display()))
                .unwrap_or_else(|| panic!("{e}"))
                .to_string()
        })
    };
    let pem = request(&key());
    assert_eq!(read(&pem), Ok(()));
    assert_eq!(
        read(b"-----BEGIN CERTIFICATE-----\n"),
        Err("not a PKCS#10 request in PEM".into())
    );
    assert_eq!(read(b""), Err("not a PKCS#10 request in PEM".into()));
    // the request of one key with the signature of another
    let forged = {
        use openssl::hash::MessageDigest;
        let mut request = openssl::x509::X509ReqBuilder::new().unwrap();
        request.set_pubkey(&key()).unwrap();
        request.sign(&key(), MessageDigest::null()).unwrap();
        request.build().to_pem().unwrap()
    };
    assert_eq!(
        read(&forged),
        Err("the request is not signed by its own key".into())
    );
    assert_eq!(
        read(&vec![b'x'; 128 * 1024]),
        Err("larger than 65536 bytes".into())
    );
    assert!(Request::read(Path::new("/nonexistent/node.csr")).is_err());
}

#[test]
fn the_files_are_two_in_directories_that_are_there() {
    let dir = tempfile::tempdir().unwrap();
    let (cert, ca) = (dir.path().join("node.crt"), dir.path().join("ca.crt"));
    let files = Files::open(&cert, Some(&ca)).unwrap();
    assert_eq!(files.directories(), [dir.path()]);
    let e = Files::open(&cert, Some(&cert)).unwrap_err();
    assert!(e.contains("are one file"), "{e}");
    // (also by another path to its directory, and not for its name in
    // another directory)
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(dir.path(), &link).unwrap();
    let e = Files::open(&cert, Some(&link.join("node.crt"))).unwrap_err();
    assert!(e.contains("are one file"), "{e}");
    let other = tempfile::tempdir().unwrap();
    Files::open(&cert, Some(&other.path().join("node.crt"))).unwrap();
    let e = Files::open(&dir.path().join("none/node.crt"), None).unwrap_err();
    assert!(e.contains("the directory"), "{e}");
    assert!(Files::open(Path::new("/"), None).is_err());
}
