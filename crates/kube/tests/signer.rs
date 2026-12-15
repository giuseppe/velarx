// SPDX-License-Identifier: Apache-2.0
//! The signer of the requests of a cluster, against an API server on the
//! loopback: what the server is asked as a request is approved and signed,
//! denied, changed by another or left.

use std::sync::mpsc;
use std::time::Duration;
use tokio::sync::mpsc::UnboundedReceiver;
use velarx_kube::apply::{Secrets, Server};
use velarx_kube::peers::Cluster;
use velarx_kube::signer::{run, Options, Unsigned};

#[path = "common/api.rs"]
mod api;
use api::{api, Reply};

const REQUESTS: &str = "/apis/certificates.k8s.io/v1/certificatesigningrequests";
const OF_SIGNER: &str = "fieldSelector=spec.signerName%3Dexample.test%2Fnodes";
const ACCOUNT: &str = "system:serviceaccount:velarx:node";
const USAGES: [&str; 3] = ["digital signature", "client auth", "server auth"];

type Command = tokio::task::JoinHandle<Result<std::convert::Infallible, String>>;

/// What signs in the tests: the certificate of a request says the request
/// and the node; the request `no key` is not one to sign, and for `no
/// authority` the signer cannot sign.
fn sign(request: &str, node: &str) -> Result<String, Unsigned> {
    match request {
        "no key" => Err(Unsigned::Request("the key of the node is not a key".into())),
        "no authority" => Err(Unsigned::Signer("the key of the authority: gone".into())),
        _ => Ok(format!("{request} of {node}")),
    }
}

/// The signer, as a task of the test.
fn start(port: u16) -> Command {
    let cluster = Cluster {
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
    };
    let options = Options {
        signer: "example.test/nodes".into(),
        account: ACCOUNT.into(),
    };
    tokio::task::spawn_local(async move { run(&cluster, &options, &sign).await })
}

/// How long a test waits for what the signer is to do next: a signer that
/// does not do it fails the test, which would wait without end.
const AT_MOST: Duration = Duration::from_secs(60);

/// The next request to the server; the signer is not to end before.
async fn next(requests: &mut UnboundedReceiver<String>, command: &mut Command) -> String {
    let told = async {
        tokio::select! {
            request = requests.recv() => request.expect("the test server lives"),
            ended = command => panic!("the signer ended: {ended:?}"),
        }
    };
    tokio::time::timeout(AT_MOST, told)
        .await
        .expect("the signer goes on")
}

/// The first request the server is asked now is one of the test's own:
/// the signer asked nothing that is not told yet.  The last step of a
/// test: this request takes the next reply of the server.
async fn nothing_more_was_asked(port: u16, requests: &mut UnboundedReceiver<String>) {
    use std::io::Write;
    let mut own = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    own.write_all(b"GET /own HTTP/1.1\r\n\r\n").unwrap();
    let asked = tokio::time::timeout(AT_MOST, requests.recv()).await;
    assert_eq!(asked.unwrap().unwrap(), "GET /own HTTP/1.1 [-]");
}

/// The request `name` at `version` as the API server tells it: `request`,
/// made by `username` with a token of a pod on the node `node`.
fn csr(
    name: &str,
    version: u32,
    username: &str,
    node: &str,
    request: &str,
    status: serde_json::Value,
) -> serde_json::Value {
    use base64::Engine;
    serde_json::json!({
        "metadata": {
            "name": name, "uid": format!("uid-of-{name}"),
            "resourceVersion": version.to_string(),
        },
        "spec": {
            "signerName": "example.test/nodes",
            "username": username,
            "extra": {
                "authentication.kubernetes.io/pod-name": ["a-pod"],
                "authentication.kubernetes.io/node-name": [node],
            },
            "usages": USAGES,
            "request": base64::engine::general_purpose::STANDARD.encode(request),
        },
        "status": status,
    })
}

/// The request of the node `node-1` that nobody answered yet.
fn of_a_node(name: &str, version: u32) -> serde_json::Value {
    csr(
        name,
        version,
        ACCOUNT,
        "node-1",
        "a request",
        serde_json::json!({}),
    )
}

fn condition(kind: &str) -> serde_json::Value {
    serde_json::json!({"conditions": [{"type": kind, "status": "True"}]})
}

/// The line of a watch about a request.
fn changed(kind: &str, csr: &serde_json::Value) -> String {
    format!("{{\"type\":\"{kind}\",\"object\":{csr}}}\n")
}

/// The signer lists the requests: it is told `items`, at `version`.
async fn listed(
    requests: &mut UnboundedReceiver<String>,
    command: &mut Command,
    replies: &mpsc::Sender<Reply>,
    items: &[serde_json::Value],
    version: u32,
) {
    let list = next(requests, command).await;
    assert_eq!(
        list,
        format!("GET {REQUESTS}?{OF_SIGNER}&limit=10 HTTP/1.1 [fixed]")
    );
    let list = serde_json::json!({
        "metadata": {"resourceVersion": version.to_string()}, "items": items,
    });
    replies.send(Reply::Whole(200, list.to_string())).unwrap();
}

/// The signer watches the requests from `version`: the lines of the watch.
async fn watched(
    requests: &mut UnboundedReceiver<String>,
    command: &mut Command,
    replies: &mpsc::Sender<Reply>,
    version: u32,
) -> mpsc::Sender<String> {
    let watch = next(requests, command).await;
    let from = format!(
        "GET {REQUESTS}?{OF_SIGNER}&watch=true&allowWatchBookmarks=true\
         &resourceVersion={version}&timeoutSeconds="
    );
    assert!(watch.starts_with(&from), "{watch}");
    let (lines, to_watch) = mpsc::channel();
    replies.send(Reply::Lines(to_watch)).unwrap();
    lines
}

/// The signer writes the part `part` of the request `name`: what it sent.
async fn put(
    requests: &mut UnboundedReceiver<String>,
    command: &mut Command,
    name: &str,
    part: &str,
) -> serde_json::Value {
    let put = next(requests, command).await;
    let sent = put
        .strip_prefix(&format!("PUT {REQUESTS}/{name}/{part} HTTP/1.1 [fixed] "))
        .unwrap_or_else(|| panic!("{put}"));
    serde_json::from_str(sent).unwrap()
}

fn certificate_of(sent: &serde_json::Value) -> String {
    use base64::Engine;
    let certificate = sent["status"]["certificate"].as_str().unwrap();
    let certificate = base64::engine::general_purpose::STANDARD.decode(certificate);
    String::from_utf8(certificate.unwrap()).unwrap()
}

/// The request of a node is approved, then signed for that node with the
/// request as the server had it after the approval; what the watch then
/// tells of the two writes is not answered again.
#[tokio::test]
async fn the_request_of_a_node_is_approved_then_signed_once() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let (replies, to_send) = mpsc::channel();
            let (port, mut requests) = api(to_send);
            let mut command = start(port);
            listed(&mut requests, &mut command, &replies, &[], 3).await;
            let lines = watched(&mut requests, &mut command, &replies, 3).await;
            lines.send(changed("ADDED", &of_a_node("r1", 4))).unwrap();

            let sent = put(&mut requests, &mut command, "r1", "approval").await;
            assert_eq!(sent["metadata"]["resourceVersion"], "4");
            assert_eq!(
                sent["status"]["conditions"],
                serde_json::json!([{
                    "type": "Approved", "status": "True", "reason": "OfANode",
                    "message": format!("made by {ACCOUNT} on the node node-1"),
                }])
            );
            assert_eq!(sent["status"]["certificate"], serde_json::Value::Null);
            let approved = csr(
                "r1",
                5,
                ACCOUNT,
                "node-1",
                "a request",
                condition("Approved"),
            );
            replies
                .send(Reply::Whole(200, approved.to_string()))
                .unwrap();

            let sent = put(&mut requests, &mut command, "r1", "status").await;
            assert_eq!(sent["metadata"]["resourceVersion"], "5");
            assert_eq!(
                sent["status"]["conditions"],
                condition("Approved")["conditions"]
            );
            assert_eq!(certificate_of(&sent), "a request of node-1");
            let mut signed = approved.clone();
            signed["metadata"]["resourceVersion"] = "6".into();
            signed["status"]["certificate"] = sent["status"]["certificate"].clone();
            replies.send(Reply::Whole(200, signed.to_string())).unwrap();

            lines.send(changed("MODIFIED", &approved)).unwrap();
            lines.send(changed("MODIFIED", &signed)).unwrap();
            // (told after the two: the signer has read them when it answers this)
            lines.send(changed("ADDED", &of_a_node("r2", 7))).unwrap();
            put(&mut requests, &mut command, "r2", "approval").await;
            command.abort();
        })
        .await;
}

/// A request that is not of a node, or that is not one to sign, is denied
/// and why is said; one of those that another approved is marked as
/// failed.  The answer is written once.
#[tokio::test]
async fn a_request_that_is_not_to_sign_is_denied_or_failed() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let (replies, to_send) = mpsc::channel();
            let (port, mut requests) = api(to_send);
            let mut command = start(port);
            listed(&mut requests, &mut command, &replies, &[], 3).await;
            let lines = watched(&mut requests, &mut command, &replies, 3).await;

            let other = "system:serviceaccount:default:other";
            let stranger = csr("r1", 4, other, "node-1", "a request", serde_json::json!({}));
            lines.send(changed("ADDED", &stranger)).unwrap();
            let sent = put(&mut requests, &mut command, "r1", "approval").await;
            assert_eq!(
                sent["status"]["conditions"],
                serde_json::json!([{
                    "type": "Denied", "status": "True", "reason": "NotOfANode",
                    "message": format!("it was made by {other}, not by {ACCOUNT}"),
                }])
            );
            let denied = csr("r1", 5, other, "node-1", "a request", condition("Denied"));
            replies.send(Reply::Whole(200, denied.to_string())).unwrap();
            lines.send(changed("MODIFIED", &denied)).unwrap();

            let keyless = csr("r2", 6, ACCOUNT, "node-1", "no key", serde_json::json!({}));
            lines.send(changed("ADDED", &keyless)).unwrap();
            let sent = put(&mut requests, &mut command, "r2", "approval").await;
            let said = &sent["status"]["conditions"][0];
            assert_eq!(said["type"], "Denied");
            assert_eq!(said["message"], "the key of the node is not a key");
            replies
                .send(Reply::Whole(200, keyless.to_string()))
                .unwrap();

            // approved by another: it is not denied, and not signed
            let approved = csr("r3", 7, other, "node-1", "a request", condition("Approved"));
            lines.send(changed("ADDED", &approved)).unwrap();
            let sent = put(&mut requests, &mut command, "r3", "status").await;
            let said = &sent["status"]["conditions"];
            assert_eq!(said[0]["type"], "Approved");
            assert_eq!(said[1]["type"], "Failed");
            assert_eq!(said[1]["reason"], "NotOfANode");
            assert_eq!(sent["status"]["certificate"], serde_json::Value::Null);
            replies
                .send(Reply::Whole(200, approved.to_string()))
                .unwrap();
            nothing_more_was_asked(port, &mut requests).await;
            command.abort();
        })
        .await;
}

/// The requests there are when the signer starts are answered from the
/// list, each page of it: one that is approved already is signed with no
/// approval of its own, and one that has its answer is left.
#[tokio::test]
async fn the_requests_of_the_list_are_answered() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let (replies, to_send) = mpsc::channel();
            let (port, mut requests) = api(to_send);
            let mut command = start(port);

            let list = next(&mut requests, &mut command).await;
            assert_eq!(
                list,
                format!("GET {REQUESTS}?{OF_SIGNER}&limit=10 HTTP/1.1 [fixed]")
            );
            let signed = serde_json::json!({"certificate": "Yw=="});
            let approved = csr(
                "r2",
                2,
                ACCOUNT,
                "node-2",
                "a request",
                condition("Approved"),
            );
            let first = serde_json::json!({
                "metadata": {"resourceVersion": "8", "continue": "more"},
                "items": [
                    csr("r1", 1, ACCOUNT, "node-1", "a request", signed),
                    approved,
                ],
            });
            replies.send(Reply::Whole(200, first.to_string())).unwrap();
            let sent = put(&mut requests, &mut command, "r2", "status").await;
            assert_eq!(certificate_of(&sent), "a request of node-2");
            replies
                .send(Reply::Whole(200, approved.to_string()))
                .unwrap();

            let list = next(&mut requests, &mut command).await;
            assert_eq!(
                list,
                format!("GET {REQUESTS}?{OF_SIGNER}&limit=10&continue=more HTTP/1.1 [fixed]")
            );
            let last = serde_json::json!({
                "metadata": {"resourceVersion": "9"},
                "items": [csr("r3", 3, ACCOUNT, "node-3", "a request", condition("Denied"))],
            });
            replies.send(Reply::Whole(200, last.to_string())).unwrap();
            watched(&mut requests, &mut command, &replies, 9).await;
            command.abort();
        })
        .await;
}

/// A request that changed under an answer, or is gone, is left: nothing is
/// asked for it until the watch tells it again, and then it is answered as
/// it is.
#[tokio::test]
async fn a_request_that_changed_under_an_answer_is_left_to_the_watch() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let (replies, to_send) = mpsc::channel();
            let (port, mut requests) = api(to_send);
            let mut command = start(port);
            listed(&mut requests, &mut command, &replies, &[], 3).await;
            let lines = watched(&mut requests, &mut command, &replies, 3).await;

            lines.send(changed("ADDED", &of_a_node("r1", 4))).unwrap();
            put(&mut requests, &mut command, "r1", "approval").await;
            replies.send(Reply::Whole(409, "{}".into())).unwrap();

            // another approved it meanwhile (the next thing asked is for
            // the request as the watch tells it, not the approval again):
            // the certificate is refused once, as the request changed
            // again, then written
            let approved = csr(
                "r1",
                5,
                ACCOUNT,
                "node-1",
                "a request",
                condition("Approved"),
            );
            lines.send(changed("MODIFIED", &approved)).unwrap();
            let sent = put(&mut requests, &mut command, "r1", "status").await;
            assert_eq!(sent["metadata"]["resourceVersion"], "5");
            replies.send(Reply::Whole(409, "{}".into())).unwrap();
            let mut again = approved.clone();
            again["metadata"]["resourceVersion"] = "6".into();
            lines.send(changed("MODIFIED", &again)).unwrap();
            let sent = put(&mut requests, &mut command, "r1", "status").await;
            assert_eq!(sent["metadata"]["resourceVersion"], "6");
            replies.send(Reply::Whole(200, again.to_string())).unwrap();

            // one that is gone when it is answered
            lines.send(changed("ADDED", &of_a_node("r2", 7))).unwrap();
            put(&mut requests, &mut command, "r2", "approval").await;
            replies.send(Reply::Whole(404, "{}".into())).unwrap();
            nothing_more_was_asked(port, &mut requests).await;
            command.abort();
        })
        .await;
}

/// A request that was removed is forgotten: another of its uid is
/// answered.  (No API server gives a uid twice; what is kept of a request
/// goes with it.)
#[tokio::test]
async fn what_is_kept_of_a_request_goes_with_it() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let (replies, to_send) = mpsc::channel();
            let (port, mut requests) = api(to_send);
            let mut command = start(port);
            let denied = "system:serviceaccount:default:other";
            let stranger = csr(
                "r1",
                4,
                denied,
                "node-1",
                "a request",
                serde_json::json!({}),
            );
            listed(
                &mut requests,
                &mut command,
                &replies,
                std::slice::from_ref(&stranger),
                4,
            )
            .await;
            put(&mut requests, &mut command, "r1", "approval").await;
            replies
                .send(Reply::Whole(200, stranger.to_string()))
                .unwrap();
            let lines = watched(&mut requests, &mut command, &replies, 4).await;

            lines.send(changed("MODIFIED", &stranger)).unwrap();
            lines.send(changed("DELETED", &stranger)).unwrap();
            lines.send(changed("ADDED", &stranger)).unwrap();
            put(&mut requests, &mut command, "r1", "approval").await;
            replies
                .send(Reply::Whole(200, stranger.to_string()))
                .unwrap();
            nothing_more_was_asked(port, &mut requests).await;
            command.abort();
        })
        .await;
}

/// An API server that fails is asked again from the list: when the list
/// fails, and when an answer to a request does, which is then found in the
/// list again.
#[tokio::test]
async fn an_api_server_that_fails_is_asked_again_from_the_list() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let (replies, to_send) = mpsc::channel();
            let (port, mut requests) = api(to_send);
            let mut command = start(port);

            let list = next(&mut requests, &mut command).await;
            assert!(list.starts_with(&format!("GET {REQUESTS}?{OF_SIGNER}&limit=10 ")));
            replies.send(Reply::Whole(500, "{}".into())).unwrap();

            listed(
                &mut requests,
                &mut command,
                &replies,
                &[of_a_node("r1", 4)],
                4,
            )
            .await;
            put(&mut requests, &mut command, "r1", "approval").await;
            replies.send(Reply::Whole(503, "{}".into())).unwrap();
            listed(
                &mut requests,
                &mut command,
                &replies,
                &[of_a_node("r1", 4)],
                4,
            )
            .await;
            put(&mut requests, &mut command, "r1", "approval").await;
            let approved = csr(
                "r1",
                5,
                ACCOUNT,
                "node-1",
                "a request",
                condition("Approved"),
            );
            replies
                .send(Reply::Whole(200, approved.to_string()))
                .unwrap();
            put(&mut requests, &mut command, "r1", "status").await;
            replies
                .send(Reply::Whole(200, approved.to_string()))
                .unwrap();
            watched(&mut requests, &mut command, &replies, 4).await;
            command.abort();
        })
        .await;
}

/// A watch that ended is asked again from where it was, after a removal
/// too, and one whose version is gone from a new list.
#[tokio::test]
async fn a_watch_that_ended_is_asked_again_and_one_that_is_gone_is_listed() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let (replies, to_send) = mpsc::channel();
            let (port, mut requests) = api(to_send);
            let mut command = start(port);
            listed(&mut requests, &mut command, &replies, &[], 4).await;
            let lines = watched(&mut requests, &mut command, &replies, 4).await;
            let bookmark = serde_json::json!({"metadata": {"resourceVersion": "7"}});
            lines.send(changed("BOOKMARK", &bookmark)).unwrap();
            drop(lines);
            let lines = watched(&mut requests, &mut command, &replies, 7).await;
            lines.send(changed("DELETED", &of_a_node("r1", 8))).unwrap();
            drop(lines);
            let lines = watched(&mut requests, &mut command, &replies, 8).await;
            let expired = serde_json::json!({"code": 410, "message": "too old"});
            lines.send(changed("ERROR", &expired)).unwrap();
            listed(&mut requests, &mut command, &replies, &[], 9).await;
            command.abort();
        })
        .await;
}

/// A watch the server refuses is a failure of the server: the requests are
/// listed again.
#[tokio::test]
async fn a_watch_that_is_refused_is_asked_again_from_the_list() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let (replies, to_send) = mpsc::channel();
            let (port, mut requests) = api(to_send);
            let mut command = start(port);
            listed(&mut requests, &mut command, &replies, &[], 9).await;
            let watch = next(&mut requests, &mut command).await;
            assert!(watch.contains("&resourceVersion=9&"), "{watch}");
            replies.send(Reply::Whole(403, "{}".into())).unwrap();
            listed(&mut requests, &mut command, &replies, &[], 9).await;
            command.abort();
        })
        .await;
}

/// What signs cannot: the signer ends and says why, with the request
/// neither approved nor denied.
#[tokio::test]
async fn a_signer_that_cannot_sign_ends() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let (replies, to_send) = mpsc::channel();
            let (port, mut requests) = api(to_send);
            let command = start(port);
            let list = tokio::time::timeout(AT_MOST, requests.recv()).await;
            assert!(list.unwrap().unwrap().starts_with("GET "));
            let item = csr(
                "r1",
                4,
                ACCOUNT,
                "node-1",
                "no authority",
                serde_json::json!({}),
            );
            let list = serde_json::json!({"metadata": {"resourceVersion": "4"}, "items": [item]});
            replies.send(Reply::Whole(200, list.to_string())).unwrap();
            let ended = tokio::time::timeout(AT_MOST, command).await;
            assert_eq!(
                ended.unwrap().unwrap().unwrap_err(),
                "the key of the authority: gone"
            );
            nothing_more_was_asked(port, &mut requests).await;
        })
        .await;
}
