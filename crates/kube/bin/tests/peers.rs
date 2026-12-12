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
/// server of the test, and the arguments `more` (the services).
fn command(fake: &Fake, port: u16, more: &[&std::ffi::OsStr]) -> Command {
    let kubeconfig = fake.dir.path().join("kubeconfig");
    std::fs::write(
        &kubeconfig,
        format!(
            "apiVersion: v1\nclusters:\n- cluster:\n    server: http://127.0.0.1:{port}\n  \
             name: c\nusers:\n- name: u\n  user:\n    token: t0k\n"
        ),
    )
    .unwrap();
    let mut cmd = Command::new(KUBE);
    cmd.arg("peers")
        .arg("--kubeconfig")
        .arg(&kubeconfig)
        .args(["--ns", "peers", "--selector", "app=peers"])
        .args(["--address", "10.0.0.1"])
        .args(more)
        .stderr(Stdio::piped());
    cmd
}

/// The command with the service of `fake` given by a flag.
fn start(fake: &Fake, port: u16) -> Child {
    command(
        fake,
        port,
        &["--peers-socket".as_ref(), fake.socket.as_os_str()],
    )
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

/// The configuration file `text` of the test, in the directory of `fake`.
fn config(fake: &Fake, text: &str) -> std::path::PathBuf {
    let path = fake.dir.path().join("config.toml");
    std::fs::write(&path, text).unwrap();
    path
}

/// A command given no flag takes the list of services of the
/// configuration, and gives each of them the nodes: the confined process
/// reaches all of the sockets, each through its own connector.
#[test]
fn the_services_of_the_configuration_are_each_given_the_nodes() {
    let (replies, to_send) = mpsc::channel();
    let (port, mut requests) = api(to_send);
    let mut first = Fake::start(&[], 1, 1, &[]);
    let mut second = Fake::start(&[], 1, 1, &[]);
    let config = config(
        &first,
        &format!(
            "[kube]\npeers = [{:?}, {:?}]\n",
            first.socket, second.socket
        ),
    );
    let mut child = command(&first, port, &["--config".as_ref(), config.as_os_str()])
        .spawn()
        .unwrap();
    assert_eq!(next(&mut first.calls), "GetInfo");
    assert_eq!(next(&mut second.calls), "GetInfo");
    // (each service asks for its list and then its watch, the one before the
    // other's whatever: each request is answered as what it is)
    let mut watches = Vec::new();
    for _ in 0..4 {
        let request = next(&mut requests);
        if request.contains("&watch=true&") {
            let (lines, to_watch) = mpsc::channel();
            replies.send(Reply::Lines(to_watch)).unwrap();
            watches.push(lines);
        } else {
            assert!(request.contains("&limit="), "{request}");
            replies
                .send(list(&[pod(1, true, 1), pod(2, true, 2)], 3, ""))
                .unwrap();
        }
    }
    assert_eq!(next(&mut first.calls), "AddPeer /ip4/10.0.0.2/tcp/4001");
    assert_eq!(next(&mut second.calls), "AddPeer /ip4/10.0.0.2/tcp/4001");
    // the second service ends its connection: the command fails, naming it
    second.end();
    let status = child.wait().unwrap();
    let said = stderr(&mut child);
    assert_eq!(status.code(), Some(125), "{said}");
    assert!(
        said.contains(&format!(
            "{}: the service of the peers ended the connection",
            second.socket.display()
        )),
        "{said}"
    );
}

/// The flags take the place of the list of the configuration.
#[test]
fn the_flags_take_the_place_of_the_list_of_the_configuration() {
    let (replies, to_send) = mpsc::channel();
    let (port, mut requests) = api(to_send);
    let mut fake = Fake::start(&[], 1, 1, &[]);
    // (the list of the configuration is not valid, a relative path: the
    // command would end with an error if it read the file, and it is given
    // the peers, so it did not)
    let config = config(&fake, "[kube]\npeers = [\"relative/peers.sock\"]\n");
    let mut child = command(
        &fake,
        port,
        &[
            "--config".as_ref(),
            config.as_os_str(),
            "--peers-socket".as_ref(),
            fake.socket.as_os_str(),
        ],
    )
    .spawn()
    .unwrap();
    assert_eq!(next(&mut fake.calls), "GetInfo");
    next(&mut requests);
    replies
        .send(list(&[pod(1, true, 1), pod(2, true, 2)], 3, ""))
        .unwrap();
    assert_eq!(next(&mut fake.calls), "AddPeer /ip4/10.0.0.2/tcp/4001");
    assert!(child.try_wait().unwrap().is_none(), "the command goes on");
    child.kill().unwrap();
    child.wait().unwrap();
    // and the same file with no flag is the error of the file
    let mut child = command(&fake, port, &["--config".as_ref(), config.as_os_str()])
        .spawn()
        .unwrap();
    assert_eq!(child.wait().unwrap().code(), Some(125));
    assert!(stderr(&mut child).contains("not an absolute path"));
}

/// A service of the list that does not exist does not hold up the others.
#[test]
fn a_service_that_is_not_there_does_not_hold_up_the_other() {
    let (replies, to_send) = mpsc::channel();
    let (port, mut requests) = api(to_send);
    let mut fake = Fake::start(&[], 1, 1, &[]);
    let nowhere = fake.dir.path().join("nowhere.sock");
    let mut child = command(
        &fake,
        port,
        &[
            "--peers-socket".as_ref(),
            nowhere.as_os_str(),
            "--peers-socket".as_ref(),
            fake.socket.as_os_str(),
        ],
    )
    .spawn()
    .unwrap();
    assert_eq!(next(&mut fake.calls), "GetInfo");
    next(&mut requests);
    replies
        .send(list(&[pod(1, true, 1), pod(2, true, 2)], 3, ""))
        .unwrap();
    assert_eq!(next(&mut fake.calls), "AddPeer /ip4/10.0.0.2/tcp/4001");
    child.kill().unwrap();
    child.wait().unwrap();
}

/// No flag and no list: an error that names the key, and nothing is tried.
#[test]
fn no_service_is_an_error_that_names_the_key() {
    let fake = Fake::start(&[], 1, 1, &[]);
    let config = config(&fake, "[kube]\n");
    let mut child = command(&fake, 1, &["--config".as_ref(), config.as_os_str()])
        .spawn()
        .unwrap();
    let status = child.wait().unwrap();
    let said = stderr(&mut child);
    assert_eq!(status.code(), Some(125), "{said}");
    assert!(said.contains("`[kube] peers`"), "{said}");
    assert!(said.contains("--peers-socket"), "{said}");
    // (the flag of one service that went: `--socket`)
    let mut child = command(
        &fake,
        1,
        &[
            "--config".as_ref(),
            config.as_os_str(),
            "--socket".as_ref(),
            fake.socket.as_os_str(),
        ],
    )
    .spawn()
    .unwrap();
    assert_eq!(child.wait().unwrap().code(), Some(2));
}

/// `connect_timeout_secs` reaches the connector of each socket: one that
/// takes no connection is given up well before the default of 5 seconds,
/// with the socket given by the configuration or by the flag.
#[test]
fn a_socket_that_takes_no_connection_is_given_the_configured_time() {
    use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
    let fake = Fake::start(&[], 1, 1, &[]);
    let full = fake.dir.path().join("full.sock");
    let address = SocketAddrUnix::new(&full).unwrap();
    let socket = || {
        rustix::net::socket_with(
            AddressFamily::UNIX,
            SocketType::STREAM,
            SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
            None,
        )
        .unwrap()
    };
    let listener = socket();
    rustix::net::bind(&listener, &address).unwrap();
    rustix::net::listen(&listener, 0).unwrap();
    let mut queued = Vec::new();
    loop {
        let client = socket();
        if rustix::net::connect(&client, &address).is_err() {
            break;
        }
        queued.push(client);
    }
    let config = config(&fake, "[kube]\nconnect_timeout_secs = 1\n");
    let started = std::time::Instant::now();
    let mut child = command(
        &fake,
        1,
        &[
            "--config".as_ref(),
            config.as_os_str(),
            "--peers-socket".as_ref(),
            full.as_os_str(),
        ],
    )
    .spawn()
    .unwrap();
    let status = child.wait().unwrap();
    let took = started.elapsed();
    let said = stderr(&mut child);
    assert_eq!(status.code(), Some(125), "{said}");
    assert!(said.contains("timed out"), "{said}");
    assert!(took >= Duration::from_millis(500), "{took:?}: {said}");
    assert!(took < Duration::from_secs(5), "{took:?}: {said}");
}

/// `answer_timeout_secs` is the time a service has to answer `GetInfo`.
#[test]
fn a_service_that_does_not_answer_is_given_the_configured_time() {
    let fake = Fake::start(&[], 1, 1, &[]);
    let silent = fake.dir.path().join("silent.sock");
    // (the connection is taken into the queue, and nothing is ever read)
    let _listener = std::os::unix::net::UnixListener::bind(&silent).unwrap();
    let config = config(
        &fake,
        &format!("[kube]\npeers = [{silent:?}]\nanswer_timeout_secs = 1\n"),
    );
    let mut child = command(&fake, 1, &["--config".as_ref(), config.as_os_str()])
        .spawn()
        .unwrap();
    let status = child.wait().unwrap();
    let said = stderr(&mut child);
    assert_eq!(status.code(), Some(125), "{said}");
    assert!(said.contains("no answer to GetInfo in 1s"), "{said}");
}
