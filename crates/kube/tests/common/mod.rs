// SPDX-License-Identifier: Apache-2.0
//! An API server and a service of the peers (`org.velarx.Peers`) for the
//! tests of `kube peers`, of the library and of the binary.

use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::{mpsc, Arc, Mutex};
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver};

/// An answer of the API server of the test.
pub enum Reply {
    Whole(u16, String),
    /// The answer of a watch, each piece sent as it comes, until the
    /// sender is dropped
    Lines(mpsc::Receiver<String>),
}

/// An HTTP server on the loopback: each request (its first line and its
/// token) is told, then answered with the next reply.  Each connection is
/// served on its own thread (a command with several services asks the pods
/// once for each), and the replies are given to the requests in the order
/// they are answered.
pub fn api(replies: mpsc::Receiver<Reply>) -> (u16, UnboundedReceiver<String>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (told, requests) = unbounded_channel();
    let replies = Arc::new(Mutex::new(replies));
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut s = stream.unwrap();
            let (told, replies) = (told.clone(), Arc::clone(&replies));
            std::thread::spawn(move || {
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") && s.read(&mut byte).unwrap() == 1 {
                    head.push(byte[0]);
                }
                let head = String::from_utf8_lossy(&head).into_owned();
                let line = head.lines().next().unwrap_or_default();
                let token = head
                    .lines()
                    .find_map(|l| l.strip_prefix("authorization: Bearer "))
                    .unwrap_or("-");
                // (the request is told and its reply taken together: the replies
                // go to the requests in the order they are told)
                let reply = {
                    let replies = replies.lock().unwrap();
                    if told.send(format!("{line} [{token}]")).is_err() {
                        return;
                    }
                    replies.recv()
                };
                match reply {
                    Ok(Reply::Whole(status, body)) => {
                        let _ = write!(
                            s,
                            "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                    }
                    Ok(Reply::Lines(lines)) => {
                        let _ = s.write_all(
                            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                        );
                        for piece in lines {
                            let _ = write!(s, "{:x}\r\n{piece}\r\n", piece.len());
                            let _ = s.flush();
                        }
                        let _ = s.write_all(b"0\r\n\r\n");
                    }
                    Err(_) => {}
                }
            });
        }
    });
    (port, requests)
}

/// A service of the peers of the test.
pub struct Fake {
    pub socket: PathBuf,
    /// Each call that changes its peers: its method and its address, told
    /// once its reply is written (so that what a test then does comes after
    /// the reply)
    pub calls: UnboundedReceiver<String>,
    /// What it has: the peers it was given
    added: Arc<Mutex<Vec<String>>>,
    /// The port its `GetInfo` tells, when it tells one
    port: Arc<Mutex<Option<i64>>>,
    /// Held while a reply is written and its call told
    answering: Arc<Mutex<()>>,
    /// Its connection, to end it
    connection: Arc<Mutex<Option<std::os::unix::net::UnixStream>>>,
    pub dir: tempfile::TempDir,
}

impl Fake {
    /// A service that was given `added` before, keeps `min_peers`
    /// connections up, speaks version `proto` of the protocol and refuses
    /// the addresses `refused`.
    pub fn start(added: &[&str], min_peers: u64, proto: u32, refused: &[&str]) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("peers.sock");
        Self::start_at(dir, socket, added, min_peers, proto, refused)
    }

    /// [`Fake::start`] on `socket`, which is in `dir`.
    pub fn start_at(
        dir: tempfile::TempDir,
        socket: PathBuf,
        added: &[&str],
        min_peers: u64,
        proto: u32,
        refused: &[&str],
    ) -> Self {
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let (told, calls) = unbounded_channel();
        let connection = Arc::new(Mutex::new(None));
        let kept = Arc::clone(&connection);
        let added: Arc<Mutex<Vec<String>>> =
            Arc::new(Mutex::new(added.iter().map(|a| a.to_string()).collect()));
        let has = Arc::clone(&added);
        let port = Arc::new(Mutex::new(None::<i64>));
        let told_port = Arc::clone(&port);
        let answering = Arc::new(Mutex::new(()));
        let held = Arc::clone(&answering);
        let refused: Vec<String> = refused.iter().map(|a| a.to_string()).collect();
        std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            *kept.lock().unwrap() = Some(s.try_clone().unwrap());
            loop {
                let mut message = Vec::new();
                let mut byte = [0u8; 1];
                loop {
                    match s.read(&mut byte) {
                        Ok(1) if byte[0] != 0 => message.push(byte[0]),
                        Ok(1) => break,
                        _ => return,
                    }
                }
                let call: serde_json::Value = serde_json::from_slice(&message).unwrap();
                let method = call["method"]
                    .as_str()
                    .unwrap()
                    .strip_prefix("org.velarx.Peers.")
                    .unwrap();
                let address = call["parameters"]["address"].as_str().unwrap_or_default();
                let reply = match method {
                    "GetInfo" => {
                        let mut info = serde_json::json!({
                            "name": "fake", "version": "0", "proto": proto,
                            "capabilities": [], "limits": {"min_peers": min_peers},
                        });
                        if let Some(port) = *told_port.lock().unwrap() {
                            info["port"] = port.into();
                        }
                        serde_json::json!({"parameters": info})
                    }
                    "ListPeers" => serde_json::json!({"parameters": {
                        "addresses": *has.lock().unwrap(),
                    }}),
                    "AddPeer" if refused.iter().any(|r| r == address) => serde_json::json!({
                        "error": "org.velarx.Peers.Refused",
                        "parameters": {"reason": "an address of this node"},
                    }),
                    "AddPeer" => {
                        has.lock().unwrap().push(address.to_string());
                        serde_json::json!({"parameters": {}})
                    }
                    "RemovePeer" => {
                        has.lock().unwrap().retain(|a| a != address);
                        serde_json::json!({"parameters": {}})
                    }
                    other => panic!("a call of {other}"),
                };
                let mut reply = serde_json::to_vec(&reply).unwrap();
                reply.push(0);
                let _answering = held.lock().unwrap();
                let written = s.write_all(&reply);
                // (it is asked what it has before each change)
                if method != "ListPeers" {
                    let _ = told.send(format!("{method} {address}").trim_end().to_string());
                }
                if written.is_err() {
                    return;
                }
            }
        });
        Self {
            socket,
            calls,
            added,
            port,
            answering,
            connection,
            dir,
        }
    }

    /// Its `GetInfo` tells `port`, from the next one on.
    // (the tests of the binary do not use it)
    #[allow(dead_code)]
    pub fn listens_on(&self, port: i64) {
        *self.port.lock().unwrap() = Some(port);
    }

    /// Another caller adds the peer at `address`.
    pub fn give(&self, address: &str) {
        self.added.lock().unwrap().push(address.to_string());
    }

    /// No call that changes its peers is waiting to be read.  A call whose
    /// reply the command has read is one: the lock waits until it is told.
    // (the tests of the binary do not use it)
    #[allow(dead_code)]
    pub fn assert_no_call(&mut self) {
        let _answering = self.answering.lock().unwrap();
        let call = self.calls.try_recv();
        assert!(call.is_err(), "{call:?}");
    }

    pub fn end(&self) {
        let connection = self.connection.lock().unwrap().take().unwrap();
        connection.shutdown(std::net::Shutdown::Both).unwrap();
    }
}

/// The pod `pod-N` on the node `10.0.0.N`.
pub fn pod(last: u8, ready: bool, version: u32) -> String {
    let ready = if ready { "True" } else { "False" };
    format!(
        r#"{{"metadata":{{"uid":"pod-{last}","resourceVersion":"{version}"}},"status":{{"hostIP":"10.0.0.{last}","conditions":[{{"type":"Ready","status":"{ready}"}}]}}}}"#
    )
}

/// A page of a list of pods, with what the next one is asked by.
pub fn list(pods: &[String], version: u32, more: &str) -> Reply {
    Reply::Whole(
        200,
        format!(
            r#"{{"kind":"PodList","metadata":{{"resourceVersion":"{version}","continue":"{more}"}},"items":[{}]}}"#,
            pods.join(",")
        ),
    )
}

/// The line of a watch about a pod.
pub fn changed(kind: &str, pod: &str) -> String {
    format!("{{\"type\":\"{kind}\",\"object\":{pod}}}\n")
}
