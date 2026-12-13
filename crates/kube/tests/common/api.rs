// SPDX-License-Identifier: Apache-2.0
//! An API server for the tests of the commands that call one (`kube peers`,
//! `kube certificate`), of the library and of the binary.

use std::io::{Read, Write};
use std::sync::{mpsc, Arc, Mutex};
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver};

/// An answer of the API server of the test.
pub enum Reply {
    Whole(u16, String),
    /// The answer of a watch, each piece sent as it comes, until the
    /// sender is dropped
    Lines(mpsc::Receiver<String>),
}

/// An HTTP server on the loopback: each request (its first line, its token
/// and what it sends, when it sends something) is told, then answered with
/// the next reply.  Each connection is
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
                // (what a request sends follows its token)
                let length = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length: "))
                    .map_or(0, |l| l.parse().unwrap());
                let mut sent = vec![0u8; length];
                s.read_exact(&mut sent).unwrap();
                let sent = match String::from_utf8(sent).unwrap() {
                    sent if sent.is_empty() => sent,
                    sent => format!(" {sent}"),
                };
                // (the request is told and its reply taken together: the replies
                // go to the requests in the order they are told)
                let reply = {
                    let replies = replies.lock().unwrap();
                    if told.send(format!("{line} [{token}]{sent}")).is_err() {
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
