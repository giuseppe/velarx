// SPDX-License-Identifier: Apache-2.0
//! velarx-api tells whoever started it (`NOTIFY_SOCKET`) that it is ready
//! once it serves its sockets.  Runs the real binary.

use std::io::{Read, Write};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixDatagram, UnixStream};
use std::process::{Command, Stdio};
use std::time::Duration;

const BIN: &str = env!("CARGO_BIN_EXE_velarx-api");

/// The process, killed when the test ends however it ends.
struct Api(std::process::Child);

impl Drop for Api {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// An abstract socket, which the confined process may not name: it is
/// connected to before.
#[test]
fn the_api_says_it_is_ready_once_its_socket_is_served() {
    let dir = tempfile::tempdir().unwrap();
    let name = format!("velarx-api-test-ready-{}", std::process::id());
    let manager = UnixDatagram::bind_addr(&SocketAddr::from_abstract_name(&name).unwrap()).unwrap();
    manager
        .set_read_timeout(Some(Duration::from_secs(60)))
        .unwrap();
    let socket = dir.path().join("api.sock");
    let _api = Api(Command::new(BIN)
        .arg("--config")
        .arg(dir.path().join("config.toml"))
        .arg("--listen")
        .arg(format!("unix://{}", socket.display()))
        .arg("--engine-socket")
        .arg(dir.path().join("engine.sock"))
        .arg("--no-start-engine")
        .env("XDG_RUNTIME_DIR", dir.path())
        .env("NOTIFY_SOCKET", format!("@{name}"))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap());
    let mut told = [0u8; 64];
    let n = manager.recv(&mut told).expect("READY=1 from velarx-api");
    assert_eq!(&told[..n], b"READY=1");

    // (no engine: the answer says so, and it is an answer)
    let mut stream = UnixStream::connect(&socket).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    stream
        .write_all(b"GET /_ping HTTP/1.1\r\nHost: d\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).unwrap();
    assert!(answer.starts_with("HTTP/1.1 "), "{answer}");
}
