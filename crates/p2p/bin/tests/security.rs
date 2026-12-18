// SPDX-License-Identifier: Apache-2.0
//! The P2P service refuses to run in an unsafe configuration, its socket
//! is private, and it says when it is ready, confined.  Runs the real
//! `velarx-p2p` binary.

use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

const BIN: &str = env!("CARGO_BIN_EXE_velarx-p2p");

struct Node {
    dir: tempfile::TempDir,
    child: Option<Child>,
}

impl Drop for Node {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Node {
    fn new() -> Self {
        Self {
            dir: tempfile::tempdir().unwrap(),
            child: None,
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn key(&self, mode: u32) -> PathBuf {
        let key = self.path("swarm.key");
        let out = Command::new(BIN)
            .args(["generate-key"])
            .arg(&key)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(mode)).unwrap();
        key
    }

    /// The configuration of the engine, with the lines `p2p` in the settings
    /// of the source `p2p`.
    fn config(&self, p2p: &str) -> PathBuf {
        let config = self.path("config.toml");
        let dir = self.dir.path().display();
        std::fs::write(
            &config,
            format!(
                "[server]\nsocket = \"{dir}/run/velarx.sock\"\n\
                 [[sources.external]]\nname = \"p2p\"\n\
                 socket = \"{dir}/run/services/p2p-fetcher.sock\"\n\
                 [sources.external.settings]\nmdns = false\n\
                 listen_addresses = [\"/ip4/127.0.0.1/tcp/0\"]\n{p2p}"
            ),
        )
        .unwrap();
        config
    }

    fn command(&self, config: &Path) -> Command {
        let mut cmd = Command::new(BIN);
        cmd.arg("--config").arg(config);
        // (the store the node starts a service for is in the directory)
        for name in [
            "HOME",
            "XDG_DATA_HOME",
            "XDG_RUNTIME_DIR",
            "XDG_CACHE_HOME",
            "XDG_CONFIG_HOME",
        ] {
            cmd.env(name, self.dir.path());
        }
        cmd.env_remove("VELARX_P2P_SWARM_KEY");
        cmd
    }

    fn services_dir(&self) -> PathBuf {
        self.path("run/services")
    }

    fn socket(&self) -> PathBuf {
        self.services_dir().join("p2p.sock")
    }

    fn start(&mut self, config: &Path) {
        let child = self
            .command(config)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        self.child = Some(child);
        if !velarx_base::testing::wait_path(&self.socket(), Duration::from_secs(20)) {
            if let Some(status) = self.child.as_mut().unwrap().try_wait().unwrap() {
                panic!("the service exited: {status}");
            }
            panic!("the service did not start");
        }
    }
}

fn run(cmd: &mut Command) -> (bool, String) {
    let out = cmd.output().unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn test_the_service_does_not_start_without_a_swarm_key() {
    let node = Node::new();
    let config = node.config("");
    let (ok, stderr) = run(&mut node.command(&config));
    assert!(!ok);
    assert!(stderr.contains("no swarm key"), "{stderr}");
    assert!(stderr.contains("generate-key"), "{stderr}");
    assert!(!node.socket().exists());
}

#[test]
fn test_the_service_does_not_start_with_a_key_others_can_read() {
    let node = Node::new();
    for mode in [0o644, 0o640, 0o604] {
        let key = node.key(0o600);
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(mode)).unwrap();
        let config = node.config(&format!("private_key_path = \"{}\"\n", key.display()));
        let (ok, stderr) = run(&mut node.command(&config));
        assert!(!ok, "{mode:o}");
        assert!(stderr.contains("must not be accessible"), "{stderr}");
        std::fs::remove_file(&key).unwrap();
    }
}

#[test]
fn test_the_service_does_not_start_with_a_malformed_key() {
    let node = Node::new();
    let key = node.path("bad.key");
    std::fs::write(&key, "hello").unwrap();
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    let config = node.config(&format!("private_key_path = \"{}\"\n", key.display()));
    let (ok, stderr) = run(&mut node.command(&config));
    assert!(!ok);
    assert!(stderr.contains("invalid swarm key"), "{stderr}");
}

#[test]
fn test_generate_key_makes_a_private_file_and_does_not_replace_one() {
    let node = Node::new();
    let key = node.key(0o600);
    assert_eq!(std::fs::metadata(&key).unwrap().mode() & 0o777, 0o600);
    let before = std::fs::read(&key).unwrap();
    let (ok, stderr) = run(Command::new(BIN).arg("generate-key").arg(&key));
    assert!(!ok);
    assert!(stderr.contains("exists"), "{stderr}");
    assert_eq!(std::fs::read(&key).unwrap(), before);
}

#[test]
fn test_the_swarm_key_may_come_from_the_environment() {
    let mut node = Node::new();
    let key = node.key(0o600);
    let content = std::fs::read_to_string(&key).unwrap();
    let config = node.config("");
    let child = node
        .command(&config)
        .env("VELARX_P2P_SWARM_KEY", content)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    node.child = Some(child);
    assert!(
        velarx_base::testing::wait_path(&node.socket(), Duration::from_secs(20)),
        "the service did not start"
    );
}

#[test]
fn test_the_socket_is_private_and_answers_its_owner() {
    let mut node = Node::new();
    let key = node.key(0o600);
    let config = node.config(&format!("private_key_path = \"{}\"\n", key.display()));
    node.start(&config);
    // (the service answers once it bound all its sockets)
    let answer = ask(&node, b"status\n");
    assert!(answer.starts_with("ok\n"), "{answer}");
    assert!(answer.contains("peer_id"), "{answer}");
    assert_eq!(
        std::fs::metadata(node.services_dir()).unwrap().mode() & 0o777,
        0o700
    );
    // (and the one of org.velarx.Peers, which changes whom the node dials,
    // and the one of org.velarx.Stream, which reaches the members)
    for socket in [
        node.socket(),
        node.services_dir().join("p2p-peers.sock"),
        node.services_dir().join("p2p-stream.sock"),
    ] {
        let meta = std::fs::metadata(&socket).unwrap();
        assert_eq!(meta.mode() & 0o777, 0o600, "{}", socket.display());
        assert_eq!(meta.uid(), rustix::process::geteuid().as_raw());
    }

    let answer = ask(&node, b"nothing\n");
    assert!(answer.starts_with("error: "), "{answer}");
}

/// What the control socket answers to `request`: its whole reply.
fn ask(node: &Node, request: &[u8]) -> String {
    let mut stream = std::os::unix::net::UnixStream::connect(node.socket()).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream.write_all(request).unwrap();
    let mut answer = Vec::new();
    // (a request that was not read to its end may reset the connection once
    // the answer is read)
    let _ = std::io::Read::read_to_end(&mut stream, &mut answer);
    String::from_utf8_lossy(&answer).into_owned()
}

#[test]
fn test_a_request_over_one_kib_is_refused() {
    let mut node = Node::new();
    let key = node.key(0o600);
    let config = node.config(&format!("private_key_path = \"{}\"\n", key.display()));
    node.start(&config);
    let mut long = vec![b'a'; 4096];
    long.push(b'\n');
    let answer = ask(&node, &long);
    assert!(answer.starts_with("error: "), "{answer}");
    // (and the service goes on)
    assert_eq!(ask(&node, b"status\n").lines().next(), Some("ok"));
}

#[test]
fn test_a_connection_over_the_limit_is_told_why() {
    let mut node = Node::new();
    let key = node.key(0o600);
    let config = node.config(&format!(
        "private_key_path = \"{}\"\n[services]\nmax_per_client = 1\n",
        key.display()
    ));
    node.start(&config);
    let _held = std::os::unix::net::UnixStream::connect(node.socket()).unwrap();
    let answer = ask(&node, b"status\n");
    assert!(
        answer.starts_with("error: too many connections"),
        "{answer}"
    );
}

#[test]
fn test_a_socket_directory_others_can_enter_is_refused() {
    let node = Node::new();
    let key = node.key(0o600);
    let config = node.config(&format!("private_key_path = \"{}\"\n", key.display()));
    std::fs::create_dir_all(node.services_dir()).unwrap();
    std::fs::set_permissions(node.services_dir(), std::fs::Permissions::from_mode(0o755)).unwrap();
    let (ok, stderr) = run(&mut node.command(&config));
    assert!(!ok, "the service runs with a socket others could reach");
    assert!(stderr.contains("chmod 700"), "{stderr}");
    assert!(!node.socket().exists());
}

/// The store services started for `config`, by their /proc directory.
fn store_services(config: &Path) -> Vec<PathBuf> {
    let wanted = format!("store-service\0--config\0{}\0", config.display());
    std::fs::read_dir("/proc")
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|proc| {
            std::fs::read(proc.join("cmdline"))
                .is_ok_and(|c| String::from_utf8_lossy(&c).contains(&wanted))
        })
        .collect()
}

/// Whether the processes `procs` end well before the 60 s a store service
/// waits for a connection.
fn end_soon(procs: &[PathBuf]) -> bool {
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    while std::time::Instant::now() < deadline {
        // (gone, or a zombie its new parent did not reap yet)
        if procs.iter().all(|proc| {
            std::fs::read_to_string(proc.join("stat")).map_or(true, |s| s.contains(") Z "))
        }) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    false
}

/// The store service the node started goes with it: a confined node
/// signals nobody outside its domain, so a death signal never reaches it.
#[test]
fn test_the_store_service_it_started_ends_with_the_node() {
    let mut node = Node::new();
    let key = node.key(0o600);
    let config = node.config(&format!("private_key_path = \"{}\"\n", key.display()));
    // (it starts the store service, as nothing serves the store)
    node.start(&config);
    let service = store_services(&config);
    assert_eq!(service.len(), 1);
    // (the end of the node, as a crash is)
    let mut child = node.child.take().unwrap();
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(
        end_soon(&service),
        "the store service of the node is still there"
    );
}

/// The store service also goes with a node that fails after it started it.
#[test]
fn test_the_store_service_ends_with_a_node_that_fails_to_start() {
    let node = Node::new();
    let key = node.key(0o600);
    let missing = node.path("none.crt");
    let config = node.config(&format!(
        "private_key_path = \"{}\"\nca_path = \"{m}\"\ncertificate_path = \"{m}\"\n",
        key.display(),
        m = missing.display()
    ));
    // (to a file: the service shares it, and a pipe would stay open as
    // long as it does)
    let log = node.path("stderr");
    let status = node
        .command(&config)
        .stderr(std::fs::File::create(&log).unwrap())
        .status()
        .unwrap();
    let stderr = std::fs::read_to_string(&log).unwrap();
    assert!(!status.success() && stderr.contains("none.crt"), "{stderr}");
    assert!(
        end_soon(&store_services(&config)),
        "the store service of the node is still there"
    );
}

/// What `org.velarx.Peers` answers to the call of `method` with
/// `parameters`: the one message of its reply.
fn call(node: &Node, method: &str, parameters: serde_json::Value) -> serde_json::Value {
    let (_, answer) = call_on(
        node,
        "p2p-peers.sock",
        &format!("org.velarx.Peers.{method}"),
        parameters,
        false,
    );
    answer
}

/// The first message of the reply of `socket` to the call of `method`
/// with `parameters` (and `more`), and the connection, which a call with
/// `more` holds.
fn call_on(
    node: &Node,
    socket: &str,
    method: &str,
    parameters: serde_json::Value,
    more: bool,
) -> (
    std::io::BufReader<std::os::unix::net::UnixStream>,
    serde_json::Value,
) {
    use std::io::BufRead;
    let socket = node.services_dir().join(socket);
    let mut stream = std::os::unix::net::UnixStream::connect(socket).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut request = serde_json::json!({
        "method": method,
        "parameters": parameters,
    });
    if more {
        request["more"] = true.into();
    }
    stream.write_all(request.to_string().as_bytes()).unwrap();
    stream.write_all(b"\0").unwrap();
    let mut answer = Vec::new();
    let mut reader = std::io::BufReader::new(stream);
    reader.read_until(0, &mut answer).unwrap();
    assert_eq!(answer.pop(), Some(0), "no whole message");
    (reader, serde_json::from_slice(&answer).unwrap())
}

/// The streams of the settings are what GetInfo says, a service has one
/// listener, and a stream to a peer the node has no connection to is
/// refused.
#[test]
fn test_the_streams_of_the_socket_follow_the_settings() {
    use serde_json::json;
    let mut node = Node::new();
    let key = node.key(0o600);
    let config = node.config(&format!(
        "private_key_path = \"{}\"\n[sources.external.settings.stream]\nmax_per_peer = 4\n",
        key.display()
    ));
    node.start(&config);
    let answer = ask(&node, b"status\n");
    assert!(answer.starts_with("ok\n"), "{answer}");
    let stream = |method: &str, parameters, more| {
        call_on(
            &node,
            "p2p-stream.sock",
            &format!("org.velarx.Stream.{method}"),
            parameters,
            more,
        )
    };
    let (_, info) = stream("GetInfo", json!({}), false);
    assert_eq!(
        info["parameters"]["limits"],
        json!({"max_streams": 256, "max_per_peer": 4, "open_timeout_secs": 10})
    );
    assert!(answer.contains(info["parameters"]["peer"].as_str().unwrap()));

    let (_listening, armed) = stream("Listen", json!({"service": "svc"}), true);
    assert_eq!(armed["continues"], true, "{armed}");
    let (_, taken) = stream("Listen", json!({"service": "svc"}), true);
    assert_eq!(taken["error"], "org.velarx.Stream.ServiceTaken", "{taken}");

    let stranger = "12D3KooWDpJ7As7BWAwRMfu1VU2WCqNjvq387JEYKDBj4kx6nXTN";
    let (_, refused) = stream(
        "Connect",
        json!({"peer": stranger, "service": "svc"}),
        false,
    );
    assert_eq!(
        refused["error"], "org.velarx.Stream.Unreachable",
        "{refused}"
    );
    let (_, invalid) = stream("Connect", json!({"peer": "x", "service": "svc"}), false);
    assert_eq!(
        invalid["error"], "org.velarx.Stream.Unreachable",
        "{invalid}"
    );
}

/// The owner of the socket adds bootstrap peers, is told those it added
/// and removes them; the `min_peers` of the settings is a limit of GetInfo.
#[test]
fn test_the_peers_added_on_the_socket_are_listed_and_removed() {
    use serde_json::json;
    let mut node = Node::new();
    let key = node.key(0o600);
    let config = node.config(&format!(
        "private_key_path = \"{}\"\nmin_peers = 3\ndial_allow = [\"127.0.0.0/8\"]\n",
        key.display()
    ));
    node.start(&config);
    // (the service answers once it bound all its sockets: `start` waits
    // for the first one)
    let answer = ask(&node, b"status\n");
    assert!(answer.starts_with("ok\n"), "{answer}");
    let listed = |node: &Node| call(node, "ListPeers", json!({}));
    assert_eq!(listed(&node)["parameters"], json!({"addresses": []}));
    assert_eq!(
        call(&node, "GetInfo", json!({}))["parameters"]["limits"],
        json!({"min_peers": 3})
    );
    // (nothing listens on the ports: the node dials and is refused)
    let (first, second) = ("/ip4/127.0.0.1/tcp/1", "/ip4/127.0.0.1/tcp/2");
    for address in [first, second, first] {
        let added = call(&node, "AddPeer", json!({"address": address}));
        assert_eq!(added.get("error"), None, "{added}");
    }
    assert_eq!(
        listed(&node)["parameters"]["addresses"],
        json!([first, second])
    );
    let refused = call(
        &node,
        "AddPeer",
        json!({"address": "/ip4/169.254.169.254/tcp/80"}),
    );
    assert_eq!(refused["error"], "org.velarx.Peers.Refused", "{refused}");
    let removed = call(&node, "RemovePeer", json!({"address": first}));
    assert_eq!(removed.get("error"), None, "{removed}");
    assert_eq!(listed(&node)["parameters"]["addresses"], json!([second]));
}

/// The service tells whoever started it (`NOTIFY_SOCKET`, an abstract
/// socket here, which the confined service may not name) that it is ready
/// once it serves its sockets: each answers at once.
#[test]
fn test_the_service_says_it_is_ready_once_its_sockets_are_served() {
    use serde_json::json;
    use std::os::linux::net::SocketAddrExt;
    let mut node = Node::new();
    let key = node.key(0o600);
    let config = node.config(&format!("private_key_path = \"{}\"\n", key.display()));
    let name = format!("velarx-p2p-test-ready-{}", std::process::id());
    let manager = std::os::unix::net::UnixDatagram::bind_addr(
        &std::os::unix::net::SocketAddr::from_abstract_name(&name).unwrap(),
    )
    .unwrap();
    manager
        .set_read_timeout(Some(Duration::from_secs(60)))
        .unwrap();
    let child = node
        .command(&config)
        .env("NOTIFY_SOCKET", format!("@{name}"))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    node.child = Some(child);
    let mut told = [0u8; 64];
    let n = manager.recv(&mut told).expect("READY=1 from the service");
    assert_eq!(&told[..n], b"READY=1");
    for (socket, interface) in [
        ("p2p-fetcher.sock", "org.velarx.Fetcher"),
        ("p2p-peers.sock", "org.velarx.Peers"),
        ("p2p-broadcast.sock", "org.velarx.Broadcast"),
        ("p2p-stream.sock", "org.velarx.Stream"),
    ] {
        let (_, info) = call_on(
            &node,
            socket,
            &format!("{interface}.GetInfo"),
            json!({}),
            false,
        );
        assert!(
            info["parameters"]["version"].is_string(),
            "{socket}: {info}"
        );
    }
    let answer = ask(&node, b"status\n");
    assert!(answer.starts_with("ok\n"), "{answer}");
}

/// The swarm key in a sealed memory file the service inherits, named
/// `/proc/self/fd/N`: read once, before the confinement (which could not
/// grant a path of it), the service is ready, its sockets answer, and
/// neither it nor what it starts keeps a descriptor it was passed.
#[test]
fn test_the_swarm_key_may_be_an_inherited_memory_file() {
    use rustix::fs::{MemfdFlags, Mode, SealFlags};
    use serde_json::json;
    use std::os::fd::AsRawFd;
    use std::os::linux::net::SocketAddrExt;
    let mut node = Node::new();
    let file = node.key(0o600);
    let content = std::fs::read(&file).unwrap();
    std::fs::remove_file(&file).unwrap();
    let memfd =
        rustix::fs::memfd_create("swarm-key", MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING)
            .unwrap();
    rustix::fs::fchmod(&memfd, Mode::from_raw_mode(0o600)).unwrap();
    let mut memory = std::fs::File::from(memfd);
    memory.write_all(&content).unwrap();
    rustix::fs::fcntl_add_seals(
        &memory,
        SealFlags::WRITE | SealFlags::GROW | SealFlags::SHRINK | SealFlags::SEAL,
    )
    .unwrap();
    let config = node.config("");
    let name = format!("velarx-p2p-test-memfd-{}", std::process::id());
    let manager = std::os::unix::net::UnixDatagram::bind_addr(
        &std::os::unix::net::SocketAddr::from_abstract_name(&name).unwrap(),
    )
    .unwrap();
    manager
        .set_read_timeout(Some(Duration::from_secs(60)))
        .unwrap();
    let mut cmd = node.command(&config);
    cmd.args(["--swarm-key-file", "/proc/self/fd/3"])
        .env("NOTIFY_SOCKET", format!("@{name}"))
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let (passed_read, passed_write) =
        rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).unwrap();
    velarx_sys::exec::place_fds(
        &mut cmd,
        vec![(memory.as_raw_fd(), 3), (passed_write.as_raw_fd(), 4)],
    );
    node.child = Some(cmd.spawn().unwrap());
    drop(memory);
    drop(passed_write);
    let mut told = [0u8; 64];
    let Ok(n) = manager.recv(&mut told) else {
        let mut child = node.child.take().unwrap();
        let _ = child.kill();
        let out = child.wait_with_output().unwrap();
        panic!("no READY=1: {}", String::from_utf8_lossy(&out.stderr));
    };
    assert_eq!(&told[..n], b"READY=1");
    let (_, info) = call_on(
        &node,
        "p2p-broadcast.sock",
        "org.velarx.Broadcast.GetInfo",
        json!({}),
        false,
    );
    assert!(info["parameters"]["version"].is_string(), "{info}");
    // (a pipe passed with the key: its other end reads the end of it once
    // the service and what it started hold no descriptor it was passed)
    let mut wait = [rustix::event::PollFd::new(
        &passed_read,
        rustix::event::PollFlags::IN,
    )];
    let timeout = rustix::event::Timespec {
        tv_sec: 60,
        tv_nsec: 0,
    };
    let ready = rustix::event::poll(&mut wait, Some(&timeout)).unwrap();
    assert_eq!(ready, 1, "the service keeps a descriptor it was passed");
    let mut passed = std::fs::File::from(passed_read);
    let mut rest = Vec::new();
    passed.read_to_end(&mut rest).unwrap();
    assert!(rest.is_empty());
}
