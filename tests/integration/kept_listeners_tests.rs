// SPDX-License-Identifier: Apache-2.0
//! The listeners of the engine service that outlive it (the image fetches
//! of the lazy pulls, the store service it serves): a client that connects
//! while the engine restarts waits in the backlog and is answered by the
//! next engine, and the socket file is never taken away, whether the engine
//! hands them on itself (a reload) or the file descriptor store of its
//! service manager keeps them for its next start.  The manager is faked: it
//! keeps what the engine hands it, as systemd does, and passes it to the
//! next start.

use std::io::{Read, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

/// A service manager with a file descriptor store, for one daemon.
struct Manager {
    path: PathBuf,
    socket: UnixDatagram,
    store: Vec<(String, OwnedFd)>,
}

impl Manager {
    fn new(dir: &Path) -> Self {
        let (path, socket) = crate::daemon_tests::notify_socket(dir);
        Self {
            path,
            socket,
            store: Vec::new(),
        }
    }

    /// Take a message of the daemon: what it hands to the store, or takes
    /// out of it, is kept as systemd keeps it (a descriptor of a file it
    /// has already is not kept twice).  Whether it said READY=1.
    fn take(&mut self) -> std::io::Result<bool> {
        let (state, fds) = velarx_wire::sdnotify::receive_with_fds(&self.socket)?;
        let lines: Vec<&str> = state.lines().collect();
        let name = lines
            .iter()
            .find_map(|l| l.strip_prefix("FDNAME="))
            .map(str::to_string);
        if lines.contains(&"FDSTORE=1") {
            let name = name.expect("a stored descriptor has a name");
            for fd in fds {
                let ino = rustix::fs::fstat(&fd).unwrap().st_ino;
                let known = (self.store.iter())
                    .any(|(_, kept)| rustix::fs::fstat(kept).unwrap().st_ino == ino);
                if !known {
                    self.store.push((name.clone(), fd));
                }
            }
        } else if lines.contains(&"FDSTOREREMOVE=1") {
            self.store.retain(|(n, _)| Some(n) != name.as_ref());
        }
        Ok(lines.contains(&"READY=1"))
    }

    /// Wait for `daemon` to say READY=1, keeping what it stores meanwhile;
    /// false when it exited first.
    fn wait_ready(&mut self, daemon: &Child) -> bool {
        let pid = rustix::process::Pid::from_raw(daemon.id() as i32).unwrap();
        let pidfd = rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::empty()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(120);
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let timeout = rustix::event::Timespec {
                tv_sec: left.as_secs() as i64,
                tv_nsec: left.subsec_nanos() as i64,
            };
            let mut fds = [
                rustix::event::PollFd::new(&self.socket, rustix::event::PollFlags::IN),
                rustix::event::PollFd::new(&pidfd, rustix::event::PollFlags::IN),
            ];
            if left.is_zero() || rustix::event::poll(&mut fds, Some(&timeout)).unwrap_or(0) == 0 {
                return false;
            }
            if fds[0].revents().is_empty() {
                return false;
            }
            if self.take().unwrap() {
                return true;
            }
        }
    }

    /// What the daemon sent since, kept.
    fn drain(&mut self) {
        self.socket.set_nonblocking(true).unwrap();
        loop {
            match self.take() {
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) => panic!("the notification socket: {e}"),
            }
        }
        self.socket.set_nonblocking(false).unwrap();
    }

    /// The names of what the store keeps.
    fn names(&self) -> Vec<&str> {
        self.store.iter().map(|(n, _)| n.as_str()).collect()
    }
}

/// The daemon of the store of `base`, started as `manager` starts it: with
/// what it keeps (`LISTEN_FDS`, `LISTEN_FDNAMES`) when it has a store
/// (`with_store`, `FDSTORE`), else as a command starts it.  Ready when this
/// returns.
fn start(base: &Path, manager: &mut Manager, with_store: bool) -> Child {
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(base.join("daemon.log"))
        .unwrap();
    let mut cmd = Command::new("sh");
    cmd.arg("-c");
    let stored: Vec<i32> = match with_store {
        true => manager.store.iter().map(|(_, fd)| fd.as_raw_fd()).collect(),
        false => Vec::new(),
    };
    match stored.split_first() {
        Some((first, others)) => {
            let names: Vec<&str> = manager.names();
            cmd.arg(format!(
                "LISTEN_PID=$$ LISTEN_FDS={} LISTEN_FDNAMES={} exec \"$0\" \"$@\"",
                stored.len(),
                names.join(":")
            ));
            velarx_sys::spawn::pass_fds(&mut cmd, *first, others.to_vec());
        }
        None => {
            cmd.arg("exec \"$0\" \"$@\"");
        }
    }
    if with_store {
        cmd.env("FDSTORE", "16");
    }
    let daemon = cmd
        .arg(crate::common::worker())
        .arg("--config")
        .arg(base.join("config.toml"))
        .args(["--log-level", "info", "varlink"])
        .env("HOME", base.join("home"))
        .env("XDG_RUNTIME_DIR", base.join("run"))
        .env("NOTIFY_SOCKET", &manager.path)
        .stdin(Stdio::null())
        .stdout(log.try_clone().unwrap())
        .stderr(log)
        .spawn()
        .unwrap();
    assert!(
        manager.wait_ready(&daemon),
        "the daemon did not start: {}",
        std::fs::read_to_string(base.join("daemon.log")).unwrap_or_default()
    );
    daemon
}

/// One call of `GetInfo` of `interface` on a new connection to `socket`:
/// the reply.
fn get_info(socket: &Path, interface: &str) -> std::io::Result<String> {
    let mut conn = velarx_content::imagefetch::connect(socket)?;
    conn.write_all(format!("{{\"method\":\"{interface}.GetInfo\"}}\0").as_bytes())?;
    let mut reply = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match conn.read(&mut byte)? {
            0 => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "the connection ended before the reply",
                ))
            }
            _ if byte[0] == 0 => break,
            _ => reply.push(byte[0]),
        }
    }
    let reply = String::from_utf8_lossy(&reply).into_owned();
    match reply.contains("\"error\"") {
        true => Err(std::io::Error::other(reply)),
        false => Ok(reply),
    }
}

/// A client that calls `GetInfo` on new connections to a socket, one after
/// the other, until it is dropped: each outcome on its channel.
struct Caller {
    stop: Arc<AtomicBool>,
    outcomes: mpsc::Receiver<std::io::Result<String>>,
    thread: Option<std::thread::JoinHandle<()>>,
    what: String,
}

impl Caller {
    fn start(socket: PathBuf, interface: &'static str) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, outcomes) = mpsc::channel();
        let thread = std::thread::spawn({
            let stop = stop.clone();
            move || {
                while !stop.load(Ordering::Relaxed) {
                    if tx.send(get_info(&socket, interface)).is_err() {
                        break;
                    }
                }
            }
        });
        Self {
            stop,
            outcomes,
            thread: Some(thread),
            what: interface.to_string(),
        }
    }

    /// Wait for `n` more calls, every one of them answered.
    fn answered(&self, n: usize) {
        for _ in 0..n {
            let outcome = self
                .outcomes
                .recv_timeout(Duration::from_secs(120))
                .expect("the client is stuck");
            if let Err(e) = outcome {
                panic!("a call of {} failed: {e}", self.what);
            }
        }
    }
}

impl Drop for Caller {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        // (the call it may be in is answered: an engine runs)
        while self.outcomes.try_recv().is_ok() {}
        drop(std::mem::replace(&mut self.outcomes, mpsc::channel().1));
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// The device and the inode of the socket file `path`.
fn file_of(path: &Path) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::symlink_metadata(path).unwrap();
    (m.dev(), m.ino())
}

/// Wait for `daemon` to end; it ended well.
fn wait_end(daemon: &mut Child, base: &Path) {
    let status = daemon.wait().unwrap();
    assert!(
        status.success(),
        "{status:?}: {}",
        std::fs::read_to_string(base.join("daemon.log")).unwrap_or_default()
    );
}

fn workdir() -> tempfile::TempDir {
    let work = tempfile::Builder::new()
        .prefix("kept-")
        .tempdir_in("/var/tmp")
        .unwrap();
    let base = work.path();
    let (home, run) = (base.join("home"), base.join("run"));
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&run).unwrap();
    std::fs::set_permissions(&run, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    std::fs::write(
        base.join("config.toml"),
        format!(
            "[engine]\nsocket = \"{}\"\n[server]\nsocket = \"{}\"\nstore_service = true\n\
             state_dir = \"{}\"\nroot_dir = \"{}\"\n[storage]\nroot = \"{}\"\n",
            run.join("engine.sock").display(),
            run.join("velarx.sock").display(),
            base.join("state").display(),
            base.join("root").display(),
            base.join("storage").display(),
        ),
    )
    .unwrap();
    work
}

/// The sockets the test calls: the image fetches and the store service.
fn sockets(base: &Path) -> [(PathBuf, &'static str); 2] {
    let services = base.join("run").join("services");
    [
        (
            velarx_content::imagefetch::socket(&services),
            velarx_content::imagefetch::INTERFACE,
        ),
        (services.join("store.sock"), "org.velarx.Store"),
    ]
}

/// Across a reload (`SIGHUP`, the engine executes itself again), a stop
/// and a start with the store of the manager, and a crash, each listener
/// stays bound at its socket file and every call is answered.
#[test]
fn test_the_listeners_of_the_engine_outlive_its_restarts() {
    let work = workdir();
    let _pause = crate::common::StopPause(work.path().join("state"));
    let base = work.path();
    let mut manager = Manager::new(base);
    let mut daemon = start(base, &mut manager, true);
    let sockets = sockets(base);
    let files: Vec<_> = sockets.iter().map(|(p, _)| file_of(p)).collect();
    let mut names = manager.names();
    names.sort();
    assert_eq!(names.len(), 2, "what the engine keeps: {names:?}");
    assert!(names[0].starts_with("velarx-image-fetch."), "{names:?}");
    assert!(names[1].starts_with("velarx-store."), "{names:?}");
    let callers = |sockets: &[(PathBuf, &'static str)]| -> Vec<Caller> {
        (sockets.iter())
            .map(|(p, i)| Caller::start(p.clone(), i))
            .collect()
    };
    let answered = |callers: &[Caller], n| callers.iter().for_each(|c| c.answered(n));
    let running = callers(&sockets);
    answered(&running, 3);

    // (a reload: the same process, the listeners handed on)
    crate::monitor_common::kill(daemon.id() as i32, libc::SIGHUP);
    assert!(manager.wait_ready(&daemon), "the reload");
    answered(&running, 3);

    // (a stop, then a start with what the manager kept)
    crate::monitor_common::kill(daemon.id() as i32, libc::SIGTERM);
    wait_end(&mut daemon, base);
    manager.drain();
    for ((path, _), file) in sockets.iter().zip(&files) {
        assert_eq!(file_of(path), *file, "{} was taken away", path.display());
        assert!(std::os::unix::net::UnixListener::bind(path).is_err());
    }
    let mut daemon = start(base, &mut manager, true);
    answered(&running, 3);

    // (a crash: a call it took is lost with it, the clients that connect
    // after it wait for the next engine)
    drop(running);
    let _ = daemon.kill();
    daemon.wait().unwrap();
    for ((path, _), file) in sockets.iter().zip(&files) {
        assert_eq!(file_of(path), *file, "{} was taken away", path.display());
    }
    let running = callers(&sockets);
    let mut daemon = start(base, &mut manager, true);
    answered(&running, 3);
    assert_eq!(manager.store.len(), 2, "{:?}", manager.names());
    drop(running);
    crate::monitor_common::kill(daemon.id() as i32, libc::SIGTERM);
    wait_end(&mut daemon, base);
    for ((path, _), file) in sockets.iter().zip(&files) {
        assert_eq!(file_of(path), *file);
    }
}

/// Without a store of the service manager a reload hands the listeners on
/// all the same, and a stop takes the socket of the image fetches away as
/// before; the next engine binds it again.
#[test]
fn test_without_a_store_a_reload_hands_the_listeners_on() {
    let work = workdir();
    let _pause = crate::common::StopPause(work.path().join("state"));
    let base = work.path();
    let mut manager = Manager::new(base);
    let mut daemon = start(base, &mut manager, false);
    assert!(manager.store.is_empty(), "{:?}", manager.names());
    let sockets = sockets(base);
    let files: Vec<_> = sockets.iter().map(|(p, _)| file_of(p)).collect();
    let callers: Vec<_> = (sockets.iter())
        .map(|(p, i)| Caller::start(p.clone(), i))
        .collect();
    callers.iter().for_each(|c| c.answered(3));
    crate::monitor_common::kill(daemon.id() as i32, libc::SIGHUP);
    assert!(manager.wait_ready(&daemon), "the reload");
    callers.iter().for_each(|c| c.answered(3));
    for ((path, _), file) in sockets.iter().zip(&files) {
        assert_eq!(file_of(path), *file, "{} was bound again", path.display());
    }
    drop(callers);
    crate::monitor_common::kill(daemon.id() as i32, libc::SIGTERM);
    wait_end(&mut daemon, base);
    assert!(
        !sockets[0].0.exists(),
        "the socket of the image fetches stays"
    );
    let mut daemon = start(base, &mut manager, false);
    get_info(&sockets[0].0, sockets[0].1).unwrap();
    crate::monitor_common::kill(daemon.id() as i32, libc::SIGTERM);
    wait_end(&mut daemon, base);
}
