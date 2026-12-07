// SPDX-License-Identifier: Apache-2.0
//! The seccomp notifier of a container (CRI-O's
//! `io.kubernetes.cri-o.seccompNotifierAction`), served by its monitor: the
//! system calls its profile refuses with an error wait for the monitor
//! instead, which answers with the same error and, with the action `stop`,
//! stops the container.  The engine only hears of the calls, when it is
//! connected.
//!
//! The engine rewrites the profile of the container when it starts
//! ([`rewrite`]): its `ERRNO` actions become `SCMP_ACT_NOTIFY`, with the
//! `listenerPath` of a socket of its state directory.  The monitor binds
//! that socket before it creates the container ([`Notifier::start`]); the
//! OCI runtime sends it the descriptor of the listener when it creates the
//! container, and again for every `exec` (which loads the profile anew).  A
//! thread of the monitor, confined to the calls it needs, accepts the
//! clients and a thread of its own answers each listener until its last
//! user is gone.  The sockets and the listeners are the monitor's for the
//! life of the container: an engine that ends and starts again changes
//! nothing for the calls of the container, and without an engine they are
//! answered the same.
//!
//! What is told to the engine goes through a queue of at most
//! [`QUEUE_MAX`] calls that the poll loop of the monitor empties: a full
//! queue drops what comes, and so does the monitor when no engine is
//! connected.  The call that makes the container stop does not go through the
//! queue, so it is never lost.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;
use velarx_base::sync::Locked;
use velarx_wire::monitor::proto::SeccompCall;

/// What the notifier does with a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Tell it.
    Log,
    /// Tell it and stop the container.
    Stop,
}

/// The action the value of the annotation names.
pub fn action_of(value: &str) -> Result<Action, String> {
    match value {
        "" => Ok(Action::Log),
        "stop" => Ok(Action::Stop),
        other => Err(format!(
            "the seccomp notifier action {other:?} is not stop (or empty: log only)"
        )),
    }
}

/// The errors the profile gave to what it denies: its default one and the
/// one of each call a rule names.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Errnos {
    default: i32,
    by_name: HashMap<String, i32>,
}

impl Errnos {
    /// The error of the call `name`: its rule's, else the default.
    pub fn of(&self, name: &str) -> i32 {
        self.by_name.get(name).copied().unwrap_or(self.default)
    }

    /// What `listenerMetadata` keeps of them, for a start again (the runtime
    /// takes no error with `NOTIFY`).
    fn to_metadata(&self) -> String {
        json!({"errno": self.default, "rules": self.by_name}).to_string()
    }

    fn from_metadata(text: &str) -> Option<Errnos> {
        let v: Value = serde_json::from_str(text).ok()?;
        Some(Errnos {
            default: i32::try_from(v["errno"].as_i64()?).ok()?,
            by_name: serde_json::from_value(v["rules"].clone()).ok()?,
        })
    }
}

/// The error of the default action of a profile that names none.
const EPERM: i32 = 1;

/// Rewrite the seccomp profile of the OCI configuration `spec`: what it
/// denies with an error is notified to the listener at `listener`, and the
/// errors it gave are what the calls are answered with.  A configuration with
/// no seccomp filter cannot have a notifier.
pub fn rewrite(spec: &mut Value, listener: &str) -> Result<Errnos, String> {
    let seccomp = spec
        .pointer_mut("/linux/seccomp")
        .and_then(Value::as_object_mut)
        .ok_or("the seccomp notifier needs a seccomp profile: this container has none")?;
    // (a profile already rewritten, by an earlier start, says it in its
    // metadata: the runtime takes no `defaultErrnoRet` or `errnoRet` with
    // `NOTIFY`)
    let mut errnos = seccomp
        .get("listenerMetadata")
        .and_then(Value::as_str)
        .and_then(Errnos::from_metadata)
        .unwrap_or_else(|| Errnos {
            default: seccomp
                .get("defaultErrnoRet")
                .and_then(Value::as_i64)
                .and_then(|e| i32::try_from(e).ok())
                .unwrap_or(EPERM),
            by_name: HashMap::new(),
        });
    let denies = |a: &Value| a.as_str() == Some("SCMP_ACT_ERRNO");
    if seccomp.get("defaultAction").is_some_and(denies) {
        seccomp.insert("defaultAction".into(), json!("SCMP_ACT_NOTIFY"));
        seccomp.remove("defaultErrnoRet");
    }
    for rule in seccomp
        .get_mut("syscalls")
        .and_then(Value::as_array_mut)
        .into_iter()
        .flatten()
    {
        if rule.get("action").is_some_and(denies) {
            let own = rule
                .get("errnoRet")
                .and_then(Value::as_i64)
                .and_then(|e| i32::try_from(e).ok())
                .unwrap_or(errnos.default);
            for name in rule["names"].as_array().into_iter().flatten() {
                if let Some(name) = name.as_str() {
                    errnos.by_name.insert(name.to_string(), own);
                }
            }
            rule["action"] = json!("SCMP_ACT_NOTIFY");
            if let Some(r) = rule.as_object_mut() {
                r.remove("errnoRet");
            }
        }
    }
    seccomp.insert("listenerPath".into(), json!(listener));
    seccomp.insert("listenerMetadata".into(), json!(errnos.to_metadata()));
    Ok(errnos)
}

/// Whether `path` is a socket of a notifier: a file `sn-*.sock` of the
/// engine's state directory.  What the profile of a container names is not
/// that when the container's author wrote it.
pub fn is_notifier_socket(state_dir: &Path, path: &Path) -> bool {
    path.parent() == Some(state_dir)
        && path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("sn-") && n.ends_with(".sock"))
}

/// What the engine tells the monitor of the notifier of its container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotifierConfig {
    /// The `listenerPath` of the profile
    pub socket: PathBuf,
    /// The engine's state directory, where the socket must be
    pub state_dir: PathBuf,
    /// The action is `stop`
    pub stop: bool,
    pub errnos: Errnos,
}

/// The most listeners (the container's, and its `exec`s) answered at once.
pub const MAX_LISTENERS: usize = 32;

/// The most calls waiting for the poll loop to tell them.
pub const QUEUE_MAX: usize = 64;

/// The most names of calls counted one by one: a container can make calls
/// of any number, each of which is a name.  The ones after these share a
/// count.
const MAX_NAMES: usize = 512;

/// The name the calls after [`MAX_NAMES`] are counted under.
const OTHER: &str = "(other)";

/// How long a client of the socket has to send its descriptor.
const SEND_WAIT: Duration = Duration::from_secs(5);

/// The stack of the threads.
const STACK: usize = 256 * 1024;

/// What the threads of a notifier share with the poll loop.
struct Shared {
    id: String,
    stop: bool,
    errnos: Errnos,
    /// How many times each call was notified (the engine hears of the
    /// first, and then each power of two)
    counts: Mutex<HashMap<String, u64>>,
    /// The calls to tell
    queue: Mutex<VecDeque<SeccompCall>>,
    /// The container is to be stopped, and the poll loop did not do it yet
    stop_now: AtomicBool,
    /// The first call that stops was made
    stopped: AtomicBool,
    /// The runtime is creating the container: the next listener is its
    /// init's, which the limit of listeners never refuses
    own_pending: AtomicBool,
    /// The listeners being answered
    live: AtomicUsize,
    /// Readable when `queue` or `stop_now` has something
    wake: OwnedFd,
    /// Readable when the notifier ends: the threads end
    end: OwnedFd,
}

fn eventfd() -> io::Result<OwnedFd> {
    Ok(rustix::event::eventfd(
        0,
        rustix::event::EventfdFlags::CLOEXEC | rustix::event::EventfdFlags::NONBLOCK,
    )?)
}

impl Shared {
    /// Count the call `name`: the name it is counted under (the call's
    /// own, or [`OTHER`] when the names are too many), its count, and
    /// whether the engine is told this one (the first and each power of two).
    fn counted(&self, name: &str) -> (String, u64, bool) {
        let mut counts = self.counts.locked();
        let key = if counts.contains_key(name) || counts.len() < MAX_NAMES {
            name
        } else {
            OTHER
        };
        let n = counts.entry(key.to_string()).or_insert(0);
        *n += 1;
        (key.to_string(), *n, n.is_power_of_two())
    }

    fn wake(&self) {
        let _ = rustix::io::write(&self.wake, &1u64.to_ne_bytes());
    }

    /// Tell a call, unless the queue is full.
    fn tell(&self, call: SeccompCall) {
        let mut queue = self.queue.locked();
        if queue.len() < QUEUE_MAX {
            queue.push_back(call);
            drop(queue);
            self.wake();
        }
    }

    /// One notification of a listener, answered.
    fn answer(&self, listener: BorrowedFd<'_>) -> io::Result<()> {
        let n = velarx_sys::seccomp_notify::receive(listener)?;
        let name = velarx_sys::seccomp_notify::syscall_name(n.data.arch, n.data.nr);
        let (counted_as, times, power) = self.counted(&name);
        let _ = velarx_sys::seccomp_notify::deny(listener, n.id, self.errnos.of(&name));
        // (the call that wins the stop is told whatever its count: with
        // listeners that call at once it may not be the first of its name)
        let stopped = self.stop && !self.stopped.swap(true, Ordering::SeqCst);
        if stopped {
            self.stop_now.store(true, Ordering::SeqCst);
        }
        if power || stopped {
            super::server::diag(&format!(
                "seccomp notifier of {}: {counted_as}, which the profile denies, has been called {times} time(s) (the last by the process {})",
                self.id, n.pid
            ));
            self.tell(SeccompCall {
                call: counted_as,
                times,
                pid: n.pid,
                stopped,
            });
        }
        if stopped {
            self.wake();
        }
        Ok(())
    }

    /// Answer the calls of the listener `fd` until its last process is gone
    /// or the notifier ends.
    fn serve_listener(&self, fd: OwnedFd) {
        use rustix::event::{poll, PollFd, PollFlags};
        loop {
            let mut p = [
                PollFd::new(&fd, PollFlags::IN),
                PollFd::new(&self.end, PollFlags::IN),
            ];
            match poll(&mut p, None) {
                Ok(_) => {}
                Err(rustix::io::Errno::INTR) => continue,
                Err(_) => return,
            }
            if !p[1].revents().is_empty() {
                return;
            }
            let events = p[0].revents();
            if events.contains(PollFlags::IN) {
                // (a call interrupted before it was read: the next one)
                let _ = self.answer(fd.as_fd());
            } else if events.intersects(PollFlags::HUP | PollFlags::ERR | PollFlags::NVAL) {
                return;
            }
        }
    }

    /// Take the descriptor a client of the socket sends: the listener of
    /// seccomp, from the engine's user or root.
    fn listener_of(&self, stream: &std::os::unix::net::UnixStream) -> Option<OwnedFd> {
        let me = rustix::process::geteuid().as_raw();
        // (the runtime of the container runs as the engine's user or as
        // root: no other process sends a descriptor to answer)
        let peer = rustix::net::sockopt::socket_peercred(stream).map(|c| c.uid.as_raw());
        if !matches!(peer, Ok(uid) if uid == 0 || uid == me) {
            super::server::diag(&format!(
                "seccomp notifier of {}: a client of another user",
                self.id
            ));
            return None;
        }
        let received = (|| {
            stream.set_nonblocking(false)?;
            stream.set_read_timeout(Some(SEND_WAIT))?;
            let mut buf = [0u8; 4096];
            velarx_sys::scm::recv(stream.as_fd(), &mut buf, 1, rustix::net::RecvFlags::empty())
        })();
        match received.map(|r| r.fds.into_iter().next()) {
            Ok(Some(fd)) if velarx_sys::seccomp_notify::is_listener(fd.as_fd()) => Some(fd),
            _ => {
                super::server::diag(&format!(
                    "seccomp notifier of {}: no listener of seccomp from the runtime",
                    self.id
                ));
                None
            }
        }
    }

    /// Accept the clients of `listener`, one for the container and one for
    /// each `exec` (which loads the profile again), until the notifier ends.
    fn accept_all(self: &Arc<Self>, listener: UnixListener) {
        use rustix::event::{poll, PollFd, PollFlags};
        loop {
            let mut waiting = [
                PollFd::new(&listener, PollFlags::IN),
                PollFd::new(&self.end, PollFlags::IN),
            ];
            match poll(&mut waiting, None) {
                Ok(_) if !waiting[1].revents().is_empty() => return,
                Ok(_) => {}
                Err(rustix::io::Errno::INTR) => continue,
                Err(_) => return,
            }
            let Ok((stream, _)) = listener.accept() else {
                continue;
            };
            let Some(fd) = self.listener_of(&stream) else {
                continue;
            };
            let own = self.own_pending.swap(false, Ordering::SeqCst);
            if self.live.fetch_add(1, Ordering::SeqCst) >= MAX_LISTENERS && !own {
                self.live.fetch_sub(1, Ordering::SeqCst);
                super::server::diag(&format!(
                    "seccomp notifier of {}: more than {MAX_LISTENERS} listeners",
                    self.id
                ));
                continue;
            }
            let me = Arc::clone(self);
            let spawned = std::thread::Builder::new()
                .name("seccomp-listener".into())
                .stack_size(STACK)
                .spawn(move || {
                    me.serve_listener(fd);
                    me.live.fetch_sub(1, Ordering::SeqCst);
                });
            if spawned.is_err() {
                self.live.fetch_sub(1, Ordering::SeqCst);
            }
        }
    }
}

/// What the poll loop takes of the notifier.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Taken {
    /// The calls to tell the engine, in order
    pub calls: Vec<SeccompCall>,
    /// Stop the container now
    pub stop: bool,
}

/// The notifier of a container: its socket, and the threads that answer.
/// The threads end, and the socket is removed, when it is dropped.
pub struct Notifier {
    shared: Arc<Shared>,
    socket: PathBuf,
}

impl Notifier {
    /// Bind the socket of `cfg` (the file an earlier monitor left is
    /// replaced) and start the threads, which confine themselves first: a
    /// kernel that cannot confine them is an error.
    pub fn start(id: &str, cfg: &NotifierConfig) -> io::Result<Notifier> {
        if !is_notifier_socket(&cfg.state_dir, &cfg.socket) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{} is not a socket of a notifier", cfg.socket.display()),
            ));
        }
        match std::fs::remove_file(&cfg.socket) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        let listener = UnixListener::bind(&cfg.socket)?;
        let bound = Notifier {
            shared: Arc::new(Shared {
                id: id.to_string(),
                stop: cfg.stop,
                errnos: cfg.errnos.clone(),
                counts: Mutex::default(),
                queue: Mutex::default(),
                stop_now: AtomicBool::new(false),
                stopped: AtomicBool::new(false),
                own_pending: AtomicBool::new(false),
                live: AtomicUsize::new(0),
                wake: eventfd()?,
                end: eventfd()?,
            }),
            socket: cfg.socket.clone(),
        };
        let (ready_tx, ready_rx) = mpsc::channel();
        let shared = Arc::clone(&bound.shared);
        std::thread::Builder::new()
            .name("seccomp-notifier".into())
            .stack_size(STACK)
            .spawn(move || {
                let confined = super::confine::notifier_thread();
                let ok = confined.is_ok();
                let _ = ready_tx.send(confined);
                if ok {
                    shared.accept_all(listener);
                }
            })?;
        ready_rx
            .recv()
            .map_err(|_| io::Error::other("the thread of the seccomp notifier ended"))??;
        Ok(bound)
    }

    /// The runtime is about to create the container (each run): the next
    /// listener is its init's and is answered whatever the limit.
    pub fn expect_own(&self) {
        self.shared.own_pending.store(true, Ordering::SeqCst);
    }

    /// Readable when [`Notifier::take`] has something.
    pub fn fd(&self) -> BorrowedFd<'_> {
        self.shared.wake.as_fd()
    }

    /// What the threads told since the last call.
    pub fn take(&self) -> Taken {
        let mut count = [0u8; 8];
        let _ = rustix::io::read(&self.shared.wake, &mut count);
        let calls = self.shared.queue.locked().drain(..).collect();
        Taken {
            calls,
            stop: self.shared.stop_now.swap(false, Ordering::SeqCst),
        }
    }
}

impl Drop for Notifier {
    fn drop(&mut self) {
        let _ = rustix::io::write(&self.shared.end, &1u64.to_ne_bytes());
        let _ = std::fs::remove_file(&self.socket);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixStream;

    fn spec(profile: Value) -> Value {
        json!({"linux": {"seccomp": profile}})
    }

    #[test]
    fn what_a_profile_denies_with_an_error_is_notified_and_answered_with_that_error() {
        let mut s = spec(json!({
            "defaultAction": "SCMP_ACT_ERRNO", "defaultErrnoRet": 38,
            "syscalls": [
                {"names": ["read"], "action": "SCMP_ACT_ALLOW"},
                {"names": ["mount", "umount"], "action": "SCMP_ACT_ERRNO", "errnoRet": 1},
                {"names": ["ptrace"], "action": "SCMP_ACT_KILL"}]
        }));
        let errnos = rewrite(&mut s, "/run/x.sock").unwrap();
        let p = &s["linux"]["seccomp"];
        assert_eq!(p["defaultAction"], "SCMP_ACT_NOTIFY");
        assert!(p.get("defaultErrnoRet").is_none());
        assert_eq!(p["syscalls"][0]["action"], "SCMP_ACT_ALLOW");
        assert_eq!(p["syscalls"][1]["action"], "SCMP_ACT_NOTIFY");
        assert!(p["syscalls"][1].get("errnoRet").is_none());
        assert_eq!(p["syscalls"][2]["action"], "SCMP_ACT_KILL");
        assert_eq!(p["listenerPath"], "/run/x.sock");
        // a call a rule names has its error, any other the default one (a
        // Docker-style profile gives `clone3` ENOSYS so that its callers go
        // back to `clone`)
        assert_eq!((errnos.of("mount"), errnos.of("umount")), (1, 1));
        assert_eq!((errnos.of("clone3"), errnos.of("anything")), (38, 38));
        // a start again keeps them
        assert_eq!(rewrite(&mut s, "/run/y.sock").unwrap(), errnos);
        assert_eq!(s["linux"]["seccomp"]["listenerPath"], "/run/y.sock");
        // a profile that allows by default and denies a few: the few
        let mut s = spec(json!({
            "defaultAction": "SCMP_ACT_ALLOW",
            "syscalls": [{"names": ["mkdir"], "action": "SCMP_ACT_ERRNO"}]
        }));
        let errnos = rewrite(&mut s, "/s").unwrap();
        assert_eq!(errnos.of("mkdir"), EPERM);
        assert_eq!(s["linux"]["seccomp"]["defaultAction"], "SCMP_ACT_ALLOW");
        assert_eq!(
            s["linux"]["seccomp"]["syscalls"][0]["action"],
            "SCMP_ACT_NOTIFY"
        );
    }

    #[test]
    fn a_container_with_no_filter_cannot_have_a_notifier() {
        let mut s = json!({"linux": {}});
        assert!(rewrite(&mut s, "/s")
            .unwrap_err()
            .contains("seccomp profile"));
    }

    #[test]
    fn the_action_is_stop_or_nothing() {
        assert_eq!(action_of("stop").unwrap(), Action::Stop);
        assert_eq!(action_of("").unwrap(), Action::Log);
        assert!(action_of("kill").unwrap_err().contains("kill"));
    }

    #[test]
    fn only_the_sockets_of_the_notifiers_of_the_state_directory_are_ours() {
        let state = Path::new("/run/velarx");
        assert!(is_notifier_socket(
            state,
            Path::new("/run/velarx/sn-abc-0123.sock")
        ));
        for other in [
            "/home/u/profile.sock",
            "/run/velarx/containers.db",
            "/run/velarx/sn-abc",
            "/run/velarx/sub/sn-abc.sock",
            "/run/velarx/../sn-abc.sock",
            "sn-abc.sock",
        ] {
            assert!(!is_notifier_socket(state, Path::new(other)), "{other}");
        }
    }

    /// A configuration whose profile denies `mkdirat` with `EPERM` and
    /// anything else with `ENOSYS`.
    fn config(dir: &Path, stop: bool) -> NotifierConfig {
        let mut s = spec(json!({
            "defaultAction": "SCMP_ACT_ALLOW",
            "syscalls": [{"names": ["mkdirat"], "action": "SCMP_ACT_ERRNO", "errnoRet": 1}]
        }));
        let errnos = rewrite(&mut s, "/s").unwrap();
        let name = format!("sn-t-{}.sock", std::process::id());
        NotifierConfig {
            socket: dir.join(name),
            state_dir: dir.to_path_buf(),
            stop,
            errnos,
        }
    }

    fn shared(stop: bool) -> Shared {
        Shared {
            id: "c".into(),
            stop,
            errnos: Errnos::default(),
            counts: Mutex::default(),
            queue: Mutex::default(),
            stop_now: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
            own_pending: AtomicBool::new(false),
            live: AtomicUsize::new(0),
            wake: eventfd().unwrap(),
            end: eventfd().unwrap(),
        }
    }

    #[test]
    fn the_engine_hears_of_the_first_call_and_then_each_power_of_two() {
        let a = shared(false);
        let told: Vec<_> = (0..20)
            .map(|_| a.counted("mkdir"))
            .filter(|c| c.2)
            .map(|c| c.1)
            .collect();
        assert_eq!(told, [1, 2, 4, 8, 16]);
        // each call has its own count
        assert_eq!(a.counted("mount"), ("mount".into(), 1, true));
    }

    #[test]
    fn a_container_that_makes_calls_of_any_number_makes_no_more_than_so_many_counts() {
        let a = shared(false);
        for n in 0..MAX_NAMES * 3 {
            a.counted(&format!("syscall {n}"));
        }
        assert_eq!(a.counts.locked().len(), MAX_NAMES + 1);
        // the names that were counted go on, the others share a count
        assert_eq!(a.counted("syscall 0"), ("syscall 0".into(), 2, true));
        assert_eq!(a.counts.locked().len(), MAX_NAMES + 1);
        // the others are told under one name, with the count of that name
        let (name, times, _) = a.counted("syscall 99999");
        assert_eq!((name.as_str(), times), (OTHER, MAX_NAMES as u64 * 2 + 1));
    }

    #[test]
    fn the_queue_of_the_calls_to_tell_is_bounded_and_drops_what_does_not_fit() {
        let a = shared(false);
        for n in 0..QUEUE_MAX * 2 {
            a.tell(SeccompCall {
                call: "mkdir".into(),
                times: n as u64,
                pid: 1,
                stopped: false,
            });
        }
        assert_eq!(a.queue.locked().len(), QUEUE_MAX);
    }

    /// A thread of the container: it loads a filter that notifies `mkdirat`,
    /// sends the listener to the socket, calls `mkdirat` and says the error
    /// it got.
    fn container_call(socket: &Path, hold: mpsc::Receiver<()>) -> mpsc::Receiver<i32> {
        container_call_after(socket, hold, None)
    }

    /// [`container_call`], the call made once `barrier` (the other callers'
    /// too) is reached.
    fn container_call_after(
        socket: &Path,
        hold: mpsc::Receiver<()>,
        barrier: Option<Arc<std::sync::Barrier>>,
    ) -> mpsc::Receiver<i32> {
        let (tx, rx) = mpsc::channel();
        let socket = socket.to_path_buf();
        std::thread::spawn(move || {
            let listener = velarx_sys::seccomp_notify::notify_call(libc::SYS_mkdirat).unwrap();
            let stream = UnixStream::connect(&socket).unwrap();
            velarx_sys::scm::send(&stream, b"x", &[listener.as_fd()]).unwrap();
            drop(listener);
            if let Some(b) = barrier {
                b.wait();
            }
            let made = rustix::fs::mkdirat(
                rustix::fs::CWD,
                "/nonexistent/x",
                rustix::fs::Mode::from_raw_mode(0o755),
            );
            tx.send(made.err().map_or(0, |e| e.raw_os_error())).unwrap();
            // (the listener lives with the thread)
            let _ = hold.recv();
        });
        rx
    }

    /// Wait until the notifier has something to take.
    fn wait_for(notifier: &Notifier) {
        let fd = notifier.fd();
        let mut p = [rustix::event::PollFd::new(
            &fd,
            rustix::event::PollFlags::IN,
        )];
        assert_eq!(rustix::event::poll(&mut p, None).unwrap(), 1);
    }

    #[test]
    fn the_listener_of_the_container_and_of_its_execs_are_answered_with_the_error_of_the_profile() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = config(dir.path(), false);
        let notifier = Notifier::start("c", &cfg).unwrap();
        // a client that sends no listener is refused, and the next one is
        // answered
        let (nothing, _) = (UnixStream::connect(&cfg.socket).unwrap(), ());
        let file = std::fs::File::open("/dev/null").unwrap();
        velarx_sys::scm::send(&nothing, b"x", &[file.as_fd()]).unwrap();
        let (hold_tx, hold_rx) = mpsc::channel();
        let own = container_call(&cfg.socket, hold_rx);
        assert_eq!(
            own.recv_timeout(Duration::from_secs(10)).unwrap(),
            libc::EPERM
        );
        // an exec: another listener, the same answer, no engine in between
        let (exec_tx, exec_rx) = mpsc::channel();
        let exec = container_call(&cfg.socket, exec_rx);
        assert_eq!(
            exec.recv_timeout(Duration::from_secs(10)).unwrap(),
            libc::EPERM
        );
        // the engine is told the call, and the container is not stopped
        wait_for(&notifier);
        let taken = notifier.take();
        assert!(!taken.stop);
        assert_eq!(taken.calls[0].call, "mkdirat");
        assert_eq!((taken.calls[0].times, taken.calls[0].stopped), (1, false));
        drop((hold_tx, exec_tx));
        drop(notifier);
        // the socket goes with the notifier
        assert!(!cfg.socket.exists());
    }

    #[test]
    fn with_the_action_stop_the_first_call_stops_the_container_once() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = config(dir.path(), true);
        let notifier = Notifier::start("c", &cfg).unwrap();
        let (hold_tx, hold_rx) = mpsc::channel();
        let own = container_call(&cfg.socket, hold_rx);
        // (the call is answered all the same)
        assert_eq!(
            own.recv_timeout(Duration::from_secs(10)).unwrap(),
            libc::EPERM
        );
        wait_for(&notifier);
        let taken = notifier.take();
        assert!(taken.stop);
        assert_eq!(taken.calls.len(), 1);
        assert!(taken.calls[0].stopped);
        // the second call stops nothing more
        let (second_tx, second_rx) = mpsc::channel();
        let second = container_call(&cfg.socket, second_rx);
        assert_eq!(
            second.recv_timeout(Duration::from_secs(10)).unwrap(),
            libc::EPERM
        );
        let again = notifier.take();
        assert!(!again.stop);
        assert!(again.calls.iter().all(|c| !c.stopped));
        drop((hold_tx, second_tx));
    }

    #[test]
    fn a_socket_that_is_not_of_a_notifier_is_not_bound_nor_unlinked() {
        let dir = tempfile::tempdir().unwrap();
        let theirs = dir.path().join("their-file");
        std::fs::write(&theirs, b"x").unwrap();
        let mut cfg = config(dir.path(), false);
        cfg.socket = theirs.clone();
        assert!(Notifier::start("c", &cfg).is_err());
        assert!(theirs.exists());
        // (nor one of another directory)
        let other = tempfile::tempdir().unwrap();
        cfg.socket = other.path().join("sn-x.sock");
        assert!(Notifier::start("c", &cfg).is_err());
    }

    #[test]
    fn the_socket_an_earlier_monitor_left_is_made_again() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = config(dir.path(), false);
        // the file of a monitor that ended: nobody listens
        drop(UnixListener::bind(&cfg.socket).unwrap());
        assert!(UnixStream::connect(&cfg.socket).is_err());
        let notifier = Notifier::start("c", &cfg).unwrap();
        assert!(UnixStream::connect(&cfg.socket).is_ok());
        drop(notifier);
    }

    #[test]
    fn no_more_than_so_many_listeners_are_answered_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = config(dir.path(), false);
        let notifier = Notifier::start("c", &cfg).unwrap();
        let mut held = Vec::new();
        for _ in 0..MAX_LISTENERS {
            let (tx, rx) = mpsc::channel();
            let call = container_call(&cfg.socket, rx);
            assert_eq!(
                call.recv_timeout(Duration::from_secs(10)).unwrap(),
                libc::EPERM
            );
            held.push(tx);
        }
        // the one after them is refused: its listener is closed, and the
        // kernel answers its call with ENOSYS
        let (tx, rx) = mpsc::channel();
        let refused = container_call(&cfg.socket, rx);
        assert_eq!(
            refused.recv_timeout(Duration::from_secs(10)).unwrap(),
            libc::ENOSYS
        );
        // one ends: the next is answered
        held.pop();
        for _ in 0..50 {
            if notifier.shared.live.load(Ordering::SeqCst) < MAX_LISTENERS {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let (tx2, rx2) = mpsc::channel();
        let answered = container_call(&cfg.socket, rx2);
        assert_eq!(
            answered.recv_timeout(Duration::from_secs(10)).unwrap(),
            libc::EPERM
        );
        drop((tx, tx2, held));
    }

    #[test]
    fn the_listener_of_the_init_of_a_run_is_answered_whatever_the_limit() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = config(dir.path(), false);
        let notifier = Notifier::start("c", &cfg).unwrap();
        let mut held = Vec::new();
        for _ in 0..MAX_LISTENERS {
            let (tx, rx) = mpsc::channel();
            let call = container_call(&cfg.socket, rx);
            assert_eq!(
                call.recv_timeout(Duration::from_secs(10)).unwrap(),
                libc::EPERM
            );
            held.push(tx);
        }
        // (a run of the restart policy: the runtime is about to create the
        // container again, while the execs of the earlier run live)
        notifier.expect_own();
        let (tx, rx) = mpsc::channel();
        let own = container_call(&cfg.socket, rx);
        assert_eq!(
            own.recv_timeout(Duration::from_secs(10)).unwrap(),
            libc::EPERM
        );
        // and only that one
        let (tx2, rx2) = mpsc::channel();
        let exec = container_call(&cfg.socket, rx2);
        assert_eq!(
            exec.recv_timeout(Duration::from_secs(10)).unwrap(),
            libc::ENOSYS
        );
        drop((tx, tx2, held));
    }

    /// Listeners that make the same denied call at once: whichever call wins
    /// the stop is told as the one that stopped, whatever its count.
    #[test]
    fn the_call_that_wins_the_stop_is_told_whatever_its_count() {
        const CALLERS: usize = 6;
        let dir = tempfile::tempdir().unwrap();
        let cfg = config(dir.path(), true);
        let notifier = Notifier::start("c", &cfg).unwrap();
        let barrier = Arc::new(std::sync::Barrier::new(CALLERS));
        let mut holds = Vec::new();
        let calls: Vec<_> = (0..CALLERS)
            .map(|_| {
                let (tx, rx) = mpsc::channel();
                holds.push(tx);
                container_call_after(&cfg.socket, rx, Some(Arc::clone(&barrier)))
            })
            .collect();
        for c in calls {
            assert_eq!(
                c.recv_timeout(Duration::from_secs(10)).unwrap(),
                libc::EPERM
            );
        }
        let mut told = Vec::new();
        while told.iter().all(|c: &SeccompCall| !c.stopped) {
            wait_for(&notifier);
            told.extend(notifier.take().calls);
        }
        assert_eq!(told.iter().filter(|c| c.stopped).count(), 1);
        drop(holds);
    }
}
