// SPDX-License-Identifier: Apache-2.0
//! The seccomp notifier of a container (CRI-O's
//! `io.kubernetes.cri-o.seccompNotifierAction`): the system calls its
//! profile refuses with an error wait for the engine instead, which logs the
//! call, answers with the same error and, with the action `stop`, stops the
//! container and says which call did it.
//!
//! The profile of the container is rewritten when it starts: its `ERRNO`
//! actions become `SCMP_ACT_NOTIFY` (the default action too), with the
//! `listenerPath` of a socket the engine made; the OCI runtime sends it the
//! descriptor of the listener when it creates the container.  A thread of
//! the engine reads that descriptor until its last user is gone (the end of
//! the container).  An engine that ends while the container runs leaves it
//! with no one to answer: the kernel gives the calls of the container's own
//! processes `ENOSYS`, for the descriptor of their listener went with the
//! engine and cannot be had again.  The engine that starts makes the socket
//! of the profile again, at the same path, for the container is running: an
//! `exec` loads the profile anew and its listener is answered as before.

use super::*;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::UnixListener;
use std::sync::atomic::{AtomicUsize, Ordering};

/// The annotation of the request that asks for the notifier: `stop` or
/// empty (the calls are only logged).
pub use velarx_proto::request::SECCOMP_NOTIFIER_ACTION as ACTION_ANNOTATION;

/// The file of the bundle that says why the notifier stopped the container.
pub const MESSAGE_FILE: &str = "seccomp-notifier.message";

/// How long the runtime has to connect to the listener after the container
/// starts.
const CONNECT_WAIT: Duration = Duration::from_secs(120);

/// What the notifier does with a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Log it.
    Log,
    /// Log it and stop the container.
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
#[derive(Debug, Clone, PartialEq, Eq, Default)]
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

/// The error of the default action of a profile that names none.
const EPERM: i32 = 1;

/// The most listeners (the container's, and its `exec`s) answered at once.
const MAX_LISTENERS: usize = 32;

/// How long a client of the socket has to send its descriptor.
const SEND_WAIT: Duration = Duration::from_secs(5);

/// What is told the name of the first call.
type Stopped = Arc<Mutex<Option<Box<dyn FnOnce(String) + Send>>>>;

/// What answers the notifications of one container: the descriptor of a
/// listener is read until its last process is gone.  `stopped` is told the
/// name of the first call (with the action `stop`).
#[derive(Clone)]
struct Answering {
    action: Action,
    errnos: Errnos,
    id: String,
    stopped: Stopped,
    /// How many times each call was notified (the log has the first, and
    /// then each power of two)
    counts: Arc<Mutex<HashMap<String, u64>>>,
    /// The listeners being answered
    live: Arc<AtomicUsize>,
}

/// Whether the descriptor is the listener of seccomp (the file the kernel
/// makes for `SECCOMP_FILTER_FLAG_NEW_LISTENER`), whatever a client sent.
fn is_listener(fd: &impl AsFd) -> bool {
    use std::os::fd::AsRawFd;
    std::fs::read_link(format!("/proc/self/fd/{}", fd.as_fd().as_raw_fd()))
        .is_ok_and(|t| t.to_string_lossy() == "anon_inode:seccomp notify")
}

impl Answering {
    /// Count the call `name`; whether this one is logged.
    fn counted(&self, name: &str) -> Option<u64> {
        let mut counts = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        let n = counts.entry(name.to_string()).or_insert(0);
        *n += 1;
        n.is_power_of_two().then_some(*n)
    }

    fn run(&self, fd: std::os::fd::OwnedFd) {
        use rustix::event::{poll, PollFd, PollFlags};
        loop {
            let mut p = [PollFd::new(&fd, PollFlags::IN)];
            match poll(&mut p, None) {
                Ok(_) => {}
                Err(rustix::io::Errno::INTR) => continue,
                Err(_) => return,
            }
            let events = p[0].revents();
            if events.contains(PollFlags::IN) {
                let Ok(n) = velarx_sys::seccomp_notify::receive(fd.as_fd()) else {
                    continue;
                };
                let name = velarx_sys::seccomp_notify::syscall_name(n.data.arch, n.data.nr);
                if let Some(times) = self.counted(&name) {
                    warn!(
                        "seccomp notifier of {}: {name}, which the profile denies, has been called {times} time(s) (the last by the process {})",
                        self.id, n.pid
                    );
                }
                let _ = velarx_sys::seccomp_notify::deny(fd.as_fd(), n.id, self.errnos.of(&name));
                if self.action == Action::Stop {
                    let stopped = self
                        .stopped
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .take();
                    if let Some(stopped) = stopped {
                        stopped(name);
                    }
                }
            } else if events.intersects(PollFlags::HUP | PollFlags::ERR | PollFlags::NVAL) {
                return;
            }
        }
    }
}

/// The thread of one container: it accepts the connections of the runtime on
/// `listener` (one when it creates the container, one for each `exec`, which
/// loads the profile again) and has each descriptor answered by a thread of
/// its own.  It ends, and removes the socket, when the first descriptor, the
/// container's, is gone.  The socket has a name of this start alone, so an
/// earlier thread never removes the socket of a later one.
///
/// `first_end` is the write end of the pipe `ended_rx` reads, for a container
/// this engine started: the thread ends when the first descriptor, the
/// container's, is gone, and waits `CONNECT_WAIT` for it.  An engine that
/// adopts a running container has lost that descriptor: `first_end` is
/// `None` and `ended_rx` is a pidfd of the container's init, readable when
/// it ends.
fn serve(
    listener: UnixListener,
    socket: PathBuf,
    answering: Answering,
    ended_rx: OwnedFd,
    mut first_end: Option<Arc<OwnedFd>>,
) {
    use rustix::event::{poll, PollFd, PollFlags};
    let _ = listener.set_nonblocking(true);
    let me = rustix::process::geteuid().as_raw();
    loop {
        let wait = rustix::event::Timespec {
            tv_sec: CONNECT_WAIT.as_secs() as _,
            tv_nsec: 0,
        };
        let mut waiting = [
            PollFd::new(&listener, PollFlags::IN),
            PollFd::new(&ended_rx, PollFlags::IN),
        ];
        match poll(&mut waiting, first_end.is_some().then_some(&wait)) {
            Ok(0) => {
                warn!(
                    "seccomp notifier of {}: the runtime did not connect",
                    answering.id
                );
                break;
            }
            Ok(_) if waiting[1].revents().contains(PollFlags::IN) => break,
            Ok(_) => {}
            Err(rustix::io::Errno::INTR) => continue,
            Err(_) => break,
        }
        let Ok((stream, _)) = listener.accept() else {
            continue;
        };
        // (the runtime of the container runs as the engine's user or as
        // root: no other process sends a descriptor to answer)
        let peer = rustix::net::sockopt::socket_peercred(&stream).map(|c| c.uid.as_raw());
        if !matches!(peer, Ok(uid) if uid == 0 || uid == me) {
            warn!(
                "seccomp notifier of {}: a client of another user",
                answering.id
            );
            continue;
        }
        let received = (|| {
            stream.set_nonblocking(false)?;
            stream.set_read_timeout(Some(SEND_WAIT))?;
            let mut buf = [0u8; 4096];
            velarx_sys::scm::recv(stream.as_fd(), &mut buf, 1, rustix::net::RecvFlags::empty())
        })();
        let fd = match received.map(|r| r.fds.into_iter().next()) {
            Ok(Some(fd)) if is_listener(&fd) => fd,
            _ => {
                warn!(
                    "seccomp notifier of {}: no listener of seccomp from the runtime",
                    answering.id
                );
                continue;
            }
        };
        if answering.live.fetch_add(1, Ordering::SeqCst) >= MAX_LISTENERS && first_end.is_none() {
            answering.live.fetch_sub(1, Ordering::SeqCst);
            warn!(
                "seccomp notifier of {}: more than {MAX_LISTENERS} listeners",
                answering.id
            );
            continue;
        }
        let (answer, ended) = (answering.clone(), first_end.take());
        std::thread::spawn(move || {
            answer.run(fd);
            answer.live.fetch_sub(1, Ordering::SeqCst);
            if let Some(ended) = ended {
                let _ = rustix::io::write(&*ended, b"x");
            }
        });
    }
    let _ = std::fs::remove_file(&socket);
}

impl ContainerService {
    /// Make the container `id` notify, when its request asked for it: the
    /// profile of `bundle` is rewritten, the socket made, and the thread
    /// started.  The thread ends with the container.
    pub(super) fn prepare_notifier(
        self: &Arc<Self>,
        id: &str,
        bundle: &Path,
        config: &ContainerConfig,
    ) -> ContainerResult<()> {
        let Some(value) = config.options.annotations.get(ACTION_ANNOTATION) else {
            return Ok(());
        };
        let invalid = |m: String| ContainerError::InvalidArgument(m);
        let action = action_of(value).map_err(invalid)?;
        // (a name of this start alone)
        let mut unique = [0u8; 6];
        rustix::rand::getrandom(&mut unique, rustix::rand::GetRandomFlags::empty())
            .map_err(io::Error::from)?;
        let unique: String = unique.iter().map(|b| format!("{b:02x}")).collect();
        let socket = self
            .state_dir
            .join(format!("sn-{}-{unique}.sock", &id[..id.len().min(12)]));
        if socket.as_os_str().len() >= 100 {
            return Err(invalid(format!(
                "the path of the notifier's socket is too long: {}",
                socket.display()
            )));
        }
        let path = bundle.join("config.json");
        let mut spec: Value = serde_json::from_slice(&std::fs::read(&path)?)
            .map_err(|e| ContainerError::Io(io::Error::other(e)))?;
        let old = spec["linux"]["seccomp"]["listenerPath"]
            .as_str()
            .map(PathBuf::from);
        let errnos = rewrite(&mut spec, &socket.to_string_lossy()).map_err(invalid)?;
        let listener = UnixListener::bind(&socket)?;
        std::fs::write(
            &path,
            serde_json::to_vec(&spec).map_err(|e| ContainerError::Io(io::Error::other(e)))?,
        )?;
        // (the socket of an earlier start of this container, of an engine
        // that ended; a path of the profile that is not one of ours is the
        // user's)
        if let Some(old) = old.filter(|o| is_notifier_socket(&self.state_dir, o)) {
            let _ = std::fs::remove_file(old);
        }
        let _ = std::fs::remove_file(bundle.join(MESSAGE_FILE));
        let answering = self.answering(id, bundle, action, errnos);
        let (ended_rx, ended_tx) = rustix::pipe::pipe().map_err(io::Error::from)?;
        std::thread::spawn(move || {
            serve(
                listener,
                socket,
                answering,
                ended_rx,
                Some(Arc::new(ended_tx)),
            )
        });
        Ok(())
    }

    /// What answers the notifications of the container `id`; with the
    /// action `stop` the container is stopped at the first call, and the
    /// bundle says why.
    fn answering(
        self: &Arc<Self>,
        id: &str,
        bundle: &Path,
        action: Action,
        errnos: Errnos,
    ) -> Answering {
        let (svc, handle) = (Arc::clone(self), tokio::runtime::Handle::current());
        let (container, message) = (id.to_string(), bundle.join(MESSAGE_FILE));
        let stopped: Box<dyn FnOnce(String) + Send> = Box::new(move |syscall| {
            let text = format!(
                "seccomp notifier: the container called {syscall}, which its profile denies, and was stopped"
            );
            if let Err(e) = std::fs::write(&message, &text) {
                warn!("cannot write {}: {e}", message.display());
            }
            handle.spawn(async move {
                if let Err(e) = svc.stop_with(&container, Some(0)).await {
                    warn!("seccomp notifier: cannot stop {container}: {e}");
                }
            });
        });
        Answering {
            action,
            errnos,
            id: id.to_string(),
            stopped: Arc::new(Mutex::new(Some(stopped))),
            counts: Arc::default(),
            live: Arc::default(),
        }
    }

    /// The engine starts and the container, whose init is `pid`, runs
    /// with a notifier: the socket its profile names is made again (the
    /// engine that made it is gone), so that the `exec`s, which load the
    /// profile anew, find someone to answer.  The container's own listener
    /// went with that engine: its calls get `ENOSYS` until it starts again.
    /// The thread ends with the init, which it watches through a pidfd, not
    /// through the notices of the engine (a notice can be lost).
    pub(super) async fn adopt_notifier(
        self: &Arc<Self>,
        container: &ContainerRecord,
        pid: Option<i32>,
    ) -> ContainerResult<()> {
        // (the most containers have none: the annotation is looked for in
        // the text of the configuration, before it is read)
        let Some(pid) = pid.filter(|_| container.config.contains(ACTION_ANNOTATION)) else {
            return Ok(());
        };
        let (svc, container) = (Arc::clone(self), container.clone());
        tokio::task::spawn_blocking(move || svc.adopt_notifier_blocking(&container, pid))
            .await
            .map_err(|e| ContainerError::Io(io::Error::other(e)))?
    }

    fn adopt_notifier_blocking(
        self: &Arc<Self>,
        container: &ContainerRecord,
        pid: i32,
    ) -> ContainerResult<()> {
        let config = crate::services::container::stored_config(container)?;
        let Some(value) = config.options.annotations.get(ACTION_ANNOTATION) else {
            return Ok(());
        };
        let action = action_of(value).map_err(ContainerError::InvalidArgument)?;
        let bundle = self.bundle_dir(&container.id);
        let spec: Value = serde_json::from_slice(&std::fs::read(bundle.join("config.json"))?)
            .map_err(|e| ContainerError::Io(io::Error::other(e)))?;
        let seccomp = &spec["linux"]["seccomp"];
        let (Some(socket), Some(errnos)) = (
            seccomp["listenerPath"].as_str().map(PathBuf::from),
            seccomp["listenerMetadata"]
                .as_str()
                .and_then(Errnos::from_metadata),
        ) else {
            return Ok(());
        };
        let init = velarx_sys::pidfd::open(pid)?;
        let listener = bind_again(&self.state_dir, &socket)?;
        let answering = self.answering(&container.id, &bundle, action, errnos);
        std::thread::spawn(move || serve(listener, socket, answering, init, None));
        Ok(())
    }
}

/// Whether `path` is a socket of a notifier: a file `sn-*.sock` of the
/// engine's state directory.  What the profile of a container names is not
/// that when the container's author wrote it.
fn is_notifier_socket(state_dir: &Path, path: &Path) -> bool {
    path.parent() == Some(state_dir)
        && path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("sn-") && n.ends_with(".sock"))
}

/// Listen on `socket`, whose file an earlier engine may have left.
fn bind_again(state_dir: &Path, socket: &Path) -> io::Result<UnixListener> {
    if !is_notifier_socket(state_dir, socket) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} is not a socket of a notifier", socket.display()),
        ));
    }
    match std::fs::remove_file(socket) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    UnixListener::bind(socket)
}

#[cfg(test)]
mod tests {
    use super::*;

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

    fn answering() -> Answering {
        Answering {
            action: Action::Log,
            errnos: Errnos::default(),
            id: "c".into(),
            stopped: Arc::default(),
            counts: Arc::default(),
            live: Arc::default(),
        }
    }

    #[test]
    fn the_log_has_the_first_call_and_then_each_power_of_two() {
        let a = answering();
        let logged: Vec<_> = (0..20).filter_map(|_| a.counted("mkdir")).collect();
        assert_eq!(logged, [1, 2, 4, 8, 16]);
        // each call has its own count
        assert_eq!(a.counted("mount"), Some(1));
    }

    #[test]
    fn the_socket_an_earlier_engine_left_is_made_again_and_ends_with_the_init() {
        use std::os::unix::net::UnixStream;
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("sn-c.sock");
        // the file of an engine that ended: nobody listens
        drop(UnixListener::bind(&socket).unwrap());
        assert!(UnixStream::connect(&socket).is_err());
        let listener = bind_again(dir.path(), &socket).unwrap();
        // the init of the container
        let mut init = std::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .unwrap();
        let pidfd = velarx_sys::pidfd::open(init.id() as i32).unwrap();
        let path = socket.clone();
        let thread = std::thread::spawn(move || serve(listener, path, answering(), pidfd, None));
        // an `exec` connects, and sends no listener: it is refused, the
        // thread stays
        drop(UnixStream::connect(&socket).unwrap());
        std::thread::sleep(Duration::from_millis(200));
        assert!(!thread.is_finished());
        // the init ends, whatever the notices of the engine did
        init.kill().unwrap();
        init.wait().unwrap();
        thread.join().unwrap();
        assert!(!socket.exists());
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
        // a path that is not ours is not unlinked
        let dir = tempfile::tempdir().unwrap();
        let theirs = dir.path().join("their-file");
        std::fs::write(&theirs, b"x").unwrap();
        let state = dir.path().join("state");
        assert!(bind_again(&state, &theirs).is_err());
        assert!(theirs.exists());
    }

    #[test]
    fn only_a_listener_of_seccomp_is_answered() {
        let f = std::fs::File::open("/dev/null").unwrap();
        assert!(!is_listener(&f));
    }
}
