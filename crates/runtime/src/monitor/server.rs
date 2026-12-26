// SPDX-License-Identifier: Apache-2.0
//! The monitor process: one per container, from the creation of the
//! container by the OCI runtime to the recording of its exit.
//!
//! It is a single threaded poll loop.  The monitor is the subreaper of its
//! container: the init of the container is its child once `crun create`
//! returns (a pid file that names a process that is not is refused), so its
//! pid cannot be reused while it is not reaped, and it is followed and
//! signalled only through its pidfd: the exit is a poll event, the status
//! comes from `waitid(P_PIDFD)`, and no timer runs for it.  It owns the
//! container's stdio (pipes or the terminal), writes the log, serves the
//! `attach` socket and tells the daemon what happens.

use std::collections::VecDeque;
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags};
use rustix::fs::{Mode, OFlags};
use rustix::net::{self, AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
use rustix::process::Pid;

use super::clients::{Client, Kind, Pipes};
use super::config::{LogDriver, MonitorConfig};
use super::exec::{ExecSession, Reason, Which};
use super::journal::JournalWriter;
use super::notify::{self, SdNotify};
use super::oom::OomWatch;
use super::settle::Settler;
pub use entry::{main, run_in_process, Launch};
pub(in crate::monitor) use fds::open_monitor_log;
use fds::*;
use logger::{open_logger, Logger};
use oci::*;
use velarx_monitor_core::{Phase, Removal};
use velarx_proto::health::OnFailure;
use velarx_wire::monitor::health::{StartupOutcome, Tracker};
use velarx_wire::monitor::iface::{
    self, error, AttachReply, Call, CoreStatusReply, Empty, EventRecord, ExecExit, ExecReason,
    ExecReply, HealthReply, Info, Reason as ErrorReason, Refusal, Request, SessionPhase,
    StartReply, StatusReply, StopReply, Subscribed,
};
use velarx_wire::monitor::logfmt::{self, LogWriter, Stream};
use velarx_wire::monitor::proto::{
    self, Attach, CoreState, CoreStatus, Event, ExecRequest, ExitInfo, RunState, Status,
};
use velarx_wire::monitor::sys;
use velarx_wire::varlink::{encode_error, encode_reply, Method};

mod buildhold;
mod entry;
mod execs;
mod exit;
mod fds;
mod health;
mod lifecycle;
mod logger;
mod oci;
mod rpc;
mod streams;

/// What one read of the container's output takes.
const READ_CHUNK: usize = 64 * 1024;

/// Queued bytes toward a client above which the container's output is not
/// read until the client catches up.
const HIGH_WATER: usize = 256 * 1024;
/// Queued bytes after which a client is dropped.
const MAX_CLIENT_QUEUE: usize = 4 * 1024 * 1024;
const MAX_CLIENTS: usize = 128;
/// A connection that has not said what it wants.
const HELLO_LIMIT: Duration = Duration::from_secs(10);
/// How long a connection stays open, its input dropped, after the last
/// packet was sent to it: a close with a packet of the client unread resets
/// the connection and the reset comes before what was sent.
const CLOSE_LINGER: Duration = Duration::from_secs(5);
/// Bytes of input waiting for the container.
const STDIN_LIMIT: usize = 256 * 1024;
/// The most of the output of a health check that is kept.
const HEALTH_OUTPUT: usize = 4096;
/// The spec of the restarts, in the run directory.
const RESTART_SPEC: &str = "restart.json";
/// The bundle of the restarts for a runtime that takes no `create --config`
/// (runc, youki): the restart spec as its `config.json`, the root file
/// system by its absolute path.
const RESTART_BUNDLE: &str = "restart-bundle";
/// How long after a thaw that failed the runtime is asked again.
const THAW_RETRY: Duration = Duration::from_secs(1);
/// A runtime command that does not return in this time is killed.
const RUNTIME_TIMEOUT: Duration = Duration::from_secs(120);

/// The start time asked of the service manager while the container is not
/// healthy yet, in microseconds; asked again at half of it.
const EXTEND_USEC: u64 = 60_000_000;

/// The pidfd of the container's init (-1: none), for the panic hook.
static CONTAINER_PIDFD: AtomicI32 = AtomicI32::new(-1);

/// When the next health check of an interval runs: none for 0 (podman's
/// `--health-interval=disable`: only `healthcheck run` checks).
fn after_interval(interval: Option<Duration>) -> Option<Instant> {
    interval.map(after)
}

fn now() -> Instant {
    Instant::now()
}

/// `d` from now; a `d` too large for an `Instant` (a limit of u64 seconds)
/// is some thirty years, as it is for tokio: no limit that is reached.
pub(super) fn after(d: Duration) -> Instant {
    plus(now(), d)
}

/// `at` and `d`, with the limit of [`after`].
fn plus(at: Instant, d: Duration) -> Instant {
    at.checked_add(d)
        .unwrap_or_else(|| at + Duration::from_secs(86400 * 365 * 30))
}

/// Milliseconds from `at` to `deadline` (none: no deadline).
fn until(deadline: Option<Instant>, at: Instant) -> Option<i64> {
    deadline.map(|d| millis(d.saturating_duration_since(at)))
}

/// Milliseconds from `since` to `at`.
fn elapsed_ms(since: Instant, at: Instant) -> i64 {
    millis(at.saturating_duration_since(since))
}

/// `d` in milliseconds, for monitor-core.
fn millis(d: Duration) -> i64 {
    i64::try_from(d.as_millis()).unwrap_or(i64::MAX)
}

/// The state of the container as monitor-core knows it.
fn phase(state: RunState) -> Phase {
    match state {
        RunState::Created => Phase::Created,
        RunState::Running => Phase::Running,
        RunState::Paused => Phase::Paused,
        RunState::Stopping => Phase::Stopping,
        RunState::Exited => Phase::Exited,
        RunState::Removing => Phase::Removing,
        RunState::Removed => Phase::Removed,
    }
}

/// The inverse of `phase`.
fn run_state_of(phase: Phase) -> RunState {
    match phase {
        Phase::Created => RunState::Created,
        Phase::Running => RunState::Running,
        Phase::Paused => RunState::Paused,
        Phase::Stopping => RunState::Stopping,
        Phase::Exited => RunState::Exited,
        Phase::Removing => RunState::Removing,
        Phase::Removed => RunState::Removed,
    }
}

/// The first 12 characters of an id (a corrupted one need not be ASCII).
fn short_id(id: &str) -> String {
    id.chars().take(12).collect()
}

/// `left` as the timeout of `poll(2)`: milliseconds, at most `i32::MAX`
/// (a negative one would wait without end).
fn poll_ms(left: Duration) -> i32 {
    velarx_monitor_core::poll_ms(millis(left)) as i32
}

/// An error reply of the interface.
fn error_reply(name: &str, reason: impl Into<String>) -> Vec<u8> {
    encode_error(
        name,
        &ErrorReason {
            reason: reason.into(),
        },
    )
}

struct Init {
    pid: i32,
    pidfd: OwnedFd,
}

/// What a poll descriptor stands for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Src {
    Signal,
    Listener,
    Init,
    Out,
    Err,
    /// The terminal: output, and input when there is some waiting.
    Pty,
    /// The pipe to the container's stdin.
    Stdin,
    /// The connection of a client.
    Client(u64),
    /// The pipes of a client's streams, with bytes waiting for it.
    ClientOut(u64),
    /// The pipe of a client's input.
    ClientIn(u64),
    Oom,
    /// The build the container is a step of ended.
    BuildGone,
    Notify,
    /// The seccomp notifier has calls to tell or a container to stop.
    Seccomp,
    /// A job thread that records or releases reported.
    Settle,
    ExecChild(u64),
    ExecOut(u64),
    ExecErr(u64),
    ExecPty(u64),
    ExecIn(u64),
    ExecConsole(u64),
}

#[derive(Default)]
struct PollSet<'a> {
    srcs: Vec<Src>,
    fds: Vec<PollFd<'a>>,
}

impl<'a> PollSet<'a> {
    fn add(&mut self, src: Src, fd: BorrowedFd<'a>, flags: PollFlags) {
        self.srcs.push(src);
        self.fds.push(PollFd::from_borrowed_fd(fd, flags));
    }

    /// The sources that are ready, and how.
    fn wait(mut self, timeout_ms: i32) -> io::Result<Vec<(Src, PollFlags)>> {
        if proto::poll(&mut self.fds, timeout_ms)? == 0 {
            return Ok(Vec::new());
        }
        Ok(self
            .srcs
            .into_iter()
            .zip(self.fds.iter().map(|f| f.revents()))
            .filter(|(_, r)| !r.is_empty())
            .collect())
    }
}

/// The exit of the init of a run.
#[derive(Clone, Copy)]
struct Exited {
    code: i32,
    /// Waiting for the end of its output until then (none: not any more).
    drain_until: Option<Instant>,
}

/// The exit of a run that is followed by a restart, and when it happens.
struct PendingRestart {
    exit: ExitInfo,
    at: Instant,
}

/// A health check in the container: the id of the exec session that runs
/// it, and when it began.
struct HealthRun {
    session: u64,
    started_ns: i64,
}

pub struct Monitor {
    cfg: MonitorConfig,
    dir: OwnedFd,
    dir_path: PathBuf,
    signals: sys::SignalGuard,
    listener: OwnedFd,
    clients: Vec<Client>,
    next_id: u64,

    state: RunState,
    init: Option<Init>,
    started_ns: Option<i64>,
    /// When the run started, by the clock that does not step: how long it
    /// ran decides whether its restarts are counted again
    started_at: Option<Instant>,
    exit: Option<ExitInfo>,
    /// Waiting for a client with `Attach::start` until then.
    pending_start: Option<Instant>,
    stop_requested: bool,

    out_r: Option<OwnedFd>,
    err_r: Option<OwnedFd>,
    pty: Option<OwnedFd>,
    stdin_w: Option<OwnedFd>,
    stdin_buf: VecDeque<u8>,
    /// Close the stdin of the container once the buffer is written.
    stdin_close: bool,
    logger: Logger,

    /// The init exited (none while it runs).
    exited: Option<Exited>,
    /// The exit is final.
    done: bool,
    /// The root file system bound where the runtime reaches it (unbound
    /// before the root file system is unmounted).
    public_root: Option<super::image::PublicRoot>,
    /// The sockets that hold the published host ports.
    held_ports: Vec<OwnedFd>,
    /// What the container gets as its descriptors 3, 4, ... at each create.
    preserved: Vec<OwnedFd>,
    /// The root file system this monitor serves, unmounted when it ends.
    rootfs: Option<super::image::Rootfs>,
    /// Records what happens to the container and releases it, by threads of
    /// the monitor.
    settler: Settler,
    /// The runtime was told to forget the container (the end of it).
    runtime_deleted: bool,
    /// The monitor was signalled, or told, to stop the container (not by a
    /// failed health check).
    asked_to_stop: bool,
    stall_limit: Duration,
    execs: Vec<ExecSession>,
    exec_seq: u64,
    oom_watch: Option<OomWatch>,
    /// The end of the build the container is a step of
    build_hold: Option<buildhold::BuildHoldWatch>,
    oom: bool,
    /// Where the container sends its sd_notify messages.
    notify_sock: Option<OwnedFd>,
    /// The seccomp notifier of the container, made at its first creation
    /// and kept for as long as the container lives.
    notifier: Option<super::notifier::Notifier>,
    ready_sent: bool,
    /// The socket of the service manager this monitor was started under.
    notify_target: Option<String>,
    /// When to ask the service manager for more start time again.
    extend_next: Option<Instant>,
    tracker: Option<Tracker>,
    health_next: Option<Instant>,
    /// A check came due, or was asked for, while the container was frozen.
    health_due: bool,
    /// The check that is running.
    health_run: Option<HealthRun>,
    /// Clients waiting for the result of a check they asked for.
    health_waiters: Vec<u64>,
    /// Clients of `Stop` and `Wait`, answered once the exit is recorded.
    stop_waiters: Vec<u64>,
    wait_waiters: Vec<u64>,
    /// The clients of `Remove`, answered once the container is removed
    remove_waiters: Vec<u64>,
    /// A container that never ran goes (`Remove` while created): its end is
    /// the removal, there is no exit to settle
    removing_created: bool,
    /// What the exit for good came to, told to the clients
    settled_told: Option<proto::Settled>,
    /// SIGKILL was needed to stop the container.
    killed: bool,
    /// The runtime froze the container.
    paused: bool,
    /// The client whose connection the pause lasts as long as (`held`).
    pause_holder: Option<u64>,
    /// When the thaw of a pause whose holder is gone is tried again: the
    /// runtime failed.
    thaw_again: Option<Instant>,
    /// The stops and removals that came while a client holds a pause, with
    /// the client that asked: they are done once it ended.
    deferred: Vec<(u64, Call)>,
    /// What happens at the exit for good.
    plan: proto::ExitPlan,
    health_restart: bool,
    /// When a container that was asked to stop by a failing health check is
    /// killed.
    stop_kill_at: Option<Instant>,
    /// The lock that tells the monitor lives, held until it ends.
    _identity: File,
    /// When a container with a time limit is killed.
    run_deadline: Option<Instant>,
    timed_out: bool,
    /// A zombie that is not ours to reap was in the way: look again.
    reap_pending: bool,
    /// The restarts made by the restart policy.
    restarts: super::restart::Restarts,
    /// The exit of a run that is followed by a restart.
    restart: Option<PendingRestart>,
    /// The run was started by the restart policy.
    restarted: bool,
    /// The namespaces of the first run, joined by the next ones.
    pinned: super::restart::Pinned,
    /// The network namespace of the container, held for the life of the
    /// monitor: the descriptor the engine made it with and passed on
    /// (`MonitorConfig::netns_fd`), else the one of the process of the
    /// first run, which the runtime made.  The runtime joins it by
    /// the path of this descriptor in the monitor, and the monitor is
    /// given it to take the network down.
    netns: Option<Arc<OwnedFd>>,
    /// The directory of the file of the health results (`<id>-healthcheck.log`),
    /// when the check writes one: the engine's descriptor, replaced by
    /// `Update`.
    health_log_dir: Option<OwnedFd>,
    /// The rootless namespace of the bridge networks, held open for life:
    /// it lives as long as a container is on a bridge, and is found
    /// through this descriptor when its holder is gone.
    _bridge_netns: Option<OwnedFd>,
    /// The other namespaces of the pod, held for life: their kinds are
    /// `MonitorConfig::pod_ns`.
    pod_ns: Vec<OwnedFd>,
    /// The `/dev/shm` of the container, a detached tmpfs held until it
    /// exits for good: a clone of it is mounted for the runtime only
    /// (`HeldShm`), which the spec binds.
    shm: Option<OwnedFd>,
    /// The spec of the runs after the first: the bundle's, with the pinned
    /// namespaces.
    restart_spec: Option<PathBuf>,
    /// The process of the spec the run was created with: what an exec runs
    /// on (an update of the bundle's spec is for the next start).
    run_process: Option<serde_json::Value>,
    /// The checkpoint to restore at the first creation (`Create(restore)`):
    /// what it asks, and its directory of images.
    restore: Option<(velarx_wire::monitor::proto::RestoreRequest, OwnedFd)>,
    /// CRIU ended the container on a checkpoint.
    checkpointed: bool,
    /// Run in the process that runs the container (`run --no-monitor`).
    in_process: bool,
    /// Where the first call of the boot connection, `Create`, is.
    created: Created,
    /// The container was restored: it runs, and its start is told once
    /// `Create` is answered.
    restored: bool,
}

/// Where `Create` is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Created {
    /// Not called yet: the monitor serves only the boot connection.
    Waiting,
    /// The container is made.
    Done,
    /// It could not be made: the monitor ends once it answered.
    Failed,
}

pub(super) fn set_nonblocking(fd: &OwnedFd) -> io::Result<()> {
    rustix::fs::fcntl_setfl(fd, OFlags::NONBLOCK).map_err(io::Error::from)
}

pub(super) fn diag(msg: &str) {
    let _ = writeln!(
        io::stderr(),
        "{} {}",
        logfmt::format_rfc3339_ns(logfmt::now_ns()),
        msg
    );
}

/// What the commands of an in-process monitor get besides the environment
/// of the process (the process is the engine's: its own environment is
/// not changed).
static CHILD_ENV: std::sync::OnceLock<Vec<(String, String)>> = std::sync::OnceLock::new();

/// A command of the monitor (the runtime, the hooks, pasta): it sees
/// neither the service manager of the process that started the monitor nor
/// the scope the monitor was asked to enter, which are the monitor's alone.
/// It is started by [`spawn_child`] (an exec sets the limit itself).
pub(super) fn child_command(program: impl AsRef<std::ffi::OsStr>) -> Command {
    let mut cmd = Command::new(program);
    cmd.env_remove("NOTIFY_SOCKET")
        .env_remove(velarx_base::spawn::SCOPE_ENV);
    for (k, v) in CHILD_ENV.get().into_iter().flatten() {
        if k != "NOTIFY_SOCKET" {
            cmd.env(k, v);
        }
    }
    cmd
}

/// Run the monitor of the run directory `dir_path` until it is done; the
/// exit status of its process.
/// Start a command of [`child_command`] with the soft limit of open files
/// the engine's user gave (`MonitorConfig::open_files`), not the raised one
/// of the monitor: the spec's rlimits are the runtime's to apply.  The limit
/// is set last in the child, after the descriptors are placed (the low ones
/// of a monitor that holds many published ports are all in use).
pub(super) fn spawn_child(
    cmd: &mut Command,
    cfg: &MonitorConfig,
) -> io::Result<std::process::Child> {
    velarx_base::hardening::restore_open_files(cmd, cfg.open_files);
    cmd.spawn()
}

pub(super) fn pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).map_err(io::Error::from)
}

impl Monitor {
    /// `MAINPID=` of this monitor for the unit's manager: none in process,
    /// where the main process of the unit stays the one it started.
    fn main_pid_line(&self) -> String {
        if self.in_process {
            String::new()
        } else {
            format!("MAINPID={}\n", std::process::id())
        }
    }

    /// The container runs: it started and its init did not exit.
    fn running(&self) -> bool {
        self.state == RunState::Running && self.exited.is_none()
    }

    fn event_loop(&mut self) {
        while !self.done {
            let timeout = self.next_timeout();
            let ready = match self.poll(timeout) {
                Ok(r) => r,
                Err(e) => {
                    diag(&format!("poll: {e}"));
                    break;
                }
            };
            for (src, flags) in ready {
                self.dispatch(src, flags);
            }
            self.tick();
            self.detach_abandoned_execs();
            self.clients.retain(|c| !c.gone);
            self.end_abandoned_pause();
            self.do_deferred();
        }
    }

    fn next_timeout(&self) -> i32 {
        let at = now();
        let mut soonest = None;
        let mut want = |left: Option<i64>| soonest = velarx_monitor_core::soonest(soonest, left);
        want(until(self.pending_start, at));
        want(until(self.exited.and_then(|e| e.drain_until), at));
        want(until(self.run_deadline, at));
        want(until(self.health_next, at));
        want(until(self.thaw_again, at));
        want(until(self.extend_next, at));
        want(until(self.stop_kill_at, at));
        want(until(self.restart.as_ref().map(|r| r.at), at));
        want(until(self.settler.exit_deadline(), at));
        for e in &self.execs {
            want(until(e.deadline, at));
            want(until(e.kill_runtime_at(), at));
            want(until(e.drain_until(), at));
        }
        for c in &self.clients {
            let left = |since: Instant, limit: Duration| {
                Some(velarx_monitor_core::time_left(
                    elapsed_ms(since, at),
                    millis(limit),
                ))
            };
            if self.idle_limited(c) {
                want(left(c.since, HELLO_LIMIT));
            }
            want(c.stalled.and_then(|s| left(s, self.stall_limit)));
            want(c.closing.and_then(|s| left(s, CLOSE_LINGER)));
        }
        // (at most i32::MAX, proved in monitor-core)
        velarx_monitor_core::poll_timeout(soonest) as i32
    }

    fn backpressure(&self) -> bool {
        self.clients.iter().any(|c| {
            velarx_monitor_core::holds_output(
                matches!(c.kind, Kind::Attach(_)),
                c.data_queued(),
                HIGH_WATER,
            )
        })
    }

    /// A connection that has nothing going on: it goes after
    /// [`HELLO_LIMIT`] without a call.
    fn idle_limited(&self, c: &Client) -> bool {
        let waiting = self.health_waiters.contains(&c.id)
            || self.stop_waiters.contains(&c.id)
            || self.wait_waiters.contains(&c.id)
            || self.remove_waiters.contains(&c.id)
            || self.pause_holder == Some(c.id)
            || self.deferred.iter().any(|(id, _)| *id == c.id);
        velarx_monitor_core::idle_limited(
            matches!(c.kind, Kind::Fresh),
            c.stream,
            c.replies_pending(),
            c.closing.is_some(),
            waiting,
        )
    }

    fn poll(&mut self, timeout: i32) -> io::Result<Vec<(Src, PollFlags)>> {
        let mut set = PollSet::default();
        if let Some(fd) = self.signals.fd() {
            set.add(Src::Signal, fd, PollFlags::IN);
        }
        set.add(Src::Listener, self.listener.as_fd(), PollFlags::IN);
        if let (Some(i), None) = (&self.init, self.exited) {
            set.add(Src::Init, i.pidfd.as_fd(), PollFlags::IN);
        }
        // (the output of a container that exited is read whatever its
        // clients hold: what its pipes have left is all there is, and the
        // drain's time runs)
        let blocked =
            !velarx_monitor_core::reads_output(self.backpressure(), self.exited.is_some());
        if !blocked {
            if let Some(fd) = &self.out_r {
                set.add(Src::Out, fd.as_fd(), PollFlags::IN);
            }
            if let Some(fd) = &self.err_r {
                set.add(Src::Err, fd.as_fd(), PollFlags::IN);
            }
        }
        if let Some(fd) = &self.pty {
            let mut flags = PollFlags::empty();
            if !blocked {
                flags |= PollFlags::IN;
            }
            if !self.stdin_buf.is_empty() {
                flags |= PollFlags::OUT;
            }
            if !flags.is_empty() {
                set.add(Src::Pty, fd.as_fd(), flags);
            }
        }
        if let Some(fd) = &self.stdin_w {
            if !self.stdin_buf.is_empty() {
                set.add(Src::Stdin, fd.as_fd(), PollFlags::OUT);
            }
        }
        if let Some(fd) = self.oom_watch.as_ref().and_then(|w| w.fd()) {
            set.add(Src::Oom, fd, PollFlags::PRI);
        }
        if let Some(w) = &self.build_hold {
            set.add(Src::BuildGone, w.fd(), PollFlags::IN);
        }
        if let Some(fd) = &self.notify_sock {
            set.add(Src::Notify, fd.as_fd(), PollFlags::IN);
        }
        if let Some(n) = &self.notifier {
            set.add(Src::Seccomp, n.fd(), PollFlags::IN);
        }
        if self.settler.enabled() {
            set.add(Src::Settle, self.settler.fd(), PollFlags::IN);
        }
        for e in &self.execs {
            let blocked = self.clients.iter().any(|c| {
                c.id == e.client
                    && velarx_monitor_core::holds_output(
                        e.status().is_none(),
                        c.data_queued(),
                        HIGH_WATER,
                    )
            });
            set.add(Src::ExecChild(e.client), e.pidfd(), PollFlags::IN);
            if let Some((l, _)) = &e.console {
                set.add(Src::ExecConsole(e.client), l.as_fd(), PollFlags::IN);
            }
            if !blocked {
                if let Some(fd) = &e.out_r {
                    set.add(Src::ExecOut(e.client), fd.as_fd(), PollFlags::IN);
                }
                if let Some(fd) = e.err_r.as_ref().filter(|_| !e.holds_stderr()) {
                    set.add(Src::ExecErr(e.client), fd.as_fd(), PollFlags::IN);
                }
            }
            if let Some(fd) = &e.pty {
                let mut flags = PollFlags::empty();
                if !blocked {
                    flags |= PollFlags::IN;
                }
                if e.wants_input() {
                    flags |= PollFlags::OUT;
                }
                if !flags.is_empty() {
                    set.add(Src::ExecPty(e.client), fd.as_fd(), flags);
                }
            }
            if let Some(fd) = e.stdin_fd() {
                if e.wants_input() {
                    set.add(Src::ExecIn(e.client), fd, PollFlags::OUT);
                }
            }
        }
        let stdin_full = self.stdin_buf.len() >= STDIN_LIMIT;
        for c in &self.clients {
            let mut flags = PollFlags::empty();
            if c.wants_calls() {
                flags |= PollFlags::IN;
            }
            if c.replies_pending() {
                flags |= PollFlags::OUT;
            }
            if !flags.is_empty() {
                set.add(Src::Client(c.id), c.conn(), flags);
            }
            for stream in [Stream::Stdout, Stream::Stderr] {
                if let Some(fd) = c.pending_sink(stream) {
                    set.add(Src::ClientOut(c.id), fd, PollFlags::OUT);
                }
            }
            if let Some(fd) = &c.input {
                let full = match c.kind {
                    Kind::Exec => self
                        .execs
                        .iter()
                        .any(|e| e.client == c.id && e.input_full()),
                    _ => stdin_full,
                };
                if !full {
                    set.add(Src::ClientIn(c.id), fd.as_fd(), PollFlags::IN);
                }
            }
        }
        set.wait(timeout)
    }

    fn dispatch(&mut self, src: Src, flags: PollFlags) {
        match src {
            Src::Signal => self.handle_signals(),
            Src::Listener => self.accept_clients(),
            Src::Init => self.handle_init_exit(),
            Src::Out => self.read_output(Stream::Stdout, true),
            Src::Err => self.read_output(Stream::Stderr, true),
            Src::Pty => {
                if flags.intersects(PollFlags::IN | PollFlags::HUP | PollFlags::ERR) {
                    self.read_output(Stream::Stdout, false);
                }
                if flags.contains(PollFlags::OUT) {
                    self.write_stdin();
                }
            }
            Src::Stdin => {
                if flags.intersects(PollFlags::ERR | PollFlags::HUP) {
                    self.stdin_buf.clear();
                    self.stdin_w = None;
                } else {
                    self.write_stdin();
                }
            }
            Src::Client(id) => self.handle_client(id, flags),
            Src::ClientOut(id) => {
                let t = now();
                if let Some(c) = self.client(id) {
                    c.advance(t);
                }
            }
            Src::ClientIn(id) => self.read_client_input(id),
            Src::Oom => self.check_oom(),
            Src::BuildGone => self.build_gone(),
            Src::Notify => self.forward_notifications(),
            Src::Seccomp => self.tell_seccomp_calls(),
            Src::Settle => self.settler.reap(),
            Src::ExecChild(id) => self.exec_child_exited(id),
            Src::ExecConsole(id) => {
                if let Some(e) = self.execs.iter_mut().find(|e| e.client == id) {
                    e.accept_console();
                }
            }
            Src::ExecOut(id) => self.exec_output(id, Which::Out),
            Src::ExecErr(id) => self.exec_output(id, Which::Err),
            Src::ExecPty(id) => {
                if flags.intersects(PollFlags::IN | PollFlags::HUP | PollFlags::ERR) {
                    self.exec_output(id, Which::Pty);
                }
                if flags.contains(PollFlags::OUT) {
                    if let Some(e) = self.execs.iter_mut().find(|e| e.client == id) {
                        e.write_stdin();
                    }
                }
            }
            Src::ExecIn(id) => {
                if let Some(e) = self.execs.iter_mut().find(|e| e.client == id) {
                    e.write_stdin();
                }
            }
        }
    }

    fn handle_signals(&mut self) {
        for sig in self.signals.read() {
            match sig {
                libc::SIGCHLD => self.reap_strays(),
                libc::SIGUSR1 => {
                    if let Err(e) = self.logger.reopen() {
                        diag(&format!("reopen the log: {e}"));
                    }
                }
                // (one that holds namespaces has no container: it ends, as
                // a `Quit` ends it)
                _ if self.cfg.hold => self.done = true,
                _ => {
                    // Whoever stops the monitor (a service manager that
                    // stops the unit it is the main process of) wants the
                    // container stopped: with its stop signal, and killed
                    // if it takes too long.
                    self.stop(
                        self.cfg.stop_signal,
                        Duration::from_secs(self.cfg.stop_timeout_secs),
                        true,
                    );
                }
            }
        }
    }

    /// The calls the notifier answered are told to the engine that is
    /// connected (the others are dropped, as the queue drops what does not
    /// fit), and the container is stopped when the action says so.
    fn tell_seccomp_calls(&mut self) {
        let Some(taken) = self.notifier.as_ref().map(|n| n.take()) else {
            return;
        };
        for call in taken.calls {
            self.broadcast_event(&Event::Seccomp(call));
        }
        if taken.stop {
            self.stop(libc::SIGKILL, Duration::ZERO, true);
        }
    }

    fn check_oom(&mut self) {
        if self.oom_watch.as_mut().is_some_and(|w| w.check()) && !self.oom {
            self.oom = true;
            self.broadcast_event(&Event::Oom);
        }
    }

    /// The timers, and the steps that wait for them or for the outputs.
    fn tick(&mut self) {
        let t = now();
        // (the attach of its client starts a container that waits for one;
        // the time is only the bound for a client that never comes)
        if self.pending_start.is_some_and(|d| t >= d) {
            self.start_pending();
        }
        if self.run_deadline.is_some_and(|d| t >= d) {
            self.run_deadline = None;
            if let (Some(init), None) = (&self.init, self.exited) {
                diag("the time limit of the container is over: killing it");
                self.timed_out = true;
                let _ =
                    rustix::process::pidfd_send_signal(&init.pidfd, rustix::process::Signal::KILL);
            }
        }
        if self.stop_kill_at.is_some_and(|d| t >= d) {
            self.stop_kill_at = None;
            if self.init.is_some() && self.exited.is_none() {
                self.killed = true;
            }
            self.kill_init();
        }
        if self.extend_next.is_some_and(|d| t >= d) {
            self.extend_next = None;
            if !self.ready_sent && self.exited.is_none() {
                self.extend_start_timeout();
            }
        }
        if self.health_next.is_some_and(|d| t >= d) {
            self.health_next = None;
            self.start_health_check();
        }
        self.exec_tick(t);
        if self.reap_pending {
            self.reap_strays();
        }
        let idle: Vec<u64> = self
            .clients
            .iter()
            .filter(|c| {
                self.idle_limited(c)
                    && velarx_monitor_core::expired(elapsed_ms(c.since, t), millis(HELLO_LIMIT))
            })
            .map(|c| c.id)
            .collect();
        let stall_limit = self.stall_limit;
        for c in &mut self.clients {
            if idle.contains(&c.id) {
                c.gone = true;
            }
            let reached = |since: Instant, limit: Duration| {
                velarx_monitor_core::expired(elapsed_ms(since, t), millis(limit))
            };
            if c.stalled.is_some_and(|s| reached(s, stall_limit)) && !c.drop_output(t) {
                c.gone = true;
            }
            if c.closing.is_some_and(|s| reached(s, CLOSE_LINGER)) {
                c.gone = true;
            }
        }
        // (the init of a container that never started ends with the removal:
        // no exit to settle)
        if self.exited.is_some()
            && self.exit.is_none()
            && self.restart.is_none()
            && !self.removing_created
        {
            let drained = self.outputs_closed()
                || self
                    .exited
                    .and_then(|e| e.drain_until)
                    .is_some_and(|d| t >= d);
            if drained && !self.schedule_restart() {
                self.finalize();
            }
        }
        if self.restart.as_ref().is_some_and(|r| t >= r.at) {
            self.restart_now();
        }
        // The exit is recorded and the network released; the runtime forgets
        // the container (its poststop hooks run); an `--rm` container is
        // removed: only then are the clients told it is over.
        if self.exit.is_some() || self.removing_created {
            if self.settler.exit_settled() && !self.runtime_deleted {
                self.delete_in_runtime();
                if self.settler.wants_removal() {
                    self.release_mounts();
                    self.settler.start_removal();
                }
            }
            if self.settler.exit_done(t) {
                self.tell_clients_exit();
                self.end();
            }
        }
    }
}

/// The first descriptor received on `conn`.
pub(super) fn receive_fd(conn: &OwnedFd) -> Option<OwnedFd> {
    let mut data = [0u8; 64];
    match velarx_sys::scm::recv(conn, &mut data, 1, rustix::net::RecvFlags::empty()) {
        Ok(got) => got.fds.into_iter().next(),
        // (nothing queued: the runtime sent no terminal)
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => None,
        Err(e) => {
            diag(&format!("cannot receive the terminal of a session: {e}"));
            None
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn an_id_is_cut_at_a_character() {
        assert_eq!(super::short_id("0123456789abcdef"), "0123456789ab");
        assert_eq!(super::short_id("abc"), "abc");
        // (a byte index of 12 is inside a character here)
        assert_eq!(super::short_id("ééééééééé").chars().count(), 9);
        assert_eq!(super::short_id("éééééééééééééé").chars().count(), 12);
    }

    #[test]
    fn a_huge_limit_is_no_overflow() {
        use super::{after, poll_ms, Duration};
        // (Instant + Duration panics for these; poll(2) waits without end
        // for a negative timeout)
        for d in [Duration::MAX, Duration::from_secs(u64::MAX / 2)] {
            assert!(after(d) > super::now());
        }
        assert_eq!(poll_ms(Duration::MAX), i32::MAX);
        assert_eq!(poll_ms(Duration::from_millis(7)), 7);
        // (a limit of the config, as a stalled client's: the milliseconds
        // of a u64, and the seconds of one)
        let at = super::now();
        for d in [Duration::from_millis(u64::MAX), Duration::MAX] {
            assert!(super::plus(at, d) > at);
        }
    }

    /// The timeout of the poll is one more than what is left, and the
    /// farthest deadline is not one more than `i32::MAX`: that would be a
    /// negative number, which waits without end.
    #[test]
    fn the_timeout_of_the_poll_does_not_wrap() {
        use super::{after, until};
        use velarx_monitor_core::poll_timeout;
        let timeout = |d, at| poll_timeout(until(d, at)) as i32;
        let at = super::now();
        assert_eq!(timeout(None, at), -1);
        assert_eq!(timeout(Some(at), at), 1);
        assert_eq!(timeout(Some(at + Duration::from_millis(9)), at), 10);
        assert_eq!(timeout(Some(after(Duration::MAX)), at), i32::MAX);
        assert_eq!(
            timeout(Some(at + Duration::from_millis(i32::MAX as u64)), at),
            i32::MAX
        );
    }

    use super::*;

    #[test]
    fn a_command_of_the_monitor_sees_neither_the_manager_nor_the_scope() {
        let cmd = child_command("true");
        let unset = |name: &str| {
            cmd.get_envs()
                .any(|(k, v)| k == std::ffi::OsStr::new(name) && v.is_none())
        };
        assert!(unset("NOTIFY_SOCKET"));
        assert!(unset(velarx_base::spawn::SCOPE_ENV));
    }

    fn config_with_open_files(open_files: Option<u64>) -> MonitorConfig {
        serde_json::from_value(serde_json::json!({
            "id": "c", "runtime": "crun", "runtime_root": "/r", "bundle": "/b",
            "open_files": open_files,
        }))
        .unwrap()
    }

    /// The runtime and what it starts get the limit of open files the
    /// engine's user gave, though the engine (this process) raised its own.
    #[test]
    fn a_command_of_the_monitor_has_the_limit_of_open_files_of_the_engine_user() {
        velarx_base::testing::in_child(|| {
            rustix::process::setrlimit(
                rustix::process::Resource::Nofile,
                rustix::process::Rlimit {
                    current: Some(256),
                    maximum: Some(4096),
                },
            )
            .unwrap();
            velarx_base::hardening::raise_open_files().unwrap();
            let limits = |cfg: &MonitorConfig| {
                let mut cmd = child_command("sh");
                cmd.args(["-c", "echo $(ulimit -Sn) $(ulimit -Hn)"])
                    .stdout(Stdio::piped());
                let out = spawn_child(&mut cmd, cfg).unwrap().wait_with_output();
                String::from_utf8(out.unwrap().stdout).unwrap()
            };
            let original = velarx_base::hardening::original_open_files();
            assert_eq!(original, Some(256));
            assert_eq!(limits(&config_with_open_files(original)), "256 4096\n");
            assert_eq!(limits(&config_with_open_files(None)), "4096 4096\n");
        });
    }
}
