// SPDX-License-Identifier: Apache-2.0
//! A FUSE file system that the engine mounts and another process serves.
//!
//! The engine makes the detached mount and opens `/dev/fuse` itself
//! (`velarx_fuse::detached`), and what is to be served is an [`FsJob`]: the
//! name of the provider that serves it, what the provider is told (`spec`,
//! which only the provider reads) and its descriptors, the `/dev/fuse` one
//! first.  The job goes to a `velarx-monitor` over a socket of messages
//! ([`send_request`]), and the engine keeps no copy of `/dev/fuse`: a server
//! that dies ends the connection, so that what waits for it fails instead of
//! hanging.
//!
//! The mounts of a container are served by its monitor: it is started with
//! such a socket (`velarx-monitor --varlink-fd N --fs-fd M RUNDIR`), the
//! engine asks it to serve ([`ask_monitor`]) before it makes the overlay over
//! the mounts, which reads them, and then hands the overlay over
//! ([`send_go`]).  [`start_alone`] starts the monitor that serves one job and
//! does nothing else (`velarx-monitor --fs-server`), for a mount that has no
//! container.

use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// The argument that names the socket of the jobs a monitor serves for its
/// container.
pub const MONITOR_FD_FLAG: &str = "--fs-fd";

/// The argument that makes `velarx-monitor` serve the file system of the job
/// on its standard input, and nothing else.
pub const ALONE_FLAG: &str = "--fs-server";

/// The descriptors one message carries at most.
const FDS_PER_MESSAGE: usize = 200;

/// The bytes of a request in one message at most: a socket of messages
/// refuses one that does not fit its send buffer (about 200 KiB unless the
/// host says otherwise), and a request can be far larger.
const PIECE: usize = 1 << 15;

/// What a message that carries descriptors of a request says.
const MORE: &[u8] = b"+";

/// The bytes of the reason of a [`Failure`] at most: the answer is one
/// message.
const MAX_REASON: usize = 1 << 13;

/// The most descriptors of one job: the overlay takes `OVERLAY_MAX_STACK`
/// layers altogether, the data-only ones among them; an image complete in the
/// store has its EROFS images, a lazy image for each layer its EROFS image and
/// its index (the layer and the directory of the files fetched for it are two
/// layers of the overlay, so at most `OVERLAY_MAX_STACK` descriptors), a
/// directory of the profile and `/dev/fuse` on top.
pub const MAX_FDS: usize = 1100;

/// The jobs of a request at most: the root file system and the images
/// mounted in the container.
const MAX_JOBS: usize = 16;

/// The largest request.
const MAX_REQUEST: usize = 1 << 22;

/// How long the engine waits for the answer of a server: one that has not
/// answered by then is left, and the mount is an error.
const ANSWER_WITHIN: Duration = Duration::from_secs(60);

/// One file system to serve.
#[derive(Clone, Serialize, Deserialize)]
pub struct Job {
    /// Who serves it: the name of a provider the monitor's binary lists.
    pub provider: String,
    /// What the provider is told; the monitor does not read it.
    pub spec: serde_json::Value,
    /// The descriptors of the job that come with the request.
    pub fds: usize,
}

/// (what a provider is told is not shown: it may hold the tokens of a pull)
impl std::fmt::Debug for Job {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Job")
            .field("provider", &self.provider)
            .field("fds", &self.fds)
            .finish_non_exhaustive()
    }
}

/// What the monitor is asked to serve: the descriptors of the jobs follow, in
/// the order of the jobs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Request {
    /// The name the process shows in the process list.
    pub title: String,
    /// The transient scope the process moves itself to (a mount made for a
    /// caller has no monitor whose cgroup it could join, and the cgroup of
    /// the engine ends with the engine).  A manager that does not make it
    /// leaves the process where it is.
    #[serde(default)]
    pub scope: Option<String>,
    /// The server logs at debug.
    #[serde(default)]
    pub debug: bool,
    pub jobs: Vec<Job>,
    /// A monitor that serves them for its container: one descriptor more
    /// follows those of the jobs, the log of the server.
    #[serde(default)]
    pub monitor: Option<MonitorSetup>,
}

/// What a monitor must know before it serves, as it has not read its
/// configuration yet (the engine writes it once it made the mounts).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MonitorSetup {
    /// `MonitorConfig::leave_parent`.
    pub leave_parent: bool,
    /// `MonitorConfig::private_mounts`.
    pub private_mounts: bool,
    /// The log driver is passthrough: the standard streams stay the
    /// caller's.
    pub passthrough: bool,
}

/// What the monitor answers once it serves, or why it does not.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reply {
    pub error: Option<Failure>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Failure {
    /// The job that cannot be served.
    pub job: usize,
    pub reason: String,
}

/// The descriptors a job holds beside its own: its mounts and its locks.
const BESIDE_A_JOB: u64 = 8;

static WAITING: AtomicU64 = AtomicU64::new(0);

/// The descriptors this process holds for the jobs that are not yet with
/// their server: a container with image mounts has one job for each, and the
/// limit of open files must hold all of them at once.
pub fn waiting_descriptors() -> u64 {
    WAITING.load(Ordering::Relaxed)
}

/// Counts the descriptors of a job in [`waiting_descriptors`] while it lasts.
pub struct Waiting(u64);

impl Waiting {
    pub fn of(fds: &[OwnedFd]) -> Self {
        let n = fds.len() as u64 + BESIDE_A_JOB;
        WAITING.fetch_add(n, Ordering::Relaxed);
        Self(n)
    }
}

impl Drop for Waiting {
    fn drop(&mut self) {
        WAITING.fetch_sub(self.0, Ordering::Relaxed);
    }
}

/// A file system that the engine mounted and nothing serves yet.
pub struct FsJob {
    pub provider: String,
    pub spec: serde_json::Value,
    /// `/dev/fuse` of the mount first, then what the provider takes.
    pub fds: Vec<OwnedFd>,
    /// Those descriptors, counted.
    pub waiting: Waiting,
    /// The `velarx-monitor` binary.
    pub program: PathBuf,
    /// What the server says is appended here.
    pub log: PathBuf,
    /// See [`Request::title`] and [`Request::scope`], for a server of its
    /// own.
    pub title: String,
    pub scope: Option<String>,
    pub debug: bool,
    /// What the error of a job that is not served starts with.
    pub failure: String,
}

/// (not `spec`, see [`Job`])
impl std::fmt::Debug for FsJob {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FsJob")
            .field("provider", &self.provider)
            .field("title", &self.title)
            .field("log", &self.log)
            .field("fds", &self.fds.len())
            .finish_non_exhaustive()
    }
}

impl FsJob {
    /// The job as a request names it, and its descriptors.
    pub fn split(self) -> (Job, Vec<OwnedFd>) {
        let job = Job {
            provider: self.provider,
            spec: self.spec,
            fds: self.fds.len(),
        };
        (job, self.fds)
    }
}

/// Send `request` and the descriptors of its jobs: a message with the length
/// of the request (4 bytes, little endian), the request in pieces of 32 KiB
/// (the last one what is left), then the descriptors, 200 in each message but
/// the last.
pub fn send_request(sock: impl AsFd, request: &Request, fds: &[BorrowedFd<'_>]) -> io::Result<()> {
    let bytes = serde_json::to_vec(request).map_err(io::Error::other)?;
    let len = u32::try_from(bytes.len())
        .ok()
        .filter(|_| bytes.len() <= MAX_REQUEST)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "a request of {} bytes is more than the {MAX_REQUEST} a server takes",
                    bytes.len()
                ),
            )
        })?;
    velarx_sys::scm::send(&sock, &len.to_le_bytes(), &[])?;
    for piece in bytes.chunks(PIECE) {
        velarx_sys::scm::send(&sock, piece, &[])?;
    }
    for some in fds.chunks(FDS_PER_MESSAGE) {
        velarx_sys::scm::send(&sock, MORE, some)?;
    }
    Ok(())
}

/// A request as it is read: the descriptors of each of its jobs, and the log
/// that comes with a monitor's.
#[derive(Debug)]
pub struct Received {
    pub request: Request,
    pub jobs: Vec<Vec<OwnedFd>>,
    pub log: Option<OwnedFd>,
}

/// Read a request and its descriptors ([`send_request`]).  A sequence of
/// messages that is not the one it says is an error, one that stops is one
/// after a minute.
pub fn receive_request(sock: impl AsFd) -> io::Result<Received> {
    receive_request_within(sock.as_fd(), ANSWER_WITHIN)
}

fn receive_request_within(sock: BorrowedFd<'_>, within: Duration) -> io::Result<Received> {
    use rustix::net::sockopt::{set_socket_timeout, Timeout};
    set_socket_timeout(sock, Timeout::Recv, Some(within))?;
    let received = read_request(sock).map_err(|e| match e.kind() {
        io::ErrorKind::WouldBlock => io::Error::new(
            io::ErrorKind::TimedOut,
            "the request stopped before its end",
        ),
        _ => e,
    });
    // (a monitor waits on this socket for as long as the engine takes to
    // make the mounts)
    set_socket_timeout(sock, Timeout::Recv, None)?;
    received
}

fn read_request(sock: BorrowedFd<'_>) -> io::Result<Received> {
    let invalid = |why: String| io::Error::new(io::ErrorKind::InvalidData, why);
    let recv = |buf: &mut [u8], max_fds| {
        velarx_sys::scm::recv(sock, buf, max_fds, rustix::net::RecvFlags::empty())
    };
    let mut len = [0u8; 4];
    let got = recv(&mut len, 0)?;
    if got.bytes == 0 {
        return Err(invalid("the request is empty".into()));
    }
    if got.bytes != len.len() {
        return Err(invalid("the request does not start with its length".into()));
    }
    let len = u32::from_le_bytes(len) as usize;
    if len > MAX_REQUEST {
        return Err(invalid(format!(
            "a request of {len} bytes is more than the {MAX_REQUEST} a server takes"
        )));
    }
    let mut bytes = vec![0u8; len];
    for piece in bytes.chunks_mut(PIECE) {
        // (a longer message is an error of `recv`)
        let got = recv(piece, 0)?;
        if got.bytes != piece.len() {
            return Err(invalid(format!(
                "a piece of the request has {} bytes, not {}",
                got.bytes,
                piece.len()
            )));
        }
    }
    let request: Request =
        serde_json::from_slice(&bytes).map_err(|e| invalid(format!("the request: {e}")))?;
    drop(bytes);
    if request.jobs.len() > MAX_JOBS {
        return Err(invalid(format!(
            "{} jobs are more than the {MAX_JOBS} a server takes",
            request.jobs.len()
        )));
    }
    if let Some(job) = request.jobs.iter().find(|j| j.fds > MAX_FDS) {
        return Err(invalid(format!(
            "{} descriptors are more than the {MAX_FDS} a job takes",
            job.fds
        )));
    }
    let logs = usize::from(request.monitor.is_some());
    let wanted: usize = request.jobs.iter().map(|j| j.fds).sum::<usize>() + logs;
    let mut fds = Vec::new();
    while fds.len() < wanted {
        let next = (wanted - fds.len()).min(FDS_PER_MESSAGE);
        let mut says = [0u8; 1];
        let got = recv(&mut says, FDS_PER_MESSAGE)?;
        if got.bytes == 0 {
            return Err(invalid(
                "the request ended before its descriptors did".into(),
            ));
        }
        if says != MORE || got.fds.len() != next {
            return Err(invalid(format!(
                "a message with {} descriptors of the request where one with {next} belongs",
                got.fds.len()
            )));
        }
        fds.extend(got.fds);
    }
    let mut fds = fds.into_iter();
    let jobs = request
        .jobs
        .iter()
        .map(|j| fds.by_ref().take(j.fds).collect())
        .collect();
    let log = fds.next();
    Ok(Received { request, jobs, log })
}

/// Answer the request: the descriptors `fds` go with it.  A reason longer
/// than 8 KiB is cut.
pub fn send_reply(sock: impl AsFd, reply: &Reply, fds: &[BorrowedFd<'_>]) -> io::Result<()> {
    let mut reply = reply.clone();
    if let Some(failure) = &mut reply.error {
        let end = failure.reason.floor_char_boundary(MAX_REASON);
        failure.reason.truncate(end);
    }
    let bytes = serde_json::to_vec(&reply).map_err(io::Error::other)?;
    velarx_sys::scm::send(sock, &bytes, fds)
}

/// The socket a server is asked on, and the other end for it: the server is
/// waited for, as it reads the request and as it answers, not for ever.
pub fn sockets() -> io::Result<(OwnedFd, OwnedFd)> {
    use rustix::net::sockopt::{set_socket_timeout, Timeout};
    let (ours, theirs) = velarx_sys::scm::seqpacket_pair()?;
    for way in [Timeout::Recv, Timeout::Send] {
        set_socket_timeout(&ours, way, Some(ANSWER_WITHIN))?;
    }
    Ok((ours, theirs))
}

/// The answer of the server on `sock` ([`sockets`]) and the descriptors
/// with it, or why there is none.
pub fn receive_reply(sock: impl AsFd, max_fds: usize) -> Result<(Reply, Vec<OwnedFd>), String> {
    let ended = || "the server ended without an answer".to_string();
    let mut buf = vec![0u8; 1 << 16];
    let got = match velarx_sys::scm::recv(&sock, &mut buf, max_fds, rustix::net::RecvFlags::empty())
    {
        Ok(got) => got,
        // (a server that ended resets the connection as it closes)
        Err(e) if e.kind() == io::ErrorKind::ConnectionReset => return Err(ended()),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ) =>
        {
            let within =
                rustix::net::sockopt::socket_timeout(&sock, rustix::net::sockopt::Timeout::Recv)
                    .ok()
                    .flatten()
                    .unwrap_or(ANSWER_WITHIN);
            return Err(format!(
                "the server did not answer within {} s",
                within.as_secs_f32()
            ));
        }
        Err(e) => return Err(format!("reading the answer of the server: {e}")),
    };
    if got.bytes == 0 {
        return Err(ended());
    }
    let reply = serde_json::from_slice(&buf[..got.bytes])
        .map_err(|e| format!("the answer of the server: {e}"))?;
    Ok((reply, got.fds))
}

/// The log `path` of a server, opened by the engine, which the server needs
/// no privilege for (none, when it cannot be opened).  It holds a shared
/// lock that goes with the open file the server inherits and ends with the
/// server: whoever tidies the logs leaves the one of a server that is there.
pub fn open_log(path: &Path) -> Option<File> {
    use std::os::unix::fs::OpenOptionsExt;
    match File::options()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
    {
        Ok(file) => {
            let _ = rustix::fs::flock(&file, rustix::fs::FlockOperation::LockShared);
            Some(file)
        }
        Err(e) => {
            tracing::warn!(
                "cannot open the log of the file system server {}: {e}",
                path.display()
            );
            None
        }
    }
}

/// Ask the monitor at the other end of `sock` ([`sockets`]) to serve `jobs`
/// for its container, named `title`: returns once it serves them, and this
/// process keeps none of their `/dev/fuse`.
pub fn ask_monitor(
    sock: impl AsFd,
    title: String,
    setup: MonitorSetup,
    jobs: Vec<FsJob>,
) -> Result<(), String> {
    let failures: Vec<String> = jobs.iter().map(|j| j.failure.clone()).collect();
    let (Some(first), debug) = (jobs.first(), jobs.iter().any(|j| j.debug)) else {
        return Ok(());
    };
    // (the one log of the container; a server that cannot write it says
    // nothing)
    let log = open_log(&first.log)
        .or_else(|| File::options().write(true).open("/dev/null").ok())
        .ok_or_else(|| "cannot open /dev/null".to_string())?;
    let (jobs, fds): (Vec<_>, Vec<_>) = jobs.into_iter().map(FsJob::split).unzip();
    let request = Request {
        title,
        scope: None,
        debug,
        jobs,
        monitor: Some(setup),
    };
    let borrowed: Vec<_> = fds
        .iter()
        .flatten()
        .map(|f| f.as_fd())
        .chain(std::iter::once(log.as_fd()))
        .collect();
    let reason = |job: usize, why: String| match failures.get(job) {
        Some(failure) => format!("{failure}: {why}"),
        None => why,
    };
    send_request(&sock, &request, &borrowed).map_err(|e| reason(0, send_failed(e)))?;
    // (the monitor has `/dev/fuse` and this process must not: the connection
    // ends with the monitor, not with the engine)
    drop(borrowed);
    drop(fds);
    let (reply, _) = receive_reply(&sock, 0).map_err(|why| reason(0, why))?;
    match reply.error {
        Some(f) => Err(reason(f.job, f.reason)),
        None => Ok(()),
    }
}

/// The message that follows the request to a monitor: it has its
/// configuration now, and the mounts of the root file system are these.
const GO: &[u8] = b"go";

pub fn send_go(sock: impl AsFd, rootfs: &[BorrowedFd<'_>]) -> io::Result<()> {
    velarx_sys::scm::send(sock, GO, rootfs)
}

/// The mounts the engine hands over, at most `max`; none when the engine gave
/// the start up (it closed the socket).
pub fn receive_go(sock: impl AsFd, max: usize) -> io::Result<Option<Vec<OwnedFd>>> {
    let mut buf = [0u8; 8];
    let got = velarx_sys::scm::recv(sock, &mut buf, max, rustix::net::RecvFlags::empty())?;
    match &buf[..got.bytes] {
        b"" => Ok(None),
        GO => Ok(Some(got.fds)),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "what the engine sent is no go",
        )),
    }
}

/// Give up the monitor at the other end of `sock` ([`sockets`]), which is
/// waiting to be told to go or ending, and wait until it ended: its end of
/// the socket is closed then.
pub fn give_up(sock: impl AsFd) -> io::Result<()> {
    let sock = sock.as_fd();
    match rustix::net::shutdown(sock, rustix::net::Shutdown::Write) {
        Ok(()) | Err(rustix::io::Errno::NOTCONN) => {}
        Err(e) => return Err(e.into()),
    }
    let mut buf = [0u8; 64];
    loop {
        match velarx_sys::scm::recv(sock, &mut buf, 0, rustix::net::RecvFlags::empty()) {
            Ok(got) if got.bytes == 0 => return Ok(()),
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::ConnectionReset => return Ok(()),
            Err(e) => return Err(e),
        }
    }
}

/// Serve `job` by a process of its own, which ends when the file system does:
/// its pidfd, once it serves.  The process is nobody's to wait for (it forks
/// and its parent ends at once).
pub fn start_alone(job: FsJob) -> Result<OwnedFd, String> {
    start_alone_within(job, ANSWER_WITHIN)
}

fn start_alone_within(job: FsJob, within: Duration) -> Result<OwnedFd, String> {
    let fail = |what: &str, e: io::Error| format!("{what}: {e}");
    let (mine, theirs) = sockets().map_err(|e| fail("socketpair", e))?;
    rustix::net::sockopt::set_socket_timeout(
        &mine,
        rustix::net::sockopt::Timeout::Recv,
        Some(within),
    )
    .map_err(|e| fail("socket timeout", e.into()))?;
    let mut cmd = std::process::Command::new(&job.program);
    cmd.arg(ALONE_FLAG)
        .stdin(std::process::Stdio::from(theirs))
        .stdout(std::process::Stdio::null())
        .stderr(match open_log(&job.log) {
            Some(log) => log.into(),
            None => std::process::Stdio::null(),
        })
        .env_remove("NOTIFY_SOCKET")
        .env_remove(velarx_base::spawn::SCOPE_ENV);
    let program = job.program.clone();
    let title = job.title.clone();
    let (scope, debug) = (job.scope.clone(), job.debug);
    let (one, fds) = job.split();
    let request = Request {
        title,
        scope,
        debug,
        jobs: vec![one],
        monitor: None,
    };
    let mut child = cmd
        .spawn()
        .map_err(|e| fail(&format!("cannot run {}", program.display()), e))?;
    // (the first process exits at once: it forked the server; the command
    // holds the server's end of the socket until it is dropped, and a server
    // that ended must show as the end of the stream)
    drop(cmd);
    let _ = child.wait();
    let borrowed: Vec<_> = fds.iter().map(|f| f.as_fd()).collect();
    send_request(&mine, &request, &borrowed).map_err(send_failed)?;
    // (the server has `/dev/fuse` and this process must not: the connection
    // ends with the server, not with the engine)
    drop(fds);
    let (reply, fds) = receive_reply(&mine, 1)?;
    if let Some(failure) = reply.error {
        return Err(failure.reason);
    }
    fds.into_iter()
        .next()
        .ok_or_else(|| "the server did not answer with its pidfd".into())
}

/// Why a request was not sent: a server that ended reads nothing.
fn send_failed(e: io::Error) -> String {
    match e.kind() {
        io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset => {
            "the server ended without an answer".into()
        }
        io::ErrorKind::WouldBlock => format!(
            "the server did not read the request within {} s",
            ANSWER_WITHIN.as_secs()
        ),
        _ => format!("sending the request: {e}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn job(fds: usize) -> Job {
        Job {
            provider: "some".into(),
            spec: serde_json::json!({"a": 1}),
            fds,
        }
    }

    fn request(jobs: Vec<Job>) -> Request {
        Request {
            title: "t".into(),
            scope: None,
            debug: false,
            jobs,
            monitor: None,
        }
    }

    fn null() -> File {
        File::open("/dev/null").unwrap()
    }

    /// The request and the descriptors of its jobs arrive whole, also when
    /// they are more than one message carries, each job with its own.
    #[test]
    fn the_descriptors_follow_the_request_in_as_many_messages_as_it_takes() {
        for jobs in [vec![1], vec![2, 3], vec![200, 1], vec![450, 3, 1]] {
            let (mine, theirs) = velarx_sys::scm::seqpacket_pair().unwrap();
            let want = request(jobs.iter().map(|&n| job(n)).collect());
            let files: Vec<File> = (0..jobs.iter().sum()).map(|_| null()).collect();
            let expected = jobs.clone();
            let thread = std::thread::spawn(move || {
                let got = receive_request(&theirs).unwrap();
                assert_eq!(got.request.jobs.len(), expected.len());
                assert_eq!(got.jobs.iter().map(Vec::len).collect::<Vec<_>>(), expected);
                assert!(got.log.is_none());
            });
            let fds: Vec<_> = files.iter().map(|f| f.as_fd()).collect();
            send_request(&mine, &want, &fds).unwrap();
            thread.join().unwrap();
        }
    }

    /// A request larger than one message of the socket can be arrives whole:
    /// a root file system and many images of many layers.
    #[test]
    fn a_request_larger_than_a_message_of_the_socket_arrives_whole() {
        let (mine, theirs) = velarx_sys::scm::seqpacket_pair().unwrap();
        let mut large = job(1);
        large.spec = serde_json::json!({"layers": "a".repeat(64 << 10)});
        let want = request(vec![large; MAX_JOBS]);
        let spec = want.jobs[0].spec.clone();
        let thread = std::thread::spawn(move || {
            let got = receive_request(&theirs).unwrap();
            assert_eq!(got.request.jobs.len(), MAX_JOBS);
            assert!(got.request.jobs.iter().all(|j| j.spec == spec));
        });
        let file = null();
        let fds = vec![file.as_fd(); MAX_JOBS];
        send_request(&mine, &want, &fds).unwrap();
        thread.join().unwrap();
    }

    /// A request that says more descriptors than it brings, or brings more,
    /// or too many, is refused.
    #[test]
    fn a_request_whose_descriptors_do_not_match_it_is_refused() {
        let file = null();
        for (want, brought, error) in [
            (
                request(vec![job(3)]),
                4,
                "4 descriptors of the request where one with 3",
            ),
            (request(vec![job(MAX_FDS + 1)]), 1, "more than the"),
            (
                request((0..=MAX_JOBS).map(|_| job(0)).collect()),
                0,
                "jobs are more than",
            ),
        ] {
            let (mine, theirs) = velarx_sys::scm::seqpacket_pair().unwrap();
            let fds: Vec<_> = (0..brought).map(|_| file.as_fd()).collect();
            send_request(&mine, &want, &fds).unwrap();
            let e = receive_request(&theirs).unwrap_err().to_string();
            assert!(e.contains(error), "{e}");
        }
    }

    /// A sequence of messages that is not the one its start says is an error
    /// at the message that shows it, and one that stops is one too.
    #[test]
    fn a_sequence_of_messages_that_is_not_what_it_says_is_an_error() {
        let file = null();
        let one = [file.as_fd()];
        let body = serde_json::to_vec(&request(vec![job(2)])).unwrap();
        let len = u32::try_from(body.len()).unwrap().to_le_bytes();
        let huge = u32::MAX.to_le_bytes();
        let longer = [body.as_slice(), b" "].concat();
        // (each message is its bytes and its count of descriptors)
        type Messages<'a> = &'a [(&'a [u8], usize)];
        let cases: [(Messages<'_>, &str); 9] = [
            (&[(b"", 0)], "empty"),
            (&[(b"12", 0)], "does not start with its length"),
            (&[(b"12345", 0)], "too long"),
            (&[(&huge, 0)], "more than the"),
            (&[(&len, 0), (&body[1..], 0)], "a piece of the request"),
            (&[(&len, 0), (&longer, 0)], "too long"),
            (&[(&len, 0), (&body, 1)], "more than 0 descriptors"),
            (&[(&len, 0), (&body, 0), (b"+", 1)], "where one with 2"),
            (&[(&len, 0), (&body, 0), (b"+", 0)], "where one with 2"),
        ];
        for (messages, error) in cases {
            let (mine, theirs) = velarx_sys::scm::seqpacket_pair().unwrap();
            for &(bytes, fds) in messages {
                velarx_sys::scm::send(&mine, bytes, &one[..fds]).unwrap();
            }
            let e = receive_request(&theirs).unwrap_err().to_string();
            assert!(e.contains(error), "{error}: {e}");
        }
        // stopped by a sender that is gone, and by one that says no more
        let (mine, theirs) = velarx_sys::scm::seqpacket_pair().unwrap();
        velarx_sys::scm::send(&mine, &len, &[]).unwrap();
        let e = receive_request_within(theirs.as_fd(), Duration::from_millis(50)).unwrap_err();
        assert!(e.to_string().contains("stopped before its end"), "{e}");
        drop(mine);
        let e = receive_request(&theirs).unwrap_err();
        assert!(e.to_string().contains("empty"), "{e}");
    }

    /// A request over the limit is not sent, and the reason of a failure is
    /// cut to what an answer holds.
    #[test]
    fn what_is_too_large_is_refused_or_cut() {
        let (mine, theirs) = sockets().unwrap();
        let mut large = job(0);
        large.spec = serde_json::Value::String("a".repeat(MAX_REQUEST));
        let e = send_request(&mine, &request(vec![large]), &[]).unwrap_err();
        assert!(e.to_string().contains("more than the"), "{e}");
        let reply = Reply {
            error: Some(Failure {
                job: 1,
                // (every byte takes six in the message)
                reason: "\u{1}".repeat(1 << 16),
            }),
        };
        send_reply(&theirs, &reply, &[]).unwrap();
        let (got, _) = receive_reply(&mine, 0).unwrap();
        assert_eq!(got.error.unwrap().reason.len(), MAX_REASON);
    }

    /// The jobs for a monitor bring the log after them, and the go brings
    /// the mounts; a socket the engine closed is no go.
    #[test]
    fn a_monitor_gets_the_log_after_the_jobs_and_the_mounts_with_the_go() {
        let file = null();
        let (mine, theirs) = velarx_sys::scm::seqpacket_pair().unwrap();
        let mut want = request(vec![job(2)]);
        want.monitor = Some(MonitorSetup {
            leave_parent: true,
            ..MonitorSetup::default()
        });
        send_request(&mine, &want, &[file.as_fd(), file.as_fd(), file.as_fd()]).unwrap();
        let got = receive_request(&theirs).unwrap();
        assert_eq!(got.jobs[0].len(), 2);
        assert!(got.log.is_some());
        assert_eq!(got.request.monitor, want.monitor);
        send_go(&mine, &[file.as_fd()]).unwrap();
        assert_eq!(receive_go(&theirs, 4).unwrap().unwrap().len(), 1);
        drop(mine);
        assert!(receive_go(&theirs, 4).unwrap().is_none());
    }

    /// A server that cannot be run, ends without a word or says nothing is
    /// an error with the reason, and nothing is waited for longer than said.
    #[test]
    fn a_server_that_says_nothing_is_an_error_with_the_reason() {
        let dir = tempfile::tempdir().unwrap();
        let script = |name: &str, text: &str| {
            let path = dir.path().join(name);
            // (written by a process of its own: no ETXTBSY from a test that
            // forks meanwhile)
            velarx_base::testing::write_script(&path, text);
            path
        };
        let ask = |program: PathBuf, within: Duration| {
            let job = FsJob {
                provider: "some".into(),
                spec: serde_json::Value::Null,
                fds: vec![null().into()],
                waiting: Waiting::of(&[]),
                program,
                log: dir.path().join("log"),
                title: "t".into(),
                scope: None,
                debug: false,
                failure: String::new(),
            };
            start_alone_within(job, within).unwrap_err()
        };
        let e = ask(dir.path().join("none"), ANSWER_WITHIN);
        assert!(e.contains("cannot run"), "{e}");
        // ends at once: nothing to read from it
        let e = ask(script("silent", "exit 0"), ANSWER_WITHIN);
        assert!(
            e.contains("without an answer") || e.contains("sending"),
            "{e}"
        );
        // keeps the socket until the engine closes it and says nothing: not
        // waited for longer than said
        let mute = script("mute", "cat <&0 > /dev/null 2>&1 &\nexit 0");
        let e = ask(mute, Duration::from_millis(200));
        assert!(e.contains("did not answer within 0.2 s"), "{e}");
    }
}
