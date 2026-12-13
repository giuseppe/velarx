// SPDX-License-Identifier: Apache-2.0
//! The serving side of the FUSE file systems that the engine mounts
//! (`velarx_wire::fsserve`): the providers a binary of the monitor links, the
//! serving of the mounts of its container by a monitor, and `velarx-monitor
//! --fs-server`, the process that serves one job and nothing else.
//!
//! A provider comes in two steps: [`FsProvider::prepare`] runs while the
//! process has one thread, for what must happen then (a helper that is
//! forked), [`Prepared::start`] makes the threads that serve.  Those confine
//! themselves (`super::confine`).

use std::fs::File;
use std::io::{self, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;
use std::sync::Mutex;
use velarx_wire::fsserve::{Failure, Job, MonitorSetup, Reply, Request};

/// A file system server a storage driver provides.  The binary of the monitor
/// lists the ones it links; the monitor knows no driver.
pub struct FsProvider {
    /// The name a job asks for ([`Job::provider`]).
    pub name: &'static str,
    /// What the job needs before any thread: its `spec` and its descriptors,
    /// `/dev/fuse` first.
    pub prepare: fn(serde_json::Value, Vec<OwnedFd>) -> io::Result<Box<dyn Prepared>>,
}

/// A job that is ready to be served.
pub trait Prepared {
    /// Serve it, from threads of its own: when this returns, the requests of
    /// the kernel are answered.
    fn start(self: Box<Self>) -> io::Result<Box<dyn Serving>>;
}

/// A job that is served.
pub trait Serving: Send {
    /// Confine the calling thread as the threads that serve are confined, for
    /// a process whose threads do no more than wait from now on.
    fn confine_caller(&self) -> io::Result<()>;

    /// Wait until the kernel ends the session: the last reference to the file
    /// system is gone.
    fn wait(self: Box<Self>);

    /// What saves what [`Serving::wait`] saves at the end (the startup
    /// profile), for a process that ends before the session does.
    fn saver(&self) -> Box<dyn FnOnce() + Send>;
}

/// The most the log of a server holds: a server that would make it larger
/// empties it first and says so (the latest lines are the ones kept).
const LOG_LIMIT: u64 = 1 << 20;

/// The first line of a log that was emptied.
const LOG_EMPTIED: &[u8] = b"the log reached its limit: what was written before is dropped\n";

/// The log of a server: a file the engine opened for it, appended to,
/// emptied when it would grow over [`LOG_LIMIT`].
pub(super) struct Log {
    file: File,
    /// What the file holds
    written: u64,
}

impl Log {
    /// The log in `file`; none when it is not a regular file (nothing is
    /// said then).
    pub(super) fn of(file: File) -> Option<Self> {
        let meta = file.metadata().ok()?;
        meta.file_type().is_file().then_some(Self {
            written: meta.len(),
            file,
        })
    }
}

impl Write for Log {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        // (what does not fit at all is cut to its end)
        let room = LOG_LIMIT as usize - LOG_EMPTIED.len();
        let kept = &data[data.len().saturating_sub(room)..];
        if self.written + kept.len() as u64 > LOG_LIMIT {
            // (appended: the writes after the truncation start at 0)
            self.file.set_len(0)?;
            self.file.write_all(LOG_EMPTIED)?;
            self.written = LOG_EMPTIED.len() as u64;
        }
        self.file.write_all(kept)?;
        self.written += kept.len() as u64;
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The level of the log of a server.
pub(super) fn level(debug: bool) -> tracing::Level {
    match debug {
        true => tracing::Level::DEBUG,
        false => tracing::Level::INFO,
    }
}

/// Serve the jobs, whose descriptors are `fds`, by the providers among
/// `providers`: all are prepared (one thread so far), then all started.
pub(super) fn serve(
    providers: &[FsProvider],
    jobs: Vec<Job>,
    fds: Vec<Vec<OwnedFd>>,
    before_threads: impl FnOnce() -> io::Result<()>,
) -> Result<Vec<Box<dyn Serving>>, Failure> {
    let fail = |job: usize, e: io::Error| Failure {
        job,
        reason: e.to_string(),
    };
    let mut prepared = Vec::new();
    for (n, (job, fds)) in jobs.into_iter().zip(fds).enumerate() {
        let provider = providers
            .iter()
            .find(|p| p.name == job.provider)
            .ok_or_else(|| {
                fail(
                    n,
                    io::Error::other(format!("no file system server {:?}", job.provider)),
                )
            })?;
        prepared.push((provider.prepare)(job.spec, fds).map_err(|e| fail(n, e))?);
    }
    before_threads().map_err(|e| fail(0, e))?;
    prepared
        .into_iter()
        .enumerate()
        .map(|(n, p)| p.start().map_err(|e| fail(n, e)))
        .collect()
}

/// Raise the limit of open files, before the request is read: its descriptors
/// are more than the limit of an engine can be, and a server holds one for
/// every file of the image that the container holds open.
fn raise_open_files() {
    if let Err(e) = velarx_base::hardening::raise_open_files() {
        eprintln!("The limit of open files stays as it is: {e}");
    }
}

/// Serve the jobs the engine sends on `sock` for the container of the run
/// directory `dir`, in a monitor that has one thread: `setup` is what the
/// monitor does before any other thing of its own, and `before_threads` what
/// comes after the providers prepared and before their threads.  The
/// engine is answered once they serve, or why they do not (the error).
pub(super) fn for_monitor(
    dir: &Path,
    sock: &OwnedFd,
    providers: &[FsProvider],
    setup: impl FnOnce(&Request, MonitorSetup) -> io::Result<()>,
    before_threads: impl FnOnce() -> io::Result<()>,
) -> io::Result<Vec<Box<dyn Serving>>> {
    let failed = |e: io::Error| Failure {
        job: 0,
        reason: e.to_string(),
    };
    raise_open_files();
    let served = (|| {
        let got = velarx_wire::fsserve::receive_request(sock).map_err(failed)?;
        let monitor = got
            .request
            .monitor
            .ok_or_else(|| failed(io::Error::other("the request is for no monitor")))?;
        setup(&got.request, monitor).map_err(failed)?;
        log_of_monitor(dir, got.request.debug, got.log.map(File::from));
        serve(providers, got.request.jobs, got.jobs, before_threads)
    })();
    match served {
        Ok(serving) => {
            velarx_wire::fsserve::send_reply(sock, &Reply::default(), &[])?;
            Ok(serving)
        }
        Err(failure) => {
            let why = failure.reason.clone();
            refuse(sock, failure);
            Err(io::Error::other(why))
        }
    }
}

/// Whether the calling thread is one of a server's (the sessions of the FUSE
/// file systems and their workers, and what a lazy image starts): what it
/// says goes to the log of the server.
fn on_serving_thread() -> bool {
    std::thread::current().name().is_some_and(|name| {
        name.starts_with("fuse")
            || name.starts_with("fetch")
            || name == "profile"
            || name == "peer-profile"
    })
}

/// Where a monitor that serves says what it says: `monitor.log`, but what its
/// servers say goes to theirs.
struct Routed {
    monitor: Mutex<File>,
    server: Option<Mutex<Log>>,
}

/// A writer of one event, the file locked while it is written.
struct Held<'a, W>(std::sync::MutexGuard<'a, W>);

impl<W: Write> Write for Held<'_, W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.0.write(data)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Routed {
    type Writer = Box<dyn Write + 'a>;

    fn make_writer(&'a self) -> Self::Writer {
        match &self.server {
            Some(log) if on_serving_thread() => {
                Box::new(Held(log.lock().unwrap_or_else(|e| e.into_inner())))
            }
            _ => Box::new(Held(self.monitor.lock().unwrap_or_else(|e| e.into_inner()))),
        }
    }
}

/// The subscriber of a monitor that serves, set before it serves: its own log
/// (whatever its standard error is) and the log of the server.
fn log_of_monitor(dir: &Path, debug: bool, server: Option<File>) {
    let Ok(monitor) = super::server::open_monitor_log(dir) else {
        return;
    };
    let _ = tracing_subscriber::fmt()
        .with_max_level(level(debug))
        .with_ansi(false)
        .with_writer(Routed {
            monitor: Mutex::new(monitor),
            server: server.and_then(Log::of).map(Mutex::new),
        })
        .try_init();
}

/// Say why the jobs cannot be served.
fn refuse(sock: impl AsFd, failure: Failure) {
    let reply = Reply {
        error: Some(failure),
    };
    let _ = velarx_wire::fsserve::send_reply(sock, &reply, &[]);
}

/// Move to the transient scope `unit`, for a server that no monitor holds.  A
/// host with no manager leaves it where it is; a manager that refuses is an
/// error, not a server left behind in a cgroup that ends with the engine.
fn enter_scope(unit: &str) -> io::Result<()> {
    let moved = velarx_wire::sdbus::system_manager()
        .map_err(io::Error::other)
        .and_then(|system| {
            velarx_wire::sdbus::start_scope(
                system,
                unit,
                "velarx file system server",
                &[std::process::id()],
                false,
                None,
                true,
            )
        });
    if let Err(e) = moved {
        if velarx_wire::sdbus::scope_manager_answers().unwrap_or(false) {
            return Err(io::Error::other(format!("no scope {unit}: {e}")));
        }
        tracing::warn!(
            "The file system server stays in the cgroup it started in, no scope {unit}: {e}"
        );
    }
    Ok(())
}

/// `velarx-monitor --fs-server`: serve the job on the standard input until
/// the file system goes; the exit status.  The standard error is the log.
pub(super) fn alone(startup: &velarx_sys::fd::Startup, providers: &[FsProvider]) -> i32 {
    // (what the engine had open without close-on-exec, and what its caller
    // left open to it, is not the server's: a lock or a pipe held for as long
    // as the container runs)
    startup.close_from(3);
    let sock = match std::io::stdin().as_fd().try_clone_to_owned() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("velarx-monitor {}: {e}", velarx_wire::fsserve::ALONE_FLAG);
            return 2;
        }
    };
    // (the process that started the server has nothing to wait for: it is not
    // its child, its session, or its process group)
    match velarx_sys::process::fork_single_threaded("the file system server") {
        Ok(velarx_sys::process::Fork::Parent(_)) => return 0,
        Ok(velarx_sys::process::Fork::Child(_)) => {}
        Err(e) => {
            refuse(
                &sock,
                Failure {
                    job: 0,
                    reason: e.to_string(),
                },
            );
            return 2;
        }
    }
    let _ = rustix::process::setsid();
    match run_alone(&sock, providers) {
        Ok(()) => 0,
        Err(failure) => {
            refuse(&sock, failure);
            1
        }
    }
}

fn run_alone(sock: &OwnedFd, providers: &[FsProvider]) -> Result<(), Failure> {
    let failed = |e: io::Error| Failure {
        job: 0,
        reason: e.to_string(),
    };
    raise_open_files();
    let got = velarx_wire::fsserve::receive_request(sock).map_err(failed)?;
    let (request, fds) = (got.request, got.jobs);
    log_to_stderr(request.debug);
    let Request {
        title, scope, jobs, ..
    } = request;
    velarx_wire::proctitle::set_cmdline(&format!("velarx-files: {title}"));
    if let Some(unit) = &scope {
        enter_scope(unit).map_err(failed)?;
    }
    let serving = serve(providers, jobs, fds, || Ok(()))?;
    let pidfd = velarx_sys::pidfd::open(std::process::id() as i32).map_err(failed)?;
    // From here the process answers, serves the requests of the kernel and
    // waits: it mounts, opens and starts nothing, so this thread takes the
    // confinement of the sessions', and no thread of the server is without it
    // (code that took over a session thread finds none to use).  A thread
    // that cannot is a refusal, the job not served.
    for s in &serving {
        s.confine_caller()
            .map_err(|e| failed(io::Error::other(format!("cannot confine the server: {e}"))))?;
    }
    velarx_wire::fsserve::send_reply(sock, &Reply::default(), &[pidfd.as_fd()]).map_err(failed)?;
    drop(pidfd);
    for s in serving {
        s.wait();
    }
    Ok(())
}

/// Say what the server says (the `tracing` events) to its standard error,
/// which is the log the engine gave it (nothing when it is not a file).
fn log_to_stderr(debug: bool) {
    let Ok(stderr) = std::io::stderr().as_fd().try_clone_to_owned() else {
        return;
    };
    let Some(log) = Log::of(File::from(stderr)) else {
        return;
    };
    let _ = tracing_subscriber::fmt()
        .with_max_level(level(debug))
        .with_ansi(false)
        .with_writer(std::sync::Mutex::new(log))
        .try_init();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_log_of_a_server_is_appended_and_bounded_keeping_the_latest_lines() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("log");
        std::fs::write(&path, b"before\n").unwrap();
        let file = File::options().append(true).open(&path).unwrap();
        let mut log = Log::of(file).unwrap();
        log.write_all(b"first\n").unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text, "before\nfirst\n");
        // a line that would make it larger than the limit empties it
        log.written = LOG_LIMIT - 3;
        log.write_all(b"latest\n").unwrap();
        log.write_all(b"and after\n").unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(
            text.as_bytes(),
            [LOG_EMPTIED, b"latest\nand after\n"].concat(),
            "{text}"
        );
        assert_eq!(log.written, text.len() as u64);
        // whatever it is told, the log stays within the limit, the end of
        // what came last in it
        let line = vec![b'x'; 300 << 10];
        for _ in 0..10 {
            log.write_all(&line).unwrap();
            let len = std::fs::metadata(&path).unwrap().len();
            assert!(len <= LOG_LIMIT, "{len}");
            assert_eq!(log.written, len);
        }
        let huge = [vec![b'a'; 2 << 20], b"end\n".to_vec()].concat();
        log.write_all(&huge).unwrap();
        let text = std::fs::read(&path).unwrap();
        assert_eq!(text.len() as u64, LOG_LIMIT);
        assert!(text.starts_with(LOG_EMPTIED) && text.ends_with(b"aaaend\n"));
    }
}
