// SPDX-License-Identifier: Apache-2.0
//! Starting the workers of a pool and having them ready.

use super::exchange::{error_of, Event};
use super::{lost, worker_failed, Pool, MAX_MESSAGE, SOCKET_BUFFER, START_TIMEOUT, WAIT_TIMEOUT};
use crate::net::proto::{json, parse, read_bytes, read_header, write_frame, Kind, Request};
use std::os::fd::OwnedFd;
use std::sync::{Arc, Mutex};
use tokio::net::UnixStream;
use tokio::sync::TryAcquireError;
use tracing::debug;
use velarx_base::sync::Locked;
use velarx_content::list::ENVIRONMENT;
use velarx_sys::spawner::Spawner;
use velarx_types::{printable, ImageError, ImageResult};

/// The arguments of a worker the spawner starts: `pull-worker`, and its
/// flags.
fn valid_args(args: &[String]) -> bool {
    let mut it = args.iter().map(String::as_str);
    if it.next() != Some("pull-worker") {
        return false;
    }
    while let Some(arg) = it.next() {
        match arg {
            "--require-userns" | "--self-test" => {}
            "--connect-port" | "--no-port-request" => {
                if it.next().is_none_or(|p| p.parse::<u16>().is_err()) {
                    return false;
                }
            }
            _ => return false,
        }
    }
    true
}

/// The program the spawner of a fetcher starts: its own binary as a pull
/// worker, with the arguments of `pull-worker` and the variables the workers
/// keep, nothing else.
pub fn worker_program(exe: &std::path::Path) -> std::io::Result<velarx_sys::spawner::Program> {
    velarx_sys::spawner::Program::open(&exe.to_string_lossy(), exe, valid_args, |name| {
        ENVIRONMENT.contains(&name)
    })
}

/// A worker the spawner started, as the front holds it.  Dropping it ends
/// the worker.  The front is not its parent and signals none: its life
/// socket tells how it ended.
pub struct Worker {
    pub pid: u32,
    stderr: Option<tokio::net::unix::pipe::Receiver>,
    life: tokio::net::unix::pipe::Receiver,
}

impl Worker {
    /// The worker's standard error (once).
    pub fn take_stderr(&mut self) -> Option<tokio::net::unix::pipe::Receiver> {
        self.stderr.take()
    }

    /// How the worker ended, as long as it takes.
    pub async fn wait(&mut self) -> std::io::Result<std::process::ExitStatus> {
        use std::os::unix::process::ExitStatusExt;
        use tokio::io::AsyncReadExt;
        let mut status = [0u8; 4];
        self.life.read_exact(&mut status).await?;
        Ok(std::process::ExitStatus::from_raw(i32::from_ne_bytes(
            status,
        )))
    }
}

/// Start a worker with `args` and the variables `env`, its standard input
/// `stdin`, its standard output and error one pipe the front reads, and
/// `names`, the channel on which it asks for names, as the descriptor 3.
pub async fn start_worker(
    spawner: &Arc<Spawner>,
    args: Vec<String>,
    env: Vec<(String, String)>,
    stdin: std::os::fd::OwnedFd,
    names: std::os::fd::OwnedFd,
) -> std::io::Result<Worker> {
    let spawner = spawner.clone();
    let (pipe_read, pipe_write) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC)?;
    let child = tokio::task::spawn_blocking(move || {
        use std::os::fd::AsFd;
        spawner.spawn(
            0,
            &args,
            &env,
            &[
                stdin.as_fd(),
                pipe_write.as_fd(),
                pipe_write.as_fd(),
                names.as_fd(),
            ],
        )
    })
    .await
    .map_err(std::io::Error::other)??;
    let pid = child.pid();
    Ok(Worker {
        pid,
        stderr: Some(tokio::net::unix::pipe::Receiver::from_owned_fd(pipe_read)?),
        life: tokio::net::unix::pipe::Receiver::from_owned_fd(child.into_life())?,
    })
}

pub(super) struct Conn {
    pub(super) stream: UnixStream,
    /// The worker: dropped with the connection, it ends it
    pub(super) worker: Option<Worker>,
    /// The last bytes the worker wrote to its standard error
    pub(super) tail: Arc<Mutex<Vec<u8>>>,
    /// The kills for memory of the cgroup before the worker was put in it
    pub(super) kills_before: u64,
    /// The ports it was started with
    pub(super) ports: Vec<u16>,
}

/// A worker being made ready: counted in [`Pool::warm`] until this is
/// dropped, by the end of its task or the task being dropped.
struct Warming(Arc<Pool>);

impl Warming {
    fn new(pool: &Arc<Pool>) -> Self {
        pool.warming
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Self(pool.clone())
    }
}

impl Drop for Warming {
    fn drop(&mut self) {
        self.0
            .warming
            .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    }
}

/// Whether a worker without a user namespace was already reported.
static NO_USERNS_TOLD: std::sync::Once = std::sync::Once::new();

/// Keep the last bytes a worker writes to its standard error.
pub(crate) async fn keep_tail(
    mut stderr: impl tokio::io::AsyncRead + Unpin,
    tail: Arc<Mutex<Vec<u8>>>,
) {
    use tokio::io::AsyncReadExt;
    let mut buf = [0u8; 1024];
    while let Ok(n @ 1..) = stderr.read(&mut buf).await {
        let mut t = tail.locked();
        t.extend_from_slice(&buf[..n]);
        let excess = t.len().saturating_sub(MAX_MESSAGE);
        t.drain(..excess);
    }
}

/// A signal by its name and number.
pub(crate) fn signal_name(signal: i32) -> String {
    let name = match signal {
        libc::SIGABRT => "SIGABRT",
        libc::SIGKILL => "SIGKILL",
        libc::SIGSEGV => "SIGSEGV",
        libc::SIGBUS => "SIGBUS",
        libc::SIGTERM => "SIGTERM",
        libc::SIGSYS => "SIGSYS",
        _ => return format!("signal {signal}"),
    };
    format!("signal {signal} ({name})")
}

/// `e`, `who` (a worker, the job) that is gone, with how it ended and its
/// last words.
pub(crate) fn describe_stop(
    who: &str,
    e: ImageError,
    status: Result<std::io::Result<std::process::ExitStatus>, tokio::time::error::Elapsed>,
    tail: &Mutex<Vec<u8>>,
) -> ImageError {
    use std::os::unix::process::ExitStatusExt;
    let how = match status {
        Ok(Ok(s)) => match (s.code(), s.signal()) {
            (Some(c), _) => format!("exited with status {c}"),
            (_, Some(sig)) => format!("was killed by {}", signal_name(sig)),
            _ => s.to_string(),
        },
        Ok(Err(err)) => format!("could not be waited for: {err}"),
        Err(_) => "did not end".to_string(),
    };
    let said = printable(String::from_utf8_lossy(&tail.locked()).trim());
    let ImageError::Registry(msg) = e else {
        return e;
    };
    if said.is_empty() {
        ImageError::Registry(format!("{msg} (the {who} {how})"))
    } else {
        ImageError::Registry(format!("{msg} (the {who} {how}: {said})"))
    }
}

impl Pool {
    pub(super) async fn spawn(&self) -> ImageResult<Conn> {
        self.spawn_with(&[]).await
    }

    /// A worker that asks for none of the ports `denied`.
    pub(super) async fn spawn_with(&self, denied: &[u16]) -> ImageResult<Conn> {
        let spawned_at = std::time::Instant::now();
        let (mine, theirs) = std::os::unix::net::UnixStream::pair().map_err(lost)?;
        mine.set_nonblocking(true).map_err(lost)?;
        let theirs: OwnedFd = theirs.into();
        // (the names the worker asks for are resolved here, for as long as
        // it holds its end)
        let (names, names_theirs) = std::os::unix::net::UnixStream::pair().map_err(lost)?;
        names.set_nonblocking(true).map_err(lost)?;
        let names = UnixStream::from_std(names).map_err(lost)?;
        let resolver = self
            .names
            .get()
            .cloned()
            .unwrap_or_else(|| Arc::new(crate::net::runner::System));
        tokio::spawn(async move {
            let served =
                crate::net::resolve::serve(names, resolver, crate::net::resolve::MAX_IN_FLIGHT);
            if let Err(e) = served.await {
                debug!("The names of a pull worker are no longer resolved: {e}");
            }
        });
        if let Some(c) = self.confinement.get() {
            c.check().await.map_err(worker_failed)?;
        }
        let mut args = vec!["pull-worker".to_string()];
        if self
            .require_userns
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            args.push("--require-userns".into());
        }
        args.extend(
            denied
                .iter()
                .flat_map(|p| ["--no-port-request".to_string(), p.to_string()]),
        );
        let ports = self.ports.locked().open.clone();
        args.extend(
            ports
                .iter()
                .flat_map(|p| ["--connect-port".to_string(), p.to_string()]),
        );
        let env = ENVIRONMENT
            .iter()
            .filter_map(|name| {
                let value = std::env::var(name).ok()?;
                Some(((*name).to_string(), value))
            })
            .collect();
        let mut worker = start_worker(&self.spawner, args, env, theirs, names_theirs.into())
            .await
            .map_err(|e| worker_failed(e.to_string()))?;
        let stderr_tail = Arc::new(Mutex::new(Vec::new()));
        if let Some(stderr) = worker.take_stderr() {
            tokio::spawn(keep_tail(stderr, stderr_tail.clone()));
        }
        let kills_before = self
            .confinement
            .get()
            .map_or(0, crate::net::cgroup::Confinement::memory_kills);
        if let Some(c) = self.confinement.get() {
            let pid = worker.pid;
            // (the worker has not read anything yet: it waits for a request)
            if let Err(e) = c.adopt(pid).await {
                if c.required() {
                    return Err(worker_failed(format!("cannot put it in its cgroup: {e}")));
                }
                debug!("Cannot put the pull worker {pid} in a cgroup: {e}");
            }
        }
        let mut stream = UnixStream::from_std(mine).map_err(lost)?;
        // Frames of a few hundred KiB: the default buffers (208 KiB) make a
        // chunk wait for the other side several times.
        for set in [
            rustix::net::sockopt::set_socket_send_buffer_size,
            rustix::net::sockopt::set_socket_recv_buffer_size,
        ] {
            let _ = set(&stream, SOCKET_BUFFER);
        }

        // A worker for URLs: no registry to greet; a worker that could not
        // confine itself answers the first request with why.
        if self.endpoints.is_empty() {
            return Ok(Conn {
                stream,
                worker: Some(worker),
                tail: stderr_tail,
                kills_before,
                ports,
            });
        }
        let hello = Request::Hello {
            endpoints: self.endpoints_for_a_worker(),
        };
        let started = async {
            write_frame(
                &mut stream,
                Kind::Request,
                &json(&hello).map_err(lost)?,
                &[],
            )
            .await
            .map_err(lost)?;
            let header = read_header(&mut stream, 0).await.map_err(lost)?;
            let body = read_bytes(&mut stream, header.json_len)
                .await
                .map_err(lost)?;
            match header.kind {
                Kind::Reply => {
                    let r: crate::net::proto::HelloReply = parse(&body).map_err(lost)?;
                    if !r.userns {
                        NO_USERNS_TOLD.call_once(|| {
                            tracing::warn!(
                                "the pull workers run without a user namespace of their own \
                                 (the kernel refuses one): Landlock, seccomp, no capability \
                                 only; [pull] require_userns = true refuses that"
                            )
                        });
                    }
                    Ok(())
                }
                Kind::Error => Err(error_of(&body)),
                _ => Err(worker_failed("unexpected answer to hello")),
            }
        };
        let started = tokio::time::timeout(START_TIMEOUT, started)
            .await
            .map_err(|_| worker_failed("it did not start"))
            .and_then(|r| r);
        if let Err(e) = started {
            // (a worker that stopped before it answered: how, and what it
            // said, which a "connection reset" does not)
            let status = tokio::time::timeout(WAIT_TIMEOUT, worker.wait()).await;
            return Err(describe_stop("worker", e, status, &stderr_tail));
        }
        debug!("Pull worker started in {:?}", spawned_at.elapsed());
        Ok(Conn {
            stream,
            worker: Some(worker),
            tail: stderr_tail,
            kills_before,
            ports,
        })
    }

    /// Have `n` workers (at most the pool's) idle or getting ready in the
    /// background: each connects to the registry and takes its token, so
    /// that the requests that follow find workers that have.
    pub fn warm(self: &Arc<Self>, n: usize) {
        use std::sync::atomic::Ordering::Relaxed;
        let have = self.idle.locked().len() + self.warming.load(Relaxed);
        for _ in have..n.min(self.max_workers) {
            // (it counts until the task ends or is dropped, even unpolled)
            let warming = Warming::new(self);
            let pool = self.clone();
            tokio::spawn(async move {
                let _warming = warming;
                if let Err(e) = pool.warm_one().await {
                    debug!("Cannot warm a pull worker: {e}");
                }
            });
        }
    }

    /// A worker of its own, ready for requests: it goes to the idle ones
    /// while it still holds its slot, so that a request waiting for a slot
    /// finds it.
    pub(super) async fn warm_one(self: &Arc<Self>) -> ImageResult<()> {
        let slot = match self.slots.clone().try_acquire_owned() {
            Ok(slot) => slot,
            Err(TryAcquireError::Closed) => return Err(worker_failed("shut down")),
            Err(TryAcquireError::NoPermits) => {
                let slot = self
                    .slots
                    .clone()
                    .acquire_owned()
                    .await
                    .map_err(|_| worker_failed("shut down"))?;
                // a worker that went idle while this one waited for its
                // slot is ready already: no more processes than slots
                if !self.idle.locked().is_empty() {
                    return Ok(());
                }
                slot
            }
        };
        let conn = self.spawn().await?;
        let mut x = self.start(conn, slot, (&Request::Warm, None), 0, 0).await?;
        match x.next().await {
            Ok(Event::Reply(_)) => Ok(()),
            Ok(Event::Data { .. }) => Err(worker_failed("data for a warm-up")),
            Err(f) => Err(f.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::valid_args;

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn a_worker_is_told_the_ports_it_asks_for_none_of_one_by_one() {
        assert!(valid_args(&args(&[
            "pull-worker",
            "--connect-port",
            "443",
            "--no-port-request",
            "22",
            "--no-port-request",
            "9000"
        ])));
        assert!(!valid_args(&args(&["pull-worker", "--no-port-request"])));
        assert!(!valid_args(&args(&[
            "pull-worker",
            "--no-port-request",
            "x"
        ])));
        assert!(!valid_args(&args(&["pull-worker", "--no-port-requests"])));
    }
}
