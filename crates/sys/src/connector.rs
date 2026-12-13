// SPDX-License-Identifier: Apache-2.0
//! The connections of a process that confines itself ([`Connector`]).

use std::os::fd::AsRawFd as _;

/// The connections of a process that may look up no UNIX socket: a process
/// forked before the confinement connects to the one socket it was given and
/// passes each connection back as a descriptor, so that the confined process
/// holds no right to resolve any path (Landlock denies every connect by
/// name) and can only ask for a connection to that socket.  The helper does
/// nothing else: it ends when the process that started it does.
#[derive(Debug)]
pub struct Connector {
    requests: std::sync::Mutex<std::os::fd::OwnedFd>,
    /// The requests of [`Connector::connect_async`] that were sent and
    /// whose replies were not read (the call was dropped meanwhile): they
    /// are read, and what they carry closed, before the next request, by
    /// either way of asking.
    owed: std::sync::atomic::AtomicU32,
    /// One request at a time waits for its reply in
    /// [`Connector::connect_async`].
    #[cfg(feature = "tokio")]
    turn: tokio::sync::Mutex<()>,
}

impl Connector {
    /// Start the helper for `path` (this process must have one thread).
    /// It waits for a socket that does not take the connection (its backlog
    /// is full) as long as that takes.
    pub fn start(path: &std::path::Path) -> std::io::Result<Self> {
        Self::fork(path, None)
    }

    /// [`Connector::start`] whose helper gives a socket that does not take
    /// the connection `timeout` (not zero) before it answers `ETIMEDOUT`.
    pub fn start_with_timeout(
        path: &std::path::Path,
        timeout: std::time::Duration,
    ) -> std::io::Result<Self> {
        Self::fork(path, Some(timeout))
    }

    fn fork(path: &std::path::Path, timeout: Option<std::time::Duration>) -> std::io::Result<Self> {
        let (ours, theirs) = crate::scm::seqpacket_pair()?;
        match crate::process::fork_single_threaded("the connector")? {
            crate::process::Fork::Child(child) => {
                // (no handler of the process: see the other start)
                crate::signal::reset_handlers();
                // (nothing of the process but the pair: its listeners, its
                // credentials...)
                child.close_all_but(&[theirs.as_raw_fd(), ours.as_raw_fd()]);
                serve(&theirs, ours, path, timeout);
                crate::process::exit_now(0)
            }
            crate::process::Fork::Parent(_) => Ok(Self::of(ours)),
        }
    }

    /// [`Connector::start`] for the main thread of a test binary, which
    /// waits for the thread that runs the test.
    pub fn start_beside_idle_threads(path: &std::path::Path) -> std::io::Result<Self> {
        Self::beside_idle_threads(path, None)
    }

    /// [`Connector::start_with_timeout`] as
    /// [`Connector::start_beside_idle_threads`].
    pub fn start_beside_idle_threads_with_timeout(
        path: &std::path::Path,
        timeout: std::time::Duration,
    ) -> std::io::Result<Self> {
        Self::beside_idle_threads(path, Some(timeout))
    }

    fn beside_idle_threads(
        path: &std::path::Path,
        timeout: Option<std::time::Duration>,
    ) -> std::io::Result<Self> {
        use std::os::fd::{AsRawFd, FromRawFd};
        let (ours, theirs) = crate::scm::seqpacket_pair()?;
        let (raw, child_path) = (ours.as_raw_fd(), path.to_path_buf());
        crate::process::fork_beside_idle_threads(move |child| {
            // (no handler of the process: the one of a runtime's signal
            // driver writes a byte to the descriptor it knew, which is
            // closed below and may be another connection when a signal
            // comes)
            crate::signal::reset_handlers();
            child.close_all_but(&[theirs.as_raw_fd(), raw]);
            // SAFETY: the child has its own copy of the descriptor `ours`
            // owns in the parent, and owns it here.
            let copy = unsafe { std::os::fd::OwnedFd::from_raw_fd(raw) };
            serve(&theirs, copy, &child_path, timeout);
            0
        })?;
        Ok(Self::of(ours))
    }

    fn of(requests: std::os::fd::OwnedFd) -> Self {
        Self {
            requests: std::sync::Mutex::new(requests),
            owed: std::sync::atomic::AtomicU32::new(0),
            #[cfg(feature = "tokio")]
            turn: tokio::sync::Mutex::new(()),
        }
    }

    /// A new connection to the socket (blocking until the helper has
    /// connected).
    pub fn connect(&self) -> std::io::Result<std::os::unix::net::UnixStream> {
        use std::sync::atomic::Ordering::SeqCst;
        let requests = self.requests.lock().unwrap_or_else(|e| e.into_inner());
        // (the replies of requests that were dropped are not ours: read
        // them, and drop what they carry)
        while self.owed.load(SeqCst) > 0 {
            let mut reply = [0u8; 4];
            let got = crate::scm::recv(&*requests, &mut reply, 1, rustix::net::RecvFlags::empty());
            self.owed.fetch_sub(1, SeqCst);
            got?;
        }
        let fd = crate::scm::ask_for_fd(&*requests, &[0], "the connector")?;
        Ok(std::os::unix::net::UnixStream::from(fd))
    }
}

#[cfg(feature = "tokio")]
impl Connector {
    /// [`Connector::connect`] that waits for the helper without blocking
    /// the thread: a socket that does not take the connection (its backlog
    /// is full) holds the helper, for the timeout it was started with at
    /// most when it has one, and the runtime goes on meanwhile.  A call that is dropped
    /// leaves its reply to be read by the next one, of either kind; the two
    /// are not to run at the same time on one connector.
    pub async fn connect_async(&self) -> std::io::Result<std::os::unix::net::UnixStream> {
        use std::sync::atomic::Ordering::SeqCst;
        use tokio::io::Interest;
        let _turn = self.turn.lock().await;
        let watch = {
            let requests = self.requests.lock().unwrap_or_else(|e| e.into_inner());
            crate::fd::register(requests.try_clone()?, Interest::READABLE)?
        };
        while self.owed.load(SeqCst) > 0 {
            // (the reply of a request that was dropped: not ours)
            let _ = self.reply(&watch).await;
            self.owed.fetch_sub(1, SeqCst);
        }
        {
            let requests = self.requests.lock().unwrap_or_else(|e| e.into_inner());
            crate::scm::send(&*requests, &[0], &[])?;
        }
        self.owed.fetch_add(1, SeqCst);
        let fd = self.reply(&watch).await;
        self.owed.fetch_sub(1, SeqCst);
        Ok(std::os::unix::net::UnixStream::from(fd?))
    }

    /// The reply of the helper to a request, when it comes.
    async fn reply(
        &self,
        watch: &tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>,
    ) -> std::io::Result<std::os::fd::OwnedFd> {
        loop {
            let mut ready = watch.readable().await?;
            let mut reply = [0u8; 4];
            let got = {
                let requests = self.requests.lock().unwrap_or_else(|e| e.into_inner());
                crate::scm::recv(&*requests, &mut reply, 1, rustix::net::RecvFlags::DONTWAIT)
            };
            match got {
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => ready.clear_ready(),
                Err(e) => return Err(e),
                Ok(got) => {
                    return match got.fds.into_iter().next() {
                        Some(fd) => Ok(fd),
                        None if got.bytes == 4 => {
                            Err(std::io::Error::from_raw_os_error(i32::from_le_bytes(reply)))
                        }
                        None => Err(std::io::Error::other("the connector is gone")),
                    };
                }
            }
        }
    }
}

/// A connection to the socket at `path`, whatever the length of the path
/// (through an `O_PATH` descriptor of it, as a socket address holds 107
/// bytes at most).
fn connect_long(
    path: &std::path::Path,
    timeout: Option<std::time::Duration>,
) -> std::io::Result<std::os::unix::net::UnixStream> {
    use rustix::net::sockopt::{set_socket_timeout, Timeout};
    use rustix::net::{AddressFamily, SocketFlags, SocketType};
    let fd = rustix::fs::open(
        path,
        rustix::fs::OFlags::PATH | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )?;
    let address = rustix::net::SocketAddrUnix::new(crate::fd::proc_str(&fd))?;
    let socket = rustix::net::socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC,
        None,
    )?;
    // (a connect to a socket whose queue is full waits for room, for the
    // send timeout of the socket at most when it has one, and then fails
    // with EAGAIN)
    set_socket_timeout(&socket, Timeout::Send, timeout)?;
    loop {
        match rustix::net::connect(&socket, &address) {
            Ok(()) => break,
            Err(rustix::io::Errno::INTR) => {}
            Err(rustix::io::Errno::AGAIN) => {
                // (an error with an errno: the reply to the process keeps it)
                return Err(std::io::Error::from_raw_os_error(libc::ETIMEDOUT));
            }
            Err(e) => return Err(e.into()),
        }
    }
    // (the process is handed the socket with no timeout of its own)
    set_socket_timeout(&socket, Timeout::Send, None)?;
    Ok(std::os::unix::net::UnixStream::from(socket))
}

/// The helper: connect to `path` for each request on `theirs` (the process
/// that asked closes `ours` in the child), until the requests end.
fn serve(
    theirs: &std::os::fd::OwnedFd,
    ours: std::os::fd::OwnedFd,
    path: &std::path::Path,
    timeout: Option<std::time::Duration>,
) {
    drop(ours);
    let mut byte = [0u8; 1];
    // (an end of file: the process that started this is gone)
    while let Ok(got) = crate::scm::recv(theirs, &mut byte, 0, rustix::net::RecvFlags::empty()) {
        if got.bytes == 0 {
            break;
        }
        if crate::scm::reply_fd(theirs, connect_long(path, timeout)).is_err() {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The socket may be at a path a socket address cannot hold (the
    /// services directory of a store in a long path): the helper connects
    /// through a descriptor of it.
    #[test]
    fn a_socket_at_a_long_path_is_reached() {
        let dir = tempfile::tempdir().unwrap();
        // (a directory per component: each short, the whole beyond 107 bytes)
        let mut path = dir.path().to_path_buf();
        while path.as_os_str().len() < 120 {
            path.push("a-directory-with-a-long-name");
        }
        std::fs::create_dir_all(&path).unwrap();
        let socket = path.join("engine");
        let fd = rustix::fs::open(
            &path,
            rustix::fs::OFlags::PATH | rustix::fs::OFlags::DIRECTORY,
            rustix::fs::Mode::empty(),
        )
        .unwrap();
        let listener =
            std::os::unix::net::UnixListener::bind(crate::fd::proc_path(&fd).join("engine"))
                .unwrap();
        let connector = Connector::start_beside_idle_threads(&socket).unwrap();
        let stream = connector.connect().unwrap();
        let (accepted, _) = listener.accept().unwrap();
        // (the timeout of the connect does not stay on what is handed over)
        assert_eq!(stream.write_timeout().unwrap(), None);
        drop((stream, accepted));
        // (a socket that is not there is the error of the connect)
        let missing = Connector::start_beside_idle_threads(&path.join("none")).unwrap();
        assert_eq!(
            missing.connect().unwrap_err().raw_os_error(),
            Some(libc::ENOENT)
        );
    }

    /// A socket that takes no connection (its queue is full) is answered
    /// with a timeout, as an error of the system.
    #[test]
    fn a_full_queue_is_a_timeout() {
        use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("full.sock");
        let address = SocketAddrUnix::new(&path).unwrap();
        let listener = rustix::net::socket_with(
            AddressFamily::UNIX,
            SocketType::STREAM,
            SocketFlags::NONBLOCK,
            None,
        )
        .unwrap();
        rustix::net::bind(&listener, &address).unwrap();
        rustix::net::listen(&listener, 0).unwrap();
        let mut queued = Vec::new();
        loop {
            let client = rustix::net::socket_with(
                AddressFamily::UNIX,
                SocketType::STREAM,
                SocketFlags::NONBLOCK,
                None,
            )
            .unwrap();
            if rustix::net::connect(&client, &address).is_err() {
                break;
            }
            queued.push(client);
        }
        let timeout = std::time::Duration::from_millis(300);
        let connector = Connector::start_beside_idle_threads_with_timeout(&path, timeout).unwrap();
        let started = std::time::Instant::now();
        let e = connector.connect().unwrap_err();
        // (it waited for room, it was not refused at once, and it waited as
        // long as it was told to)
        assert!(started.elapsed() >= timeout / 2);
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        assert_eq!(e.raw_os_error(), Some(libc::ETIMEDOUT), "{e}");
        assert_eq!(e.kind(), std::io::ErrorKind::TimedOut);
        drop(queued);
    }
}
