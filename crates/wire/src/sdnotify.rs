// SPDX-License-Identifier: Apache-2.0
//! The little of systemd that the daemon needs, without libsystemd: the
//! notification socket (`NOTIFY_SOCKET`), the watchdog, socket activation
//! (`LISTEN_FDS`) and the file descriptor store (`FDSTORE=1`).

use std::io::IoSlice;
use std::mem::MaybeUninit;
use std::os::fd::{BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixDatagram;
use std::sync::OnceLock;
use std::time::Duration;

/// The first descriptor passed by systemd.
const LISTEN_FDS_START: i32 = 3;

/// Send `state` to the socket `path` (an `@` prefix is an abstract socket).
pub fn notify_to(path: &[u8], state: &str) -> std::io::Result<()> {
    let addr = velarx_base::sdnotify::address(path)?;
    let sock = UnixDatagram::unbound()?;
    sock.send_to_addr(state.as_bytes(), &addr)?;
    Ok(())
}

/// Hand `fd` to the file descriptor store of the service manager of the
/// socket `path`, named `name` ([`fdname_is_valid`]): it comes back at the
/// next start of the service in `LISTEN_FDS`, named in `LISTEN_FDNAMES`.
/// The manager does not watch it (`FDPOLL=0`: a file, not a socket).  A unit
/// without a store (`FileDescriptorStoreMax=0`) or a full one drops it, which
/// the manager logs: the sender is not told.
pub fn store_fd_to(path: &[u8], name: &str, fd: BorrowedFd<'_>) -> std::io::Result<()> {
    use rustix::net::{sendmsg, SendAncillaryBuffer, SendAncillaryMessage, SendFlags};
    if !fdname_is_valid(name) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{name:?} is not a name of a stored descriptor"),
        ));
    }
    let sock = UnixDatagram::unbound()?;
    sock.connect_addr(&velarx_base::sdnotify::address(path)?)?;
    let state = format!("FDSTORE=1\nFDNAME={name}\nFDPOLL=0");
    let fds = [fd];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    control.push(SendAncillaryMessage::ScmRights(&fds));
    let iov = [IoSlice::new(state.as_bytes())];
    loop {
        match sendmsg(&sock, &iov, &mut control, SendFlags::NOSIGNAL) {
            Ok(_) => return Ok(()),
            Err(rustix::io::Errno::INTR) => {}
            Err(e) => return Err(e.into()),
        }
    }
}

/// Take the descriptors named `name` out of the file descriptor store of the
/// service manager of the socket `path` (`FDSTOREREMOVE=1`).
pub fn remove_stored_to(path: &[u8], name: &str) -> std::io::Result<()> {
    if !fdname_is_valid(name) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{name:?} is not a name of a stored descriptor"),
        ));
    }
    notify_to(path, &format!("FDSTOREREMOVE=1\nFDNAME={name}"))
}

/// Whether the service manager takes `name` for a descriptor (systemd's
/// `fdname_is_valid`): 1 to 255 printable ASCII characters but `:`, which
/// separates the names in `LISTEN_FDNAMES`.
pub fn fdname_is_valid(name: &str) -> bool {
    !name.is_empty() && name.len() <= 255 && name.bytes().all(|b| b.is_ascii_graphic() && b != b':')
}

/// What the service manager told this process through the environment.
struct Manager {
    notify_socket: Option<std::ffi::OsString>,
    watchdog: Option<Duration>,
    watchdog_usec: Option<std::ffi::OsString>,
    /// `FDSTORE`: the number of descriptors the manager keeps for the
    /// service (`FileDescriptorStoreMax`), as it said
    fd_store: Option<std::ffi::OsString>,
}

static MANAGER: OnceLock<Manager> = OnceLock::new();

/// Take `NOTIFY_SOCKET` and the watchdog settings from the environment and
/// remove them, so that no child (monitors, the OCI runtime, containers)
/// inherits the service's notification socket: with `NotifyAccess=all` a
/// child could otherwise change the state or the main pid of the service.
/// Later calls keep the first values.
///
/// Call it early, before any thread is started (it changes the environment).
pub fn take_manager_env() {
    MANAGER.get_or_init(|| {
        let manager = Manager {
            watchdog_usec: std::env::var_os("WATCHDOG_USEC"),
            notify_socket: std::env::var_os("NOTIFY_SOCKET"),
            watchdog: watchdog_interval(
                std::env::var("WATCHDOG_USEC").ok().as_deref(),
                std::env::var("WATCHDOG_PID").ok().as_deref(),
            ),
            fd_store: std::env::var_os("FDSTORE"),
        };
        for var in ["NOTIFY_SOCKET", "WATCHDOG_USEC", "WATCHDOG_PID", "FDSTORE"] {
            std::env::remove_var(var);
        }
        manager
    });
}

/// The `NOTIFY_SOCKET` that `take_manager_env` took, for a process that
/// hands it on to the one the service manager should hear from (the engine
/// to the monitor of a container).
pub fn notify_socket() -> Option<std::ffi::OsString> {
    MANAGER.get().and_then(|m| m.notify_socket.clone())
}

/// The notification socket of a service manager that keeps descriptors for
/// this service (`FDSTORE` greater than 0, which systemd sets when the unit
/// has `FileDescriptorStoreMax`): what is handed to it there comes back at
/// the next start of the service.  None: nothing outlives this process but
/// what it passes on itself.
pub fn fd_store() -> Option<std::ffi::OsString> {
    let m = MANAGER.get()?;
    let n = m.fd_store.as_ref()?.to_str()?.trim().parse::<u32>().ok()?;
    m.notify_socket.clone().filter(|s| n > 0 && !s.is_empty())
}

/// What `take_manager_env` took, for this process again after an exec of
/// itself (a restart): `NOTIFY_SOCKET`, `FDSTORE` and the watchdog, for its
/// pid.
pub fn manager_env() -> Vec<(&'static str, std::ffi::OsString)> {
    let mut env = Vec::new();
    if let Some(m) = MANAGER.get() {
        if let Some(s) = &m.notify_socket {
            env.push(("NOTIFY_SOCKET", s.clone()));
        }
        if let Some(n) = &m.fd_store {
            env.push(("FDSTORE", n.clone()));
        }
        if let (Some(u), Some(_)) = (&m.watchdog_usec, m.watchdog) {
            env.push(("WATCHDOG_USEC", u.clone()));
            env.push(("WATCHDOG_PID", std::process::id().to_string().into()));
        }
    }
    env
}

/// Send `state` to the service manager; false when there is none or the
/// message could not be sent.  Only what `take_manager_env` took is used.
pub fn notify(state: &str) -> bool {
    let Some(path) = MANAGER.get().and_then(|m| m.notify_socket.as_ref()) else {
        return false;
    };
    match notify_to(path.as_bytes(), state) {
        Ok(()) => true,
        Err(e) => {
            tracing::warn!("Cannot notify systemd: {e}");
            false
        }
    }
}

/// The interval at which `WATCHDOG=1` has to be sent: half of
/// `WATCHDOG_USEC`, if it is for this process (`WATCHDOG_PID` is optional).
pub fn watchdog_interval(usec: Option<&str>, pid: Option<&str>) -> Option<Duration> {
    if let Some(pid) = pid {
        if pid.parse::<u32>().ok()? != std::process::id() {
            return None;
        }
    }
    let usec: u64 = usec?.trim().parse().ok()?;
    (usec > 0).then(|| Duration::from_micros(usec / 2).max(Duration::from_millis(1)))
}

/// The `WATCHDOG_USEC` of the unit when it is for this process, the period
/// in which the service manager wants `WATCHDOG=1`.
pub fn watchdog_usec() -> Option<String> {
    let m = MANAGER.get()?;
    m.watchdog?;
    m.watchdog_usec
        .as_ref()?
        .to_str()
        .map(|u| u.trim().to_string())
}

/// The watchdog interval of this process, as taken by `take_manager_env`.
pub fn watchdog() -> Option<Duration> {
    MANAGER.get().and_then(|m| m.watchdog)
}

/// A socket passed by systemd.
pub struct ActivatedFd {
    pub fd: OwnedFd,
    pub name: Option<String>,
}

/// The number of descriptors systemd passed to `pid`.
pub fn parse_listen_fds(listen_pid: Option<&str>, listen_fds: Option<&str>, pid: u32) -> usize {
    let (Some(p), Some(n)) = (listen_pid, listen_fds) else {
        return 0;
    };
    if p.trim().parse::<u32>() != Ok(pid) {
        return 0;
    }
    // Bounded: a hostile value cannot make us claim arbitrary descriptors.
    n.trim()
        .parse::<usize>()
        .ok()
        .filter(|n| *n <= 1024)
        .unwrap_or(0)
}

/// Take the sockets that systemd passed (the environment variables are
/// removed so that children do not inherit them).
///
/// The start-up token says that nothing else owns the descriptors from 3
/// on.
pub fn take_listen_fds(startup: &velarx_sys::fd::Startup) -> Vec<ActivatedFd> {
    let n = parse_listen_fds(
        std::env::var("LISTEN_PID").ok().as_deref(),
        std::env::var("LISTEN_FDS").ok().as_deref(),
        std::process::id(),
    );
    let names = std::env::var("LISTEN_FDNAMES").ok();
    std::env::remove_var("LISTEN_PID");
    std::env::remove_var("LISTEN_FDS");
    std::env::remove_var("LISTEN_FDNAMES");
    let mut names = names.as_deref().map(|s| s.split(':')).into_iter().flatten();
    (0..n)
        .filter_map(|i| {
            let name = names.next().map(str::to_string);
            let fd = startup.adopt(LISTEN_FDS_START + i as i32)?;
            if let Err(e) = rustix::io::fcntl_setfd(&fd, rustix::io::FdFlags::CLOEXEC) {
                tracing::warn!(
                    "cannot set close-on-exec on the activated descriptor {}: {e}",
                    LISTEN_FDS_START + i as i32
                );
            }
            Some(ActivatedFd { fd, name })
        })
        .collect()
}

/// A datagram of a notification socket and the descriptors it carried: what a
/// service manager receives (for the tests that stand in for one).
#[cfg(any(test, feature = "test-support"))]
pub fn receive_with_fds(socket: &UnixDatagram) -> std::io::Result<(String, Vec<OwnedFd>)> {
    use rustix::net::{recvmsg, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags};
    let mut buf = vec![0u8; 4096];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(16))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let n = loop {
        let mut iov = [std::io::IoSliceMut::new(&mut buf)];
        match recvmsg(socket, &mut iov, &mut control, RecvFlags::CMSG_CLOEXEC) {
            Ok(r) => break r.bytes,
            Err(rustix::io::Errno::INTR) => {}
            Err(e) => return Err(e.into()),
        }
    };
    let mut fds = Vec::new();
    for m in control.drain() {
        if let RecvAncillaryMessage::ScmRights(received) = m {
            fds.extend(received);
        }
    }
    Ok((String::from_utf8_lossy(&buf[..n]).into_owned(), fds))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::SocketAddr;

    #[test]
    fn notify_reaches_a_path_socket() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notify");
        let rx = UnixDatagram::bind(&path).unwrap();
        notify_to(path.as_os_str().as_bytes(), "READY=1\nSTATUS=up").unwrap();
        let mut buf = [0u8; 64];
        let n = rx.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"READY=1\nSTATUS=up");
    }

    #[test]
    fn notify_reaches_an_abstract_socket() {
        let name = format!("velarx-test-{}", std::process::id());
        let rx = UnixDatagram::bind_addr(&SocketAddr::from_abstract_name(&name).unwrap()).unwrap();
        notify_to(format!("@{name}").as_bytes(), "STOPPING=1").unwrap();
        let mut buf = [0u8; 16];
        let n = rx.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"STOPPING=1");
    }

    #[test]
    fn notify_errors_are_reported() {
        assert!(notify_to(b"", "READY=1").is_err());
        assert!(notify_to(b"/nonexistent/dir/sock", "READY=1").is_err());
    }

    #[test]
    fn watchdog_is_half_the_period() {
        let me = std::process::id().to_string();
        assert_eq!(
            watchdog_interval(Some("2000000"), None),
            Some(Duration::from_secs(1))
        );
        assert_eq!(
            watchdog_interval(Some("2000000"), Some(&me)),
            Some(Duration::from_secs(1))
        );
        assert_eq!(watchdog_interval(Some("2000000"), Some("1")), None);
        assert_eq!(watchdog_interval(Some("0"), None), None);
        assert_eq!(watchdog_interval(Some("x"), None), None);
        assert_eq!(watchdog_interval(None, None), None);
    }

    /// What the manager is sent: the descriptor with its name, unwatched,
    /// and the removal by name.
    #[test]
    fn a_descriptor_goes_to_the_store_by_name_and_is_taken_out() {
        use std::os::fd::AsFd;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notify");
        let rx = UnixDatagram::bind(&path).unwrap();
        let path = path.as_os_str().as_bytes();
        let memfd = velarx_base::sealed::sealed_memory(b"kept").unwrap();
        store_fd_to(path, "kept.1", memfd.as_fd()).unwrap();
        let (state, fds) = receive_with_fds(&rx).unwrap();
        assert_eq!(state, "FDSTORE=1\nFDNAME=kept.1\nFDPOLL=0");
        assert_eq!(fds.len(), 1);
        let file = std::fs::File::from(fds.into_iter().next().unwrap());
        assert_eq!(
            velarx_base::sealed::read_sealed_whole(&file, 16).unwrap(),
            b"kept"
        );
        remove_stored_to(path, "kept.1").unwrap();
        let (state, fds) = receive_with_fds(&rx).unwrap();
        assert_eq!(state, "FDSTOREREMOVE=1\nFDNAME=kept.1");
        assert!(fds.is_empty());
    }

    #[test]
    fn the_names_of_stored_descriptors_are_checked() {
        assert!(fdname_is_valid("velarx-lazy-access.12"));
        for bad in ["", "a:b", "a b", "a\nb", &"x".repeat(256), "é"] {
            assert!(!fdname_is_valid(bad), "{bad:?}");
        }
        assert!(fdname_is_valid(&"x".repeat(255)));
        let memfd = velarx_base::sealed::sealed_memory(b"x").unwrap();
        let e = store_fd_to(b"/nonexistent", "a:b", std::os::fd::AsFd::as_fd(&memfd));
        assert_eq!(e.unwrap_err().kind(), std::io::ErrorKind::InvalidInput);
        assert!(remove_stored_to(b"/nonexistent", "a\nFDSTORE=1").is_err());
    }

    #[test]
    fn listen_fds_are_checked() {
        assert_eq!(parse_listen_fds(Some("10"), Some("2"), 10), 2);
        assert_eq!(parse_listen_fds(Some("9"), Some("2"), 10), 0);
        assert_eq!(parse_listen_fds(Some("10"), Some("-1"), 10), 0);
        assert_eq!(parse_listen_fds(Some("10"), Some("99999"), 10), 0);
        assert_eq!(parse_listen_fds(None, Some("1"), 10), 0);
        assert_eq!(parse_listen_fds(Some("10"), None, 10), 0);
    }
}
