// SPDX-License-Identifier: Apache-2.0
//! The notification socket of the service manager (`NOTIFY_SOCKET`,
//! systemd's protocol: datagrams of `KEY=VALUE` lines, `@` naming an
//! abstract socket), for a process that confines itself: the socket is
//! connected before, and a connected socket sends with no lookup of a name,
//! which Landlock refuses once it is enforced (the scopes refuse an
//! abstract socket outside the domain, `ResolveUnix` a socket by path).

use std::ffi::{OsStr, OsString};
use std::io;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::{SocketAddr, UnixDatagram};

/// The address of the socket `path` (an `@` prefix is an abstract socket).
pub fn address(path: &[u8]) -> io::Result<SocketAddr> {
    match path {
        [] => Err(io::ErrorKind::InvalidInput.into()),
        [b'@', name @ ..] => SocketAddr::from_abstract_name(name),
        _ => SocketAddr::from_pathname(OsStr::from_bytes(path)),
    }
}

/// A datagram socket connected to the notification socket of the service
/// manager.
pub struct Notifier {
    socket: UnixDatagram,
    path: OsString,
}

impl Notifier {
    /// Take `NOTIFY_SOCKET` out of the environment (no child inherits it: one
    /// would speak for this process) and connect to it; none when it is not
    /// set.  Call it before a thread is started (it changes the
    /// environment) and before a child is.
    pub fn take() -> io::Result<Option<Self>> {
        let Some(path) = std::env::var_os("NOTIFY_SOCKET") else {
            return Ok(None);
        };
        std::env::remove_var("NOTIFY_SOCKET");
        if path.is_empty() {
            return Ok(None);
        }
        Self::connect(path).map(Some)
    }

    /// A notifier of the socket `path`.
    pub fn connect(path: OsString) -> io::Result<Self> {
        let socket = UnixDatagram::unbound()
            .and_then(|socket| {
                socket.connect_addr(&address(path.as_bytes())?)?;
                Ok(socket)
            })
            .map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!("the notification socket {}: {e}", path.display()),
                )
            })?;
        Ok(Self { socket, path })
    }

    /// Send `state` (`READY=1`, lines of `KEY=VALUE`).
    pub fn notify(&self, state: &str) -> io::Result<()> {
        self.socket.send(state.as_bytes()).map(drop).map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("the notification socket {}: {e}", self.path.display()),
            )
        })
    }

    /// The socket, as `NOTIFY_SOCKET` named it.
    pub fn path(&self) -> &OsStr {
        &self.path
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_notifier_reaches_a_path_socket() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notify");
        let rx = UnixDatagram::bind(&path).unwrap();
        let notifier = Notifier::connect(path.clone().into()).unwrap();
        notifier.notify("READY=1").unwrap();
        let mut buf = [0u8; 16];
        let n = rx.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"READY=1");
        assert_eq!(notifier.path(), path.as_os_str());
    }

    #[test]
    fn a_notifier_reaches_an_abstract_socket() {
        let name = format!("velarx-base-test-{}", std::process::id());
        let rx = UnixDatagram::bind_addr(&SocketAddr::from_abstract_name(&name).unwrap()).unwrap();
        let notifier = Notifier::connect(format!("@{name}").into()).unwrap();
        notifier.notify("READY=1\nSTATUS=up").unwrap();
        let mut buf = [0u8; 32];
        let n = rx.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"READY=1\nSTATUS=up");
    }

    #[test]
    fn a_socket_that_is_not_there_is_said() {
        let e = Notifier::connect("/nonexistent/dir/sock".into())
            .err()
            .unwrap();
        assert!(e.to_string().contains("/nonexistent/dir/sock"), "{e}");
        assert!(Notifier::connect(OsString::new()).is_err());
    }
}
