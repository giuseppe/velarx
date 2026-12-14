// SPDX-License-Identifier: Apache-2.0
//! Who is at the other end of a unix socket (`SO_PEERCRED`).  The answer is
//! read into libc's `ucred`: the kernel gives the pid 0 for a peer that the
//! pid namespace of the caller does not see, which a type whose pid cannot
//! be 0 cannot hold.

use std::io;
use std::os::fd::{AsFd, AsRawFd};

/// The credentials of a peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cred {
    /// None for a peer outside the pid namespace of the caller: it has no
    /// number here, so there is nothing to signal, to open or to compare.
    pub pid: Option<i32>,
    pub uid: u32,
}

/// The credentials of the process at the other end of the unix socket
/// `sock`.
pub fn cred<Fd: AsFd>(sock: Fd) -> io::Result<Cred> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let size = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let mut len = size;
    // SAFETY: SO_PEERCRED writes at most `len` bytes of a `ucred`, a plain
    // structure of integers, and its length through the two pointers, which
    // point at locals that outlive the call.
    let r = unsafe {
        libc::getsockopt(
            sock.as_fd().as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            std::ptr::addr_of_mut!(cred).cast(),
            &mut len,
        )
    };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    // (a shorter answer would leave the uid at 0, which is root's)
    if len != size {
        return Err(io::Error::from(io::ErrorKind::InvalidData));
    }
    Ok(Cred {
        pid: (cred.pid > 0).then_some(cred.pid),
        uid: cred.uid,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_peer_of_a_socket_pair_is_this_process() {
        let (a, _b) = std::os::unix::net::UnixStream::pair().unwrap();
        let cred = cred(&a).unwrap();
        assert_eq!(cred.pid, Some(std::process::id() as i32));
        assert_eq!(cred.uid, rustix::process::geteuid().as_raw());
    }
}
