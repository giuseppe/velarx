// SPDX-License-Identifier: Apache-2.0
//! The listener of seccomp notifications (`SCMP_ACT_NOTIFY`): the
//! descriptor the OCI runtime hands over (`listenerPath`), the system calls
//! that wait for an answer, and the answers.  `ioctl_list(2)` of
//! seccomp(2): `SECCOMP_IOCTL_NOTIF_RECV`, `SEND` and `ID_VALID`.

use crate::ioctl::{fill_arg, read_arg};
use std::io;
use std::os::fd::BorrowedFd;

/// `SECCOMP_IOCTL_NOTIF_RECV`: `_IOWR('!', 0, struct seccomp_notif)`
const NOTIF_RECV: libc::c_ulong = 0xc050_2100;
/// `SECCOMP_IOCTL_NOTIF_SEND`: `_IOWR('!', 1, struct seccomp_notif_resp)`
const NOTIF_SEND: libc::c_ulong = 0xc018_2101;
/// `SECCOMP_IOCTL_NOTIF_ID_VALID`: `_IOW('!', 2, __u64)`
const NOTIF_ID_VALID: libc::c_ulong = 0x4008_2102;

/// `struct seccomp_data`: the system call that was made.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Data {
    pub nr: i32,
    pub arch: u32,
    pub instruction_pointer: u64,
    pub args: [u64; 6],
}

/// `struct seccomp_notif`: a system call that waits for an answer.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Notification {
    pub id: u64,
    /// The thread that made the call, in the namespace of the listener
    pub pid: u32,
    pub flags: u32,
    pub data: Data,
}

#[repr(C)]
#[derive(Default)]
struct Response {
    id: u64,
    val: i64,
    error: i32,
    flags: u32,
}

/// The next call that waits for an answer; the call blocks until there is
/// one, and fails with `ENOENT` when the call was interrupted before it was
/// read, and `EBADF`-like errors when every process of the filter is gone.
pub fn receive(listener: BorrowedFd<'_>) -> io::Result<Notification> {
    let mut n = Notification::default();
    fill_arg(listener, NOTIF_RECV, &mut n)?;
    Ok(n)
}

/// Answer the call `id` as if it had failed with `errno` (a positive
/// number): the process sees `-errno`.
pub fn deny(listener: BorrowedFd<'_>, id: u64, errno: i32) -> io::Result<()> {
    let r = Response {
        id,
        val: 0,
        error: -errno,
        flags: 0,
    };
    read_arg(listener, NOTIF_SEND, &r).map(|_| ())
}

/// Whether the call `id` still waits (its thread did not die or get a
/// signal).
pub fn is_waiting(listener: BorrowedFd<'_>, id: u64) -> bool {
    read_arg(listener, NOTIF_ID_VALID, &id).is_ok()
}

const X86_64: &str = include_str!("seccomp_notify/x86_64.txt");
const AARCH64: &str = include_str!("seccomp_notify/aarch64.txt");

/// `AUDIT_ARCH_X86_64` and `AUDIT_ARCH_AARCH64`
const AUDIT_X86_64: u32 = 0xc000_003e;
const AUDIT_AARCH64: u32 = 0xc000_00b7;

/// The name of the system call `nr` of the architecture `arch` (the
/// `AUDIT_ARCH_*` of the notification), or `syscall NR` when this does not
/// know it.
pub fn syscall_name(arch: u32, nr: i32) -> String {
    let table = match arch {
        AUDIT_X86_64 => X86_64,
        AUDIT_AARCH64 => AARCH64,
        _ => "",
    };
    table
        .lines()
        .filter_map(|l| l.split_once('\t'))
        .find(|(n, _)| n.parse::<i32>() == Ok(nr))
        .map_or_else(|| format!("syscall {nr}"), |(_, name)| name.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_structures_are_the_sizes_the_requests_say() {
        assert_eq!(std::mem::size_of::<Data>(), 64);
        assert_eq!(std::mem::size_of::<Notification>(), 80);
        assert_eq!(std::mem::size_of::<Response>(), 24);
        // _IOWR('!', n, T): direction 3, the size, the type '!', the number
        let iowr = |n: u32, size: usize| (3 << 30) | ((size as u32) << 16) | (0x21 << 8) | n;
        assert_eq!(u64::from(iowr(0, 80)), NOTIF_RECV);
        assert_eq!(u64::from(iowr(1, 24)), NOTIF_SEND);
        assert_eq!(NOTIF_ID_VALID, (1 << 30) | (8 << 16) | (0x21 << 8) | 2);
    }

    #[test]
    fn a_system_call_has_its_name_by_architecture() {
        assert_eq!(syscall_name(AUDIT_X86_64, 0), "read");
        assert_eq!(syscall_name(AUDIT_X86_64, 165), "mount");
        assert_eq!(syscall_name(AUDIT_AARCH64, 0), "io_setup");
        assert_eq!(syscall_name(AUDIT_AARCH64, 40), "mount");
        assert_eq!(syscall_name(AUDIT_X86_64, 100_000), "syscall 100000");
        assert_eq!(syscall_name(1, 1), "syscall 1");
    }
}
