// SPDX-License-Identifier: Apache-2.0
//! The confinement of the process that resolves names for the pull workers
//! (`velarx_registry_lib::net::runner`).
//!
//! It has to run the name service switch of the host as an unconfined
//! process does: its modules load libraries, read their configuration
//! wherever it is, ask the resolver of the host on UDP and TCP and on UNIX
//! sockets, and may use a netlink socket.  What it can still give up it
//! gives up before it reads the first question:
//!
//! * root of the host becomes `nobody` (the sources of names serve every
//!   user); no capability, not dumpable;
//! * no file is written, made, removed or executed (Landlock, which handles
//!   every right of ABI 6, and of ABI 9 where the kernel has it: only
//!   reading, and connecting to a UNIX socket by its name, are given,
//!   beneath `/`); no signal and no abstract UNIX socket outside it;
//! * seccomp: no `execve`, no process (threads only), no namespace, no
//!   mount, no `ptrace`, no `bpf`, no module, no key, no change of identity,
//!   no `io_uring`, and none of what Landlock does not handle: the owner,
//!   mode and attributes of a file, a file by its handle; in short, every
//!   call the monitor's threads refuse (`velarx_sys::confine::DENIED`), but
//!   those that make a socket;
//! * `no_new_privs`.
//!
//! What it cannot give up: reading any file (the files of the modules are
//! not known in advance), the sockets of every family, and the network (the
//! rights of TCP are not handled, as the resolver of a host may ask any
//! server any port).  It needs no other process' help, and holds nothing but
//! the descriptor it was given.
//!
//! Nothing is optional: a kernel that cannot enforce all of it does not run
//! the resolver.

use landlock::{AccessFs, ABI};
use std::path::Path;
use velarx_sys::confine as sys;
use velarx_sys::ruleset::{Handles, Must, Rules};

/// The rights the resolver has beneath `/`.
fn rights() -> landlock::BitFlags<AccessFs> {
    AccessFs::ReadFile | AccessFs::ReadDir | AccessFs::ResolveUnix
}

/// Confine the calling process.  Call it before any thread is started: the
/// filter applies to the threads that are created afterwards.
pub fn enter() -> Result<(), String> {
    // (the bounding set while root may drop it, then root's identity and
    // what is left of its capabilities)
    velarx_sys::caps::drop_bounding_except(|_| false)
        .map_err(|e| format!("capabilities of the bounding set: {e}"))?;
    super::become_nobody()?;
    super::drop_privileges()?;
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
        .map_err(|e| format!("PR_SET_DUMPABLE: {e}"))?;
    let mut rules = Rules::new(Handles {
        abi: ABI::V9,
        net: landlock::BitFlags::empty(),
        scopes: true,
        must: Must::Everything,
    })?;
    rules = rules.beneath(Path::new("/"), rights())?;
    rules.restrict()?;
    let filter = filter().map_err(|e| e.to_string())?;
    sys::seccomp_thread(&filter).map_err(|e| format!("seccomp: {e}"))
}

/// What the monitor's threads never do and the resolver does not need
/// either: all of it but the sockets.
fn filter() -> std::io::Result<Vec<libc::sock_filter>> {
    sys::deny_filter(&sys::denied_without_sockets(), libc::EPERM as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The resolver refuses every call the monitor's threads do, the
    /// sockets apart.
    #[test]
    fn the_resolver_refuses_what_the_monitor_does_but_sockets() {
        let program: Vec<_> = filter()
            .unwrap()
            .iter()
            .map(|i| seccompiler::sock_filter {
                code: i.code,
                jt: i.jt,
                jf: i.jf,
                k: i.k,
            })
            .collect();
        let answer = |nr: i64| sys::seccomp_answer(&program, nr as u32, sys::ARCH, [0; 6]);
        for nr in sys::DENIED {
            let want = if sys::SOCKET_CALLS.contains(nr) {
                libc::SECCOMP_RET_ALLOW
            } else {
                libc::SECCOMP_RET_ERRNO | libc::EPERM as u32
            };
            assert_eq!(answer(*nr), want, "{nr}");
        }
        assert_eq!(answer(libc::SYS_getpid), libc::SECCOMP_RET_ALLOW);
    }

    /// A resolver can read, resolve (the host's sources need sockets and
    /// the files of the system), and not write, execute or mount.
    #[test]
    fn the_resolver_reads_and_resolves_and_changes_nothing() {
        velarx_base::testing::in_child(|| {
            let path = std::env::temp_dir().join(format!("velarx-resolver-{}", std::process::id()));
            let own = std::fs::File::create(&path).unwrap();
            std::fs::remove_file(&path).unwrap();
            enter().unwrap();
            assert!(
                std::fs::read("/etc/os-release").is_ok() || std::fs::read("/etc/passwd").is_ok()
            );
            let found = std::net::ToSocketAddrs::to_socket_addrs(&("localhost", 80)).unwrap();
            assert!(found.into_iter().any(|a| a.ip().is_loopback()));
            let dir = std::env::temp_dir();
            assert!(std::fs::File::create(dir.join("velarx-resolver-probe")).is_err());
            assert!(std::fs::create_dir(dir.join("velarx-resolver-probe-dir")).is_err());
            assert!(std::process::Command::new("/bin/true").status().is_err());
            // (nor the mode of a file of its own, which Landlock allows)
            assert!(rustix::fs::fchmod(&own, rustix::fs::Mode::from_raw_mode(0o600)).is_err());
            assert!(rustix::thread::capabilities(None)
                .is_ok_and(|c| c.effective.is_empty() && c.permitted.is_empty()));
            let mounted = rustix::mount::mount(
                "none",
                "/tmp",
                "tmpfs",
                rustix::mount::MountFlags::empty(),
                None,
            );
            assert!(mounted.is_err());
            // (threads are the one thing a runtime needs)
            assert!(std::thread::spawn(|| 1).join().is_ok());
            assert!(velarx_sys::process::fork_status(|| 0).is_err());
            // a UNIX socket and a datagram socket of the network
            use rustix::net::{AddressFamily, SocketType};
            assert!(rustix::net::socket(AddressFamily::UNIX, SocketType::STREAM, None).is_ok());
            assert!(rustix::net::socket(AddressFamily::INET, SocketType::DGRAM, None).is_ok());
        });
    }
}
