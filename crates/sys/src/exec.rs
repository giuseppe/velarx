// SPDX-License-Identifier: Apache-2.0
//! What a command does in the child between `fork` and `exec`, and the
//! descriptors a process that executes itself passes on.

use std::os::fd::{AsRawFd, BorrowedFd, RawFd};
use std::os::unix::process::CommandExt;
use std::process::Command;

/// The variable that names the descriptors a process that executed itself
/// passed and the numbers they go to (`FROM:TO,...`), which
/// [`crate::fd::Startup::take`] places ([`place_after_exec`]).
pub const PLACE_FDS_ENV: &str = "VELARX_PLACE_FDS";

/// Make each `(fd, to)` of `places` the descriptor `to` of the program that
/// `cmd` executes in this process (`CommandExt::exec`, no fork).  There a
/// [`place_fds`] would `dup2` onto `to` while the other threads of the
/// process still run until the exec: the one that owned the number `to`
/// closes it after the `dup2`, and the program finds nothing there.  So the
/// program places them itself instead, when it takes its
/// [`crate::fd::Startup`], before any thread of it runs
/// ([`PLACE_FDS_ENV`]): each `fd` is passed at its own number (its
/// close-on-exec flag is cleared), which its owner holds until the exec.
/// The program must take its `Startup` first thing in `main`, as every
/// binary of velarx does.
pub fn place_after_exec(
    cmd: &mut Command,
    places: &[(BorrowedFd<'_>, RawFd)],
) -> std::io::Result<()> {
    let mut named = Vec::with_capacity(places.len());
    for (fd, to) in places {
        rustix::io::fcntl_setfd(fd, rustix::io::FdFlags::empty())?;
        named.push(format!("{}:{to}", fd.as_raw_fd()));
    }
    cmd.env(PLACE_FDS_ENV, named.join(","));
    Ok(())
}

/// Place the descriptors that [`PLACE_FDS_ENV`] names, and forget the
/// variable.  The process has one thread and has opened nothing yet (the
/// caller, [`crate::fd::Startup::take`], says so).
pub(crate) fn place_passed() {
    let Some(named) = std::env::var_os(PLACE_FDS_ENV) else {
        return;
    };
    std::env::remove_var(PLACE_FDS_ENV);
    let places: Vec<(RawFd, RawFd)> = (named.to_str().unwrap_or_default().split(','))
        .filter_map(|p| {
            let (from, to) = p.split_once(':')?;
            Some((from.parse().ok()?, to.parse().ok()?))
        })
        .filter(|&(from, to)| from > 2 && to > 2)
        .collect();
    place(&places);
}

/// Make each `from` of `places` the descriptor `to` (without close-on-exec)
/// and close `from`.  The sources are moved above every destination and
/// closed before the destinations are made, so that `13:3,3:4` does what it
/// says; a source that is not open is left out (nothing is at its
/// destination then, unless something was before).  Every number is the
/// caller's: nothing else of the process uses them meanwhile.
fn place(places: &[(RawFd, RawFd)]) {
    let above = places.iter().map(|p| p.1).max().map_or(0, |m| m + 1);
    // SAFETY: fcntl, close and dup2 on numbers that are the caller's
    // (passed to the process, which owns none of them yet, nor runs
    // anything beside this).
    unsafe {
        let parked: Vec<RawFd> = (places.iter())
            .map(|&(from, _)| libc::fcntl(from, libc::F_DUPFD_CLOEXEC, above))
            .collect();
        for &(from, _) in places {
            libc::close(from);
        }
        for (&p, &(_, to)) in parked.iter().zip(places) {
            if p >= 0 {
                libc::dup2(p, to);
                libc::close(p);
            }
        }
    }
}

/// Make each `(from, to)` of `places` the descriptor `to` of the program
/// `cmd` starts: `from` must be open until the command is spawned.  The
/// sources are first moved out of the way of every destination, so that
/// `[(5, 3), (3, 4)]` does what it says.  The destinations are not
/// close-on-exec; the other descriptors keep their flags.  For a command
/// that is spawned (forked): one that this process executes in its place
/// has its descriptors placed by [`place_after_exec`].
pub fn place_fds(cmd: &mut Command, places: Vec<(RawFd, RawFd)>) {
    let out_of_the_way = places.iter().map(|p| p.1).max().map_or(0, |m| m + 1);
    let mut parked = vec![-1; places.len()];
    // SAFETY: the closure runs in the child between fork and exec and only
    // calls fcntl and dup2 (async-signal-safe) on integers, with the two
    // vectors made before the fork; it does not allocate.
    unsafe {
        cmd.pre_exec(move || {
            for (i, (from, _)) in places.iter().enumerate() {
                let p = libc::fcntl(*from, libc::F_DUPFD_CLOEXEC, out_of_the_way);
                if p < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                parked[i] = p;
            }
            for (i, (_, to)) in places.iter().enumerate() {
                if libc::dup2(parked[i], *to) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read;
    use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};

    /// Each source arrives at its number, without close-on-exec, and is
    /// closed, also when one goes where another one was.
    #[test]
    fn the_descriptors_passed_go_to_their_numbers() {
        // (numbers far above those the other tests of the process get)
        let (r1, w1) = std::io::pipe().unwrap();
        let (r2, w2) = std::io::pipe().unwrap();
        let a = rustix::io::fcntl_dupfd_cloexec(&w1, 1020)
            .unwrap()
            .into_raw_fd();
        let b = rustix::io::fcntl_dupfd_cloexec(&w2, 1020)
            .unwrap()
            .into_raw_fd();
        drop((w1, w2));
        let free = a.max(b) + 3;
        super::place(&[(a, free), (b, a)]);
        assert!(!crate::fd::is_open(b), "the source that is no destination");
        // SAFETY: the numbers `place` made, which this test owns now.
        let (at_free, at_a) = unsafe { (OwnedFd::from_raw_fd(free), OwnedFd::from_raw_fd(a)) };
        for fd in [&at_free, &at_a] {
            let flags = rustix::io::fcntl_getfd(fd).unwrap();
            assert!(!flags.contains(rustix::io::FdFlags::CLOEXEC));
        }
        rustix::io::write(&at_free, b"1").unwrap();
        rustix::io::write(&at_a, b"2").unwrap();
        drop((at_free, at_a));
        let mut got = (String::new(), String::new());
        std::io::BufReader::new(r1)
            .read_to_string(&mut got.0)
            .unwrap();
        std::io::BufReader::new(r2)
            .read_to_string(&mut got.1)
            .unwrap();
        assert_eq!(got, ("1".into(), "2".into()));
    }

    #[test]
    fn a_descriptor_arrives_as_the_one_asked() {
        let (r, w) = std::io::pipe().unwrap();
        let mut cmd = std::process::Command::new("sh");
        cmd.args(["-c", "echo placed >&7"]);
        super::place_fds(&mut cmd, vec![(w.as_raw_fd(), 7)]);
        let mut child = cmd.spawn().unwrap();
        drop(w);
        let mut out = String::new();
        std::io::BufReader::new(r).read_to_string(&mut out).unwrap();
        assert!(child.wait().unwrap().success());
        assert_eq!(out, "placed\n");
    }
}
