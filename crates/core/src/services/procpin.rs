// SPDX-License-Identifier: Apache-2.0
//! A process of a container pinned while the engine uses it: a pidfd
//! keeps its pid from naming another process, and its root tells that it is
//! the container's.

use std::io;
use std::os::fd::OwnedFd;
use std::path::Path;

/// What the root of a container's process is, by how its root file system
/// was made.
#[derive(Clone, Copy)]
pub enum ContainerRoot<'a> {
    /// The root file system made of the writable layer of the container
    /// (an image, or `--rootfs` with the overlay option): the root the
    /// monitor of `mon_dir` attached and recorded
    /// (`velarx_wire::monitor::rootid`), a new mount at every start.
    Writable(&'a Path),
    /// A bind of this directory (`--rootfs`): the root of the process is
    /// that directory.
    Bind(
        &'a Path,
        Option<(u64, u64)>,
        Option<&'a velarx_runtime::fsdir::StableId>,
        &'a Path,
    ),
}

impl<'a> ContainerRoot<'a> {
    /// The root of a container made with `rootfs` (`--rootfs`), else the
    /// root file system the monitor of `mon_dir` made of its writable layer.
    pub fn of(rootfs: Option<&'a crate::container::RootfsDir>, mon_dir: &'a Path) -> Self {
        match rootfs.filter(|r| !r.overlay) {
            Some(r) => Self::Bind(&r.path, r.identity, r.stable.as_ref(), mon_dir),
            None => Self::Writable(mon_dir),
        }
    }
}

/// Whether the process whose root is `root` (`/proc/PID/root`) has the
/// directory of `--rootfs` as its root: a bind mount shares the inode of its
/// source.  With the `identity` recorded when the container was made it is
/// that inode, whatever the path names now (the directory may have been
/// replaced while the container runs, and the device number is not stable); and
/// as the inode of the root of a file system is the same in every file system of
/// its kind (128 for xfs, 256 for btrfs, 2 for ext4: `/` of the host among
/// them), it is on the file system that was recorded when that can be told
/// (`stable`).  Without an identity, the inode of what `dir` names.
fn root_is_bind_of(
    root: &Path,
    dir: &Path,
    identity: Option<(u64, u64)>,
    stable: Option<&velarx_runtime::fsdir::StableId>,
) -> io::Result<bool> {
    use std::os::unix::fs::MetadataExt;
    let r = std::fs::metadata(root)?;
    Ok(match identity {
        Some((_, ino)) => {
            r.ino() == ino
                && match stable {
                    Some(saved) => {
                        let fd = rustix::fs::openat(
                            rustix::fs::CWD,
                            root,
                            rustix::fs::OFlags::PATH
                                | rustix::fs::OFlags::DIRECTORY
                                | rustix::fs::OFlags::CLOEXEC,
                            rustix::fs::Mode::empty(),
                        )?;
                        saved
                            .same_as(&velarx_runtime::fsdir::StableId::of(&fd))
                            .is_ok()
                    }
                    None => true,
                }
        }
        None => {
            let d = std::fs::metadata(dir)?;
            (r.dev(), r.ino()) == (d.dev(), d.ino())
        }
    })
}

/// Whether the process of the pidfd still runs: a pidfd is readable once
/// the process ended.
pub fn pidfd_alive(pidfd: &OwnedFd) -> io::Result<bool> {
    let mut fds = [rustix::event::PollFd::new(
        pidfd,
        rustix::event::PollFlags::IN,
    )];
    let zero = rustix::time::Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    Ok(rustix::event::poll(&mut fds, Some(&zero))? == 0)
}

/// Pin the process `pid` of the container whose root is `root`: a pidfd,
/// once its root shows that it is that container's process.
pub fn pin_container_process(pid: i32, root: ContainerRoot<'_>) -> io::Result<OwnedFd> {
    pin_if_container_process(pid, root)?.ok_or_else(|| {
        io::Error::other(format!("the process {pid} is not the container's any more"))
    })
}

/// `pin_container_process` where "no such process of the container" is
/// `None` and every other failure (a record that cannot be read) is an
/// error.
fn pin_if_container_process(pid: i32, root: ContainerRoot<'_>) -> io::Result<Option<OwnedFd>> {
    let Some(p) = rustix::process::Pid::from_raw(pid) else {
        return Ok(None);
    };
    let pidfd = rustix::process::pidfd_open(p, rustix::process::PidfdFlags::empty())?;
    // The root says whose process the pidfd has; /proc/PID is read after
    // the pidfd exists, and the process still runs once it was read: its
    // pid was not freed meanwhile, so what was read is that process's.
    let ours = match root {
        ContainerRoot::Writable(mon_dir) => {
            match velarx_wire::monitor::rootid::recorded(mon_dir)? {
                Some(id) => velarx_wire::monitor::rootid::is_root(
                    Path::new(&format!("/proc/{pid}/root")),
                    &id,
                )?,
                // (no root was attached in this boot: the directory of the
                // monitor went with a reboot, and a process that took the pid
                // does not keep the container running)
                None => false,
            }
        }
        ContainerRoot::Bind(dir, identity, stable, mon_dir) => {
            // The monitor wrote when the init started: another process on its pid
            // that has the same root (another container of the same directory,
            // `--rootfs /`) is not it.  A monitor of before wrote none, and a
            // directory of a monitor that is not there (a reboot) says that no
            // process of this boot is the container's.
            match velarx_runtime::monitor::initrec::is_recorded(mon_dir, pid)? {
                Some(ours) => ours,
                None if !mon_dir.exists() => false,
                None => root_is_bind_of(
                    Path::new(&format!("/proc/{pid}/root")),
                    dir,
                    identity,
                    stable,
                )?,
            }
        }
    };
    if !ours || !pidfd_alive(&pidfd)? {
        return Ok(None);
    }
    Ok(Some(pidfd))
}

/// Whether `pid` is a running process of the container whose root is
/// `root`: false when there is no such process or it is another one that
/// took the pid.
pub fn container_process_runs(pid: i32, root: ContainerRoot<'_>) -> io::Result<bool> {
    match pin_if_container_process(pid, root) {
        Ok(found) => Ok(found.is_some()),
        // the process went, or its /proc entry is not ours to read
        Err(e)
            if matches!(
                e.raw_os_error().map(rustix::io::Errno::from_raw_os_error),
                Some(
                    rustix::io::Errno::SRCH | rustix::io::Errno::NOENT | rustix::io::Errno::ACCESS
                )
            ) =>
        {
            Ok(false)
        }
        Err(e) => Err(e),
    }
}

/// The root of the process `pid` of the container whose root is `root`
/// (`/proc/PID/root`, a descriptor): the process is pinned while it is
/// checked and the root opened, so the root of a process that took a reused
/// pid is not given.
pub fn open_container_root(pid: i32, root: ContainerRoot<'_>) -> io::Result<OwnedFd> {
    let pidfd = pin_container_process(pid, root)?;
    let dir = rustix::fs::open(
        format!("/proc/{pid}/root"),
        rustix::fs::OFlags::PATH | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )?;
    if !pidfd_alive(&pidfd)? {
        return Err(io::Error::other("the process of the container exited"));
    }
    Ok(dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A process whose root the monitor did not record (its directory
    /// went with a reboot) is not the container's.
    #[test]
    fn a_process_that_is_not_the_container_does_not_run_it() {
        let me = std::process::id() as i32;
        let tmp = tempfile::tempdir().unwrap();
        let root = ContainerRoot::Writable(tmp.path());
        // another process on this pid, and no process at all
        assert!(!container_process_runs(me, root).unwrap());
        assert!(!container_process_runs(i32::MAX, root).unwrap());
        assert!(!container_process_runs(
            me,
            ContainerRoot::Bind(tmp.path(), None, None, tmp.path())
        )
        .unwrap());
        // and the process whose root is the one of the container: this
        // one, for a container whose root is a bind of /
        assert!(container_process_runs(
            me,
            ContainerRoot::Bind(Path::new("/"), None, None, tmp.path())
        )
        .unwrap());
        // with the identity recorded it is the directory of the container,
        // not what the path names now: another directory in its place does not
        // make the container not run, and the wrong inode is not its root
        use std::os::unix::fs::MetadataExt;
        let root = std::fs::metadata("/").unwrap();
        let elsewhere = Path::new("/nonexistent-replaced");
        let id = Some((root.dev() + 1, root.ino()));
        assert!(
            container_process_runs(me, ContainerRoot::Bind(elsewhere, id, None, tmp.path()))
                .unwrap()
        );
        // a file system that is not the one recorded, whose root has the same
        // inode as `/` (the inode of the root of a file system is the same in
        // every one of its kind): not the container's, the host's own process
        let other = velarx_runtime::fsdir::StableId {
            uuid: Some([0xab; 16]),
            fsid: None,
        };
        let here = velarx_runtime::fsdir::StableId::of(
            &rustix::fs::openat(
                rustix::fs::CWD,
                "/",
                rustix::fs::OFlags::PATH | rustix::fs::OFlags::DIRECTORY,
                rustix::fs::Mode::empty(),
            )
            .unwrap(),
        );
        let same_id = Some((root.dev(), root.ino()));
        assert!(container_process_runs(
            me,
            ContainerRoot::Bind(Path::new("/"), same_id, Some(&here), tmp.path())
        )
        .unwrap());
        if here.uuid.is_some() {
            assert!(!container_process_runs(
                me,
                ContainerRoot::Bind(Path::new("/"), same_id, Some(&other), tmp.path())
            )
            .unwrap());
        }
        let wrong = Some((root.dev(), root.ino() + 1));
        assert!(!container_process_runs(
            me,
            ContainerRoot::Bind(Path::new("/"), wrong, None, tmp.path())
        )
        .unwrap());
    }

    /// A process that has the root of a container made from a directory and
    /// the pid that was recorded for another is not the container's: the start
    /// time of the init is recorded when it starts.
    #[test]
    fn a_process_that_took_the_pid_with_the_same_root_is_not_the_container() {
        let me = std::process::id() as i32;
        let mon = tempfile::tempdir().unwrap();
        let root = ContainerRoot::Bind(Path::new("/"), None, None, mon.path());
        // nothing recorded, the directory of the monitor there: the root decides
        assert!(container_process_runs(me, root).unwrap());
        // recorded for this process: it is the container's
        velarx_runtime::monitor::initrec::write(mon.path(), me).unwrap();
        assert!(container_process_runs(me, root).unwrap());
        // recorded with another start time (the pid was used for another process
        // and has been given to this one): it is not, though its root is `/`
        let file = mon.path().join(velarx_runtime::monitor::initrec::FILE);
        let text = std::fs::read_to_string(&file).unwrap();
        let f: Vec<_> = text.split_whitespace().collect();
        std::fs::write(
            &file,
            format!("{} {me} {}\n", f[0], f[2].parse::<u64>().unwrap() + 1),
        )
        .unwrap();
        assert!(!container_process_runs(me, root).unwrap());
        // no directory of the monitor (a reboot): none of this boot is
        let gone = Path::new("/nonexistent-monitor-directory");
        assert!(
            !container_process_runs(me, ContainerRoot::Bind(Path::new("/"), None, None, gone))
                .unwrap()
        );
    }

    /// Only "no such process of the container" means it does not run: a
    /// record of the root that cannot be read is an error.
    #[test]
    fn a_corrupt_root_record_is_an_error_and_not_a_stopped_container() {
        let me = std::process::id() as i32;
        let tmp = tempfile::tempdir().unwrap();
        let mon = tmp.path().join("mon");
        std::fs::create_dir(&mon).unwrap();
        std::fs::write(mon.join(velarx_wire::monitor::rootid::FILE), b"garbage\n").unwrap();
        let root = ContainerRoot::Writable(&mon);
        let e = container_process_runs(me, root).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        // a pid that is not one is still no running process
        assert!(!container_process_runs(0, root).unwrap());
    }

    /// A root the monitor recorded is what a process is compared with.
    #[test]
    fn the_root_the_monitor_attached_is_the_containers() {
        let me = std::process::id() as i32;
        let tmp = tempfile::tempdir().unwrap();
        let mon = tmp.path().join("mon");
        std::fs::create_dir(&mon).unwrap();
        let root = ContainerRoot::Writable(&mon);
        velarx_wire::monitor::rootid::record(&mon, Path::new("/")).unwrap();
        assert!(container_process_runs(me, root).unwrap());
        // another root, as another container's process has
        velarx_wire::monitor::rootid::record(&mon, tmp.path()).unwrap();
        assert!(!container_process_runs(me, root).unwrap());
    }

    #[test]
    fn this_process_is_not_a_container() {
        let pid = std::process::id() as i32;
        let tmp = tempfile::tempdir().unwrap();
        assert!(pin_container_process(pid, ContainerRoot::Writable(tmp.path())).is_err());
        assert!(pin_container_process(
            0,
            ContainerRoot::Bind(Path::new("/x"), None, None, Path::new("/y"))
        )
        .is_err());
        let me = rustix::process::pidfd_open(
            rustix::process::Pid::from_raw(pid).unwrap(),
            rustix::process::PidfdFlags::empty(),
        )
        .unwrap();
        assert!(pidfd_alive(&me).unwrap());
    }

    /// A pidfd tells the process ended (the old reading of its fdinfo did
    /// too, by a number to parse).
    #[test]
    fn a_pidfd_says_when_its_process_ended() {
        let mut child = std::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .unwrap();
        let fd = rustix::process::pidfd_open(
            rustix::process::Pid::from_raw(child.id() as i32).unwrap(),
            rustix::process::PidfdFlags::empty(),
        )
        .unwrap();
        assert!(pidfd_alive(&fd).unwrap());
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(!pidfd_alive(&fd).unwrap());
    }

    /// The root of a process is a bind of a directory when it is that
    /// directory's inode (the process here has the root of the host).
    #[test]
    fn a_bind_root_is_the_inode_of_its_directory() {
        let me = std::process::id();
        let root = format!("/proc/{me}/root");
        assert!(root_is_bind_of(Path::new(&root), Path::new("/"), None, None).unwrap());
        assert!(!root_is_bind_of(Path::new(&root), Path::new("/proc"), None, None).unwrap());
    }
}
