// SPDX-License-Identifier: Apache-2.0
//! The descriptors and files the monitor starts from: those it is handed
//! by the engine, the pid file and the files of its run directory.

use super::*;

/// Whether `fd` is a directory: what a call names as one is checked before
/// the runtime is given its path.
pub(super) fn is_dir(fd: &OwnedFd) -> bool {
    rustix::fs::fstat(fd).is_ok_and(|st| rustix::fs::FileType::from_raw_mode(st.st_mode).is_dir())
}

/// Where the directory of a descriptor is, by the kernel's name for it.
pub(super) fn fd_path(fd: &OwnedFd) -> io::Result<PathBuf> {
    std::fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd()))
}

/// The path of the directory `to` from the directory `from` (both
/// absolute): the way up to what they share, then down.
pub(super) fn relative_path(from: &Path, to: &Path) -> PathBuf {
    let (from, to): (Vec<_>, Vec<_>) = (from.components().collect(), to.components().collect());
    let shared = from.iter().zip(&to).take_while(|(a, b)| a == b).count();
    let mut out = PathBuf::new();
    for _ in &from[shared..] {
        out.push("..");
    }
    for name in &to[shared..] {
        out.push(name);
    }
    out
}

/// Write `data` to `name` of the directory `dir` as a whole: a temporary file
/// next to it, renamed over it.
pub(super) fn write_whole_at(dir: &OwnedFd, name: &str, data: &[u8], mode: u32) -> io::Result<()> {
    use rustix::fs::{openat, renameat, unlinkat, AtFlags, Mode, OFlags};
    use std::io::Write;
    let tmp = format!(".{name}.{}.tmp", std::process::id());
    let written = (|| {
        let fd = openat(
            dir,
            tmp.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(mode),
        )?;
        File::from(fd).write_all(data)?;
        renameat(dir, tmp.as_str(), dir, name)?;
        io::Result::Ok(())
    })();
    if written.is_err() {
        let _ = unlinkat(dir, tmp.as_str(), AtFlags::empty());
    }
    written
}

/// Write `pid` to the file `path` as a whole: a temporary file next to it,
/// renamed over it, readable by all as podman's (the umask of the monitor
/// is 077).
pub(super) fn write_pid_file(path: &Path, pid: i32) -> io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid pid file {}", path.display()),
        ));
    };
    let mut tmp_name = std::ffi::OsString::from(".");
    tmp_name.push(name);
    tmp_name.push(format!(".{}.tmp", std::process::id()));
    let tmp = dir.join(tmp_name);
    let written = (|| {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .mode(0o644)
            .open(&tmp)?;
        f.set_permissions(std::fs::Permissions::from_mode(0o644))?;
        f.write_all(pid.to_string().as_bytes())?;
        std::fs::rename(&tmp, path)
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written.map_err(|e| io::Error::new(e.kind(), format!("pid file {}: {e}", path.display())))
}

/// The descriptors to hand to the container: what the process that started
/// us passed (`spawn::SpawnOptions::preserve_fds`), at the numbers the
/// configuration names.  At most `spawn::MAX_PRESERVED_FDS`; one that is not
/// open ends the list.
pub(super) fn preserved_fds(startup: &velarx_sys::fd::Startup, numbers: &[i32]) -> Vec<OwnedFd> {
    let count = numbers.len().min(velarx_base::spawn::MAX_PRESERVED_FDS);
    let mut out = Vec::with_capacity(count);
    for &raw in &numbers[..count] {
        // (passed to us on purpose)
        let Some(fd) = startup.adopt(raw) else {
            break;
        };
        if rustix::io::fcntl_setfd(&fd, rustix::io::FdFlags::CLOEXEC).is_err() {
            break;
        }
        out.push(fd);
    }
    out
}

/// The mounts the engine made for the root file system
/// (`MonitorConfig::fds`), by their place, `None` for one that is not
/// open.  Kept for the life of the monitor and not passed to the container.
pub(super) fn rootfs_fds(
    startup: &velarx_sys::fd::Startup,
    numbers: &[i32],
) -> Vec<Option<OwnedFd>> {
    let count = numbers.len().min(velarx_base::spawn::MAX_ROOTFS_FDS);
    numbers[..count]
        .iter()
        .map(|&raw| {
            // (passed to us on purpose)
            let fd = startup.adopt(raw)?;
            rustix::io::fcntl_setfd(&fd, rustix::io::FdFlags::CLOEXEC).ok()?;
            Some(fd)
        })
        .collect()
}

/// The network namespace the engine made for the container, held for the
/// life of the monitor.  Its absence is an error: the spec names it, and
/// the runtime would find another descriptor, or none, at its number.
pub(super) fn netns_fd(
    startup: &velarx_sys::fd::Startup,
    cfg: &MonitorConfig,
) -> io::Result<Option<Arc<OwnedFd>>> {
    let Some(raw) = cfg.fds.netns else {
        return Ok(None);
    };
    // (passed to us on purpose)
    let fd = startup.adopt(raw).ok_or_else(|| {
        io::Error::other(format!(
            "the network namespace of the container is not descriptor {raw}"
        ))
    })?;
    rustix::io::fcntl_setfd(&fd, rustix::io::FdFlags::CLOEXEC)?;
    Ok(Some(Arc::new(fd)))
}

/// The directory the results of the health checks are written to
/// (`InheritedFds::health_log_dir`), when the configuration names one.
pub(super) fn health_log_dir_fd(
    startup: &velarx_sys::fd::Startup,
    cfg: &MonitorConfig,
) -> io::Result<Option<OwnedFd>> {
    let Some(raw) = cfg.fds.health_log_dir else {
        return Ok(None);
    };
    let fd = startup.adopt(raw).ok_or_else(|| {
        io::Error::other(format!(
            "the directory of the health log is not descriptor {raw}"
        ))
    })?;
    rustix::io::fcntl_setfd(&fd, rustix::io::FdFlags::CLOEXEC)?;
    Ok(Some(fd))
}

/// The rootless namespace of the bridge networks (`InheritedFds::bridge_netns`),
/// when the configuration names one: held for the life of the monitor.
pub(super) fn bridge_netns_fd(
    startup: &velarx_sys::fd::Startup,
    cfg: &MonitorConfig,
) -> io::Result<Option<OwnedFd>> {
    let Some(raw) = cfg.fds.bridge_netns else {
        return Ok(None);
    };
    let fd = startup.adopt(raw).ok_or_else(|| {
        io::Error::other(format!(
            "the rootless network namespace is not descriptor {raw}"
        ))
    })?;
    rustix::io::fcntl_setfd(&fd, rustix::io::FdFlags::CLOEXEC)?;
    Ok(Some(fd))
}

/// The other namespaces of the pod (`InheritedFds::pod_ns`), each with its
/// kind in the spec (`MonitorConfig::pod_ns`): held for the life of the
/// monitor.
pub(super) fn pod_ns_fds(
    startup: &velarx_sys::fd::Startup,
    cfg: &MonitorConfig,
) -> io::Result<Vec<OwnedFd>> {
    cfg.fds
        .pod_ns
        .iter()
        .map(|&raw| {
            let fd = startup.adopt(raw).ok_or_else(|| {
                io::Error::other(format!("a namespace of the pod is not descriptor {raw}"))
            })?;
            rustix::io::fcntl_setfd(&fd, rustix::io::FdFlags::CLOEXEC)?;
            Ok(fd)
        })
        .collect()
}

/// The `/dev/shm` of the container (`InheritedFds::shm`): held for the life
/// of the monitor.
pub(super) fn shm_fd(
    startup: &velarx_sys::fd::Startup,
    cfg: &MonitorConfig,
) -> io::Result<Option<OwnedFd>> {
    let Some(raw) = cfg.fds.shm else {
        return Ok(None);
    };
    let fd = startup
        .adopt(raw)
        .ok_or_else(|| io::Error::other(format!("the /dev/shm is not descriptor {raw}")))?;
    rustix::io::fcntl_setfd(&fd, rustix::io::FdFlags::CLOEXEC)?;
    Ok(Some(fd))
}

/// The first connection, `--varlink-fd`: a descriptor handed down on
/// purpose.  Its absence is an error.
pub(super) fn boot_fd(startup: &velarx_sys::fd::Startup, raw: i32) -> io::Result<OwnedFd> {
    let fd = startup
        .adopt(raw)
        .ok_or_else(|| io::Error::other(format!("--varlink-fd {raw} is not open")))?;
    rustix::io::fcntl_setfd(&fd, rustix::io::FdFlags::CLOEXEC)?;
    Ok(fd)
}

/// The monitor's own log in its directory.
pub(in crate::monitor) fn open_monitor_log(dir: &Path) -> io::Result<File> {
    File::options()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(dir.join(proto::LOG_FILE))
}

/// The standard streams to /dev/null: a monitor that only serves from now on
/// holds no pipe of its caller.
pub(super) fn redirect_stdio_to_null() -> io::Result<()> {
    let null = File::options().read(true).write(true).open("/dev/null")?;
    rustix::stdio::dup2_stdin(&null)?;
    rustix::stdio::dup2_stdout(&null)?;
    rustix::stdio::dup2_stderr(&null)?;
    Ok(())
}

/// stdin from /dev/null, stdout and stderr to `monitor.log`: the
/// descriptors of the daemon are not kept.
pub(super) fn redirect_stdio(dir: &Path) -> io::Result<()> {
    let null = File::options().read(true).write(true).open("/dev/null")?;
    rustix::stdio::dup2_stdin(&null)?;
    let log = open_monitor_log(dir).unwrap_or_else(|e| {
        // (stderr is still the starter's: it is what shows the failure)
        diag(&format!(
            "cannot open {}: {e}",
            dir.join(proto::LOG_FILE).display()
        ));
        null
    });
    rustix::stdio::dup2_stdout(&log)?;
    rustix::stdio::dup2_stderr(&log)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn a_directory_is_named_from_another_one() {
        use super::relative_path;
        use std::path::Path;
        let p = |a: &str, b: &str| relative_path(Path::new(a), Path::new(b));
        assert_eq!(p("/s/c/ab", "/s/c/pre"), Path::new("../pre"));
        assert_eq!(p("/s/c", "/s/c/pre"), Path::new("pre"));
        assert_eq!(p("/s/c/a/b", "/s/x"), Path::new("../../../x"));
        assert_eq!(p("/s", "/s"), Path::new(""));
    }

    #[test]
    fn pid_file_is_replaced_whole_and_readable() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("x.pid");
        write_pid_file(&p, 42).unwrap();
        std::fs::write(&p, "old content").unwrap();
        write_pid_file(&p, 7).unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "7");
        let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644);
        // no temporary file is left
        assert_eq!(std::fs::read_dir(d.path()).unwrap().count(), 1);
        // a missing directory fails and leaves nothing
        assert!(write_pid_file(&d.path().join("no/x.pid"), 1).is_err());
        assert!(write_pid_file(Path::new("/"), 1).is_err());
    }
}
