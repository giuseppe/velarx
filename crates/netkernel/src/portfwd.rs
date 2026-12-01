// SPDX-License-Identifier: Apache-2.0
//! The port forwarder of a container: its start and its stop (its relay is
//! in the runtime).

use std::io::{self, BufRead, Read};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use velarx_wire::addr::PortSpec;

/// The pid file of the forwarder of the container ID.
pub fn pid_file(state: &Path, id: &str) -> PathBuf {
    state.join("portfwd").join(format!("{id}.pid"))
}

/// Start the forwarder of the container ID and wait until its ports are
/// bound.
pub fn start(
    exe: &Path,
    netns: Option<&Path>,
    id: &str,
    ip: IpAddr,
    ports: &[PortSpec],
    pid_file: &Path,
) -> io::Result<()> {
    let mut cmd = Command::new(exe);
    cmd.arg("port-forward");
    if let Some(netns) = netns {
        cmd.arg("--netns").arg(netns);
    }
    cmd.arg("--id")
        .arg(id)
        .arg("--ip")
        .arg(ip.to_string())
        .arg("--pid")
        .arg(pid_file)
        .args(ports.iter().map(|p| p.to_string()))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = cmd.spawn().map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("start the port forwarder {}: {e}", exe.display()),
        )
    })?;
    let mut line = String::new();
    if let Some(out) = child.stdout.take() {
        let _ = io::BufReader::new(out.take(4096)).read_line(&mut line);
    }
    // The process forks the forwarder and exits.
    let _ = child.wait();
    match line.trim() {
        "ok" => {
            if let Some(pid) = std::fs::read_to_string(pid_file)
                .ok()
                .and_then(|s| s.trim().parse().ok())
            {
                velarx_nsid::tree::register_holder(pid, "port-forward");
            }
            Ok(())
        }
        "" => Err(io::Error::other("the port forwarder did not start")),
        e => Err(io::Error::new(io::ErrorKind::AddrInUse, e.to_string())),
    }
}

/// The forwarder of the container ID, opened and checked: its command
/// line is read, which Landlock refuses to a thread for the processes outside
/// its domain, so it is found before such a thread is confined and stopped
/// after ([`stop_found`]).
pub fn find(pid_file: &Path, id: &str) -> Option<std::os::fd::OwnedFd> {
    let pid = std::fs::read_to_string(pid_file)
        .ok()
        .and_then(|s| s.trim().parse::<i32>().ok())
        .and_then(rustix::process::Pid::from_raw)
        .filter(|p| !p.is_init())?;
    let fd = rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::empty()).ok()?;
    is_forwarder_of(pid.as_raw_nonzero().get(), id).then_some(fd)
}

/// Stop the forwarder that [`find`] found: through its pidfd.
pub fn stop_found(pid_file: &Path, found: Option<std::os::fd::OwnedFd>) {
    if let Some(fd) = found {
        let _ = rustix::process::pidfd_send_signal(&fd, rustix::process::Signal::KILL);
        let ts = rustix::event::Timespec {
            tv_sec: 2,
            tv_nsec: 0,
        };
        let mut fds = [rustix::event::PollFd::new(
            &fd,
            rustix::event::PollFlags::IN,
        )];
        let _ = rustix::event::poll(&mut fds, Some(&ts));
    }
    let _ = std::fs::remove_file(pid_file);
}

/// Whether the process PID is the forwarder of the container ID.
pub fn is_forwarder_of(pid: i32, id: &str) -> bool {
    let Ok(cmdline) = std::fs::read(format!("/proc/{pid}/cmdline")) else {
        return false;
    };
    let args: Vec<&[u8]> = cmdline.split(|c| *c == 0).collect();
    args.iter().any(|a| *a == b"port-forward")
        && args
            .windows(2)
            .any(|w| w[0] == b"--id" && w[1] == id.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A pid file that names a process that is not the forwarder of the
    /// container (a stale one, the pid given to another) finds nothing: that
    /// process is never signalled.
    #[test]
    fn the_process_of_a_stale_pid_file_is_not_the_forwarder() {
        let dir = tempfile::tempdir().unwrap();
        let pid_file = pid_file(dir.path(), "c1");
        std::fs::create_dir_all(pid_file.parent().unwrap()).unwrap();
        std::fs::write(&pid_file, std::process::id().to_string()).unwrap();
        assert!(find(&pid_file, "c1").is_none());
        stop_found(&pid_file, None);
        assert!(!pid_file.exists());
    }
}
