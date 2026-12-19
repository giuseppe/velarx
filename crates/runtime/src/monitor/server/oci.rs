// SPDX-License-Identifier: Apache-2.0
//! The OCI runtime as a subprocess of the monitor: the commands it is
//! run with (`create`, `delete`, the CRIU restore) and the reading of
//! what they print.

use super::*;

/// Delete what the runtime holds of a container that failed to start.
pub(super) fn forget_failed(cfg: &MonitorConfig) {
    crate::resctrl::remove_groups_of(&cfg.id);
    let _ = runtime_delete(cfg);
}

/// `delete --force` of the container in the runtime; a failure is told.
/// Whether the runtime deleted it.
pub(super) fn runtime_delete(cfg: &MonitorConfig) -> bool {
    match run_runtime(cfg, &["delete", "--force", &cfg.id]) {
        Ok((true, _)) => true,
        Ok((false, text)) => {
            diag(&format!("delete of {} failed: {}", cfg.id, text.trim()));
            false
        }
        Err(e) => {
            diag(&format!("delete of {} failed: {e}", cfg.id));
            false
        }
    }
}

/// `--lsm-profile` and `--lsm-mount-context` of a restore, from the
/// configuration of the container: the restored processes get its labels,
/// whatever the images of CRIU say.
pub(super) fn restore_lsm_args(config: &Path) -> io::Result<Vec<String>> {
    let spec: serde_json::Value = serde_json::from_slice(&std::fs::read(config)?)
        .map_err(|e| io::Error::other(format!("{}: {e}", config.display())))?;
    let text = |p: &str| {
        spec.pointer(p)
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    let mut args = Vec::new();
    match (
        text("/process/selinuxLabel"),
        text("/process/apparmorProfile"),
    ) {
        (Some(l), _) => args.push(format!("--lsm-profile=selinux:{l}")),
        (None, Some(p)) => args.push(format!("--lsm-profile=apparmor:{p}")),
        (None, None) => {}
    }
    if let Some(m) = text("/linux/mountLabel") {
        args.push(format!("--lsm-mount-context={m}"));
    }
    Ok(args)
}

/// A runtime command: its status and what it wrote to its stderr.
pub(super) fn run_runtime(cfg: &MonitorConfig, args: &[&str]) -> io::Result<(bool, String)> {
    let (err_r, err_w) = pipe()?;
    set_nonblocking(&err_r)?;
    let mut cmd = child_command(&cfg.runtime);
    cmd.args(&cfg.runtime_args)
        .arg("--root")
        .arg(&cfg.runtime_root)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(err_w));
    velarx_sys::spawn::pre_exec(&mut cmd, |child| child.unblock_signals());
    let child = spawn_child(&mut cmd, cfg)?;
    drop(cmd);
    let pidfd = velarx_sys::pidfd::open_child(child.id() as i32)?;
    let mut text = Vec::new();
    let deadline = after(RUNTIME_TIMEOUT);
    // (a closed standard error is not polled again, and a runtime that was
    // killed is waited for without a time: its end is the event)
    let (mut err_open, mut killed) = (true, false);
    let status = loop {
        let left = if killed {
            -1
        } else {
            poll_ms(deadline.saturating_duration_since(now()))
        };
        let mut fds = [
            PollFd::new(&pidfd, PollFlags::IN),
            PollFd::new(&err_r, PollFlags::IN),
        ];
        let watched = if err_open { 2 } else { 1 };
        let n = proto::poll(&mut fds[..watched], left)?;
        if err_open && !fds[1].revents().is_empty() {
            err_open = !read_some(&err_r, &mut text, 16 * 1024);
        }
        if n == 0 && !killed {
            let _ = rustix::process::pidfd_send_signal(&pidfd, rustix::process::Signal::KILL);
            killed = true;
        }
        if let Some(st) = velarx_sys::pidfd::reap(&pidfd)? {
            break st;
        }
    };
    read_some(&err_r, &mut text, 16 * 1024);
    Ok((
        status == 0,
        String::from_utf8_lossy(&text).trim().to_string(),
    ))
}

/// Append what is readable from `fd` to `out`, up to `limit` bytes.  Whether
/// the end of the stream was read.
pub(super) fn read_some(fd: &OwnedFd, out: &mut Vec<u8>, limit: usize) -> bool {
    let mut buf = [0u8; 4096];
    while let Ok(n) = rustix::io::read(fd, &mut buf) {
        if n == 0 {
            return true;
        }
        let room = limit.saturating_sub(out.len());
        out.extend_from_slice(&buf[..n.min(room)]);
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The time this thread ran, in clock ticks (`/proc/thread-self/stat`).
    fn thread_ticks() -> u64 {
        let stat = std::fs::read_to_string("/proc/thread-self/stat").unwrap();
        // (after the command, which is in parentheses: utime and stime are
        // the 12th and 13th fields)
        let rest = &stat[stat.rfind(')').unwrap() + 2..];
        let f: Vec<&str> = rest.split(' ').collect();
        f[11].parse::<u64>().unwrap() + f[12].parse::<u64>().unwrap()
    }

    /// A runtime that closes its standard error and goes on is waited for
    /// asleep: the closed pipe is not polled again (it answers at once).
    #[test]
    fn a_runtime_that_closes_its_stderr_is_waited_for_without_spinning() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = dir.path().join("runtime");
        velarx_base::testing::write_script(&runtime, "echo said >&2\nexec 2>&-\nsleep 1");
        let cfg: MonitorConfig = serde_json::from_value(serde_json::json!({
            "id": "x",
            "runtime": runtime,
            "runtime_root": dir.path(),
            "bundle": dir.path(),
        }))
        .unwrap();
        let before = thread_ticks();
        let (ok, text) = run_runtime(&cfg, &["state", "x"]).unwrap();
        let ran = thread_ticks() - before;
        assert!(ok);
        assert_eq!(text.trim(), "said");
        // (a second of polling a closed pipe is about 100 ticks)
        assert!(ran < 20, "{ran} ticks in the wait for the runtime");
    }

    #[test]
    fn a_restore_takes_the_labels_of_the_container() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("config.json");
        std::fs::write(
            &p,
            r#"{"process":{"selinuxLabel":"system_u:system_r:container_t:s0:c1,c2"},
                "linux":{"mountLabel":"system_u:object_r:container_file_t:s0:c1,c2"}}"#,
        )
        .unwrap();
        assert_eq!(
            restore_lsm_args(&p).unwrap(),
            [
                "--lsm-profile=selinux:system_u:system_r:container_t:s0:c1,c2",
                "--lsm-mount-context=system_u:object_r:container_file_t:s0:c1,c2"
            ]
        );
        std::fs::write(&p, r#"{"process":{"apparmorProfile":"velarx-default"}}"#).unwrap();
        assert_eq!(
            restore_lsm_args(&p).unwrap(),
            ["--lsm-profile=apparmor:velarx-default"]
        );
        std::fs::write(&p, r#"{"process":{}}"#).unwrap();
        assert!(restore_lsm_args(&p).unwrap().is_empty());
    }
}
