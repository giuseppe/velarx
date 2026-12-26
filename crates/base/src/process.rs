// SPDX-License-Identifier: Apache-2.0
//! Facts about the processes of the host.

/// Whether the process `pid` exists (a process of another user too).
pub fn alive(pid: i32) -> bool {
    // 0 and below would name a process group.
    if pid <= 0 {
        return false;
    }
    let Some(pid) = rustix::process::Pid::from_raw(pid) else {
        return false;
    };
    match rustix::process::test_kill_process(pid) {
        Ok(()) => true,
        Err(e) => e == rustix::io::Errno::PERM,
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn test_live_processes() {
        assert!(super::alive(std::process::id() as i32));
        assert!(!super::alive(0));
        assert!(!super::alive(-1));
    }
}
