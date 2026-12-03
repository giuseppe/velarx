// SPDX-License-Identifier: Apache-2.0
//! When the init of a container started, written where the monitor keeps its
//! files, so that a process that took its pid later is not taken for it.  The
//! root of a container made from a directory (`--rootfs`) is the inode of that
//! directory, which other processes may have as their root too; the image roots
//! have the id the monitor recorded.  A pid and its start time (and the boot that
//! counted it) name a process.

use std::io;
use std::path::Path;

/// The name of the file in the directory of the monitor.
pub const FILE: &str = "initstart";

/// The start time of the process `pid` in clock ticks since the boot (the 22nd
/// field of `/proc/PID/stat`; the name of the process, which may hold spaces
/// and parentheses, is in front of the last parenthesis).
pub fn starttime(pid: i32) -> io::Result<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat"))?;
    let after = stat
        .rsplit_once(')')
        .map(|(_, rest)| rest)
        .ok_or_else(|| io::Error::other("/proc/PID/stat has no name of a process"))?;
    // (the fields after the name start at the 3rd, `state`: the 22nd is the 20th here)
    after
        .split_whitespace()
        .nth(19)
        .and_then(|f| f.parse().ok())
        .ok_or_else(|| io::Error::other("/proc/PID/stat has no start time"))
}

fn boot_id() -> io::Result<String> {
    Ok(std::fs::read_to_string("/proc/sys/kernel/random/boot_id")?
        .trim()
        .to_string())
}

/// Record that the process `pid` is the init of the container of `dir`.
pub fn write(dir: &Path, pid: i32) -> io::Result<()> {
    let text = format!("{} {pid} {}\n", boot_id()?, starttime(pid)?);
    std::fs::write(dir.join(FILE), text)
}

/// Whether the process `pid` is the one recorded in `dir`: `None` when nothing
/// was recorded there (a container of before).
pub fn is_recorded(dir: &Path, pid: i32) -> io::Result<Option<bool>> {
    let text = match std::fs::read_to_string(dir.join(FILE)) {
        Ok(t) => t,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut fields = text.split_whitespace();
    let (Some(boot), Some(recorded), Some(start)) = (fields.next(), fields.next(), fields.next())
    else {
        return Ok(Some(false));
    };
    // (the pid too: the time is in ticks of a hundredth of a second)
    if recorded.parse() != Ok(pid) {
        return Ok(Some(false));
    }
    // (a process that is not there has no start time: not the container's)
    let now = match starttime(pid) {
        Ok(t) => t,
        Err(_) => return Ok(Some(false)),
    };
    Ok(Some(boot == boot_id()? && start.parse() == Ok(now)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_start_time_names_the_process() {
        let me = std::process::id() as i32;
        let d = tempfile::tempdir().unwrap();
        assert_eq!(is_recorded(d.path(), me).unwrap(), None);
        write(d.path(), me).unwrap();
        assert_eq!(is_recorded(d.path(), me).unwrap(), Some(true));
        // another process on a pid that was recorded for this one
        let mut child = std::process::Command::new("sleep")
            .arg("5")
            .spawn()
            .unwrap();
        let other = child.id() as i32;
        assert_eq!(is_recorded(d.path(), other).unwrap(), Some(false));
        // the same pid with another start time, or of another boot
        let text = std::fs::read_to_string(d.path().join(FILE)).unwrap();
        let f: Vec<_> = text.split_whitespace().map(String::from).collect();
        let (boot, start) = (f[0].clone(), f[2].clone());
        std::fs::write(
            d.path().join(FILE),
            format!("{boot} {me} {}\n", start.parse::<u64>().unwrap() + 1),
        )
        .unwrap();
        assert_eq!(is_recorded(d.path(), me).unwrap(), Some(false));
        std::fs::write(d.path().join(FILE), format!("not-this-boot {me} {start}\n")).unwrap();
        assert_eq!(is_recorded(d.path(), me).unwrap(), Some(false));
        let _ = child.kill();
        let _ = child.wait();
    }
}
