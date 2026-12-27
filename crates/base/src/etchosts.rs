// SPDX-License-Identifier: Apache-2.0
//! Changes of the /etc/hosts of a container that is running, the same lines
//! podman's `etchosts.AddIfExists` and `etchosts.Remove` add and take away.

use std::io::Read;
use std::path::Path;

/// The address and the names of a line of an /etc/hosts; none for a blank
/// line, a comment or a line without a name.
fn hosts_entry(line: &str) -> Option<(&str, Vec<&str>)> {
    let line = line.split('#').next().unwrap_or("");
    let mut words = line.split_whitespace();
    let addr = words.next()?;
    let names: Vec<&str> = words.collect();
    (!names.is_empty()).then_some((addr, names))
}

/// Whether two addresses are the same, written alike or not.
pub fn same_address(a: &str, b: &str) -> bool {
    match (a.parse::<std::net::IpAddr>(), b.parse::<std::net::IpAddr>()) {
        (Ok(a), Ok(b)) => a == b,
        _ => a == b,
    }
}

/// CONTENT (an /etc/hosts) with a line `IP NAMES` for each of IPS added, as
/// podman's `etchosts.AddIfExists` for a container that joins a network:
/// only when a line of the file has one of NAMES already, so that a file the
/// user emptied or took the container's names out of stays as it is.  None
/// when nothing changes.
pub fn hosts_add_if_exists(content: &str, ips: &[String], names: &[&str]) -> Option<String> {
    let known = |ip: Option<&str>| {
        content.lines().filter_map(hosts_entry).any(|(addr, have)| {
            ip.is_none_or(|ip| same_address(addr, ip)) && names.iter().any(|n| have.contains(n))
        })
    };
    if !known(None) {
        return None;
    }
    let mut out = content.to_string();
    let mut changed = false;
    for ip in ips.iter().filter(|ip| !known(Some(ip))) {
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        out.push_str(&format!("{ip}\t{}\n", names.join(" ")));
        changed = true;
    }
    changed.then_some(out)
}

/// The comment of the lines that [`hosts_add_names`] writes: what takes them
/// out again is only what it put in.
const ADDED: &str = "# velarx";

/// CONTENT (an /etc/hosts) with a line `IP NAMES` for the NAMES that no line
/// has yet, as podman adds the members of a pod to the file they share, and
/// the names that were added.  None when nothing changes.
pub fn hosts_add_names(content: &str, ip: &str, names: &[&str]) -> Option<(String, Vec<String>)> {
    let known: Vec<&str> = content
        .lines()
        .filter_map(hosts_entry)
        .flat_map(|(_, n)| n)
        .collect();
    let mut free: Vec<&str> = Vec::new();
    for n in names {
        if !known.contains(n) && !free.contains(n) {
            free.push(n);
        }
    }
    if free.is_empty() {
        return None;
    }
    let mut out = content.to_string();
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(&format!("{ip}\t{} {ADDED}\n", free.join(" ")));
    Some((out, free.into_iter().map(String::from).collect()))
}

/// CONTENT (an /etc/hosts) without NAMES on the lines of IP that
/// [`hosts_add_names`] wrote (the others are the user's or the pod's); a
/// line left with no name goes.  None when nothing changes.
pub fn hosts_remove_added(content: &str, ip: &str, names: &[&str]) -> Option<String> {
    let mut out = String::with_capacity(content.len());
    let mut changed = false;
    for line in content.split_inclusive('\n') {
        let ours = line
            .split_once('#')
            .is_some_and(|(_, c)| format!("#{}", c.trim_end()) == ADDED);
        match hosts_entry(line) {
            Some((addr, have))
                if ours && same_address(addr, ip) && have.iter().any(|h| names.contains(h)) =>
            {
                changed = true;
                let left: Vec<&str> = have.into_iter().filter(|h| !names.contains(h)).collect();
                if !left.is_empty() {
                    out.push_str(&format!("{addr}\t{} {ADDED}\n", left.join(" ")));
                }
            }
            _ => out.push_str(line),
        }
    }
    changed.then_some(out)
}

/// CONTENT (an /etc/hosts) without NAMES on the lines of the address IP, as
/// podman's `etchosts.Remove` when a container leaves a network: a line
/// left with no name goes.  None when nothing changes.
pub fn hosts_remove_address(content: &str, ip: &str, names: &[&str]) -> Option<String> {
    let mut out = String::with_capacity(content.len());
    let mut changed = false;
    for line in content.split_inclusive('\n') {
        match hosts_entry(line) {
            Some((addr, have))
                if same_address(addr, ip) && have.iter().any(|h| names.contains(h)) =>
            {
                changed = true;
                let left: Vec<&str> = have.into_iter().filter(|h| !names.contains(h)).collect();
                if !left.is_empty() {
                    out.push_str(&format!("{addr}\t{}\n", left.join(" ")));
                }
            }
            _ => out.push_str(line),
        }
    }
    changed.then_some(out)
}

/// How long a lock of the file is waited for: a container can hold a lock
/// on the very file that is bind mounted in it, for ever.
const LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

/// `flock` exclusive on FILE, tried for WAIT: an error when another holds it
/// for longer.
fn lock_for(file: &std::fs::File, what: &Path, wait: std::time::Duration) -> std::io::Result<()> {
    let end = std::time::Instant::now() + wait;
    loop {
        match rustix::fs::flock(file, rustix::fs::FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => return Ok(()),
            Err(rustix::io::Errno::WOULDBLOCK | rustix::io::Errno::INTR) => {}
            Err(e) => return Err(e.into()),
        }
        if std::time::Instant::now() >= end {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WouldBlock,
                format!(
                    "{}: locked by a process of the container, it cannot be updated",
                    what.display()
                ),
            ));
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

/// The text of FILE (an /etc file of a container: it is bind mounted, a
/// container that runs sees what is written in it, and so does each one
/// that shares it, the members of a pod) as F changes it, written back in
/// place (a reader never finds it empty).  Locked while it is read and
/// written, for at most two seconds.  F gives None for no change; WHAT
/// names the file in an error.
pub fn edit_file(
    file: &mut std::fs::File,
    what: &Path,
    f: impl FnOnce(&str) -> Option<String>,
) -> std::io::Result<()> {
    edit_file_waiting(file, what, LOCK_WAIT, f)
}

fn edit_file_waiting(
    file: &mut std::fs::File,
    what: &Path,
    wait: std::time::Duration,
    f: impl FnOnce(&str) -> Option<String>,
) -> std::io::Result<()> {
    lock_for(file, what, wait)?;
    let r = edit_locked(file, what, f);
    // (let go for every copy of the descriptor, not left to a close: the
    // caller may keep the file, and a process being spawned has a copy)
    let _ = rustix::fs::flock(&*file, rustix::fs::FlockOperation::Unlock);
    r
}

fn edit_locked(
    file: &mut std::fs::File,
    what: &Path,
    f: impl FnOnce(&str) -> Option<String>,
) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt;
    // The engine wrote the file, from base_hosts_file (blocklists of the
    // host are megabytes): the limit only bounds what a container that grew
    // its own file makes the engine read.
    const MAX_ETC: u64 = 64 << 20;
    let mut content = String::new();
    (&mut *file)
        .take(MAX_ETC + 1)
        .read_to_string(&mut content)?;
    if content.len() as u64 > MAX_ETC {
        return Err(std::io::Error::other(format!(
            "{}: the file of the container is larger than {} MiB, it cannot be updated",
            what.display(),
            MAX_ETC >> 20
        )));
    }
    if let Some(new) = f(&content) {
        file.write_all_at(new.as_bytes(), 0)?;
        file.set_len(new.len() as u64)?;
    }
    Ok(())
}

/// [`edit_file`] of the file at PATH, which is left alone when it is not
/// there or is a link.
pub fn edit_path(path: &Path, f: impl FnOnce(&str) -> Option<String>) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(
            rustix::fs::OFlags::NOFOLLOW.bits() as i32 | rustix::fs::OFlags::CLOEXEC.bits() as i32,
        )
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    edit_file(&mut file, path, f)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_network_joined_and_left_in_the_hosts_file() {
        let base = "127.0.0.1\tlocalhost\n10.0.0.5\tweb w1\n";
        let ips = vec!["10.1.0.2".to_string(), "fd00::2".to_string()];
        let added = hosts_add_if_exists(base, &ips, &["web", "w1"]).unwrap();
        assert_eq!(
            added,
            "127.0.0.1\tlocalhost\n10.0.0.5\tweb w1\n10.1.0.2\tweb w1\nfd00::2\tweb w1\n"
        );
        // there already: nothing; no name of the container: the file is the user's
        assert_eq!(hosts_add_if_exists(&added, &ips, &["web", "w1"]), None);
        assert_eq!(
            hosts_add_if_exists("127.0.0.1 localhost\n", &ips, &["web"]),
            None
        );
        assert_eq!(hosts_add_if_exists("", &ips, &["web"]), None);
        // no newline at the end
        assert_eq!(
            hosts_add_if_exists("1.1.1.1 web", &ips[..1], &["web"]).unwrap(),
            "1.1.1.1 web\n10.1.0.2\tweb\n"
        );
        // leaving: the entries of that address go, the others stay
        let back = hosts_remove_address(&added, "10.1.0.2", &["web", "w1"]).unwrap();
        assert_eq!(
            back,
            "127.0.0.1\tlocalhost\n10.0.0.5\tweb w1\nfd00::2\tweb w1\n"
        );
        assert_eq!(hosts_remove_address(&back, "10.1.0.2", &["web"]), None);
        // a line of the user with other names keeps them
        assert_eq!(
            hosts_remove_address("10.1.0.2 web other\n", "10.1.0.2", &["web", "w1"]).unwrap(),
            "10.1.0.2\tother\n"
        );
        // (an address written another way is the same)
        assert!(hosts_remove_address("fd00:0::2 web\n", "fd00::2", &["web"]).is_some());
    }

    #[test]
    fn the_names_of_a_member_are_added_when_free() {
        let base = "127.0.0.1\tlocalhost\n10.0.0.5\tpod1\n";
        let (added, names) = hosts_add_names(base, "127.0.0.1", &["m1", "pod1", "m1"]).unwrap();
        assert_eq!(added, format!("{base}127.0.0.1\tm1 # velarx\n"));
        assert_eq!(names, ["m1"]);
        assert_eq!(hosts_add_names(&added, "127.0.0.1", &["m1", "pod1"]), None);
        assert_eq!(
            hosts_remove_added(&added, "127.0.0.1", &["m1"]).unwrap(),
            base
        );
        // a name that was there before is not taken out: not added, not removed
        let theirs = "127.0.0.1\tlocalhost\n127.0.0.1\tm1\n";
        assert_eq!(hosts_add_names(theirs, "127.0.0.1", &["m1"]), None);
        assert_eq!(hosts_remove_added(theirs, "127.0.0.1", &["m1"]), None);
        // (one that has both: only the line the member wrote goes)
        let (both, _) = hosts_add_names(theirs, "127.0.0.1", &["m2"]).unwrap();
        assert_eq!(
            hosts_remove_added(&both, "127.0.0.1", &["m1", "m2"]).unwrap(),
            theirs
        );
    }

    #[test]
    fn a_lock_a_container_holds_is_waited_for_a_while_only() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hosts");
        std::fs::write(&path, "10.0.0.5 web\n").unwrap();
        // (another descriptor of the file: as a process of the container)
        let holder = std::fs::File::open(&path).unwrap();
        rustix::fs::flock(&holder, rustix::fs::FlockOperation::LockExclusive).unwrap();
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        let t = std::time::Instant::now();
        let e = edit_file_waiting(
            &mut file,
            &path,
            std::time::Duration::from_millis(100),
            |_| Some("x".into()),
        )
        .unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::WouldBlock);
        assert!(t.elapsed() < std::time::Duration::from_secs(5));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "10.0.0.5 web\n");
        drop(holder);
        edit_file_waiting(
            &mut file,
            &path,
            std::time::Duration::from_millis(100),
            |_| Some("y\n".into()),
        )
        .unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "y\n");
    }

    #[test]
    fn a_shorter_text_leaves_no_tail() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hosts");
        std::fs::write(&path, "10.0.0.5 web\n10.0.0.6 other\n").unwrap();
        edit_path(&path, |_| Some("1.1.1.1 a\n".into())).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "1.1.1.1 a\n");
    }

    #[test]
    fn a_file_is_changed_in_place() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hosts");
        std::fs::write(&path, "10.0.0.5 web\n").unwrap();
        let link = dir.path().join("link");
        std::fs::hard_link(&path, &link).unwrap();
        edit_path(&path, |c| hosts_remove_address(c, "10.0.0.5", &["web"])).unwrap();
        // (the other name of the file is the same file)
        assert_eq!(std::fs::read_to_string(&link).unwrap(), "");
        // nothing there, nothing to do
        edit_path(&dir.path().join("none"), |_| Some("x".into())).unwrap();
        std::os::unix::fs::symlink(&path, dir.path().join("sym")).unwrap();
        assert!(edit_path(&dir.path().join("sym"), |_| Some("x".into())).is_err());
    }
}
