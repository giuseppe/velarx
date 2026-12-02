// SPDX-License-Identifier: Apache-2.0
//! The resctrl file system (Intel RDT): where it is mounted, the names in
//! it, and the removal of the groups the engine made for a container.

/// Where the resctrl file system is mounted, by the mounts of the process
/// (it is not always at `/sys/fs/resctrl`); none when it is not mounted.
pub fn root() -> Option<std::path::PathBuf> {
    let table = std::fs::read_to_string("/proc/self/mountinfo").ok()?;
    mount_of(&table)
}

/// The mount point of the first `resctrl` file system of a mountinfo table
/// (its fifth field, in which a space, tab, newline and backslash are
/// octal escapes, and the type, after the ` - ` that ends the options).
pub fn mount_of(table: &str) -> Option<std::path::PathBuf> {
    use std::os::unix::ffi::OsStringExt;
    table.lines().find_map(|line| {
        let (head, tail) = line.split_once(" - ")?;
        (tail.split(' ').next() == Some("resctrl")).then_some(())?;
        let b = head.split(' ').nth(4)?.as_bytes();
        let mut out = Vec::new();
        let mut i = 0;
        while i < b.len() {
            let octal = b.get(i + 1..i + 4).filter(|_| b[i] == b'\\');
            let byte = octal
                .and_then(|o| std::str::from_utf8(o).ok())
                .and_then(|o| u8::from_str_radix(o, 8).ok());
            match byte {
                Some(c) => {
                    out.push(c);
                    i += 4;
                }
                None => {
                    out.push(b[i]);
                    i += 1;
                }
            }
        }
        Some(std::path::PathBuf::from(std::ffi::OsString::from_vec(out)))
    })
}

/// The names in the resctrl file system at `root`: its groups and its own
/// files, which no group of a container that gets schemata may be; none
/// when they cannot be read.
pub fn names(root: &std::path::Path) -> Option<Vec<String>> {
    std::fs::read_dir(root)
        .ok()?
        .map(|e| e.ok()?.file_name().into_string().ok())
        .collect()
}

/// Remove the groups of resctrl that the engine named for the container
/// `id` (`gold` of a plugin is `gold-<id>`, see `velarx-core`): the OCI
/// runtime removes only a group it named itself (by the id), so the groups
/// of the engine would stay, and the classes of service of the node (a few
/// dozens) would run out.  Best effort: where resctrl is not mounted there
/// is nothing to do, and a group that cannot be removed stays.  The engine
/// makes a group only with the id of its container at the end of the name
/// (a plugin's `foo-<other id>` becomes `foo-<other id>-<id>`), so the name
/// tells whose it is.
pub fn remove_groups_of(id: &str) {
    if let Some(root) = root() {
        remove_groups_in(&root, id);
    }
}

/// [`remove_groups_of`] in the resctrl file system at `root`.
pub fn remove_groups_in(root: &std::path::Path, id: &str) {
    // (a short or odd id would match groups that are not the container's)
    if id.len() < 12 || id.contains('/') {
        return;
    }
    let suffix = format!("-{id}");
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    for e in entries.flatten() {
        let name = e.file_name();
        let is_group = e.file_type().is_ok_and(|t| t.is_dir());
        if is_group && name.to_string_lossy().ends_with(&suffix) {
            // (a group is a directory of resctrl, removed by `rmdir`)
            let _ = std::fs::remove_dir(e.path());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_names_of_resctrl_are_read() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir(d.path().join("shared")).unwrap();
        std::fs::write(d.path().join("tasks"), "").unwrap();
        let mut found = names(d.path()).unwrap();
        found.sort();
        assert_eq!(found, ["shared", "tasks"]);
        // (names that cannot be read are not none: they are not known)
        assert!(names(&d.path().join("missing")).is_none());
    }

    #[test]
    fn resctrl_is_found_by_the_mounts_of_the_process() {
        let table = "\
24 1 8:2 / / rw - ext4 /dev/sda2 rw
30 24 0:27 / /sys/fs/cgroup rw - cgroup2 cgroup2 rw
41 24 0:50 / /mnt/rdt\\040dir rw,relatime shared:2 - resctrl resctrl rw
42 24 0:51 / /sys/fs/resctrl rw - resctrl resctrl rw
";
        assert_eq!(
            mount_of(table),
            Some(std::path::PathBuf::from("/mnt/rdt dir"))
        );
        assert_eq!(
            mount_of("42 24 0:51 / /sys/fs/resctrl rw - resctrl resctrl rw\n"),
            Some(std::path::PathBuf::from("/sys/fs/resctrl"))
        );
        // (a mount whose point is named resctrl is not one)
        assert_eq!(
            mount_of("24 1 8:2 / /sys/fs/resctrl rw - ext4 /dev/sda2 rw\n"),
            None
        );
        assert_eq!(mount_of(""), None);
    }

    #[test]
    fn the_groups_of_a_container_go_and_no_other() {
        let id = "0123456789abcdef0123456789abcdef";
        let d = tempfile::tempdir().unwrap();
        for g in [
            format!("gold-{id}"),
            "gold-other0123456789".into(),
            "gold".into(),
            id.into(),
        ] {
            std::fs::create_dir(d.path().join(g)).unwrap();
        }
        // (a file of resctrl with such a name is not a group)
        std::fs::write(d.path().join(format!("file-{id}")), "").unwrap();
        remove_groups_in(d.path(), id);
        let mut left: Vec<String> = names(d.path()).unwrap();
        left.sort();
        assert_eq!(
            left,
            [
                id.to_string(),
                format!("file-{id}"),
                "gold".into(),
                "gold-other0123456789".into()
            ]
        );
        // (a group a plugin named for the id of another container is the
        // container's own, with its id at the end: not the other's)
        let other = "fedcba9876543210fedcba9876543210";
        let named = format!("foo-{other}-{id}");
        std::fs::create_dir(d.path().join(&named)).unwrap();
        remove_groups_in(d.path(), other);
        assert!(d.path().join(&named).exists());
        remove_groups_in(d.path(), id);
        assert!(!d.path().join(&named).exists());
        // (a short id matches nothing)
        std::fs::create_dir(d.path().join("x-abc")).unwrap();
        remove_groups_in(d.path(), "abc");
        assert!(d.path().join("x-abc").exists());
    }
}
