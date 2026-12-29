// SPDX-License-Identifier: Apache-2.0
//! The mounts a container leaves behind, which only a process of the
//! namespace they were made in can unmount.

use std::fs;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use velarx_sys::statmount::{self, Mount};

/// The points of the mounts at `dir` or below it, the ones that must go
/// first first: a
/// mount is listed after every mount on it, those over it at the same place
/// included, so that one `umount` of each in this order takes the table
/// apart.  `dir` is a real path (no link in it): the table has real paths.
fn at_or_below(dir: &Path) -> std::io::Result<Vec<PathBuf>> {
    let all = statmount::table()?;
    let depth = |m: &Mount| {
        let mut d = 0usize;
        let mut cur = m.parent;
        // (the root mount is its own parent)
        while let Some(p) = all.iter().find(|p| p.id == cur && p.parent != p.id) {
            d += 1;
            cur = p.parent;
        }
        d
    };
    // (the table has the mounts that have a point)
    let mut found: Vec<(usize, PathBuf)> = all
        .iter()
        .filter_map(|m| {
            let point = m.point.as_ref()?;
            point.starts_with(dir).then(|| (depth(m), point.clone()))
        })
        .collect();
    found.sort_by_key(|a| std::cmp::Reverse(a.0));
    Ok(found.into_iter().map(|(_, m)| m).collect())
}

/// `point`, a place below `dir` the table named, opened without a link in the
/// way (`root` is `dir` open): a directory below a mount point is the volume's
/// when the mount is a pin, and a container that has the volume can put a link
/// in the place of one between the listing of the table and the unmount.  What
/// is not reached that way is not acted on.
fn open_beneath(root: &OwnedFd, dir: &Path, point: &Path) -> Option<OwnedFd> {
    use rustix::fs::{openat2, Mode, OFlags, ResolveFlags};
    let rel = point.strip_prefix(dir).ok()?;
    if rel.as_os_str().is_empty() {
        // (`dir` itself, which may be a mount point with another stacked on
        // it: what is there now, not what `root` was opened on; `dir` is a
        // real path of the engine's)
        return rustix::fs::open(
            dir,
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .ok();
    }
    // (`O_NOFOLLOW`: a mount point may be a mounted link, which is what is
    // unmounted)
    openat2(
        root,
        rel,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
    )
    .ok()
}

/// One pass over `mounts` (what `at_or_below` listed): the mounts that are not
/// below another leave their peer groups, with everything below them (the
/// recursion covers what is hidden or stacked below, whatever its place), and
/// then each mount is unmounted, the ones on top first.  Each is acted on
/// through the descriptor of its place, opened beneath `dir` with no link in
/// the way, never through the path.
fn pass(root: &OwnedFd, dir: &Path, mounts: &[PathBuf]) {
    use rustix::mount::{mount_change, unmount, MountPropagationFlags as P, UnmountFlags};
    let tops = mounts
        .iter()
        .filter(|p| !mounts.iter().any(|q| q != *p && p.starts_with(q)));
    for point in tops {
        if let Some(fd) = open_beneath(root, dir, point) {
            let _ = mount_change(velarx_sys::fd::proc_path(&fd), P::PRIVATE | P::REC);
        }
    }
    for point in mounts {
        // (one that is busy goes when its last user does; one that is
        // hidden, or went with another, fails here: the next pass takes it)
        let Some(fd) = open_beneath(root, dir, point) else {
            continue;
        };
        let path = velarx_sys::fd::proc_path(&fd);
        if unmount(&path, UnmountFlags::empty()).is_err() {
            let _ = unmount(&path, UnmountFlags::DETACH);
        }
    }
}

/// Detach every mount at `dir` or below it (what a monitor that was killed
/// left: the root file system and what is mounted on it, an image of a
/// container), so that the directory can be removed.  Whether nothing is
/// mounted there any more.
///
/// Each pass unmounts once each mount the table has there, the ones on top
/// first.  A mount that another hides (mounted later over a directory above
/// it) is reached only once that one is gone: the next pass takes it.  A
/// pass that takes none away ends it (what is left cannot be unmounted).
/// A root that is a link is looked at where it leads.
pub fn detach_mounts_below(dir: &Path) -> bool {
    let dir = match fs::canonicalize(dir) {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return true,
        Err(_) => return false,
    };
    let Ok(root) = rustix::fs::open(
        &dir,
        rustix::fs::OFlags::PATH | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    ) else {
        return false;
    };
    let mut before = usize::MAX;
    loop {
        let Ok(mounts) = at_or_below(&dir) else {
            return false;
        };
        if mounts.is_empty() {
            return true;
        }
        if mounts.len() >= before {
            return false;
        }
        before = mounts.len();
        pass(&root, &dir, &mounts);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn is_mount_point(path: &Path) -> bool {
        match statmount::is_mount_point(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            r => r.unwrap(),
        }
    }

    /// What a monitor that was killed can leave: mounts stacked at one
    /// place, and one below them hidden by a mount made later over the
    /// directory above it.  They all go, and what is next to the directory
    /// stays.
    #[test]
    fn stacked_and_hidden_mounts_are_all_detached() {
        velarx_base::testing::in_child(|| {
            use rustix::mount::{mount, mount_change, MountFlags, MountPropagationFlags};
            // (without user namespaces there is nothing this process may mount)
            if velarx_sys::namespace::unshare_user_mapped_to_root(
                rustix::thread::UnshareFlags::NEWNS,
            )
            .is_err()
            {
                return;
            }
            mount_change(
                "/",
                MountPropagationFlags::REC | MountPropagationFlags::PRIVATE,
            )
            .unwrap();
            let d = tempfile::tempdir().unwrap();
            let (b, keep) = (d.path().join("b"), d.path().join("keep"));
            let (x, hidden) = (b.join("x"), b.join("x/c"));
            fs::create_dir_all(&x).unwrap();
            fs::create_dir(&keep).unwrap();
            let tmpfs = |at: &Path| mount("tmpfs", at, "tmpfs", MountFlags::empty(), None).unwrap();
            tmpfs(&keep);
            tmpfs(&x);
            fs::create_dir(&hidden).unwrap();
            tmpfs(&hidden);
            tmpfs(&x);
            tmpfs(&x);
            assert!(detach_mounts_below(&b));
            assert!(!is_mount_point(&x));
            assert!(!is_mount_point(&hidden));
            assert!(is_mount_point(&keep));
            // (nothing left: nothing to do)
            assert!(detach_mounts_below(&b));
        });
    }

    /// A directory with the bytes the mount table writes as escapes (space,
    /// tab, newline, backslash) or that are not UTF-8, mounts below it, and
    /// a directory with the same start next to it: what is below goes, the
    /// other stays.
    #[test]
    fn mounts_of_odd_names_are_detached() {
        velarx_base::testing::in_child(|| {
            use rustix::mount::{mount, MountFlags};
            use std::os::unix::ffi::OsStrExt;
            if !velarx_base::testing::private_namespace() {
                return;
            }
            let d = tempfile::tempdir().unwrap();
            let tmpfs = |at: &Path| mount("t", at, "tmpfs", MountFlags::empty(), None).unwrap();
            for name in [&b"a b"[..], b"a\tb\n\\c", b"x\xffy"] {
                let dir = d.path().join(std::ffi::OsStr::from_bytes(name));
                let beside = d
                    .path()
                    .join(std::ffi::OsStr::from_bytes(&[name, b"2"].concat()));
                let x = dir.join("x y");
                let y = x.join(std::ffi::OsStr::from_bytes(&[name, b"z"].concat()));
                fs::create_dir_all(&x).unwrap();
                fs::create_dir(&beside).unwrap();
                tmpfs(&x);
                tmpfs(&x);
                fs::create_dir(&y).unwrap();
                tmpfs(&y);
                tmpfs(&beside);
                assert!(detach_mounts_below(&dir), "{dir:?}");
                assert!(!is_mount_point(&x), "{x:?}");
                assert!(!is_mount_point(&y), "{y:?}");
                assert!(is_mount_point(&beside), "{beside:?}");
            }
        });
    }

    /// What a killed monitor left of a clone of a shared directory: the
    /// mounts below it are peers of the host's, at every depth, and their
    /// cleanup does not unmount the host's.
    #[test]
    fn the_cleanup_of_a_peer_clone_leaves_the_mounts_of_the_source() {
        velarx_base::testing::in_child(|| {
            use rustix::mount::MountPropagationFlags as P;
            use rustix::mount::{mount, mount_bind_recursive, mount_change, MountFlags};
            if velarx_sys::namespace::unshare_user_mapped_to_root(
                rustix::thread::UnshareFlags::NEWNS,
            )
            .is_err()
            {
                return;
            }
            mount_change("/", P::REC | P::PRIVATE).unwrap();
            let d = tempfile::tempdir().unwrap();
            let (src, pin) = (d.path().join("src"), d.path().join("pin"));
            fs::create_dir_all(&src).unwrap();
            fs::create_dir_all(&pin).unwrap();
            let tmpfs = |at: &Path| mount("t", at, "tmpfs", MountFlags::empty(), None).unwrap();
            tmpfs(&src);
            mount_change(&src, P::SHARED).unwrap();
            for deep in ["op", "op/x", "op/x/y"] {
                fs::create_dir(src.join(deep)).unwrap();
                tmpfs(&src.join(deep));
            }
            mount_bind_recursive(&src, &pin).unwrap();
            assert!(is_mount_point(&pin.join("op/x/y")));
            assert!(detach_mounts_below(&pin));
            assert!(!is_mount_point(&pin));
            for deep in ["op", "op/x", "op/x/y"] {
                assert!(is_mount_point(&src.join(deep)), "{deep} of the source went");
            }
        });
    }

    /// The root is a link to the storage (a symlinked directory of the
    /// engine): the mounts are found where it leads.
    #[test]
    fn a_mounted_link_is_detached_and_what_it_names_stays() {
        velarx_base::testing::in_child(|| {
            use rustix::mount::{mount_bind_recursive, move_mount, open_tree};
            use rustix::mount::{MoveMountFlags, OpenTreeFlags};
            if !velarx_base::testing::private_namespace() {
                return;
            }
            let d = tempfile::tempdir().unwrap();
            let victim = d.path().join("victim");
            let pins = d.path().join("pins");
            fs::create_dir_all(&victim).unwrap();
            fs::create_dir_all(&pins).unwrap();
            mount_bind_recursive(&victim, &victim).unwrap();
            let link = d.path().join("link");
            std::os::unix::fs::symlink(&victim, &link).unwrap();
            let tree = open_tree(
                rustix::fs::CWD,
                &link,
                OpenTreeFlags::OPEN_TREE_CLONE | OpenTreeFlags::AT_SYMLINK_NOFOLLOW,
            )
            .unwrap();
            fs::write(pins.join("0"), "").unwrap();
            let on = MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH;
            move_mount(&tree, "", rustix::fs::CWD, pins.join("0"), on).unwrap();
            assert!(is_mount_point(&pins.join("0")));
            assert!(detach_mounts_below(&pins));
            assert!(!is_mount_point(&pins.join("0")));
            assert!(is_mount_point(&victim));
        });
    }

    #[test]
    fn the_mounts_below_a_root_that_is_a_link_are_detached() {
        velarx_base::testing::in_child(|| {
            use rustix::mount::{mount, mount_change, MountFlags, MountPropagationFlags};
            if velarx_sys::namespace::unshare_user_mapped_to_root(
                rustix::thread::UnshareFlags::NEWNS,
            )
            .is_err()
            {
                return;
            }
            mount_change(
                "/",
                MountPropagationFlags::REC | MountPropagationFlags::PRIVATE,
            )
            .unwrap();
            let d = tempfile::tempdir().unwrap();
            let real = d.path().join("real");
            fs::create_dir_all(real.join("b/x")).unwrap();
            mount("t", real.join("b/x"), "tmpfs", MountFlags::empty(), None).unwrap();
            let link = d.path().join("link");
            std::os::unix::fs::symlink(&real, &link).unwrap();
            assert!(detach_mounts_below(&link.join("b")));
            assert!(!is_mount_point(&real.join("b/x")));
        });
    }

    /// A directory below the root swapped for a link between the listing of
    /// the table and the unmount leads the unmount nowhere: the mount that
    /// the link names is the host's.
    #[test]
    fn a_link_put_in_the_way_after_the_listing_is_not_followed() {
        velarx_base::testing::in_child(|| {
            use rustix::mount::{mount, mount_change, MountFlags, MountPropagationFlags};
            if velarx_sys::namespace::unshare_user_mapped_to_root(
                rustix::thread::UnshareFlags::NEWNS,
            )
            .is_err()
            {
                return;
            }
            mount_change(
                "/",
                MountPropagationFlags::REC | MountPropagationFlags::PRIVATE,
            )
            .unwrap();
            let d = tempfile::tempdir().unwrap();
            let dir = fs::canonicalize(d.path()).unwrap().join("b");
            let host = fs::canonicalize(d.path()).unwrap().join("host");
            fs::create_dir_all(dir.join("a/run")).unwrap();
            fs::create_dir_all(host.join("run")).unwrap();
            let tmpfs = |at: &Path| mount("t", at, "tmpfs", MountFlags::empty(), None).unwrap();
            tmpfs(&dir.join("a/run"));
            tmpfs(&host.join("run"));
            let root = rustix::fs::open(
                &dir,
                rustix::fs::OFlags::PATH | rustix::fs::OFlags::DIRECTORY,
                rustix::fs::Mode::empty(),
            )
            .unwrap();
            let listed = at_or_below(&dir).unwrap();
            assert_eq!(listed, [dir.join("a/run")]);
            // the container swaps `a` for a link to a directory of the host
            fs::rename(dir.join("a"), dir.join("a.old")).unwrap();
            std::os::unix::fs::symlink(&host, dir.join("a")).unwrap();
            pass(&root, &dir, &listed);
            assert!(is_mount_point(&host.join("run")), "followed the link");
            assert!(is_mount_point(&dir.join("a.old/run")));
        });
    }

    /// The host mounts on the root of the source of a pin the monitor left
    /// (a clone of it under the anchor, a private mount of its own): the
    /// stack on the pin is below the anchor, and the recursion covers it.
    #[test]
    fn the_cleanup_of_a_pin_with_a_mount_on_its_root_leaves_the_host_s() {
        velarx_base::testing::in_child(|| {
            use rustix::mount::MountPropagationFlags as P;
            use rustix::mount::{
                mount, mount_bind, mount_bind_recursive, mount_change, MountFlags,
            };
            if velarx_sys::namespace::unshare_user_mapped_to_root(
                rustix::thread::UnshareFlags::NEWNS,
            )
            .is_err()
            {
                return;
            }
            mount_change("/", P::REC | P::PRIVATE).unwrap();
            let d = tempfile::tempdir().unwrap();
            let (src, bundle) = (d.path().join("src"), d.path().join("bundle"));
            let (anchor, pin) = (bundle.join("pin"), bundle.join("pin/0"));
            fs::create_dir_all(&src).unwrap();
            fs::create_dir_all(&pin).unwrap();
            let tmpfs = |at: &Path| mount("t", at, "tmpfs", MountFlags::empty(), None).unwrap();
            tmpfs(&src);
            mount_change(&src, P::SHARED).unwrap();
            mount_bind(&anchor, &anchor).unwrap();
            mount_change(&anchor, P::PRIVATE).unwrap();
            mount_bind_recursive(&src, &pin).unwrap();
            tmpfs(&src);
            fs::write(src.join("marker"), "host").unwrap();
            assert!(pin.join("marker").exists());
            assert!(detach_mounts_below(&bundle));
            assert!(src.join("marker").exists(), "the host's mount went");
        });
    }
}
