// SPDX-License-Identifier: Apache-2.0
//! Places inside the data directory of a volume.
//!
//! A container that has a volume can put a link in the place of any
//! component of a path inside it, at any time.  What the engine does with
//! such a path (a bind, `:U`, `:z`, a directory made for a hostPath) must go
//! through the data directory looked up as a root (`openat2` with
//! `RESOLVE_IN_ROOT`), never through the path.  [`locate`] says which part of
//! a path is the trusted root and which part is inside it.

use std::collections::VecDeque;
use std::ffi::OsString;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Component, Path, PathBuf};

/// The most links followed on the way to a data directory.
const MAX_LINKS: u32 = 40;

/// Whether `dir` is a data directory of a volume: one of `roots` (the
/// directories the volumes of the engine are in), or laid out as the volumes
/// of an engine are (`.../volumes/NAME/_data`, also those of another user or
/// of an earlier setting of the volume path).
fn is_root(roots: &[PathBuf], dir: &Path) -> bool {
    if roots.iter().any(|r| r == dir) {
        return true;
    }
    let name = |p: Option<&Path>| p.and_then(Path::file_name).map(|n| n.to_owned());
    dir.file_name().is_some_and(|n| n == "_data")
        && name(dir.parent().and_then(Path::parent)).is_some_and(|n| n == "volumes")
}

/// `source` as the data directory of a volume and the path inside it, `None`
/// when `source` is not under a data directory or is one.  The way to the
/// data directory is resolved as the kernel would (links and `..` followed:
/// the directories on it are the operator's), the path inside is not: it is
/// text for `openat2(RESOLVE_IN_ROOT)` below the data directory, where `..`
/// that stays inside is kept and `..` that leaves it is an error.
///
/// `roots` are the data directories the engine knows (given as they are in
/// its database; both they and their real paths are matched).
///
/// Without `follow`, a link at the end of `source` is the place itself (the
/// link is mounted, copied or changed, not what it leads to).
pub fn locate(
    roots: &[PathBuf],
    source: &Path,
    follow: bool,
) -> io::Result<Option<(PathBuf, String)>> {
    if !source.is_absolute() {
        return Ok(None);
    }
    let mut known = roots.to_vec();
    known.extend(roots.iter().filter_map(|r| std::fs::canonicalize(r).ok()));
    let mut todo: VecDeque<OsString> = VecDeque::new();
    let push = |todo: &mut VecDeque<OsString>, p: &Path| {
        for c in p.components().rev() {
            match c {
                Component::Normal(n) => todo.push_front(n.to_owned()),
                Component::ParentDir => todo.push_front("..".into()),
                _ => {}
            }
        }
    };
    push(&mut todo, source);
    let mut cur = PathBuf::from("/");
    let mut links = 0;
    while let Some(c) = todo.pop_front() {
        if is_root(&known, &cur) {
            todo.push_front(c);
            return inside(&cur, todo, source);
        }
        if c == ".." {
            cur.pop();
            continue;
        }
        let next = cur.join(&c);
        match std::fs::symlink_metadata(&next) {
            Ok(m) if m.file_type().is_symlink() && (follow || !todo.is_empty()) => {
                links += 1;
                if links > MAX_LINKS {
                    return Err(io::Error::other(format!(
                        "{}: too many links",
                        source.display()
                    )));
                }
                let target = std::fs::read_link(&next)?;
                if target.is_absolute() {
                    cur = PathBuf::from("/");
                }
                push(&mut todo, &target);
            }
            Ok(_) => cur = next,
            Err(e) if e.kind() == io::ErrorKind::NotFound => cur = next,
            Err(e) => return Err(e),
        }
    }
    Ok(None)
}

/// What [`make_in_root`] makes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Make {
    Dir,
    File,
}

/// `rel` made below the directory `root` (the missing directories, and the
/// file at the end for [`Make::File`]), each component looked up as if `root`
/// was the root of the file system (`openat2` with `RESOLVE_IN_ROOT`): a link
/// that another container put in the path leads nowhere but inside `root`.
/// `..` is what the kernel makes of it: the parent of what the components
/// before it are, links followed, never above `root` (that is an error).  What
/// is already at the end must be of the kind asked for.  The path from `root`
/// of what is there when it is done (no link in it) is the answer.
pub fn make_in_root(root: &Path, rel: &str, make: Make) -> io::Result<Vec<String>> {
    make_below(open_root(root)?.as_fd(), rel, make)
}

fn open_root(root: &Path) -> io::Result<OwnedFd> {
    use rustix::fs::{openat, Mode, OFlags, CWD};
    Ok(openat(
        CWD,
        root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?)
}

/// `phys` as a path below the root: `.` for the root itself.
fn at(phys: &[String]) -> String {
    if phys.is_empty() {
        ".".to_string()
    } else {
        phys.join("/")
    }
}

/// [`make_in_root`] below the directory `dir`.
fn make_below(dir: BorrowedFd<'_>, rel: &str, make: Make) -> io::Result<Vec<String>> {
    use rustix::fs::{mkdirat, openat, FileType, Mode, OFlags, ResolveFlags};
    use rustix::io::Errno;
    let open_in =
        |path: &str, flags| velarx_sys::fs::openat_in_root(dir, path, flags, ResolveFlags::empty());
    let real_of = |fd: &OwnedFd| std::fs::read_link(velarx_sys::fd::proc_path(fd));
    let root_real = std::fs::read_link(velarx_sys::fd::proc_path(&dir))?;
    let parts: Vec<&str> = rel
        .split('/')
        .filter(|c| !c.is_empty() && *c != ".")
        .collect();
    let mut phys: Vec<String> = Vec::new();
    for (i, name) in parts.iter().enumerate() {
        let last = i + 1 == parts.len();
        if *name == ".." {
            if phys.pop().is_none() {
                return Err(io::Error::other(format!(
                    "{rel} leaves the volume it is in"
                )));
            }
            continue;
        }
        let want = if phys.is_empty() {
            name.to_string()
        } else {
            format!("{}/{name}", phys.join("/"))
        };
        match open_in(&want, OFlags::PATH) {
            Ok(fd) => {
                // (what is there, where it really is)
                let real = real_of(&fd)?;
                let under = real.strip_prefix(&root_real).map_err(|_| {
                    io::Error::other(format!("{rel} is not inside {}", root_real.display()))
                })?;
                phys = under
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect();
            }
            Err(Errno::NOENT) => {
                let parent = open_in(&at(&phys), OFlags::RDONLY | OFlags::DIRECTORY)?;
                let made = if last && make == Make::File {
                    openat(
                        &parent,
                        *name,
                        OFlags::WRONLY
                            | OFlags::CREATE
                            | OFlags::EXCL
                            | OFlags::NOFOLLOW
                            | OFlags::CLOEXEC,
                        Mode::from_raw_mode(0o644),
                    )
                    .map(drop)
                } else {
                    mkdirat(&parent, *name, Mode::from_raw_mode(0o755))
                };
                match made {
                    // (made meanwhile: it is what is checked below)
                    Ok(()) | Err(Errno::EXIST) => phys.push(name.to_string()),
                    Err(e) => return Err(e.into()),
                }
            }
            Err(e) => return Err(e.into()),
        }
        if last {
            let found = open_in(&at(&phys), OFlags::PATH)?;
            let kind = FileType::from_raw_mode(rustix::fs::fstat(&found)?.st_mode);
            let (ok, what) = match make {
                Make::Dir => (kind == FileType::Directory, "a directory"),
                Make::File => (kind == FileType::RegularFile, "a regular file"),
            };
            if !ok {
                return Err(io::Error::other(format!("{rel} exists and is not {what}")));
            }
        }
    }
    Ok(phys)
}

/// [`make_in_root`] of a directory, opened: a descriptor that names it
/// (`O_PATH`), looked up inside `root` as well.
pub fn make_dir_in_root(root: &Path, rel: &str) -> io::Result<OwnedFd> {
    make_dir_below(open_root(root)?.as_fd(), rel)
}

/// [`make_dir_in_root`] below the directory `dir`.
pub fn make_dir_below(dir: BorrowedFd<'_>, rel: &str) -> io::Result<OwnedFd> {
    use rustix::fs::{OFlags, ResolveFlags};
    let phys = make_below(dir, rel, Make::Dir)?;
    Ok(velarx_sys::fs::openat_in_root(
        dir,
        &*at(&phys),
        OFlags::PATH | OFlags::DIRECTORY,
        ResolveFlags::empty(),
    )?)
}

/// The rest of the path, below the data directory `root`.
fn inside(
    root: &Path,
    rest: VecDeque<OsString>,
    source: &Path,
) -> io::Result<Option<(PathBuf, String)>> {
    let (mut depth, mut kept) = (0usize, Vec::new());
    for c in rest {
        if c == ".." {
            if depth == 0 {
                return Err(io::Error::other(format!(
                    "{} leaves the volume it is in",
                    source.display()
                )));
            }
            depth -= 1;
        } else {
            depth += 1;
        }
        kept.push(c.to_string_lossy().into_owned());
    }
    Ok(Some((root.to_path_buf(), kept.join("/"))))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    /// `<d>/volumes/v/_data` and a second volume, as the engine lays them.
    fn volumes() -> (tempfile::TempDir, PathBuf) {
        let d = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(d.path()).unwrap();
        for v in ["v", "w"] {
            std::fs::create_dir_all(root.join("volumes").join(v).join("_data/a")).unwrap();
        }
        (d, root)
    }

    #[test]
    fn a_place_under_a_data_directory_is_inside_it() {
        let (_d, r) = volumes();
        let data = r.join("volumes/v/_data");
        let at = |p: &str| Some((data.clone(), p.to_string()));
        assert_eq!(locate(&[], &data.join("a/b"), true).unwrap(), at("a/b"));
        assert_eq!(locate(&[], &data.join("a/./b/"), true).unwrap(), at("a/b"));
        // (`..` that stays inside is kept: a link may be in the way)
        assert_eq!(
            locate(&[], &data.join("a/../b"), true).unwrap(),
            at("a/../b")
        );
    }

    #[test]
    fn other_places_are_not_inside_a_volume() {
        let (_d, r) = volumes();
        for p in [
            r.join("volumes/v/_data"),
            r.join("volumes/v"),
            r.join("volumes"),
            r.join("volumes/v/other/a"),
            r.join("a/b"),
        ] {
            assert_eq!(locate(&[], &p, true).unwrap(), None, "{}", p.display());
        }
        assert_eq!(locate(&[], Path::new("a/b"), true).unwrap(), None);
    }

    #[test]
    fn a_path_that_leaves_the_volume_is_an_error() {
        let (_d, r) = volumes();
        let data = r.join("volumes/v/_data");
        for p in ["..", "../w/_data/a", "a/../../b"] {
            let e = locate(&[], &data.join(p), true).unwrap_err().to_string();
            assert!(e.contains("leaves the volume"), "{p}: {e}");
        }
    }

    #[test]
    fn a_dot_dot_before_the_data_directory_is_resolved() {
        let (_d, r) = volumes();
        let data = r.join("volumes/v/_data");
        let got = locate(&[], &r.join("volumes/v/../v/_data/x"), true).unwrap();
        assert_eq!(got, Some((data.clone(), "x".into())));
        let got = locate(&[], &r.join("a/../volumes/v/_data/x"), true).unwrap();
        assert_eq!(got, Some((data, "x".into())));
    }

    #[test]
    fn a_link_at_the_end_is_the_place_when_it_is_not_followed() {
        let (_d, r) = volumes();
        let data = r.join("volumes/v/_data");
        symlink("/etc", data.join("a/l")).unwrap();
        symlink(data.join("a"), r.join("out")).unwrap();
        // a link inside the volume is the place, also through a link
        for p in [data.join("a/l"), r.join("out/l")] {
            assert_eq!(
                locate(&[], &p, false).unwrap(),
                Some((data.clone(), "a/l".into())),
                "{}",
                p.display()
            );
        }
        // a link outside to a place inside a volume is not inside one
        assert_eq!(locate(&[], &r.join("out"), false).unwrap(), None);
        assert!(locate(&[], &r.join("out"), true).unwrap().is_some());
    }

    #[test]
    fn a_link_of_the_operator_to_a_data_directory_is_followed() {
        let (_d, r) = volumes();
        let data = r.join("volumes/v/_data");
        symlink(&data, r.join("alias")).unwrap();
        symlink("alias/a", r.join("alias2")).unwrap();
        symlink("volumes", r.join("vols")).unwrap();
        assert_eq!(
            locate(&[], &r.join("alias/a/b"), true).unwrap(),
            Some((data.clone(), "a/b".into()))
        );
        assert_eq!(
            locate(&[], &r.join("alias2/b"), true).unwrap(),
            Some((data.clone(), "a/b".into()))
        );
        assert_eq!(
            locate(&[], &r.join("vols/v/_data/x"), true).unwrap(),
            Some((data, "x".into()))
        );
    }

    #[test]
    fn a_link_inside_the_volume_is_not_followed_here() {
        let (_d, r) = volumes();
        let data = r.join("volumes/v/_data");
        // (put there by a container: left to the lookup in the root)
        symlink(r.join("volumes/w/_data"), data.join("swapped")).unwrap();
        symlink("/etc", data.join("etc")).unwrap();
        assert_eq!(
            locate(&[], &data.join("swapped/x"), true).unwrap(),
            Some((data.clone(), "swapped/x".into()))
        );
        assert_eq!(
            locate(&[], &data.join("etc"), true).unwrap(),
            Some((data, "etc".into()))
        );
    }

    #[test]
    fn a_data_directory_the_engine_knows_is_one_wherever_it_is() {
        let d = tempfile::tempdir().unwrap();
        let moved = std::fs::canonicalize(d.path()).unwrap().join("elsewhere");
        std::fs::create_dir_all(moved.join("a")).unwrap();
        assert_eq!(locate(&[], &moved.join("a"), true).unwrap(), None);
        assert_eq!(
            locate(std::slice::from_ref(&moved), &moved.join("a"), true).unwrap(),
            Some((moved.clone(), "a".into()))
        );
    }

    #[test]
    fn what_is_made_in_a_volume_is_made_in_it_whatever_links_are_there() {
        let (d, r) = volumes();
        let data = r.join("volumes/v/_data");
        let outside = d.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        symlink("..", data.join("up")).unwrap();
        symlink(&outside, data.join("abs")).unwrap();
        // (new directories and a file, in plain places and through a link
        // that stays inside)
        make_in_root(&data, "n/m/k", Make::Dir).unwrap();
        make_in_root(&data, "up/a/f", Make::File).unwrap();
        assert!(data.join("n/m/k").is_dir() && data.join("a/f").is_file());
        // a link to the host's directory is read in the volume
        let e = make_in_root(&data, "abs/x", Make::Dir);
        assert!(e.is_err());
        assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 0);
        // what is there must be of the kind asked for
        let e = make_in_root(&data, "a/f", Make::Dir)
            .unwrap_err()
            .to_string();
        assert!(e.contains("not a directory"), "{e}");
        let e = make_in_root(&data, "n", Make::File)
            .unwrap_err()
            .to_string();
        assert!(e.contains("not a regular file"), "{e}");
        make_in_root(&data, "n/m", Make::Dir).unwrap();
        make_in_root(&data, "a/f", Make::File).unwrap();
        // (`..` is resolved in the text, never above the root)
        make_in_root(&data, "n/m/../q/./r", Make::Dir).unwrap();
        assert!(data.join("n/q/r").is_dir() && !data.join("n/m/q").exists());
        let e = make_in_root(&data, "a/../../x", Make::Dir)
            .unwrap_err()
            .to_string();
        assert!(e.contains("leaves the volume"), "{e}");
        // `..` is the kernel's: the parent of what a link leads to
        std::fs::create_dir_all(data.join("d1/d2")).unwrap();
        symlink("d1/d2", data.join("lnk")).unwrap();
        make_in_root(&data, "lnk/../z", Make::Dir).unwrap();
        assert!(data.join("d1/z").is_dir() && !data.join("z").exists());
        // the directory, opened
        let fd = make_dir_in_root(&data, "n/m/z/../y/x/..").unwrap();
        assert!(data.join("n/m/y").is_dir());
        assert!(std::fs::metadata(velarx_sys::fd::proc_path(&fd))
            .unwrap()
            .is_dir());
    }

    #[test]
    fn a_loop_of_links_is_an_error() {
        let d = tempfile::tempdir().unwrap();
        let r = std::fs::canonicalize(d.path()).unwrap();
        symlink("b", r.join("a")).unwrap();
        symlink("a", r.join("b")).unwrap();
        assert!(locate(&[], &r.join("a/x"), true).is_err());
    }
}
