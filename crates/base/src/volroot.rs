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
pub fn locate(roots: &[PathBuf], source: &Path) -> io::Result<Option<(PathBuf, String)>> {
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
            Ok(m) if m.file_type().is_symlink() => {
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

    fn found(r: io::Result<Option<(PathBuf, String)>>) -> Option<(PathBuf, String)> {
        r.unwrap()
    }

    #[test]
    fn a_place_under_a_data_directory_is_inside_it() {
        let (_d, r) = volumes();
        let data = r.join("volumes/v/_data");
        let at = |p: &str| Some((data.clone(), p.to_string()));
        assert_eq!(found(locate(&[], &data.join("a/b"))), at("a/b"));
        assert_eq!(found(locate(&[], &data.join("a/./b/"))), at("a/b"));
        // (`..` that stays inside is kept: a link may be in the way)
        assert_eq!(found(locate(&[], &data.join("a/../b"))), at("a/../b"));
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
            assert_eq!(found(locate(&[], &p)), None, "{}", p.display());
        }
        assert_eq!(found(locate(&[], Path::new("a/b"))), None);
    }

    #[test]
    fn a_path_that_leaves_the_volume_is_an_error() {
        let (_d, r) = volumes();
        let data = r.join("volumes/v/_data");
        for p in ["..", "../w/_data/a", "a/../../b"] {
            let e = locate(&[], &data.join(p)).unwrap_err().to_string();
            assert!(e.contains("leaves the volume"), "{p}: {e}");
        }
    }

    #[test]
    fn a_dot_dot_before_the_data_directory_is_resolved() {
        let (_d, r) = volumes();
        let data = r.join("volumes/v/_data");
        let got = found(locate(&[], &r.join("volumes/v/../v/_data/x")));
        assert_eq!(got, Some((data.clone(), "x".into())));
        let got = found(locate(&[], &r.join("a/../volumes/v/_data/x")));
        assert_eq!(got, Some((data, "x".into())));
    }

    #[test]
    fn a_link_of_the_operator_to_a_data_directory_is_followed() {
        let (_d, r) = volumes();
        let data = r.join("volumes/v/_data");
        symlink(&data, r.join("alias")).unwrap();
        symlink("alias/a", r.join("alias2")).unwrap();
        symlink("volumes", r.join("vols")).unwrap();
        assert_eq!(
            found(locate(&[], &r.join("alias/a/b"))),
            Some((data.clone(), "a/b".into()))
        );
        assert_eq!(
            found(locate(&[], &r.join("alias2/b"))),
            Some((data.clone(), "a/b".into()))
        );
        assert_eq!(
            found(locate(&[], &r.join("vols/v/_data/x"))),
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
            found(locate(&[], &data.join("swapped/x"))),
            Some((data.clone(), "swapped/x".into()))
        );
        assert_eq!(
            found(locate(&[], &data.join("etc"))),
            Some((data, "etc".into()))
        );
    }

    #[test]
    fn a_data_directory_the_engine_knows_is_one_wherever_it_is() {
        let d = tempfile::tempdir().unwrap();
        let moved = std::fs::canonicalize(d.path()).unwrap().join("elsewhere");
        std::fs::create_dir_all(moved.join("a")).unwrap();
        assert_eq!(found(locate(&[], &moved.join("a"))), None);
        assert_eq!(
            found(locate(std::slice::from_ref(&moved), &moved.join("a"))),
            Some((moved.clone(), "a".into()))
        );
    }

    #[test]
    fn a_loop_of_links_is_an_error() {
        let d = tempfile::tempdir().unwrap();
        let r = std::fs::canonicalize(d.path()).unwrap();
        symlink("b", r.join("a")).unwrap();
        symlink("a", r.join("b")).unwrap();
        assert!(locate(&[], &r.join("a/x")).is_err());
    }
}
