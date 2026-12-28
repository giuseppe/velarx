// SPDX-License-Identifier: Apache-2.0
//! The files of an image read through a mount of it (`ImageMount`, a
//! detached mount the engine gives as a descriptor): its tree, looked up as
//! the build asks, and its content.  Nothing in it is followed out of it.

use super::{FileEntry, FileKind, ImageFiles, ImageTree};
use rustix::fd::{AsFd, OwnedFd};
use rustix::fs::{fstat, openat, readlinkat, FileType, Mode, OFlags, Stat};
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::Mutex;
use velarx_base::sync::Locked;
use velarx_sys::fs::{open_beneath, Beneath};

/// The tree and the files of an image under the root of a mount of it.
/// The nodes are the paths looked up so far, numbered in the order they
/// were met (the root is 0).
pub struct MountedImage {
    root: OwnedFd,
    nodes: Mutex<Nodes>,
    /// What keeps the files under `root` (a scratch directory)
    _keep: Option<tempfile::TempDir>,
}

#[derive(Default)]
struct Nodes {
    paths: Vec<String>,
    numbers: HashMap<String, usize>,
}

impl MountedImage {
    /// The image whose root is the directory `root` (a mount of it).
    pub fn new(root: OwnedFd) -> Self {
        Self {
            root,
            nodes: Mutex::new(Nodes {
                paths: vec![String::new()],
                numbers: HashMap::from([(String::new(), 0)]),
            }),
            _keep: None,
        }
    }

    /// The tree of no image: an empty root (a stage from scratch).
    pub fn empty() -> io::Result<Self> {
        let dir = tempfile::tempdir()?;
        let root = openat(
            rustix::fs::CWD,
            dir.path(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        rustix::fs::fchmod(&root, Mode::from_raw_mode(0o755))?;
        Ok(Self {
            _keep: Some(dir),
            ..Self::new(root)
        })
    }

    fn path(&self, node: usize) -> Option<String> {
        self.nodes.locked().paths.get(node).cloned()
    }

    /// The node at `path`, a path of the tree (no link on the way to it):
    /// what `what` says, below the root.
    fn beneath(&self, path: &str, what: Beneath) -> Option<OwnedFd> {
        let path = if path.is_empty() { "." } else { path };
        open_beneath(self.root.as_fd(), Path::new(path), what).ok()
    }

    fn stat(&self, path: &str) -> Option<Stat> {
        fstat(self.beneath(path, Beneath::Path)?).ok()
    }

    /// The node `path` is, numbered when it is met first.
    fn intern(&self, path: String) -> usize {
        let mut nodes = self.nodes.locked();
        if let Some(n) = nodes.numbers.get(&path) {
            return *n;
        }
        let n = nodes.paths.len();
        nodes.paths.push(path.clone());
        nodes.numbers.insert(path, n);
        n
    }

    /// The node at `path` (no link followed), opened with `O_PATH`, links
    /// followed inside the image (`follow`: the last one too).
    fn open(&self, path: &str, flags: OFlags) -> io::Result<OwnedFd> {
        velarx_wire::cp::open_in_root(self.root.as_fd(), path, flags, true)
    }
}

fn kind_of(st: &Stat) -> FileKind {
    match FileType::from_raw_mode(st.st_mode) {
        FileType::Directory => FileKind::Dir,
        FileType::RegularFile => FileKind::Reg,
        FileType::Symlink => FileKind::Symlink,
        _ => FileKind::Other,
    }
}

impl ImageTree for MountedImage {
    fn root(&self) -> usize {
        0
    }

    fn lookup(&self, dir: usize, name: &str) -> Option<usize> {
        if name.is_empty() || name == "." || name == ".." || name.contains('/') {
            return None;
        }
        let parent = self.path(dir)?;
        let st = self.stat(&parent)?;
        if kind_of(&st) != FileKind::Dir {
            return None;
        }
        let path = if parent.is_empty() {
            name.to_string()
        } else {
            format!("{parent}/{name}")
        };
        self.stat(&path)?;
        Some(self.intern(path))
    }

    fn entry(&self, node: usize) -> Option<FileEntry> {
        let path = self.path(node)?;
        let st = self.stat(&path)?;
        let kind = kind_of(&st);
        let link = (kind == FileKind::Symlink)
            .then(|| self.beneath(&path, Beneath::Path))
            .flatten()
            .and_then(|fd| readlinkat(&fd, "", Vec::new()).ok())
            .map(|t| t.to_string_lossy().into_owned());
        Some(FileEntry {
            kind,
            mode: st.st_mode & 0o7777,
            uid: st.st_uid,
            gid: st.st_gid,
            mtime: st.st_mtime,
            link,
        })
    }

    fn names(&self, dir: usize) -> Vec<String> {
        let Some(path) = self.path(dir) else {
            return Vec::new();
        };
        let Some(fd) = self.beneath(&path, Beneath::Directory) else {
            return Vec::new();
        };
        let Ok(entries) = rustix::fs::Dir::read_from(&fd) else {
            return Vec::new();
        };
        let mut names: Vec<String> = entries
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n != "." && n != "..")
            .collect();
        names.sort();
        names
    }
}

impl ImageFiles for MountedImage {
    fn tree(&self) -> &dyn ImageTree {
        self
    }

    fn is_dir(&self, path: &str) -> io::Result<bool> {
        let fd = self.open(path, OFlags::PATH)?;
        Ok(FileType::from_raw_mode(rustix::fs::fstat(&fd)?.st_mode) == FileType::Directory)
    }

    fn read_file(&self, path: &str, limit: u64) -> io::Result<String> {
        let fd = self.open(path, OFlags::RDONLY)?;
        let mut text = String::new();
        std::fs::File::from(fd)
            .take(limit)
            .read_to_string(&mut text)?;
        Ok(text)
    }

    fn archive(&self, paths: &[String], out: &mut dyn Write) -> io::Result<()> {
        let mut b = tar::Builder::new(out);
        {
            let mut w = velarx_wire::cp::TreeWriter {
                builder: &mut b,
                ids: None,
                links: Default::default(),
            };
            for (n, path) in paths.iter().enumerate() {
                let fd = self.open(path, OFlags::PATH)?;
                w.add_tree(fd, Path::new(&n.to_string()), false)?;
            }
        }
        b.into_inner()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    fn image(dir: &Path) -> MountedImage {
        MountedImage::new(
            openat(
                rustix::fs::CWD,
                dir,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .unwrap(),
        )
    }

    /// The tree is what the files are; a link is not followed by a lookup
    /// and is followed inside the image by a read, never out of it.
    #[test]
    fn the_tree_of_a_mount_is_its_files() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("app/sub")).unwrap();
        std::fs::write(d.path().join("app/a.txt"), "hello").unwrap();
        std::fs::set_permissions(
            d.path().join("app/a.txt"),
            std::fs::Permissions::from_mode(0o640),
        )
        .unwrap();
        symlink("/app", d.path().join("link")).unwrap();
        symlink("../../../etc/passwd", d.path().join("app/out")).unwrap();
        let img = image(d.path());
        let app = img.lookup(img.root(), "app").unwrap();
        assert_eq!(img.entry(app).unwrap().kind, FileKind::Dir);
        assert_eq!(img.names(app), ["a.txt", "out", "sub"]);
        let a = img.lookup(app, "a.txt").unwrap();
        let e = img.entry(a).unwrap();
        assert_eq!((e.kind, e.mode), (FileKind::Reg, 0o640));
        assert_eq!(img.lookup(app, "a.txt"), Some(a), "a node is numbered once");
        assert_eq!(img.lookup(a, "x"), None, "a file has no names");
        let link = img.lookup(img.root(), "link").unwrap();
        let e = img.entry(link).unwrap();
        assert_eq!(
            (e.kind, e.link.as_deref()),
            (FileKind::Symlink, Some("/app"))
        );
        assert_eq!(img.lookup(img.root(), ".."), None);
        assert!(img.is_dir("/link").unwrap());
        assert_eq!(img.read_file("/link/a.txt", 3).unwrap(), "hel");
        // (resolved in the image: its root, which has no /etc/passwd)
        assert!(img.read_file("/app/out", 10).is_err());
    }

    /// The archive of paths names the n-th `n`, a directory with what is
    /// in it.
    #[test]
    fn an_archive_of_an_image_names_its_paths_by_number() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("app")).unwrap();
        std::fs::write(d.path().join("app/a.txt"), "hello").unwrap();
        std::fs::write(d.path().join("top"), "t").unwrap();
        let img = image(d.path());
        let mut tar = Vec::new();
        img.archive(&["/app".into(), "/top".into()], &mut tar)
            .unwrap();
        let mut names: Vec<String> = tar::Archive::new(&tar[..])
            .entries()
            .unwrap()
            .map(|e| e.unwrap().path().unwrap().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(names, ["0", "0/a.txt", "1"]);
    }

    #[test]
    fn the_tree_of_no_image_is_an_empty_root() {
        let img = MountedImage::empty().unwrap();
        let e = img.entry(img.root()).unwrap();
        assert_eq!((e.kind, e.mode), (FileKind::Dir, 0o755));
        assert!(img.names(img.root()).is_empty());
    }
}
